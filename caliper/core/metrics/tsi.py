"""TSI: type safety and escape-hatch index (SDD 5.5).

Escapes are read from the syntax tree, so strings and prose do not count. In PR mode a
change is charged only for the escapes it adds net of those it removes, per kind, so
moving code costs nothing.

A directive that turns the checker off for a whole file is one line, but hides as much as
any number of single escapes, so it reaches the review threshold on its own.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from caliper.core.metrics._hygiene import no_sources
from caliper.engines.secrets import quoted
from caliper.engines.staging import ECMA, source_files
from caliper.graph import syntax
from caliper.graph.frontend import grammar_for
from caliper.graph.ir import ModuleIR
from caliper.schema.v1_1 import Finding, MetricResult, Note, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext

__all__ = ["METRIC", "Escape", "TsiMetric", "escapes"]

_MAX_FINDINGS = 50
_IGNORE_COMMENT = re.compile(r"#\s*(type|pyright)\s*:\s*ignore\b")
# TypeScript honours a directive only where it opens a comment (or a comment line). Blank
# lines are the previous line's business: matching across them takes cubic time.
_DIRECTIVE = re.compile(
    r"(?m)^[^\S\n]*+(?://++|/\*++|\*++)?[^\S\n]*+@ts-(ignore|expect-error|nocheck)\b"
)
# Switches for a whole file. Checkers read them only from a comment on a line of its own.
_MYPY = re.compile(r"#\s*mypy\s*:\s*(.+)")
_MYPY_OFF = re.compile(r"(^|,)\s*ignore[-_]errors\s*(=\s*(true|yes|on|1)\s*)?(,|$)", re.IGNORECASE)
_MYPY_LESS = re.compile(r"(^|,)\s*disable[-_]error[-_]code\s*=")
_PYRIGHT = re.compile(r"#\s*pyright\s*:\s*(.+)")
_PYRIGHT_LESS = re.compile(r"(^|,)\s*(basic\s*(,|$)|report\w+\s*=\s*(false|none)\b)")
# Mypy reads this one in front of all code as an instruction for the module.
_IGNORE_FILE = re.compile(r"#\s*type\s*:\s*ignore\s*(#.*)?$")
_JSDOC_ANY = re.compile(
    r"@(?:type|param|arg|returns?|prop(?:erty)?|typedef)\s*\{([^{}\n]{0,500})\}"
)
_TS_CHECK = re.compile(r"(?m)^[^\S\n]*+//++[^\S\n]*+@ts-check\b")
_PY_QUERY = (
    "(comment) @comment (type) @type (call) @call (decorator) @decorator"
    " (import_from_statement) @import (assignment) @assignment (type_alias_statement) @alias"
)
_ECMA_QUERY = "(comment) @comment"
_ECMA_TYPED = " (predefined_type) @type (as_expression) @assertion"
_REMEDIATION = (
    "Give the value a precise type, or a protocol or generic, instead of disabling checks."
)


@dataclass(frozen=True, order=True)
class Escape:
    path: str
    line: int
    kind: str
    """``# type: ignore``, ``# pyright: ignore``, ``# mypy: ignore-errors``, ``Any``,
    ``cast(Any)``, ``@no_type_check``, ``any``, ``as any``, ``as unknown as``,
    ``@ts-ignore``, ``@ts-expect-error``, ``@ts-nocheck``, ..."""
    group: str
    """Kinds that are interchangeable when netting additions against removals."""
    text: str
    whole_file: bool = False
    """The type checker is off for the file."""


@dataclass(frozen=True)
class _Hit:
    node: Any
    kind: str
    group: str
    whole_file: bool = False


def _is_any(node: Any, names: set[str]) -> bool:
    """Whether an expression is ``Any``, one of its local ``names`` or ``typing.Any``."""
    if node is None or node.type not in ("identifier", "attribute", "string"):
        return False
    text = syntax.text(node).strip("\"'")
    return text in names or (node.type == "attribute" and text.endswith(".Any"))


def _any_names(found: dict[str, list[Any]]) -> set[str]:
    """Local names of ``Any``: ``import Any as A``, ``J = Any`` and ``type J = Any``."""
    names = {"Any"}
    for statement in found.get("import", ()):
        for item in statement.children_by_field_name("name"):
            name, alias = item.child_by_field_name("name"), item.child_by_field_name("alias")
            if alias is not None and syntax.text(name) == "Any":
                names.add(syntax.text(alias))
    bindings = [*found.get("assignment", ()), *found.get("alias", ())]
    for node in sorted(bindings, key=lambda n: n.start_byte):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if node.type == "type_alias_statement":
            left, right = (next(iter(syntax.named(n)), None) for n in (left, right))
        if left is not None and left.type == "identifier" and _is_any(right, names):
            names.add(syntax.text(left))
    return names


def _any_annotations(node: Any, names: set[str]) -> Iterator[Any]:
    """Nodes inside an annotation that mean ``Any``. Iterative: nesting depth is untrusted."""
    stack = [node]
    while stack:
        node = stack.pop()
        if node.type == "identifier" and syntax.text(node) in names:
            yield node
        elif node.type == "string":  # a forward reference is still an annotation
            if not names.isdisjoint(re.findall(r"\w+", syntax.text(node))):
                yield node
        elif node.type in ("generic_type", "subscript"):
            base_node, *arguments = syntax.named(node)
            base = syntax.text(base_node).rsplit(".", 1)[-1]
            if base == "Literal":
                continue
            if base == "Annotated":  # only the first argument is a type
                if node.type == "generic_type" and arguments:
                    arguments = syntax.named(arguments[0])
                arguments = arguments[:1]
            else:
                stack.append(base_node)
            stack.extend(arguments)
        else:
            stack.extend(syntax.named(node))


def _outermost(nodes: Iterable[Any]) -> Iterator[Any]:
    """Annotations not inside another one, which is where each is walked or pruned."""
    end = 0
    for node in sorted(nodes, key=lambda n: (n.start_byte, -n.end_byte)):
        if node.start_byte >= end:
            end = node.end_byte
            yield node


def _python_comment(comment: Any, first_code: int) -> Iterator[_Hit]:
    text = syntax.text(comment)
    if comment.start_byte < first_code and _IGNORE_FILE.fullmatch(text):
        yield _Hit(comment, "# type: ignore (whole file)", "python-file", whole_file=True)
        return
    for match in _IGNORE_COMMENT.finditer(text):
        yield _Hit(comment, f"# {match[1]}: ignore", "python-ignore")
    previous = comment.prev_sibling
    if previous is not None and previous.end_point[0] == comment.start_point[0]:
        return
    if options := _MYPY.fullmatch(text):
        if _MYPY_OFF.search(options[1]):
            yield _Hit(comment, "# mypy: ignore-errors", "python-file", whole_file=True)
        elif _MYPY_LESS.search(options[1]):
            yield _Hit(comment, "# mypy: disable-error-code", "python-file")
    elif (options := _PYRIGHT.fullmatch(text)) and _PYRIGHT_LESS.search(options[1]):
        yield _Hit(comment, "# pyright: weaker rules", "python-file")


def _python(_module: ModuleIR, root: Any) -> Iterator[_Hit]:
    found = syntax.captures("python", _PY_QUERY, root)
    names = _any_names(found)
    code = (n.start_byte for n in root.children if n.type != "comment")
    first_code = next(code, root.end_byte)
    for comment in found.get("comment", ()):
        yield from _python_comment(comment, first_code)
    # The name that `type J = ...` defines is no use of it.
    defined = {n.child_by_field_name("left") for n in found.get("alias", ())}
    types = (n for n in found.get("type", ()) if n not in defined)
    for annotation in _outermost(types):
        for node in _any_annotations(annotation, names):
            yield _Hit(node, "Any", "python-any")
    for decorator in found.get("decorator", ()):
        if syntax.text(decorator).lstrip("@ ").rsplit(".", 1)[-1] == "no_type_check":
            yield _Hit(decorator, "@no_type_check", "python-ignore")
    for call in found.get("call", ()):
        function = syntax.text(call.child_by_field_name("function"))
        arguments = call.child_by_field_name("arguments")
        first = syntax.named(arguments)[:1] if arguments is not None else []
        if function.rsplit(".", 1)[-1] != "cast" or not first:
            continue
        if _is_any(first[0], {*names, "typing.Any", "t.Any"}):
            yield _Hit(call, "cast(Any)", "python-any")


def _asserts_unknown(node: Any) -> bool:
    """``x as unknown as T``, which converts anything to anything like ``x as any as T``."""
    inner = next(iter(syntax.named(node)), None)
    while inner is not None and inner.type == "parenthesized_expression":
        inner = next(iter(syntax.named(inner)), None)
    return (
        inner is not None
        and inner.type == "as_expression"
        and syntax.text(syntax.named(inner)[-1]) == "unknown"
    )


def _ecma(module: ModuleIR, root: Any) -> Iterator[_Hit]:
    grammar = grammar_for(module.path, module.lang)
    query = _ECMA_QUERY if grammar == "javascript" else _ECMA_QUERY + _ECMA_TYPED
    found = syntax.captures(grammar, query, root)
    comments = [(n, syntax.text(n)) for n in found.get("comment", ())]
    typed = module.lang == "typescript"
    # In JavaScript a JSDoc type is documentation until the file asks for checking.
    checked = not typed and any(_TS_CHECK.search(text) for _, text in comments)
    for comment, text in comments:
        for match in _DIRECTIVE.finditer(text):
            name = match[1]
            if name == "nocheck":
                yield _Hit(comment, "@ts-nocheck", "ts-nocheck", whole_file=typed)
            else:
                yield _Hit(comment, f"@ts-{name}", "ts-ignore")
        if checked and text.startswith("/**"):
            for match in _JSDOC_ANY.finditer(text):
                if re.search(r"\bany\b|\*", match[1]):
                    yield _Hit(comment, "any", "ts-any")
    for node in found.get("type", ()):
        if syntax.text(node) == "any":
            parent = node.parent
            cast = parent is not None and parent.type == "as_expression"
            yield _Hit(node, "as any" if cast else "any", "ts-any")
    for node in found.get("assertion", ()):
        if _asserts_unknown(node):
            yield _Hit(node, "as unknown as", "ts-any")


def escapes(module: ModuleIR) -> list[Escape]:
    """Every escape hatch of one parsed file, sorted by position."""
    tree: Any = module.tree
    find = _python if module.lang == "python" else _ecma
    lines = module.source.split(b"\n")
    found = []
    for hit in find(module, tree.root_node):
        line = syntax.start_line(hit.node)
        text = quoted(lines[line - 1])
        found.append(Escape(module.path, line, hit.kind, hit.group, text, hit.whole_file))
    return sorted(found)


def _net_new(ctx: AnalysisContext, paths: list[str]) -> tuple[list[Escape], list[str]]:
    """Escapes the change adds, and files that could not be compared with their base."""
    include = ctx.policy.includes_tests("TSI")
    before: list[Escape] = []
    unknown: set[str] = set()
    for change in ctx.changes.values():
        old = change.old_path or change.path
        if change.status == "added" or not ctx.is_supported(old):
            continue
        if not include and ctx.is_test(old):
            continue
        if (module := ctx.base_module(old)) is not None:
            before += escapes(module)
        else:
            unknown.add(change.path)
    after: list[Escape] = []
    for path in paths:
        if (module := ctx.head_module(path)) is None:
            continue
        found = escapes(module)
        if path in unknown:  # no base to net against: only what sits on added lines
            found = [e for e in found if e.line in ctx.changed_lines(path)]
        after += found

    removed = Counter(e.group for e in before)
    surplus = Counter(e.group for e in after)
    surplus.subtract(removed)
    # Report the escapes that have no identical counterpart at base, added lines first.
    unchanged = Counter((e.group, e.text) for e in before)
    fresh: list[Escape] = []
    for escape in sorted(after, key=lambda e: (e.line in ctx.changed_lines(e.path), e)):
        if unchanged[escape.group, escape.text]:
            unchanged[escape.group, escape.text] -= 1
        else:
            fresh.append(escape)
    fresh.sort(key=lambda e: (e.line not in ctx.changed_lines(e.path), e))
    new: list[Escape] = []
    for escape in fresh:
        if surplus[escape.group] > 0:
            surplus[escape.group] -= 1
            new.append(escape)
    return sorted(new), sorted(unknown)


def _findings(ctx: AnalysisContext, new: list[Escape]) -> list[Finding]:
    findings = [
        ctx.finding(
            "TSI-002",
            f"new type escape hatch: {escape.kind}",
            path=escape.path,
            start_line=escape.line,
            end_line=escape.line,
            symbol=escape.kind,
            evidence={"snippet": escape.text},
            remediation=_REMEDIATION,
        )
        for escape in new[:_MAX_FINDINGS]
    ]
    threshold = int(ctx.policy.threshold("TSI-001", "new_escapes"))
    whole = [e for e in new if e.whole_file]
    if new and (whole or len(new) >= threshold):
        first = min(whole, default=new[0])
        message = f"the change adds {len(new)} type escape hatch{'es' if len(new) > 1 else ''}"
        if whole:
            message += f", {len(whole)} of which turn type checking off for a whole file"
        findings.append(
            ctx.finding(
                "TSI-001",
                message,
                path=first.path,
                start_line=first.line,
                end_line=first.line,
                value=len(new),
                threshold=threshold,
                evidence={
                    "escapes": [
                        {"path": e.path, "line": e.line, "kind": e.kind, "snippet": e.text}
                        for e in new
                    ]
                },
                remediation=_REMEDIATION,
            )
        )
    return findings


class TsiMetric:
    abbr = "TSI"
    pillar = Pillar.P2_AGENTIC
    scopes = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines = ("tsc",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        paths = source_files(ctx, self.abbr, "python", *ECMA)
        # A change that only removes or moves escapes still has a result: none added.
        if not paths:
            return no_sources(self.abbr, self.pillar, ctx)
        notes: list[Note] = []
        findings: list[Finding] = []
        if ctx.mode is Scope.PR_DIFF:
            found, unknown = _net_new(ctx, paths)
            findings = _findings(ctx, found)
            notes += [
                Note(
                    code="BASE_UNPARSED",
                    message="base version could not be read; only added lines were counted",
                    metric=self.abbr,
                    path=path,
                )
                for path in unknown
            ]
        else:
            found = [
                escape
                for path in paths
                if (module := ctx.head_module(path)) is not None
                for escape in escapes(module)
            ]
        key = "new_escapes" if ctx.mode is Scope.PR_DIFF else "total_escapes"
        values: dict[str, object] = {
            key: len(found),
            "by_kind": dict(sorted(Counter(e.kind for e in found).items())),
        }

        # tsc is optional: without it implicit `any` is simply not reported.
        if any(ctx.language(p) == "typescript" for p in paths):
            typed = hub.run("tsc")
            if typed.data is not None:
                values["implicit_any"] = sum(
                    ctx.touches(path, line, line) for path, line in typed.data.implicit_any
                )
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            values=values,
            findings=findings,
            notes=notes,
        )


METRIC = TsiMetric()
