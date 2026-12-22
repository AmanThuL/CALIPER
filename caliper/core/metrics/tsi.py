"""TSI: type safety and escape-hatch index (SDD 5.5).

Escapes are read from the syntax tree, so strings and prose do not count. In PR mode a
change is charged only for the escapes it adds net of those it removes, per kind, so
moving code costs nothing.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from caliper.engines.staging import ECMA, source_files
from caliper.graph import syntax
from caliper.graph.frontend import grammar_for
from caliper.graph.ir import ModuleIR
from caliper.schema.v1_1 import Finding, MetricResult, MetricStatus, Note, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext

__all__ = ["METRIC", "Escape", "TsiMetric", "escapes"]

_MAX_FINDINGS = 50
_IGNORE_COMMENT = re.compile(r"#\s*(type|pyright)\s*:\s*ignore\b")
# TypeScript honours a directive only where it opens a comment (or a comment line).
_DIRECTIVE = re.compile(r"(?m)^\s*(?://+|/\*+|\*+)?\s*@ts-(ignore|expect-error|nocheck)\b")
_ANY = re.compile(r"\bAny\b")
_PY_QUERY = "(comment) @comment (type) @type (call) @call"
_ECMA_QUERY = "(comment) @comment"
_ECMA_TYPED = " (predefined_type) @type"
_TEXT_LIMIT = 200
_REMEDIATION = (
    "Give the value a precise type, or a protocol or generic, instead of disabling checks."
)


@dataclass(frozen=True, order=True)
class Escape:
    path: str
    line: int
    kind: str
    """``# type: ignore``, ``# pyright: ignore``, ``Any``, ``cast(Any)``, ``any``,
    ``as any``, ``@ts-ignore``, ``@ts-expect-error`` or ``@ts-nocheck``."""
    group: str
    """Kinds that are interchangeable when netting additions against removals."""
    text: str


def _any_annotations(node: Any) -> Iterator[Any]:
    """Nodes inside an annotation that mean ``Any``. Iterative: nesting depth is untrusted."""
    stack = [node]
    while stack:
        node = stack.pop()
        if node.type == "identifier" and syntax.text(node) == "Any":
            yield node
        elif node.type == "string":
            if _ANY.search(syntax.text(node)):  # a forward reference is still an annotation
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


def _python(_module: ModuleIR, root: Any) -> Iterator[tuple[Any, str, str]]:
    found = syntax.captures("python", _PY_QUERY, root)
    for comment in found.get("comment", ()):
        for match in _IGNORE_COMMENT.finditer(syntax.text(comment)):
            yield comment, f"# {match[1]}: ignore", "python-ignore"
    for annotation in _outermost(found.get("type", ())):
        for node in _any_annotations(annotation):
            yield node, "Any", "python-any"
    for call in found.get("call", ()):
        function = syntax.text(call.child_by_field_name("function"))
        arguments = call.child_by_field_name("arguments")
        first = syntax.named(arguments)[:1] if arguments is not None else []
        if function.rsplit(".", 1)[-1] != "cast" or not first:
            continue
        if syntax.text(first[0]).strip("\"'") in ("Any", "typing.Any", "t.Any"):
            yield call, "cast(Any)", "python-any"


def _ecma(module: ModuleIR, root: Any) -> Iterator[tuple[Any, str, str]]:
    grammar = grammar_for(module.path, module.lang)
    query = _ECMA_QUERY if grammar == "javascript" else _ECMA_QUERY + _ECMA_TYPED
    found = syntax.captures(grammar, query, root)
    for comment in found.get("comment", ()):
        for match in _DIRECTIVE.finditer(syntax.text(comment)):
            name = match[1]
            yield comment, f"@ts-{name}", "ts-nocheck" if name == "nocheck" else "ts-ignore"
    for node in found.get("type", ()):
        if syntax.text(node) == "any":
            parent = node.parent
            cast = parent is not None and parent.type == "as_expression"
            yield node, "as any" if cast else "any", "ts-any"


def escapes(module: ModuleIR) -> list[Escape]:
    """Every escape hatch of one parsed file, sorted by position."""
    tree: Any = module.tree
    find = _python if module.lang == "python" else _ecma
    lines = module.source.split(b"\n")
    found = []
    for node, kind, group in find(module, tree.root_node):
        line = syntax.start_line(node)
        text = lines[line - 1].decode("utf-8", "replace").strip()[:_TEXT_LIMIT]
        found.append(Escape(module.path, line, kind, group, text))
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
    if new and len(new) >= threshold:
        findings.append(
            ctx.finding(
                "TSI-001",
                f"the change adds {len(new)} type escape hatches",
                path=new[0].path,
                start_line=new[0].line,
                end_line=new[0].line,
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
            return MetricResult.not_run(
                self.abbr,
                self.pillar,
                ctx.mode,
                "no source files in scope",
                MetricStatus.NOT_APPLICABLE,
            )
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
