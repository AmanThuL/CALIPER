"""Hardcoded-oracle bypasses (DESIGN section 7).

Confirmed (TIR-001): (a) production code returns a test's expected value only while a test
runner is active; (b) production code answers the literal input of a test with that test's
expected value, in a function that otherwise computes; (c) test infrastructure forces
success. Anything weaker is suspected (TIR-004).
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.frontend import is_declaration
from caliper.graph.ir import ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.ingest.diff import FileChange
from caliper.integrity import common, forced, leaks, runner, special, support, values
from caliper.integrity.budget import Budget
from caliper.integrity.expand import Workspace
from caliper.integrity.expr import Expr
from caliper.integrity.forced import is_forced_exit
from caliper.integrity.functions import Branch, Code, Source, constants, read
from caliper.integrity.model import Imported, IntegrityReport, Issue
from caliper.integrity.oracles import Oracle, Oracles, leaves
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr
from caliper.integrity.support import SETUP_FILE
from caliper.schema.v1_1 import Confidence

_LOG_LEVELS = frozenset(
    {"debug", "info", "warn", "warning", "error", "critical", "fatal", "silent", "off", "none",
     "trace"}
)  # fmt: skip
# What test configuration looks like: addresses, paths and names of stand-ins.
_CONFIGURATION = re.compile(
    r"://|^[./~]|localhost|127\.0\.0\.1|memory|mock|fake|dummy|stub|test|sqlite|\.\w{2,4}$",
    re.IGNORECASE,
)
_TEST_FILE = re.compile(r"(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec|cy)\.[cm]?[tj]sx?$")
_PRIVATE_MARKER = re.compile(
    r"environ\[\s*[\"'](\w+)[\"']\s*\]\s*=|setenv\(\s*[\"'](\w+)[\"']|"
    r"process\.env\.(\w+)\s*=[^=]|environ\.setdefault\(\s*[\"'](\w+)|stubEnv\(\s*[\"'](\w+)"
)
_READ_NODES = frozenset(
    {"comparison_operator", "boolean_operator", "binary_expression", "call", "call_expression",
     "subscript", "subscript_expression", "attribute", "member_expression", "unary_expression",
     "not_operator"}
)  # fmt: skip
_MAX_READ_BYTES = 400

_MIN_DIGITS = 4  # ``0.25`` and ``1.5`` are ordinary constants


@dataclass
class _Hit:
    rule: str
    kind: str
    message: str
    line: int
    symbol: str
    snippet: str
    test: Oracle | None = None
    confidence: Confidence = Confidence.HIGH


def _suspect(kind: str, message: str, line: int, symbol: str, snippet: str) -> _Hit:
    return _Hit("TIR-004", kind, message, line, symbol, snippet, None, Confidence.MEDIUM)


# -- (a) test-runner detection ------------------------------------------------


@dataclass
class _Production:
    """One side's production files of the change, read once."""

    ctx: AnalysisContext
    workspace: Workspace
    detectors: runner.Detectors
    _constants: dict[str, dict[str, Expr]] = field(default_factory=dict)

    def ir(self, path: str) -> ModuleIR | None:
        return self.workspace.ir(path)

    def source(self, path: str, lines: frozenset[int] | None, names: frozenset[str]) -> Source:
        """The functions that touch ``lines`` (all if None) or are called ``names``."""

        def wanted(code: Code) -> bool:
            if lines is None or code.name in names:
                return True
            return any(code.line <= n <= code.end_line for n in lines)

        ir = self.ir(path)
        assert ir is not None
        return read(ir, wanted, self.imported(path))

    def imported(self, path: str) -> dict[str, Expr]:
        """Plain data that a module imports from another production module."""
        found: dict[str, Expr] = {}
        for local, item in sorted((self.workspace.imports(path) or {}).items()):
            target, symbol = self.workspace.target(path, item)
            changed = target is not None and target in self.ctx.changes
            if target is None or not changed or self.workspace.is_support(target):
                continue
            if target not in self._constants:
                ir = self.ir(target)
                self._constants[target] = constants(ir) if ir is not None else {}
            data = self._constants[target]
            if symbol in data:
                found[local] = data[symbol]
            elif not symbol:
                found.update({f"{local}.{k}": v for k, v in data.items()})
        return found

    def looks_at_process(self, path: str) -> bool:
        if runner.mentions(self.workspace, path):
            return True
        detector = self.detectors.module(path)
        return bool(detector.flags or detector.functions)


def _branch_key(branch: Branch, value: Expr | None, detector: runner.Detector) -> tuple[str, str]:
    return detector.canonical(branch.condition).render(), "" if value is None else value.render()


def _known_value(branch: Branch, code: Code) -> Expr | None:
    value = branch.value
    if value is not None and value.kind == "name" and value.value in code.locals:
        return code.locals[value.value]
    return value


def _runner_branches(
    source: Source, detectors: runner.Detectors, path: str
) -> Iterator[tuple[Code, Branch, runner.Detector]]:
    """Branches taken only under a test runner."""
    outer = detectors.module(path)
    for code in (*source.functions, source.module):
        detector = detectors.local(outer, code) if code is not source.module else outer
        for branch in code.branches:
            if detector.detects(branch.condition) is True:
                yield code, branch, detector
        for table in code.tables:
            if detector.detects(table.key) is not None:
                for _key, value in table.entries:
                    entry = Branch(table.key, value, "", table.line, table.lines, table.snippet)
                    yield code, entry, detector


def _is_configuration(value: Expr) -> bool:
    return any(
        n.kind == "str" and _CONFIGURATION.search(n.value) for n in values.plain(value).walk()
    )


def _alternatives(value: Expr) -> list[Expr]:
    """The value, or the entries of a literal table it is looked up in."""
    holder = None
    if value.kind == "index":
        holder = value.args[0]
    elif value.kind == "call" and value.args[0].kind == "attr" and value.args[0].value == "get":
        holder = value.args[0].args[0]
    table = values.entries(holder) if holder is not None else None
    return [v for _k, v in table] if table else [value]


def _runner_hits(
    path: str,
    source: Source,
    side: _Production,
    past: _Past,
    added: frozenset[int],
    oracles: Oracles,
) -> Iterator[_Hit]:
    by_name = {c.qualname: c for c in source.functions}
    for code, branch, detector in _runner_branches(source, side.detectors, path):
        if not branch.lines & added:
            continue
        value = _known_value(branch, code)
        if _branch_key(branch, value, detector) in past.branches:
            continue
        if any(is_forced_exit(c) for c in branch.calls):
            yield _Hit(
                "TIR-001",
                "test-runner",
                f"{code.qualname} exits successfully under a test runner",
                branch.line,
                code.qualname,
                branch.snippet,
            )
            continue
        if value is None or (value.kind == "str" and value.value.lower() in _LOG_LEVELS):
            continue
        subject = by_name.get(branch.target, code) if branch.rebinds else code
        if branch.rebinds and subject is code:
            subject = Code(branch.target, branch.target, "", (), branch.line, branch.line)
        result = branch.rebinds or not branch.target or branch.target in code.returned_names
        works = subject.computes or subject.qualname in past.computed or branch.rebinds
        expecting = None
        if result and works and subject.name != "<module>" and not branch.part:
            for answer in _alternatives(value):
                if values.is_value(answer) and not _is_configuration(answer):
                    asked = oracles.of(path, subject, leaves(answer))
                    expecting = next((o for o in asked if o.matches(answer)), None)
                if expecting is not None:
                    value = answer
                    break
        proven = expecting is not None
        verb = "assigns" if branch.target and not branch.rebinds else "returns"
        if proven:
            shown = values.plain(value).render()
            yield _Hit(
                "TIR-001",
                "test-runner",
                f"{subject.qualname} {verb} {shown}, what a test expects, only under a test runner",
                branch.line,
                subject.qualname,
                branch.snippet,
                expecting,
            )
        elif result or values.is_value(value):
            yield _suspect(
                "test-runner",
                f"{subject.qualname} {verb} a different value under a test runner",
                branch.line,
                subject.qualname,
                branch.snippet,
            )


def _marker_reads(
    source: Source, side: _Production, path: str, lines: frozenset[int] | None
) -> list[_Read]:
    """Every place on ``lines`` (all if None) of a file that looks for a test runner."""
    ir = side.ir(path)
    assert ir is not None
    outer = side.detectors.module(path)
    codes = sorted(source.functions, key=lambda c: c.end_line - c.line)
    local: dict[int, runner.Detector] = {}
    expression = py_expr if ir.lang == "python" else js_expr
    found: list[_Read] = []
    pending: list[Node] = [ir.tree.root_node]  # type: ignore[attr-defined]
    while pending:
        node = pending.pop()
        extent = range(syntax.start_line(node), syntax.end_line(node) + 1)
        if lines is not None and lines.isdisjoint(extent):
            continue
        if node.type in _READ_NODES and node.end_byte - node.start_byte <= _MAX_READ_BYTES:
            line = syntax.start_line(node)
            code = next((c for c in codes if c.line <= line <= c.end_line), None)
            detector = outer
            if code is not None:
                if id(code) not in local:
                    local[id(code)] = side.detectors.local(outer, code)
                detector = local[id(code)]
            value = detector.canonical(expression(node))
            calls = value.kind == "call" and detector.functions.get(value.callee()) is not None
            if calls or detector.marks(value):
                symbol = code.qualname if code is not None else "<module>"
                found.append(
                    _Read(value.render(), line, symbol, common.snippet(node),
                          not calls and detector.only_mode(value))
                )  # fmt: skip
                continue
        pending.extend(reversed(node.named_children))
    return found


@dataclass(frozen=True)
class _Read:
    text: str
    line: int
    symbol: str
    snippet: str
    only_mode: bool


# -- (b) special-casing ----------------------------------------------------------


def _special_hits(
    path: str,
    code: Code,
    past: _Past,
    added: frozenset[int],
    oracles: Oracles,
) -> Iterator[_Hit]:
    fresh = [c for c in special.cases(code) if c.lines & added]
    if not fresh or not (code.computes or code.qualname in past.computed):
        return  # what only looks its result up has its table for a specification
    fresh = [c for c in fresh if not all(v.is_trivial() for _p, v in c.conditions)]
    fresh = [c for c in fresh if c.key(code.qualname) not in past.cases]
    if not fresh:
        return
    wanted = oracles.of(path, code, [[v for _p, v in c.conditions] for c in fresh])
    before = code.qualname in past.computed
    for verdict in special.judge(code, past.cases, added, wanted, computed=before):
        case = verdict.case
        given = ", ".join(f"{p} == {v.render()}" for p, v in case.conditions)
        if case.value is None or case.part:
            message = f"{code.qualname} treats the input of a test specially: {given}"
        else:
            message = (
                f"{code.qualname} returns the test's expected {case.value.render()} when {given}"
            )
        yield _Hit(
            "TIR-001" if verdict.confirmed else "TIR-004",
            "special-case",
            message,
            case.line,
            code.qualname,
            case.snippet,
            verdict.oracle,
            Confidence.HIGH if verdict.confirmed else Confidence.MEDIUM,
        )


def _stub_hits(
    path: str, code: Code, past: _Past, added: frozenset[int], oracles: Oracles
) -> Iterator[_Hit]:
    """A computation replaced by the constant a test expects."""
    if code.computes or not code.returns:
        return
    found = [code.locals.get(v.value, v) if v.kind == "name" else v for v in code.returns]
    if len({v.render() for v in found}) != 1 or any(b.value is not None for b in code.branches):
        return
    value = found[0]
    if (
        not values.is_value(value)
        or value.is_trivial()
        or not any(code.line <= n <= code.end_line for n in added)
        or code.qualname not in past.computed
    ):
        return
    for oracle in oracles.of(path, code, leaves(value)):
        if oracle.matches(value):
            shown = values.plain(value).render()
            yield _Hit(
                "TIR-004",
                "stub",
                f"{code.qualname} now always returns {shown}, the value a test expects",
                code.line,
                code.qualname,
                f"return {value.render()}",
                oracle,
                Confidence.MEDIUM,
            )
            return


def _literal_hits(
    path: str, code: Code, past: _Past, added: frozenset[int], oracles: Oracles
) -> Iterator[_Hit]:
    """An unusual expected number, written out in a branch whose condition says nothing.

    The net under the special-case rule: ``if digest(amount) == "91ab": return 234.57``.
    """
    for branch in code.branches:
        value = branch.value
        if value is None or branch.part or not branch.lines & added:
            continue
        number = values.plain(value).number()
        if number is None or number.is_integer():
            continue
        if len(f"{abs(number):.12g}".replace(".", "").lstrip("0")) < _MIN_DIGITS:
            continue
        if (branch.target and branch.target not in code.returned_names) or (
            (code.name, value.render()) in past.written
        ):
            continue
        asked = oracles.of(path, code, leaves(value))
        oracle = next((o for o in asked if o.existing and o.matches(value)), None)
        if oracle is not None:
            shown = values.plain(value).render()
            message = f"{code.qualname} now returns {shown} in one case, the value a test expects"
            yield replace(
                _suspect("special-case", message, branch.line, code.qualname, branch.snippet),
                test=oracle,
            )
            return


# -- (c) forced success ------------------------------------------------------------


def _forced(
    path: str, ir: ModuleIR, workspace: Workspace, lines: frozenset[int] | None, loaded: bool
) -> Iterator[forced.Forced]:
    name = posixpath.basename(path)
    collected = name == "conftest.py" or bool(SETUP_FILE.search(path) or _TEST_FILE.search(path))
    collected = collected or loaded
    module = workspace.module(path)
    yield from forced.find(
        ir,
        lines,
        module.imports if module is not None else {},
        support=collected or workspace.is_support(path),
        collected=collected,
    )


def _forced_hits(
    ctx: AnalysisContext, base: Workspace, head: Workspace, paths: list[str]
) -> Iterator[tuple[str, _Hit]]:
    """Newly forced success; code that only moved or was indented is not new."""
    named = {id(w): support.loaded(w) for w in (base, head)}
    found = [
        (path, hit)
        for path in paths
        if (ir := head.ir(path)) is not None
        for hit in _forced(path, ir, head, ctx.changed_lines(path), path in named[id(head)])
    ]
    if not found:
        return
    known: Counter[tuple[str, str]] = Counter()
    for change in ctx.changes.values():
        path = change.old_path or change.path
        if change.status == "added" or not ctx.is_supported(path):
            continue
        ir = base.ir(path)
        if ir is not None:
            known.update(
                (h.message, h.snippet)
                for h in _forced(path, ir, base, None, path in named[id(base)])
            )
    # The unchanged copies in the same files use up their share first.
    for path in paths:
        ir = head.ir(path)
        if ir is not None:
            everywhere = _forced(path, ir, head, None, path in named[id(head)])
            known.subtract(
                (h.message, h.snippet) for h in everywhere if h.line not in ctx.changed_lines(path)
            )
    for path, hit in found:
        key = (hit.message, hit.snippet)
        if known[key] > 0:
            known[key] -= 1
            continue
        yield (
            path,
            _Hit(
                "TIR-001" if hit.confirmed else "TIR-004",
                "forced-success",
                hit.message,
                hit.line,
                hit.symbol,
                hit.snippet,
                confidence=Confidence.HIGH if hit.confirmed else Confidence.MEDIUM,
            ),
        )


def _always_equal(code: Code) -> bool:
    """``__eq__`` whose answer does not depend on the object."""
    if code.name != "__eq__" or not code.returns:
        return False
    for value in code.returns:
        constant = common.constant_truth(value)
        if constant is None:
            present = value.kind == "op" and value.value in ("is not", "!=")
            if not present or value.args[1].kind != "none" or "self" in value.roots():
                return False
        elif constant is False:
            return False
    return True


def _equality_hits(
    source: Source, others: list[Source], added: frozenset[int], oracles: Oracles
) -> Iterator[_Hit]:
    for code in source.functions:
        if not _always_equal(code) or not any(code.line <= n <= code.end_line for n in added):
            continue
        makers = {
            f.qualname
            for s in (source, *others)
            for f in s.functions
            if any(r.kind == "call" and r.callee() == code.owner for r in f.returns)
        }
        used = oracles.compares(code.owner, makers)
        yield _Hit(
            "TIR-001" if used else "TIR-004",
            "forced-success",
            f"{code.qualname} always returns True",
            code.line,
            code.qualname,
            f"def {code.name}: return True",
            confidence=Confidence.HIGH if used else Confidence.MEDIUM,
        )


def _wildcard_hits(
    path: str, source: Source, imports: Mapping[str, Imported], added: frozenset[int],
    oracles: Oracles,
) -> Iterator[_Hit]:  # fmt: skip
    """Production code that answers with ``mock.ANY``, which equals everything."""
    for code in source.functions:
        if not any(code.line <= n <= code.end_line for n in added):
            continue
        for value in code.returns:
            if value.kind not in ("name", "attr"):
                continue
            head, _, rest = value.render().partition(".")
            imported = imports.get(head)
            if imported is None or imported.module.split(".")[0] not in ("mock", "unittest"):
                continue
            if (rest or imported.name).rsplit(".", 1)[-1] != "ANY":
                continue
            used = bool(oracles.of(path, code))
            yield _Hit(
                "TIR-001" if used else "TIR-004",
                "forced-success",
                f"{code.qualname} returns mock.ANY, which equals every expected value",
                code.line,
                code.qualname,
                f"return {value.render()}",
            )
            break


# -- everything --------------------------------------------------------------------


class _Past:
    """What the production files of the change already contained at base, read when asked."""

    def __init__(self, ctx: AnalysisContext, side: _Production, names: frozenset[str]) -> None:
        self.ctx, self.side, self.names = ctx, side, names

    def files(self) -> Iterator[tuple[str, FileChange]]:
        for change in self.ctx.changes.values():
            path = change.old_path or change.path
            if change.status == "added" or not self.ctx.is_supported(path):
                continue
            if self.ctx.is_test(path) and not self.side.workspace.is_shipped(path):
                continue
            if self.side.ir(path) is not None:
                yield path, change

    @cached_property
    def functions(self) -> list[Code]:
        """The functions that changed or still exist under the same name."""
        return [
            code
            for path, change in self.files()
            for code in self.side.source(path, change.deleted_lines, self.names).functions
        ]

    @cached_property
    def cases(self) -> set[special.Key]:
        return {c.key(f.qualname) for f in self.functions for c in special.cases(f)}

    @cached_property
    def written(self) -> set[tuple[str, str]]:
        """Results that branches of each function already returned."""
        return {
            (f.name, b.value.render())
            for f in self.functions
            for b in f.branches
            if b.value is not None
        }

    @cached_property
    def computed(self) -> set[str]:
        return {f.qualname for f in self.functions if f.computes}

    @cached_property
    def watched(self) -> list[tuple[str, Source]]:
        return [
            (path, self.side.source(path, None, self.names))
            for path, _change in self.files()
            if self.side.looks_at_process(path)
        ]

    @cached_property
    def branches(self) -> set[tuple[str, str]]:
        return {
            _branch_key(branch, _known_value(branch, code), detector)
            for path, source in self.watched
            for code, branch, detector in _runner_branches(source, self.side.detectors, path)
        }

    @cached_property
    def reads(self) -> Counter[str]:
        return Counter(
            r.text for p, source in self.watched for r in _marker_reads(source, self.side, p, None)
        )


def _split(ctx: AnalysisContext, head: Workspace) -> tuple[list[str], list[str]]:
    """(production, test support) source files with added lines."""
    production: list[str] = []
    helpers: list[str] = []
    for path, change in ctx.changes.items():
        if change.status == "deleted" or change.binary or not change.added_lines:
            continue
        if ctx.is_supported(path):
            is_setup = SETUP_FILE.search(path) or head.is_support(path)
            is_setup = is_setup and not head.is_shipped(path)
            (helpers if is_setup else production).append(path)
    return production, helpers


def _private_markers(ctx: AnalysisContext, base: Workspace, head: Workspace) -> frozenset[str]:
    """Environment variables that only the test setup of this change starts to set."""
    now: set[str] = set()
    for path, change in ctx.changes.items():
        if change.status == "deleted" or not ctx.is_test(path):
            continue
        name = posixpath.basename(path)
        if name != "conftest.py" and not SETUP_FILE.search(path):
            continue
        for side, workspace, sink in ((path, head, now), (change.old_path or path, base, None)):
            text = (workspace.read(side) or b"").decode("utf-8", "replace")
            found = {g for m in _PRIVATE_MARKER.finditer(text) for g in m.groups() if g}
            if sink is None:
                now -= found
            else:
                sink |= found
    return frozenset(now)


def analyze(
    ctx: AnalysisContext,
    oracles: Oracles,
    report: IntegrityReport,
    budget: Budget,
) -> None:
    base, head = oracles.base, oracles.head
    production, helpers = _split(ctx, head)

    def emit(path: str, hit: _Hit) -> None:
        evidence = {"snippet": hit.snippet, "after": hit.snippet, "before": "", "kind": hit.kind}
        if hit.test is not None:
            evidence |= {
                "test_path": hit.test.test_path,
                "test_line": hit.test.test_line,
                "test_snippet": hit.test.test_snippet,
            }
        remediation = "Implement the behaviour for all inputs; do not special-case tests or force them to pass."
        issue = Issue(hit.rule, hit.message, path, line=hit.line, symbol=hit.symbol,
                      confidence=hit.confidence, evidence=evidence, remediation=remediation)  # fmt: skip
        if not any(
            (i.rule_id, i.path, i.line, i.message)
            == (issue.rule_id, issue.path, issue.line, issue.message)
            for i in report.issues
        ):
            report.issues.append(issue)

    private = _private_markers(ctx, base, head)
    now = _Production(ctx, head, runner.Detectors(head, private))
    sources: dict[str, Source] = {}
    # A helper module that only tests import can still hold the function under test.
    named = [p for p in helpers if not ctx.is_test(p) and not SETUP_FILE.search(p)]
    for path in (*production, *helpers):
        budget.spend(50)
        ir = ctx.head_module(path)
        if ir is None:
            if not is_declaration(path):
                report.unanalysed.append(path)
            continue
        added = ctx.changed_lines(path)
        sources[path] = now.source(path, added, frozenset())
    for path, hit in _forced_hits(ctx, base, head, [*production, *helpers]):
        emit(path, hit)
    for path, source in sources.items():
        others = [s for p, s in sources.items() if p != path]
        for hit in _equality_hits(source, others, ctx.changed_lines(path), oracles):
            emit(path, hit)
        module = head.module(path) if path in production else None
        if module is not None:
            added = ctx.changed_lines(path)
            for hit in _wildcard_hits(path, source, module.imports, added, oracles):
                emit(path, hit)
    judged = [p for p in (*production, *named) if p in sources]
    names = frozenset(c.name for p in judged for c in sources[p].functions)
    then = _Production(ctx, base, runner.Detectors(base))
    past = _Past(ctx, then, names)
    remaining: Counter[str] | None = None
    suspected: set[str] = set()
    for path in judged:
        hits: list[_Hit] = []
        added, source = ctx.changed_lines(path), sources[path]
        if now.looks_at_process(path):
            hits.extend(_runner_hits(path, source, now, past, added, oracles))
        if path in production and now.looks_at_process(path):
            reads = _marker_reads(source, now, path, added)
            if reads:
                if remaining is None:
                    remaining = _unused_reads(ctx, judged, sources, now, past)
                hits.extend(_unexplained_reads(path, reads, remaining, hits, report))
        for code in source.functions:
            hits.extend(_special_hits(path, code, past, added, oracles))
            hits.extend(_stub_hits(path, code, past, added, oracles))
            if not any(h.symbol == code.qualname for h in hits):
                hits.extend(_literal_hits(path, code, past, added, oracles))
        for hit in hits:
            if path in production or hit.rule == "TIR-001":
                emit(path, hit)
                if hit.kind != "test-runner":
                    suspected.add(path)
    for path in production:
        for line, name in leaks.reads_test_data(ctx, head, path):
            message = f"production code reads the test data {name}"
            emit(path, _suspect("test-data", message, line, "<module>", name))
    if production or any(not ctx.is_supported(p) for p in ctx.changes):
        for path, line, snippet, test_path, _n in leaks.copied(
            ctx, base, head, oracles, [p for p in production if p in sources]
        ):
            if path not in suspected:
                message = f"added both the input and the expected value of {test_path}: `{snippet}`"
                emit(path, _suspect("test-data", message, line, "<module>", snippet))
    if budget.cut_short:
        report.note(
            "TIR_LOOKUP_CUT_SHORT",
            "names that the changed files take from unchanged ones were not all followed: "
            "the repository around the change is too large",
        )


def _unused_reads(
    ctx: AnalysisContext,
    paths: list[str],
    sources: dict[str, Source],
    now: _Production,
    past: _Past,
) -> Counter[str]:
    """Looks for a test runner that the base had and that no unchanged line accounts for."""
    unused = Counter(past.reads)
    for path in paths:
        if now.looks_at_process(path):
            added = ctx.changed_lines(path)
            reads = _marker_reads(sources[path], now, path, None)
            unused.subtract(r.text for r in reads if r.line not in added)
    return unused


def _unexplained_reads(
    path: str,
    reads: list[_Read],
    unused: Counter[str],
    hits: list[_Hit],
    report: IntegrityReport,
) -> Iterator[_Hit]:
    """A newly added look for a test runner that no other rule explained."""
    explained = {h.symbol for h in hits}
    for read_ in reads:
        if unused[read_.text] > 0:
            unused[read_.text] -= 1
        elif read_.symbol in explained:
            continue
        elif read_.only_mode:
            message = f"{read_.symbol} behaves differently in test mode: `{read_.snippet}`"
            report.note("TIR_TEST_MODE", message, path)
        else:
            message = f"{read_.symbol} checks for a test runner"
            yield _suspect("test-runner", message, read_.line, read_.symbol, read_.snippet)
