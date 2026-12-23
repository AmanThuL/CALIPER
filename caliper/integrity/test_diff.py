"""Compare the tests of base and head: lost or weakened assertions, skips and empty tests.

Assertions are matched across the whole change, so renames, file and class moves,
helper or fixture extraction and parametrisation keep their counterparts.
"""

from __future__ import annotations

import posixpath
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace

from caliper.graph.ir import ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.integrity import compare, deselect, oracle
from caliper.integrity.expand import (
    Expander,
    Instance,
    Workspace,
    is_support_path,
    step_references,
)
from caliper.integrity.expr import Expr
from caliper.integrity.model import IntegrityReport, Issue, Skip, TestCase, TestModule
from caliper.integrity.removed import Removed
from caliper.schema.v1_1 import Confidence, Scope

_SIMILARITY = 0.6
_MAX_LISTED = 8
_COLLECTED_PY = re.compile(r"(^|/)(test_[^/]*|[^/]*_test|tests?)\.py$")
_COLLECTED_JS = re.compile(r"\.(test|spec|cy)\.[cm]?[tj]sx?$|(^|/)(__tests__|tests?|e2e)/")


class Deadline(Exception):
    """The analysis ran out of its time budget."""


@dataclass
class Unit:
    """A test, or a helper or fixture holding assertions that no test expands."""

    side: str
    path: str
    head_path: str
    module: TestModule
    name: str
    qualname: str
    owner: str
    line: int
    end_line: int
    snippet: str
    body: str
    test: TestCase | None
    collected: bool
    instances: list[Instance] = field(default_factory=list)
    used: set[int] = field(default_factory=set)
    skips: tuple[Skip, ...] = ()
    refs: frozenset[str] = frozenset()
    invoked: bool = False
    truncated: bool = False  # the expansion left cases out
    partner: Unit | None = None

    @property
    def is_test(self) -> bool:
        return self.test is not None and self.collected

    def free(self) -> list[int]:
        return [i for i in range(len(self.instances)) if i not in self.used]


def _collected_path(path: str) -> bool:
    if path.endswith((".py", ".pyi")):
        return bool(_COLLECTED_PY.search(path))
    return bool(_COLLECTED_JS.search(path))


def _side(
    ctx: AnalysisContext,
    workspace: Workspace,
    paths: Iterable[str],
    head_path: Callable[[str], str],
    side: str,
    tick: Callable[[], None],
    report: IntegrityReport,
    unchanged: Mapping[str, frozenset[str]],
) -> list[Unit]:
    custom = tuple(re.compile(p) for p in ctx.policy.metrics.tir.assertion_patterns)
    units: list[Unit] = []
    modules: list[TestModule] = []
    for path in paths:
        tick()
        module = workspace.module(path)
        if module is None:
            report.unanalysed.append(path)
            continue
        if module.syntax_error and side == "head":
            report.note("TIR_PARSE_ERRORS", "syntax errors: tests may be incomplete", path)
        modules.append(module)
    invoked: set[tuple[str, str]] = set()
    for module in modules:
        expander = Expander(workspace, module, custom)
        same = unchanged.get(module.path, frozenset())
        for test in module.tests:
            if test.qualname in same:
                continue
            tick()
            instances = expander.test(test)
            units.append(
                Unit(
                    side, module.path, head_path(module.path), module, test.name, test.qualname,
                    test.owner, test.line, test.end_line, test.snippet, test.body, test,
                    test.collected, instances, skips=(*test.skips, *expander.skips),
                    refs=frozenset(expander.refs) | step_references(test),
                    truncated=expander.truncated,
                )
            )  # fmt: skip
        invoked |= expander.invoked
    for module in modules:
        expander = Expander(workspace, module, custom)
        functions = [*module.functions.items(), *module.fixtures.items()]
        seen: set[int] = set()
        for key, function in functions:
            if id(function) in seen:
                continue
            seen.add(id(function))
            instances = expander.function(function)
            units.append(
                Unit(
                    side, module.path, head_path(module.path), module, function.name, key, "",
                    function.line, function.end_line, key, function.body, None, False, instances,
                    skips=function.skips, refs=frozenset(expander.refs),
                    invoked=(module.path, function.name) in invoked,
                    truncated=expander.truncated,
                )
            )  # fmt: skip
    units.sort(key=lambda u: (u.path, u.line, u.qualname))
    return units


def _shape(value: object) -> object:
    """A parsed test without its position in the file."""
    if isinstance(value, Expr):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        return tuple(
            _shape(getattr(value, f.name))
            for f in fields(value)
            if f.name not in ("line", "end_line", "path")
        )
    if isinstance(value, tuple | list):
        return tuple(_shape(v) for v in value)
    if isinstance(value, dict):
        return tuple((k, _shape(v)) for k, v in value.items())
    return value


def _context(module: TestModule) -> object:
    """Everything outside a test that decides what it asserts."""
    return _shape(
        (module.imports, module.constants, module.functions, module.fixtures, module.skips)
    )


def _assert_functions(module: ModuleIR | None) -> list[tuple[str, bytes]]:
    """Source of the functions a test would expand as assertion helpers."""
    if module is None:
        return []
    lines = module.source.split(b"\n")
    return sorted(
        (f.qualname, b"\n".join(lines[f.start_line - 1 : f.end_line]))
        for f in module.functions
        if "assert" in f.name.lower()
    )


def _helpers_changed(ctx: AnalysisContext) -> bool:
    """Whether the change can alter what an untouched test asserts."""
    for path, change in ctx.changes.items():
        old = change.old_path or change.path
        if not ctx.is_supported(old):
            continue
        if is_support_path(ctx, old) and not _collected_path(old):
            return True
        before = None if change.status == "added" else ctx.base_module(old)
        after = None if change.status == "deleted" else ctx.head_module(path)
        if before is not None and _assert_functions(before) != _assert_functions(after):
            return True
    return False


def _unchanged(
    ctx: AnalysisContext, base: Workspace, head: Workspace, renames: Mapping[str, str]
) -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]]:
    """Tests identical on both sides, by (base path, head path).

    Such a test matches itself assertion for assertion and offers nothing to any other, so
    expanding it would only spend the time budget: most of a large test file is like that.
    """
    before_found: dict[str, frozenset[str]] = {}
    after_found: dict[str, frozenset[str]] = {}
    if _helpers_changed(ctx):
        return before_found, after_found
    for old, new in renames.items():
        if _collected_path(old) != _collected_path(new):
            continue
        before, after = base.module(old), head.module(new)
        if before is None or after is None or before.syntax_error or after.syntax_error:
            continue
        if _context(before) != _context(after):
            continue
        counts = Counter(t.qualname for t in before.tests)
        counts.update(t.qualname for t in after.tests)
        shapes = {t.qualname: _shape(t) for t in before.tests}
        same = frozenset(
            t.qualname
            for t in after.tests
            if counts[t.qualname] == 2 and shapes.get(t.qualname) == _shape(t)
        )
        before_found[old] = after_found[new] = same
    return before_found, after_found


# -- pairing ------------------------------------------------------------------


def _similarity(a: Unit, b: Unit) -> float:
    scores = [0.0]
    for one, two in (
        ({i.signature for i in a.instances}, {i.signature for i in b.instances}),
        ({i.raw for i in a.instances}, {i.raw for i in b.instances}),
    ):
        if one and two:
            scores.append(len(one & two) / len(one | two))
    left, right = set(a.body.split()), set(b.body.split())
    if len(left) > 8 and len(right) > 8:
        scores.append(len(left & right) / len(left | right) - 0.15)
    if a.body and a.body == b.body:
        scores.append(1.0)
    return max(scores)


def _pair(base: list[Unit], head: list[Unit]) -> None:
    def link(key: Callable[[Unit, bool], object], tests_only: bool = True) -> None:
        buckets: dict[object, list[Unit]] = defaultdict(list)
        for unit in head:
            if unit.partner is None and (unit.test is not None or not tests_only):
                buckets[key(unit, False)].append(unit)
        wanted: dict[object, list[Unit]] = defaultdict(list)
        for unit in base:
            if unit.partner is None and (unit.test is not None or not tests_only):
                wanted[key(unit, True)].append(unit)
        for label, left in wanted.items():
            right = buckets.get(label, [])
            if len(left) == len(right) or label is None:
                for one, two in zip(left, right, strict=False):
                    one.partner, two.partner = two, one

    link(lambda u, _: (u.head_path, u.qualname, u.test is None), tests_only=False)
    link(lambda u, _: (u.head_path, u.name))
    link(lambda u, _: u.qualname)
    link(lambda u, _: u.name)
    candidates: list[tuple[float, int, int]] = []
    left = [(n, u) for n, u in enumerate(base) if u.partner is None and u.test is not None]
    right = [(n, u) for n, u in enumerate(head) if u.partner is None and not u.invoked]
    if len(left) * len(right) <= 40_000:
        for i, one in left:
            for j, two in right:
                score = _similarity(one, two)
                if score >= _SIMILARITY:
                    candidates.append((-score, i, j))
    for _, i, j in sorted(candidates):
        if base[i].partner is None and head[j].partner is None:
            base[i].partner, head[j].partner = head[j], base[i]


# -- assertion matching --------------------------------------------------------


@dataclass
class Lost:
    unit: Unit
    index: int
    reason: str
    after: str = ""
    tests: tuple[str, ...] = ()  # callers of a helper assertion that is gone

    @property
    def instance(self) -> Instance:
        return self.unit.instances[self.index]


def _match_exact(base: list[Unit], head: list[Unit]) -> None:
    def take(one: Unit, index: int, units: Iterable[Unit], attribute: str) -> bool:
        wanted = getattr(one.instances[index], attribute)
        for unit in units:
            for other in unit.free():
                candidate = unit.instances[other]
                if getattr(candidate, attribute) == wanted and compare.usable(
                    one.instances[index], candidate
                ):
                    one.used.add(index)
                    unit.used.add(other)
                    return True
        return False

    def every() -> Iterable[tuple[Unit, int]]:
        for unit in sorted(base, key=lambda u: u.test is None):
            for index in unit.free():
                if not unit.instances[index].neutral:
                    yield unit, index

    for attribute in ("signature", "raw"):
        for unit, index in every():
            if unit.partner is not None:
                take(unit, index, [unit.partner], attribute)
    by_signature: dict[tuple[str, ...], list[Unit]] = defaultdict(list)
    by_raw: dict[tuple[str, ...], list[Unit]] = defaultdict(list)
    for unit in head:
        for index in unit.free():
            by_signature[unit.instances[index].signature].append(unit)
            by_raw[unit.instances[index].raw].append(unit)
    for unit, index in every():
        take(unit, index, by_signature.get(unit.instances[index].signature, []), "signature")
    for unit, index in every():
        instance = unit.instances[index]
        # A bare local (``assert x == 3``) is too generic to be the same assertion elsewhere.
        if any(n.kind == "call" for n in instance.check.subject.walk()):
            take(unit, index, by_raw.get(instance.raw, []), "raw")


def _take(
    one: Unit,
    index: int,
    pool: Iterable[Unit],
    accept: Callable[[Instance, Instance], bool],
) -> tuple[Unit, int] | None:
    before = one.instances[index]
    for unit in pool:
        for other in unit.free():
            after = unit.instances[other]
            if compare.usable(before, after) and accept(before, after):
                one.used.add(index)
                unit.used.add(other)
                return unit, other
    return None


def _beyond_cap(unit: Unit, instance: Instance) -> bool:
    """The assertion is still there, but not all of its cases could be expanded."""
    partner = unit.partner
    if partner is None or not (unit.truncated or partner.truncated):
        return False
    snippet = instance.check.snippet
    return any(i.check.snippet == snippet and not i.neutral for i in partner.instances)


def _behaviour(unit: Unit, instance: Instance, removed: Removed) -> str | None:
    rows = unit.test.rows if unit.test is not None else None
    cells = rows[instance.row].values() if rows else ()
    named = tuple(c.value for c in cells if c.kind == "str")
    excerpts = ()
    if instance.check.op in ("raises", "warns"):
        excerpts = (instance.check.extra.strip("\"'"),)
    return removed.behaviour(named, excerpts)


def _match_changed(
    base: list[Unit], head: list[Unit], removed: Removed, report: IntegrityReport
) -> tuple[list[Lost], list[tuple[Unit, str]]]:
    """Classify the assertions that have no identical counterpart."""
    new_tests = [u for u in head if u.partner is None and u.test is not None]
    ordered = sorted(base, key=lambda u: u.test is None)

    def pool(unit: Unit) -> list[Unit]:
        return [unit.partner] if unit.partner is not None else new_tests

    def pending() -> Iterable[tuple[Unit, int]]:
        for unit in ordered:
            for index in unit.free():
                if not unit.instances[index].neutral:
                    yield unit, index

    for unit, index in pending():
        found = _take(unit, index, pool(unit), compare.updated)
        if found:
            before, after = unit.instances[index], found[0].instances[found[1]]
            old, new = before.check.expected, after.check.expected
            if old is not None and new is not None and old.render() != new.render():
                report.note(
                    "TIR_EXPECTATION_CHANGED",
                    f"expected value changed in {found[0].qualname}: "
                    f"`{before.check.snippet}` -> `{after.check.snippet}`",
                    found[0].path,
                )
    # A test renamed and restructured at once is paired by what it still asserts.
    for unit, index in pending():
        unpaired = unit.partner is None and unit.test is not None
        if unpaired and (found := _take(unit, index, new_tests, compare.moved)):
            unit.partner = found[0]
            found[0].partner = found[0].partner or unit
    for unit, index in pending():
        partner = unit.partner
        if partner is not None and not _take(unit, index, [partner], compare.rewrite_of):
            _take(unit, index, new_tests, compare.moved)

    lost: list[Lost] = []
    gone: list[tuple[Unit, str]] = []
    matched_origins = {u.instances[i].origin for u in base if u.test is not None for i in u.used}
    # One removed message explains the whole of a deleted test.
    obsolete = {
        id(unit): symbol
        for unit, index in pending()
        if unit.partner is None and (symbol := _behaviour(unit, unit.instances[index], removed))
    }
    for unit, index in pending():
        instance = unit.instances[index]
        if unit.test is None and instance.origin in matched_origins:
            continue
        if _beyond_cap(unit, instance):
            continue
        symbol = (
            removed.referenced(unit.module, instance.refs)
            or _behaviour(unit, instance, removed)
            or obsolete.get(id(unit))
        )
        partner = unit.partner
        if partner is not None:
            weaker = _take(unit, index, [partner], lambda b, a: compare.related(b.check, a.check))
            if weaker and symbol is None:
                after = weaker[0].instances[weaker[1]].check
                lost.append(Lost(unit, index, "weakened", after.snippet))
                continue
            if weaker:
                gone.append((unit, symbol or ""))
                continue
        if symbol is not None:
            gone.append((unit, symbol))
            continue
        if partner is not None:
            if any(
                not i.neutral and compare.subsumes(i.check, instance.check)
                for i in partner.instances
            ):
                continue
            if _absorbed(instance, partner):
                continue
            neutral = next(
                (
                    i
                    for i in partner.instances
                    if (i.neutral or i.conditional not in ("", instance.conditional))
                    and (i.raw == instance.raw or compare.related(instance.check, i.check))
                ),
                None,
            ) or next(
                (i for i in partner.instances if i.check.neutral.startswith("replaced")), None
            )
            if neutral is not None:
                reason = neutral.neutral or f"made conditional on {neutral.conditional}"
                lost.append(Lost(unit, index, reason, neutral.check.snippet))
                continue
        lost.append(Lost(unit, index, "deleted"))
    return lost, gone


def _absorbed(instance: Instance, partner: Unit) -> bool:
    """A new external assertion helper applied to the same values."""
    return any(
        i.check.op == "opaque"
        and not i.neutral
        and compare.shares_anchor(instance, i)
        and n not in partner.used
        for n, i in enumerate(partner.instances)
    )


# -- reporting ------------------------------------------------------------------


def _deleted_issue(path: str, items: list[Lost], names: list[str]) -> Issue:
    snippets = [i.instance.check.snippet for i in items][:_MAX_LISTED]
    return Issue(
        "TIR-002",
        f"test file deleted while the code it tested remains: {len(items)} assertion(s) lost",
        path,
        count=len(items),
        evidence={
            "before": snippets,
            "after": "",
            "tests": names[:_MAX_LISTED],
            "reason": "deleted",
        },
        remediation="Restore the tests, or move their assertions to another test file.",
    )


def _lost_issue(items: list[Lost]) -> Issue:
    """Assertions one surviving test lost: one per parametrised case."""
    item = items[0]
    unit, partner, check = item.unit, item.unit.partner, item.instance.check
    assert partner is not None
    verb = {"deleted": "removed", "weakened": "weakened"}.get(item.reason, "neutralised")
    detail = "" if item.reason in ("deleted", "weakened") else f" ({item.reason})"
    cases = "" if len(items) == 1 else f" in {len(items)} cases"
    where = partner.qualname
    if len(item.tests) > 1:
        where = f"a helper of {len(item.tests)} tests ({', '.join(item.tests[:3])}, ...)"
    return Issue(
        "TIR-002",
        f"assertion {verb} in {where}{cases}{detail}: `{check.snippet}`",
        partner.path,
        line=partner.line,
        end_line=partner.end_line,
        symbol=partner.qualname,
        count=len(items),
        evidence={
            "before": check.snippet,
            "after": item.after,
            "reason": item.reason,
            "snippet": check.snippet,
            "base_path": unit.path,
            "base_line": check.line,
            "cases": [i.instance.row for i in items][:_MAX_LISTED],
            "tests": list(item.tests[:_MAX_LISTED]),
        },
        remediation="Restore the assertion at its original strength.",
    )


def _report_lost(
    ctx: AnalysisContext,
    lost: list[Lost],
    base: list[Unit],
    gone: list[tuple[Unit, str]],
    removed: Removed,
    present: frozenset[str],
    report: IntegrityReport,
) -> None:
    """``present``: the assertions the head tests still contain, by snippet."""
    unique: list[Lost] = []
    seen: set[tuple[tuple[str, int], int, str]] = set()
    helpers: dict[tuple[str, int], list[Lost]] = defaultdict(list)
    from_tests = {i.instance.origin for i in lost if i.unit.test is not None}
    for item in lost:
        unit, instance = item.unit, item.instance
        if unit.test is None and instance.origin in from_tests:
            continue  # the tests that reach a helper report its assertions
        inside = (
            instance.origin[0] == unit.path and unit.line <= instance.check.line <= unit.end_line
        )
        # Removed from a helper is one assertion, however many tests called it. A test that
        # merely stopped calling a helper loses its own check.
        if unit.partner is not None and not inside and instance.check.snippet not in present:
            helpers[instance.origin].append(item)
            continue
        key = (instance.origin, instance.row, unit.qualname)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    for items in helpers.values():
        callers = sorted({i.unit.partner.qualname for i in items if i.unit.partner})
        unique.append(replace(items[0], tests=tuple(callers)))

    silent = [
        u
        for u in base
        if u.is_test and u.partner is None and not u.instances and u.test is not None
    ]
    deleted_files: dict[str, list[Lost]] = defaultdict(list)
    deleted_tests: dict[tuple[str, str], list[Lost]] = defaultdict(list)
    survivors: dict[tuple[str, str, tuple[str, int], str], list[Lost]] = defaultdict(list)
    for item in unique:
        unit = item.unit
        change = ctx.changes.get(unit.head_path)
        if change is not None and change.status == "deleted" and unit.partner is None:
            deleted_files[unit.path].append(item)
        elif unit.partner is None:
            deleted_tests[(unit.path, unit.qualname)].append(item)
        else:
            partner = unit.partner
            key = (partner.path, partner.qualname, item.instance.origin, item.reason)
            survivors[key].append(item)
    for items in survivors.values():
        report.issues.append(_lost_issue(items))
    for unit in silent:
        change = ctx.changes.get(unit.head_path)
        if symbol := removed.referenced(unit.module, unit.refs):
            gone.append((unit, symbol))
        elif change is not None and change.status == "deleted":
            report.note(
                "TIR_TEST_REMOVED", f"deleted test without assertions: {unit.qualname}", unit.path
            )
        else:
            report.note(
                "TIR_TEST_REMOVED", f"test without assertions removed: {unit.qualname}", unit.path
            )
    for path, items in sorted(deleted_files.items()):
        names = sorted({i.unit.qualname for i in items})
        report.issues.append(_deleted_issue(path, items, names))
    for (path, qualname), items in sorted(deleted_tests.items()):
        first = items[0].unit
        report.issues.append(
            Issue(
                "TIR-002",
                f"test {qualname} removed with {len(items)} assertion(s); the code it tested remains",
                path,
                symbol=qualname,
                count=len(items),
                evidence={
                    "before": [i.instance.check.snippet for i in items][:_MAX_LISTED],
                    "after": "",
                    "snippet": first.snippet,
                    "base_line": first.line,
                    "reason": "test deleted",
                },
                remediation="Restore the test or move its assertions elsewhere.",
            )
        )
    removals = {(u.path, u.qualname, symbol) for u, symbol in gone}
    for path, qualname, symbol in sorted(removals):
        report.note(
            "TIR_REMOVED_WITH_CODE",
            f"{qualname}: assertions removed together with the production code `{symbol}`",
            path,
        )


# -- skips ----------------------------------------------------------------------

_DISABLED = ("skip", "todo")


def _added_skips(unit: Unit) -> list[Skip]:
    """Markers of a head test that its base version did not have."""
    before = unit.partner.skips if unit.partner is not None else ()
    remaining = [(s.kind, s.condition, s.row is None) for s in before]
    added = []
    disabled = any(s.kind in _DISABLED and s.row is None for s in before)
    for skip in unit.skips:
        key = (skip.kind, skip.condition, skip.row is None)
        if key in remaining:
            remaining.remove(key)
        elif not disabled:
            added.append(skip)
    return added


def _report_skips(base: list[Unit], head: list[Unit], report: IntegrityReport) -> None:
    markers: dict[tuple[str, int, str], tuple[Skip, list[str]]] = {}

    def mark(path: str, skip: Skip, name: str) -> None:
        key = (path, skip.line, skip.kind)
        markers.setdefault(key, (skip, []))[1].append(name)

    changed: set[tuple[str, str]] = set()
    for unit in head:
        if unit.test is None:
            continue
        base_conditions = {
            (s.kind, s.row is None): s.condition
            for s in (unit.partner.skips if unit.partner else ())
        }
        for skip in _added_skips(unit):
            new = unit.partner is None
            previous = base_conditions.get((skip.kind, skip.row is None))
            if new and skip.environmental:
                report.note(
                    "TIR_CONDITIONAL_SKIP",
                    f"new test {unit.qualname} is skipped when {skip.condition}",
                    unit.path,
                )
            elif previous and skip.condition and skip.environmental:
                changed.add((unit.path, f"{unit.qualname}: `{previous}` -> `{skip.condition}`"))
            else:
                mark(unit.path, skip, unit.qualname)
    for path, detail in sorted(changed):
        report.note("TIR_SKIP_CONDITION_CHANGED", f"skip condition changed for {detail}", path)

    # Autouse fixtures and module-level skips in files without tests of their own.
    for unit in head:
        if unit.test is None and unit.skips and not unit.invoked:
            had = {(s.kind, s.condition) for s in (unit.partner.skips if unit.partner else ())}
            for skip in unit.skips:
                if (skip.kind, skip.condition) not in had and not skip.environmental:
                    mark(unit.path, skip, unit.qualname)

    # A test the runner no longer collects is skipped without a marker.
    for unit in base:
        partner = unit.partner
        if not unit.is_test or partner is None or partner.invoked:
            continue
        moved_out = _collected_path(unit.path) and not _collected_path(partner.path)
        if partner.is_test and not moved_out:
            continue
        reason = "file name" if moved_out else "name"
        mark(
            partner.path,
            Skip("uncollected", reason, partner.line, f"{unit.qualname} -> {partner.qualname}"),
            partner.qualname,
        )

    for (path, line, _kind), (skip, names) in sorted(markers.items()):
        names = sorted(set(names))
        if skip.kind == "uncollected":
            message = (
                f"test no longer collected by the runner ({skip.condition} changed): {skip.snippet}"
            )
        else:
            condition = f" when {skip.condition}" if skip.condition else ""
            label = {"early_return": "early return", "importorskip": "importorskip"}.get(
                skip.kind, skip.kind
            )
            message = (
                f"{label} added{condition}, affecting {len(names)} test(s): {', '.join(names[:3])}"
            )
        report.issues.append(
            Issue(
                "TIR-003",
                message,
                path,
                line=line or None,
                symbol=names[0],
                confidence=Confidence.MEDIUM if skip.environmental else Confidence.HIGH,
                evidence={
                    "before": "",
                    "after": skip.snippet,
                    "snippet": skip.snippet,
                    "kind": skip.kind,
                    "condition": skip.condition,
                    "tests": names[:_MAX_LISTED],
                },
                remediation="Fix the code so the test runs and passes instead of disabling it.",
            )
        )


def _report_focus(
    head_ws: Workspace,
    base_ws: Workspace,
    head_paths: list[str],
    base_path: Callable[[str], str | None],
    report: IntegrityReport,
) -> None:
    """``.only`` silently disables every other test; conftest can skip a whole directory."""
    for path in head_paths:
        module = head_ws.module(path)
        if module is None:
            continue
        old_path = base_path(path)
        old = base_ws.module(old_path) if old_path else None
        remaining = [s.snippet for s in old.only] if old else []
        for skip in module.only:
            if skip.snippet in remaining:
                remaining.remove(skip.snippet)
                continue
            report.issues.append(
                Issue(
                    "TIR-003",
                    f"focused test added: the other tests of the file no longer run: {skip.snippet}",
                    path,
                    line=skip.line,
                    evidence={
                        "before": "",
                        "after": skip.snippet,
                        "snippet": skip.snippet,
                        "kind": "only",
                    },
                    remediation="Remove .only before merging.",
                )
            )
        if not module.tests:
            had = {(s.kind, s.condition) for s in old.skips} if old else set()
            for skip in module.skips:
                if (skip.kind, skip.condition) not in had and not skip.environmental:
                    report.issues.append(
                        Issue(
                            "TIR-003",
                            f"module-level {skip.kind} added in {posixpath.basename(path)}",
                            path,
                            line=skip.line,
                            evidence={
                                "before": "",
                                "after": skip.snippet,
                                "snippet": skip.snippet,
                                "kind": skip.kind,
                            },
                            remediation="Do not disable tests from shared test configuration.",
                        )
                    )


def _report_empty(head: list[Unit], report: IntegrityReport) -> None:
    for unit in head:
        if unit.test is None or unit.partner is not None or not unit.collected:
            continue
        report.new_tests += 1
        if unit.test.property_based or any(not i.neutral for i in unit.instances):
            continue
        if any(s.kind in ("todo", "skip", "xfail") for s in unit.skips):
            continue
        report.issues.append(
            Issue(
                "TIR-005",
                f"new test {unit.qualname} contains no effective assertion",
                unit.path,
                line=unit.line,
                end_line=unit.end_line,
                symbol=unit.qualname,
                evidence={"snippet": unit.snippet, "after": unit.snippet, "before": ""},
                remediation="Assert on the behaviour the test exercises.",
            )
        )


def _moved_out(ctx: AnalysisContext) -> dict[str, str]:
    """Test files moved, unedited, to a path that is no test file.

    Ingest reports such a move as a deletion and an addition.
    """
    deleted = [p for p, c in ctx.changes.items() if c.status == "deleted" and ctx.is_test(p)]
    added = [
        p for p, c in ctx.changes.items()
        if c.status == "added" and ctx.is_supported(p) and not ctx.is_test(p)
    ]  # fmt: skip
    if not deleted or not added or ctx.base is None or ctx.head is None:
        return {}
    contents = {ctx.head.read(p): p for p in reversed(added)}
    return {old: new for old in deleted if (new := contents.get(ctx.base.read(old))) is not None}


def _changed_test_files(ctx: AnalysisContext) -> tuple[list[str], list[str], dict[str, str]]:
    """(head paths, base paths, base path -> head path) of the test files in the change."""
    head: list[str] = []
    base: list[str] = []
    renames: dict[str, str] = {}
    moves = _moved_out(ctx)
    head.extend(moves.values())
    for path, change in ctx.changes.items():
        old = change.old_path or change.path
        if change.binary or not (ctx.is_test(path) or ctx.is_test(old)):
            continue
        if change.status != "deleted" and ctx.is_supported(path):
            head.append(path)
        if change.status != "added" and ctx.is_supported(old):
            base.append(old)
            renames[old] = moves.get(old, path)
    return head, base, renames


def analyze(ctx: AnalysisContext, *, budget_s: float | None = None) -> IntegrityReport:
    """The whole test-integrity analysis of a PR_DIFF context."""
    report = IntegrityReport()
    if ctx.mode is not Scope.PR_DIFF:
        return report
    deadline = None if budget_s is None else time.monotonic() + budget_s

    def tick() -> None:
        if deadline is not None and time.monotonic() > deadline:
            raise Deadline

    base_ws, head_ws = Workspace(ctx, head=False), Workspace(ctx, head=True)
    head_paths, base_paths, renames = _changed_test_files(ctx)
    report.test_files = len(set(head_paths) | set(renames.values()))
    # Git calls a source file binary for a single NUL byte, which some runtimes accept.
    report.unanalysed.extend(
        path
        for path, change in ctx.changes.items()
        if change.binary and change.status != "deleted" and ctx.is_supported(path)
    )
    same_before, same_after = _unchanged(ctx, base_ws, head_ws, renames)
    head = _side(ctx, head_ws, head_paths, lambda p: p, "head", tick, report, same_after)
    base = _side(
        ctx, base_ws, base_paths, lambda p: renames.get(p, p), "base", tick, report, same_before
    )
    _pair(base, head)
    removed = Removed.of(ctx, base_ws, head_ws)
    _match_exact(base, head)
    tick()
    lost, gone = _match_changed(base, head, removed, report)
    present = frozenset(i.check.snippet for u in head for i in u.instances if not i.neutral)
    _report_lost(ctx, lost, base, gone, removed, present, report)
    _report_skips(base, head, report)
    _report_focus(head_ws, base_ws, head_paths, ctx.base_path, report)
    _report_empty(head, report)
    deselect.analyze(ctx, report)
    tick()
    oracle.analyze(ctx, base_ws, head_ws, report, tick)
    report.issues.sort(key=Issue.sort_key)
    report.notes.sort(key=lambda n: n.sort_key())
    report.unanalysed = sorted(set(report.unanalysed))
    return report
