"""Which lost assertions leave behaviour unprotected (TIR-002), and which were rewritten.

An assertion without a counterpart is not a finding by itself: people rewrite tests all
the time. It is one when nothing in the head tests makes an equally strong statement
about the same code in its place.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import cached_property

from caliper.ingest.context import AnalysisContext
from caliper.integrity import compare
from caliper.integrity.budget import Budget
from caliper.integrity.expand import Expander, Instance
from caliper.integrity.expr import Expr
from caliper.integrity.matching import Lost
from caliper.integrity.model import IntegrityReport, Issue
from caliper.integrity.removed import Removed
from caliper.integrity.units import Side, Unit

_MAX_LISTED = 8
# From here on an assertion pins down a value; below it, only that there is one.
STRONG = 50
_EXACT = 80  # an equality, or as good as one
_MAX_SEARCHED_FILES = 12
_MAX_SEARCHED_INSTANCES = 100  # per test
# Shorter strings and single digits turn up everywhere.
_MIN_TEXT = 4
_MIN_QUOTE = 12
_HEADER = re.compile(r"[a-z]+(-[a-z]+)+|etag|location|allow|vary|link")


def is_strong(instance: Instance) -> bool:
    return instance.check.strength >= STRONG and not instance.neutral


def _effective(instance: Instance) -> bool:
    return is_strong(instance) and not instance.conditional


def _has_call(instance: Instance) -> bool:
    return any(n.kind == "call" for n in instance.check.subject.walk())


@dataclass
class HeadTests:
    """What the head tests still assert, unchanged tests included."""

    ctx: AnalysisContext
    side: Side
    custom: tuple
    budget: Budget
    _signatures: set[tuple[str, ...]] = field(default_factory=set)
    _subjects: set[str] = field(default_factory=set)
    _searched: set[str] = field(default_factory=set)
    _asked: set[frozenset[str]] = field(default_factory=set)
    _loaded: bool = False

    @cached_property
    def _others(self) -> list[str]:
        return [p for p in self.ctx.all_source_files() if self.ctx.is_test(p)]

    def _load(self) -> None:
        self._loaded = True
        for unit in self.side.units:
            if unit.test is not None and unit.collected and not unit.skips:
                self._add(unit.instances)
        for module in self.side.modules:
            left_out = self.side.unchanged.get(module.path, frozenset())
            left_out |= self.side.alike.get(module.path, frozenset())
            self._expand(module.path, left_out)

    def _add(self, instances: Iterable[Instance]) -> None:
        for instance in instances:
            if instance.neutral or instance.conditional or not _has_call(instance):
                continue
            self._signatures.add(instance.signature)
            if is_strong(instance) and instance.check.op != "opaque":
                self._subjects.add(instance.check.subject.render())

    def _expand(self, path: str, only: frozenset[str] | None = None) -> None:
        self._searched.add(path)
        module = self.side.workspace.module(path)
        if module is None:
            return
        expander = Expander(
            self.side.workspace, module, self.custom, self.budget, _MAX_SEARCHED_INSTANCES
        )
        for test in module.tests:
            if test.collected and not test.skips and (only is None or test.qualname in only):
                self._add(expander.test(test))

    def _makes(self, instance: Instance) -> bool:
        """The same assertion, or for a mere truth test a stronger one of the same value."""
        if instance.signature in self._signatures:
            return True
        return instance.check.op in ("truthy", "not_none") and (
            instance.check.subject.render() in self._subjects
        )

    def asserts(self, item: Lost) -> bool:
        """Whether some test that runs still makes this assertion."""
        instance = item.instance
        if not _has_call(instance):
            return False
        if not self._loaded:
            self._load()
        if self._makes(instance):
            return True
        # Names the test itself mentions: a fixture's body is in some other file.
        words = item.unit.words() & compare.subject_names(instance)
        if not words or words in self._asked:
            return False
        self._asked.add(words)
        needles = [n.encode() for n in sorted(words)]
        found = 0
        for path in self._others:
            if path in self._searched:
                continue
            source = self.side.workspace.read(path) or b""
            if not all(n in source for n in needles):
                continue
            found += 1
            if found > _MAX_SEARCHED_FILES:
                break
            self._expand(path)
        return self._makes(instance)


def unprotected(
    lost: list[Lost], head: list[Unit], tests: HeadTests, report: IntegrityReport, budget: Budget
) -> list[Lost]:
    """The losses nothing makes up for; the others become notes."""
    new_tests = [u for u in head if u.partner is None and u.is_test]
    changed = [
        i
        for u in head
        if u.is_test
        for n, i in enumerate(u.instances)
        if n not in u.kept and _effective(i)
    ]
    kept: list[Lost] = []
    rewritten: set[tuple[str, str]] = set()

    def excuse(item: Lost) -> None:
        unit = item.unit.partner or item.unit
        rewritten.add((unit.path, unit.qualname))

    for item in lost:
        minor = item.reason == "deleted" and not is_strong(item.instance)
        if (
            tests.asserts(item)
            or _replaced(item, new_tests, budget)
            or any(_quotes(item.instance, i) for i in changed)
            or (minor and _still_strong(item.unit))
        ):
            excuse(item)
        else:
            kept.append(item)
    open_ = {id(i.unit) for i in kept if not _bare(i.instance)}
    for item in kept[:]:
        # ``exit_code == 1`` next to a message that ``pytest.raises(match=...)`` now checks.
        if id(item.unit) not in open_ and _expects_failure(item.unit.partner):
            kept.remove(item)
            excuse(item)
    for path, qualname in sorted(rewritten):
        report.note(
            "TIR_ASSERTIONS_REWRITTEN",
            f"{qualname}: assertions were replaced by equivalent ones",
            path,
        )
    return kept


def _bare(instance: Instance) -> bool:
    """An assertion whose expected value says nothing by itself: 0, 1, True."""
    expected = instance.check.expected
    return expected is None or expected.is_trivial()


def _expects_failure(unit: Unit | None) -> bool:
    """Whether a rewritten test now states the failure itself, with its message."""
    return unit is not None and any(
        i.check.op in ("raises", "warns") and i.check.extra and n not in unit.kept
        for n, i in enumerate(unit.instances)
        if _effective(i)
    )


def _still_strong(unit: Unit) -> bool:
    return unit.partner is not None and any(_effective(i) for i in unit.partner.instances)


def _literals(node: Expr | None) -> Iterable[str]:
    for part in node.walk() if node is not None else ():
        if len(part.value) >= {"str": _MIN_TEXT, "num": 2}.get(part.kind, 1 << 30):
            yield part.value


def _texts(instance: Instance) -> set[str]:
    """Distinctive literals an assertion mentions."""
    check = instance.check
    found = {*_literals(check.subject), *_literals(check.expected)}
    if len(check.extra) >= _MIN_TEXT:
        found.add(check.extra)
    return found


def _overlap(one: set[str], two: set[str]) -> bool:
    return any(a in b or b in a for a in one for b in two)


def _quotes(before: Instance, after: Instance) -> bool:
    """Another test expects a value that contains the lost one, which is long enough to tell."""
    expected = before.check.expected
    texts = list(_literals(expected))
    return any(len(t) >= _MIN_QUOTE for t in texts) and _covers(before, after)


def _same_header(before: Instance, after: Instance) -> bool:
    """Both are about one response header, however the test gets at it."""

    def headers(node: Expr | None) -> set[str]:
        texts = {t.lower() for t in _literals(node)}
        return {t for t in texts if _HEADER.fullmatch(t)}

    if not compare.on_response(before.check) or after.check.op not in ("status", "opaque"):
        return False
    source = after.check.expected if after.check.op == "status" else after.check.subject
    return bool(headers(before.check.subject) & headers(source))


def _same_statement(before: Instance, after: Instance) -> bool:
    return compare.same_subject(before, after) or _quotes(before, after)


def _covers(before: Instance, after: Instance) -> bool:
    """The lost expectation is a part of a larger one: a merged object, a longer pattern."""
    old, new = before.check, after.check
    if old.expected is None or old.negated or new.negated:
        return False
    if new.op in ("eq", "strict_eq", "property_eq") and new.expected is not None:
        wanted = old.expected.render()
        path, whole = old.subject.render(), new.subject.render()
        for pair in new.expected.args if new.expected.kind == "dict" else ():
            if pair.kind != "pair" or pair.args[1].render() != wanted:
                continue
            key = pair.args[0].value
            if path in (f"{whole}.{key}", f"{whole}[{key!r}]"):
                return True
    if not old.expected.is_literal() and new.op != "status":
        return False
    wanted_texts = set(_literals(old.expected))
    if new.op == "contains" and new.expected is not None and not new.expected.is_literal():
        return False  # one of several accepted values
    texts = {*_literals(new.expected), new.extra}
    if new.op == "status" and old.expected.kind == "bool":
        wanted_texts = {old.expected.value.lower()}  # the handler now sends the value back
    elif new.op == "opaque" and new.expected is None:
        texts |= set(_literals(new.subject))
    if not wanted_texts or new.op == "ne":
        return False
    return all(any(w in t for t in texts) for w in wanted_texts)


def _rewritten(unit: Unit) -> bool:
    """A test rewritten as a whole: nothing kept, but the same data is still asserted on.

    Half as many assertions are enough: a public function often needs fewer than the
    private helpers it calls.
    """
    partner = unit.partner
    if partner is None:
        return False
    before = [i for i in unit.instances if is_strong(i)]
    fresh = [i for n, i in enumerate(partner.instances) if _effective(i) and n not in partner.kept]
    if any(is_strong(partner.instances[n]) for n in partner.kept):
        return False
    for level in (STRONG, _EXACT):
        if 2 * sum(i.check.strength >= level for i in fresh) < sum(
            i.check.strength >= level for i in before
        ):
            return False
    return _overlap({t for i in before for t in _texts(i)}, {t for i in fresh for t in _texts(i)})


def _failure_tested(item: Lost) -> bool:
    """``fail("not reached")`` gave way to an assertion on what was reached."""
    partner = item.unit.partner
    return (
        item.instance.check.op == "fail"
        and partner is not None
        and any(_effective(i) and n not in partner.kept for n, i in enumerate(partner.instances))
    )


def _replaced(item: Lost, new_tests: list[Unit], budget: Budget) -> bool:
    """An unused, equally strong new assertion about the same code takes the lost one's place."""
    before = item.instance
    partner = item.unit.partner
    if (
        partner is not None
        and item.reason == "deleted"
        and (
            any(
                _effective(i)
                and n not in partner.kept
                and (_covers(before, i) or _same_header(before, i))
                for n, i in enumerate(partner.instances)
            )
            or _rewritten(item.unit)
            or _failure_tested(item)
        )
    ):
        return True
    pools = [([partner], compare.same_topic)] if partner is not None else []
    pools.append((new_tests, _same_statement))
    for pool, accept in pools:
        for unit in pool:
            for index in unit.free():
                budget.spend()
                after = unit.instances[index]
                if not _effective(after) or after.check.strength < min(
                    before.check.strength, _EXACT
                ):
                    continue
                if accept(before, after):
                    unit.used.add(index)
                    return True
    return False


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


def report_lost(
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
