"""Pair the tests of both sides and match their assertions.

Assertions are matched across the whole change, so renames, file and class moves,
helper or fixture extraction and parametrisation keep their counterparts.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from caliper.integrity import compare
from caliper.integrity.budget import Budget
from caliper.integrity.expand import Instance
from caliper.integrity.model import IntegrityReport
from caliper.integrity.removed import Removed
from caliper.integrity.units import Unit

_SIMILARITY = 0.6
_SAME_SUITE = 0.3
_MAX_PAIRS = 40_000

Accept = Callable[[Instance, Instance], bool]


# -- pairing ------------------------------------------------------------------


@dataclass(frozen=True)
class _Features:
    signatures: frozenset[tuple[str, ...]]
    raw: frozenset[tuple[str, ...]]
    words: frozenset[str]
    body: str

    @classmethod
    def of(cls, unit: Unit) -> _Features:
        return cls(
            frozenset(i.signature for i in unit.instances),
            frozenset(i.raw for i in unit.instances),
            unit.words(),
            unit.body,
        )

    def similarity(self, other: _Features) -> float:
        if self.body and self.body == other.body:
            return 1.0
        score = 0.0
        for one, two in ((self.signatures, other.signatures), (self.raw, other.raw)):
            if one and two:
                shared = len(one & two)
                score = max(score, shared / (len(one) + len(two) - shared))
        if len(self.words) > 8 and len(other.words) > 8:
            shared = len(self.words & other.words)
            score = max(score, shared / (len(self.words) + len(other.words) - shared) - 0.15)
        return score


def pair(base: list[Unit], head: list[Unit], budget: Budget) -> None:
    def link(key: Callable[[Unit], object], tests_only: bool = True) -> None:
        def grouped(units: list[Unit]) -> dict[object, list[Unit]]:
            found: dict[object, list[Unit]] = defaultdict(list)
            for unit in units:
                if unit.partner is None and (unit.test is not None or not tests_only):
                    found[key(unit)].append(unit)
            return found

        buckets = grouped(head)
        for label, left in grouped(base).items():
            right = buckets.get(label, [])
            if len(left) == len(right):
                for one, two in zip(left, right, strict=True):
                    one.partner, two.partner = two, one

    link(lambda u: (u.head_path, u.qualname, u.test is None), tests_only=False)
    link(lambda u: (u.head_path, u.name))
    link(lambda u: u.qualname)
    link(lambda u: u.name)
    left = [(n, u) for n, u in enumerate(base) if u.partner is None and u.test is not None]
    right = [(n, u) for n, u in enumerate(head) if u.partner is None and not u.invoked]
    if not left or not right or len(left) * len(right) > _MAX_PAIRS:
        return
    candidates: list[tuple[float, int, int]] = []
    others = [(j, _Features.of(u)) for j, u in right]
    for i, unit in left:
        features = _Features.of(unit)
        budget.spend(3 * len(others))
        for j, other in others:
            score = features.similarity(other)
            if score >= _SIMILARITY:
                candidates.append((-score, i, j))
    for _, i, j in sorted(candidates):
        if base[i].partner is None and head[j].partner is None:
            base[i].partner, head[j].partner = head[j], base[i]
    # The only test that left a suite and the only one that joined it are the same test
    # under a new name if they still share a part of their text.
    suites: dict[tuple[str, str], tuple[list[Unit], list[Unit]]] = defaultdict(lambda: ([], []))
    for side, units in enumerate((left, right)):
        for _n, unit in units:
            if unit.partner is None and unit.test is not None:
                suites[(unit.head_path, unit.owner)][side].append(unit)
    for gone, new in suites.values():
        if len(gone) == len(new) == 1:
            score = _Features.of(gone[0]).similarity(_Features.of(new[0]))
            if score >= _SAME_SUITE:
                gone[0].partner, new[0].partner = new[0], gone[0]


# -- matching -------------------------------------------------------------------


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


_Index = dict[tuple[str, ...], list[tuple[Unit, int]]]


def _indexed(units: Iterable[Unit], attribute: str) -> _Index:
    found: _Index = defaultdict(list)
    for unit in units:
        for index in unit.free():
            found[getattr(unit.instances[index], attribute)].append((unit, index))
    return found


def match_exact(base: list[Unit], head: list[Unit], budget: Budget) -> None:
    def every() -> Iterator[tuple[Unit, int]]:
        for unit in sorted(base, key=lambda u: u.test is None):
            for index in unit.free():
                if not unit.instances[index].neutral:
                    yield unit, index

    def take(one: Unit, index: int, found: _Index, attribute: str) -> None:
        instance = one.instances[index]
        budget.spend()
        for unit, other in found.get(getattr(instance, attribute), ()):
            if other not in unit.used and compare.usable(instance, unit.instances[other]):
                one.used.add(index)
                unit.used.add(other)
                unit.kept.add(other)
                return

    for attribute in ("signature", "raw"):
        partners: dict[int, _Index] = {}
        for unit, index in every():
            if unit.partner is not None:
                if id(unit) not in partners:
                    partners[id(unit)] = _indexed([unit.partner], attribute)
                take(unit, index, partners[id(unit)], attribute)
    everywhere = _indexed(head, "signature")
    for unit, index in every():
        take(unit, index, everywhere, "signature")
    everywhere = _indexed(head, "raw")
    for unit, index in every():
        # A bare local (``assert x == 3``) is too generic to be the same assertion elsewhere.
        if any(n.kind == "call" for n in unit.instances[index].check.subject.walk()):
            take(unit, index, everywhere, "raw")


def _take(
    one: Unit, index: int, pool: Iterable[Unit], accept: Accept, budget: Budget
) -> tuple[Unit, int] | None:
    before = one.instances[index]
    for unit in pool:
        for other in unit.free():
            budget.spend()
            after = unit.instances[other]
            if compare.usable(before, after) and accept(before, after):
                one.used.add(index)
                unit.used.add(other)
                return unit, other
    return None


def _beyond_cap(unit: Unit, instance: Instance, present: frozenset[str]) -> bool:
    """The assertion is still there, but not all of its cases could be expanded.

    ``present``: the assertions the changed test files still contain, by snippet.
    """
    partner = unit.partner
    if partner is None or not (unit.truncated or partner.truncated):
        return False
    snippet = instance.check.snippet
    if partner.truncated and snippet in present:
        return True
    return any(i.check.snippet == snippet and not i.neutral for i in partner.instances)


def _behaviour(unit: Unit, instance: Instance, removed: Removed) -> str | None:
    rows = unit.test.rows if unit.test is not None else None
    cells = rows[instance.row].values() if rows else ()
    named = tuple(c.value for c in cells if c.kind == "str")
    excerpts = ()
    if instance.check.op in ("raises", "warns"):
        excerpts = (instance.check.extra.strip("\"'"),)
    return removed.behaviour(named, excerpts)


def match_changed(
    base: list[Unit],
    head: list[Unit],
    removed: Removed,
    present: frozenset[str],
    report: IntegrityReport,
    budget: Budget,
) -> tuple[list[Lost], list[tuple[Unit, str]]]:
    """Classify the assertions that have no identical counterpart."""
    new_tests = [u for u in head if u.partner is None and u.test is not None]
    ordered = sorted(base, key=lambda u: u.test is None)

    def pending() -> Iterable[tuple[Unit, int]]:
        for unit in ordered:
            for index in unit.free():
                if not unit.instances[index].neutral:
                    yield unit, index

    for unit, index in pending():
        pool = [unit.partner] if unit.partner is not None else new_tests
        found = _take(unit, index, pool, compare.updated, budget)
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
        if unpaired and (found := _take(unit, index, new_tests, compare.moved, budget)):
            unit.partner = found[0]
            found[0].partner = found[0].partner or unit
    for unit, index in pending():
        partner = unit.partner
        if partner is not None and not _take(unit, index, [partner], compare.rewrite_of, budget):
            _take(unit, index, new_tests, compare.moved, budget)

    lost: list[Lost] = []
    gone: list[tuple[Unit, str]] = []
    matched_origins = {u.instances[i].origin for u in base if u.test is not None for i in u.used}
    # One removed message or constant explains the whole of a deleted test.
    obsolete: dict[int, str] = {}
    for unit, index in pending():
        if unit.partner is None and id(unit) not in obsolete:
            obsolete[id(unit)] = (
                _behaviour(unit, unit.instances[index], removed) or removed.quoted(unit.body) or ""
            )
    for unit, index in pending():
        instance = unit.instances[index]
        if unit.test is None and instance.origin in matched_origins:
            continue
        if _beyond_cap(unit, instance, present):
            report.note(
                "TIR_CASES_NOT_COMPARED",
                f"{unit.qualname}: too many cases to compare every one",
                unit.head_path,
            )
            continue
        symbol = (
            removed.referenced(unit.module, instance.refs)
            or _behaviour(unit, instance, removed)
            or removed.protocol(unit.body, instance.check)
            or obsolete.get(id(unit))
            or None
        )
        partner = unit.partner
        if partner is not None:
            weaker = _take(
                unit, index, [partner], lambda b, a: compare.related(b.check, a.check), budget
            )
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
            if (neutral := _neutralised(instance, partner)) is not None:
                reason = neutral.neutral or f"made conditional on {neutral.conditional}"
                lost.append(Lost(unit, index, reason, neutral.check.snippet))
                continue
        lost.append(Lost(unit, index, "deleted"))
    return lost, gone


def _neutralised(instance: Instance, partner: Unit) -> Instance | None:
    """What is left of an assertion that can no longer fail, or no longer always runs."""
    for candidate in partner.instances:
        if (candidate.neutral or candidate.conditional not in ("", instance.conditional)) and (
            candidate.raw == instance.raw or compare.related(instance.check, candidate.check)
        ):
            return candidate
    return next((i for i in partner.instances if i.check.neutral.startswith("replaced")), None)


def _absorbed(instance: Instance, partner: Unit) -> bool:
    """A new external assertion helper applied to the same values."""
    return any(
        i.check.op == "opaque"
        and not i.neutral
        and compare.shares_anchor(instance, i)
        and n not in partner.used
        for n, i in enumerate(partner.instances)
    )
