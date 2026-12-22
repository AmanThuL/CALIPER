"""SDD worked examples and property tests for every formula."""

from __future__ import annotations

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.core import scoring as s

counts = st.integers(min_value=0, max_value=10_000)
loc = st.integers(min_value=0, max_value=1_000_000)
kloc = st.floats(min_value=0.0, max_value=1000.0)
cocs = st.lists(st.integers(min_value=0, max_value=200), max_size=40)
score = st.floats(min_value=0.0, max_value=5.0)


def bounded(value: float) -> bool:
    return 0.0 <= value <= 5.0 and not math.isnan(value)


# -- worked examples ---------------------------------------------------------


def test_coc_worked_example() -> None:
    values = [27, 21] + [3] * 18
    assert s.coc_risk(values, 800) == pytest.approx(0.57)
    assert round(s.score_coc(values, 800), 3) == 3.869


def test_coc_sdd_monotonic_pair() -> None:
    assert round(s.score_coc([30, 16], 200), 3) == 3.305
    assert round(s.score_coc([30, 29], 200), 3) == 2.940


def test_coc_dilution_ceiling() -> None:
    assert round(s.score_coc([30] + [0] * 68, 900), 3) == 3.704
    ceiling = 5.0 * math.exp(-0.45 * 0.60)
    assert round(ceiling, 3) == 3.817
    assert s.score_coc([30] + [0] * 68, 10**12) <= ceiling + 1e-12


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (s.score_sc(100, 1000), 3.0),
        (s.score_sc(0, 1000, semantic_clone_lines=80), 3.0),
        (s.score_sc(500, 1000), 0.0),
        (s.score_mcd(0), 5.0),
        (s.score_mcd(1), 5.0 * math.exp(-0.65)),
        (s.score_dep([30, 0]), 5.0 * math.exp(-0.5 * (0.5 + 7.5 * 0.5))),
        (s.score_dep([]), 5.0),
        (s.score_gm(200, 1000), 2.5),
        (s.score_aei(1, 1, 2), 5.0 * math.exp(-0.35 * 6.0)),
        (s.score_ssd(1, 2, 0.0), 5.0 * math.exp(-0.15 * 30.0)),
        (s.score_ssd(1, 2, 3.0), 5.0 * math.exp(-0.15)),
        (s.score_gcr(10, 1000), 4.75),
        (s.score_chr(3, 100), 5.0),
        (s.score_chr(13, 100), 3.0),
        (s.score_phr(0, 0), 5.0),
        (s.score_phr(0, 1), 2.5),
        (s.score_phr(0, 3), 0.0),
        (s.score_phr(1, 0), 0.0),
        (s.score_svd(1, 0, 0, 1.0), 5.0 * math.exp(-2.55)),
        (s.score_svd(0, 0, 1, 0.0), 5.0 * math.exp(-0.85 * 4.0)),
        (s.score_tir(0, 1, 1, 1), 2.0),
        (s.score_tir(2, 0, 0, 0), 0.0),
    ],
)
def test_formula_values(value: float, expected: float) -> None:
    assert value == pytest.approx(expected)


# -- CoC ---------------------------------------------------------------------


@given(cocs, loc)
def test_coc_bounds(values: list[int], total: int) -> None:
    assert bounded(s.score_coc(values, total))


@given(cocs.filter(bool), loc, st.data())
def test_coc_non_increasing_in_every_function(
    values: list[int], total: int, data: st.DataObject
) -> None:
    index = data.draw(st.integers(0, len(values) - 1))
    worse = list(values)
    worse[index] += data.draw(st.integers(1, 50))
    assert s.score_coc(worse, total) <= s.score_coc(values, total)


@given(st.integers(16, 200), st.integers(0, 500), loc)
def test_coc_trivial_functions_cannot_dilute_past_the_worst_tail(
    worst: int, trivial: int, extra_loc: int
) -> None:
    ceiling = 5.0 * math.exp(-0.45 * 0.60 * ((worst - 15) / 15.0))
    assert s.score_coc([worst] + [0] * trivial, 100 + extra_loc) <= ceiling + 1e-12


# -- monotonicity and bounds of the counting formulas ------------------------


@given(counts, counts, loc, st.integers(1, 100))
def test_sc_monotonic(t12: int, t34: int, total: int, more: int) -> None:
    base = s.score_sc(t12, total, t34)
    assert bounded(base)
    assert s.score_sc(t12 + more, total, t34) <= base
    assert s.score_sc(t12, total, t34 + more) <= base


@given(counts, st.integers(1, 100))
def test_mcd_monotonic(n: int, more: int) -> None:
    assert bounded(s.score_mcd(n))
    assert s.score_mcd(n + more) <= s.score_mcd(n)


@given(st.lists(st.integers(0, 200), min_size=1, max_size=30), st.data())
def test_dep_monotonic(fan_outs: list[int], data: st.DataObject) -> None:
    index = data.draw(st.integers(0, len(fan_outs) - 1))
    worse = list(fan_outs)
    worse[index] += data.draw(st.integers(1, 50))
    assert bounded(s.score_dep(fan_outs))
    assert s.score_dep(worse) <= s.score_dep(fan_outs)


@given(st.integers(16, 200), st.integers(0, 500))
def test_dep_worst_module_cannot_be_diluted(worst: int, trivial: int) -> None:
    ceiling = 5.0 * math.exp(-0.5 * 0.5 * ((worst - 15) / 15.0))
    assert s.score_dep([worst] + [0] * trivial) <= ceiling + 1e-12


@given(counts, loc, st.integers(1, 100))
def test_ratio_scores_monotonic(n: int, total: int, more: int) -> None:
    for formula in (s.score_gm, s.score_gcr, s.score_chr):
        assert bounded(formula(n, total))
        assert formula(n + more, total) <= formula(n, total)


@given(counts, counts, counts, st.integers(1, 100))
def test_aei_monotonic(layers: int, cycles: int, unscoped: int, more: int) -> None:
    base = s.score_aei(layers, cycles, unscoped)
    assert bounded(base)
    assert s.score_aei(layers + more, cycles, unscoped) <= base
    assert s.score_aei(layers, cycles + more, unscoped) <= base
    assert s.score_aei(layers, cycles, unscoped + more) <= base


@given(counts, counts, kloc, st.integers(1, 100))
def test_ssd_monotonic(major: int, minor: int, size: float, more: int) -> None:
    base = s.score_ssd(major, minor, size)
    assert bounded(base)
    assert s.score_ssd(major + more, minor, size) <= base
    assert s.score_ssd(major, minor + more, size) <= base


@given(counts, counts)
def test_phr(packages: int, apis: int) -> None:
    base = s.score_phr(packages, apis)
    assert bounded(base)
    assert s.score_phr(packages + 1, apis) == 0.0
    assert s.score_phr(packages, apis + 1) <= base


@given(counts, counts, counts, kloc, st.integers(1, 100))
def test_svd_monotonic(crit: int, high: int, medium: int, size: float, more: int) -> None:
    base = s.score_svd(crit, high, medium, size)
    assert bounded(base)
    assert s.score_svd(crit + more, high, medium, size) <= base
    assert s.score_svd(crit, high + more, medium, size) <= base
    assert s.score_svd(crit, high, medium + more, size) <= base


@given(counts, counts, counts, counts, st.integers(0, 3), st.integers(1, 100))
def test_tir_monotonic(a: int, b: int, c: int, d: int, which: int, more: int) -> None:
    values = [a, b, c, d]
    worse = list(values)
    worse[which] += more
    assert bounded(s.score_tir(*values))
    assert s.score_tir(*worse) <= s.score_tir(*values)


# -- aggregation -------------------------------------------------------------


@given(st.lists(score, min_size=1, max_size=12))
def test_harmonic_mean_bounds(values: list[float]) -> None:
    mean = s.harmonic_mean(values)
    assert mean is not None
    assert min(values) <= mean <= max(values)


@given(st.lists(score, max_size=10))
def test_harmonic_mean_zero_is_not_compensated(values: list[float]) -> None:
    assert s.harmonic_mean([0.0, *values]) == 0.0


def test_harmonic_mean_values() -> None:
    assert s.harmonic_mean([]) is None
    assert s.harmonic_mean([5.0, 1.0]) == pytest.approx(2 / 1.2)


@given(st.tuples(*[st.one_of(st.none(), score)] * 4))
def test_composite_bounds(pillars: tuple[float | None, ...]) -> None:
    p1, p2, p3, p4 = pillars
    index = s.composite_index(p1, p2, p3, p4)
    present = [p for p in pillars if p is not None]
    if not present:
        assert index is None
    else:
        assert index is not None
        assert min(present) - 1e-9 <= index <= max(present) + 1e-9


def test_composite_weights() -> None:
    assert s.composite_index(5, 4, 3, 2) == pytest.approx(1.5 + 1.0 + 0.75 + 0.4)
    assert s.composite_index(4, None, None, 2) == pytest.approx((1.2 + 0.4) / 0.5)


@pytest.mark.parametrize(
    "call",
    [
        lambda: s.score_coc([-1], 10),
        lambda: s.score_sc(-1, 10),
        lambda: s.score_mcd(-1),
        lambda: s.score_svd(0, 0, 0, float("nan")),
        lambda: s.score_tir(0, -1, 0, 0),
        lambda: s.harmonic_mean([5.1]),
    ],
)
def test_invalid_input_is_rejected(call) -> None:
    with pytest.raises(ValueError):
        call()
