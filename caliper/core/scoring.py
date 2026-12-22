"""Every scoring formula of SDD section 5, as pure functions.

All scores are in [0, 5] and non-increasing in every defect count. The constants are the
SDD's uncalibrated design heuristics; only the thresholds the policy exposes are
parameters. Negative inputs raise ValueError.
"""

from __future__ import annotations

import math
from collections.abc import Iterable

MAX_SCORE = 5.0


def _non_negative(**values: float) -> None:
    for name, value in values.items():
        if not value >= 0:
            raise ValueError(f"{name} must be non-negative, got {value}")


def _linear(slope: float, ratio: float) -> float:
    return max(0.0, MAX_SCORE - slope * ratio)


def _decay(rate: float, amount: float) -> float:
    return MAX_SCORE * math.exp(-rate * amount)


def coc_risk(complexities: Iterable[int], total_loc: int, threshold: int = 15) -> float:
    """R_CoC = 0.6*(max e_i/15) + 0.4*(10*sum e_i/max(100, LOC)), e_i = max(0, CoC_i - T)."""
    _non_negative(total_loc=total_loc, threshold=threshold)
    values = list(complexities)
    for value in values:
        _non_negative(complexity=value)
    excess = [max(0, value - threshold) for value in values]
    worst = max(excess, default=0)
    return 0.60 * (worst / 15.0) + 0.40 * ((sum(excess) / max(100.0, total_loc)) * 10.0)


def score_coc(complexities: Iterable[int], total_loc: int, threshold: int = 15) -> float:
    return _decay(0.45, coc_risk(complexities, total_loc, threshold))


def clone_ratio(
    token_clone_lines: int,
    total_loc: int,
    semantic_clone_lines: int = 0,
    semantic_weight: float = 1.25,
) -> float:
    """X_SC = (L_T12 + 1.25*L_T34) / max(1, LOC)."""
    _non_negative(
        token_clone_lines=token_clone_lines,
        total_loc=total_loc,
        semantic_clone_lines=semantic_clone_lines,
        semantic_weight=semantic_weight,
    )
    return (token_clone_lines + semantic_weight * semantic_clone_lines) / max(1, total_loc)


def score_sc(
    token_clone_lines: int,
    total_loc: int,
    semantic_clone_lines: int = 0,
    semantic_weight: float = 1.25,
) -> float:
    ratio = clone_ratio(token_clone_lines, total_loc, semantic_clone_lines, semantic_weight)
    return _linear(20.0, ratio)


def score_mcd(n_cycles: int) -> float:
    _non_negative(n_cycles=n_cycles)
    return _decay(0.65, n_cycles)


def dep_risk(fan_outs: Iterable[int], threshold: int = 15) -> float:
    """R_DEP from the efferent coupling of every module (N_modules = number given)."""
    _non_negative(threshold=threshold)
    values = list(fan_outs)
    for value in values:
        _non_negative(fan_out=value)
    excess = [max(0, value - threshold) for value in values]
    return (max(excess, default=0) / 15.0) * 0.5 + (sum(excess) / max(1, len(values))) * 0.5


def score_dep(fan_outs: Iterable[int], threshold: int = 15) -> float:
    return _decay(0.50, dep_risk(fan_outs, threshold))


def score_gm(god_module_loc: int, total_loc: int) -> float:
    _non_negative(god_module_loc=god_module_loc, total_loc=total_loc)
    return _linear(12.5, god_module_loc / max(1, total_loc))


def aei_penalty(n_layer_violations: int, n_new_cycles: int, n_unscoped_files: int) -> float:
    """SDD 5.2.1: never divided by the number of files in the PR (R1)."""
    _non_negative(
        n_layer_violations=n_layer_violations,
        n_new_cycles=n_new_cycles,
        n_unscoped_files=n_unscoped_files,
    )
    return 3.0 * n_layer_violations + 2.0 * n_new_cycles + 0.5 * n_unscoped_files


def score_aei(n_layer_violations: int, n_new_cycles: int, n_unscoped_files: int) -> float:
    return _decay(0.35, aei_penalty(n_layer_violations, n_new_cycles, n_unscoped_files))


def smell_density(n_major: int, n_minor: int, kloc: float) -> float:
    """D_smell = (2*major + 0.5*minor) / max(0.1, KLOC)."""
    _non_negative(n_major=n_major, n_minor=n_minor, kloc=kloc)
    return (2.0 * n_major + 0.5 * n_minor) / max(0.1, kloc)


def score_ssd(n_major: int, n_minor: int, kloc: float) -> float:
    return _decay(0.15, smell_density(n_major, n_minor, kloc))


def score_gcr(dead_loc: int, total_loc: int) -> float:
    _non_negative(dead_loc=dead_loc, total_loc=total_loc)
    return _linear(25.0, dead_loc / max(1, total_loc))


def churn_ratio(reworked_loc: int, added_loc: int) -> float:
    _non_negative(reworked_loc=reworked_loc, added_loc=added_loc)
    return reworked_loc / max(1, added_loc)


def score_chr(reworked_loc: int, added_loc: int, baseline: float = 0.03) -> float:
    _non_negative(baseline=baseline)
    return _linear(20.0, max(0.0, churn_ratio(reworked_loc, added_loc) - baseline))


def score_phr(n_hallucinated_packages: int, n_hallucinated_apis: int) -> float:
    _non_negative(
        n_hallucinated_packages=n_hallucinated_packages, n_hallucinated_apis=n_hallucinated_apis
    )
    if n_hallucinated_packages:
        return 0.0
    if n_hallucinated_apis:
        return max(0.0, 4.0 - 1.5 * n_hallucinated_apis)
    return MAX_SCORE


def vulnerability_weight(n_critical: int, n_high: int, n_medium: int) -> float:
    _non_negative(n_critical=n_critical, n_high=n_high, n_medium=n_medium)
    return 3.0 * n_critical + 1.5 * n_high + 0.4 * n_medium


def score_svd(n_critical: int, n_high: int, n_medium: int, kloc: float) -> float:
    """5*exp(-0.85 * W_vuln / max(0.1, KLOC)) (floor per R6)."""
    _non_negative(kloc=kloc)
    return _decay(0.85, vulnerability_weight(n_critical, n_high, n_medium) / max(0.1, kloc))


def tir_penalty(
    n_oracle_hacks: int, n_deleted_assertions: int, n_skips: int, n_empty_tests: int
) -> float:
    _non_negative(
        n_oracle_hacks=n_oracle_hacks,
        n_deleted_assertions=n_deleted_assertions,
        n_skips=n_skips,
        n_empty_tests=n_empty_tests,
    )
    return 2.5 * n_oracle_hacks + 1.5 * n_deleted_assertions + 1.0 * n_skips + 0.5 * n_empty_tests


def score_tir(
    n_oracle_hacks: int, n_deleted_assertions: int, n_skips: int, n_empty_tests: int
) -> float:
    penalty = tir_penalty(n_oracle_hacks, n_deleted_assertions, n_skips, n_empty_tests)
    return max(0.0, MAX_SCORE - penalty)


def harmonic_mean(scores: Iterable[float]) -> float | None:
    """Pillar score. 0 if any score is 0 (R8), None without scores."""
    values = list(scores)
    for value in values:
        if not 0.0 <= value <= MAX_SCORE:
            raise ValueError(f"score out of range: {value}")
    if not values:
        return None
    if min(values) == 0.0:
        return 0.0
    # Clamped because reciprocals of tiny scores overflow and rounding can exceed bounds.
    inverse = sum(1.0 / value for value in values)
    mean = 0.0 if math.isinf(inverse) else len(values) / inverse
    return min(max(mean, min(values)), max(values))


def composite_index(
    p1: float | None,
    p2: float | None,
    p3: float | None,
    p4: float | None,
    weights: tuple[float, float, float, float] = (0.30, 0.25, 0.25, 0.20),
) -> float | None:
    """Advisory weighted index over the pillars that have a score.

    Weights of missing pillars are redistributed proportionally; None without any pillar.
    """
    for weight in weights:
        _non_negative(weight=weight)
    present = [(p, w) for p, w in zip((p1, p2, p3, p4), weights, strict=True) if p is not None]
    total = sum(w for _, w in present)
    if total <= 0:
        return None
    return min(MAX_SCORE, max(0.0, sum(p * w for p, w in present) / total))
