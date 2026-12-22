from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from caliper.config.loader import load_default_policy
from caliper.core.metrics import METRIC_PILLARS
from caliper.core.profile import build_profile
from caliper.core.scoring import harmonic_mean
from caliper.schema.v1_1 import METRIC_ABBRS, MetricResult, MetricStatus, Pillar, Scope

WEIGHTS = load_default_policy().advisory_weights


def _metric(abbr: str, score: float | None, status=MetricStatus.OK) -> MetricResult:
    return MetricResult(
        abbr=abbr, pillar=METRIC_PILLARS[abbr], scope=Scope.PR_DIFF, status=status, score=score
    )


scores = st.one_of(st.none(), st.floats(min_value=0, max_value=5))


@given(st.dictionaries(st.sampled_from(METRIC_ABBRS), scores))
def test_pillars_are_harmonic_means_of_measured_metrics(values):
    metrics = {a: _metric(a, s) for a, s in values.items()}
    profile = build_profile(metrics, WEIGHTS)
    got = (profile.p1_struct, profile.p2_agentic, profile.p3_security, profile.p4_integrity)
    for pillar, value in zip(Pillar, got, strict=True):
        measured = [m.score for m in metrics.values() if m.pillar is pillar and m.score is not None]
        assert value == harmonic_mean(measured)
    assert profile.label == "Advisory — Uncalibrated"
    assert (profile.caliper_index is None) == all(v is None for v in got)


def test_incomplete_metric_blanks_its_pillar_and_the_index():
    metrics = {
        "PHR": _metric("PHR", None, MetricStatus.INCOMPLETE),
        "SVD": _metric("SVD", 5.0),
        "CoC": _metric("CoC", 4.0),
    }
    profile = build_profile(metrics, WEIGHTS)
    assert profile.p3_security is None and profile.caliper_index is None
    assert profile.p1_struct == 4.0


def test_not_run_is_ignored_not_scored():
    metrics = {
        "CoC": _metric("CoC", 2.0),
        "CHR": _metric("CHR", None, MetricStatus.NOT_RUN),
    }
    profile = build_profile(metrics, WEIGHTS)
    assert profile.p2_agentic is None
    assert profile.caliper_index == 2.0
