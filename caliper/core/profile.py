"""The advisory four-axis profile. It is reported next to the verdict and never read by it."""

from __future__ import annotations

from collections.abc import Mapping

from caliper.config.models import AdvisoryWeights
from caliper.core.scoring import composite_index, harmonic_mean
from caliper.schema.v1_1 import MetricResult, MetricStatus, Pillar, Profile


def build_profile(metrics: Mapping[str, MetricResult], weights: AdvisoryWeights) -> Profile:
    """Harmonic mean per pillar over the metrics that produced a score.

    A pillar with an incomplete metric has no score, and then there is no composite
    either: an average of what happened to work would overstate the quality.
    """
    pillars: dict[Pillar, float | None] = {}
    any_incomplete = False
    for pillar in Pillar:
        results = [m for m in metrics.values() if m.pillar is pillar]
        if any(m.status is MetricStatus.INCOMPLETE for m in results):
            pillars[pillar], any_incomplete = None, True
            continue
        pillars[pillar] = harmonic_mean(m.score for m in results if m.score is not None)
    p1, p2, p3, p4 = (pillars[p] for p in Pillar)
    index = None
    if not any_incomplete:
        index = composite_index(
            p1,
            p2,
            p3,
            p4,
            (weights.p1_struct, weights.p2_agentic, weights.p3_security, weights.p4_integrity),
        )
    return Profile(
        p1_struct=p1, p2_agentic=p2, p3_security=p3, p4_integrity=p4, caliper_index=index
    )
