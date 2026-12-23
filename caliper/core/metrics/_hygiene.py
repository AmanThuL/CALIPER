"""Shared by the code-hygiene metrics: the two results without a measurement."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from caliper.schema.v1_1 import MetricResult, MetricStatus, Note, Pillar

if TYPE_CHECKING:
    from caliper.engines.base import EngineResult
    from caliper.ingest.context import AnalysisContext


def no_sources(abbr: str, pillar: Pillar, ctx: AnalysisContext) -> MetricResult:
    reason = "no source files in scope"
    status = MetricStatus.NOT_APPLICABLE
    return MetricResult.not_run(abbr, pillar, ctx.mode, reason, status)


def engines_failed(
    abbr: str, pillar: Pillar, ctx: AnalysisContext, failed: Iterable[EngineResult[Any]]
) -> MetricResult:
    """Without its engines a metric is incomplete, never clean."""
    return MetricResult(
        abbr=abbr,
        pillar=pillar,
        scope=ctx.mode,
        status=MetricStatus.INCOMPLETE,
        notes=[
            Note(
                code="INCOMPLETE",
                message=f"{r.engine}: {r.status.value}: {r.detail}",
                metric=abbr,
            )
            for r in failed
        ],
    )
