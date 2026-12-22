"""The Metric protocol and the ordered registry of the 16 metrics.

Each metric lives in its own module exporting ``METRIC``. Modules are imported on first
use; an import error propagates, because a metric must never disappear silently.
"""

from __future__ import annotations

from collections.abc import Iterable
from importlib import import_module
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol

from caliper.schema.v1_1 import METRIC_ABBRS, MetricResult, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext


class Metric(Protocol):
    abbr: str
    pillar: Pillar
    scopes: frozenset[Scope]
    """Modes the metric runs in. In others the pipeline reports it as not_run."""
    engines: tuple[str, ...]
    """Hub engines used, so that they can be started together."""

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        """Result for this context. Formulas come from caliper.core.scoring only.

        When a needed engine result is not OK (and not SKIPPED), return status
        INCOMPLETE with no score.
        """
        ...


# Module names follow the abbreviation, except `chr_` which avoids shadowing chr().
METRIC_MODULES: MappingProxyType[str, str] = MappingProxyType(
    {abbr: "chr_" if abbr == "CHR" else abbr.lower() for abbr in METRIC_ABBRS}
)

METRIC_PILLARS: MappingProxyType[str, Pillar] = MappingProxyType(
    {
        "CoC": Pillar.P1_STRUCTURAL,
        "SC": Pillar.P1_STRUCTURAL,
        "MCD": Pillar.P1_STRUCTURAL,
        "DEP": Pillar.P1_STRUCTURAL,
        "GM": Pillar.P1_STRUCTURAL,
        "AEI": Pillar.P2_AGENTIC,
        "CHR": Pillar.P2_AGENTIC,
        "GCR": Pillar.P2_AGENTIC,
        "SSD": Pillar.P2_AGENTIC,
        "PHR": Pillar.P3_SECURITY,
        "SVD": Pillar.P3_SECURITY,
        "TIR": Pillar.P4_INTEGRITY,
        "FLOC": Pillar.P1_STRUCTURAL,
        "NCS": Pillar.P1_STRUCTURAL,
        "TSI": Pillar.P2_AGENTIC,
        "PRV": Pillar.P4_INTEGRITY,
    }
)


def get_metric(abbr: str) -> Metric:
    module = import_module(f"{__name__}.{METRIC_MODULES[abbr]}")
    metric: Metric = module.METRIC
    if metric.abbr != abbr or metric.pillar is not METRIC_PILLARS[abbr]:
        raise ValueError(f"{module.__name__}.METRIC does not match the registry entry {abbr}")
    return metric


def load_metrics(abbrs: Iterable[str] | None = None) -> list[Metric]:
    """Metrics in registry order, all of them by default."""
    wanted = set(METRIC_ABBRS if abbrs is None else abbrs)
    if unknown := sorted(wanted - set(METRIC_ABBRS)):
        raise ValueError(f"unknown metric(s): {', '.join(unknown)}")
    return [get_metric(abbr) for abbr in METRIC_ABBRS if abbr in wanted]
