"""DEP, coupling complexity (SDD 5.1.4): fan-out (Ce) and fan-in (Ca) between modules.

Type-only imports count as coupling. The excess is that of the modules in scope (changed
ones in PR_DIFF); it is averaged over ``N_modules``, every module of the import graph, as
SDD 5.1.4 has it. In PR_DIFF a hub is reported only if the change raised its fan-out.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.core.metrics._structural import (
    TREE_SCOPES,
    graph_data,
    graph_result,
    keep_for,
    unmeasured,
)
from caliper.engines.import_graph import path_edges
from caliper.schema.v1_1 import MetricResult, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext


@dataclass(frozen=True)
class Dep:
    abbr: str = "DEP"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ("import_graph",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        data = graph_data(ctx, hub, self.abbr, self.pillar)
        if isinstance(data, MetricResult):
            return data
        keep = keep_for(ctx, self.abbr)
        edges = path_edges(data.head, keep, types=True)
        fan_in = Counter(target for targets in edges.values() for target in targets)
        pr = data.base is not None
        scope = sorted(m for m in edges if not pr or m in ctx.changes)
        if not scope:
            return unmeasured(self.abbr, self.pillar, ctx, "no module in scope")
        maximum = ctx.policy.metrics.dep.max_fan_out

        before = path_edges(data.base, keep, types=True) if data.base else {}
        findings = []
        for path in scope:
            fan_out = len(edges[path])
            if fan_out <= maximum:
                continue
            if pr:
                old = ctx.base_path(path)
                if path in data.unjudged or (old and fan_out <= len(before.get(old, ()))):
                    continue
            findings.append(
                ctx.finding(
                    "DEP-001",
                    f"{path} imports {fan_out} internal modules (limit {maximum}); "
                    f"{fan_in[path]} modules import it",
                    path=path,
                    value=fan_out,
                    threshold=maximum,
                    evidence={"imports": sorted(edges[path]), "fan_in": fan_in[path]},
                    remediation="Depend on fewer modules: split this one or add a facade.",
                )
            )
        fan_outs = [len(edges[m]) for m in scope]
        hubs = {
            path: {"ce": len(targets), "ca": fan_in[path]}
            for path, targets in sorted(edges.items())
            if len(targets) > maximum or fan_in[path] > maximum
        }
        return graph_result(
            self.abbr,
            self.pillar,
            ctx,
            data,
            score=scoring.score_dep([*fan_outs, *[0] * (len(edges) - len(scope))], maximum),
            findings=findings,
            values={
                "modules": len(edges),
                "modules_scored": len(scope),
                "max_fan_out": max(fan_outs),
                "max_fan_in": max((fan_in[m] for m in scope), default=0),
                "sum_excess_fan_out": sum(max(0, n - maximum) for n in fan_outs),
                "coupling": {m: {"ce": len(edges[m]), "ca": fan_in[m]} for m in scope},
                "hubs": hubs,
            },
        )


METRIC = Dep()
