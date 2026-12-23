"""NCS, deepest nesting of control statements per function (SDD 5.5). Advisory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.core.metrics._structural import (
    TREE_SCOPES,
    judged_functions,
    limit,
    snippet,
    sources,
)
from caliper.schema.v1_1 import MetricResult, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext


@dataclass(frozen=True)
class Ncs:
    abbr: str = "NCS"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ()

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:  # noqa: ARG002
        found = sources(ctx, self.abbr)
        if gap := found.gap(self.abbr, self.pillar, ctx):
            return gap
        functions = over = deepest = 0
        findings = []
        for module, entries in judged_functions(ctx, found.modules):
            maximum = limit(ctx, module.path, "ncs_max_depth")
            for judged in entries:
                function = judged.function
                functions += 1
                deepest = max(deepest, function.nesting)
                if function.nesting <= maximum:
                    continue
                over += 1
                if not judged.changed:
                    continue
                findings.append(
                    ctx.finding(
                        "NCS-001",
                        f"{function.qualname} nests control statements {function.nesting} deep "
                        f"(limit {maximum})",
                        path=module.path,
                        start_line=function.start_line,
                        end_line=function.end_line,
                        symbol=function.qualname,
                        value=function.nesting,
                        threshold=maximum,
                        evidence={"snippet": snippet(module, function.start_line)},
                        remediation="Invert conditions to return early, or extract the inner blocks.",
                    )
                )
        return found.result(
            self.abbr,
            self.pillar,
            ctx,
            findings=findings,
            values={"functions": functions, "max_depth": deepest, "functions_over_limit": over},
        )


METRIC = Ncs()
