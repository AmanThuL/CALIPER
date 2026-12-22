"""FLOC, function lines of code (SDD 5.5). Advisory.

A function's lines include its nested functions, so of a nest of long functions only the
outermost one over the limit is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.core.metrics._structural import (
    TREE_SCOPES,
    judged_functions,
    limit,
    outermost,
    snippet,
    sources,
)
from caliper.schema.v1_1 import MetricResult, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext


@dataclass(frozen=True)
class Floc:
    abbr: str = "FLOC"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ()

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:  # noqa: ARG002
        found = sources(ctx, self.abbr)
        if gap := found.gap(self.abbr, self.pillar, ctx):
            return gap
        functions = over = longest = 0
        findings = []
        for module in found.modules:
            maximum = limit(ctx, module.path, "floc_max")
            judged = judged_functions(ctx, module)
            functions += len(judged)
            longest = max([longest, *(j.function.sloc for j in judged)])
            over += sum(1 for j in judged if j.function.sloc > maximum)
            for entry, _ in outermost(judged, lambda outer, _inner, m=maximum: outer.sloc > m):
                function = entry.function
                if not entry.changed or function.sloc <= maximum:
                    continue
                findings.append(
                    ctx.finding(
                        "FLOC-001",
                        f"{function.qualname} has {function.sloc} lines of code (limit {maximum})",
                        path=module.path,
                        start_line=function.start_line,
                        end_line=function.end_line,
                        symbol=function.qualname,
                        value=function.sloc,
                        threshold=maximum,
                        evidence={"snippet": snippet(module, function.start_line)},
                        remediation="Split the function along its separate responsibilities.",
                    )
                )
        return found.result(
            self.abbr,
            self.pillar,
            ctx,
            findings=findings,
            values={"functions": functions, "max_sloc": longest, "functions_over_limit": over},
        )


METRIC = Floc()
