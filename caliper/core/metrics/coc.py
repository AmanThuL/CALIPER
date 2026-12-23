"""CoC, Cognitive Complexity per function (SDD 5.1.1).

A function's cognitive complexity includes its nested functions, so a nest is judged as
one unit: the outermost function. The exception is an outer function that adds nothing
of its own (its score equals the sum of its nested functions': a decorator factory, or a
JavaScript function used as a namespace), whose nested functions are judged instead.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.core.metrics._structural import (
    TREE_SCOPES,
    JudgedFunction,
    judged_functions,
    outermost,
    snippet,
    sources,
)
from caliper.schema.v1_1 import Finding, MetricResult, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import FunctionIR, ModuleIR
    from caliper.ingest.context import AnalysisContext


def _absorbs(outer: FunctionIR, inner: list[FunctionIR]) -> bool:
    return outer.cognitive != sum(f.cognitive for f in inner)


def _finding(
    ctx: AnalysisContext,
    module: ModuleIR,
    judged: JudgedFunction,
    inner: list[FunctionIR],
    review: int,
) -> Finding | None:
    """COC-001 for a touched function over the gate, COC-002 for any other over the excess
    threshold, else None."""
    function = judged.function
    gated = judged.changed and function.cognitive > review
    threshold = review if gated else ctx.policy.metrics.coc.excess_threshold
    if function.cognitive <= threshold:
        return None
    message = (
        f"{function.qualname} has cognitive complexity {function.cognitive} (limit {threshold})"
    )
    if judged.before is not None:
        message += f"; it was {judged.before.cognitive} at base"
    evidence: dict[str, object] = {"snippet": snippet(module, function.start_line)}
    nested = sorted(
        ((f.cognitive, f.qualname) for f in inner if f.cognitive), key=lambda n: (-n[0], n[1])
    )[:3]
    if nested:
        evidence["nested"] = [{"name": name, "cognitive": score} for score, name in nested]
    return ctx.finding(
        "COC-001" if gated else "COC-002",
        message,
        path=module.path,
        start_line=function.start_line,
        end_line=function.end_line,
        symbol=function.qualname,
        value=function.cognitive,
        threshold=threshold,
        evidence=evidence,
        remediation=(
            "Reduce nesting: return early, and move nested branches and loops into named "
            "helper functions."
        ),
    )


@dataclass(frozen=True)
class Coc:
    abbr: str = "CoC"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ()

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:  # noqa: ARG002
        found = sources(ctx, self.abbr)
        if gap := found.gap(self.abbr, self.pillar, ctx):
            return gap
        review = int(ctx.policy.threshold("COC-001", "max_cognitive"))
        elevated = ctx.policy.metrics.coc.excess_threshold
        units = [
            (module, judged, inner)
            for module, functions in judged_functions(ctx, found.modules)
            for judged, inner in outermost(functions, _absorbs)
        ]
        scores = [judged.function.cognitive for _, judged, _ in units]
        findings = [f for unit in units if (f := _finding(ctx, *unit, review))]
        total_loc = sum(m.sloc for m in found.modules)
        excess = [max(0, value - elevated) for value in scores]
        return found.result(
            self.abbr,
            self.pillar,
            ctx,
            score=scoring.score_coc(scores, total_loc, elevated),
            findings=findings,
            values={
                "functions": len(scores),
                "total_loc": total_loc,
                "max_cognitive": max(scores, default=0),
                "functions_over_threshold": sum(1 for e in excess if e),
                "max_excess": max(excess, default=0),
                "sum_excess": sum(excess),
                "new_or_modified_over_limit": sum(1 for f in findings if f.rule_id == "COC-001"),
            },
        )


METRIC = Coc()
