"""CoC, Cognitive Complexity per function (SDD 5.1.1).

A function's cognitive complexity includes its nested functions, so a nest is judged as
one unit: the outermost function. The exception is an outer function that adds nothing
of its own (its score equals the sum of its nested functions': a decorator factory, or a
JavaScript function used as a namespace), whose nested functions are judged instead.

A change answers for the complexity it adds: a new function over the limit, or one that is
over it and became more complex. Each function of the base accounts for one at head, so
neither a new name nor a copy makes room for more.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.core.metrics._structural import (
    TREE_SCOPES,
    JudgedFunction,
    judged_functions,
    line_counts,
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


type _Unit = tuple[ModuleIR, JudgedFunction, list[FunctionIR]]


class _Baseline:
    """Functions over the limit in the base files of the change, most complex first."""

    def __init__(self, ctx: AnalysisContext, limit: int) -> None:
        self._is_test = ctx.is_test
        self._modules: list[ModuleIR] = []
        for path in sorted({c.old_path or c.path for c in ctx.changes.values()}):
            if ctx.is_supported(path) and (module := ctx.base_module(path)) is not None:
                self._modules.append(module)
        left = [(m, f) for m in self._modules for f in m.functions if f.cognitive > limit]
        self._left = sorted(left, key=lambda item: -item[1].cognitive)
        self._lines: dict[int, Callable[[FunctionIR], Counter[str]]] = {}

    def _take(self, fits: Callable[[ModuleIR, FunctionIR], bool]) -> FunctionIR | None:
        for module, old in self._left:
            if fits(module, old):
                # What it contains, and what contains it, is the same complexity.
                self._left = [
                    (m, f)
                    for m, f in self._left
                    if m is not module or f.end_line < old.start_line or f.start_line > old.end_line
                ]
                return old
        return None

    def named(self, path: str | None, name: str, cognitive: int | None) -> FunctionIR | None:
        return self._take(
            lambda m, f: (m.path, f.qualname) == (path, name) and cognitive in (None, f.cognitive)
        )

    def exactly(self, function: FunctionIR | None) -> FunctionIR | None:
        return self._take(lambda _m, f: f is function)

    def rewritten(self, module: ModuleIR, function: FunctionIR) -> FunctionIR | None:
        """One at least as complex that shares half of its lines, as git asks of a renamed
        file."""
        lines = self._line_count(module, function)

        def fits(old_module: ModuleIR, old: FunctionIR) -> bool:
            if old.cognitive < function.cognitive:
                return False
            if self._is_test(old_module.path) != self._is_test(module.path):
                return False
            before = self._line_count(old_module, old)
            return 2 * (lines & before).total() >= max(lines.total(), before.total())

        return self._take(fits)

    def _line_count(self, module: ModuleIR, function: FunctionIR) -> Counter[str]:
        if id(module) not in self._lines:
            self._lines[id(module)] = cache(line_counts(module))
        return self._lines[id(module)](function)


def _origins(ctx: AnalysisContext, units: list[_Unit], limit: int) -> dict[int, FunctionIR]:
    """The base function that accounts for each unit over the limit, by index. A changed unit
    without one is new, or was below the limit."""
    base = _Baseline(ctx, limit)
    over = [i for i, (_, judged, _) in enumerate(units) if judged.function.cognitive > limit]
    over.sort(key=lambda i: -units[i][1].function.cognitive)
    found: dict[int, FunctionIR | None] = {}
    # What did not change keeps its counterpart, whatever else would like to have it.
    for index in (i for i in over if not units[i][1].changed):
        module, judged, _ = units[index]
        now = judged.function
        found[index] = base.named(
            ctx.base_path(module.path), now.qualname, now.cognitive
        ) or base.exactly(judged.before)
    changed = [i for i in over if units[i][1].changed]
    for index in changed:
        module, judged, _ = units[index]
        found[index] = base.named(ctx.base_path(module.path), judged.function.qualname, None)
    for index in changed:
        module, judged, _ = units[index]
        found[index] = found[index] or base.rewritten(module, judged.function)
    return {index: old for index, old in found.items() if old is not None}


def _finding(
    ctx: AnalysisContext,
    module: ModuleIR,
    judged: JudgedFunction,
    inner: list[FunctionIR],
    origin: FunctionIR | None,
    review: int,
) -> Finding | None:
    """COC-001 for a function over the gate that is new or became more complex, COC-002 for
    any other over the excess threshold, else None."""
    function = judged.function
    grew = origin is None or function.cognitive > origin.cognitive
    gated = judged.changed and grew and function.cognitive > review
    before = origin or judged.before
    if gated and before is not None and before.cognitive >= function.cognitive:
        before = None  # another function took its place
    threshold = review if gated else ctx.policy.metrics.coc.excess_threshold
    if function.cognitive <= threshold:
        return None
    message = (
        f"{function.qualname} has cognitive complexity {function.cognitive} (limit {threshold})"
    )
    if before is not None:
        message += f"; it was {before.cognitive} at base"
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
        origins = _origins(ctx, units, review) if ctx.mode is Scope.PR_DIFF else {}
        findings = [
            finding
            for index, unit in enumerate(units)
            if (finding := _finding(ctx, *unit, origins.get(index), review))
        ]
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
