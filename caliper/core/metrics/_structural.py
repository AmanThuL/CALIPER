"""Shared by the structural metrics: inputs in scope and which functions a change touches."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from caliper.engines.import_graph import ImportGraphData
from caliper.schema.v1_1 import (
    Criticality,
    IncompleteCause,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Scope,
)

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import FunctionIR, ModuleIR
    from caliper.ingest.context import AnalysisContext

TREE_SCOPES = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})


def unmeasured(
    abbr: str,
    pillar: Pillar,
    ctx: AnalysisContext,
    reason: str,
    status: MetricStatus = MetricStatus.NOT_APPLICABLE,
) -> MetricResult:
    return MetricResult.not_run(abbr, pillar, ctx.mode, reason, status)


@dataclass
class Sources:
    """Parsed head files a per-file metric judges."""

    modules: list[ModuleIR]
    failed: list[str]
    """In scope but the parser crashed on them."""
    total: int
    """Files in scope, parsed or not."""

    def gap(self, abbr: str, pillar: Pillar, ctx: AnalysisContext) -> MetricResult | None:
        """The result to return when there is nothing that was measured."""
        if self.modules or self.failed:
            return None
        if not self.total:
            return unmeasured(abbr, pillar, ctx, "no source file in scope")
        reason = "no source file in scope could be parsed"
        return unmeasured(abbr, pillar, ctx, reason, MetricStatus.NOT_RUN)

    def result(
        self,
        abbr: str,
        pillar: Pillar,
        ctx: AnalysisContext,
        *,
        score: float | None = None,
        **fields: Any,
    ) -> MetricResult:
        """An ``ok`` result, or ``incomplete`` without a score if a file failed to parse.

        Findings are kept either way. The cause is stated here because a result that is
        incomplete for no stated reason is discarded as a metric failure.
        """
        status = MetricStatus.OK
        notes = list(fields.pop("notes", ()))
        causes = []
        if self.failed:
            status, score = MetricStatus.INCOMPLETE, None
            notes += [
                Note(code="PARSE_FAILED", message="not measured", metric=abbr, path=path)
                for path in self.failed
            ]
            causes.append(
                IncompleteCause(
                    engine="parser",
                    code="ENGINE_FAILURE",
                    criticality=Criticality.SECURITY,
                    detail=f"{abbr} could not parse: {', '.join(self.failed[:5])}",
                )
            )
        return MetricResult(
            abbr=abbr,
            pillar=pillar,
            scope=ctx.mode,
            status=status,
            score=score,
            notes=notes,
            incomplete=causes,
            **fields,
        )


def sources(ctx: AnalysisContext, abbr: str) -> Sources:
    paths = ctx.analysed_files(tests=ctx.policy.includes_tests(abbr))
    parsed = [ctx.head_module(p) for p in paths]
    failed = ctx.parse_failures
    return Sources(
        [m for m in parsed if m is not None],
        [p for p, m in zip(paths, parsed, strict=True) if m is None and p in failed],
        len(paths),
    )


def limit(ctx: AnalysisContext, path: str, key: str) -> int:
    """A per-language size threshold, honouring the policy override."""
    language = ctx.language(path)
    assert language is not None  # only supported files get this far
    override = ctx.policy.languages.get(language)
    value = getattr(override, key) if override else None
    return value if value is not None else getattr(ctx.languages.thresholds(language), key)


@dataclass(frozen=True)
class JudgedFunction:
    function: FunctionIR
    changed: bool
    """New, or its code was edited. Always True outside PR_DIFF."""
    before: FunctionIR | None
    """The function of the same name in the base file."""


def _keyed(functions: list[FunctionIR]) -> dict[tuple[str, int], FunctionIR]:
    """Functions by name and occurrence, to tell apart overloads and property pairs."""
    seen: Counter[str] = Counter()
    keyed = {}
    for function in sorted(functions, key=lambda f: (f.start_line, f.end_line, f.qualname)):
        keyed[function.qualname, seen[function.qualname]] = function
        seen[function.qualname] += 1
    return keyed


def _shapes(module: ModuleIR) -> Callable[[FunctionIR], tuple[object, ...]]:
    """What a function says, ignoring layout and comments.

    The measures are part of it because moving a Python line between blocks changes them
    without changing a token.
    """
    tokens = module.tokens()
    lines = [token.line for token in tokens]

    def shape(function: FunctionIR) -> tuple[object, ...]:
        body = tokens[
            bisect_left(lines, function.start_line) : bisect_right(lines, function.end_line)
        ]
        code = tuple((t.kind, t.text) for t in body)
        return function.qualname, function.cognitive, function.nesting, code

    return shape


def judged_functions(ctx: AnalysisContext, module: ModuleIR) -> list[JudgedFunction]:
    """Every function of a head module, marked with whether the change touches it.

    A function is touched when the change adds or deletes a code line inside it and no
    base function of the same name reads the same: comment, docstring and layout edits,
    and moving a function within its file, do not modify it.
    """
    head = _keyed(module.functions)
    if ctx.mode is not Scope.PR_DIFF:
        return [JudgedFunction(f, True, None) for f in head.values()]
    path = ctx.base_path(module.path)
    old = ctx.base_module(path) if path is not None else None
    before = _keyed(old.functions) if old is not None else {}
    added = ctx.changed_lines(module.path) & module.code_lines
    change = ctx.changes.get(module.path)
    deleted = change.deleted_lines & old.code_lines if change and old else frozenset()

    def within(lines: frozenset[int], function: FunctionIR) -> bool:
        return any(function.start_line <= n <= function.end_line for n in lines)

    edited = {
        key
        for key, function in head.items()
        if within(added, function) or (key in before and within(deleted, before[key]))
    }
    if edited and old is not None:
        shape = _shapes(module)
        shape_before = _shapes(old)
        known = {shape_before(f) for f in old.functions}
        edited = {key for key in edited if shape(head[key]) not in known}
    return [JudgedFunction(f, key in edited, before.get(key)) for key, f in head.items()]


def outermost(
    judged: list[JudgedFunction], absorbs: Callable[[FunctionIR, list[FunctionIR]], bool]
) -> list[tuple[JudgedFunction, list[FunctionIR]]]:
    """One entry per nest of functions, so that a hotspot is reported once.

    A function's measures include its nested functions. ``absorbs(outer, direct
    children)`` decides whether the outer one stands for the whole nest; if it does not,
    its children are considered in its place. Returns each chosen function with the
    functions directly inside it.
    """

    def contains(outer: FunctionIR, inner: FunctionIR) -> bool:
        # Anonymous outer functions do not prefix the names of what they contain.
        named = inner.qualname.startswith(outer.qualname + ".") or outer.name.startswith("<")
        return named and outer.start_line <= inner.start_line and inner.end_line <= outer.end_line

    children: dict[int, list[int]] = {i: [] for i in range(len(judged))}
    roots: list[int] = []
    order = sorted(
        range(len(judged)),
        key=lambda i: (
            judged[i].function.start_line,
            -judged[i].function.end_line,
            judged[i].function.qualname.count("."),
        ),
    )
    stack: list[int] = []
    for index in order:
        while stack and not contains(judged[stack[-1]].function, judged[index].function):
            stack.pop()
        (children[stack[-1]] if stack else roots).append(index)
        stack.append(index)

    chosen = []
    pending = roots[::-1]
    while pending:
        index = pending.pop()
        inner = [judged[i].function for i in children[index]]
        if inner and not absorbs(judged[index].function, inner):
            pending += children[index][::-1]
        else:
            chosen.append((judged[index], inner))
    return chosen


def snippet(module: ModuleIR, line: int) -> str:
    lines = module.source.split(b"\n")
    return lines[line - 1].decode("utf-8", "replace").strip()[:200] if line <= len(lines) else ""


def graph_data(
    ctx: AnalysisContext, hub: EngineHub, abbr: str, pillar: Pillar
) -> ImportGraphData | MetricResult:
    """The import graphs, or the result to return when the engine gave none."""
    result = hub.run("import_graph")
    if result.ok and result.data is not None:
        return result.data
    if result.status.is_failure:
        reason = f"import_graph engine: {result.status.value}"
        return unmeasured(abbr, pillar, ctx, reason, MetricStatus.INCOMPLETE)
    return unmeasured(abbr, pillar, ctx, "no supported source file in the repository")


def graph_result(
    abbr: str,
    pillar: Pillar,
    ctx: AnalysisContext,
    data: ImportGraphData,
    *,
    score: float,
    **fields: Any,
) -> MetricResult:
    """An ``ok`` result, or ``incomplete`` without a score if the graph has holes."""
    everything = Sources([], sorted(data.unparsed), len(data.head.modules))
    return everything.result(abbr, pillar, ctx, score=score, **fields)


def keep_for(ctx: AnalysisContext, abbr: str) -> Callable[[str], bool]:
    """Which graph nodes a metric looks at, per ``include_tests``."""
    if ctx.policy.includes_tests(abbr):
        return lambda _path: True
    return lambda path: not ctx.is_test(path)
