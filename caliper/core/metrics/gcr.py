"""GCR: ghost, dead and unused code ratio (SDD 5.2.3).

Dead lines are the code lines of provably dead spans from the reachability analysis,
plus Vulture's unreachable code, each counted once. Spans that are only likely dead
are reported as warnings and never counted.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import replace
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.engines.reachability import ReachabilityReport, touch_test
from caliper.engines.staging import ECMA, source_files
from caliper.engines.vulture import DeadRange, VultureReport
from caliper.graph.ir import ModuleIR
from caliper.graph.reachability import DeadSpan, dead_lines
from caliper.graph.syntax import meets
from caliper.schema.v1_1 import (
    Confidence,
    Finding,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Scope,
)

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext

__all__ = ["METRIC", "GcrMetric"]

_MAX_FINDINGS = 100
_REMEDIATION = "Delete the dead code, or wire it up if it was meant to be used."


def _as_comment(span: DeadSpan) -> DeadSpan:
    """A bare string used as a block comment does nothing, but is not dead code to gate."""
    if span.kind == "noop_statement" and span.symbol.lstrip("rRbBuUfF").startswith(("'", '"', "`")):
        return replace(span, provable=False)
    return span


def _by_path[T: (DeadSpan, DeadRange)](items: Iterable[T]) -> dict[str, list[T]]:
    grouped: dict[str, list[T]] = {}
    for item in items:
        grouped.setdefault(item.path, []).append(item)
    return grouped


def _dead(module: ModuleIR, spans: list[DeadSpan], ranges: list[DeadRange]) -> set[int]:
    lines = dead_lines(module, spans)
    for item in ranges:
        lines |= module.code_lines.intersection(range(item.start_line, item.end_line + 1))
    return lines


def _text(ctx: AnalysisContext, path: str, *, head: bool) -> list[str]:
    snapshot = ctx.head if head else ctx.base
    data = snapshot.read(path) if snapshot is not None else None
    return (data or b"").decode("utf-8", "replace").split("\n")


def _new_dead_lines(
    ctx: AnalysisContext,
    dead: dict[str, set[int]],
    base_spans: list[DeadSpan],
    base_ranges: list[DeadRange],
) -> dict[str, set[int]]:
    """Added dead lines, except those that were already dead where the PR removed them."""
    moved: Counter[str] = Counter()
    spans, ranges = _by_path(base_spans), _by_path(base_ranges)
    for change in ctx.changes.values():
        path = change.old_path or change.path
        if not change.deleted_lines or (module := ctx.base_module(path)) is None:
            continue
        text = _text(ctx, path, head=False)
        was_dead = _dead(module, spans.get(path, []), ranges.get(path, []))
        for line in sorted(was_dead & change.deleted_lines):
            moved[text[line - 1].strip()] += 1
    new: dict[str, set[int]] = {}
    for path in sorted(dead):
        text = _text(ctx, path, head=True)
        for line in sorted(dead[path] & ctx.changed_lines(path)):
            key = text[line - 1].strip()
            if moved[key]:
                moved[key] -= 1
            else:
                new.setdefault(path, set()).add(line)
    return new


def _covered(ranges: list[DeadRange], spans: dict[str, list[DeadSpan]]) -> set[DeadRange]:
    """Ranges that lie inside a provable span."""
    inside = set()
    for path, items in _by_path(ranges).items():
        around = sorted(
            ((s.start_line, s.end_line) for s in spans.get(path, ()) if s.provable), reverse=True
        )
        furthest = 0
        for item in sorted(items, key=lambda r: r.start_line):
            while around and around[-1][0] <= item.start_line:
                furthest = max(furthest, around.pop()[1])
            if item.end_line <= furthest:
                inside.add(item)
    return inside


def _span_finding(ctx: AnalysisContext, span: DeadSpan) -> Finding:
    text = _text(ctx, span.path, head=True)
    certainty = "dead code" if span.provable else "possibly dead code"
    what = span.kind.replace("_", " ")
    return ctx.finding(
        "GCR-002",
        f"{certainty} ({what}{' ' + span.symbol if span.symbol else ''}): {span.reason}",
        path=span.path,
        start_line=span.start_line,
        end_line=span.end_line,
        symbol=span.symbol or None,
        confidence=Confidence.HIGH if span.provable else Confidence.LOW,
        evidence={"kind": span.kind, "snippet": text[span.start_line - 1].strip()},
        remediation=_REMEDIATION,
    )


def _gate_finding(
    ctx: AnalysisContext, new: dict[str, set[int]], spans: Iterable[DeadSpan], threshold: int
) -> Finding:
    total = sum(map(len, new.values()))
    ordered = {path: sorted(lines) for path, lines in new.items()}
    involved = [
        s for s in spans if s.provable and meets(ordered.get(s.path, ()), s.start_line, s.end_line)
    ]
    path = max(sorted(new), key=lambda p: len(new[p]))
    start, end = min(new[path]), max(new[path])
    text = _text(ctx, path, head=True)
    return ctx.finding(
        "GCR-001",
        f"the change adds {total} lines of unreachable code",
        path=path,
        start_line=start,
        end_line=end,
        value=total,
        threshold=threshold,
        evidence={
            "spans": [
                {
                    "path": s.path,
                    "start_line": s.start_line,
                    "end_line": s.end_line,
                    "kind": s.kind,
                    "symbol": s.symbol,
                    "reason": s.reason,
                }
                for s in involved
            ],
            "files": {p: {"new_lines": len(n)} for p, n in sorted(new.items())},
            "snippet": "\n".join(text[n - 1] for n in sorted(new[path])[:8]),
        },
        remediation=_REMEDIATION,
    )


class GcrMetric:
    abbr = "GCR"
    pillar = Pillar.P2_AGENTIC
    scopes = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines = ("reachability", "vulture")

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        paths = source_files(ctx, self.abbr, "python", *ECMA)
        if not paths:
            return MetricResult.not_run(
                self.abbr,
                self.pillar,
                ctx.mode,
                "no source files in scope",
                MetricStatus.NOT_APPLICABLE,
            )
        python = any(ctx.language(p) == "python" for p in paths)
        results = hub.run_many(self.engines if python else ("reachability",))
        failed = [r for r in results.values() if r.status.is_failure]
        if failed:
            return MetricResult(
                abbr=self.abbr,
                pillar=self.pillar,
                scope=ctx.mode,
                status=MetricStatus.INCOMPLETE,
                notes=[
                    Note(
                        code="INCOMPLETE",
                        message=f"{r.engine}: {r.status.value}: {r.detail}",
                        metric=self.abbr,
                    )
                    for r in failed
                ],
            )
        reach: ReachabilityReport = results["reachability"].data or ReachabilityReport()
        vulture: VultureReport = (results["vulture"].data if python else None) or VultureReport()
        notes = [
            Note(code="VULTURE_UNPARSED", message="Vulture could not parse", metric="GCR", path=p)
            for p in vulture.unparsed
        ]
        if reach.unchecked:
            message = f"{reach.unchecked} candidate(s) left unchecked by the latency profile"
            notes.append(Note(code="DEAD_CODE_UNCHECKED", message=message, metric=self.abbr))

        modules = {p: m for p in paths if (m := ctx.head_module(p)) is not None}
        ranges = [r for r in vulture.spans if r.path in modules]
        spans = [_as_comment(s) for s in reach.spans if s.path in modules]
        covered = _covered(ranges, _by_path(spans))
        spans += [
            DeadSpan(r.path, r.start_line, r.end_line, "unreachable_code", "", True, r.reason)
            for r in ranges
            if r not in covered
        ]
        spans_in, ranges_in = _by_path(spans), _by_path(ranges)
        dead = {p: _dead(m, spans_in.get(p, []), ranges_in.get(p, [])) for p, m in modules.items()}
        total = sum(m.sloc for m in modules.values())
        count = sum(map(len, dead.values()))
        candidates: set[tuple[str, int]] = set()
        for path, module in modules.items():
            likely = dead_lines(module, spans_in.get(path, []), provable_only=False)
            candidates |= {(path, n) for n in likely - dead[path]}
        values: dict[str, object] = {
            "dead_loc": count,
            "total_loc": total,
            "dead_ratio": round(count / max(1, total), 6),
            "candidate_dead_loc": len(candidates),
        }

        findings: list[Finding] = []
        listed = spans
        if ctx.mode is Scope.PR_DIFF:
            new = _new_dead_lines(
                ctx, dead, [_as_comment(s) for s in reach.base_spans], vulture.base_spans
            )
            added = sum(map(len, new.values()))
            values["new_unreachable_lines"] = added
            threshold = int(ctx.policy.threshold("GCR-001", "added_unreachable_lines"))
            gated = added >= threshold and added > 0
            if gated:
                findings.append(_gate_finding(ctx, new, spans, threshold))
            # Introduced by the change, and not already reported by the gate rule.
            ordered = {path: sorted(lines) for path, lines in new.items()}
            touched = touch_test(ctx)
            listed = [
                s
                for s in spans
                if (
                    not gated and meets(ordered.get(s.path, ()), s.start_line, s.end_line)
                    if s.provable
                    else touched(s)
                )
            ]
        listed = sorted(listed, key=lambda s: (not s.provable, s.path, s.start_line, s.kind))
        findings += [_span_finding(ctx, s) for s in listed[:_MAX_FINDINGS]]
        if len(listed) > _MAX_FINDINGS:
            message = f"{len(listed) - _MAX_FINDINGS} further span(s) not listed"
            notes.append(Note(code="FINDINGS_TRUNCATED", message=message, metric=self.abbr))
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            score=scoring.score_gcr(count, total),
            values=values,
            findings=findings,
            notes=notes,
        )


METRIC = GcrMetric()
