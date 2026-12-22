"""SC: semantic and token clone ratio (SDD 5.1.2)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.engines.clones import ClonePair, CloneReport, Region
from caliper.engines.staging import ECMA, source_files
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

__all__ = ["METRIC", "ScMetric"]

_MAX_PAIRS = 25
_SNIPPET_LINES = 8
_REMEDIATION = "Extract the shared code into one function or module and call it from both places."


def _blocks(lines: set[int]) -> list[tuple[int, int]]:
    """Contiguous runs of line numbers."""
    blocks: list[tuple[int, int]] = []
    for line in sorted(lines):
        if blocks and line == blocks[-1][1] + 1:
            blocks[-1] = (blocks[-1][0], line)
        else:
            blocks.append((line, line))
    return blocks


def _snippet(ctx: AnalysisContext, path: str, start: int, end: int) -> str:
    lines = (ctx.head.read(path) or b"").decode("utf-8", "replace").split("\n")
    return "\n".join(lines[start - 1 : min(end, start + _SNIPPET_LINES - 1)])


def _partner(pairs: list[ClonePair], path: str, lines: set[int]) -> Region | None:
    """The other side of the longest pair covering any of ``lines`` in ``path``."""
    for pair in sorted(pairs, key=lambda p: (-p.tokens, p)):
        for own, other in ((pair.first, pair.second), (pair.second, pair.first)):
            if own.path == path and any(own.start_line <= n <= own.end_line for n in lines):
                return other
    return None


def _new_duplication(
    ctx: AnalysisContext, report: CloneReport, total: int, threshold: int
) -> Finding:
    locations = []
    for path, lines in sorted(report.new.items()):
        other = _partner(report.pairs, path, lines)
        start, end = max(_blocks(lines), key=lambda b: (b[1] - b[0], -b[0]))
        locations.append(
            {
                "path": path,
                "start_line": start,
                "end_line": end,
                "new_lines": len(lines),
                "duplicates": None
                if other is None
                else {"path": other.path, "start_line": other.start_line},
            }
        )
    worst = max(locations, key=lambda item: item["new_lines"])
    path, start, end = str(worst["path"]), worst["start_line"], worst["end_line"]
    return ctx.finding(
        "SC-001",
        f"the change adds {total} duplicated lines",
        path=path,
        start_line=start,
        end_line=end,
        value=total,
        threshold=threshold,
        evidence={"locations": locations, "snippet": _snippet(ctx, path, start, end)},
        remediation=_REMEDIATION,
    )


def _pair_finding(
    ctx: AnalysisContext, pair: ClonePair, scope: set[str], *, semantic: bool
) -> Finding:
    own, other = pair.first, pair.second
    if own.path not in scope:
        own, other = other, own
    kind = "nearly identical structure" if semantic else "token clone"
    return ctx.finding(
        "SC-002",
        f"{kind}: also in {other.path} lines {other.start_line}-{other.end_line}",
        path=own.path,
        start_line=own.start_line,
        end_line=own.end_line,
        value=pair.tokens,
        confidence=Confidence.LOW if semantic else Confidence.HIGH,
        evidence={
            "other_path": other.path,
            "type": "3" if semantic else "1-2",
            "snippet": _snippet(ctx, own.path, own.start_line, own.end_line),
        },
        remediation=_REMEDIATION,
    )


class ScMetric:
    abbr = "SC"
    pillar = Pillar.P1_STRUCTURAL
    scopes = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines = ("clones", "pmd")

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
        results = hub.run_many(self.engines)
        native, pmd = results["clones"], results["pmd"]
        pmd_required = ctx.policy.engine("pmd").required and ctx.profile != "mcp"
        failed = [] if native.data is not None else [native]
        if pmd.status.is_failure and pmd_required:
            failed.append(pmd)
        if failed or native.data is None:
            return self._incomplete(
                ctx, [(r.engine, f"{r.status.value}: {r.detail}") for r in failed]
            )

        notes: list[Note] = []
        report: CloneReport = native.data
        if pmd.data is not None:
            detector = f"pmd-cpd {pmd.version or ''} (Type 1) + native (Type 2)"
            report = report.with_exact_pairs(pmd.data.pairs, detector)
            notes += [
                Note(code="PMD_UNPARSED", message="PMD could not tokenise", metric="SC", path=p)
                for p in pmd.data.unparsed
            ]
        elif pmd.status.is_failure:
            message = f"PMD not used ({pmd.status.value}); the native detector ran"
            notes.append(Note(code="CLONE_DETECTOR", message=message, metric=self.abbr))
        if ctx.profile == "mcp" and ctx.mode is Scope.PR_DIFF:
            message = "mcp profile: compared with the changed files and likely sources only"
            notes.append(Note(code="CLONE_CORPUS", message=message, metric=self.abbr))

        total = sum(m.sloc for p in paths if (m := ctx.head_module(p)) is not None)
        duplicated = sum(len(report.duplicated.get(p, ())) for p in paths)
        semantic = sum(len(report.semantic.get(p, ())) for p in paths)
        weight = ctx.policy.metrics.sc.semantic_weight
        values: dict[str, object] = {
            "detector": report.detector,
            "total_loc": total,
            "duplicated_lines": duplicated,
            "semantic_duplicated_lines": semantic,
            "clone_ratio": round(scoring.clone_ratio(duplicated, total, semantic, weight), 6),
            "clone_pairs": len(report.pairs),
            "compared_files": report.compared_files,
        }

        scope = set(paths)
        findings: list[Finding] = []
        if ctx.mode is Scope.PR_DIFF:
            added = sum(len(lines) for lines in report.new.values())
            values["new_duplicated_lines"] = added
            threshold = int(ctx.policy.threshold("SC-001", "new_duplicated_lines"))
            if added >= threshold and added:
                findings.append(_new_duplication(ctx, report, added, threshold))
        longest = sorted(report.pairs, key=lambda p: (-p.tokens, p))
        findings += [_pair_finding(ctx, p, scope, semantic=False) for p in longest[:_MAX_PAIRS]]
        findings += [
            _pair_finding(ctx, p, scope, semantic=True) for p in report.semantic_pairs[:_MAX_PAIRS]
        ]
        hidden = max(0, len(longest) - _MAX_PAIRS) + max(0, len(report.semantic_pairs) - _MAX_PAIRS)
        if hidden:
            message = f"{hidden} further clone pair(s) not listed"
            notes.append(Note(code="FINDINGS_TRUNCATED", message=message, metric=self.abbr))
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            score=scoring.score_sc(duplicated, total, semantic, weight),
            values=values,
            findings=findings,
            notes=notes,
        )

    def _incomplete(self, ctx: AnalysisContext, causes: list[tuple[str, str]]) -> MetricResult:
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            status=MetricStatus.INCOMPLETE,
            notes=[
                Note(code="INCOMPLETE", message=f"{engine}: {detail}", metric=self.abbr)
                for engine, detail in causes
            ],
        )


METRIC = ScMetric()
