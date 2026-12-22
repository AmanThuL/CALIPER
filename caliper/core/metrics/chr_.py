"""CHR: 14-day code churn (SDD 5.2.4), with the PR-mode historical hotspot note."""

from __future__ import annotations

from datetime import UTC, datetime

from caliper.core.scoring import churn_ratio, score_chr
from caliper.engines.history import HistoryData
from caliper.engines.hub import EngineHub
from caliper.history.churn import ChurnResult
from caliper.ingest.context import AnalysisContext
from caliper.schema.v1_1 import EngineStatus, MetricResult, MetricStatus, Note, Pillar, Scope

__all__ = ["METRIC", "ChurnMetric"]


class ChurnMetric:
    abbr = "CHR"
    pillar = Pillar.P2_AGENTIC
    # Not FULL_REPO: `scan --full --window` computes it from a longitudinal context.
    scopes = frozenset({Scope.LONGITUDINAL, Scope.PR_DIFF})
    engines = ("history",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        result = hub.run("history")
        if ctx.mode is Scope.PR_DIFF:
            return self._pr(ctx, result.data, result.detail)
        if result.status is EngineStatus.SKIPPED:
            return self._no_score(result.detail)
        data: HistoryData | None = result.data
        if not result.ok or data is None or data.churn is None:
            return self._no_score(
                f"history analysis failed: {result.detail}", MetricStatus.INCOMPLETE
            )
        return self._longitudinal(ctx, data.churn)

    def _no_score(self, reason: str, status: MetricStatus = MetricStatus.NOT_RUN) -> MetricResult:
        return MetricResult.not_run(self.abbr, self.pillar, Scope.LONGITUDINAL, reason, status)

    def _pr(self, ctx: AnalysisContext, data: HistoryData | None, detail: str) -> MetricResult:
        result = self._no_score(
            "churn needs 14 days of history after authorship; a PR run only flags hotspots",
            MetricStatus.NOT_APPLICABLE,
        )
        if unavailable := data.unavailable if data else detail or "history engine failed":
            note = Note(code="HOTSPOTS_UNAVAILABLE", message=unavailable, metric=self.abbr)
            result.notes.append(note)
        if data is None or data.hotspots is None:
            return result
        settings = ctx.policy.metrics.chr
        findings = [
            ctx.finding(
                "CHR-002",
                f"{touched.path} is a historical hotspot: {touched.hotspot.churn} lines changed "
                f"in the last {data.hotspots.window_days} days (rank {touched.hotspot.rank} of "
                f"{data.hotspots.files_ranked} files)",
                path=touched.path,
                value=touched.hotspot.churn,
                threshold=f"top {settings.hotspot_top_percent:g}%",
                evidence={"window_days": data.hotspots.window_days},
                remediation="Review this change with extra care; the file is reworked often.",
            )
            for touched in data.touched
        ]
        result.findings = findings
        result.values = {"hotspots_touched": [t.path for t in data.touched]}
        return result

    def _longitudinal(self, ctx: AnalysisContext, churn: ChurnResult) -> MetricResult:
        baseline = ctx.policy.metrics.chr.baseline_churn
        ratio = churn_ratio(churn.reworked, churn.added) if churn.added else None
        values = {
            "added_loc": churn.added,
            "reworked_loc": churn.reworked,
            "churn_ratio": ratio,
            "censored_added_loc": churn.censored_added,
            "censored_reworked_loc": churn.censored_reworked,
            "censored_share": churn.censored_share,
            "window_days": churn.window_days,
            "horizon_days": churn.horizon_days,
            "baseline_churn": baseline,
            "commits_analysed": churn.commits,
            "end_commit": churn.end_commit,
            "end_date": datetime.fromtimestamp(churn.end_time, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "top_reworked_files": [[f.path, f.reworked, f.added] for f in churn.files],
        }
        notes = []
        if churn.censored_added:
            notes.append(
                Note(
                    code="CHURN_CENSORED",
                    metric=self.abbr,
                    message=f"{churn.censored_added} lines authored in the last "
                    f"{churn.horizon_days} days are not fully observed and are not scored "
                    f"({churn.censored_reworked} of them already reworked)",
                )
            )
        if ratio is None:
            notes.append(
                Note(
                    code="NO_OBSERVABLE_LINES",
                    metric=self.abbr,
                    message=f"no lines were authored in the {churn.window_days}-day window that "
                    f"ended {churn.horizon_days} days before the analysed commit",
                )
            )
            return MetricResult(
                abbr=self.abbr,
                pillar=self.pillar,
                scope=Scope.LONGITUDINAL,
                status=MetricStatus.NOT_APPLICABLE,
                values=values,
                notes=notes,
            )
        findings = []
        if ratio > baseline:
            findings.append(
                ctx.finding(
                    "CHR-001",
                    f"{churn.reworked} of {churn.added} lines ({ratio:.1%}) were reworked within "
                    f"{churn.horizon_days} days; tolerance is {baseline:.0%}",
                    value=round(ratio, 4),
                    threshold=baseline,
                    evidence={"horizon_days": churn.horizon_days},
                    remediation="Look at the most reworked files; settle design and tests before "
                    "merging code that is likely to be rewritten.",
                )
            )
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=Scope.LONGITUDINAL,
            score=score_chr(churn.reworked, churn.added, baseline),
            values=values,
            findings=findings,
            notes=notes,
        )


METRIC = ChurnMetric()
