"""TIR: test integrity and anti-reward-hacking (SDD 5.4.1)."""

from __future__ import annotations

from caliper.core.scoring import score_tir, tir_penalty
from caliper.core.unread import touched
from caliper.core.verdict import PARSE_ERROR
from caliper.engines.hub import EngineHub
from caliper.ingest.context import AnalysisContext
from caliper.integrity import IntegrityReport
from caliper.schema.v1_1 import (
    Criticality,
    IncompleteCause,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Scope,
)


class TestIntegrity:
    abbr = "TIR"
    pillar = Pillar.P4_INTEGRITY
    scopes = frozenset({Scope.PR_DIFF})
    engines = ("integrity",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        def without_score(status: MetricStatus, reason: str) -> MetricResult:
            return MetricResult.not_run(self.abbr, self.pillar, ctx.mode, reason, status)

        if ctx.mode not in self.scopes:
            return without_score(
                MetricStatus.NOT_APPLICABLE, "test integrity is judged on a change only"
            )
        result = hub.run("integrity")
        if result.status.is_failure or (result.ok and result.data is None):
            return without_score(MetricStatus.INCOMPLETE, f"integrity engine: {result.detail}")
        if not result.ok:
            return without_score(MetricStatus.NOT_APPLICABLE, result.detail)
        report: IntegrityReport = result.data  # type: ignore[assignment]

        findings = [
            ctx.finding(
                issue.rule_id,
                issue.message,
                path=issue.path,
                start_line=issue.line,
                end_line=issue.end_line if issue.line else None,
                symbol=issue.symbol,
                value=issue.count,
                confidence=issue.confidence,
                evidence=issue.evidence,
                remediation=issue.remediation,
            )
            for issue in report.issues
        ]
        counts = {
            "n_oracle_hacks": report.count("TIR-001"),
            "n_deleted_assertions": report.count("TIR-002"),
            "n_skips": report.count("TIR-003"),
            "n_empty_tests": report.count("TIR-005"),
        }
        values: dict[str, object] = {
            **counts,
            "n_oracle_suspects": report.count("TIR-004"),
            "penalty": tir_penalty(**counts),
            "test_files_changed": report.test_files,
            "new_tests": report.new_tests,
        }
        notes = list(report.notes)
        incomplete = []
        for edited in (True, False):
            paths = [p for p in report.unanalysed if touched(ctx, p) is edited]
            if not paths:
                continue
            detail = f"files could not be analysed: {', '.join(paths[:5])}"
            notes.append(Note(code="INCOMPLETE", message=detail, metric=self.abbr))
            # A person can read what the parser cannot, but not a file of any size.
            readable = ctx.parse_failures.issuperset(paths)
            incomplete.append(
                IncompleteCause(
                    engine="integrity",
                    code=PARSE_ERROR if readable else "ENGINE_FAILURE",
                    criticality=Criticality.SECURITY if edited else Criticality.ADVISORY,
                    detail=detail,
                )
            )
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            status=MetricStatus.INCOMPLETE if incomplete else MetricStatus.OK,
            score=None if incomplete else score_tir(**counts),
            values=values,
            findings=findings,
            notes=notes,
            incomplete=incomplete,
        )


METRIC = TestIntegrity()
