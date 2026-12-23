"""PRV: PR scope and description compliance (SDD 5.5). A sub-metric: no score."""

from __future__ import annotations

from caliper.engines.hub import EngineHub
from caliper.ingest.context import AnalysisContext
from caliper.integrity import prv
from caliper.schema.v1_1 import Finding, MetricResult, MetricStatus, Note, Pillar, Scope


class PrCompliance:
    abbr = "PRV"
    pillar = Pillar.P4_INTEGRITY
    scopes = frozenset({Scope.PR_DIFF})
    engines: tuple[str, ...] = ()

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:  # noqa: ARG002
        def not_applicable(reason: str) -> MetricResult:
            return MetricResult.not_run(
                self.abbr, self.pillar, ctx.mode, reason, MetricStatus.NOT_APPLICABLE
            )

        if ctx.mode not in self.scopes:
            return not_applicable("PR compliance is judged on a change only")
        result = prv.check(ctx)
        if not result.has_metadata:
            return not_applicable("no pull request title, description or declared scope")

        findings: list[Finding] = []
        notes: list[Note] = []

        def note(code: str, message: str) -> None:
            notes.append(Note(code=code, message=message, metric=self.abbr))

        if result.title_conventional is False:
            findings.append(
                ctx.finding(
                    "PRV-001",
                    f"title is not a Conventional Commit: {ctx.pr.title.strip()!r}",
                    evidence={"snippet": ctx.pr.title.strip()},
                    remediation="Use `type(scope): summary`, for example `fix(parser): handle empty input`.",
                )
            )
        elif result.title_conventional is None:
            note("PR_TITLE_MISSING", "no title to check")
        if not result.has_description:
            note("PR_DESCRIPTION_MISSING", "the pull request has no description")
        limit = ctx.policy.metrics.prv.max_changed_files
        if result.out_of_scope:
            findings.append(
                ctx.finding(
                    "PRV-002",
                    f"{len(result.out_of_scope)} changed file(s) are outside the declared scope",
                    value=len(result.out_of_scope),
                    threshold=0,
                    evidence={
                        "files": prv.listed(result.out_of_scope),
                        "declared": list(result.declared_scope),
                    },
                    remediation="Split the unrelated changes out, or declare them in the scope.",
                )
            )
        elif not result.declared_scope:
            note("PR_SCOPE_UNDECLARED", "no declared scope to compare the changed files with")
        if result.changed_files > limit:
            findings.append(
                ctx.finding(
                    "PRV-002",
                    f"{result.changed_files} files changed, more than {limit}",
                    value=result.changed_files,
                    threshold=limit,
                    evidence={"reason": "too many files"},
                    remediation="Split the change into reviewable pull requests.",
                )
            )
        ratio = result.test_ratio
        minimum = ctx.policy.metrics.prv.min_test_to_code_ratio
        if ratio is not None and ratio < minimum:
            findings.append(
                ctx.finding(
                    "PRV-003",
                    f"{result.test_lines} test line(s) for {result.production_lines} production line(s)",
                    value=round(ratio, 3),
                    threshold=minimum,
                    evidence={"reason": "low test ratio"},
                    remediation="Add tests for the new behaviour.",
                )
            )
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            values={
                "title_conventional": result.title_conventional,
                "has_description": result.has_description,
                "changed_files": result.changed_files,
                "files_out_of_scope": len(result.out_of_scope),
                "production_lines_added": result.production_lines,
                "test_lines_added": result.test_lines,
                "test_to_code_ratio": None if ratio is None else round(ratio, 3),
                "agent": ctx.pr.agent,
            },
            findings=findings,
            notes=notes,
        )


METRIC = PrCompliance()
