"""SSD: static smell density (SDD 5.2.2)."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.engines.staging import ECMA, Smell, source_files
from caliper.schema.v1_1 import Finding, MetricResult, MetricStatus, Note, Pillar, Scope

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext

__all__ = ["METRIC", "SsdMetric"]

_MAX_FINDINGS = 200


def _finding(ctx: AnalysisContext, smell: Smell, major: bool) -> Finding:
    lines = (ctx.head.read(smell.path) or b"").decode("utf-8", "replace").split("\n")
    weight = "major" if major else "minor"
    return ctx.finding(
        "SSD-001",
        f"{weight} smell {smell.rule}: {smell.message}",
        path=smell.path,
        start_line=smell.line,
        end_line=smell.end_line,
        symbol=smell.rule,
        evidence={
            "rule": smell.rule,
            "weight": weight,
            "snippet": lines[smell.line - 1].strip() if smell.line <= len(lines) else "",
        },
        remediation="Simplify the flagged construct.",
    )


class SsdMetric:
    abbr = "SSD"
    pillar = Pillar.P2_AGENTIC
    scopes = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines = ("ruff", "biome")

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        python = source_files(ctx, self.abbr, "python")
        ecma = source_files(ctx, self.abbr, *ECMA)
        paths = [*python, *ecma]
        if not paths:
            return MetricResult.not_run(
                self.abbr,
                self.pillar,
                ctx.mode,
                "no source files in scope",
                MetricStatus.NOT_APPLICABLE,
            )
        needed = [name for name, files in (("ruff", python), ("biome", ecma)) if files]
        results = hub.run_many(needed)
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

        settings = ctx.policy.metrics.ssd
        major_rules = {*settings.ruff.major, *settings.biome.major}
        smells: list[Smell] = []
        notes: list[Note] = []
        for result in results.values():
            if result.data is None:
                continue
            smells += result.data.smells
            notes += [
                Note(
                    code="LINT_UNPARSED",
                    message=f"{result.engine} could not parse the file",
                    metric=self.abbr,
                    path=path,
                )
                for path in result.data.unparsed
            ]
        smells.sort()
        counts = Counter(smell.rule for smell in smells)
        major = sum(n for rule, n in counts.items() if rule in major_rules)
        minor = len(smells) - major
        kloc = sum(m.sloc for p in paths if (m := ctx.head_module(p)) is not None) / 1000

        # In a PR only smells on touched lines are reported; the density covers the files.
        reported = [s for s in smells if ctx.touches(s.path, s.line, s.end_line)]
        values: dict[str, object] = {
            "major": major,
            "minor": minor,
            "kloc": kloc,
            "density": round(scoring.smell_density(major, minor, kloc), 6),
            "by_rule": dict(sorted(counts.items())),
        }
        if ctx.mode is Scope.PR_DIFF:
            values["on_changed_lines"] = len(reported)
        if len(reported) > _MAX_FINDINGS:
            message = f"{len(reported) - _MAX_FINDINGS} further smell(s) not listed"
            notes.append(Note(code="FINDINGS_TRUNCATED", message=message, metric=self.abbr))
        reported.sort(key=lambda s: (s.rule not in major_rules, s))
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            score=scoring.score_ssd(major, minor, kloc),
            values=values,
            findings=[_finding(ctx, s, s.rule in major_rules) for s in reported[:_MAX_FINDINGS]],
            notes=notes,
        )


METRIC = SsdMetric()
