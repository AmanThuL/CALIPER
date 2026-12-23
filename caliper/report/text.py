"""Short terminal output: verdict, triggers with file and line, next step."""

from __future__ import annotations

from caliper.report.common import (
    counts_line,
    excluded_line,
    headline,
    location,
    next_step,
    one_line,
    open_suspects,
    short_ref,
)
from caliper.schema.v1_1 import Report, Severity, Verdict

_MAX_PER_RULE = 5


def render_text(report: Report) -> str:
    enforcement = report.enforcement
    refs = f"{short_ref(report.base)} to " if report.base else ""
    summary = f"{counts_line(report)}; {report.coverage.analysed_files} file(s) analysed"
    if suspects := open_suspects(report):
        summary += "; suspects not confirmed"
    lines = [
        f"{headline(report)}  ({summary})",
        f"{report.mode.value} {one_line(refs + short_ref(report.head))}",
    ]
    if enforcement.effective_verdict is not report.verdict:
        lines.append(f"counted as {enforcement.effective_verdict.value} (rules not enforced yet)")
    for trigger in report.triggers:
        if trigger.band is Verdict.INCOMPLETE:
            continue
        found = [
            f
            for f in report.findings
            if f.rule_id == trigger.rule_id and f.severity in (Severity.BLOCK, Severity.REVIEW)
        ]
        for finding in found[:_MAX_PER_RULE]:
            where = one_line(location(finding), 200)
            prefix = f"{where}  " if where else ""
            lines.append(
                f"  {trigger.band.value:6} {finding.rule_id}  {prefix}"
                f"{one_line(finding.message, 200)}"
            )
        if len(found) > _MAX_PER_RULE:
            lines.append(f"         {trigger.rule_id}: {len(found) - _MAX_PER_RULE} more")
    lines.extend(
        f"  INCOMPLETE {one_line(c.engine, 60)}: {one_line(c.detail or c.code, 200)}"
        for c in report.incomplete
    )
    lines.extend(f"  not confirmed here, CI will: {one_line(s)}" for s in suspects)
    if excluded := excluded_line(report, lambda path: one_line(path, 200)):
        lines.append(f"  not analysed (excluded): {excluded}")
    coverage = report.coverage
    if coverage.unsupported_languages:
        counts = ", ".join(f"{n} {k}" for k, n in sorted(coverage.unsupported_languages.items()))
        lines.append(f"  not analysed (unsupported language): {one_line(counts)}")
    lines.append(f"Next: {next_step(report)}")
    lines.append(f"exit code {enforcement.exit_code} ({enforcement.mode.value})")
    return "\n".join(lines) + "\n"
