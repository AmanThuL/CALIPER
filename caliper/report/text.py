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
    unenforced_line,
    unverified_packages,
)
from caliper.schema.v1_1 import Report, Severity, Verdict

_MAX_PER_RULE = 5
_MAX_UNVERIFIED = 6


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
    if explained := unenforced_line(report):
        lines.append(explained)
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
            if not trigger.enforced:
                prefix = f"(would block, not enforced)  {prefix}"
            band = trigger.band if trigger.enforced else Verdict.REVIEW
            lines.append(
                f"  {band.value:6} {finding.rule_id}  {prefix}{one_line(finding.message, 200)}"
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
    gaps = unverified_packages(report)
    for note in gaps[:_MAX_UNVERIFIED]:
        where = f"{one_line(note.path, 200)}  " if note.path else ""
        lines.append(f"  not verified: {where}{one_line(note.message, 300)}")
    if len(gaps) > _MAX_UNVERIFIED:
        lines.append(f"  not verified: {len(gaps) - _MAX_UNVERIFIED} more, see the JSON report")
    coverage = report.coverage
    if coverage.unsupported_languages:
        counts = ", ".join(f"{n} {k}" for k, n in sorted(coverage.unsupported_languages.items()))
        lines.append(f"  not analysed (unsupported language): {one_line(counts)}")
    lines.append(f"Next: {next_step(report)}")
    lines.append(f"exit code {enforcement.exit_code} ({enforcement.mode.value})")
    return "\n".join(lines) + "\n"
