"""Markdown pull-request comment: verdict, then what to do, then the evidence.

Analysed text is only ever emitted inside code spans, fenced blocks or fully escaped,
and ``@`` mentions, issue references and links in it are broken.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from caliper.report.common import (
    by_severity,
    clip,
    counts_line,
    excluded_line,
    gating_groups,
    headline,
    location,
    next_step,
    one_line,
    short_ref,
    unenforced_line,
    unverified_packages,
    visible,
)
from caliper.report.remediation import recipe
from caliper.report.routing import route_review
from caliper.schema.v1_1 import Finding, Report, Severity, Verdict

COMMENT_MARKER = "<!-- caliper:report -->"
"""First line of the comment; CI finds it to update the comment in place."""
COMMENT_LIMIT = 65_536
_ZWSP = "\u200b"
_PUNCTUATION = re.compile(r"([\\`*_\[\]()#|~$])")
_AUTOLINKS = (
    (re.compile(r"://"), f":{_ZWSP}//"),
    (re.compile(r"(?i)\bwww\."), f"www{_ZWSP}."),
    (re.compile(r"@"), f"@{_ZWSP}"),
    (re.compile(r"#(?=\d)"), f"#{_ZWSP}"),
    (re.compile(r"(?i)\bgh-(?=\d)"), f"GH-{_ZWSP}"),
)
_RESERVE = 400
_MAX_CAUSES = 20
_MAX_UNVERIFIED = 10


def escape(text: str, limit: int = 500) -> str:
    """Untrusted text as inline prose that renders literally."""
    out = one_line(text, limit).replace("&", "&amp;")
    out = _PUNCTUATION.sub(r"\\\1", out)
    out = out.replace("<", "&lt;").replace(">", "&gt;")
    for pattern, replacement in _AUTOLINKS:
        out = pattern.sub(replacement, out)
    return out


def code(text: str, limit: int = 300) -> str:
    """Untrusted text as a code span."""
    value = one_line(text, limit) or " "
    longest = max((len(run) for run in re.findall(r"`+", value)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _fenced(text: str, indent: str) -> str:
    lines = visible(clip(text, 600), newlines=True).split("\n")[:8]
    longest = max((len(run) for run in re.findall(r"`+", "\n".join(lines))), default=0)
    fence = "`" * max(3, longest + 1)
    return "".join(f"{indent}{line}\n" for line in (fence, *lines, fence))


def _measure(finding: Finding) -> str:
    # A text value without a limit (a CWE id, a name) is not a measurement.
    if finding.value is None or (isinstance(finding.value, str) and finding.threshold is None):
        return ""
    limit = "" if finding.threshold is None else f", limit {escape(str(finding.threshold), 60)}"
    return f" (measured {escape(str(finding.value), 60)}{limit})"


def _entry(finding: Finding) -> str:
    where = location(finding)
    at = f" {code(where)}" if where else ""
    text = f"- **{finding.rule_id} {finding.code}**{at}: {escape(finding.message)}"
    text += f"{_measure(finding)}\n"
    if finding.remediation:
        text += f"  Hint: {escape(finding.remediation)}\n"
    snippet = finding.evidence.get("snippet")
    if isinstance(snippet, str) and snippet.strip():
        text += "\n" + _fenced(snippet, "  ")
    return text


def _short_entry(finding: Finding) -> str:
    where = location(finding)
    at = f" {code(where, 200)}" if where else ""
    return f"- {finding.rule_id}{at}: {escape(finding.message, 200)}\n"


def _header(report: Report) -> str:
    coverage = report.coverage
    mode = report.enforcement.mode.value
    text = f"{COMMENT_MARKER}\n## Caliper verdict: {headline(report)}\n\n"
    text += f"**{counts_line(report)}** in {coverage.analysed_files} analysed file(s)"
    text += f" · enforcement: {mode}\n\n"
    if explained := unenforced_line(report):
        text += f"**Not enforced:** {explained}\n\n"
    text += f"### What to do\n\n{next_step(report, code)}\n\n"
    for trigger in report.triggers:
        if trigger.band is Verdict.INCOMPLETE:
            continue
        times = f" ({trigger.count}x)" if trigger.count > 1 else ""
        soft = "" if trigger.enforced else " (would block, not enforced)"
        text += f"- **{trigger.rule_id}**{times}{soft}: {recipe(trigger.rule_id).summary}\n"
    if report.triggers:
        text += "\n"
    if report.incomplete:
        text += "### Analysis that did not complete\n\n"
        for cause in report.incomplete[:_MAX_CAUSES]:
            text += f"- {code(cause.engine, 60)} ({cause.criticality.value}): "
            text += f"{escape(cause.detail or cause.code, 300)}\n"
        if len(report.incomplete) > _MAX_CAUSES:
            text += f"- and {len(report.incomplete) - _MAX_CAUSES} more\n"
        text += "\n"
    if excluded := excluded_line(report, lambda path: code(path, 200)):
        text += f"**Changed but not analysed (excluded):** {excluded}\n\n"
    if gaps := unverified_packages(report):
        text += "**Packages and APIs that were not verified:**\n\n"
        for note in gaps[:_MAX_UNVERIFIED]:
            where = f"{code(note.path, 200)}: " if note.path else ""
            text += f"- {where}{escape(note.message, 300)}\n"
        if len(gaps) > _MAX_UNVERIFIED:
            text += f"- and {len(gaps) - _MAX_UNVERIFIED} more\n"
        text += "\n"
    return text


def _routing(report: Report, codeowners: str | None) -> str:
    routes = route_review(report, codeowners)
    if not routes:
        return ""
    text = "### Review routing\n\n"
    for route in routes:
        owners = ", ".join(code(o, 80) for o in route.owners[:8])
        suffix = f": {owners}" if owners else ""
        text += f"- {route.role} for {', '.join(route.rules)}{suffix}\n"
    return text + "\n"


def _score(value: float | None) -> str:
    return "not measured" if value is None else f"{value:.2f}"


def _profile(report: Report) -> str:
    profile = report.profile
    rows = (
        ("P1 Structural", profile.p1_struct),
        ("P2 Agentic drift", profile.p2_agentic),
        ("P3 Security", profile.p3_security),
        ("P4 Integrity", profile.p4_integrity),
        ("Caliper index", profile.caliper_index),
    )
    table = "".join(f"| {name} | {_score(value)} |\n" for name, value in rows)
    return (
        f"<details><summary>Quality profile ({profile.label}; never affects the verdict)"
        f"</summary>\n\n| Axis | Score (0-5) |\n| :- | -: |\n{table}\n</details>\n\n"
    )


def _coverage(report: Report) -> str:
    coverage = report.coverage
    lines = [
        f"- {coverage.analysed_files} of {coverage.total_files} file(s) analysed, "
        f"{coverage.excluded_files} excluded"
    ]
    if coverage.unsupported_languages:
        counts = ", ".join(f"{n} {k}" for k, n in sorted(coverage.unsupported_languages.items()))
        lines.append(f"- **Not analysed (unsupported language):** {escape(counts)}")
    if coverage.skipped_files:
        files = ", ".join(code(p, 120) for p in coverage.skipped_files[:10])
        lines.append(f"- **Skipped:** {files} ({len(coverage.skipped_files)} total)")
    failed = [e for e in report.engines if e.status.is_failure]
    if failed:
        names = ", ".join(f"{code(e.name, 40)} {e.status.value}" for e in failed)
        lines.append(f"- Engines that did not run: {names}")
    body = "\n".join(lines)
    return f"<details><summary>Coverage and engines</summary>\n\n{body}\n\n</details>\n\n"


def _footer(report: Report) -> str:
    base = f"{code(short_ref(report.base))} to " if report.base else ""
    return (
        f"<sub>Caliper {report.tool_version} · schema {report.schema_version} · "
        f"{base}{code(short_ref(report.head))} · exit code {report.enforcement.exit_code}</sub>\n"
    )


class _Budget:
    """Appends whole blocks while they fit, so the comment is never cut inside markup."""

    def __init__(self, room: int) -> None:
        self.room = room
        self.parts: list[str] = []

    def add(self, text: str) -> bool:
        if len(text) > self.room:
            return False
        self.parts.append(text)
        self.room -= len(text)
        return True

    def add_list(self, opening: str, entries: Iterable[str], closing: str) -> int:
        """Add a list, returning how many entries did not fit."""
        pending = list(entries)
        if not pending or len(opening) + len(closing) + len(pending[0]) > self.room:
            return len(pending)
        self.add(opening)
        self.room -= len(closing)
        added = 0
        for entry in pending:
            if not self.add(entry):
                break
            added += 1
        self.parts.append(closing)
        return len(pending) - added


def render_markdown(
    report: Report, *, codeowners: str | None = None, limit: int = COMMENT_LIMIT
) -> str:
    """A comment of at most ``limit`` characters."""
    header, footer = _header(report), _footer(report)
    budget = _Budget(limit - len(header) - len(footer) - _RESERVE)
    omitted = 0
    for title, found in gating_groups(report):
        entries = [_entry(f) for f in found]
        omitted += budget.add_list(f"### {title}\n\n", entries, "\n")
    budget.add(_routing(report, codeowners))
    others = by_severity(report.findings, Severity.WARNING, Severity.INFO)
    omitted += budget.add_list(
        f"<details><summary>Warnings and notes ({len(others)})</summary>\n\n",
        [_short_entry(f) for f in others],
        "\n</details>\n\n",
    )
    budget.add(_coverage(report))
    budget.add(_profile(report))
    tail = f"_{omitted} finding(s) not shown here; see the full report._\n\n" if omitted else ""
    text = header + "".join(budget.parts) + tail + footer
    # Only reachable with a limit smaller than the header itself.
    return text if len(text) <= limit else clip(text, limit)
