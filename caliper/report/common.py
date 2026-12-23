"""Helpers shared by the renderers.

Messages, paths, symbols and evidence come from the analysed change and are hostile
input: every renderer passes them through here before escaping for its own format.
"""

from __future__ import annotations

import os
import tempfile
import unicodedata
from collections.abc import Callable, Iterable
from pathlib import Path

from caliper.core.verdict import PARSE_ERROR
from caliper.schema.v1_1 import (
    Criticality,
    EnforcementMode,
    Finding,
    MetricStatus,
    Note,
    Report,
    Severity,
    Verdict,
)

# Control, format (includes bidi overrides and zero-width), surrogate, private, line and
# paragraph separators.
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
_MAX_EXCLUDED = 15
WOULD_BLOCK = "Would block, not enforced"
# Notes of the package check that say something else than "this was not checked".
_NOT_A_GAP = frozenset(
    {"NOT_APPLICABLE", "NOT_RUN", "UNDECLARED_IMPORT", "PACKAGE_WITHOUT_RELEASE"}
)


def visible(text: str, *, newlines: bool = False) -> str:
    """Replace characters that could hide or reorder text by a visible escape."""
    out = []
    for char in text:
        if char == "\n" and newlines:
            out.append(char)
        elif char in "\r\n\t":
            out.append(" ")
        elif unicodedata.category(char) in _HIDDEN:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return "".join(out)


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def one_line(text: str, limit: int = 300) -> str:
    return clip(visible(text), limit)


def location(finding: Finding) -> str:
    """``path:line``, the path alone, or an empty string."""
    if finding.path is None:
        return ""
    line = f":{finding.start_line}" if finding.start_line else ""
    return f"{finding.path}{line}"


def by_severity(findings: Iterable[Finding], *severities: Severity) -> list[Finding]:
    return [f for f in findings if f.severity in severities]


def is_unenforced(report: Report, finding: Finding) -> bool:
    """Whether a finding would block, but its rule is set to ``enforced: false``."""
    rules = report.enforcement.unenforced_rules
    return finding.severity is Severity.BLOCK and finding.rule_id in rules


def gating_groups(report: Report) -> list[tuple[str, list[Finding]]]:
    """Titled groups of the findings that need a person or a fix, empty ones left out."""
    blocks = by_severity(report.findings, Severity.BLOCK)
    groups = [
        ("Blocking", [f for f in blocks if not is_unenforced(report, f)]),
        (WOULD_BLOCK, [f for f in blocks if is_unenforced(report, f)]),
        ("Needs review", by_severity(report.findings, Severity.REVIEW)),
    ]
    return [(title, found) for title, found in groups if found]


def unenforced_line(report: Report) -> str:
    """Why findings of BLOCK rules do not block, empty when all of them do."""
    rules = report.enforcement.unenforced_rules
    if not rules:
        return ""
    names = " and ".join([", ".join(rules[:-1]), rules[-1]] if len(rules) > 1 else rules)
    return (
        f"{names} would block, but the policy does not enforce {'them' if len(rules) > 1 else 'it'} "
        "(`enforced: false`): the findings count as review."
    )


def counts_line(report: Report) -> str:
    """``2 blocking, 1 review, 4 warnings``; ``no findings`` when empty."""
    blocks = by_severity(report.findings, Severity.BLOCK)
    softened = sum(is_unenforced(report, f) for f in blocks)
    labels = {
        Severity.REVIEW: ("review", "review"),
        Severity.WARNING: ("warning", "warnings"),
        Severity.INFO: ("note", "notes"),
    }
    parts = [f"{len(blocks) - softened} blocking"] if len(blocks) > softened else []
    if softened:
        parts.append(f"{softened} would block (not enforced)")
    for severity, (one, many) in labels.items():
        count = len(by_severity(report.findings, severity))
        if count:
            parts.append(f"{count} {one if count == 1 else many}")
    return ", ".join(parts) or "no findings"


def short_ref(ref: str) -> str:
    """Abbreviate commit ids, leave ``worktree`` alone."""
    return ref[:12] if len(ref) >= 40 else ref


_NO_METRIC = "no metric"


def restricted_to(report: Report) -> str:
    """The metrics a run was limited to, empty for the full gate."""
    if not any(note.code == "METRICS_RESTRICTED" for note in report.notes):
        return ""
    ran = [a for a, m in report.metrics.items() if m.status is not MetricStatus.NOT_RUN]
    return ", ".join(ran) or _NO_METRIC


def headline(report: Report) -> str:
    """The verdict with what it does not cover, so that it cannot be quoted without it."""
    names = restricted_to(report)
    text = report.verdict.value
    if names:
        text += f" for {names}" + (" only" if names != _NO_METRIC else "")
    effective = report.enforcement.effective_verdict
    return text if effective is report.verdict else f"{text}, counted as {effective.value}"


def excluded_line(report: Report, quote: Callable[[str], str]) -> str:
    """The changed files that were excluded from analysis, empty when there are none."""
    paths = sorted({n.path for n in report.notes if n.code == "EXCLUDED_CHANGE" and n.path})
    if not paths:
        return ""
    names = ", ".join(quote(p) for p in paths[:_MAX_EXCLUDED])
    more = len(paths) - _MAX_EXCLUDED
    return names + (f" (+{more} more)" if more > 0 else "")


def open_suspects(report: Report) -> list[str]:
    """What an engine suspected but this profile did not confirm."""
    return [n.message for n in report.notes if n.code == "SUSPECTS_UNCONFIRMED"]


def unverified_packages(report: Report) -> list[Note]:
    """What the package check did not cover: names first, then library APIs.

    A clean result must not be read as covering these.
    """
    phr = report.metrics.get("PHR")
    notes = phr.notes if phr is not None else []
    found = [n for n in notes if n.code not in _NOT_A_GAP]
    return sorted(found, key=lambda n: (n.code.startswith("API_"), n.code, n.path or "", n.message))


def _incomplete_steps(report: Report, quote: Callable[[str], str]) -> list[str]:
    steps = []
    unparsed = [c for c in report.incomplete if c.code == PARSE_ERROR]
    oversized = [c for c in report.incomplete if c.engine == "parser" and c not in unparsed]
    accepted = any(n.code == "PARSE_ERROR_APPROVED" for n in report.notes)
    for cause in unparsed:
        text = f"Caliper could not parse every file ({quote(cause.detail)})"
        if cause.criticality is not Criticality.SECURITY:
            steps.append(f"{text}; what these files contain is not verified.")
        elif accepted:
            steps.append(f"{text}. The human approval covers these files.")
        else:
            steps.append(
                f"{text}. Fix the syntax error. If the file is valid, or broken on purpose, a "
                "person has to read it and approve the change."
            )
    steps += [
        f"A file is too large to analyse ({quote(cause.detail)}). Split it, or raise the limit "
        "in the policy on the base branch."
        for cause in oversized
    ]
    if len(unparsed) + len(oversized) < len(report.incomplete):
        step = (
            "Part of the analysis did not run, so this change is not verified. "
            "Fix the failing engine (`caliper doctor`) and run the gate again."
        )
        if report.enforcement.approved:
            step += " An approval does not replace it."
        steps.append(step)
    return steps


def next_step(report: Report, quote: Callable[[str], str] = one_line) -> str:
    """What the reader should do now. Every reason that applies is named.

    ``quote`` renders the file names and symbols in it, which come from the change.
    """
    enforcement = report.enforcement
    blocked = enforcement.effective_verdict is Verdict.BLOCK
    steps = []
    if blocked:
        steps.append(
            "Fix the blocking findings, then run the gate again. They cannot be approved away."
        )
    steps += _incomplete_steps(report, quote)
    # An unenforced BLOCK rule counts as REVIEW.
    needs_review = any(
        t.band is Verdict.REVIEW or (t.band is Verdict.BLOCK and not t.enforced)
        for t in report.triggers
    )
    if needs_review and not blocked:
        steps.append(
            "A human has signed off the review findings."
            if enforcement.approved
            else "A senior engineer or code owner has to review and approve this change."
        )
    names, suspects = restricted_to(report), open_suspects(report)
    if suspects:
        steps.append(
            f"Check {quote('; '.join(suspects))}: Caliper suspects that this does not exist, "
            "but does not confirm it here. The gate in CI does, and asks for review then."
        )
    if names:
        ran = "No metric ran." if names == _NO_METRIC else f"Only {names} ran."
        steps.append(f"{ran} Run the full gate before you rely on this verdict.")
    if not steps:
        steps.append("No blocking or review findings. Continue with the normal merge process.")
    if enforcement.mode is EnforcementMode.SHADOW and report.verdict is not Verdict.PASS:
        steps.append("Shadow mode: nothing is enforced yet.")
    return " ".join(steps)


def write_atomic(path: Path, text: str) -> None:
    """Write through a temporary file so readers never see a partial report.

    Replacing the target also means a symlink planted at ``path`` is not followed.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".caliper-", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        Path(temporary).chmod(0o644)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
