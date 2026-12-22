"""Helpers shared by the renderers.

Messages, paths, symbols and evidence come from the analysed change and are hostile
input: every renderer passes them through here before escaping for its own format.
"""

from __future__ import annotations

import os
import tempfile
import unicodedata
from collections.abc import Iterable
from pathlib import Path

from caliper.schema.v1_1 import Finding, Report, Severity, Verdict

# Control, format (includes bidi overrides and zero-width), surrogate, private, line and
# paragraph separators.
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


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


def counts_line(report: Report) -> str:
    """``2 blocking, 1 review, 4 warnings``; ``no findings`` when empty."""
    labels = {
        Severity.BLOCK: ("blocking", "blocking"),
        Severity.REVIEW: ("review", "review"),
        Severity.WARNING: ("warning", "warnings"),
        Severity.INFO: ("note", "notes"),
    }
    parts = []
    for severity, (one, many) in labels.items():
        count = len(by_severity(report.findings, severity))
        if count:
            parts.append(f"{count} {one if count == 1 else many}")
    return ", ".join(parts) or "no findings"


def short_ref(ref: str) -> str:
    """Abbreviate commit ids, leave ``worktree`` alone."""
    return ref[:12] if len(ref) >= 40 else ref


def next_step(report: Report) -> str:
    """What the reader should do now, in one or two sentences."""
    effective = report.enforcement.effective_verdict
    if report.verdict is Verdict.BLOCK and effective is Verdict.BLOCK:
        step = "Fix the blocking findings, then run the gate again. They cannot be approved away."
    elif report.verdict is Verdict.INCOMPLETE:
        step = (
            "Part of the analysis did not run, so this change is not verified. "
            "Fix the failing engine (`caliper doctor`) and run the gate again."
        )
    elif effective is Verdict.REVIEW:
        if report.enforcement.approved:
            step = "A human has signed off the review findings."
        else:
            step = "A senior engineer or code owner has to review and approve this change."
    else:
        step = "No blocking or review findings. Continue with the normal merge process."
    if report.enforcement.mode.value == "shadow" and report.verdict is not Verdict.PASS:
        step += " Shadow mode: nothing is enforced yet."
    return step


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
