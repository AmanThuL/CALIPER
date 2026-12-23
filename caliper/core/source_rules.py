"""Pipeline findings about source that no analysis can vouch for: CFG-003 and CFG-004."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from caliper.ingest.context import AnalysisContext
from caliper.ingest.links import SuspiciousLink, suspicious_links
from caliper.ingest.obscured import Obscured, obscured_sources
from caliper.schema.v1_1 import Finding

_MAX_FINDINGS = 20
_MAX_EVIDENCE_FILES = 200

_OBSCURED_REMEDIATION = (
    "Write the code as it runs: line feeds as line ends, UTF-8 without a declaration of "
    "another encoding, plain identifiers, and escapes such as \\u202e for control characters "
    "inside strings. If the text has to stay, a person must approve it after reading the "
    "decoded form."
)
_LINK_REMEDIATION = (
    "Read what the link leads to: Caliper does not follow links, so none of that code was "
    "analysed through it. Prefer a regular file or a declared dependency."
)


def _capped[T: (Obscured, SuspiciousLink)](
    ctx: AnalysisContext,
    rule_id: str,
    items: Sequence[T],
    finding: Callable[[T], Finding],
    remediation: str,
) -> list[Finding]:
    """One finding per item, and a single one for whatever exceeds the limit."""
    findings = [finding(item) for item in items[:_MAX_FINDINGS]]
    if rest := items[_MAX_FINDINGS:]:
        files = sorted({item.path for item in rest})
        findings.append(
            ctx.finding(
                rule_id,
                f"{len(rest)} more of the same in {len(files)} file(s)",
                value=len(rest),
                evidence={"files": files[:_MAX_EVIDENCE_FILES]},
                remediation=remediation,
            )
        )
    return findings


def obscured_findings(ctx: AnalysisContext) -> list[Finding]:
    """CFG-003: changed source that does not read as it executes."""

    def finding(item: Obscured) -> Finding:
        return ctx.finding(
            "CFG-003",
            f"{item.path}:{item.line} {item.detail}",
            path=item.path,
            start_line=item.line,
            end_line=item.line,
            evidence={"kind": item.kind},
            remediation=_OBSCURED_REMEDIATION,
        )

    return _capped(ctx, "CFG-003", obscured_sources(ctx), finding, _OBSCURED_REMEDIATION)


def link_findings(ctx: AnalysisContext) -> list[Finding]:
    """CFG-004: added or changed links that lead to code nobody analysed."""

    def finding(item: SuspiciousLink) -> Finding:
        return ctx.finding(
            "CFG-004",
            f"link {item.path} {item.reason}",
            path=item.path,
            evidence={"target": item.target},
            remediation=_LINK_REMEDIATION,
        )

    return _capped(ctx, "CFG-004", suspicious_links(ctx), finding, _LINK_REMEDIATION)
