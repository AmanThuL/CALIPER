"""Who should look at a change that needs a human: by kind of finding and CODEOWNERS."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from caliper.config.globs import match_glob
from caliper.ingest.context import CODEOWNERS_PATHS
from caliper.ingest.snapshot import Snapshot
from caliper.schema.v1_1 import Finding, Report, Severity

_MAX_BYTES = 1_000_000
_ROLES = {
    "ARCH-001": "senior architect",
    "AEI-001": "senior architect",
    "MCD-001": "senior architect",
    "CFG-001": "gate owner",
    "CFG-003": "security reviewer",
    "CFG-004": "security reviewer",
}
_ROLE_PREFIXES = {"PHR": "security reviewer", "SVD": "security reviewer", "TIR": "test owner"}


@dataclass(frozen=True)
class Route:
    role: str
    rules: tuple[str, ...]
    paths: tuple[str, ...]
    owners: tuple[str, ...]
    """Code owners of those paths, empty without a CODEOWNERS match."""


def load_codeowners(snapshot: Snapshot | None) -> str | None:
    """CODEOWNERS of the base tree (the change must not choose its own reviewers)."""
    if snapshot is None:
        return None
    for path in CODEOWNERS_PATHS:
        data = snapshot.read(path)
        if data is not None:
            return data[:_MAX_BYTES].decode("utf-8", "replace")
    return None


def _owners_of(path: str, rules: Sequence[tuple[str, tuple[str, ...]]]) -> tuple[str, ...]:
    owners: tuple[str, ...] = ()
    for pattern, found in rules:
        anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
        body = pattern.strip("/")
        if not anchored:
            body = f"**/{body}"
        globs = [f"{body}/**"] if pattern.endswith("/") else [body, f"{body}/**"]
        try:
            if any(match_glob(path, g) for g in globs):
                owners = found  # the last matching line wins
        except ValueError:
            continue
    return owners


def _parse(codeowners: str) -> list[tuple[str, tuple[str, ...]]]:
    rules = []
    for line in codeowners.splitlines():
        parts = line.split("#", 1)[0].split()
        if parts:
            rules.append((parts[0], tuple(parts[1:])))
    return rules


def _role(finding: Finding) -> str:
    return _ROLES.get(finding.rule_id) or _ROLE_PREFIXES.get(
        finding.rule_id.split("-")[0], "code owner"
    )


def route_review(report: Report, codeowners: str | None = None) -> list[Route]:
    """One route per role for the blocking and review findings."""
    rules = _parse(codeowners) if codeowners else []
    groups: dict[str, list[Finding]] = {}
    for finding in report.findings:
        if finding.severity in (Severity.BLOCK, Severity.REVIEW):
            groups.setdefault(_role(finding), []).append(finding)
    routes = []
    for role, findings in sorted(groups.items()):
        paths = tuple(sorted({f.path for f in findings if f.path}))
        owners = sorted({o for p in paths for o in _owners_of(p, rules)})
        routes.append(
            Route(role, tuple(sorted({f.rule_id for f in findings})), paths, tuple(owners))
        )
    return routes
