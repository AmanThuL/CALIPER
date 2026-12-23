"""Stage 4: strict verdict precedence BLOCK > INCOMPLETE > REVIEW > PASS.

A pure function of the findings, the incomplete causes and the policy. Scores, ordering
of the inputs and anything else in the report cannot change the outcome.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from caliper.config.models import RULE_CATALOG, FailMode, Policy
from caliper.schema.v1_1 import (
    Criticality,
    Enforcement,
    EnforcementMode,
    ExitCode,
    Finding,
    IncompleteCause,
    Severity,
    Trigger,
    Verdict,
)

PARSE_ERROR = "PARSE_ERROR"
"""Cause code of a file that no parser could read but a person can."""

_BANDS = {Severity.BLOCK: Verdict.BLOCK, Severity.REVIEW: Verdict.REVIEW}
_CAUSE_RULES = {"ENGINE_FAILURE": "ENG-001", "REGISTRY_UNAVAILABLE": "PHR-002"}


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    enforcement: Enforcement
    triggers: list[Trigger]
    waived: tuple[IncompleteCause, ...] = ()
    """Causes that would fail closed and that the human approval answers for."""


def finding_band(finding: Finding) -> Verdict:
    """Verdict band a finding stands for; warnings and notes are PASS."""
    return _BANDS.get(finding.severity, Verdict.PASS)


def _is_enforced(policy: Policy, rule_id: str, band: Verdict) -> bool:
    """``enforced: false`` only softens BLOCK rules (to REVIEW)."""
    if band is not Verdict.BLOCK:
        return True
    rule = policy.rules.get(rule_id)
    return rule is None or rule.enforced


def _finding_triggers(findings: Iterable[Finding], policy: Policy) -> list[Trigger]:
    groups: dict[tuple[str, Verdict], list[Finding]] = {}
    for finding in sorted(findings, key=Finding.sort_key):
        band = finding_band(finding)
        if band is not Verdict.PASS:
            groups.setdefault((finding.rule_id, band), []).append(finding)
    return [
        Trigger(
            rule_id=rule_id,
            code=group[0].code,
            band=band,
            enforced=_is_enforced(policy, rule_id, band),
            metric=group[0].metric,
            message=group[0].message,
            count=len(group),
            fingerprints=[f.fingerprint for f in group],
        )
        for (rule_id, band), group in groups.items()
    ]


def _cause_triggers(causes: Iterable[IncompleteCause]) -> list[Trigger]:
    groups: dict[str, list[IncompleteCause]] = {}
    for cause in sorted(causes, key=IncompleteCause.sort_key):
        groups.setdefault(_CAUSE_RULES.get(cause.code, "ENG-001"), []).append(cause)
    triggers = []
    for rule_id, group in groups.items():
        spec = RULE_CATALOG[rule_id]
        engines = ", ".join(sorted({c.engine for c in group}))
        triggers.append(
            Trigger(
                rule_id=rule_id,
                code=spec.code,
                band=Verdict.INCOMPLETE,
                metric=spec.metric,
                message=f"analysis did not complete: {engines}",
                count=len(group),
            )
        )
    return triggers


def _fails_closed(cause: IncompleteCause, policy: Policy) -> bool:
    settings = policy.enforcement
    mode = (
        settings.incomplete_security
        if cause.criticality is Criticality.SECURITY
        else settings.incomplete_advisory
    )
    return mode is FailMode.FAIL_CLOSED


def decide(
    findings: Iterable[Finding],
    incomplete: Iterable[IncompleteCause],
    policy: Policy,
    *,
    shadow: bool = False,
    approved: bool = False,
) -> Decision:
    """Verdict, enforcement outcome and triggers of one run.

    ``verdict`` is the full precedence result. ``effective_verdict`` counts unenforced
    BLOCK rules as REVIEW. A fail-open INCOMPLETE does not fail the run by itself, but
    it never hides a REVIEW finding that was collected next to it.

    ``approved`` answers for REVIEW findings and, if nothing else fails closed, for files
    that could not be parsed: a person can read those. It never stands in for an engine
    that did not run.
    """
    causes = list(incomplete)
    triggers = sorted(
        [*_finding_triggers(findings, policy), *_cause_triggers(causes)], key=Trigger.sort_key
    )
    verdict = Verdict.highest(t.band for t in triggers)
    found = Verdict.highest(
        (t.band if t.enforced else Verdict.REVIEW)
        for t in triggers
        if t.band is not Verdict.INCOMPLETE
    )
    effective = Verdict.highest([found, Verdict.INCOMPLETE] if causes else [found])
    closed = tuple(c for c in causes if _fails_closed(c, policy))
    waived = closed if approved and all(c.code == PARSE_ERROR for c in closed) else ()
    mode = EnforcementMode.SHADOW if shadow else policy.enforcement.mode

    if mode is EnforcementMode.SHADOW:
        exit_code = ExitCode.PASS
    elif effective is Verdict.BLOCK:
        exit_code = ExitCode.BLOCK
    elif closed and not waived:
        exit_code = ExitCode.INCOMPLETE
    elif found is Verdict.REVIEW and not approved:
        exit_code = ExitCode.REVIEW
    else:
        exit_code = ExitCode.PASS

    enforcement = Enforcement(
        mode=mode,
        effective_verdict=effective,
        exit_code=int(exit_code),
        approved=approved,
        unenforced_rules=[t.rule_id for t in triggers if not t.enforced],
    )
    return Decision(verdict, enforcement, triggers, waived)
