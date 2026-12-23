"""SARIF 2.1.0 rendering of a Report (GitHub code scanning compatible)."""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable
from typing import Any
from urllib.parse import quote

from caliper.config.models import RULE_CATALOG
from caliper.report.common import visible
from caliper.report.remediation import recipe
from caliper.schema.v1_1 import Finding, IncompleteCause, Report, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FINGERPRINT_KEY = "caliperFingerprint/v1"
_URI_BASE = "%SRCROOT%"
# GitHub code scanning requires a location; findings about the change as a whole get the
# placeholder used by other scanners for that case.
NO_FILE_URI = "no%20file%20associated%20with%20this%20alert"

_LEVELS = {
    Severity.BLOCK: "error",
    Severity.REVIEW: "warning",
    Severity.WARNING: "note",
    Severity.INFO: "note",
}
_BAND_LEVELS = {
    "BLOCK": "error",
    "INCOMPLETE": "error",
    "REVIEW": "warning",
    "warning": "note",
    "info": "note",
}
# GitHub derives the displayed security severity of a rule from this number. From 7.0 on
# (high), its check fails like for the level ``error``, so only a BLOCK that is enforced may
# go there.
_REVIEW_SECURITY_SEVERITY = "6.9"
_SECURITY_SEVERITY = {
    "PHR-001": "9.8",
    "SVD-005": "9.8",
    "SVD-001": "9.5",
    "SVD-002": _REVIEW_SECURITY_SEVERITY,
    "SVD-003": "5.0",
}
_CWE = re.compile(r"CWE-(\d{1,5})", re.IGNORECASE)
_CAUSE_RULES = {"ENGINE_FAILURE": "ENG-001", "REGISTRY_UNAVAILABLE": "PHR-002"}
# Band a rule has when the report itself does not show it.
_DEFAULT_BANDS: dict[str, str] = dict.fromkeys(
    ("PHR-001", "SVD-001", "SVD-005", "TIR-001", "ARCH-001"), "BLOCK"
)


def _plain(text: str) -> str:
    """Message text without control characters and without SARIF embedded links."""
    cleaned = visible(text)
    if "](" in cleaned:
        cleaned = cleaned.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return cleaned


def _cwes(finding: Finding) -> list[str]:
    value = finding.evidence.get("cwe")
    items = value if isinstance(value, list) else [value]
    found = {int(n) for t in items if isinstance(t, str) for n in _CWE.findall(t)}
    found |= {t for t in items if type(t) is int and t > 0}
    return [f"CWE-{n}" for n in sorted(found)]


def _level(finding: Finding, unenforced: Collection[str]) -> str:
    """A BLOCK that is not enforced counts as REVIEW, and code scanning may act on ``error``."""
    if finding.severity is Severity.BLOCK and finding.rule_id in unenforced:
        return _LEVELS[Severity.REVIEW]
    return _LEVELS[finding.severity]


def _rule(rule_id: str, findings: Iterable[Finding], unenforced: Collection[str]) -> dict[str, Any]:
    spec = RULE_CATALOG.get(rule_id)
    info = recipe(rule_id)
    worst = min(findings, key=lambda f: f.severity.rank, default=None)
    if worst is not None:
        level = _level(worst, unenforced)
    else:
        level = _BAND_LEVELS[_DEFAULT_BANDS.get(rule_id, "INCOMPLETE")]
    tags = {info.category}
    cwes = sorted({c for f in findings for c in _cwes(f)})
    tags.update(f"external/cwe/cwe-{int(c.split('-')[1]):03d}" for c in cwes)
    steps = "\n".join(f"{n}. {step}" for n, step in enumerate(info.steps, 1))
    text = f"{info.summary}\n\n{steps}" + (f"\n\nAvoid: {info.avoid}" if info.avoid else "")
    markdown = f"**{info.summary}**\n\n{steps}" + (
        f"\n\n**Avoid:** {info.avoid}" if info.avoid else ""
    )
    properties: dict[str, Any] = {"tags": sorted(tags)}
    if rule_id in _SECURITY_SEVERITY:
        enforced = rule_id not in unenforced
        properties["security-severity"] = (
            _SECURITY_SEVERITY[rule_id] if enforced else _REVIEW_SECURITY_SEVERITY
        )
    name = "".join(p.capitalize() for p in (spec.code if spec else rule_id).split("_"))
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": info.title},
        "fullDescription": {"text": f"{info.title}. {info.summary}"},
        "help": {"text": text, "markdown": markdown},
        "defaultConfiguration": {"level": level},
        "properties": properties,
    }


def _location(finding: Finding) -> dict[str, Any]:
    if finding.path is None:
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": NO_FILE_URI},
            "region": {"startLine": 1},
        }
    else:
        uri = quote(finding.path, safe="/", errors="backslashreplace")
        region: dict[str, Any] = {"startLine": finding.start_line or 1}
        if finding.end_line:
            region["endLine"] = finding.end_line
        physical = {
            "artifactLocation": {"uri": uri, "uriBaseId": _URI_BASE},
            "region": region,
        }
    location: dict[str, Any] = {"physicalLocation": physical}
    if finding.symbol:
        location["logicalLocations"] = [{"fullyQualifiedName": visible(finding.symbol)}]
    return location


def _result(finding: Finding, rule_index: int, unenforced: Collection[str]) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "code": finding.code,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
    }
    optional = (
        ("metric", finding.metric),
        ("value", finding.value),
        ("threshold", finding.threshold),
        ("cwe", _cwes(finding)),
    )
    properties.update({k: v for k, v in optional if v not in (None, "", [])})
    if finding.severity is Severity.BLOCK:
        properties["enforced"] = finding.rule_id not in unenforced
    message = finding.message
    if finding.remediation:
        message = f"{message.rstrip('.')}. {finding.remediation}"
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _level(finding, unenforced),
        "message": {"text": _plain(message)},
        "locations": [_location(finding)],
        "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        "properties": properties,
    }


def _notification(cause: IncompleteCause) -> dict[str, Any]:
    rule_id = _CAUSE_RULES.get(cause.code, "ENG-001")
    return {
        "descriptor": {"id": rule_id},
        "level": "error",
        "message": {"text": _plain(f"{cause.engine}: {cause.detail or cause.code}")},
        "properties": {"engine": cause.engine, "criticality": cause.criticality.value},
    }


def to_sarif(report: Report) -> dict[str, Any]:
    by_rule: dict[str, list[Finding]] = {}
    for finding in report.findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    rule_ids = sorted(by_rule)
    index = {rule_id: n for n, rule_id in enumerate(rule_ids)}
    unenforced = report.enforcement.unenforced_rules
    cause_ids = sorted({_CAUSE_RULES.get(c.code, "ENG-001") for c in report.incomplete})

    notifications = [_notification(c) for c in report.incomplete]
    failed = {c.engine for c in report.incomplete}
    notifications += [
        {
            "level": "warning",
            "message": {"text": _plain(f"optional engine {e.name} did not run: {e.detail}")},
        }
        for e in report.engines
        if e.status.is_failure and e.name not in failed
    ]
    driver: dict[str, Any] = {
        "name": "Caliper",
        "version": report.tool_version,
        "rules": [_rule(rule_id, by_rule[rule_id], unenforced) for rule_id in rule_ids],
    }
    if cause_ids:
        driver["notifications"] = [
            {"id": i, "shortDescription": {"text": recipe(i).title}} for i in cause_ids
        ]
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "automationDetails": {"id": f"caliper/{report.mode.value.lower()}/"},
        "originalUriBaseIds": {_URI_BASE: {"description": {"text": "Repository root"}}},
        "invocations": [
            {
                "executionSuccessful": not report.incomplete,
                "exitCode": report.enforcement.exit_code,
                "toolExecutionNotifications": notifications,
            }
        ],
        "results": [_result(f, index[f.rule_id], unenforced) for f in report.findings],
        "columnKind": "unicodeCodePoints",
        "properties": {
            "schemaVersion": report.schema_version,
            "verdict": report.verdict.value,
            "effectiveVerdict": report.enforcement.effective_verdict.value,
            "enforcement": report.enforcement.mode.value,
            "profile": report.profile.model_dump(mode="json"),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def sarif_json(report: Report) -> str:
    return json.dumps(to_sarif(report), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
