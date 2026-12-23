from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import unquote

import jsonschema
import pytest

from caliper.schema.sarif import FINGERPRINT_KEY, NO_FILE_URI, sarif_json, to_sarif

_SCHEMA = json.loads(
    (Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)


def _validate(document: dict) -> None:
    validator = jsonschema.Draft4Validator(_SCHEMA, format_checker=jsonschema.FormatChecker())
    errors = [f"{list(e.path)}: {e.message}" for e in validator.iter_errors(document)]
    assert not errors, errors[:5]


def test_validates_against_the_official_schema(rich_report, make_report):
    _validate(json.loads(sarif_json(rich_report)))
    _validate(to_sarif(make_report()))


def test_results_carry_rules_levels_fingerprints_and_relative_uris(rich_report):
    run = to_sarif(rich_report)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {f.rule_id for f in rich_report.findings}
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["partialFingerprints"][FINGERPRINT_KEY]
    assert by_rule["PHR-001"]["level"] == "error"
    assert by_rule["SVD-002"]["level"] == "warning"
    assert by_rule["FLOC-001"]["level"] == "note"
    sql = by_rule["SVD-002"]["locations"][0]["physicalLocation"]
    assert sql["artifactLocation"] == {
        "uri": "src/app/db%20dir/q%231.py",
        "uriBaseId": "%SRCROOT%",
    }
    assert unquote(sql["artifactLocation"]["uri"]) == "src/app/db dir/q#1.py"
    svd = next(r for r in rules if r["id"] == "SVD-002")
    assert "external/cwe/cwe-089" in svd["properties"]["tags"]
    assert svd["properties"]["security-severity"]
    assert all(r["help"]["text"] and r["help"]["markdown"] for r in rules)


def test_a_block_that_is_not_enforced_is_a_warning(make_report, finding):
    found = [finding(rule, path="a.py", start_line=1) for rule in ("SVD-001", "SVD-005")]
    run = to_sarif(make_report(found))["runs"][0]
    levels = {r["ruleId"]: (r["level"], r["properties"]["enforced"]) for r in run["results"]}
    assert levels == {"SVD-001": ("warning", False), "SVD-005": ("error", True)}
    defaults = {r["id"]: r["defaultConfiguration"] for r in run["tool"]["driver"]["rules"]}
    assert [d["level"] for d in defaults.values()] == ["warning", "error"]


def test_only_an_enforced_block_has_a_security_severity_that_fails_the_check(make_report, finding):
    found = [finding(rule, path="a.py", start_line=1) for rule in ("SVD-001", "SVD-002", "SVD-005")]
    rules = to_sarif(make_report(found))["runs"][0]["tool"]["driver"]["rules"]
    high = {r["id"]: float(r["properties"]["security-severity"]) >= 7 for r in rules}
    assert high == {"SVD-001": False, "SVD-002": False, "SVD-005": True}


def test_a_finding_without_a_file_still_has_a_location(rich_report):
    results = to_sarif(rich_report)["runs"][0]["results"]
    prv = next(r for r in results if r["ruleId"] == "PRV-001")
    location = prv["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": NO_FILE_URI}


def test_incomplete_run_is_not_reported_as_successful(rich_report, make_report):
    invocation = to_sarif(rich_report)["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    note = invocation["toolExecutionNotifications"][0]
    assert note["level"] == "error" and note["descriptor"] == {"id": "ENG-001"}
    assert "semgrep" in note["message"]["text"]
    clean = to_sarif(make_report())["runs"][0]
    assert clean["invocations"][0]["executionSuccessful"] is True
    assert clean["results"] == []


@pytest.mark.parametrize("text", ["see [here](http://evil.example)", "bidi \u202e x\x00"])
def test_message_cannot_smuggle_links_or_control_characters(make_report, finding, text):
    report = make_report([finding("COC-001", text, path="a.py", start_line=1)])
    message = to_sarif(report)["runs"][0]["results"][0]["message"]["text"]
    assert not re.search(r"(?<!\\)\]\(", message), "unescaped embedded link"
    assert "\u202e" not in message and "\x00" not in message
