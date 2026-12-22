from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from caliper.schema.v1_1 import (
    Enforcement,
    Finding,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Report,
    Scope,
    Severity,
    Verdict,
    compute_fingerprint,
    export_json_schema,
    report_json_schema,
)


def finding(**overrides) -> Finding:
    values = {
        "rule_id": "COC-001",
        "code": "COMPLEX_FUNCTION",
        "metric": "CoC",
        "severity": Severity.REVIEW,
        "message": "too complex",
        "path": "a.py",
        "start_line": 3,
        "end_line": 9,
        "symbol": "f",
    }
    return Finding(**{**values, **overrides})


def report(findings: list[Finding], **overrides) -> Report:
    values = {
        "mode": Scope.PR_DIFF,
        "repo": "r",
        "head": "worktree",
        "generated_at": "2026-01-01T00:00:00Z",
        "verdict": Verdict.PASS,
        "enforcement": Enforcement(effective_verdict=Verdict.PASS, exit_code=0),
        "findings": findings,
    }
    return Report(**{**values, **overrides})


def test_verdict_precedence() -> None:
    ordered = [Verdict.PASS, Verdict.REVIEW, Verdict.INCOMPLETE, Verdict.BLOCK]
    assert sorted(ordered, key=lambda v: v.rank) == ordered
    assert Verdict.highest([Verdict.REVIEW, Verdict.BLOCK, Verdict.INCOMPLETE]) is Verdict.BLOCK
    assert Verdict.highest([]) is Verdict.PASS


def test_fingerprint_ignores_position_and_order() -> None:
    first = finding(evidence={"snippet": "x  =  1", "start_line": 4, "members": ["b", "a"]})
    moved = finding(
        start_line=30,
        end_line=36,
        message="other words",
        evidence={"snippet": "x = 1", "start_line": 31, "members": ["a", "b"]},
    )
    assert first.fingerprint == moved.fingerprint
    assert len(first.fingerprint) == 32
    at = compute_fingerprint("R-001", "a.py", None, {"source": "b.py:12:3"})
    assert at == compute_fingerprint("R-001", "a.py", None, {"source": "b.py:99"})


@pytest.mark.parametrize(
    "change",
    [{"rule_id": "SC-001"}, {"path": "b.py"}, {"symbol": "g"}, {"evidence": {"line_text": "y"}}],
)
def test_fingerprint_distinguishes_identity(change: dict) -> None:
    assert finding(**change).fingerprint != finding().fingerprint


def test_invalid_findings_are_rejected() -> None:
    with pytest.raises(ValidationError):
        finding(start_line=5, end_line=4)
    with pytest.raises(ValidationError):
        finding(extra_field=1)
    with pytest.raises(ValidationError):
        finding(evidence={"x": object()})


def test_surrogate_paths_serialise() -> None:
    odd = finding(path=b"caf\xe9.py".decode("utf-8", "surrogateescape"))
    assert odd.path == "caf\\xe9.py"
    assert "caf" in report([odd]).to_json()


def test_score_only_for_ok_metrics() -> None:
    skipped = MetricResult.not_run("TIR", Pillar.P4_INTEGRITY, Scope.FULL_REPO, "PR only")
    assert skipped.score is None
    assert skipped.status is MetricStatus.NOT_RUN
    assert skipped.notes == [Note(code="NOT_RUN", message="PR only", metric="TIR")]
    with pytest.raises(ValidationError):
        MetricResult(
            abbr="TIR",
            pillar=Pillar.P4_INTEGRITY,
            scope=Scope.PR_DIFF,
            status=MetricStatus.INCOMPLETE,
            score=5.0,
        )
    with pytest.raises(ValidationError):
        report([], metrics={"CoC": skipped})


@given(st.permutations([finding(symbol=name) for name in "abcd"]))
def test_serialisation_is_deterministic(findings: list[Finding]) -> None:
    canonical = report([finding(symbol=name) for name in "abcd"]).to_json()
    assert report(list(findings)).to_json() == canonical


def test_round_trip_and_schema(tmp_path) -> None:
    original = report([finding(evidence={"members": ("a", "b")})])
    assert Report.from_json(original.to_json()).to_json() == original.to_json()
    schema = report_json_schema()
    assert schema["additionalProperties"] is False
    assert {"verdict", "enforcement", "findings", "metrics"} <= set(schema["properties"])
    export_json_schema(tmp_path / "schema.json")
    assert (tmp_path / "schema.json").read_text().startswith("{")
