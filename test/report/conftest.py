from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from caliper.config.loader import load_default_policy
from caliper.core.profile import build_profile
from caliper.core.verdict import decide
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    Coverage,
    Criticality,
    EngineInfo,
    EngineStatus,
    Finding,
    IncompleteCause,
    MetricResult,
    Note,
    Pillar,
    Report,
    Scope,
)

MakeReport = Callable[..., Report]

HOSTILE = (
    "@octocat <img src=x onerror=alert(1)> [click](javascript:alert(1)) `` ``` "
    "</details><script>x</script> #12 http://evil.example.com\n::error::pwned \u202e\x1b[31m"
)


def _finding(rule_id: str, message: str = "something", **fields: Any) -> Finding:
    return load_default_policy().finding(rule_id, message, **fields)


@pytest.fixture
def finding() -> Callable[..., Finding]:
    return _finding


@pytest.fixture
def make_report() -> MakeReport:
    """A consistent report: verdict and triggers come from the real verdict function."""

    def factory(
        findings: list[Finding] | None = None,
        causes: list[IncompleteCause] | None = None,
        **fields: Any,
    ) -> Report:
        policy = load_default_policy()
        findings = findings or []
        causes = causes or []
        decision = decide(
            findings,
            causes,
            policy,
            shadow=fields.pop("shadow", False),
            approved=fields.pop("approved", False),
        )
        metrics = {
            abbr: MetricResult(
                abbr=abbr,
                pillar=Pillar.P1_STRUCTURAL,
                scope=Scope.PR_DIFF,
                score=4.0,
                values={"count": 1},
            )
            for abbr in METRIC_ABBRS[:2]
        }
        data: dict[str, Any] = {
            "mode": Scope.PR_DIFF,
            "repo": "/work/repo",
            "base": "a" * 40,
            "head": "worktree",
            "verdict": decision.verdict,
            "enforcement": decision.enforcement,
            "triggers": decision.triggers,
            "incomplete": causes,
            "metrics": metrics,
            "profile": build_profile(metrics, policy.advisory_weights),
            "findings": findings,
            "coverage": Coverage(total_files=2, analysed_files=2, sloc=120),
            "generated_at": "2026-01-01T00:00:00Z",
        }
        data.update(fields)
        return Report(**data)

    return factory


@pytest.fixture
def rich_report(make_report: MakeReport) -> Report:
    findings = [
        _finding(
            "PHR-001",
            "package 'reqeusts-pro' does not exist on PyPI",
            path="src/app/client.py",
            start_line=3,
            end_line=3,
            symbol="reqeusts_pro",
            evidence={"snippet": "import reqeusts_pro"},
            remediation="Use requests",
        ),
        _finding(
            "SVD-002",
            "SQL built by string formatting",
            path="src/app/db dir/q#1.py",
            start_line=10,
            evidence={"cwe": ["CWE-89: SQL Injection"], "snippet": 'f"select {x}"'},
        ),
        _finding(
            "COC-001",
            "complexity 31 exceeds 25",
            path="src/app/x.py",
            start_line=5,
            end_line=80,
            value=31,
            threshold=25,
        ),
        _finding("PRV-001", "title is not a Conventional Commit"),
        _finding("FLOC-001", HOSTILE, path=f"src/{HOSTILE}.py", start_line=1, symbol=HOSTILE),
    ]
    causes = [
        IncompleteCause(
            engine="semgrep",
            code="ENGINE_FAILURE",
            criticality=Criticality.SECURITY,
            detail=f"crashed: {HOSTILE}",
        )
    ]
    return make_report(
        findings,
        causes,
        engines=[
            EngineInfo(name="semgrep", status=EngineStatus.CRASHED, detail=HOSTILE),
            EngineInfo(name="ruff", version="0.8", status=EngineStatus.OK, duration_ms=12),
        ],
        notes=[Note(code="N", message=HOSTILE, path="a.py")],
        coverage=Coverage(
            total_files=4,
            analysed_files=3,
            unsupported_files=1,
            unsupported_languages={"go": 1},
            skipped_files=[HOSTILE],
            sloc=900,
        ),
    )
