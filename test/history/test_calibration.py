"""Calibration statistics against hand-computed cases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.config.loader import load_default_policy
from caliper.errors import UsageError
from caliper.history.calibration import (
    calibrate,
    calibrate_benchmark,
    correlate_outcomes,
    load_benchmark,
    spearman,
    wilson,
)
from caliper.history.db import MetricRow, RunRecord
from caliper.history.shadow import Alert, Label, ShadowLabel, ShadowRecord, ShadowRun
from caliper.schema.v1_1 import Severity, Verdict

POLICY = load_default_policy()


def fp(pr: int, alert: int = 0) -> str:
    return f"{pr:016x}{alert:016x}"


def pr_run(
    pr: int,
    *rules: str,
    alerts: int = 1,
    repo: str = "api",
    policy: str = "p",
    version: str = "1",
    at: str = "2026-01-01",
) -> ShadowRun:
    return ShadowRun(
        repo=repo,
        pr=str(pr),
        head="h",
        generated_at=at,
        tool_version=version,
        schema_version="1.1",
        policy_digest=policy,
        verdict=Verdict.PASS,
        effective_verdict=Verdict.PASS,
        findings=tuple(
            Alert(rule_id=r, severity=Severity.REVIEW, fingerprint=fp(pr, n))
            for r in rules
            for n in range(alerts)
        ),
    )


def label(
    pr: int,
    rule: str,
    verdict: Label,
    at: str = "2026-01-01",
    *,
    alert: int = 0,
    repo: str = "api",
) -> ShadowLabel:
    fingerprint = None if verdict == "missed" else fp(pr, alert)
    return ShadowLabel(
        repo=repo, pr=str(pr), rule_id=rule, label=verdict, fingerprint=fingerprint, at=at
    )


def telemetry(
    rule: str, *, prs: int, agree: int = 0, false: int = 0, unlabelled: int = 0, missed: int = 0
) -> list[ShadowRecord]:
    records: list[ShadowRecord] = []
    for n in range(prs):
        flagged = n < agree + false + unlabelled
        records.append(pr_run(n, rule) if flagged else pr_run(n))
        if n < agree:
            records.append(label(n, rule, "agree"))
        elif n < agree + false:
            records.append(label(n, rule, "false_alert"))
    records += [label(prs - 1 - n, rule, "missed") for n in range(missed)]
    return records


def stats(records: list[ShadowRecord], name: str):
    result = calibrate(records, POLICY)
    return next(s for s in (*result.rules, *result.tiers) if s.name == name)


def test_wilson_matches_reference_values() -> None:
    assert wilson(0, 0) is None
    low, high = wilson(8, 10)  # type: ignore[misc]
    assert (low, high) == (pytest.approx(0.4902, abs=1e-4), pytest.approx(0.9433, abs=1e-4))
    low, high = wilson(30, 30)  # type: ignore[misc]
    assert (low, high) == (pytest.approx(0.8865, abs=1e-4), 1.0)


@given(st.integers(0, 500), st.integers(1, 500))
def test_wilson_contains_the_observed_share(successes: int, total: int) -> None:
    successes = min(successes, total)
    low, high = wilson(successes, total)  # type: ignore[misc]
    assert 0 <= low <= successes / total + 1e-12 and successes / total - 1e-12 <= high <= 1


def test_rule_that_meets_the_targets_passes() -> None:
    result = stats(telemetry("COC-001", prs=100, agree=30, false=4), "COC-001")
    assert result.status == "pass"
    assert result.precision == pytest.approx(30 / 34)
    assert (result.alerts_per_100, result.false_alerts_per_100) == (34.0, 4.0)
    # No miss was labelled, so no recall is claimed.
    assert result.recall is None and any("recall" in r for r in result.reasons)


@pytest.mark.parametrize(
    ("kwargs", "status", "reason"),
    [
        ({"prs": 100, "agree": 10, "false": 2}, "insufficient_data", "12 PRs with labelled"),
        ({"prs": 100, "agree": 10, "false": 25}, "fail", "precision"),
        ({"prs": 100, "agree": 30, "false": 9}, "fail", "exceed 5 per 100"),
        ({"prs": 100, "agree": 30, "missed": 20}, "fail", "recall 0.600"),
        ({"prs": 100, "agree": 30, "missed": 2}, "pass", ""),
        ({"prs": 15, "agree": 15}, "insufficient_data", "PRs"),
    ],
)
def test_review_rule_status(kwargs: dict[str, int], status: str, reason: str) -> None:
    result = stats(telemetry("COC-001", **kwargs), "COC-001")
    assert result.status == status
    assert reason in " ".join(result.reasons)


def test_block_rules_need_enough_prs_and_full_labels() -> None:
    few = calibrate(telemetry("SVD-001", prs=150, agree=40), POLICY)
    assert few.enforce == () and few.do_not_enforce == ()
    enough = calibrate(telemetry("SVD-001", prs=200, agree=40, missed=1), POLICY)
    assert enough.enforce == ("SVD-001",)
    unlabelled = calibrate(telemetry("SVD-001", prs=200, agree=40, unlabelled=5, missed=1), POLICY)
    assert unlabelled.enforce == ()
    false = calibrate(telemetry("SVD-001", prs=200, agree=40, false=2), POLICY)
    assert false.do_not_enforce == ("SVD-001",)


def test_package_hallucination_needs_99_percent() -> None:
    result = stats(telemetry("PHR-001", prs=400, agree=60), "PHR-001")
    assert (result.target_precision, result.required_labelled) == (0.99, 100)
    assert result.status == "insufficient_data"
    enough = telemetry("PHR-001", prs=400, agree=100, missed=1)
    assert stats(enough, "PHR-001").status == "pass"


def test_a_block_rule_is_not_enforceable_without_recall() -> None:
    result = calibrate(telemetry("SVD-001", prs=200, agree=40), POLICY)
    rule = next(s for s in result.rules if s.name == "SVD-001")
    assert (rule.status, result.enforce) == ("insufficient_data", ())
    [reason] = rule.reasons
    assert "no missed defect was ever labelled" in reason and "SVD-001 overlooks" in reason
    assert "target 0.75" in reason and "--benchmark" in reason


def test_a_false_label_counts_although_other_alerts_are_unlabelled() -> None:
    records: list[ShadowRecord] = []
    for n in range(100):
        alerts = 10 if n < 5 else 2 if n < 20 else 0
        records.append(pr_run(n, "COC-001", alerts=alerts))
        if n < 5:
            records += [label(n, "COC-001", "agree", alert=k) for k in range(10)]
        elif n < 20:
            records.append(label(n, "COC-001", "false_alert"))
    result = stats(records, "COC-001")
    assert (result.false_alert_prs, result.false_alerts_per_100) == (15, 15.0)
    assert result.status == "fail"
    # Five good PRs and fifteen bad ones, however many alerts the good ones had.
    assert (result.precision, result.labelled_prs) == (0.25, 20)


def test_many_alerts_on_few_prs_are_not_many_samples() -> None:
    records: list[ShadowRecord] = []
    for n in range(300):
        records.append(pr_run(n, "SVD-001", alerts=9 if n < 3 else 3 if n == 3 else 0))
        if n < 4:
            verdict: Label = "agree" if n < 3 else "false_alert"
            records += [label(n, "SVD-001", verdict, alert=k) for k in range(9 if n < 3 else 3)]
    records.append(label(299, "SVD-001", "missed"))
    result = stats(records, "SVD-001")
    assert (result.agree, result.false_alerts) == (27, 3)
    assert (result.precision, result.labelled_prs) == (0.75, 4)
    assert result.precision_interval == pytest.approx(wilson(3, 4))
    assert result.status == "insufficient_data"


def test_a_pr_with_mixed_labels_counts_by_its_share() -> None:
    records: list[ShadowRecord] = [pr_run(1, "SC-001", alerts=4), pr_run(2, "SC-001")]
    records += [label(1, "SC-001", "agree"), label(2, "SC-001", "agree")]
    records += [label(1, "SC-001", "false_alert", alert=k) for k in (1, 2, 3)]
    result = stats(records, "SC-001")
    assert result.precision == pytest.approx((0.25 + 1) / 2)


def test_tuning_the_policy_retires_the_alerts_of_the_old_one() -> None:
    old: list[ShadowRecord] = [
        pr_run(n, *(["SVD-001"] if n < 10 else []), policy="old") for n in range(300)
    ]
    old += [label(n, "SVD-001", "false_alert") for n in range(10)]
    new = [pr_run(n, policy="new", at="2026-02-01") for n in range(300)]
    # Logs are merged in any order.
    for records in ([*old, *new], [*new, *old]):
        result = calibrate(records, POLICY)
        rule = next(s for s in result.rules if s.name == "SVD-001")
        assert (result.prs, rule.alerts, rule.status) == (300, 0, "insufficient_data")
        assert any("300 run(s) under 1 earlier policy" in n for n in result.notes)

    chosen = calibrate([*old, *new], POLICY, policy_digest="ol")
    assert next(s for s in chosen.rules if s.name == "SVD-001").false_alert_prs == 10
    mixed = calibrate([*old, pr_run(500, policy="new")], POLICY, policy_digest="all")
    assert mixed.prs == 301 and any("mix 2 policies: new, old" in n for n in mixed.notes)
    with pytest.raises(UsageError):
        calibrate(old, POLICY, policy_digest="nope")


def test_the_last_run_decides_but_a_fixed_agreed_alert_still_counts() -> None:
    first = pr_run(1, "SVD-001", "COC-001", at="2026-01-01")
    last = pr_run(1, "SC-001", at="2026-01-02")
    records: list[ShadowRecord] = [last, first, label(1, "SVD-001", "agree")]
    result = {s.name: s for s in calibrate(records, POLICY).rules}
    assert result["SC-001"].alerts == 1
    assert result["COC-001"].alerts == 0, "unlabelled and gone in the last run"
    assert result["SVD-001"].agree == 1, "the author fixed what the reviewer confirmed"

    upgraded = pr_run(1, "SC-001", at="2026-01-02", version="2")
    result = {s.name: s for s in calibrate([first, upgraded, records[2]], POLICY).rules}
    assert result["SVD-001"].alerts == 0, "an older version of the rules is not judged"


def test_mixed_tool_versions_are_announced() -> None:
    notes = calibrate([pr_run(1, version="1"), pr_run(2, version="2")], POLICY).notes
    assert any("2 Caliper versions: 1, 2" in n for n in notes)


def test_pull_requests_of_two_repositories_do_not_collide() -> None:
    records: list[ShadowRecord] = [
        pr_run(n, "SVD-001", repo=repo, policy=f"policy-of-{repo}")
        for repo in ("api", "web")
        for n in (1, 2)
    ]
    records += [label(1, "SVD-001", "agree"), label(1, "SVD-001", "false_alert", repo="web")]
    result = calibrate(records, POLICY)
    rule = next(s for s in result.rules if s.name == "SVD-001")
    assert (result.prs, rule.alerts, rule.agree, rule.false_alerts) == (4, 4, 1, 1)
    assert not any("earlier policy" in n for n in result.notes)


def test_repeated_pushes_count_one_alert_and_the_latest_label_wins() -> None:
    records: list[ShadowRecord] = [pr_run(1, "COC-001"), pr_run(1, "COC-001")]
    records.append(label(1, "COC-001", "agree", at="2026-02-01"))
    records.append(label(1, "COC-001", "false_alert", at="2026-01-01"))  # imported later
    result = stats(records, "COC-001")
    assert (result.alerts, result.agree, result.false_alerts, result.prs) == (1, 1, 0, 1)


def test_labels_without_a_recorded_alert_are_ignored_with_a_note() -> None:
    records = [pr_run(1), label(2, "COC-001", "agree"), label(9, "COC-001", "missed")]
    result = calibrate(records, POLICY)
    assert "2 label(s)" in result.notes[0]
    assert all(s.alerts == 0 and s.missed == 0 for s in result.rules)


def test_tier_counts_a_pr_as_false_only_if_nothing_on_it_was_actionable() -> None:
    records: list[ShadowRecord] = [
        pr_run(1, "COC-001", "SC-001"),
        label(1, "COC-001", "agree"),
        label(1, "SC-001", "false_alert"),
    ]
    assert stats(records, "SC-001").false_alert_prs == 1
    assert stats(records, "REVIEW").false_alert_prs == 0


def test_only_block_and_review_rules_are_judged() -> None:
    result = calibrate([pr_run(1, "SSD-001")], POLICY)
    assert {s.tier for s in result.rules} == {"BLOCK", "REVIEW"}
    assert "SSD-001" not in {s.name for s in result.rules}
    assert json.loads(result.to_json())["prs"] == 1


def test_benchmark_corpus_claims_recall(tmp_path: Path) -> None:
    cases = [{"case": f"bad{i}", "expected": ["SVD-001"], "actual": ["SVD-001"]} for i in range(30)]
    cases += [{"case": f"miss{i}", "expected": ["SVD-001"], "actual": []} for i in range(4)]
    cases += [{"case": "clean", "expected": [], "actual": ["SVD-001"]}]
    path = tmp_path / "bench.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in cases))
    result = calibrate_benchmark(load_benchmark(path), POLICY)
    svd = next(s for s in result.rules if s.name == "SVD-001")
    assert (svd.agree, svd.false_alerts, svd.missed) == (30, 1, 4)
    assert svd.precision == pytest.approx(30 / 31)
    assert svd.recall == pytest.approx(30 / 34)
    assert result.enforce == ("SVD-001",)


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        '{"case": "a", "expected": []}',
        '{"case": "a", "expected": "SVD-001", "actual": []}',
        '{"case": "a", "expected": ["NOPE-1"], "actual": []}',
    ],
)
def test_malformed_benchmark_is_rejected(tmp_path: Path, line: str) -> None:
    path = tmp_path / "bench.jsonl"
    path.write_text(line + "\n")
    with pytest.raises(UsageError):
        load_benchmark(path)


def test_spearman_with_ties_and_constants() -> None:
    assert spearman([1, 2, 3, 4], [10, 20, 30, 40]) == 1.0
    assert spearman([1, 2, 3, 4], [4, 3, 2, 1]) == -1.0
    assert spearman([1, 2, 2, 3], [1, 2, 3, 4]) == pytest.approx(0.9486833)
    assert spearman([1, 1, 1], [1, 2, 3]) is None
    assert spearman([1], [1]) is None


def run_record(n: int, score: float) -> RunRecord:
    return RunRecord(
        n,
        "repo",
        f"{n:07d}" + "a" * 33,
        None,
        "LONGITUDINAL",
        "",
        "PASS",
        "PASS",
        "1",
        "1.1",
        "",
        "t",
        "t",
        0,
        (None, None, None, None),
        None,
        {"CHR": MetricRow("ok", score)},
        (),
    )


def test_correlation_with_outcomes(tmp_path: Path) -> None:
    runs = [run_record(n, 5 - n / 4) for n in range(12)]
    path = tmp_path / "outcomes.csv"
    rows = "".join(f"{n:07d},{n * n},\n" for n in range(12))
    path.write_text("commit,incidents,rollbacks\n" + rows + "fffffff,1,1\n")
    result = {(c.metric, c.outcome): c for c in correlate_outcomes(runs, path)}
    chr_incidents = result["CHR", "incidents"]
    assert (chr_incidents.rho, chr_incidents.samples) == (-1.0, 12)
    assert chr_incidents.status == "measured"
    assert result["CHR", "rollbacks"].status == "insufficient_data"
    assert result["DEP", "incidents"].samples == 0


def test_outcomes_without_a_commit_column_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "o.csv"
    path.write_text("sha,incidents\nabc,1\n")
    with pytest.raises(UsageError):
        correlate_outcomes([], path)
