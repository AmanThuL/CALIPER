"""The history engine and the CHR metric."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from caliper.core.metrics import get_metric
from caliper.core.pipeline import analyze, analyze_scan
from caliper.engines.history import HistoryEngine
from caliper.engines.hub import EngineHub
from caliper.history.churn import compute_hotspots
from caliper.ingest.context import build_full_context, build_longitudinal_context, build_pr_context
from caliper.ingest.gitio import GitRepo
from caliper.schema.v1_1 import MetricResult, MetricStatus

START = datetime(2026, 1, 1, 12, tzinfo=UTC)
Make = Callable[..., Any]


def day(n: float) -> datetime:
    return START + timedelta(days=n)


def lines(prefix: str, count: int) -> str:
    return "".join(f"{prefix}_{i} = {i}\n" for i in range(count))


def run(ctx: Any) -> tuple[MetricResult, EngineHub]:
    hub = EngineHub(ctx, [HistoryEngine()])
    return get_metric("CHR").compute(ctx, hub), hub


@pytest.mark.parametrize(
    ("deleted", "ratio", "score", "warns"),
    [(0, 0.0, 5.0, False), (3, 0.03, 5.0, False), (5, 0.05, 4.6, True), (50, 0.5, 0.0, True)],
)
def test_score_with_three_percent_tolerance(
    make_repo: Make, deleted: int, ratio: float, score: float, warns: bool
) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 100)}, date=day(0))
    repo.commit({"a.py": lines("a", 100 - deleted)}, date=day(1))
    repo.commit({}, date=day(20))
    result, _ = run(build_longitudinal_context(repo.path))
    assert result.status is MetricStatus.OK
    assert result.values["churn_ratio"] == pytest.approx(ratio)
    assert result.score == pytest.approx(score)
    assert [f.rule_id for f in result.findings] == (["CHR-001"] if warns else [])


def test_young_history_is_not_scored(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({"a.py": lines("a", 8)}, date=day(3))
    result, _ = run(build_longitudinal_context(repo.path))
    assert result.status is MetricStatus.NOT_APPLICABLE
    assert result.score is None
    assert result.values["censored_added_loc"] == 10
    assert result.values["censored_reworked_loc"] == 2
    assert {n.code for n in result.notes} == {"CHURN_CENSORED", "NO_OBSERVABLE_LINES"}


def test_window_option_widens_the_cohort(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({}, date=day(60))
    narrow, _ = run(build_longitudinal_context(repo.path))
    wide, _ = run(build_longitudinal_context(repo.path, window_days=90))
    assert narrow.status is MetricStatus.NOT_APPLICABLE
    assert (wide.values["added_loc"], wide.values["horizon_days"]) == (10, 14)


@pytest.mark.parametrize(("window", "status"), [(None, "not_run"), (30, "ok")])
def test_full_scan_measures_churn_only_with_a_window(
    make_repo: Make, window: int | None, status: str
) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({}, date=day(20))
    if window is None:
        report = analyze(build_full_context(repo.path), ["CHR"])
    else:
        history = build_longitudinal_context(repo.path, window_days=window)
        report = analyze_scan(build_full_context(repo.path), history, ["CHR"])
    assert report.metrics["CHR"].status.value == status
    assert report.metrics["CHR"].score == (None if window is None else 5.0)


def test_shallow_clone_is_not_run_in_a_longitudinal_audit(make_repo: Make, tmp_path: Path) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({}, date=day(30))
    repo.git("clone", "-q", "--depth", "1", f"file://{repo.path}", str(tmp_path / "shallow"))
    result, hub = run(build_longitudinal_context(tmp_path / "shallow"))
    assert (result.status, result.score) == (MetricStatus.NOT_RUN, None)
    assert "shallow" in result.notes[0].message
    assert hub.incomplete_causes() == []


def test_timeout_makes_the_metric_incomplete(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.write("caliper.policy.yaml", "engines:\n  history: {timeout_s: 0.000001}\n")
    result, hub = run(build_longitudinal_context(repo.path))
    assert (result.status, result.score) == (MetricStatus.INCOMPLETE, None)
    assert [c.engine for c in hub.incomplete_causes()] == ["history"]


def hot_repo(make_repo: Make) -> Any:
    repo = make_repo()
    repo.commit({f"m{i}.py": lines(f"m{i}", 5) for i in range(20)}, date=day(0))
    for n in range(1, 6):
        repo.commit({"m3.py": lines(f"m3_{n}", 5)}, date=day(n))
    repo.commit({"m4.py": lines("m4_new", 5)}, date=day(7))
    return repo


def test_pr_touching_a_hotspot_gets_an_info_finding(make_repo: Make) -> None:
    repo = hot_repo(make_repo)
    repo.branch("feature")
    repo.commit({"m3.py": lines("x", 5), "m9.py": lines("y", 5)}, date=day(8))
    result, _ = run(build_pr_context(repo.path, "main", "HEAD"))
    assert (result.status, result.score) == (MetricStatus.NOT_APPLICABLE, None)
    [finding] = result.findings
    assert (finding.rule_id, finding.severity.value, finding.path) == ("CHR-002", "info", "m3.py")


def test_pr_following_a_rename_of_a_hotspot(make_repo: Make) -> None:
    repo = hot_repo(make_repo)
    repo.branch("feature")
    repo.commit({"m3.py": None, "core.py": lines("m3_5", 5)}, date=day(8))
    result, _ = run(build_pr_context(repo.path, "main", "HEAD"))
    assert result.values["hotspots_touched"] == ["core.py"]


def test_pr_not_touching_hotspots_is_silent(make_repo: Make) -> None:
    repo = hot_repo(make_repo)
    repo.branch("feature")
    repo.commit({"m9.py": lines("y", 5), "new.py": "a = 1\n"}, date=day(8))
    result, _ = run(build_pr_context(repo.path, "main", "HEAD"))
    assert result.findings == []


def test_pr_in_a_shallow_clone_stays_complete(make_repo: Make, tmp_path: Path) -> None:
    repo = hot_repo(make_repo)
    repo.git("clone", "-q", "--depth", "1", f"file://{repo.path}", str(tmp_path / "shallow"))
    (tmp_path / "shallow" / "m3.py").write_text("changed = 1\n")
    result, hub = run(build_pr_context(tmp_path / "shallow"))
    assert result.findings == []
    assert "HOTSPOTS_UNAVAILABLE" in {n.code for n in result.notes}
    assert hub.incomplete_causes() == []


def hotspots(repo: Any, percent: float = 10) -> list[tuple[str, int]]:
    git = GitRepo(repo.path)
    found = compute_hotspots(
        git,
        "HEAD",
        window_days=90,
        top_percent=percent,
        files=git.output("ls-files").decode().split(),
        extensions=[".py"],
    )
    return [(h.path, h.churn) for h in found.hotspots]


def test_hotspots_count_added_and_deleted_lines_in_the_window(make_repo: Make) -> None:
    repo = hot_repo(make_repo)
    # Top 10% of 20 files: at most two. m3: 5 + 5*10; m4: 5 + 10.
    assert hotspots(repo) == [("m3.py", 55), ("m4.py", 15)]


def test_old_churn_and_ties_select_nothing(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({f"m{i}.py": lines(f"m{i}", 5) for i in range(10)}, date=day(0))
    assert hotspots(repo) == []  # every file churned equally
    repo.commit({"m1.py": lines("z", 50)}, date=day(1))
    repo.commit({"m2.py": lines("w", 5)}, date=day(200))
    assert hotspots(repo) == [("m2.py", 10)]  # m1's burst is older than 90 days
