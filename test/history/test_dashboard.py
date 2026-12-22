"""The dashboard: escaping, self-containment and what it shows."""

from __future__ import annotations

import re
from pathlib import Path

from caliper.history.dashboard import render_dashboard, write_dashboard
from caliper.history.db import MetricRow, RunRecord, TriggerRow

HOSTILE = '<script>alert(1)</script>"&'


def record(
    n: int,
    *,
    repo: str = "repo",
    mode: str = "LONGITUDINAL",
    ratio: float | None = 0.05,
    verdict: str = "PASS",
    rule: str | None = None,
    head: str | None = None,
    when: str | None = None,
) -> RunRecord:
    chr_row = (
        MetricRow("ok", 4.6, {"churn_ratio": ratio, "baseline_churn": 0.03})
        if ratio is not None
        else MetricRow("not_applicable", None)
    )
    return RunRecord(
        n,
        repo,
        head or f"commit{n}",
        None,
        mode,
        "",
        verdict,
        verdict,
        "1",
        "1.1",
        "",
        "g",
        when or f"2026-01-{n + 1:02d}T00:00:00Z",
        10,
        (4.0, 3.0, None, 5.0),
        3.5,
        {"CHR": chr_row},
        (TriggerRow(rule, "CODE", "REVIEW", True, 2),) if rule else (),
    )


def test_shows_trend_profile_verdicts_triggers_and_regressions() -> None:
    html = render_dashboard(
        [record(0, ratio=0.02), record(1, ratio=0.09, verdict="REVIEW", rule="COC-001")]
    )
    for heading in (
        "14-day churn (CHR)",
        "Pillar profile over time",
        "Verdict mix",
        "Top triggers",
        "Regressions",
    ):
        assert f"<h2>{heading}</h2>" in html
    assert "9.0%" in html and "tolerance 3%" in html
    assert "Caliper Index (Advisory — Uncalibrated)" in html
    assert "COC-001 CODE" in html
    assert "PASS → REVIEW" in html
    # Never scored: said so in words, with no empty axis pretending to be data.
    assert 'P3 Security</h3><p class="sub">not measured in tree-wide runs</p>' in html


def test_repository_text_is_escaped() -> None:
    html = render_dashboard(
        [
            record(0, repo=HOSTILE, head=HOSTILE, rule=HOSTILE, when=HOSTILE),
            record(1, repo=HOSTILE, head=HOSTILE),
        ],
        title=HOSTILE,
    )
    assert "<script" not in html
    assert "&lt;script&gt;" in html


def test_is_self_contained_and_deterministic() -> None:
    runs = [record(0), record(1, mode="PR_DIFF", ratio=None)]
    html = render_dashboard(runs)
    assert html == render_dashboard(runs)
    assert not re.search(r"https?:|<script|<link|src=|url\(|@import", html)
    assert "prefers-color-scheme:dark" in html


def test_unmeasured_is_shown_as_unmeasured() -> None:
    html = render_dashboard([record(0, ratio=None)])
    assert "No longitudinal audit with observed lines yet." in html
    assert "not measured" in html


def test_repositories_are_kept_apart_and_empty_input_works(tmp_path: Path) -> None:
    html = render_dashboard([record(0, repo="one"), record(1, repo="two")])
    assert html.count("<h2>Verdict mix</h2>") == 2
    written = write_dashboard([], tmp_path / "out" / "d.html")
    assert "No data" in written.read_text()
