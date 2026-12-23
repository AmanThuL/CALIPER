"""Tracking database, regression detection and shadow telemetry."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from caliper.errors import CaliperError, UsageError
from caliper.history.db import (
    HistoryDB,
    compare_runs,
    default_db_path,
    find_regressions,
    utc_text,
)
from caliper.history.shadow import ShadowLabel, ShadowLog, ShadowRun, default_shadow_path
from caliper.schema.v1_1 import (
    ConfigInfo,
    Coverage,
    Enforcement,
    EngineInfo,
    EngineStatus,
    Finding,
    MetricResult,
    MetricStatus,
    Pillar,
    Profile,
    Report,
    Scope,
    Severity,
    Trigger,
    Verdict,
)

Make = Callable[..., Any]
SOURCE = "password = 'hunter2'  # the offending line"


def report(
    head: str = "a" * 40,
    *,
    mode: Scope = Scope.FULL_REPO,
    score: float | None = 4.0,
    verdict: Verdict = Verdict.PASS,
    triggers: tuple[str, ...] = (),
    at: str = "2026-03-01T00:00:00Z",
    policy: str = "p1",
    duration: int = 5,
) -> Report:
    status = MetricStatus.OK if score is not None else MetricStatus.INCOMPLETE
    finding = Finding(
        rule_id="COC-001",
        code="COMPLEX_FUNCTION",
        metric="CoC",
        severity=Severity.REVIEW,
        message=SOURCE,
        path="pkg/a.py",
        symbol="secret_symbol",
        evidence={"snippet": SOURCE},
    )
    return Report(
        generated_at=at,
        mode=mode,
        repo="repo",
        head=head,
        verdict=verdict,
        enforcement=Enforcement(effective_verdict=verdict, exit_code=0),
        triggers=[
            Trigger(rule_id=r, code="X", band=Verdict.REVIEW, fingerprints=[finding.fingerprint])
            for r in triggers
        ],
        metrics={
            "CoC": MetricResult(
                abbr="CoC",
                pillar=Pillar.P1_STRUCTURAL,
                scope=mode,
                status=status,
                score=score,
                values={"max": 30, "worst": SOURCE, "ratio": 0.5},
                findings=[finding],
            )
        },
        findings=[finding],
        profile=Profile(p1_struct=score, caliper_index=score),
        engines=[EngineInfo(name="ruff", status=EngineStatus.OK, duration_ms=duration)],
        coverage=Coverage(sloc=120),
        config=ConfigInfo(policy_digest=policy),
    )


def test_record_is_idempotent_and_keeps_only_summaries(tmp_path: Path) -> None:
    path = tmp_path / "state" / "h.db"
    with HistoryDB(path) as db:
        assert db.record(report(), commit_time="2026-02-01T00:00:00Z") is True
        # Same result, produced later and faster.
        again = report(at="2026-03-02T00:00:00Z", duration=1)
        assert db.record(again, commit_time="2026-02-01T00:00:00Z") is False
    with HistoryDB(path) as db:
        [run] = db.runs()
    assert run.metrics["CoC"].numbers == {"max": 30, "ratio": 0.5}
    assert (run.commit_time, run.sloc, run.pillars[0]) == ("2026-02-01T00:00:00Z", 120, 4.0)
    with sqlite3.connect(path) as raw:
        assert raw.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        dump = "\n".join(raw.iterdump())
    assert "hunter2" not in dump and "secret_symbol" not in dump


def test_hostile_text_is_stored_as_data(tmp_path: Path) -> None:
    hostile = "'; DROP TABLE runs; --"
    with HistoryDB(tmp_path / "h.db") as db:
        db.record(report(head=hostile), pr=hostile)
        assert [r.head for r in db.runs(repo="repo")] == [hostile]
        assert db.runs(repo=hostile) == []


def test_newer_schema_and_non_database_are_rejected(tmp_path: Path) -> None:
    newer = tmp_path / "newer.db"
    with sqlite3.connect(newer) as raw:
        raw.execute("PRAGMA user_version=99")
    with pytest.raises(CaliperError, match="schema version 99"):
        HistoryDB(newer)
    junk = tmp_path / "junk.db"
    junk.write_text("not a database, but long enough to be read as a header" * 20)
    with pytest.raises(CaliperError):
        HistoryDB(junk)


def test_runs_are_ordered_by_commit_time_and_filtered(tmp_path: Path) -> None:
    with HistoryDB(tmp_path / "h.db") as db:
        db.record(report(head="new"), commit_time="2026-03-01T00:00:00Z")
        db.record(report(head="old"), commit_time="2026-01-01T00:00:00Z")
        db.record(report(head="pr", mode=Scope.PR_DIFF), commit_time="2026-02-01T00:00:00Z")
        assert [r.head for r in db.runs()] == ["old", "pr", "new"]
        assert [r.head for r in db.runs(mode=Scope.FULL_REPO)] == ["old", "new"]
        assert [r.head for r in db.runs(limit=1)] == ["new"]


def test_regressions_between_tree_wide_runs(tmp_path: Path) -> None:
    with HistoryDB(tmp_path / "h.db") as db:
        db.record(report(head="1", score=4.5), commit_time="1")
        db.record(report(head="pr", mode=Scope.PR_DIFF, score=0.0), commit_time="2")
        db.record(report(head="2", score=4.45), commit_time="3")
        db.record(
            report(head="3", score=3.0, verdict=Verdict.REVIEW, triggers=("COC-001",), policy="p2"),
            commit_time="4",
        )
        db.record(report(head="4", score=None), commit_time="5")
        runs = db.runs()
    first, second = find_regressions(runs)
    assert first.after.head == "3" and first.config_changed
    assert {(r.kind, r.subject) for r in first.regressions} == {
        ("verdict", "verdict"),
        ("trigger", "COC-001"),
        ("metric", "CoC"),
    }
    assert [(r.kind, r.subject) for r in second.regressions] == [("incomplete", "CoC")]
    assert compare_runs(runs[0], runs[2]).regressions == ()


def test_default_paths_are_in_the_git_common_dir(make_repo: Make, tmp_path: Path) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    repo.git("worktree", "add", "-q", str(tmp_path / "other"))
    state = repo.path.resolve() / ".git" / "caliper"
    assert default_db_path(tmp_path / "other") == state / "history.db"
    assert default_shadow_path(repo.path) == state / "shadow.jsonl"


def test_shadow_records_carry_no_source(tmp_path: Path) -> None:
    log = ShadowLog(tmp_path / "s" / "shadow.jsonl")
    log.record_report(report(mode=Scope.PR_DIFF), "acme/app#7")
    text = log.path.read_text()
    assert "hunter2" not in text and "secret_symbol" not in text
    [record] = log.read().records
    assert isinstance(record, ShadowRun)
    assert (record.pr, record.findings[0].path) == ("acme/app#7", "pkg/a.py")
    assert log.path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    ("pr", "rule", "label", "fingerprint"),
    [
        ("7", "COC-001", "agree", None),
        ("7", "COC-001", "agree", "xyz"),
        ("7", "coc", "missed", None),
        ("has space", "COC-001", "missed", None),
        ("7", "COC-001", "maybe", "0" * 32),
    ],
)
def test_invalid_labels_are_rejected(tmp_path: Path, pr, rule, label, fingerprint) -> None:
    log = ShadowLog(tmp_path / "shadow.jsonl")
    with pytest.raises(UsageError):
        log.label(pr, rule, label, fingerprint=fingerprint)
    assert not log.path.exists()


def test_a_cut_off_line_is_reported_and_does_not_swallow_the_next(tmp_path: Path) -> None:
    log = ShadowLog(tmp_path / "shadow.jsonl")
    log.label("1", "COC-001", "missed")
    with log.path.open("a") as handle:
        handle.write('{"type": "label", "pr": "2"')
    log.label("3", "COC-001", "missed")
    contents = log.read()
    assert [r.pr for r in contents.records] == ["1", "3"]
    assert contents.invalid_lines == (2,)


def test_unknown_fields_are_invalid(tmp_path: Path) -> None:
    log = ShadowLog(tmp_path / "shadow.jsonl")
    log.path.write_text(
        json.dumps(
            {"type": "label", "pr": "1", "rule_id": "COC-001", "label": "missed", "src": "x"}
        )
    )
    assert log.read().invalid_lines == (1,)


def test_export_import_round_trip_is_idempotent(tmp_path: Path) -> None:
    source = ShadowLog(tmp_path / "a.jsonl")
    source.record_report(report(mode=Scope.PR_DIFF), "1")
    source.label("1", "COC-001", "agree", fingerprint="0" * 32, at="2026-01-01T00:00:00Z")
    assert source.export(tmp_path / "exported.jsonl") == 2
    target = ShadowLog(tmp_path / "b.jsonl")
    assert target.import_from(tmp_path / "exported.jsonl") == (2, 0)
    assert target.import_from(tmp_path / "exported.jsonl") == (0, 2)
    assert target.read().records == source.read().records
    assert isinstance(target.read().records[1], ShadowLabel)
    (tmp_path / "bad.jsonl").write_text("{}\n")
    with pytest.raises(UsageError, match="line 1"):
        target.import_from(tmp_path / "bad.jsonl")
    with pytest.raises(UsageError):
        target.import_from(tmp_path / "missing.jsonl")


def test_shadow_records_name_the_repository(tmp_path: Path) -> None:
    log = ShadowLog(tmp_path / "a.jsonl")
    log.record_report(report(mode=Scope.PR_DIFF), "1")
    log.label("1", "COC-001", "agree", fingerprint="0" * 32, repo="web")
    assert [r.repo for r in log.read().records] == [report().repo, "web"]


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "1970-01-01T00:00:00Z"),
        (-(10**12), "1970-01-01T00:00:00Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
        (253_402_300_800, "9999-12-31T23:59:59Z"),
        (2**63, "9999-12-31T23:59:59Z"),
    ],
)
def test_any_commit_date_has_a_text(seconds: int, text: str) -> None:
    assert utc_text(seconds) == text
