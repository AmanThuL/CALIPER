"""The command line end to end, on metrics that need no external tool."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from caliper import cli
from caliper.errors import UsageError
from caliper.ingest.gitio import GitRepo
from caliper.schema.v1_1 import Report

NATIVE = "CoC,MCD"
SIMPLE = "def f(a):\n    return a\n"


def nested(depth: int = 9) -> str:
    body = "".join(f"{'    ' * (i + 1)}if a > {i}:\n" for i in range(depth))
    return f"def deep(a):\n{body}{'    ' * (depth + 1)}return a\n    return 0\n"


@pytest.fixture(autouse=True)
def _no_ci_environment(monkeypatch):
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)


@pytest.fixture
def repo(make_repo):
    return make_repo({"app.py": SIMPLE})


@pytest.fixture
def run(repo, capsys):
    def invoke(*argv: str, at: Path | None = None) -> tuple[int, str, str]:
        code = cli.main(["-C", str(at or repo.path), *argv])
        out, err = capsys.readouterr()
        return code, out, err

    return invoke


def gate(run, *extra: str):
    return run("gate", "--metrics", NATIVE, *extra)


def report_of(text: str) -> Report:
    return Report.model_validate_json(text)


# -- gate --------------------------------------------------------------------


def test_clean_change_passes(repo, run):
    repo.write("app.py", SIMPLE + "\n\ndef g():\n    return 1\n")
    code, out, err = gate(run)
    assert code == 0 and out.startswith("PASS")
    assert "head worktree" in err


def test_complex_function_needs_review(repo, run):
    repo.write("app.py", SIMPLE + "\n\n" + nested())
    code, out, _ = gate(run)
    assert code == 4
    assert "COC-001" in out and "app.py:5" in out and "Next:" in out


def test_approval_and_shadow_change_only_the_exit_code(repo, run):
    repo.write("app.py", SIMPLE + "\n\n" + nested())
    code, out, _ = gate(run, "--approved", "--format", "json")
    assert code == 0 and report_of(out).verdict == "REVIEW"
    code, out, _ = gate(run, "--shadow", "--format", "json")
    assert code == 0 and report_of(out).verdict == "REVIEW"


def test_existing_problems_are_not_the_changes_fault(repo, run):
    repo.commit({"old.py": nested()})
    repo.write("app.py", SIMPLE + "# note\n")
    code, _, _ = gate(run)
    assert code == 0


def test_default_head_is_the_commit_when_clean_and_base_is_the_merge_base(repo, run):
    start = repo.git("rev-parse", "HEAD")
    repo.branch("feature")
    repo.commit({"app.py": SIMPLE + "\n\n" + nested()})
    repo.checkout("main")
    repo.commit({"other.py": SIMPLE})
    repo.checkout("feature")
    code, out, err = gate(run, "--format", "json")
    assert code == 4
    assert f"merge base {start[:12]}" in err
    assert report_of(out).head == repo.git("rev-parse", "HEAD")


def test_default_base_follows_the_pull_request_target(repo, monkeypatch):
    repo.git("branch", "release")
    monkeypatch.setenv("GITHUB_BASE_REF", "release")
    assert cli.default_base(GitRepo(repo.path)) == "release"


def test_no_default_branch_is_a_usage_error(make_repo, run):
    other = make_repo({"app.py": SIMPLE}, name="other")
    other.git("branch", "-m", "trunk")
    code, out, err = run("gate", "--metrics", NATIVE, at=other.path)
    assert code == 2 and out == "" and "--base" in err


def test_every_format_and_repeated_outputs(repo, run, tmp_path):
    repo.write("app.py", SIMPLE + "\n\n" + nested())
    outputs = {name: tmp_path / "out" / name for name in cli.FORMATS}
    outputs["json"].parent.mkdir()
    flags = [f"--output={name}={path}" for name, path in outputs.items()]
    code, out, _ = gate(run, *flags)
    assert code == 4 and out.startswith("REVIEW")
    assert report_of(outputs["json"].read_text()).verdict == "REVIEW"
    assert json.loads(outputs["sarif"].read_text())["version"] == "2.1.0"
    assert outputs["markdown"].read_text().startswith("<!-- caliper:report -->")
    assert outputs["html"].read_text().lower().startswith("<!doctype html>")
    assert "# TYPE " in outputs["prometheus"].read_text()


def test_bare_output_path_takes_the_format_and_keeps_text_on_the_terminal(repo, run, tmp_path):
    target = tmp_path / "report.out"
    code, out, _ = gate(run, "--format", "sarif", "--output", str(target))
    assert code == 0 and out.startswith("PASS")
    assert json.loads(target.read_text())["version"] == "2.1.0"


def test_event_payload_supplies_commits_and_scope(repo, run, tmp_path):
    base = repo.git("rev-parse", "HEAD")
    repo.branch("feature")
    head = repo.commit({"elsewhere.py": SIMPLE})
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 7,
                    "title": "t",
                    "body": "Caliper-Scope: app.py",
                    "user": {"login": "someone"},
                    "base": {"sha": base},
                    "head": {"sha": head, "ref": "feature"},
                }
            }
        )
    )
    code, out, _ = gate(run, "--event", str(event), "--format", "json", "--shadow")
    report = report_of(out)
    assert code == 0 and report.head == head
    shadow_log = repo.path / ".git" / "caliper" / "shadow.jsonl"
    [record] = [json.loads(line) for line in shadow_log.read_text().splitlines()]
    assert record["pr"] == "#7" and record["head"] == head


@pytest.mark.parametrize(
    "argv",
    [
        ["gate", "--base", "nope"],
        ["gate", "--metrics", "bogus"],
        ["gate", "--body-file", "/does/not/exist"],
        ["gate", "--event", "/does/not/exist"],
        ["scan", "--window", "soon"],
        ["shadow", "label", "1", "NOPE-001", "agree"],
    ],
)
def test_usage_errors_are_one_line_and_exit_2(run, argv):
    code, out, err = run(*argv)
    assert code == 2 and out == ""
    assert len(err.strip().splitlines()) == 1 and "Traceback" not in err


def test_debug_shows_the_traceback(run):
    with pytest.raises(UsageError):
        run("gate", "--metrics", "bogus", "--debug")


def test_not_a_repository(tmp_path, capsys):
    assert cli.main(["-C", str(tmp_path), "gate"]) == 2
    assert "error:" in capsys.readouterr().err


def test_policy_inside_the_change_is_governance(repo, run):
    repo.write("caliper.policy.yaml", "version: 1\n")
    code, out, _ = gate(run, "--policy", str(repo.path / "caliper.policy.yaml"))
    assert code == 4 and "CFG-001" in out


# -- scan and history --------------------------------------------------------


def test_scan_full_with_window_runs_as_the_sdd_writes_it(repo, run):
    repo.commit({"deep.py": nested()}, date=datetime.now(UTC) - timedelta(days=1))
    code, out, _ = run("scan", "--full", "--window", "14d", "--metrics", "CoC,CHR", "--format=json")
    report = report_of(out)
    assert code == report.enforcement.exit_code
    assert set(report.metrics) >= {"CoC", "CHR"}


def test_dashboard_shows_recorded_scans_and_leaves_the_tree_clean(repo, run):
    assert run("scan", "--metrics", "CoC")[0] == 0
    code, out, _ = run("dashboard")
    assert code == 0 and "(1 run(s))" in out
    assert (repo.path / ".git" / "caliper" / "dashboard.html").is_file()
    assert repo.git("status", "--porcelain") == ""


def test_no_record_and_uncommitted_states_are_not_recorded(repo, run):
    assert run("scan", "--metrics", "CoC", "--no-record")[0] == 0
    repo.write("app.py", SIMPLE + "# dirty\n")
    assert run("scan", "--metrics", "CoC")[0] == 0
    assert gate(run)[0] == 0
    assert "(0 run(s))" in run("dashboard")[1]


def test_shadow_label_export_import_report(repo, run, tmp_path):
    repo.branch("feature")
    repo.commit({"app.py": SIMPLE + "\n\n" + nested()})
    code, out, _ = gate(run, "--shadow", "--pr", "12", "--format", "json")
    assert code == 0
    fingerprint = report_of(out).findings[0].fingerprint

    assert run("shadow", "label", "12", "COC-001", "agree", "--fingerprint", fingerprint)[0] == 0
    exported = tmp_path / "shadow.jsonl"
    assert run("shadow", "export", str(exported))[0] == 0
    merged = tmp_path / "merged.jsonl"
    assert run("shadow", "import", "--log", str(merged), str(exported))[0] == 0

    code, out, _ = run("shadow", "report", "--json", "--log", str(merged))
    calibration = json.loads(out)["calibration"]
    rule = next(r for r in calibration["rules"] if r["name"] == "COC-001")
    assert code == 0 and calibration["prs"] == 1 and rule["agree"] == 1
    assert rule["status"] == "insufficient_data"
    assert "calibration over 1 PR(s)" in run("shadow", "report")[1]


# -- other commands ----------------------------------------------------------


def test_version_reports_every_axis(run):
    code, out, _ = run("version", "--json")
    assert code == 0
    assert set(json.loads(out)) == {
        "tool",
        "report_schema",
        "policy",
        "architecture_contract",
        "languages",
        "tracking_database",
        "registry_index",
    }
    assert cli.__version__ in run("version")[1]


def test_schema_is_the_report_schema(run):
    code, out, _ = run("schema")
    assert code == 0 and "findings" in json.loads(out)["properties"]


def test_doctor_reports_a_missing_required_tool(run, monkeypatch, tmp_path):
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "none"))
    monkeypatch.setattr("caliper.report.doctor.find_tool", lambda name, **_: None)
    code, out, _ = run("doctor", "--json")
    found = json.loads(out)
    assert code == 3 and not found["ok"]
    assert {e["name"]: e["status"] for e in found["engines"]}["ruff"] == "missing"
    assert "INCOMPLETE" in run("doctor")[1]


def test_registry_status_and_refresh(run, monkeypatch, tmp_path):
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engines"))
    code, out, _ = run("registry", "status", "--json")
    assert code == 0 and json.loads(out)["filters"] == {"pypi": None, "npm": None}

    calls = []

    def fake(ecosystems, dest):
        calls.append((list(ecosystems), dest))
        return {"pypi": {"count": 3, "path": str(tmp_path / "x" / "pypi.bloom")}}

    monkeypatch.setattr(cli, "refresh", fake)
    code, out, err = run(
        "registry", "refresh", "--ecosystem", "pypi", "--dest", str(tmp_path / "x")
    )
    assert code == 0 and calls == [(["pypi"], tmp_path / "x")]
    assert "3 names" in out and "policy reads filters from" in err


def test_window_forms():
    assert (cli.parse_window("14d"), cli.parse_window("2w"), cli.parse_window("30")) == (14, 14, 30)
    for bad in ("0d", "-1", "1y", ""):
        with pytest.raises(UsageError):
            cli.parse_window(bad)
