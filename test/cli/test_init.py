"""``caliper init``: the files it writes and the shell the workflow runs."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from caliper import cli
from caliper.config.loader import parse_contract, parse_policy
from caliper.report.scaffold import WORKFLOW_PATH, workflow

STEPS = yaml.safe_load(workflow())["jobs"]["gate"]["steps"]
SCRIPTS = {s["name"]: s["run"] for s in STEPS if "run" in s}


def test_init_writes_valid_files_and_never_overwrites(make_repo, capsys):
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write(".caliper/arch.yaml", "version: 1\n")
    assert cli.main(["-C", str(repo.path), "init"]) == 0
    out = capsys.readouterr().out
    assert "kept .caliper/arch.yaml" in out
    assert not (repo.path / "caliper.arch.yaml").exists()
    parse_policy((repo.path / "caliper.policy.yaml").read_bytes(), "policy")

    (repo.path / WORKFLOW_PATH).write_text("mine\n")
    assert cli.main(["-C", str(repo.path), "init"]) == 0
    assert (repo.path / WORKFLOW_PATH).read_text() == "mine\n"
    assert "created" not in capsys.readouterr().out


def test_starter_contract_parses(make_repo):
    repo = make_repo()
    assert cli.main(["-C", str(repo.path), "init"]) == 0
    parse_contract((repo.path / "caliper.arch.yaml").read_bytes(), "contract")


def test_init_refuses_a_directory_that_leads_outside(make_repo, tmp_path, capsys):
    repo = make_repo()
    (tmp_path / "outside").mkdir()
    (repo.path / ".github").symlink_to(tmp_path / "outside")
    assert cli.main(["-C", str(repo.path), "init"]) == 2
    assert list((tmp_path / "outside").iterdir()) == []
    assert not (repo.path / "caliper.policy.yaml").exists()
    capsys.readouterr()


def test_actions_are_pinned_to_a_commit_with_the_version_beside_it():
    lines = [line.strip() for line in workflow().splitlines() if "uses:" in line]
    assert len(lines) == sum("uses" in step for step in STEPS) == 4
    pinned = re.compile(r"- uses: [\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
    assert [line for line in lines if not pinned.fullmatch(line)] == []


def test_workflow_installs_before_checkout_and_runs_in_shadow_mode():
    names = [s.get("name") or s.get("uses", "") for s in STEPS]
    checkout = next(i for i, n in enumerate(names) if n.startswith("actions/checkout"))
    assert names.index("Install Caliper") < checkout
    assert "flags=(--shadow)" in SCRIPTS["Gate"]


@pytest.mark.parametrize(
    ("spec", "installed"),
    [
        (None, False),
        ("", False),
        ("--index-url=https://example.invalid/simple", False),
        ("git+https://example.invalid/o/r@0123abc", True),
        ("name==1.0; echo injected", True),
    ],
)
def test_install_step_needs_an_explicit_source(tmp_path: Path, spec, installed):
    for tool in ("python", "install-engines"):
        stub = tmp_path / "bin" / tool
        stub.parent.mkdir(exist_ok=True)
        stub.write_text(f'#!/bin/sh\nfor a in "$@"; do echo "{tool}:$a"; done\necho {tool}\n')
        stub.chmod(0o755)
    environment = {"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    if spec is not None:
        environment["CALIPER_PACKAGE_SPEC"] = spec
    result = subprocess.run(
        ["bash", "-e", "-c", SCRIPTS["Install Caliper"]],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    lines = result.stdout.splitlines()
    if installed:
        # The value reaches pip as one argument, never as shell text.
        assert result.returncode == 0 and f"python:{spec}" in lines
        assert "install-engines" in lines and "injected" not in lines
    else:
        assert result.returncode == 1 and "CALIPER_PACKAGE_SPEC" in result.stdout
        assert "python" not in lines


def test_workflow_names_no_package_to_install():
    assert "caliper-quality" not in workflow()
    step = next(s for s in STEPS if s.get("name") == "Install Caliper")
    assert step["env"] == {"CALIPER_PACKAGE_SPEC": "${{ vars.CALIPER_PACKAGE_SPEC }}"}


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_workflow_scripts_are_valid_bash(name):
    assert subprocess.run(["bash", "-n", "-c", SCRIPTS[name]], check=False).returncode == 0
    # Event values reach scripts through the environment only, never by interpolation.
    assert "${{" not in SCRIPTS[name]


COMMIT = "0123456789abcdef0123456789abcdef01234567"
WHEEL = "https://pkgs.example.invalid/caliper-1.0-py3-none-any.whl#sha256=" + "ab" * 32


@pytest.mark.parametrize(
    "spec",
    [
        "caliper-quality==1.0.0b1",
        f"git+https://example.invalid/o/r@{COMMIT}",
        f"caliper-quality @ git+https://example.invalid/o/r@{COMMIT}#subdirectory=a&egg=b",
        WHEEL,
    ],
)
def test_init_writes_a_pinned_source_into_the_workflow(make_repo, capsys, spec):
    repo = make_repo()
    assert cli.main(["-C", str(repo.path), "init", "--package-spec", spec]) == 0
    assert "CALIPER_PACKAGE_SPEC" not in capsys.readouterr().out
    text = (repo.path / WORKFLOW_PATH).read_text()
    steps = yaml.safe_load(text)["jobs"]["gate"]["steps"]
    step = next(s for s in steps if s.get("name") == "Install Caliper")
    assert step["env"] == {"CALIPER_PACKAGE_SPEC": spec}
    assert "vars." not in text and spec not in step["run"]
    assert "@" + "PACKAGE_SPEC@" not in text and "@" + "VERSION@" not in text


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "caliper-quality",
        "caliper-quality>=1.0",
        "caliper-quality==1.*",
        "caliper-quality==1.0,!=1.1",
        "git+https://example.invalid/o/r@main",
        f"git+https://token@example.invalid/o/r@{COMMIT}",
        f"git+http://example.invalid/o/r@{COMMIT}",
        "https://example.invalid/caliper.whl",
        "--index-url=https://example.invalid",
        "./caliper.whl",
        "x==1.0'\n        run: echo",
        "x==1.0 ${{ secrets.TOKEN }}",
        "x==1.0; echo injected",
    ],
)
def test_init_refuses_a_source_that_is_not_pinned_or_not_plain(make_repo, capsys, spec):
    repo = make_repo()
    assert cli.main(["-C", str(repo.path), "init", f"--package-spec={spec}"]) == 2
    assert "pinned source" in capsys.readouterr().err
    assert repo.git("status", "--porcelain") == ""


def test_package_spec_is_not_silently_ignored(make_repo, capsys):
    repo = make_repo()
    repo.write(WORKFLOW_PATH, "mine\n")
    assert cli.main(["-C", str(repo.path), "init", "--package-spec", "a==1"]) == 0
    assert "not applied" in capsys.readouterr().err


def test_forks_are_told_what_to_do():
    assert "forks" in workflow() and "--package-spec" in workflow()


FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
data = json.load(open(os.environ["FAKE_GH_DATA"]))
path = next(a for a in sys.argv if a.startswith("repos/"))
if path.endswith("/reviews"):
    print("\\n".join(json.dumps(r) for r in data["reviews"]))
elif path.endswith("/events"):
    if data["events"] is None:
        sys.exit("HTTP 403")
    print("\\n".join(json.dumps(e) for e in data["events"]))
elif path.endswith("/comments"):
    with open(os.environ["FAKE_GH_DATA"] + ".sent", "w") as sent:
        body = next((a for a in sys.argv if a.startswith("body=@")), None)
        sent.write(open(body[6:]).read() if body else "")
else:
    print(data["permissions"].get(path.split("/")[-2], "read"))
"""


def review(
    login: str, state: str, commit: str = "head", kind: str = "User", hour: int = 10
) -> dict[str, object]:
    return {
        "user": {"login": login, "type": kind},
        "state": state,
        "commit_id": commit,
        "submitted_at": f"2026-01-01T{hour:02}:00:00Z",
    }


def event(kind: str, hour: int) -> dict[str, object]:
    return {"event": kind, "created_at": f"2026-01-01T{hour:02}:00:00Z"}


APPROVAL = [review("maintainer", "APPROVED")]


def detect_approval(tmp_path: Path, reviews, events) -> subprocess.CompletedProcess[str]:
    binary = tmp_path / "bin" / "gh"
    binary.parent.mkdir()
    binary.write_text(FAKE_GH)
    binary.chmod(0o755)
    permissions = {"maintainer": "write", "owner": "admin", "author": "admin", "bot": "write"}
    data = tmp_path / "data.json"
    data.write_text(json.dumps({"reviews": reviews, "events": events, "permissions": permissions}))
    environment = {
        "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
        "FAKE_GH_DATA": str(data),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "REPO": "o/r",
        "PR": "1",
        "HEAD_SHA": "head",
        "AUTHOR": "author",
    }
    script = SCRIPTS["Detect human approval"]
    return subprocess.run(
        ["bash", "-e", "-c", script],
        env=environment,
        check=True,
        timeout=60,
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is preinstalled on GitHub runners")
@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([], "true"),
        ([event("base_ref_changed", 9), event("labeled", 11)], "true"),
        ([event("base_ref_changed", 11)], "false"),
        ([event("base_ref_changed", 10)], "false"),
        ([event("base_ref_changed", 9), event("base_ref_force_pushed", 12)], "false"),
        ([event("automatic_base_change_succeeded", 12)], "false"),
        (None, "false"),  # the history cannot be read
    ],
)
def test_approval_lapses_when_the_base_branch_changes(tmp_path: Path, events, expected):
    result = detect_approval(tmp_path, APPROVAL, events)
    assert (tmp_path / "output").read_text() == f"approved={expected}\n"
    assert ("::warning::" in result.stdout) == (events is None)


def test_a_failed_gate_replaces_the_comment_of_an_earlier_commit(tmp_path: Path):
    step = next(s for s in STEPS if s.get("name") == "Comment on the pull request")
    assert "HEAD_SHA" in step["env"]
    binary = tmp_path / "bin" / "gh"
    binary.parent.mkdir()
    binary.write_text(FAKE_GH)
    binary.chmod(0o755)
    environment = {
        "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
        "FAKE_GH_DATA": str(tmp_path / "data.json"),
        "RUNNER_TEMP": str(tmp_path),
        "REPO": "o/r",
        "PR": "1",
        "HEAD_SHA": "abc123",
        "RUN_URL": "https://example.invalid/run",
    }
    (tmp_path / "data.json").write_text("{}")
    subprocess.run(["bash", "-e", "-c", step["run"]], env=environment, check=True, timeout=60)
    sent = (tmp_path / "data.json.sent").read_text()
    assert sent.startswith("<!-- caliper:report -->\n") and "abc123" in sent
    assert "PASS" not in sent


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is preinstalled on GitHub runners")
@pytest.mark.parametrize(
    ("reviews", "expected"),
    [
        ([], "false"),
        ([review("maintainer", "APPROVED")], "true"),
        ([review("maintainer", "APPROVED", commit="older")], "false"),
        ([review("maintainer", "APPROVED"), review("maintainer", "COMMENTED")], "true"),
        ([review("maintainer", "APPROVED"), review("maintainer", "DISMISSED")], "false"),
        ([review("maintainer", "APPROVED"), review("owner", "CHANGES_REQUESTED")], "false"),
        ([review("maintainer", "APPROVED"), review("visitor", "CHANGES_REQUESTED")], "true"),
        ([review("visitor", "APPROVED")], "false"),
        ([review("author", "APPROVED")], "false"),
        ([review("bot", "APPROVED", kind="Bot")], "false"),
    ],
)
def test_approval_detection(tmp_path: Path, reviews, expected):
    detect_approval(tmp_path, reviews, [])
    assert (tmp_path / "output").read_text() == f"approved={expected}\n"
