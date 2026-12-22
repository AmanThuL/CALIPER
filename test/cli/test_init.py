"""``caliper init``: the files it writes and the shell the workflow runs."""

from __future__ import annotations

import json
import os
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
    assert list((tmp_path / "outside").rglob("*.yml")) == []
    capsys.readouterr()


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


FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
data = json.load(open(os.environ["FAKE_GH_DATA"]))
path = next(a for a in sys.argv if a.startswith("repos/"))
if path.endswith("/reviews"):
    print("\\n".join(json.dumps(r) for r in data["reviews"]))
else:
    print(data["permissions"].get(path.split("/")[-2], "read"))
"""


def review(login: str, state: str, commit: str = "head", kind: str = "User") -> dict[str, object]:
    return {"user": {"login": login, "type": kind}, "state": state, "commit_id": commit}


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
    binary = tmp_path / "bin" / "gh"
    binary.parent.mkdir()
    binary.write_text(FAKE_GH)
    binary.chmod(0o755)
    permissions = {"maintainer": "write", "owner": "admin", "author": "admin", "bot": "write"}
    data = tmp_path / "data.json"
    data.write_text(json.dumps({"reviews": reviews, "permissions": permissions}))
    output = tmp_path / "output"
    environment = {
        "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
        "FAKE_GH_DATA": str(data),
        "GITHUB_OUTPUT": str(output),
        "REPO": "o/r",
        "PR": "1",
        "HEAD_SHA": "head",
        "AUTHOR": "author",
    }
    script = SCRIPTS["Detect human approval"]
    subprocess.run(["bash", "-e", "-c", script], env=environment, check=True, timeout=60)
    assert output.read_text() == f"approved={expected}\n"
