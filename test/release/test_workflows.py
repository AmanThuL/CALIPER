"""The GitHub workflows of this repository: what can be checked without GitHub."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))


def _load(name: str) -> dict[Any, Any]:
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


def _steps(workflow: dict[Any, Any]) -> list[dict[str, Any]]:
    return [step for job in workflow["jobs"].values() for step in job.get("steps", [])]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_a_failing_command_in_a_pipe_fails_its_step(path: Path) -> None:
    # `shell: bash` runs `bash -eo pipefail`; without it GitHub runs `bash -e`.
    assert _load(path.name)["defaults"]["run"]["shell"] == "bash"
    assert not [step for step in _steps(_load(path.name)) if "shell" in step]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_actions_are_pinned_to_commits(path: Path) -> None:
    used = re.findall(r"uses: (\S+)(.*)", path.read_text(encoding="utf-8"))
    assert used
    for action, comment in used:
        if not action.startswith("./"):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action)
            assert re.fullmatch(r" # v\d+\.\d+\.\d+", comment)


def test_ci_needs_no_pull_request() -> None:
    triggers = _load("ci.yml")[True]  # YAML 1.1 reads the key `on` as a boolean
    assert triggers["push"] == {"branches": ["**"]}
    assert "pull_request" in triggers
    assert "if" not in _load("ci.yml")["jobs"]["release-check"]


def test_a_release_repeats_every_ci_job_without_shared_caches() -> None:
    jobs = _load("release.yml")["jobs"]
    assert jobs["checks"] == {"uses": "./.github/workflows/ci.yml", "with": {"release": True}}
    assert set(jobs["build"]["needs"]) == {"tag", "checks"}
    ci = _load("ci.yml")
    skipped = {name for name, job in ci["jobs"].items() if "if" in job}
    assert skipped == {"self-check"}
    for name, job in ci["jobs"].items():
        for step in job["steps"] if name not in skipped else []:
            if "actions/cache" in step.get("uses", ""):
                assert step["if"] == "${{ !inputs.release }}"
            if "setup-uv" in step.get("uses", ""):
                assert step["with"]["enable-cache"] == "${{ !inputs.release }}"
    for step in _steps(_load("release.yml")):
        if "setup-uv" in step.get("uses", ""):
            assert step["with"]["enable-cache"] is False


def test_every_published_file_is_attested() -> None:
    steps = _load("release.yml")["jobs"]["github-release"]["steps"]
    attested = next(s for s in steps if "attest" in s.get("uses", ""))["with"]["subject-path"]
    published = re.findall(r"release/\S+", steps[-1]["run"].split("--notes-file", 1)[1])
    published = [p for p in published if p not in ("release/notes.md", "release/SHA256SUMS")]
    assert sorted(attested.split()) == sorted(published)


def test_the_build_backend_is_pinned_with_hashes() -> None:
    lines = (ROOT / "build_tools/build-constraints.txt").read_text().replace("\\\n", " ")
    pins = [line for line in lines.splitlines() if line and not line.startswith("#")]
    assert all("==" in pin and "--hash=sha256:" in pin for pin in pins)
    pinned = {pin.split("==")[0]: pin.split("==")[1].split()[0] for pin in pins}
    pyproject = (ROOT / "pyproject.toml").read_text()
    match = re.search(r'^requires = \["([^"]+)"\]$', pyproject, re.MULTILINE)
    assert match is not None
    backend = Requirement(match[1])
    assert backend.specifier.contains(pinned[backend.name])
    for script in ("build_tools/build_wheel.sh", "build_tools/Dockerfile"):
        text = (ROOT / script).read_text().replace("\\\n", " ")
        builds = [line for line in text.splitlines() if "uv build" in line]
        assert builds
        assert all("--build-constraints" in b and "--require-hashes" in b for b in builds)
    context = (ROOT / "build_tools/Dockerfile.dockerignore").read_text().splitlines()
    assert "!build_tools/build-constraints.txt" in context
    assert "uv build" not in "".join(path.read_text() for path in WORKFLOWS)


@pytest.fixture
def tagged(make_repo, tmp_path: Path):
    """Run the tag step of release.yml for a tag, in a clone of a repository with branches."""
    origin = make_repo({"a": "1"}, name="origin")
    origin.git("tag", "-a", "v1.0.0", "-m", "x")
    origin.git("tag", "-a", "v1.1.0-beta.1", "-m", "x")
    origin.git("tag", "v1.0.9")
    origin.branch("release/1.0")
    origin.commit({"a": "2"})
    origin.git("tag", "-a", "v1.0.1", "-m", "x")
    origin.git("tag", "-a", "v2.0.0", "-m", "x")
    origin.git("tag", "-a", "v1.0.2-rc.1", "-m", "x")
    origin.branch("feature")
    origin.commit({"a": "3"})
    origin.git("tag", "-a", "v1.0.2", "-m", "x")
    clone = tmp_path / "clone"
    origin.git("clone", "-q", str(origin.path), str(clone))
    stub = tmp_path / "bin/gh"
    stub.parent.mkdir()
    stub.write_text('#!/bin/sh\nexec git cat-file -t "refs/tags/${2##*/tags/}"\n')
    stub.chmod(0o755)
    steps = _load("release.yml")["jobs"]["tag"]["steps"]
    script = next(step["run"] for step in steps if "GH_TOKEN" in step.get("env", {}))

    def run(tag: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{stub.parent}:{os.environ['PATH']}",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_SHA": origin.git("rev-parse", f"{tag}^{{commit}}"),
            "TAG": tag,
        }
        return subprocess.run(
            ["bash", "-eo", "pipefail", "-c", script],
            cwd=clone,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    return run


@pytest.mark.parametrize("tag", ["v1.0.0", "v1.1.0-beta.1", "v1.0.1", "v1.0.2-rc.1"])
def test_release_accepts_tags_on_main_and_on_their_own_release_branch(tagged, tag: str) -> None:
    result = tagged(tag)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("tag", "reason"),
    [
        ("v2.0.0", "not on main or release/2.0"),  # it is on release/1.0
        ("v1.0.2", "not on main or release/1.0"),  # only on a feature branch
        ("v1.0.9", "must be annotated"),
    ],
)
def test_release_refuses_other_tags(tagged, tag: str, reason: str) -> None:
    result = tagged(tag)
    assert result.returncode == 1
    assert reason in result.stdout
