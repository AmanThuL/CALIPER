"""No report names the machine it was produced on."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from caliper import cli
from caliper.core.redact import redact_report, redactor, repository_name
from caliper.report.html import render_html
from caliper.report.json_out import render_json
from caliper.report.markdown import render_markdown
from caliper.report.prometheus import render_prometheus
from caliper.report.text import render_text
from caliper.schema.sarif import sarif_json
from caliper.schema.v1_1 import (
    ConfigInfo,
    Criticality,
    EngineInfo,
    EngineStatus,
    IncompleteCause,
)

RENDERERS = (
    render_json,
    sarif_json,
    render_markdown,
    render_html,
    render_prometheus,
    render_text,
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    directory = tmp_path / "home" / "jane.doe"
    directory.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(directory))
    return directory


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("https://jane:s3cret@host.invalid/acme/widget.git", "widget"),
        ("https://host.invalid/acme/widget?token=s3cret", "widget"),
        ("git@host.invalid:acme/widget.git", "widget"),
        ("host.invalid:widget", "widget"),
        ("ssh://git@host.invalid:22/acme/widget/", "widget"),
        ("/home/jane.doe/mirrors/widget/.git", "widget"),
        ("file:///home/jane.doe/widget.git", "widget"),
        ("https://jane:s3cret@host.invalid", "checkout"),
        ("", "checkout"),
    ],
)
def test_repository_name_never_holds_host_user_or_path(make_repo, origin, expected):
    repo = make_repo({"a.py": "x = 1\n"}, name="checkout")
    if origin:
        repo.git("config", "remote.origin.url", origin)
    assert repository_name(repo.path) == expected


def test_text_filter_respects_path_boundaries(home):
    clean = redactor(Path("/srv/app"))
    assert clean("/srv/app/src/x.py and /srv/app.") == "src/x.py and /srv/app."
    assert clean("in /srv/app: /srv/application, /data/srv/app/x") == (
        "in .: /srv/application, /data/srv/app/x"
    )
    assert clean(f"{home}/.cache/x") == "~/.cache/x"
    scratch = f"{tempfile.gettempdir()}/caliper-ruff-a1b2c3/src/f000001.py"
    assert clean(f"failed on {scratch}") == "failed on <scratch>/src/f000001.py"


def test_report_fields_are_redacted_but_source_snippets_are_verbatim(home, finding, make_report):
    repo = home / "work" / "widget"
    scratch = f"{tempfile.gettempdir()}/caliper-pyright-zz9"
    snippet = f'open("{home}/data")'
    report = make_report(
        [
            finding(
                "COC-001",
                message=f"cannot resolve {repo}/pkg/mod.py",
                evidence={"snippet": snippet, "file": f"{scratch}/f000001.py"},
            )
        ],
        causes=[
            IncompleteCause(
                engine="ruff",
                code="ENGINE_FAILURE",
                criticality=Criticality.ADVISORY,
                detail=f"{home}/.venv/bin/ruff: {scratch}/x: {repo}: denied",
            )
        ],
        engines=[EngineInfo(name="ruff", status=EngineStatus.CRASHED, detail=str(repo))],
        config=ConfigInfo(policy_path=f"{home}/gates/strict.yaml"),
    )
    clean = redact_report(report, repo)
    assert clean.findings[0].evidence == {"snippet": snippet, "file": "<scratch>/f000001.py"}
    assert clean.findings[0].message == "cannot resolve pkg/mod.py"
    assert clean.findings[0].fingerprint == report.findings[0].fingerprint
    assert clean.incomplete[0].detail == "~/.venv/bin/ruff: <scratch>/x: .: denied"
    assert clean.config.policy_path == "strict.yaml"
    without_snippet = clean.model_dump(mode="json")
    del without_snippet["findings"][0]["evidence"]["snippet"]
    assert str(home) not in json.dumps(without_snippet)


def test_no_output_of_a_real_run_names_the_machine(home, make_repo, tmp_path, capsys):
    repo = make_repo({"app.py": "x = 1\n"}, name="checkout")
    repo.git("config", "remote.origin.url", "https://u:s3cret@host.invalid/acme/widget.git")
    repo.branch("feature")
    body = "".join(f"{'    ' * (i + 1)}if a > {i}:\n" for i in range(9))
    repo.commit({"app.py": f"def deep(a):\n{body}{'    ' * 10}return a\n"})
    outside = home / "strict.yaml"
    outside.write_text("version: 1\n")
    outputs = {name: tmp_path / "out" / name for name in cli.FORMATS}
    outputs["json"].parent.mkdir()
    flags = [f"--output={name}={path}" for name, path in outputs.items()]
    gate = ["-C", str(repo.path), "gate", "--metrics", "CoC,MCD", "--policy", str(outside)]
    assert cli.main([*gate, "--shadow", "--pr", "3", *flags]) == 0
    label = ["-C", str(repo.path), "shadow", "label", "3", "COC-001", "missed"]
    assert cli.main([*label, "--path", str(repo.path / "app.py")]) == 0
    capsys.readouterr()

    texts = {name: path.read_text() for name, path in outputs.items()}
    texts["shadow"] = (repo.path / ".git" / "caliper" / "shadow.jsonl").read_text()
    assert cli.main(["-C", str(repo.path), "dashboard"]) == 0
    texts["dashboard"] = (repo.path / ".git" / "caliper" / "dashboard.html").read_text()
    for name, text in texts.items():
        assert str(tmp_path) not in text, name
        assert "s3cret" not in text and "jane.doe" not in text, name
    assert json.loads(texts["json"])["repo"] == "widget"
    assert '"path":"app.py"' in texts["shadow"].replace(" ", "")
