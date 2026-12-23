from __future__ import annotations

import json

import pytest

from caliper.errors import UsageError
from caliper.ingest.prmeta import (
    build_metadata,
    detect_agent,
    in_scope,
    parse_scope_trailers,
    read_github_event,
    read_plan_file,
)


def test_scope_trailers() -> None:
    body = "text\nCaliper-Scope: src/a.py, `docs/`\n- caliper-scope: lib/{x,y}/** tests\nno: z"
    assert parse_scope_trailers(body) == ("docs/", "lib/{x,y}/**", "src/a.py", "tests")
    assert parse_scope_trailers("") == ()


@pytest.mark.parametrize(
    ("path", "covered"),
    [
        ("src/a.py", True),
        ("docs/x/y.md", True),
        ("lib/x/z.py", True),
        ("src/b.py", False),
        ("srcx/a.py", False),
    ],
)
def test_in_scope(path: str, covered: bool) -> None:
    assert in_scope(path, ["src/a.py", "docs/", "lib/{x,y}/**", "bad["]) is covered


def test_scope_precedence(tmp_path) -> None:
    plan = tmp_path / "plan.yaml"
    plan.write_text("scope: [planned/]\n")
    body = "Caliper-Scope: trailer/"
    cli = build_metadata(body=body, plan_file=plan, scope=["a.py,b.py"])
    assert (cli.declared_paths, cli.scope_source) == (("a.py", "b.py"), "cli")
    planned = build_metadata(body=body, plan_file=plan)
    assert (planned.declared_paths, planned.scope_source) == (("planned/",), "plan")
    trailer = build_metadata(body=body)
    assert (trailer.declared_paths, trailer.scope_source) == (("trailer/",), "trailer")
    assert build_metadata().scope_source == ""


def test_plan_files(tmp_path) -> None:
    (tmp_path / "p.json").write_text('["x.py"]')
    (tmp_path / "p.md").write_text("# Plan\ndo things\nCaliper-Scope: y.py\n")
    (tmp_path / "p.txt").write_text("# comment\nz.py\nw/\n")
    (tmp_path / "bad.md").write_text("# Plan\nnothing declared\n")
    (tmp_path / "bad.yaml").write_text("scope: 3\n")
    assert read_plan_file(tmp_path / "p.json") == ("x.py",)
    assert read_plan_file(tmp_path / "p.md") == ("y.py",)
    assert read_plan_file(tmp_path / "p.txt") == ("w/", "z.py")
    (tmp_path / "date.yaml").write_text("scope: 2020-13-45\n")
    for name in ("bad.md", "bad.yaml", "date.yaml", "missing.md"):
        with pytest.raises(UsageError):
            read_plan_file(tmp_path / name)


def test_github_event(tmp_path) -> None:
    event = tmp_path / "event.json"
    event.write_text(
        json.dumps(
            {
                "pull_request": {
                    "title": "fix: x",
                    "body": None,
                    "user": {"login": "devin-ai-integration[bot]"},
                    "head": {"ref": "topic", "sha": "h1"},
                    "base": {"sha": "b1"},
                }
            }
        )
    )
    loaded = read_github_event(event)
    assert (loaded.base_sha, loaded.head_sha) == ("b1", "h1")
    assert (loaded.pr.title, loaded.pr.body, loaded.pr.agent) == ("fix: x", "", "devin")
    merged = build_metadata(event=loaded, title="feat: y")
    assert (merged.title, merged.author) == ("feat: y", "devin-ai-integration[bot]")
    event.write_text("{}")
    assert read_github_event(event).base_sha is None
    event.write_text("{")
    with pytest.raises(UsageError):
        read_github_event(event)


def test_agent_detection() -> None:
    assert detect_agent("someone", "", "codex/fix") == "codex"
    assert detect_agent("someone", "Generated with [Claude Code](x)", "") == "claude-code"
    assert detect_agent("someone", "", "feature/x") == ""
