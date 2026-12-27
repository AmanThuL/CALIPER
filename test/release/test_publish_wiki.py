"""build_tools/publish_wiki.py: wiki/ is checked and published as the GitHub wiki."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
WEB = "https://github.com/acme/tool"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "caliper_publish_wiki", ROOT / "build_tools/publish_wiki.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


wiki = _load()

PAGES = {
    "Home.md": "# Home\n\n[Rules](Rules.md#block) ![chart](images/chart.svg)\n",
    "Rules.md": "# Rules\n\n## BLOCK\n\n[Home](Home.md) [log](../CHANGELOG.md)\n",
    "_Sidebar.md": "- [Home](Home.md)\n- [Rules](Rules.md)\n",
    "images/chart.svg": "<svg/>\n",
}


def _write(folder: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    _write(root / "wiki", PAGES)
    _write(root, {"CHANGELOG.md": "# Changelog\n\n## Unreleased\n", "config/policy.yaml": "a: 1\n"})
    return root


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("[a](Rules.md)", "[a](Rules)"),
        ("[a](./Rules.md#block)", "[a](Rules#block)"),
        ('[a](<Rules.md> "Rules")', '[a](<Rules> "Rules")'),
        ("[see [1]](Rules.md), [b](Home.md)", "[see [1]](Rules), [b](Home)"),
        ("[ref]: Rules.md#block", "[ref]: Rules#block"),
        ('<a href="Rules.md">a</a>', '<a href="Rules">a</a>'),
        ("[a](../CHANGELOG.md#unreleased)", f"[a]({WEB}/blob/main/CHANGELOG.md#unreleased)"),
        ("[a](../config/policy.yaml)", f"[a]({WEB}/blob/main/config/policy.yaml)"),
        ("![a](../config/policy.yaml)", f"![a]({WEB}/raw/main/config/policy.yaml)"),
        ("[![c](images/chart.svg)](Rules.md)", "[![c](images/chart.svg)](Rules)"),
        ("[a](#block) [b](https://example.com/x.md)", "[a](#block) [b](https://example.com/x.md)"),
        ("Windows\r\n[a](Rules.md)\r\n", "Windows\r\n[a](Rules)\r\n"),
    ],
)
def test_links_are_converted(project: Path, before: str, after: str) -> None:
    page = project / "wiki/Page.md"
    page.write_bytes(before.encode())
    assert wiki.convert(page, project / "wiki", WEB) == after


@pytest.mark.parametrize(
    "text",
    [
        "```markdown\n[a](Rules.md)\n```\n",
        "~~~\n```\n[a](Rules.md)\n~~~\n",
        "- item\n\n    ````\n    ```\n    [a](Rules.md)\n    ````\n",
        "> ```\n> [a](Rules.md)\n> ```\n",
        "Write `[a](Rules.md)` or ``[a](Rules.md) with ` inside``.\n",
        "A span `over\n[a](Rules.md)` two lines.\n",
        "<!-- [a](Rules.md) -->\n",
    ],
)
def test_code_is_left_alone(project: Path, text: str) -> None:
    page = project / "wiki/Page.md"
    page.write_text(text + "\n[b](Rules.md)\n", encoding="utf-8")
    assert wiki.convert(page, project / "wiki", WEB) == text + "\n[b](Rules)\n"


@pytest.mark.parametrize(
    ("heading", "anchor"),
    [
        ("What `caliper check` does", "what-caliper-check-does"),
        ("PASS, REVIEW & BLOCK?", "pass-review--block"),
        ("[Rules](Rules.md) and _more_", "rules-and-more"),
        ("The `__init__.py` of snake_case", "the-__init__py-of-snake_case"),
        ("Größe 2.0 - **now**", "größe-20---now"),
    ],
)
def test_anchor_rules(heading: str, anchor: str) -> None:
    assert wiki.slug(heading) == anchor


def test_anchors_of_a_page() -> None:
    text = (
        "# A\n## A\n## A-1\nSetext\n---\n\n---\n```\n# code\n```\n<!--\n# gone\n-->\n"
        '<a id="own"></a>\n> ### Quoted ###\n'
    )
    assert wiki.parse(text).anchors == {"a", "a-1", "a-1-1", "setext", "own", "quoted"}


def test_a_good_wiki_passes(project: Path) -> None:
    assert wiki.check(project / "wiki") == []


@pytest.mark.parametrize(
    ("files", "problem"),
    [
        ({"Home.md": "[a](Gone.md)"}, "link Gone.md does not resolve"),
        ({"Home.md": "[a](Rules)"}, "link Rules does not resolve"),
        ({"Home.md": "[a](rules.md)"}, "link rules.md does not resolve"),
        ({"Home.md": "![a](images/gone.svg)"}, "image images/gone.svg does not resolve"),
        ({"Home.md": '<img src="images/gone.svg">'}, "image images/gone.svg does not resolve"),
        ({"Home.md": "[a](../gone.md)"}, "link ../gone.md does not resolve"),
        ({"Home.md": "[a](../../x.md)"}, "leads out of the repository"),
        ({"Home.md": "[a](/wiki/Rules)"}, "must be a relative path"),
        ({"Home.md": "[a](Rules.md#gone)"}, "no heading has that anchor"),
        ({"Home.md": "[a](#BLOCK)"}, "no heading has that anchor"),
        ({"Home.md": "[a](Rules.md#block-1)"}, "no heading has that anchor"),
        ({"Home.md": "[a](../CHANGELOG.md#gone)"}, "no heading has that anchor"),
        ({"Lost.md": "# Lost\n"}, "wiki/Lost.md: not reachable from _Sidebar.md"),
        ({"sub/Deep.md": ""}, "pages must lie directly in wiki/"),
        ({"What?.md": ""}, "GitHub rejects '?'"),
        ({"Two words.md": ""}, "GitHub rejects ' '"),
        ({"Home.md": "```mermaid\n%% note\n```\n"}, "wiki/Home.md:1: empty mermaid block"),
        ({"Home.md": "```mermaid\nflowchat LR\n```\n"}, "unknown mermaid diagram type 'flowchat'"),
    ],
)
def test_problems_are_found(project: Path, files: dict[str, str], problem: str) -> None:
    _write(project / "wiki", files)
    found = wiki.check(project / "wiki")
    assert any(problem in line for line in found), found


def test_case_only_collision_is_found(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = project / "wiki"
    _write(folder, {"HOME.md": ""})
    # On case-insensitive filesystems (APFS/NTFS), writing HOME.md overwrites Home.md.
    if len(list(folder.glob("[Hh][Oo][Mm][Ee].md"))) < 2:
        real_files = wiki._source_files(folder)
        monkeypatch.setattr(wiki, "_source_files", lambda _src: sorted([*real_files, "HOME.md"]))
    found = wiki.check(folder)
    assert any("only in case" in line for line in found), found


def test_known_diagrams_and_pages_behind_other_pages_pass(project: Path) -> None:
    diagrams = "".join(
        f"```mermaid\n{body}\n```\n"
        for body in (
            "%%{init: {'theme': 'neutral'}}%%\nflowchart LR\n  a-->b",
            "---\ntitle: t\n---\nsequenceDiagram\n  a->>b: c",
            "stateDiagram-v2\n  [*] --> a",
            "graph TD;",
        )
    )
    _write(
        project / "wiki",
        {"Home.md": PAGES["Home.md"] + "[d](Deep.md)\n", "Deep.md": diagrams},
    )
    assert wiki.check(project / "wiki") == []


@pytest.mark.parametrize("name", ["Home.md", "_Sidebar.md"])
def test_home_and_sidebar_are_required(project: Path, name: str) -> None:
    (project / "wiki" / name).unlink()
    assert f"there is no {name}" in wiki.check(project / "wiki")


@pytest.mark.parametrize(
    "origin",
    [
        "https://github.com/acme/tool.git",
        "https://github.com/acme/tool",
        "git@github.com:acme/tool.git",
        "ssh://git@github.com/acme/tool.git/",
    ],
)
def test_addresses_from_origin(origin: str) -> None:
    clone, web = wiki.remote_urls(origin)
    assert clone.endswith("acme/tool.wiki.git")
    assert web == WEB


def _git(folder: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=folder, check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture
def remote(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A wiki with one page of its own, as a local bare repository next to origin."""
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "t")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "t@example.com")
    bare = tmp_path / "acme/tool.wiki.git"
    seed = tmp_path / "seed"
    for folder in (bare, seed):
        folder.mkdir(parents=True)
    _git(bare, "init", "--quiet", "--bare", "--initial-branch=master")
    _git(seed, "init", "--quiet", "--initial-branch=master")
    _write(seed, {"Extra.md": "written on github.com\n", "Home.md": "first page\n"})
    _git(seed, "add", "--all")
    _git(seed, "commit", "--quiet", "-m", "first")
    _git(seed, "push", "--quiet", str(bare), "master")
    _git(project, "init", "--quiet")
    _git(project, "remote", "add", "origin", str(tmp_path / "acme/tool.git"))
    return bare


def test_without_push_nothing_is_published(
    project: Path, remote: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert wiki.main([], root=project) == 0
    out = capsys.readouterr().out
    assert "Rules.md" in out and "files changed" in out and "Run again with --push" in out
    assert _git(remote, "show", "master:Home.md") == "first page\n"


def test_push_converts_and_keeps_other_pages(
    project: Path, remote: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert wiki.main(["--push"], root=project) == 0
    assert "Kept in the wiki, although not in wiki/:\n  Extra.md" in capsys.readouterr().out
    assert _git(remote, "show", "master:Home.md") == (
        "# Home\n\n[Rules](Rules#block) ![chart](images/chart.svg)\n"
    )
    assert f"[log]({WEB}/blob/main/CHANGELOG.md)" in _git(remote, "show", "master:Rules.md")
    assert _git(remote, "show", "master:images/chart.svg") == "<svg/>\n"
    assert _git(remote, "show", "master:Extra.md") == "written on github.com\n"

    assert wiki.main(["--push"], root=project) == 0
    assert "up to date" in capsys.readouterr().out
    assert len(_git(remote, "log", "--oneline", "master").splitlines()) == 2


def test_a_broken_wiki_is_not_published(
    project: Path, remote: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project / "wiki", {"Home.md": "[a](Gone.md)\n"})
    assert wiki.main(["--push"], root=project) == 1
    assert "Gone.md does not resolve" in capsys.readouterr().err
    assert _git(remote, "show", "master:Home.md") == "first page\n"


def test_a_failed_clone_is_explained_without_credentials(
    project: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    password = "-".join(["pass", "word"])
    _git(project, "init", "--quiet")
    _git(project, "remote", "add", "origin", f"http://me:{password}@127.0.0.1:1/acme/tool.git")
    assert wiki.main(["--push"], root=project) == 1
    out, err = capsys.readouterr()
    assert len(err.splitlines()) == 2 and "Wiki tab" in err
    assert password not in out + err


def test_credentials_are_redacted() -> None:
    secret = "-".join(["to", "ken"])
    for url in (f"https://{secret}@github.com/a/b", f"https://u:p@{secret}@github.com/a/b"):
        assert wiki.redact(f"fatal: '{url}'") == "fatal: 'https://github.com/a/b'"


@pytest.mark.skipif(not (ROOT / "wiki/Home.md").is_file(), reason="there is no wiki yet")
def test_the_wiki_of_this_repository() -> None:
    assert wiki.check(ROOT / "wiki") == []
