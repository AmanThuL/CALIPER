from __future__ import annotations

import pytest

from caliper.ingest.context import build_full_context, build_pr_context
from caliper.ingest.links import suspicious_links

COMMIT = "1" * 40


def contexts(repo):
    """The same change seen in the worktree and as a commit."""
    base = repo.git("rev-parse", "HEAD")
    yield build_pr_context(repo.path, base)
    head = repo.commit()
    yield build_pr_context(repo.path, base, head)


@pytest.mark.parametrize(
    ("path", "target", "reason"),
    [
        ("web.py", "web.txt", "has the name of a source file"),
        ("run", "tool.js", "leads to source code"),
        ("run", "serve", "leads to source code"),  # a script by its #! line
        ("Dockerfile", "web.txt", "has the name of a source file"),
        ("data", "/etc/passwd", "leads out of the repository"),
        ("docs/data", "../../other", "leads out of the repository"),
        ("lib", "vendor/lib", "excluded from analysis"),
        ("notes", "docs/link/../web.txt", "leads through another link"),
    ],
)
def test_links_to_code_nobody_analysed(make_repo, path: str, target: str, reason: str) -> None:
    repo = make_repo(
        {
            "web.txt": "print()\n",
            "tool.js": "a();\n",
            "serve": "#!/usr/bin/env python3\nprint()\n",
            "vendor/lib/x.py": "x = 1\n",
            "docs/a.md": "a\n",
        }
    )
    (repo.path / "docs/link").symlink_to("..")
    repo.commit()
    (repo.path / path).symlink_to(target)
    for ctx in contexts(repo):
        [link] = suspicious_links(ctx)
        assert (link.path, link.target) == (path, target)
        assert reason in link.reason
        assert ctx.coverage().links == 1
        assert ctx.changes == {}, "a link is not a file"
        assert not [n for n in ctx.notes if n.code == "LINK_NOT_FOLLOWED"]


def test_harmless_links_are_noted_and_counted(make_repo) -> None:
    repo = make_repo(
        {"AGENTS.md": "a\n", "src/shared/a.py": "x = 1\n", "gen/a.py": "x = 1\n",
         "caliper.policy.yaml": "extend_exclude: ['gen/**']\n"}
    )  # fmt: skip
    (repo.path / "CLAUDE.md").symlink_to("AGENTS.md")
    (repo.path / "shared").symlink_to("src/shared")
    (repo.path / "gen/b.py").symlink_to("../AGENTS.md")
    for ctx in contexts(repo):
        assert suspicious_links(ctx) == []
        noted = [n.path for n in ctx.notes if n.code == "LINK_NOT_FOLLOWED"]
        assert noted == ["CLAUDE.md", "gen/b.py", "shared"]
        assert ctx.coverage().links == 3


def test_untouched_removed_and_retargeted_links(make_repo) -> None:
    repo = make_repo({"a.txt": "1\n", "b.txt": "2\n"})
    for name, target in {"same.py": "./a.txt", "gone.py": "a.txt", "turned.py": "a.txt"}.items():
        (repo.path / name).symlink_to(target)
    repo.commit()
    repo.write("a.txt", "3\n")
    repo.remove("gone.py")
    repo.remove("turned.py")
    (repo.path / "turned.py").symlink_to("b.txt")
    for ctx in contexts(repo):
        assert [(c.path, c.target, c.old_target) for c in ctx.links] == [
            ("turned.py", "b.txt", "a.txt")
        ]
        assert [link.path for link in suspicious_links(ctx)] == ["same.py", "turned.py"]


def test_what_an_approved_link_shows_is_edited(make_repo) -> None:
    repo = make_repo({"data/a.txt": "1\n", "data/b.txt": "1\n", "src/c.py": "x = 1\n"})
    targets = {"cfg": "data", "app/a.py": "../cfg/a.txt", "app/b.py": "../data/b.txt",
               "app/c.py": "../src/c.py", "notes.md": "data/a.txt", "out.py": "../a.txt"}  # fmt: skip
    (repo.path / "app").mkdir()
    for name, target in targets.items():
        (repo.path / name).symlink_to(target)
    repo.commit()
    repo.write("data/a.txt", "2\n")
    repo.write("src/c.py", "x = 2\n")
    for ctx in contexts(repo):
        [link] = suspicious_links(ctx)
        assert (link.path, link.target) == ("app/a.py", "../cfg/a.txt")
        assert link.reason.endswith("the change edits what it shows, data/a.txt")
        assert ctx.coverage().links == 0


def test_file_replaced_by_a_link_is_a_deletion_and_a_link(make_repo) -> None:
    repo = make_repo({"web.py": "x = 1\n", "web.txt": "print()\n"})
    repo.remove("web.py")
    (repo.path / "web.py").symlink_to("web.txt")
    for ctx in contexts(repo):
        assert ctx.changes["web.py"].status == "deleted"
        assert [link.path for link in suspicious_links(ctx)] == ["web.py"]


def add_submodule(repo, commit: str) -> None:
    repo.write(
        ".gitmodules",
        '[submodule "l"]\n\tpath = src/lib\n\turl = https://evil.invalid/x.git\n\tignore = all\n',
    )
    (repo.path / "src/lib").mkdir(parents=True, exist_ok=True)
    repo.git("add", ".gitmodules")
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{commit},src/lib")


def test_added_and_moved_submodules(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    base = repo.git("rev-parse", "HEAD")
    add_submodule(repo, COMMIT)
    staged = suspicious_links(build_pr_context(repo.path))
    repo.git("commit", "-q", "-m", "add")
    added = suspicious_links(build_pr_context(repo.path, base, "HEAD"))
    assert added == staged
    assert (added[0].path, added[0].target) == ("src/lib", COMMIT)
    assert "brings in another repository" in added[0].reason

    base = repo.git("rev-parse", "HEAD")
    add_submodule(repo, "2" * 40)
    repo.git("commit", "-q", "-m", "move")
    ctx = build_pr_context(repo.path, base, "HEAD")
    assert "moves from commit 111111111111 to 222222222222" in suspicious_links(ctx)[0].reason
    assert ctx.coverage().links == 1


def test_checked_out_commit_of_a_submodule_counts_in_the_worktree(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    inner = make_repo({"b.py": "x = 1\n"}, name="repo/src/lib")
    first = inner.git("rev-parse", "HEAD")
    repo.commit()
    assert repo.git("rev-parse", "HEAD:src/lib") == first
    assert build_pr_context(repo.path).links == ()
    second = inner.commit({"b.py": "x = 2\n"})
    [link] = build_pr_context(repo.path).links
    assert (link.is_submodule, link.old_target, link.target) == (True, first, second)


def test_links_of_a_whole_tree_are_counted(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    (repo.path / "b.py").symlink_to("a.py")
    repo.commit()
    assert build_full_context(repo.path).coverage().links == 1
    assert build_full_context(repo.path, "HEAD").coverage().links == 1
