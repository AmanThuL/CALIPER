from __future__ import annotations

import hashlib

import pytest

from caliper.errors import GitError
from caliper.ingest.diff import diff_snapshots
from caliper.ingest.gitio import GitRepo, validate_ref
from caliper.ingest.snapshot import GitSnapshot, WorktreeSnapshot


def numbered(*values: object) -> str:
    return "".join(f"{v}\n" for v in values)


def changes(repo, base: str = "HEAD", head: str | None = None):
    git = GitRepo(repo.path)
    head_snapshot = WorktreeSnapshot(git) if head is None else GitSnapshot(git, head)
    return diff_snapshots(git, GitSnapshot(git, base), head_snapshot).changes


def test_exact_line_sets_between_commits(make_repo) -> None:
    repo = make_repo({"a.py": numbered(*range(1, 11)), "gone.py": "x\ny\n"})
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit(
        {
            "a.py": numbered(1, "two", 3, 4, 6, 7, 8, "new", "new2", 9, 10),
            "new.py": "a\nb\n",
            "gone.py": None,
        }
    )
    result = changes(repo, base, head)
    assert list(result) == ["a.py", "gone.py", "new.py"]
    assert result["a.py"].status == "modified"
    assert result["a.py"].added_lines == {2, 8, 9}
    assert result["a.py"].deleted_lines == {2, 5}
    assert result["new.py"].status == "added"
    assert result["new.py"].added_lines == {1, 2}
    assert result["gone.py"].status == "deleted"
    assert result["gone.py"].deleted_lines == {1, 2}


def test_rename_with_and_without_edits(make_repo) -> None:
    repo = make_repo({"old.py": numbered(*range(30)), "same.py": numbered(*"abcdefgh")})
    (repo.path / "pkg").mkdir()
    repo.git("mv", "old.py", "pkg/new.py")
    repo.git("mv", "same.py", "pkg/same.py")
    repo.write("pkg/new.py", numbered(*range(30), "extra"))
    result = changes(repo)
    edited = result["pkg/new.py"]
    assert (edited.status, edited.old_path, edited.added_lines) == ("renamed", "old.py", {31})
    moved = result["pkg/same.py"]
    assert (moved.status, moved.old_path, moved.added_lines) == ("renamed", "same.py", frozenset())


def test_odd_filenames(make_repo) -> None:
    names = ["sp ace.py", "new\nline.py", 'qu"ote.py', "-dash.py", "ünï.py", "tab\t.py"]
    repo = make_repo(dict.fromkeys(names, "a\n"))
    repo.write_all(dict.fromkeys(names, "a\nb\n"))
    result = changes(repo)
    assert set(result) == set(names)
    assert all(result[name].added_lines == {2} for name in names)


def test_binary_files_have_no_lines(make_repo) -> None:
    repo = make_repo({"b.bin": b"\0\1\2", "t.py": "a\n"})
    repo.write("b.bin", b"\0\1\3\n@@ -1 +1 @@\n")
    repo.write("t.py", b"a\0\n")
    result = changes(repo)
    assert result["b.bin"].binary and result["t.py"].binary
    assert not result["b.bin"].added_lines and not result["t.py"].added_lines


def test_worktree_includes_staged_unstaged_and_untracked(make_repo) -> None:
    repo = make_repo(
        {".gitignore": "ignored.py\n", "s.py": "1\n", "u.py": "1\n", "d.py": "1\n", "r.py": "1\n"}
    )
    repo.write("s.py", "1\nstaged\n")
    repo.git("add", "s.py")
    repo.write("u.py", "1\nunstaged\n")
    repo.write("untracked.py", "x\n")
    repo.write("ignored.py", "x\n")
    repo.remove("d.py")
    repo.git("rm", "-q", "--cached", "r.py")
    index_before = (repo.path / ".git" / "index").read_bytes()
    objects_before = repo.git("count-objects", "-v")
    result = changes(repo)
    assert {p: c.status for p, c in result.items()} == {
        "d.py": "deleted",
        "s.py": "modified",
        "u.py": "modified",
        "untracked.py": "added",
    }
    assert (repo.path / ".git" / "index").read_bytes() == index_before
    assert repo.git("count-objects", "-v") == objects_before


def test_assume_unchanged_cannot_hide_an_edit(make_repo) -> None:
    repo = make_repo({"a.py": "1\n"})
    repo.git("update-index", "--assume-unchanged", "a.py")
    repo.write("a.py", "1\n2\n")
    assert changes(repo)["a.py"].added_lines == {2}


def test_crlf_checkout_is_not_a_change(make_repo) -> None:
    repo = make_repo({"a.py": "1\n2\n", "b.py": "1\n2\n"})
    repo.write("a.py", b"1\r\n2\r\n")
    repo.write("b.py", b"1\r\n2\r\n3\r\n")
    result = changes(repo)
    assert list(result) == ["b.py"]
    assert result["b.py"].added_lines == {3}


def lfs_pointer(data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize {len(data)}\n"


def test_checked_out_lfs_content_is_not_a_change(make_repo) -> None:
    data = bytes(range(256)) * 12
    repo = make_repo({"m.bin": lfs_pointer(data), "n.bin": lfs_pointer(b"other")})
    repo.write("m.bin", data)
    repo.write("n.bin", data)
    assert list(changes(repo)) == ["n.bin"]


def stale(repo) -> tuple[str, ...]:
    git = GitRepo(repo.path)
    return diff_snapshots(git, GitSnapshot(git, "HEAD"), WorktreeSnapshot(git)).stale


def test_staged_content_that_differs_from_the_worktree_is_named(make_repo) -> None:
    repo = make_repo(dict.fromkeys(["reverted.py", "edited.py", "same.py", "crlf.py"], "1\n"))
    data = b"\0" * 2000
    repo.write_all(
        {"reverted.py": "bad\n", "edited.py": "2\n", "same.py": "2\n", "crlf.py": "2\n",
         "gone.py": "bad\n", "lfs.bin": lfs_pointer(data)}
    )  # fmt: skip
    repo.git("add", "-A")
    repo.write("reverted.py", "1\n")
    repo.write("edited.py", "3\n")
    repo.write("crlf.py", b"2\r\n")
    repo.write("lfs.bin", data)
    repo.remove("gone.py")
    repo.write("untracked.py", "1\n")
    repo.write("intended.py", "1\n")
    repo.git("add", "--intent-to-add", "intended.py")
    assert stale(repo) == ("edited.py", "gone.py", "reverted.py")


def test_nothing_is_stale_in_a_plain_worktree(make_repo) -> None:
    repo = make_repo({"a.py": "1\n", "b.py": "1\n"})
    repo.write("a.py", "2\n")
    repo.remove("b.py")
    assert stale(repo) == ()


def test_gitattributes_cannot_hide_added_lines(make_repo) -> None:
    repo = make_repo({"a.py": "1\n"})
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit({".gitattributes": "*.py -diff binary\n", "a.py": "1\n2\n"})
    assert changes(repo, base, head)["a.py"].added_lines == {2}
    assert changes(repo, base)["a.py"].added_lines == {2}


def test_symlinks_are_ignored(make_repo, tmp_path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("outside\n")
    repo = make_repo({"a.py": "1\n", "b.py": "2\n"})
    (repo.path / "link.py").symlink_to(secret)
    repo.commit()
    base = repo.git("rev-parse", "HEAD")
    assert changes(repo) == {}
    repo.remove("a.py")
    (repo.path / "a.py").symlink_to(secret)
    assert changes(repo)["a.py"].status == "deleted"
    repo.remove("link.py")
    repo.write("link.py", "now a file\n")
    result = changes(repo, base)
    assert result["link.py"].status == "added"
    assert result["link.py"].added_lines == {1}
    head = repo.commit()
    committed = changes(repo, base, head)
    assert {p: c.status for p, c in committed.items()} == {"a.py": "deleted", "link.py": "added"}


@pytest.mark.parametrize("ref", ["", "-x", "--upload-pack=x", "a..b", "a b", "HEAD:path", "a\nb"])
def test_option_like_refs_are_rejected(ref: str) -> None:
    with pytest.raises(GitError):
        validate_ref(ref)


def test_unknown_ref_and_unrelated_history(make_repo, tmp_path) -> None:
    repo = make_repo({"a.py": "1\n"})
    git = GitRepo(repo.path)
    with pytest.raises(GitError, match="unknown git ref"):
        git.resolve_commit("nope")
    assert git.resolve_commit("HEAD^{commit}") == git.resolve_commit("main")
    repo.git("checkout", "-q", "--orphan", "other")
    repo.commit({"b.py": "1\n"})
    with pytest.raises(GitError, match="no merge base"):
        git.merge_base("main", "other")
    with pytest.raises(GitError):
        GitRepo(tmp_path)


def test_repository_config_cannot_execute_commands(make_repo, tmp_path) -> None:
    marker = tmp_path / "ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o755)
    repo = make_repo({"a.py": "1\n", ".gitattributes": "*.py diff=evil\n"})
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "post-index-change").write_text(script.read_text())
    (hooks / "post-index-change").chmod(0o755)
    for key, value in {
        "core.fsmonitor": str(script),
        "core.hooksPath": str(hooks),
        "diff.external": str(script),
        "diff.evil.textconv": str(script),
        "diff.evil.command": str(script),
    }.items():
        repo.git("config", key, value)
    marker.unlink(missing_ok=True)
    repo.write("a.py", "1\n2\n")
    assert changes(repo)["a.py"].added_lines == {2}
    assert not marker.exists()


def test_git_hook_environment_is_ignored(make_repo, monkeypatch) -> None:
    other = make_repo({"z.py": "1\n"}, name="other")
    repo = make_repo({"a.py": "1\n"})
    monkeypatch.setenv("GIT_DIR", str(other.path / ".git"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(other.path / ".git" / "index"))
    assert WorktreeSnapshot(repo.path).files() == ["a.py"]
