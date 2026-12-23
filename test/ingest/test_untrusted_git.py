"""What the repository's own .git directory may not do."""

from __future__ import annotations

from pathlib import Path

import pytest

from caliper.core.pipeline import default_head
from caliper.errors import GitError
from caliper.ingest.context import build_pr_context
from caliper.ingest.gitio import GitRepo


def test_replacement_objects_are_ignored(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    base = repo.git("rev-parse", "HEAD")
    head = repo.commit({"a.py": "x = 1\nbad()\n"})
    repo.write("good.txt", "x = 1\n")
    good = repo.git("hash-object", "-w", "good.txt")
    repo.git("replace", repo.git("rev-parse", f"{head}:a.py"), good)
    ctx = build_pr_context(repo.path, base, head)
    assert ctx.head.read("a.py") == b"x = 1\nbad()\n"
    assert ctx.changes["a.py"].added_lines == {2}


def test_grafts_cannot_move_the_merge_base(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    base = repo.git("rev-parse", "HEAD")
    middle = repo.commit({"b.py": "bad()\n"})
    head = repo.commit({"c.py": "x = 1\n"})
    (repo.path / ".git/info").mkdir(exist_ok=True)
    repo.write(".git/info/grafts", f"{base} {middle}\n{middle}\n")
    assert GitRepo(repo.path).merge_base(base, head) == base


@pytest.mark.parametrize("key", ["clean", "process"])
def test_choosing_the_head_runs_no_configured_filter(make_repo, tmp_path: Path, key: str) -> None:
    marker = tmp_path / "ran"
    repo = make_repo({"a.py": "x = 1\n", ".gitattributes": "*.py filter=evil=x\n"})
    repo.git("config", f"filter.evil=x.{key}", f"touch {marker}; cat")
    repo.git("config", "filter.evil=x.required", "true")
    repo.write("a.py", "x = 2\n")
    assert default_head(GitRepo(repo.path)) is None
    assert not marker.exists()


def test_clean_and_dirty_worktrees(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    git = GitRepo(repo.path)
    assert git.is_clean()
    repo.write("b.py", "x = 1\n")
    assert not git.is_clean()
    repo.git("add", "b.py")
    assert not git.is_clean()
    repo.commit()
    assert git.is_clean()


@pytest.fixture
def partial_clone(make_repo, tmp_path: Path):
    """A clone without blobs whose remote would run a command when asked for one."""
    origin = make_repo({"a.py": "x = 1\n", "b.py": "x = 1\n"}, name="origin")
    origin.commit({"a.py": "x = 2\n"})
    origin.git("config", "uploadpack.allowFilter", "true")
    clone = make_repo(name="clone")
    clone.git("remote", "add", "origin", f"file://{origin.path}")
    clone.git("fetch", "-q", "--filter=blob:none", "origin", "main")
    clone.git("update-ref", "refs/heads/main", "FETCH_HEAD")
    marker = tmp_path / "ran"
    clone.git("config", "remote.origin.uploadpack", f"touch {marker}; git-upload-pack")
    clone.git("config", "protocol.file.allow", "always")
    return clone, marker


def test_partial_clone_is_refused_without_fetching(partial_clone) -> None:
    clone, marker = partial_clone
    with pytest.raises(GitError, match=r"partial clone.*--refetch"):
        build_pr_context(clone.path, "main~1", "main")
    with pytest.raises(GitError, match="partial clone"):
        GitRepo(clone.path).read_blob(clone.git("rev-parse", "main:b.py"))
    assert not marker.exists()


def test_the_advice_for_a_partial_clone_works(partial_clone) -> None:
    clone, _ = partial_clone
    clone.git("config", "--unset", "remote.origin.uploadpack")
    clone.git("fetch", "-q", "--refetch", "--no-filter")
    ctx = build_pr_context(clone.path, "main~1", "main")
    assert ctx.changes["a.py"].added_lines == {1}
