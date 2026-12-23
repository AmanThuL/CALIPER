from __future__ import annotations

import subprocess

import pytest

from caliper.errors import GitError
from caliper.ingest.snapshot import GitSnapshot, MemorySnapshot, Snapshot, WorktreeSnapshot


def test_git_snapshot_reads_and_materializes_regular_files_only(make_repo, tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.py").write_text("secret")
    repo = make_repo({"a.py": "1\n", "d/b.py": b"\0bin", ".gitattributes": "a.py export-ignore\n"})
    (repo.path / "file_link.py").symlink_to(outside / "x.py")
    (repo.path / "dir_link").symlink_to(outside)
    head = repo.commit()
    snapshot = GitSnapshot(repo.path, "HEAD")
    assert isinstance(snapshot, Snapshot)
    assert snapshot.label == head
    assert snapshot.files() == [".gitattributes", "a.py", "d/b.py"]
    assert snapshot.read("d/b.py") == b"\0bin"
    assert snapshot.read("file_link.py") is None
    assert snapshot.read("nope") is None
    root = snapshot.materialize()
    assert root == snapshot.materialize()
    on_disk = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir())
    assert on_disk == snapshot.files()
    assert not any(p.is_symlink() for p in root.rglob("*"))
    assert (root / "a.py").read_bytes() == b"1\n"
    snapshot.close()
    assert not root.exists()


def test_git_snapshot_is_independent_of_the_worktree(make_repo) -> None:
    repo = make_repo({"a.py": "old\n"})
    snapshot = GitSnapshot(repo.path, "HEAD")
    repo.commit({"a.py": "new\n"})
    assert snapshot.read("a.py") == b"old\n"


def test_tree_with_traversal_entry_is_rejected(make_repo) -> None:
    repo = make_repo({"a.py": "1\n"})
    blob = repo.git("rev-parse", "HEAD:a.py")

    def mktree(line: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(repo.path), "mktree"],
            input=line.encode(),
            capture_output=True,
            check=True,
        )
        return result.stdout.decode().strip()

    inner = mktree(f"100644 blob {blob}\tevil\n")
    tree = mktree(f"040000 tree {inner}\t..\n")
    commit = repo.git("commit-tree", tree, "-m", "evil")
    with pytest.raises(GitError, match="unsafe path"):
        GitSnapshot(repo.path, commit).files()


def test_worktree_snapshot(make_repo, tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "b.py").write_text("secret")
    repo = make_repo({".gitignore": "*.log\n", "a.py": "1\n", "d/b.py": "2\n"})
    repo.write("new.py", "3\n")
    repo.write("x.log", "no\n")
    repo.remove("d")
    (repo.path / "d").symlink_to(outside)
    (repo.path / "link.py").symlink_to(outside / "b.py")
    make_repo({"inner.py": "1\n"}, name="repo/embedded")
    snapshot = WorktreeSnapshot(repo.path / ".")
    assert snapshot.label == "worktree"
    assert snapshot.files() == [".gitignore", "a.py", "new.py"]
    assert snapshot.read("d/b.py") is None
    assert snapshot.read("x.log") is None
    assert snapshot.read("../outside/b.py") is None
    assert snapshot.materialize() == repo.path.resolve()
    assert snapshot.read("a.py") == b"1\n"
    repo.write("a.py", "changed\n")
    assert snapshot.read("a.py") == b"1\n", "one run sees one version"


def test_only_source_files_stay_in_memory(make_repo) -> None:
    repo = make_repo({"a.py": "1\n", "run": "#!/bin/sh\n", "data.bin": b"\0" * 100_000})
    snapshot = WorktreeSnapshot(repo.path)
    for path in snapshot.files():
        snapshot.read(path)
        repo.write(path, "later\n")
    assert snapshot.read("a.py") == b"1\n"
    assert snapshot.read("run") == b"#!/bin/sh\n"
    assert snapshot.read("data.bin") == b"later\n", "read again instead of kept"


def test_sparse_checkout_files_come_from_the_index(make_repo) -> None:
    repo = make_repo({"a.py": "1\n", "b.py": "2\n"})
    repo.git("update-index", "--skip-worktree", "b.py")
    repo.remove("b.py")
    snapshot = WorktreeSnapshot(repo.path)
    assert snapshot.files() == ["a.py", "b.py"]
    assert snapshot.read("b.py") == b"2\n"


def test_memory_snapshot() -> None:
    snapshot = MemorySnapshot({"p/a.py": "1\n"})
    assert snapshot.files() == ["p/a.py"]
    assert (snapshot.materialize() / "p" / "a.py").read_text() == "1\n"
    snapshot.close()
    with pytest.raises(GitError):
        MemorySnapshot({"../a": ""})
