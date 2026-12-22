"""Immutable views of a source tree.

Only regular files are part of a snapshot: symbolic links and submodules are never
listed, read or followed. File contents are exactly the stored bytes (no git filters,
no end-of-line conversion).
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import threading
import weakref
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, runtime_checkable

from caliper.errors import IngestError
from caliper.ingest.gitio import GitRepo, TreeEntry, check_tree_path

WORKTREE_LABEL = "worktree"


@runtime_checkable
class Snapshot(Protocol):
    label: str
    """Commit id, or ``worktree``."""

    def files(self) -> list[str]:
        """Sorted POSIX paths of the regular files."""
        ...

    def read(self, path: str) -> bytes | None:
        """Contents, or None when ``path`` is not a file of the snapshot."""
        ...

    def materialize(self) -> Path:
        """A directory holding the tree, for engines that need files on disk."""
        ...


def _write_tree(root: Path, files: list[str], read: Snapshot) -> None:
    for path in files:
        data = read.read(path)
        if data is None:
            raise IngestError(f"cannot read {path!r}")
        target = root.joinpath(*check_tree_path(path).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


class _Materialized:
    """Lazy temporary checkout made only of regular files (no links, so no escapes)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._root: Path | None = None
        self._cleanup: weakref.finalize | None = None

    def get(self, snapshot: Snapshot) -> Path:
        with self._lock:
            if self._root is None:
                root = Path(tempfile.mkdtemp(prefix="caliper-snapshot-")).resolve()
                cleanup = weakref.finalize(self, shutil.rmtree, str(root), ignore_errors=True)
                try:
                    _write_tree(root, snapshot.files(), snapshot)
                except BaseException:
                    cleanup()
                    raise
                self._root, self._cleanup = root, cleanup
            return self._root

    def close(self) -> None:
        with self._lock:
            if self._cleanup is not None:
                self._cleanup()
            self._root = self._cleanup = None


class GitSnapshot:
    """The tree of one commit."""

    def __init__(self, repo: GitRepo | Path | str, ref: str) -> None:
        self.repo = repo if isinstance(repo, GitRepo) else GitRepo(repo)
        self.label = self.repo.resolve_commit(ref)
        self._lock = threading.Lock()
        self._entries: dict[str, TreeEntry] | None = None
        self._checkout = _Materialized()

    def entries(self) -> Mapping[str, TreeEntry]:
        """Tree entries by path, including symlinks and submodules."""
        with self._lock:
            if self._entries is None:
                self._entries = {e.path: e for e in self.repo.tree_entries(self.label)}
            return self._entries

    def files(self) -> list[str]:
        return sorted(p for p, e in self.entries().items() if e.is_regular)

    def read(self, path: str) -> bytes | None:
        entry = self.entries().get(path)
        if entry is None or not entry.is_regular:
            return None
        data = self.repo.read_blob(entry.oid)
        if data is None:
            raise IngestError(f"object {entry.oid} for {path!r} is missing from the repository")
        return data

    def materialize(self) -> Path:
        return self._checkout.get(self)

    def close(self) -> None:
        """Remove the temporary checkout, if any."""
        self._checkout.close()


class WorktreeSnapshot:
    """Files on disk: tracked plus untracked files that are not ignored.

    Contents are cached on first read, so one run sees one version of each file.
    ``materialize`` returns the repository root itself.
    """

    label = WORKTREE_LABEL

    def __init__(self, repo: GitRepo | Path | str) -> None:
        self.repo = repo if isinstance(repo, GitRepo) else GitRepo(repo)
        self._lock = threading.RLock()
        self._files: list[str] | None = None
        self._members: frozenset[str] = frozenset()
        self._sparse: dict[str, str] = {}
        self._cache: dict[str, bytes] = {}

    def _is_contained_file(self, path: str, real_dirs: dict[str, bool]) -> bool:
        root = self.repo.root
        full = root / path
        try:
            if not stat.S_ISREG(full.lstat().st_mode):
                return False
        except OSError:
            return False
        parent = str(full.parent)
        if parent not in real_dirs:
            # A tracked directory may have been replaced by a link leading elsewhere.
            real_dirs[parent] = os.path.realpath(parent) == parent
        return real_dirs[parent]

    def _list(self) -> list[str]:
        output = self.repo.output(
            "ls-files", "-z", "-t", "--cached", "--others", "--exclude-standard"
        )
        listed: dict[str, str] = {}
        for record in output.split(b"\0"):
            if not record:
                continue
            tag, name = chr(record[0]), record[2:].decode("utf-8", "surrogateescape")
            if not name.endswith("/"):  # embedded repositories are listed as directories
                listed[name] = tag
        real_dirs: dict[str, bool] = {}
        present = []
        sparse = []
        for name, tag in listed.items():
            check_tree_path(name)
            if self._is_contained_file(name, real_dirs):
                present.append(name)
            elif tag == "S" and not os.path.lexists(self.repo.root / name):
                sparse.append(name)
        if sparse:
            staged = self.repo.output("ls-files", "-z", "--stage")
            index = {}
            for record in staged.split(b"\0"):
                if record:
                    meta, _, name = record.partition(b"\t")
                    mode, oid, _stage = meta.decode("ascii").split()
                    if mode in ("100644", "100755"):
                        index[name.decode("utf-8", "surrogateescape")] = oid
            self._sparse = {name: index[name] for name in sparse if name in index}
        return sorted([*present, *self._sparse])

    def files(self) -> list[str]:
        with self._lock:
            if self._files is None:
                self._files = self._list()
                self._members = frozenset(self._files)
            return list(self._files)

    def read(self, path: str) -> bytes | None:
        with self._lock:
            if path in self._cache:
                return self._cache[path]
            if self._files is None:
                self.files()
            if path not in self._members:
                return None
            if path in self._sparse:
                data = self.repo.read_blob(self._sparse[path])
                if data is None:
                    return None
            else:
                try:
                    fd = os.open(self.repo.root / path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as handle:
                        data = handle.read()
                except OSError as exc:
                    raise IngestError(f"cannot read {path!r}: {exc}") from exc
            self._cache[path] = data
            return data

    def materialize(self) -> Path:
        return self.repo.root

    def close(self) -> None:
        """Nothing to release; present for symmetry with GitSnapshot."""


class MemorySnapshot:
    """A tree held in memory, for tests and for checking unsaved content."""

    def __init__(self, files: Mapping[str, bytes | str], label: str = "memory") -> None:
        self.label = label
        self._files = {
            check_tree_path(p): c.encode() if isinstance(c, str) else bytes(c)
            for p, c in files.items()
        }
        self._checkout = _Materialized()

    def files(self) -> list[str]:
        return sorted(self._files)

    def read(self, path: str) -> bytes | None:
        return self._files.get(path)

    def materialize(self) -> Path:
        return self._checkout.get(self)

    def close(self) -> None:
        self._checkout.close()
