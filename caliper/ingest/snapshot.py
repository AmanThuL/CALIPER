"""Immutable views of a source tree.

Only regular files are part of a snapshot: symbolic links and submodules are never read
or followed, and only the ``links`` of a snapshot tell that they exist. File contents are exactly the stored bytes (no git filters,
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
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from caliper.config.loader import load_languages
from caliper.errors import IngestError
from caliper.ingest.gitio import (
    LINK_MODES,
    REGULAR_MODES,
    SUBMODULE_MODE,
    SYMLINK_MODE,
    GitRepo,
    TreeEntry,
    check_tree_path,
)

WORKTREE_LABEL = "worktree"


@dataclass(frozen=True)
class Link:
    """A symbolic link or a submodule."""

    mode: str
    target: bytes
    """What a symbolic link points to, or the commit id of a submodule."""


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

    def links(self) -> dict[str, Link]:
        """Symbolic links and submodules by path."""
        return {
            path: Link(entry.mode, self._target(entry))
            for path, entry in sorted(self.entries().items())
            if entry.mode in LINK_MODES
        }

    def _target(self, entry: TreeEntry) -> bytes:
        return entry.oid.encode() if entry.mode == SUBMODULE_MODE else self._blob(entry)

    def _blob(self, entry: TreeEntry) -> bytes:
        data = self.repo.read_blob(entry.oid)
        if data is None:
            raise self.repo.missing_object(entry.oid, entry.path)
        return data

    def read(self, path: str) -> bytes | None:
        entry = self.entries().get(path)
        return self._blob(entry) if entry is not None and entry.is_regular else None

    def materialize(self) -> Path:
        return self._checkout.get(self)

    def close(self) -> None:
        """Remove the temporary checkout, if any."""
        self._checkout.close()


class WorktreeSnapshot:
    """Files on disk: tracked plus untracked files that are not ignored.

    Source files are cached on first read, so one run sees one version of each of them.
    Anything else is read again when needed: data files can be larger than the memory.
    ``materialize`` returns the repository root itself.
    """

    label = WORKTREE_LABEL

    def __init__(self, repo: GitRepo | Path | str) -> None:
        self.repo = repo if isinstance(repo, GitRepo) else GitRepo(repo)
        self._lock = threading.RLock()
        self._files: list[str] | None = None
        self._members: frozenset[str] = frozenset()
        self._index: dict[str, TreeEntry] = {}
        self._sparse: frozenset[str] = frozenset()
        self._links: dict[str, Link] = {}
        self._cache: dict[str, bytes] = {}

    def _kind(self, path: str, real_dirs: dict[str, bool]) -> str:
        """``file``, ``link``, ``directory`` or empty when there is nothing to look at."""
        full = self.repo.root / path
        try:
            mode = full.lstat().st_mode
        except OSError:
            return ""
        parent = str(full.parent)
        if parent not in real_dirs:
            # A tracked directory may have been replaced by a link leading elsewhere.
            real_dirs[parent] = os.path.realpath(parent) == parent
        if not real_dirs[parent]:
            return ""
        if stat.S_ISREG(mode):
            return "file"
        if stat.S_ISLNK(mode):
            return "link"
        return "directory" if stat.S_ISDIR(mode) else ""

    def _read_index(self) -> dict[str, TreeEntry]:
        index = {}
        for record in self.repo.output("ls-files", "-z", "--stage").split(b"\0"):
            if record:
                meta, _, name = record.partition(b"\t")
                mode, oid, _stage = meta.decode("ascii").split()
                path = name.decode("utf-8", "surrogateescape")
                index[path] = TreeEntry(mode, "", oid, path)
        return index

    def _checked_out_commit(self, path: str) -> str:
        """The commit ``git add`` would record for a submodule."""
        recorded = self._index[path].oid
        if not os.path.lexists(self.repo.root / path / ".git"):
            return recorded
        found = self.repo.run("-C", path, "rev-parse", "--verify", "--quiet", "HEAD", check=False)
        commit = found.stdout.decode("ascii", "replace").strip()
        return commit if len(commit) == len(recorded) else recorded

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
        self._index = self._read_index()
        real_dirs: dict[str, bool] = {}
        present = []
        sparse = []
        for name, tag in sorted(listed.items()):
            check_tree_path(name)
            entry = self._index.get(name)
            kind = self._kind(name, real_dirs)
            if kind == "file":
                present.append(name)
            elif kind == "link":
                # Path.readlink() would normalise the target, e.g. drop a leading `./`.
                target = os.readlink(os.fsencode(self.repo.root / name))  # noqa: PTH115
                self._links[name] = Link(SYMLINK_MODE, target)
            elif entry is None:
                continue
            elif kind == "directory" and entry.mode == SUBMODULE_MODE:
                self._links[name] = Link(SUBMODULE_MODE, self._checked_out_commit(name).encode())
            elif tag == "S" and not os.path.lexists(self.repo.root / name):
                if entry.mode in REGULAR_MODES:
                    sparse.append(name)
                elif entry.mode == SYMLINK_MODE:
                    self._links[name] = Link(SYMLINK_MODE, self._staged_blob(entry))
        self._sparse = frozenset(sparse)
        return sorted([*present, *sparse])

    def _staged_blob(self, entry: TreeEntry) -> bytes:
        data = self.repo.read_blob(entry.oid)
        if data is None:
            raise self.repo.missing_object(entry.oid, entry.path)
        return data

    def files(self) -> list[str]:
        with self._lock:
            if self._files is None:
                self._files = self._list()
                self._members = frozenset(self._files)
            return list(self._files)

    def links(self) -> dict[str, Link]:
        """Symbolic links and submodules by path."""
        with self._lock:
            self.files()
            return dict(self._links)

    def index(self) -> Mapping[str, TreeEntry]:
        """What the next commit would record, by path."""
        with self._lock:
            self.files()
            return self._index

    def read(self, path: str) -> bytes | None:
        with self._lock:
            if path in self._cache:
                return self._cache[path]
            if self._files is None:
                self.files()
            if path not in self._members:
                return None
            if path in self._sparse:
                return self._staged_blob(self._index[path])
            try:
                fd = os.open(self.repo.root / path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as handle:
                    data = handle.read()
            except OSError as exc:
                raise IngestError(f"cannot read {path!r}: {exc}") from exc
            if load_languages().detect(path) is not None or data.startswith(b"#!"):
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
