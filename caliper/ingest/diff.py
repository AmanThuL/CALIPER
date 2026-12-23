"""Exact added and deleted line sets between a base commit and any head snapshot.

A commit head is diffed tree to tree. Any other snapshot (the worktree) is first written
as a tree into a temporary object directory, so git produces the same hunks and rename
detection without touching the repository, its index or any configured filter.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from caliper.errors import IngestError
from caliper.ingest.gitio import LINK_MODES, REGULAR_MODES, SUBMODULE_MODE, GitRepo, TreeEntry
from caliper.ingest.snapshot import GitSnapshot, Snapshot, WorktreeSnapshot

ChangeStatus = Literal["added", "modified", "deleted", "renamed"]

_HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
_SECTION = re.compile(rb"^diff --git ", re.MULTILINE)
_BINARY_SNIFF = 8000
_LFS_HEADER = b"version https://git-lfs.github.com/spec/v1\n"
_LFS_OID = re.compile(rb"^oid sha256:([0-9a-f]{64})$", re.MULTILINE)
_LFS_POINTER_BYTES = 1024


@dataclass(frozen=True)
class FileChange:
    path: str
    """Path at head; for a deletion, the path at base."""
    old_path: str | None
    """Path at base when the file was renamed, else None."""
    status: ChangeStatus
    added_lines: frozenset[int]
    """Line numbers (1-based) in head."""
    deleted_lines: frozenset[int]
    """Line numbers (1-based) in base."""
    binary: bool = False
    """Binary files carry empty line sets."""


@dataclass(frozen=True)
class LinkChange:
    """A symbolic link or submodule that the change adds, moves or points elsewhere."""

    path: str
    is_submodule: bool
    target: str
    """What a symbolic link points to, or the commit id of a submodule."""
    old_target: str | None
    """None when there was no such link at ``path``."""


@dataclass(frozen=True)
class TreeDiff:
    changes: dict[str, FileChange]
    """By path, sorted. Turning a file into a link reads as a deletion."""
    links: tuple[LinkChange, ...] = ()
    """Sorted by path. Removed links are not listed."""
    stale: tuple[str, ...] = ()
    """Paths whose staged content is neither the base nor the worktree content."""


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:_BINARY_SNIFF]


def _blob_id(data: bytes, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    digest.update(b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest()


def _write_loose_object(directory: Path, oid: str, data: bytes) -> None:
    target = directory / oid[:2] / oid[2:]
    if target.exists():
        return
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(zlib.compress(b"blob %d\0" % len(data) + data, 1))


def _is_lfs_pointer_to(pointer: bytes, data: bytes) -> bool:
    if len(pointer) > _LFS_POINTER_BYTES or not pointer.startswith(_LFS_HEADER):
        return False
    oid = _LFS_OID.search(pointer)
    return oid is not None and oid[1].decode() == hashlib.sha256(data).hexdigest()


def _as_committed(repo: GitRepo, entry: TreeEntry, data: bytes) -> tuple[str, bytes]:
    """Object id and content ``data`` would have in the repository next to ``entry``.

    Checking a file out may have converted line ends or replaced a Git LFS pointer. That
    is not a change, and the filter that would undo it must not run.
    """
    oid = _blob_id(data, repo.object_format)
    if oid == entry.oid or not entry.is_regular:
        return oid, data
    original = repo.read_blob(entry.oid)
    if original is None:
        return oid, data
    if _is_lfs_pointer_to(original, data):
        return entry.oid, original
    if b"\r\n" in data and b"\r\n" not in original:
        data = data.replace(b"\r\n", b"\n")
        oid = _blob_id(data, repo.object_format)
    return oid, data


def _snapshot_tree(
    repo: GitRepo, base: GitSnapshot, head: Snapshot, scratch: Path
) -> tuple[str, dict[str, str], dict[str, bytes], dict[str, str]]:
    """Write ``head`` as a tree.

    Returns the tree id, the environment, the new blobs and the object id of every path.
    """
    objects = scratch / "objects"
    objects.mkdir()
    env = {
        "GIT_INDEX_FILE": str(scratch / "index"),
        "GIT_OBJECT_DIRECTORY": str(objects),
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(repo.git_path("objects")),
    }
    entries = base.entries()
    found: dict[str, tuple[str, str]] = {}
    written: dict[str, bytes] = {}

    def add(path: str, mode: str, oid: str, data: bytes) -> None:
        entry = entries.get(path)
        if entry is None or entry.oid != oid:
            _write_loose_object(objects, oid, data)
            written[oid] = data
        found[path] = (mode, oid)

    for path in head.files():
        data = head.read(path)
        if data is None:
            raise IngestError(f"cannot read {path!r}")
        entry = entries.get(path)
        if entry is None:
            add(path, "100644", _blob_id(data, repo.object_format), data)
        else:
            mode = entry.mode if entry.is_regular else "100644"
            add(path, mode, *_as_committed(repo, entry, data))
    if isinstance(head, WorktreeSnapshot):
        for path, link in head.links().items():
            if link.mode == SUBMODULE_MODE:
                found[path] = (link.mode, link.target.decode())
            else:
                add(path, link.mode, _blob_id(link.target, repo.object_format), link.target)
    repo.run(
        "update-index",
        "-z",
        "--index-info",
        input_data=b"".join(
            f"{mode} {oid}\t".encode() + path.encode("utf-8", "surrogateescape") + b"\0"
            for path, (mode, oid) in found.items()
        ),
        env=env,
    )
    tree = repo.output("write-tree", "--missing-ok", env=env).decode("ascii").strip()
    return tree, env, written, {path: oid for path, (_, oid) in found.items()}


def _stale_index(
    repo: GitRepo, base: GitSnapshot, head: WorktreeSnapshot, current: dict[str, str]
) -> tuple[str, ...]:
    """Paths whose staged content nobody looks at: a commit would record it, but it is
    neither the base content nor what is in the worktree."""
    entries = base.entries()
    empty = _blob_id(b"", repo.object_format)  # also what `git add --intent-to-add` records
    stale = []
    for path, staged in head.index().items():
        before = entries.get(path)
        if staged.oid in (empty, current.get(path)) or (before and before.oid == staged.oid):
            continue
        data = head.read(path)
        if data is None or _as_committed(repo, staged, data)[0] != staged.oid:
            stale.append(path)
    return tuple(sorted(stale))


def _raw_records(output: bytes) -> tuple[list[tuple[str, str, str, str, str, str, str]], bytes]:
    """Split ``diff-tree -z --raw -p`` output into raw records and the patch text."""
    records = []
    position = 0
    while output[position : position + 1] == b":":
        end = output.index(b"\0", position)
        old_mode, new_mode, old_oid, new_oid, status = (
            output[position + 1 : end].decode("ascii").split()
        )
        position = end + 1
        paths = []
        for _ in range(2 if status[0] in "RC" else 1):
            end = output.index(b"\0", position)
            paths.append(output[position:end].decode("utf-8", "surrogateescape"))
            position = end + 1
        records.append((old_mode, new_mode, old_oid, new_oid, status[0], paths[0], paths[-1]))
    return records, output[position:].lstrip(b"\0")


def _line_sets(section: bytes) -> tuple[set[int], set[int]]:
    added: set[int] = set()
    deleted: set[int] = set()
    for match in _HUNK.finditer(section):
        old_start, old_count, new_start, new_count = (
            int(g) if g is not None else 1 for g in match.groups()
        )
        deleted.update(range(old_start, old_start + old_count))
        added.update(range(new_start, new_start + new_count))
    return added, deleted


def diff_snapshots(repo: GitRepo, base: GitSnapshot, head: Snapshot) -> TreeDiff:
    """What changed from ``base`` to ``head``."""
    with tempfile.TemporaryDirectory(prefix="caliper-diff-") as scratch:
        env: dict[str, str] = {}
        written: dict[str, bytes] = {}
        stale: tuple[str, ...] = ()
        if isinstance(head, GitSnapshot):
            head_tree = head.label
        else:
            head_tree, env, written, oids = _snapshot_tree(repo, base, head, Path(scratch))
            if isinstance(head, WorktreeSnapshot):
                stale = _stale_index(repo, base, head, oids)
        output = repo.output(
            "diff-tree",
            "-r",
            "--raw",
            "-p",
            "-z",
            "-M",
            "-l5000",
            "-U0",
            "--inter-hunk-context=0",
            "--full-index",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--text",  # an in-tree `-diff` attribute must not hide added lines
            "--diff-algorithm=histogram",
            "--no-indent-heuristic",
            "--submodule=short",
            "--ignore-submodules=none",  # .gitmodules can ask to hide a submodule
            base.label,
            head_tree,
            env=env,
        )

        def blob(oid: str) -> bytes:
            data = written.get(oid)
            if data is None:
                data = repo.read_blob(oid)
            if data is None:
                raise repo.missing_object(oid)
            return data

        def target(mode: str, oid: str) -> str:
            if mode == SUBMODULE_MODE:
                return oid
            return blob(oid).decode("utf-8", "replace")

        records, patch = _raw_records(output)
        sections = _SECTION.split(patch)[1:]
        changes: dict[str, FileChange] = {}
        links: list[LinkChange] = []
        index = 0
        for old_mode, new_mode, old_oid, new_oid, status, old_path, new_path in records:
            # A type change is printed as a deletion followed by a creation.
            used = 2 if status == "T" else 1
            if index + used > len(sections):
                raise IngestError("could not parse git diff output")
            own = sections[index : index + used]
            index += used
            was_file = old_mode in REGULAR_MODES
            is_file = new_mode in REGULAR_MODES
            if new_mode in LINK_MODES:
                pointed = old_mode in LINK_MODES and old_path == new_path
                links.append(
                    LinkChange(
                        new_path,
                        new_mode == SUBMODULE_MODE,
                        target(new_mode, new_oid),
                        target(old_mode, old_oid) if pointed else None,
                    )
                )
            if not was_file and not is_file:
                continue
            added: set[int] = set()
            deleted: set[int] = set()
            binary = (was_file and is_binary(blob(old_oid))) or (
                is_file and is_binary(blob(new_oid))
            )
            if not binary:
                if status == "T":
                    if was_file:
                        deleted = _line_sets(own[0])[1]
                    else:
                        added = _line_sets(own[1])[0]
                else:
                    added, deleted = _line_sets(own[0])
            kind: ChangeStatus
            previous: str | None = None
            if not is_file:
                kind, path = "deleted", old_path
            elif not was_file or status == "A":
                kind, path = "added", new_path
            elif status == "R":
                kind, path, previous = "renamed", new_path, old_path
            else:
                kind, path = "modified", new_path
            changes[path] = FileChange(
                path, previous, kind, frozenset(added), frozenset(deleted), binary
            )
        if index != len(sections):
            raise IngestError("could not parse git diff output")
    links.sort(key=lambda link: link.path)
    return TreeDiff(dict(sorted(changes.items())), tuple(links), stale)
