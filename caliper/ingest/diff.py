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
from caliper.ingest.gitio import REGULAR_MODES, GitRepo
from caliper.ingest.snapshot import GitSnapshot, Snapshot

ChangeStatus = Literal["added", "modified", "deleted", "renamed"]

_HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
_SECTION = re.compile(rb"^diff --git ", re.MULTILINE)
_BINARY_SNIFF = 8000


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


def _snapshot_tree(
    repo: GitRepo, base: GitSnapshot, head: Snapshot, scratch: Path
) -> tuple[str, dict[str, str], dict[str, bytes]]:
    """Write ``head`` as a tree. Returns the tree id, the environment and the new blobs."""
    objects = scratch / "objects"
    objects.mkdir()
    env = {
        "GIT_INDEX_FILE": str(scratch / "index"),
        "GIT_OBJECT_DIRECTORY": str(objects),
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(repo.git_path("objects")),
    }
    entries = base.entries()
    records: list[bytes] = []
    written: dict[str, bytes] = {}
    for path in head.files():
        data = head.read(path)
        if data is None:
            raise IngestError(f"cannot read {path!r}")
        entry = entries.get(path)
        oid = _blob_id(data, repo.object_format)
        mode = entry.mode if entry is not None and entry.is_regular else "100644"
        if entry is not None and entry.is_regular and entry.oid != oid and b"\r\n" in data:
            # A CRLF checkout of an LF blob is not a change to every line.
            original = repo.read_blob(entry.oid)
            if original is not None and b"\r\n" not in original:
                data = data.replace(b"\r\n", b"\n")
                oid = _blob_id(data, repo.object_format)
        if entry is None or entry.oid != oid:
            _write_loose_object(objects, oid, data)
            written[oid] = data
        records.append(f"{mode} {oid}\t".encode() + path.encode("utf-8", "surrogateescape"))
    repo.run(
        "update-index",
        "-z",
        "--index-info",
        input_data=b"".join(r + b"\0" for r in records),
        env=env,
    )
    tree = repo.output("write-tree", "--missing-ok", env=env).decode("ascii").strip()
    return tree, env, written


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


def diff_snapshots(repo: GitRepo, base: GitSnapshot, head: Snapshot) -> dict[str, FileChange]:
    """Changes from ``base`` to ``head`` keyed by path, sorted.

    Symlinks and submodules are ignored: turning a file into a link reads as a deletion.
    """
    with tempfile.TemporaryDirectory(prefix="caliper-diff-") as scratch:
        env: dict[str, str] = {}
        written: dict[str, bytes] = {}
        if isinstance(head, GitSnapshot):
            head_tree = head.label
        else:
            head_tree, env, written = _snapshot_tree(repo, base, head, Path(scratch))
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
            base.label,
            head_tree,
            env=env,
        )

        def blob(oid: str) -> bytes:
            data = written.get(oid)
            if data is None:
                data = repo.read_blob(oid)
            if data is None:
                raise IngestError(f"object {oid} is missing from the repository")
            return data

        records, patch = _raw_records(output)
        sections = _SECTION.split(patch)[1:]
        changes: dict[str, FileChange] = {}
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
    return dict(sorted(changes.items()))
