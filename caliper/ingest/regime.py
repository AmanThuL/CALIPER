"""Renames that bring code under rules it was never judged by.

A rename without edits has no added lines, so everything in the file counts as already
there. That is right only if the gate already looked at it with the same eyes: text moved
to a source path, vendored code moved out of an excluded directory, or a test helper moved
into production would otherwise get in unseen.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from caliper.ingest.diff import FileChange

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

# JavaScript and TypeScript have the same rules, so migrating a file is a plain rename.
_FAMILY = {"javascript": "ecmascript", "typescript": "ecmascript"}


def _newly_judged(ctx: AnalysisContext, change: FileChange) -> bool:
    """Whether the head file is analysed under rules its base version escaped."""
    old_path = change.old_path or change.path
    if not ctx.is_supported(change.path):
        return False
    before = ctx.language_at(old_path, head=False)
    if ctx.is_excluded(old_path) or not ctx.languages.is_active(before):
        return True
    after = ctx.language(change.path)
    if _FAMILY.get(before or "", before) != _FAMILY.get(after or "", after):
        return True
    return ctx.is_test(old_path) and not ctx.is_test(change.path)


def _all_lines(data: bytes | None) -> frozenset[int]:
    if not data:
        return frozenset()
    return frozenset(range(1, data.count(b"\n") + (not data.endswith(b"\n")) + 1))


def split_laundering_renames(ctx: AnalysisContext) -> dict[str, FileChange]:
    """The changes, with every such file as an addition (and a deletion, if it moved)."""
    changes: dict[str, FileChange] = {}
    for path, change in ctx.changes.items():
        if change.status not in ("renamed", "modified") or not _newly_judged(ctx, change):
            changes.setdefault(path, change)
            continue
        lines = frozenset() if change.binary else _all_lines(ctx.head.read(path))
        changes[path] = FileChange(path, None, "added", lines, frozenset(), change.binary)
        if change.old_path and ctx.base is not None:
            old = frozenset() if change.binary else _all_lines(ctx.base.read(change.old_path))
            changes.setdefault(
                change.old_path,
                FileChange(change.old_path, None, "deleted", frozenset(), old, change.binary),
            )
    return dict(sorted(changes.items()))
