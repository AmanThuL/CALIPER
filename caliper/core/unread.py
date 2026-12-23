"""Whether a change answers for a file that the parser gave up on.

One such file anywhere is enough to leave a hole in the import graph. Failing every change
for it would stop a repository for something nobody touched, so only a change that adds or
edits the file fails closed.
"""

from __future__ import annotations

from collections.abc import Iterable

from caliper.core.verdict import PARSE_ERROR
from caliper.ingest.context import AnalysisContext
from caliper.schema.v1_1 import Criticality, IncompleteCause, Scope

_MAX_LISTED = 5
_MAX_DETAIL = 2000


def touched(ctx: AnalysisContext, path: str) -> bool:
    """Whether the change adds, edits or deletes a file, by its path at head or at base.

    Moving it without an edit does not count.
    """
    if ctx.mode is not Scope.PR_DIFF:
        return False
    return any(
        path in (change.path, change.old_path)
        and not (
            change.status == "renamed"
            and not (change.added_lines or change.deleted_lines or change.binary)
        )
        for change in ctx.changes.values()
    )


def _fails_closed(ctx: AnalysisContext, path: str) -> bool:
    if not touched(ctx, path) or ctx.head.read(path) is None:
        return False
    # Readable again at head: only a comparison with the base can miss something.
    graph = ctx.policy.engine("import_graph").criticality
    return ctx.head_module(path) is None or graph is Criticality.SECURITY


def unread_causes(ctx: AnalysisContext, paths: Iterable[str]) -> list[IncompleteCause]:
    """Causes for files the parser crashed on, the same for every metric that misses them.

    Outside a pull request, and for a file the change leaves alone, they are advisory.
    """
    groups: dict[Criticality, list[str]] = {}
    for path in sorted(paths):
        closed = _fails_closed(ctx, path)
        groups.setdefault(Criticality.SECURITY if closed else Criticality.ADVISORY, []).append(path)
    causes = []
    for criticality, found in sorted(groups.items()):
        more = f" (+{len(found) - _MAX_LISTED} more)" if len(found) > _MAX_LISTED else ""
        known = criticality is Criticality.ADVISORY and ctx.mode is Scope.PR_DIFF
        problem = "crashed the parser" + (" already at base" if known else "")
        detail = f"{problem}: {', '.join(found[:_MAX_LISTED])}{more}"
        causes.append(
            IncompleteCause(
                engine="parser",
                code=PARSE_ERROR,
                criticality=criticality,
                detail=detail[:_MAX_DETAIL],
            )
        )
    return causes
