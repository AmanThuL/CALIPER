"""Links that a change adds and that lead to code nobody analysed.

Caliper never follows a symbolic link or a submodule, but the program does.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.ingest.diff import LinkChange

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext


@dataclass(frozen=True)
class SuspiciousLink:
    path: str
    target: str
    reason: str
    """Completes "<kind> <path> ..."."""


def _submodule_reason(link: LinkChange) -> str:
    if link.old_target is None:
        return f"brings in another repository at commit {link.target[:12]}"
    return f"moves from commit {link.old_target[:12]} to {link.target[:12]}"


def _resolve(link: LinkChange, links: frozenset[str]) -> tuple[str, str | None]:
    """Repository path a symbolic link leads to, or why that cannot be told."""
    if link.target.startswith("/"):
        return "", "leads out of the repository"
    here = posixpath.dirname(link.path)
    parts = here.split("/") if here else []
    for part in link.target.split("/"):
        # `..` after a link is relative to where that link leads.
        if "/".join(parts) in links:
            return "", "leads through another link"
        if part == "..":
            if not parts:
                return "", "leads out of the repository"
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts), None


def _holds_excluded_source(ctx: AnalysisContext, directory: str) -> bool:
    inside = f"{directory}/" if directory else ""
    return any(
        path.startswith(inside) and ctx.is_excluded(path) and ctx.languages.detect(path) is not None
        for path in ctx.head.files()
    )


def _symlink_reason(ctx: AnalysisContext, link: LinkChange, links: frozenset[str]) -> str | None:
    target, problem = _resolve(link, links)
    if problem is not None:
        return f"{problem}, to {link.target}"
    if ctx.languages.detect(link.path) is not None:
        return f"has the name of a source file and leads to {link.target}"
    if ctx.language(target) is not None:
        return f"leads to source code, {link.target}"
    if _holds_excluded_source(ctx, target):
        return (
            f"leads to a directory with source code that is excluded from analysis, {link.target}"
        )
    return None


def suspicious_links(ctx: AnalysisContext) -> list[SuspiciousLink]:
    """The changed links a person has to look at, sorted by path."""
    listed = getattr(ctx.head, "links", None)
    links = frozenset(listed() if ctx.links and listed is not None else ())
    found = []
    for link in ctx.links:
        if ctx.is_deliberately_excluded(link.path):
            continue
        reason = _submodule_reason(link) if link.is_submodule else _symlink_reason(ctx, link, links)
        if reason is not None:
            found.append(SuspiciousLink(link.path, link.target, reason))
    return found
