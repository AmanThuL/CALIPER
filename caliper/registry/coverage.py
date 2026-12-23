"""Dependencies that Caliper does not verify, so that a run cannot look as if it had."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from caliper.ingest.context import AnalysisContext
from caliper.ingest.manifests import is_unread_dependency_file
from caliper.ingest.projects import is_fixture
from caliper.schema.v1_1 import Scope

__all__ = ["RegistryNote", "listed", "unverified_sources"]

_MAX_LISTED = 20
_INSTALL = re.compile(
    rb"\b(?:pip3?|uv|pipx|poetry|npm|pnpm|yarn|bun|npx|conda|mamba)\s+(?:pip\s+)?"
    rb"(?:install|add|i|run\s+--with|tool\s+install)\s+(?!-r\b|-e\b|\.)[-\w@]"
    rb"|additional_dependencies|\bsession\.install\(|^\s*deps\s*=|^\s+[\w.-]+\s*[=~<>!]=\s*\d"
)
_INSTALL_FILES = re.compile(
    r"(?:^|/)(?:[^/]*Dockerfile[^/]*|Containerfile|Makefile|tox\.ini|noxfile\.py|"
    r"\.pre-commit-config\.yaml|[^/]+\.sh)$|^\.github/(?:workflows|actions)/.+\.ya?ml$"
)


@dataclass(frozen=True)
class RegistryNote:
    code: str
    message: str
    path: str | None = None


def listed(names: Iterable[str]) -> str:
    ordered = sorted(set(names))
    more = len(ordered) - _MAX_LISTED
    return ", ".join(ordered[:_MAX_LISTED]) + (f" and {more} more" if more > 0 else "")


def unverified_sources(ctx: AnalysisContext) -> list[RegistryNote]:
    """Files in scope that name packages in a form no lookup covers."""
    files = frozenset(ctx.head.files())
    pr = ctx.mode is Scope.PR_DIFF
    paths = [p for p in (ctx.changes if pr else files) if p in files]
    paths = sorted(p for p in paths if not ctx.is_excluded(p) and not is_fixture(p))
    notes = []
    if unread := [p for p in paths if is_unread_dependency_file(p)]:
        message = f"the dependencies in {listed(unread)} are not looked up"
        notes.append(RegistryNote("DEPENDENCIES_NOT_VERIFIED", message))
    for path in paths if pr else []:
        if not _INSTALL_FILES.search(path):
            continue
        changed = ctx.changed_lines(path)
        lines = (ctx.head.read(path) or b"").splitlines()
        if any(_INSTALL.search(line) for n, line in enumerate(lines, 1) if n in changed):
            message = "the change installs packages by command, and they are not looked up"
            notes.append(RegistryNote("INSTALL_COMMAND_NOT_CHECKED", message, path))
    return notes
