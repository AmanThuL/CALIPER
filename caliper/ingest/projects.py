"""Which manifests belong together: workspaces, include chains and directories.

A lockfile, an index setting or a sibling package explains a dependency only when the
installer would look at both together.
"""

from __future__ import annotations

import posixpath
import re
from fnmatch import fnmatchcase
from functools import cache

from caliper.ingest.manifest_model import (
    Declaration,
    Ecosystem,
    IndexConfig,
    LocalPackage,
    Manifests,
    Workspace,
)

__all__ = ["Layout", "is_fixture", "is_inside"]

_FIXTURE_DIRS = frozenset(
    {"fixtures", "__fixtures__", "testdata", "test_data", "test-data", "__mocks__", "__snapshots__"}
)
_TEST_DIRS = frozenset({"test", "tests", "testing", "spec", "e2e", "__tests__"})
_TEST_DATA_DIRS = frozenset(
    {"data", "resources", "samples", "projects", "cases", "files", "assets", "integration"}
)
_TEMPLATE = re.compile(r"\{\{|\{%|<%|__\w+__/")
_MAX_CHOICES = 64
# Tools that take the settings file of the nearest directory above.
_WALKING = frozenset({".yarnrc", ".yarnrc.yml", "uv.toml", "pip.conf", "pip.ini"})


def is_fixture(path: str) -> bool:
    """Test data or a template rather than something the repository installs."""
    directories = path.lower().split("/")[:-1]
    if _FIXTURE_DIRS.intersection(directories) or _TEMPLATE.search(path):
        return True
    if any(part.endswith(("-fixtures", "_fixtures")) for part in directories):
        return True
    for position, part in enumerate(directories):
        if part in _TEST_DIRS and _TEST_DATA_DIRS.intersection(directories[position + 1 :]):
            return True
    return False


def _is_nested_test(path: str) -> bool:
    """A project several levels below a test directory: a case, not the test setup."""
    directories = path.lower().split("/")[:-1]
    return any(p in _TEST_DIRS and len(directories) - i > 2 for i, p in enumerate(directories))


def is_inside(path: str, directory: str) -> bool:
    return not directory or path == directory or path.startswith(f"{directory}/")


def _choices(pattern: str) -> list[str]:
    """``a/{b,c}`` as ``a/b`` and ``a/c``."""
    pending, found = [pattern], []
    while pending and len(pending) + len(found) <= _MAX_CHOICES:
        current = pending.pop()
        braces = re.search(r"\{([^{}]*)\}", current)
        if braces is None:
            found.append(current)
            continue
        start, end = braces.span()
        pending += [current[:start] + choice + current[end:] for choice in braces[1].split(",")]
    return found


def _matches(directory: str, pattern: str) -> bool:
    """Whether a workspace glob names exactly this directory; ``*`` stays in one segment."""

    def match(parts: list[str], wanted: list[str]) -> bool:
        if not wanted:
            return not parts
        if wanted[0] == "**":
            return match(parts, wanted[1:]) or (bool(parts) and match(parts[1:], wanted))
        return bool(parts) and fnmatchcase(parts[0], wanted[0]) and match(parts[1:], wanted[1:])

    pattern = re.sub(r"(?:\*\*/)+", "**/", posixpath.normpath(pattern))
    return any(match(directory.split("/"), o.split("/")) for o in _choices(pattern))


def _is_member(directory: str, workspace: Workspace) -> bool:
    if directory == workspace.directory:
        return True
    if not is_inside(directory, workspace.directory):
        return False
    inside = directory[len(workspace.directory) :].lstrip("/")
    excluded = [m[1:] for m in workspace.members if m.startswith("!")]
    included = [m for m in workspace.members if not m.startswith("!")]
    return any(_matches(inside, m) for m in included) and not any(
        _matches(inside, m) for m in excluded
    )


class Layout:
    """The projects of one tree, as its manifests define them."""

    def __init__(self, manifests: Manifests) -> None:
        self.manifests = manifests
        self.scopes = cache(self._scopes)
        self._root = cache(self._root_of)
        self._manifests: dict[tuple[Ecosystem, str], str] = {}
        for item in (*manifests.declarations, *manifests.packages, *manifests.indexes):
            key = (item.ecosystem, posixpath.dirname(item.path))
            self._manifests[key] = min(item.path, self._manifests.get(key, item.path))
        self.packages: dict[tuple[str, str], list[LocalPackage]] = {}
        for package in sorted(manifests.packages, key=lambda p: (p.ecosystem, p.name, p.path)):
            self.packages.setdefault((package.ecosystem, package.name), []).append(package)

    def _root_of(self, directory: str, ecosystem: Ecosystem) -> str:
        """The directory whose install covers ``directory``; workspaces may be nested."""
        while roots := [
            w.directory
            for w in self.manifests.workspaces
            if w.ecosystem == ecosystem and w.directory != directory and _is_member(directory, w)
        ]:
            directory = min(roots, key=len)
        return directory

    def _scopes(self, path: str, ecosystem: Ecosystem) -> frozenset[str]:
        """Roots of the installs that read ``path``; includes belong to their includers."""
        found: set[str] = set()
        pending, seen = [path], {path}
        while pending:
            current = pending.pop()
            directory = posixpath.dirname(current)
            if posixpath.basename(directory) == "requirements":
                directory = posixpath.dirname(directory)
            found.add(self._root(directory, ecosystem))
            for includer in self.manifests.includes.get(current, ()):
                if includer not in seen:
                    seen.add(includer)
                    pending.append(includer)
        return frozenset(found)

    def together(self, one: str, other: str, ecosystem: Ecosystem) -> bool:
        return one == other or bool(self.scopes(one, ecosystem) & self.scopes(other, ecosystem))

    def governs(self, index: IndexConfig, path: str) -> bool:
        """Whether an install of the manifest at ``path`` reads this index setting."""
        if not index.path or index.path.startswith("$"):
            return True
        if posixpath.basename(index.path) in _WALKING:
            return is_inside(path, posixpath.dirname(index.path))
        return self.together(index.path, path, index.ecosystem)

    def nearest(self, path: str, ecosystem: Ecosystem) -> str:
        """The manifest above ``path``; a file at the root when there is none."""
        directory = posixpath.dirname(path)
        while directory and (ecosystem, directory) not in self._manifests:
            directory = posixpath.dirname(directory)
        return self._manifests.get((ecosystem, directory), "-")

    def member(self, item: Declaration) -> bool:
        """Whether a workspace that holds ``item`` also holds a package of its name."""
        return any(
            self.together(package.path, item.path, item.ecosystem) and package.path != item.path
            for package in self.packages.get(item.key, ())
        )

    def is_fixture(self, path: str, ecosystem: Ecosystem) -> bool:
        """Test data, unless something outside of it installs the file."""
        if not is_fixture(path):
            if not _is_nested_test(path):
                return False
            directory = posixpath.dirname(path)
            if self._root(directory, ecosystem) != directory:
                return False
        pending, seen = [path], {path}
        while pending:
            for includer in self.manifests.includes.get(pending.pop(), ()):
                if not is_fixture(includer):
                    return False
                if includer not in seen:
                    seen.add(includer)
                    pending.append(includer)
        return True
