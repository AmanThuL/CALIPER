"""Which distribution, if any, an import refers to.

Installed metadata is read from files; nothing is imported or executed.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import yaml
from packaging.utils import canonicalize_name

from caliper.config.loader import data_path

__all__ = [
    "ImportData",
    "InstalledEnvironment",
    "PopularModules",
    "Tracked",
    "affinity",
    "find_environment",
    "first_party_modules",
    "import_data",
    "npm_package_of",
    "popular_modules",
]

_MODULE_SUFFIXES = (".py", ".pyi", ".pyx", ".pxd", ".so", ".pyd")
_MAX_METADATA_BYTES = 4_000_000
_NPM_PACKAGE = re.compile(r"^(?:@[a-z0-9\-*~][a-z0-9\-*._~]*/)?[a-z0-9\-~][a-z0-9\-._~]*$")


@dataclass(frozen=True)
class ImportData:
    """``config/registry/import_aliases.yaml``."""

    modules: dict[str, tuple[str, ...]]
    namespaces: frozenset[str]
    host_modules: frozenset[str]
    stdlib: frozenset[str]
    node_builtins: frozenset[str]
    node_host_modules: frozenset[str]
    virtual_prefixes: tuple[str, ...]
    alias_config_files: frozenset[str]
    alias_markers: tuple[str, ...]
    providers: frozenset[str] = field(default=frozenset())
    """Distributions whose import names the table states."""

    def distributions_for(self, module: str) -> tuple[str, ...]:
        """Curated distributions of the longest dotted prefix of ``module``."""
        parts = module.split(".")
        for size in range(len(parts), 0, -1):
            if found := self.modules.get(".".join(parts[:size])):
                return found
        return ()


@cache
def import_data() -> ImportData:
    path = data_path("registry/import_aliases.yaml")
    document: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    node = document["node"]
    modules = {
        module: tuple(str(canonicalize_name(d)) for d in dists)
        for module, dists in document["modules"].items()
    }
    return ImportData(
        modules=modules,
        namespaces=frozenset(document["namespaces"]),
        host_modules=frozenset(document["host_modules"]),
        stdlib=frozenset(sys.stdlib_module_names) | frozenset(document["other_stdlib"]),
        node_builtins=frozenset(node["builtins"]),
        node_host_modules=frozenset(node["host_modules"]),
        virtual_prefixes=tuple(node["virtual_prefixes"]),
        alias_config_files=frozenset(node["alias_config_files"]),
        alias_markers=tuple(node["alias_markers"]),
        providers=frozenset(d for dists in modules.values() for d in dists),
    )


@dataclass(frozen=True)
class PopularModules:
    """``config/registry/top_modules_pypi.txt``: what popular projects install."""

    by_distribution: dict[str, frozenset[str]]
    """Only projects whose import names are known."""
    modules: frozenset[str]


@cache
def popular_modules() -> PopularModules:
    path = data_path("registry/top_modules_pypi.txt")
    known = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, *modules = line.split()
        known[name] = frozenset(modules or [name.replace("-", "_")])
    return PopularModules(known, frozenset().union(*known.values()))


def first_party_modules(files: Iterable[str], links: Iterable[str] = ()) -> set[str]:
    """Every name under which some file or directory of the repository could be imported.

    ``links`` are symbolic links and submodules, whose content is not in ``files``.

    Deliberately generous: scripts, ``sys.path`` edits and test helpers make almost any
    file importable by its bare name.
    """
    names: set[str] = set()
    for path in files:
        *directories, filename = path.split("/")
        names.update(directories)
        stem, dot, _ = filename.partition(".")
        if dot and filename.endswith(_MODULE_SUFFIXES):
            names.add(stem)
    for path in links:
        names.update(part.partition(".")[0] for part in path.split("/"))
    return names - {""}


def npm_package_of(specifier: str) -> str | None:
    """The package a bare import specifier names, None for anything that is not one."""
    specifier = specifier.split("?")[0]
    if not specifier or specifier[0] in "./#!" or ":" in specifier or "!" in specifier:
        return None
    parts = specifier.split("/")
    if specifier.startswith("@"):
        if len(parts) < 2:
            return None
        name = "/".join(parts[:2])
    else:
        name = parts[0]
    return name if _NPM_PACKAGE.match(name) else None


def _squash(name: str) -> str:
    bare = re.sub(r"[^a-z0-9]", "", name.lower())
    for affix in ("python", "py"):
        if bare.startswith(affix) and len(bare) > len(affix) + 2:
            bare = bare[len(affix) :]
        if bare.endswith(affix) and len(bare) > len(affix) + 2:
            bare = bare[: -len(affix)]
    return bare


def affinity(module: str, distribution: str) -> bool:
    """Whether the two names are similar enough that one could ship the other."""
    left, right = _squash(module), _squash(distribution)
    if min(len(left), len(right)) < 3:
        return left == right
    return left in right or right in left


@dataclass
class InstalledEnvironment:
    root: Path
    site_packages: Path
    python_version: str
    """``major.minor``, empty when the layout does not say."""
    modules: dict[str, set[str]] = field(default_factory=dict)
    """Import name to the distributions providing it."""
    distributions: dict[str, frozenset[str]] = field(default_factory=dict)
    """Distribution to its import names; empty set when they are not recorded."""

    def has_module(self, top: str) -> bool:
        if top in self.modules:
            return True
        site = self.site_packages
        if (site / top).is_dir() or (site / f"{top}.py").is_file():
            return True
        return any(site.glob(f"{top}.*.so")) or any(site.glob(f"{top}.*.pyd"))


def _read_text(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            return handle.read(_MAX_METADATA_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def _top_levels(info: Path) -> set[str]:
    listed = _read_text(info / "top_level.txt").split()
    if listed:
        return {name.split("/")[0] for name in listed}
    found: set[str] = set()
    for line in _read_text(info / "RECORD").splitlines():
        first, slash, _ = line.split(",")[0].partition("/")
        if first.startswith((".", "__")) or first.endswith((".dist-info", ".data", ".pth")):
            continue
        if slash:
            found.add(first)
        elif first.endswith((".py", ".so", ".pyd")):
            found.add(first.split(".")[0])
    return found


def _load_environment(root: Path) -> InstalledEnvironment | None:
    candidates = sorted(root.glob("lib/python*/site-packages"))
    if (windows := root / "Lib" / "site-packages").is_dir():
        candidates.append(windows)
    if not candidates:
        return None
    site = candidates[-1]
    version = site.parent.name.removeprefix("python")
    env = InstalledEnvironment(root, site, version if version[:1].isdigit() else "")
    for info in sorted([*site.glob("*.dist-info"), *site.glob("*.egg-info")]):
        metadata = _read_text(info / "METADATA") or _read_text(info / "PKG-INFO")
        match = re.search(r"(?m)^Name:\s*(\S+)", metadata)
        name = canonicalize_name(match.group(1) if match else info.name.split("-")[0])
        tops = _top_levels(info)
        env.distributions[name] = frozenset(tops)
        for top in tops:
            env.modules.setdefault(top, set()).add(name)
    return env


class Tracked:
    """What the repository itself holds, which is no evidence of what is installed."""

    def __init__(self, repo: Path, files: Iterable[str], links: Iterable[str] = ()) -> None:
        self.repo = repo
        self._links = frozenset(links)
        directories: set[str] = set()
        for path in files:
            while path := path.rpartition("/")[0]:
                if path in directories:
                    break
                directories.add(path)
        self._directories = directories

    def holds(self, path: Path) -> bool:
        """Whether a directory is committed, or is reached through a committed link."""
        for name, root in ((path, self.repo), (path.resolve(), self.repo.resolve())):
            if not name.is_relative_to(root):
                continue
            inside = name.relative_to(root)
            if inside.as_posix() in self._directories:
                return True
            if any(p.as_posix() in self._links for p in (inside, *inside.parents)):
                return True
        return False


def find_environment(configured: str | None, tracked: Tracked) -> InstalledEnvironment | None:
    """The environment holding the project's libraries.

    ``configured`` comes from the policy; otherwise ``.venv`` or ``venv`` of the
    repository. An environment committed to the repository is part of the change
    under review and is not believed.
    """
    for candidate in [configured] if configured else [".venv", "venv"]:
        root = Path(candidate)
        root = root if root.is_absolute() else tracked.repo / root
        if tracked.holds(root):
            continue
        if found := _load_environment(root):
            return found
    return None
