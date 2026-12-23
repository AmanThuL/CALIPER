"""What explains a dependency name that a public registry does not know.

A PR writes its own manifests, lockfiles and index settings, so what it adds explains
less than what was there before. Evidence counts only where the installer would see it:
in the project or workspace that declares the dependency.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum

from caliper.config.models import RegistryPolicy
from caliper.ingest.manifests import (
    Declaration,
    Ecosystem,
    IndexConfig,
    LocalPackage,
    Manifests,
    SourceKind,
    redact_url,
)
from caliper.ingest.projects import Layout, is_fixture
from caliper.registry.verifier import matches_patterns

__all__ = [
    "NOTHING",
    "Candidate",
    "Evidence",
    "Explainer",
    "Location",
    "Place",
    "Strength",
    "environment_indexes",
    "policy_exempt",
]

_INDEX_VARIABLES: Mapping[str, tuple[Ecosystem, bool]] = {
    "PIP_INDEX_URL": ("pypi", True),
    "PIP_EXTRA_INDEX_URL": ("pypi", False),
    "PIP_FIND_LINKS": ("pypi", False),
    "UV_INDEX": ("pypi", False),
    "UV_INDEX_URL": ("pypi", True),
    "UV_DEFAULT_INDEX": ("pypi", True),
    "UV_EXTRA_INDEX_URL": ("pypi", False),
    "npm_config_registry": ("npm", True),
    "NPM_CONFIG_REGISTRY": ("npm", True),
    "YARN_NPM_REGISTRY_SERVER": ("npm", True),
}


class Strength(IntEnum):
    NONE = 0
    NEW = 1
    """The change itself brings the explanation, or it belongs to another project."""
    KNOWN = 2
    """The base branch, the policy or the environment explains it."""
    RESOLVED = 3
    """The name does not come from a registry; there is nothing to look up."""


@dataclass(frozen=True)
class Evidence:
    strength: Strength
    reason: str = ""
    by_lock: bool = False
    """Rests on a lockfile entry for a scoped npm package."""


NOTHING = Evidence(Strength.NONE)


@dataclass(frozen=True)
class Location:
    path: str
    line: int


@dataclass(frozen=True)
class Place:
    """One use of a name and everything that speaks for it."""

    location: Location
    evidence: tuple[Evidence, ...] = ()

    def best(self, *, trust_lock: bool = True) -> Evidence:
        usable = [e for e in self.evidence if trust_lock or not e.by_lock]
        return max(usable, key=lambda e: e.strength, default=NOTHING)


@dataclass
class Candidate:
    """A name to look up."""

    ecosystem: Ecosystem
    name: str
    places: list[Place] = field(default_factory=list)
    lockfile_only: bool = False
    imported_as: str = ""
    providers: dict[str, Evidence] = field(default_factory=dict)
    """Dependencies that might ship the imported module."""
    private: bool = False
    """Another index replaces the public one, so the name is not sent to it."""

    @property
    def scope(self) -> str:
        return self.name.split("/")[0] if self.name.startswith("@") else ""

    def explanation(
        self, *, missing: Iterable[tuple[str, str]] = (), trust_lock: bool = True
    ) -> Evidence:
        """The least explained use decides. A provider that does not exist provides nothing."""
        absent = set(missing)
        providers = [
            e for n, e in sorted(self.providers.items()) if (self.ecosystem, n) not in absent
        ]
        shared = max(providers, key=lambda e: e.strength, default=NOTHING)
        best = [
            max((p.best(trust_lock=trust_lock), shared), key=lambda e: e.strength)
            for p in self.places
        ]
        return min(best, key=lambda e: (e.strength, e.reason), default=NOTHING)


def environment_indexes(environ: Mapping[str, str]) -> list[IndexConfig]:
    """Package indexes that the environment of this run configures."""
    found = []
    for variable, (ecosystem, replaces) in _INDEX_VARIABLES.items():
        for value in environ.get(variable, "").split():
            url = value.split("=", 1)[1] if re.match(r"^[\w-]+=", value) else value
            index = IndexConfig(ecosystem, redact_url(url), f"${variable}", replaces=replaces)
            if not index.public:
                found.append(index)
    return found


def policy_exempt(registry: RegistryPolicy, ecosystem: Ecosystem, name: str) -> bool:
    patterns = (
        *getattr(registry.allowlist, ecosystem),
        *getattr(registry.private_packages, ecosystem),
    )
    return matches_patterns(name, patterns, ecosystem)


class Explainer:
    """Judges declarations of the head tree against what the base tree already held.

    Without a ``base`` (a full scan) nothing is new.
    """

    def __init__(
        self,
        head: Manifests,
        base: Manifests | None,
        *,
        indexes: list[IndexConfig],
        private_indexes: Mapping[str, Iterable[str]],
        paths: Iterable[str],
    ) -> None:
        self.head = head
        self.base = base
        self.layout = Layout(head)
        self._layout_before = Layout(base) if base is not None else self.layout
        self._private_indexes = private_indexes
        self._paths = frozenset(paths)
        self._directories = {
            parent for path in self._paths for parent in _parents(posixpath.dirname(path))
        }
        self._environment = indexes
        before = base if base is not None else head
        self._known_indexes = {(i.ecosystem, i.url, i.scope): i for i in before.indexes}
        self._known_packages = before.packages
        self._known_sources = {
            (*d.key, d.path, d.kind, d.spec, d.index, d.constraint) for d in before.declarations
        }
        self._known_registries = {
            (d.ecosystem, _registry_of(d))
            for d in before.declarations
            if d.kind is SourceKind.PRIVATE
        }
        self._conda_lists = _conda_lists(head)
        self._known_conda_lists = _conda_lists(before)
        self._locked: dict[tuple[Ecosystem, str], list[Declaration]] = {}
        for item in head.declarations:
            if item.locked:
                self._locked.setdefault(item.key, []).append(item)
        self._own_scopes: dict[str, list[LocalPackage]] = {}
        for package in sorted(head.packages, key=lambda p: p.path):
            if package.name.startswith("@") and not is_fixture(package.path):
                self._own_scopes.setdefault(package.name.split("/")[0], []).append(package)

    # -- indexes -------------------------------------------------------------

    def is_new_index(self, index: IndexConfig) -> bool:
        return (index.ecosystem, index.url, index.scope) not in self._known_indexes

    def index_evidence(self, ecosystem: Ecosystem, path: str) -> Evidence:
        """An index that every dependency of the manifest at ``path`` may come from."""
        if any(i.ecosystem == ecosystem for i in self._environment):
            return Evidence(Strength.KNOWN, "the environment configures another package index")
        found = NOTHING
        for index in self._general(self.head.indexes, ecosystem, path):
            new = self.is_new_index(index)
            text = f"{index.path} configures another package index, {index.host}"
            if new:
                found = max(found, Evidence(Strength.NEW, f"{text}, in this change"), key=_strength)
            else:
                return Evidence(Strength.KNOWN, text)
        return found

    def _general(
        self, indexes: Iterable[IndexConfig], ecosystem: Ecosystem, path: str
    ) -> list[IndexConfig]:
        return [
            i
            for i in indexes
            if i.ecosystem == ecosystem
            and not (i.public or i.explicit or i.scope)
            and self.layout.governs(i, path)
        ]

    def is_private(self, ecosystem: Ecosystem, path: str) -> bool:
        """Whether an index that was there before is used instead of the public one."""
        return any(i.replaces and i.ecosystem == ecosystem for i in self._environment) or any(
            i.replaces and not self.is_new_index(i)
            for i in self._general(self.head.indexes, ecosystem, path)
        )

    # -- declarations --------------------------------------------------------

    def place(self, item: Declaration) -> Place:
        evidence = [self._source(item), self._repository(item)]
        evidence.append(self.index_evidence(item.ecosystem, item.path))
        evidence.append(self._lock(item))
        evidence.append(self.scope_evidence(item.name, item.path, item.ecosystem))
        directory = posixpath.dirname(item.path)
        if item.ecosystem == "pypi" and directory in self._conda_lists:
            known = directory in self._known_conda_lists
            reason = "a list next to it requires python itself, which only conda installs"
            evidence.append(Evidence(Strength.KNOWN if known else Strength.NEW, reason))
        if self.layout.is_fixture(item.path, item.ecosystem):
            evidence.append(Evidence(Strength.KNOWN, "it is declared only in test data"))
        return Place(Location(item.path, item.line), tuple(evidence))

    def _was_there(self, item: Declaration) -> bool:
        source = (*item.key, item.path, item.kind, item.spec, item.index, item.constraint)
        return source in self._known_sources

    def was_installed(self, item: Declaration) -> bool:
        """Whether a declaration of the base tree took part in an install."""
        return not item.constraint and not self._layout_before.is_fixture(item.path, item.ecosystem)

    def is_unchanged(self, item: Declaration) -> bool:
        """Whether the base had this very declaration, and used it no less than now."""
        if self.base is None or not self._was_there(item):
            return False
        return self.was_installed(item) or self.layout.is_fixture(item.path, item.ecosystem)

    def _source(self, item: Declaration) -> Evidence:
        """Evidence from the source the declaration names itself."""
        if item.kind is SourceKind.REGISTRY:
            return NOTHING
        if item.kind is SourceKind.JSR:
            return Evidence(Strength.RESOLVED)
        if item.workspace:
            if self.layout.member(item):
                return Evidence(Strength.RESOLVED)
            return Evidence(Strength.NEW, "it refers to a workspace member that does not exist")
        if item.kind is SourceKind.LOCAL:
            if self._exists(item):
                return Evidence(Strength.RESOLVED)
            reason = "it comes from a path that is not in the repository"
            return Evidence(Strength.KNOWN if self._was_there(item) else Strength.NEW, reason)
        if item.kind is SourceKind.PRIVATE:
            return self._private(item)
        if self._was_there(item) or not (item.redirected or item.locked):
            return Evidence(Strength.RESOLVED)
        where = "a lockfile" if item.locked else "tool.uv.sources"
        return Evidence(Strength.NEW, f"{where} takes it from a {item.kind.value.upper()} source")

    def _private(self, item: Declaration) -> Evidence:
        prefixes = self._private_indexes.get(item.ecosystem, ())
        if any(item.index.startswith(p) for p in prefixes):
            return Evidence(Strength.RESOLVED)
        known = [url for ecosystem, url, _ in self._known_indexes if ecosystem == item.ecosystem]
        known += [i.url for i in self._environment if i.ecosystem == item.ecosystem]
        if (item.ecosystem, _registry_of(item)) in self._known_registries or any(
            _same_registry(url, item.index) for url in known
        ):
            return Evidence(Strength.RESOLVED)
        return Evidence(
            Strength.NEW, "it is taken from a package index that this change adds", item.locked
        )

    def _exists(self, item: Declaration) -> bool:
        spec = item.spec.removeprefix("file:").split("#")[0].split("[")[0]
        if not spec or spec.startswith(("/", "~")) or "://" in spec:
            return False
        path = posixpath.normpath(posixpath.join(posixpath.dirname(item.path), spec))
        return path == "." or path in self._paths or path in self._directories

    def _repository(self, item: Declaration) -> Evidence:
        """Evidence from a package of this name that the repository defines."""
        packages = [
            p
            for p in self.layout.packages.get(item.key, ())
            if is_fixture(item.path) or not is_fixture(p.path)
        ]
        if not packages or item.kind in (SourceKind.VCS, SourceKind.URL):
            return NOTHING
        for package in packages:
            if item.ecosystem == "pypi" and package.path == item.path:
                return Evidence(Strength.RESOLVED)  # an extra of the project itself
            if (
                package.path != item.path
                and self.layout.together(package.path, item.path, item.ecosystem)
                and (item.ecosystem == "npm" or package in self._known_packages)
            ):
                return Evidence(Strength.RESOLVED)
        reason = f"{packages[0].path} defines a package of this name that this project does not use"
        return Evidence(Strength.NEW, reason)

    def _lock(self, item: Declaration) -> Evidence:
        """Evidence from a lockfile of the same project."""
        scoped = item.ecosystem == "npm" and item.name.startswith("@")
        entries = [
            e
            for e in self._locked.get(item.key, ())
            if self.layout.together(e.path, item.path, item.ecosystem)
        ]
        # The registry is where a plain entry comes from, so only a scoped one can be private.
        entries = [e for e in entries if scoped or e.kind is not SourceKind.REGISTRY]
        if not entries or (item.locked and not scoped):
            return NOTHING
        known = any(self._was_there(e) for e in entries)
        reason = "a lockfile resolved it, so it may be private"
        return Evidence(Strength.KNOWN if known else Strength.NEW, reason, by_lock=True)

    def scope_evidence(self, name: str, path: str, ecosystem: Ecosystem) -> Evidence:
        """Evidence from packages of the repository in the same npm scope."""
        if ecosystem != "npm" or not name.startswith("@"):
            return NOTHING
        owned = self._own_scopes.get(name.split("/")[0], [])
        if not owned:
            return NOTHING
        reason = "the scope is this repository's own, so it may be private"
        known = any(
            p in self._known_packages and self.layout.together(p.path, path, "npm") for p in owned
        )
        return Evidence(Strength.KNOWN if known else Strength.NEW, reason)


def _conda_lists(manifests: Manifests) -> set[str]:
    """Directories of lists for ``conda install --file``, which look like those of pip."""
    return {
        posixpath.dirname(d.path)
        for d in manifests.declarations
        if d.key == ("pypi", "python") and posixpath.basename(d.path) != "pyproject.toml"
    }


def _strength(evidence: Evidence) -> Strength:
    return evidence.strength


def _registry_of(item: Declaration) -> str:
    """The index of a lockfile entry, whose URL may end in the package name."""
    return item.index.rstrip("/").removesuffix(f"/{item.name}")


def _same_registry(one: str, other: str) -> bool:
    return one.rstrip("/") == other.rstrip("/") or other.startswith(one.rstrip("/") + "/")


def _parents(directory: str) -> Iterable[str]:
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
