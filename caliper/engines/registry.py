"""Engine ``registry``: which package names the change relies on, and whether they exist.

It collects names from manifests, lockfiles and imports, drops those that must not
be asked of a public registry, and verifies the rest. It reports facts; the PHR
metric turns them into findings.
"""

from __future__ import annotations

import ast
import os
import re
import time
import warnings
from collections.abc import Callable, Container, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from packaging.utils import canonicalize_name

from caliper.engines.base import EngineResult
from caliper.graph.imports import build_import_graph
from caliper.graph.ir import ImportIR
from caliper.ingest.context import AnalysisContext
from caliper.ingest.manifests import (
    Declaration,
    Ecosystem,
    IndexConfig,
    Manifests,
    SourceKind,
    inline_script_declarations,
    manifest_kind,
    parse_manifests,
    redact_url,
    valid_name,
)
from caliper.ingest.snapshot import Snapshot
from caliper.registry.clients import Lookup, Status, Transport
from caliper.registry.names import (
    ImportData,
    InstalledEnvironment,
    affinity,
    find_environment,
    first_party_modules,
    import_data,
    npm_package_of,
    popular_modules,
)
from caliper.registry.verifier import (
    Verifier,
    data_directory,
    matches_patterns,
    open_verifier,
)
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = [
    "Location",
    "PackageRecord",
    "RegistryData",
    "RegistryEngine",
    "RegistryNote",
]

_MCP_BUDGET_S = 2.0
_INDEX_VARIABLES: Mapping[str, Ecosystem] = {
    "PIP_INDEX_URL": "pypi",
    "PIP_EXTRA_INDEX_URL": "pypi",
    "PIP_FIND_LINKS": "pypi",
    "UV_INDEX": "pypi",
    "UV_INDEX_URL": "pypi",
    "UV_DEFAULT_INDEX": "pypi",
    "UV_EXTRA_INDEX_URL": "pypi",
    "npm_config_registry": "npm",
    "NPM_CONFIG_REGISTRY": "npm",
    "YARN_NPM_REGISTRY_SERVER": "npm",
}
_FIXTURE_DIRS = frozenset(
    {"fixtures", "__fixtures__", "testdata", "test_data", "test-data", "__mocks__", "__snapshots__"}
)
_TEST_DIRS = frozenset({"test", "tests", "testing", "spec", "e2e", "__tests__"})
_TEST_DATA_DIRS = frozenset(
    {"data", "resources", "samples", "projects", "cases", "files", "assets", "integration"}
)
_MAX_VARIANT_NAME = 40
_SEARCH_PATH_EDIT = re.compile(rb"\bsys\.(?:path|modules|meta_path)\b")
_GENERATED_MODULE = re.compile(r"^(?:_.*|.*_pb2(?:_grpc)?|.*_rc|ui_.*)$")


@dataclass(frozen=True)
class Location:
    path: str
    line: int


@dataclass(frozen=True)
class PackageRecord:
    ecosystem: Ecosystem
    name: str
    lookup: Lookup
    locations: tuple[Location, ...]
    lockfile_only: bool = False
    """Only lockfiles name it: a transitive dependency."""
    imported_as: str = ""
    """The module or specifier, for a package known only from an import."""
    unverifiable: str = ""
    """Why an absence is not proof that the name was invented; empty when it is."""


@dataclass(frozen=True)
class RegistryNote:
    code: str
    message: str
    path: str | None = None


@dataclass
class RegistryData:
    packages: list[PackageRecord] = field(default_factory=list)
    """Every name that was judged, sorted by ecosystem and name."""
    notes: list[RegistryNote] = field(default_factory=list)
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    """The time the lookups are relative to."""


@dataclass
class _Candidate:
    ecosystem: Ecosystem
    name: str
    locations: set[Location] = field(default_factory=set)
    lockfile_only: bool = False
    imported_as: str = ""
    reasons: set[str] = field(default_factory=set)
    """Reasons that hold for the name as a whole."""
    guarded: list[str] = field(default_factory=list)
    """One entry per place: the reason that place alone proves nothing, or empty."""
    providers: list[str] = field(default_factory=list)
    """Dependencies that might ship the imported module."""

    def unverifiable(self, invented: Container[tuple[str, str]]) -> str:
        reasons = set(self.reasons)
        # A dependency that does not exist itself provides nothing.
        real = [p for p in self.providers if (self.ecosystem, p) not in invented]
        if real:
            reasons.add(f"the dependency {real[0]} may provide this module")
        if reasons:
            return "; ".join(sorted(reasons))
        if self.guarded and all(self.guarded):
            return "; ".join(sorted(set(self.guarded)))
        return ""


def _is_fixture(path: str) -> bool:
    directories = path.lower().split("/")[:-1]
    if _FIXTURE_DIRS.intersection(directories):
        return True
    for position, part in enumerate(directories):
        if part in _TEST_DIRS and _TEST_DATA_DIRS.intersection(directories[position + 1 :]):
            return True
    return False


def _distribution_spellings(name: str) -> list[str]:
    """Distribution names a module called ``name`` is commonly shipped under."""
    if len(name) > _MAX_VARIANT_NAME:
        return []
    found = {f"python-{name}", f"{name}-python", f"py-{name}", f"py{name}", f"{name}-py"}
    if "-" not in name:
        found.update(f"{name[:i]}-{name[i:]}" for i in range(1, len(name)))
    return sorted(found)


def _excuse_respelled_imports(verifier: Verifier, records: list[PackageRecord]) -> None:
    """Before an import is called invented, look for its distribution under other spellings."""
    for position, record in enumerate(records):
        if (
            not record.imported_as
            or record.ecosystem != "pypi"
            or record.unverifiable
            or record.lookup.status is not Status.ABSENT
        ):
            continue
        answers = verifier.verify(("pypi", n) for n in _distribution_spellings(record.name))
        exists = sorted(n for (_, n), a in answers.items() if a.status is Status.EXISTS)
        unsure = any(a.status is Status.UNKNOWN for a in answers.values())
        if exists:
            reason = f"the distribution {exists[0]} exists and may provide this module"
        elif unsure:
            reason = "other spellings of the name could not be checked"
        else:
            continue
        records[position] = replace(record, unverifiable=reason)


def _conditional_import_lines(source: bytes) -> frozenset[int]:
    """Lines of the Python imports inside an ``if``, ``match`` or ``except`` block."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in analysed code
            tree = ast.parse(source)
        return frozenset(
            node.lineno
            for branch in ast.walk(tree)
            if isinstance(branch, ast.If | ast.Match | ast.ExceptHandler)
            for node in ast.walk(branch)
            if isinstance(node, ast.Import | ast.ImportFrom)
        )
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return frozenset()


def _manifest_paths(ctx: AnalysisContext, snapshot: Snapshot) -> list[str]:
    return [p for p in snapshot.files() if manifest_kind(p) and not ctx.is_excluded(p)]


class _Collector:
    """Turns manifests and imports of one context into the candidates to verify."""

    def __init__(self, ctx: AnalysisContext, environ: Mapping[str, str]) -> None:
        self.ctx = ctx
        self.environ = environ
        self.pr = ctx.mode is Scope.PR_DIFF and ctx.base is not None
        self.notes: list[RegistryNote] = []
        self.candidates: dict[tuple[Ecosystem, str], _Candidate] = {}
        self.files = ctx.head.files()
        self.head = parse_manifests(_manifest_paths(ctx, ctx.head), ctx.head.read)
        self.base = (
            parse_manifests(_manifest_paths(ctx, ctx.base), ctx.base.read)
            if self.pr and ctx.base is not None
            else Manifests()
        )
        self.tests = ctx.policy.includes_tests("PHR")
        self.scoped = ctx.analysed_files(tests=self.tests)
        self._scripts()
        self.data: ImportData = import_data()
        self.env: InstalledEnvironment | None = find_environment(
            ctx.repo, ctx.policy.registry.python_env, self.files
        )
        self.local = self.head.local_names
        self.indexes = [*self.head.indexes, *self._environment_indexes()]
        self.fallback = {
            i.ecosystem for i in self.indexes if not (i.public or i.explicit or i.scope)
        }
        self.own_scopes = {
            name.split("/")[0] for eco, name in self.local if eco == "npm" and name.startswith("@")
        }
        self.skipped: set[tuple[Ecosystem, str]] = set()
        self._branches: dict[str, frozenset[int]] = {}

    def _scripts(self) -> None:
        """Add PEP 723 inline dependencies of the files in scope."""
        for path in self.scoped:
            if self.ctx.language(path) != "python":
                continue
            data = self.ctx.head.read(path)
            if data:
                self.head.declarations += inline_script_declarations(path, data)
            base_path = self.ctx.base_path(path) if self.pr else None
            if base_path and self.ctx.base is not None and (old := self.ctx.base.read(base_path)):
                self.base.declarations += inline_script_declarations(base_path, old)

    def _environment_indexes(self) -> list[IndexConfig]:
        found = []
        for variable, ecosystem in _INDEX_VARIABLES.items():
            for value in self.environ.get(variable, "").split():
                url = value.split("=", 1)[1] if re.match(r"^[\w-]+=", value) else value
                index = IndexConfig(ecosystem, redact_url(url), f"${variable}")
                if not index.public:
                    found.append(index)
        return found

    def add_note(self, code: str, message: str, path: str | None = None) -> None:
        note = RegistryNote(code, message, path)
        if note not in self.notes:
            self.notes.append(note)

    def _policy_exempt(self, ecosystem: Ecosystem, name: str) -> bool:
        registry = self.ctx.policy.registry
        patterns = (
            *getattr(registry.allowlist, ecosystem),
            *getattr(registry.private_packages, ecosystem),
        )
        return matches_patterns(name, patterns, ecosystem)

    def _pinned_private(self, item: Declaration) -> bool:
        prefixes = getattr(self.ctx.policy.registry.private_indexes, item.ecosystem)
        return bool(item.index) and any(item.index.startswith(p) for p in prefixes)

    def _candidate(self, ecosystem: Ecosystem, name: str) -> _Candidate:
        key = (ecosystem, name)
        if key not in self.candidates:
            found = self.candidates[key] = _Candidate(ecosystem, name)
            if ecosystem in self.fallback:
                found.reasons.add("another package index is configured and may serve it")
        return self.candidates[key]

    # -- declarations --------------------------------------------------------

    def declarations(self) -> None:
        for manifest_note in self.head.notes:
            self.add_note(manifest_note.code, manifest_note.message, manifest_note.path)
        if self.pr:
            known = {(i.ecosystem, i.url) for i in self.base.indexes}
            for index in self.head.indexes:
                if not index.public and (index.ecosystem, index.url) not in known:
                    self.add_note(
                        "PACKAGE_INDEX_ADDED",
                        f"the change adds a {index.ecosystem} package index: {index.url}",
                        index.path,
                    )
        existing = {d.key for d in self.base.declarations if d.kind is SourceKind.REGISTRY}
        broken = self._broken_base_text()
        grouped: dict[tuple[Ecosystem, str], list[Declaration]] = {}
        for item in self.head.declarations:
            grouped.setdefault(item.key, []).append(item)
        for key, items in sorted(grouped.items()):
            ecosystem, name = key
            if self.pr and (key in existing or (broken and name in broken)):
                continue
            if all(i.constraint for i in items):
                continue
            if key in self.local or self._policy_exempt(ecosystem, name):
                self.skipped.add(key)
                continue
            if any(i.kind is not SourceKind.REGISTRY or self._pinned_private(i) for i in items):
                self.skipped.add(key)
                continue
            declared = [i for i in items if not i.locked]
            candidate = self._candidate(ecosystem, name)
            candidate.lockfile_only = not declared
            candidate.locations.update(Location(i.path, i.line) for i in declared or items)
            candidate.guarded += [
                "declared only in test fixtures" if _is_fixture(i.path) else "" for i in items
            ]
            if ecosystem == "npm" and name.startswith("@"):
                if name.split("/")[0] in self.own_scopes:
                    candidate.reasons.add("the scope is this repository's own; it may be private")
                elif any(i.locked for i in items):
                    candidate.reasons.add("a lockfile resolved it; the package may be private")

    def _broken_base_text(self) -> str:
        """Text of base manifests that could not be parsed, so their names are not new."""
        if not self.pr or self.ctx.base is None:
            return ""
        return "\n".join(
            (self.ctx.base.read(p) or b"").decode("utf-8", "replace")
            for p in sorted(self.base.unparsed)
        )

    # -- imports -------------------------------------------------------------

    def _known_names(self, ecosystem: Ecosystem) -> set[str]:
        names = self.head.names(ecosystem)
        return names | {name for eco, name in self.local if eco == ecosystem}

    def _imported_at_base(self, pattern: re.Pattern[bytes], languages: tuple[str, ...]) -> bool:
        if not self.pr or self.ctx.base is None:
            return False
        for path in self.ctx.base_source_files():
            if self.ctx.language(path) in languages and pattern.search(
                self.ctx.base.read(path) or b""
            ):
                return True
        return False

    def _new_line(self, path: str, item: ImportIR) -> bool:
        return not self.pr or self.ctx.touches(path, item.line, item.line)

    def python_imports(self) -> None:
        first_party = first_party_modules(self.files) | self.head.modules
        first_party |= {name.replace("-", "_") for eco, name in self.local if eco == "pypi"}
        declared = self._known_names("pypi")
        unknown: dict[str, list[tuple[str, ImportIR]]] = {}
        for path in self.scoped:
            if self.ctx.language(path) != "python":
                continue
            module = self.ctx.head_module(path)
            if module is None:
                continue
            for item in module.imports:
                top = item.module.split(".")[0]
                if item.level or not top or not self._new_line(path, item):
                    continue
                if top in self.data.stdlib or top in self.data.host_modules or top in first_party:
                    continue
                if _GENERATED_MODULE.match(top) or self._provided(item, top, declared):
                    continue
                if valid_name(top, "pypi"):
                    unknown.setdefault(top, []).append((path, item))
        for top, sites in sorted(unknown.items()):
            pattern = re.compile(rb"(?m)^\s*(?:from|import)\s+" + re.escape(top.encode()) + rb"\b")
            if self._imported_at_base(pattern, ("python",)):
                continue
            name = canonicalize_name(top)
            if self._policy_exempt("pypi", name):
                continue
            candidate = self._candidate("pypi", name)
            candidate.imported_as = top
            self._sites(candidate, sites)
            candidate.providers = self._possible_providers(top)

    def _provided(self, item: ImportIR, top: str, declared: set[str]) -> bool:
        if self.env is not None and self.env.has_module(top):
            return True
        if top in self.data.namespaces:
            return True
        full = [item.module, *(f"{item.module}.{name}" for name in item.names)]
        if any(self.data.distributions_for(module) for module in full):
            return True
        return top in popular_modules().modules or canonicalize_name(top) in declared

    def _possible_providers(self, top: str) -> list[str]:
        """Dependencies whose import names nobody can tell, so they might ship ``top``.

        Names are known from the installed metadata, the curated table and the list of
        popular projects; modules any of those record are already ``_provided``.
        """
        installed = self.env.distributions if self.env else {}
        known = popular_modules().by_distribution
        declared = {
            d.name for d in self.head.declarations if d.ecosystem == "pypi" and not d.locked
        } | self.head.unverified_names

        def might(name: str) -> bool:
            if affinity(top, name):
                return True
            # Transitive entries are judged by name alone: most are never imported directly.
            if name not in declared or name in known or name in self.data.providers:
                return False
            return not installed.get(name)

        return sorted(filter(might, self.head.names("pypi") | self.head.unverified_names))

    def npm_imports(self) -> None:
        scripts = [
            p
            for p in self.files
            if self.ctx.language(p) in ("typescript", "javascript") and not self.ctx.is_excluded(p)
        ]
        scoped = set(self.scoped)
        if not scoped.intersection(scripts):
            return
        graph = build_import_graph(
            scripts,
            lambda p: self.ctx.head_module(p) if p in scoped else None,
            read=self.ctx.head.read,
        )
        declared = self._known_names("npm") | self.head.aliases
        first_party = {part.lower() for part in first_party_modules(self.files)}
        first_party |= {p.rsplit("/", 1)[-1].split(".")[0].lower() for p in scripts}
        aliased = self._alias_config()
        manifests = any(p.rsplit("/", 1)[-1] == "package.json" for p in self.files)
        for external, uses in sorted(graph.external.items()):
            name = npm_package_of(external)
            if name is None or name in declared or name in self.data.node_builtins:
                continue
            if name in self.data.node_host_modules or external.startswith(
                self.data.virtual_prefixes
            ):
                continue
            sites = [(path, item) for path, item in uses if self._new_line(path, item)]
            sites = [s for s in sites if not self._npm_available(name, s[0], s[1], declared)]
            if not sites or self._policy_exempt("npm", name):
                continue
            pattern = re.compile(rb"""["'`]""" + re.escape(name.encode()) + rb"""(?:/|["'`])""")
            if self._imported_at_base(pattern, ("typescript", "javascript")):
                continue
            candidate = self._candidate("npm", name)
            candidate.imported_as = name
            self._sites(candidate, sites)
            head_segment = name.lstrip("@").split("/")[0]
            if not manifests:
                candidate.reasons.add("the repository has no package.json")
            if aliased:
                candidate.reasons.add(f"{aliased} may define it as an alias")
            if head_segment in first_party:
                candidate.reasons.add("it matches a path in the repository")
            if name.startswith("@") and name.split("/")[0] in self.own_scopes:
                candidate.reasons.add("the scope is this repository's own; it may be private")

    def _npm_available(self, name: str, path: str, item: ImportIR, declared: set[str]) -> bool:
        if item.type_only and f"@types/{name.lstrip('@').replace('/', '__')}" in declared:
            return True
        parts = path.split("/")[:-1]
        return any(
            (self.ctx.repo.joinpath(*parts[:size], "node_modules", name)).is_dir()
            for size in range(len(parts) + 1)
        )

    def _alias_config(self) -> str:
        """A file of the repository that may rewrite bare import specifiers."""
        for path in self.files:
            filename = path.rsplit("/", 1)[-1]
            if self.ctx.is_excluded(path):
                continue
            if filename in ("import_map.json", "importmap.json", "deno.json", "deno.jsonc"):
                return path
            if filename in self.data.alias_config_files or filename == "package.json":
                text = (self.ctx.head.read(path) or b"").decode("utf-8", "replace")
                markers = self.data.alias_markers
                if filename == "package.json":
                    markers = ("moduleNameMapper", "_moduleAliases", "module-resolver")
                if any(marker in text for marker in markers):
                    return path
        return ""

    def _conditional(self, path: str, item: ImportIR) -> bool:
        """An import that only runs under a condition probes for an optional integration.

        A function body alone is not a condition: deferred imports run like any other.
        In TypeScript and JavaScript only ``import()`` and ``require`` can be nested.
        """
        source = self.ctx.head.read(path) or b""
        if self.ctx.language(path) == "python":
            if path not in self._branches:
                self._branches[path] = _conditional_import_lines(source)
            return item.line in self._branches[path]
        lines = source.splitlines()
        return 0 < item.line <= len(lines) and lines[item.line - 1][:1] in (b" ", b"\t")

    def _sites(self, candidate: _Candidate, sites: list[tuple[str, ImportIR]]) -> None:
        for path, item in sites:
            candidate.locations.add(Location(path, item.line))
            if item.optional:
                reason = "the import is guarded against failure"
            elif item.type_only:
                reason = "the import is for type checking only"
            elif self.ctx.is_test(path) or _is_fixture(path):
                reason = "only tests import it, and tests create modules at run time"
            elif _SEARCH_PATH_EDIT.search(self.ctx.head.read(path) or b""):
                reason = "the importing file changes where modules are found"
            elif self._conditional(path, item):
                reason = "the import is conditional, so the module may be optional"
            else:
                reason = ""
            candidate.guarded.append(reason)


class RegistryEngine:
    name = "registry"

    def __init__(
        self,
        transport: Transport | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        environ: Mapping[str, str] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._environ = environ
        self._sleep = sleep

    def run(self, ctx: AnalysisContext) -> EngineResult[RegistryData]:
        try:
            return self._run(ctx)
        except Exception as exc:  # engines must not raise; any bug here is INCOMPLETE
            return EngineResult(
                self.name, status=EngineStatus.CRASHED, detail=f"{type(exc).__name__}: {exc}"
            )

    def _data_directory(self, ctx: AnalysisContext, collector: _Collector) -> Path | None:
        """Where the offline data lives; None when the change under review could forge it."""
        directory = data_directory(ctx.policy.registry.cache_dir, ctx.repo)
        if directory.is_relative_to(ctx.repo):
            prefix = f"{directory.relative_to(ctx.repo).as_posix()}/"
            if any(p.startswith(prefix) for p in collector.files):
                collector.add_note(
                    "REGISTRY_CACHE_IGNORED", "the registry cache directory holds committed files"
                )
                return None
        return directory

    def _run(self, ctx: AnalysisContext) -> EngineResult[RegistryData]:
        environ = os.environ if self._environ is None else self._environ
        started = time.monotonic()
        collector = _Collector(ctx, environ)
        collector.declarations()
        collector.python_imports()
        collector.npm_imports()
        # Lookups get what parsing left of the engine's time, so that a slow registry
        # yields partial results instead of the hub giving up on the whole engine.
        spent = time.monotonic() - started
        budget = max(0.0, ctx.policy.engine(self.name).timeout_s * 0.85 - spent)
        if ctx.profile == "mcp":
            budget = min(budget, _MCP_BUDGET_S)
        now = self._clock()
        verifier = open_verifier(
            ctx.policy,
            directory=self._data_directory(ctx, collector),
            now=now,
            transport=self._transport,
            sleep=self._sleep,
            budget_s=budget,
        )
        candidates = [collector.candidates[k] for k in sorted(collector.candidates)]
        lookups = verifier.verify(
            [(c.ecosystem, c.name) for c in candidates],
            offline_first=[(c.ecosystem, c.name) for c in candidates if c.lockfile_only],
        )
        nonexistent = (Status.ABSENT, Status.REMOVED, Status.QUARANTINED)
        invented = {key for key, found in lookups.items() if found.status in nonexistent}
        records = []
        for candidate in candidates:
            lookup = lookups[candidate.ecosystem, candidate.name]
            record = PackageRecord(
                candidate.ecosystem,
                candidate.name,
                lookup,
                tuple(sorted(candidate.locations, key=lambda x: (x.path, x.line))),
                candidate.lockfile_only,
                candidate.imported_as,
                candidate.unverifiable(invented),
            )
            # npm holds the names of Node's own modules with placeholders.
            if (
                lookup.status is Status.REMOVED
                and candidate.ecosystem == "npm"
                and candidate.name in collector.data.node_builtins
            ):
                record = replace(record, unverifiable="Node provides a module of this name")
            records.append(record)
        _excuse_respelled_imports(verifier, records)
        if collector.skipped:
            collector.add_note(
                "NOT_VERIFIED_SOURCES",
                f"{len(collector.skipped)} package(s) from local, private, VCS, URL or "
                "allow-listed sources were not looked up",
            )
        notes = sorted(collector.notes, key=lambda n: (n.code, n.path or "", n.message))
        return EngineResult(self.name, data=RegistryData(records, notes, now))
