"""Engine ``registry``: which package names the change relies on, and whether they exist.

It collects names from manifests, lockfiles and imports, drops those that must not
be asked of a public registry, and verifies the rest. It reports facts; the PHR
metric turns them into findings.
"""

from __future__ import annotations

import os
import posixpath
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from caliper.engines.base import EngineResult
from caliper.ingest.context import AnalysisContext
from caliper.ingest.manifests import (
    Declaration,
    Ecosystem,
    LockCache,
    Manifests,
    OpenInclude,
    Problem,
    SourceKind,
    inline_script_manifest,
    npm_specifier_declaration,
    parse_manifests,
)
from caliper.ingest.snapshot import Snapshot
from caliper.registry.clients import Lookup, Status, Transport
from caliper.registry.coverage import RegistryNote, listed
from caliper.registry.evidence import (
    Candidate,
    Evidence,
    Explainer,
    Location,
    Strength,
    environment_indexes,
    policy_exempt,
)
from caliper.registry.imports import ImportCollector, spellings
from caliper.registry.names import InstalledEnvironment, Tracked, find_environment, import_data
from caliper.registry.typosquat import Suspect, find_suspect
from caliper.registry.verifier import Verifier, data_directory, open_verifier
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = [
    "Location",
    "PackageRecord",
    "RegistryData",
    "RegistryEngine",
    "RegistryNote",
]

_MCP_BUDGET_S = 2.0
_NONEXISTENT = (Status.ABSENT, Status.REMOVED, Status.QUARANTINED)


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
    explanation: Evidence = field(default_factory=lambda: Evidence(Strength.NONE))
    """What speaks for the name if the registry does not know it."""
    resembles: Suspect | None = None


@dataclass
class RegistryData:
    packages: list[PackageRecord] = field(default_factory=list)
    """Every name that was judged, sorted by ecosystem and name."""
    notes: list[RegistryNote] = field(default_factory=list)
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    """The time the lookups are relative to."""
    problems: list[Problem] = field(default_factory=list)
    """Parts of manifests that the change adds or edits and that could not be read."""
    open_includes: list[OpenInclude] = field(default_factory=list)
    """New includes of requirements files whose content is not known."""


def _linked_reader(snapshot: Snapshot) -> Callable[[str], bytes | None]:
    """Reads files of the tree, also through symbolic links that stay inside it."""
    links = getattr(snapshot, "links", None)
    targets = {
        path: link.target.decode("utf-8", "replace")
        for path, link in (links() if links is not None else {}).items()
        if link.mode == "120000"
    }

    def read(path: str) -> bytes | None:
        for _ in range(8):
            if path not in targets:
                return snapshot.read(path)
            path = posixpath.normpath(posixpath.join(posixpath.dirname(path), targets[path]))
            if path.startswith(("/", "..")):
                return None
        return None

    return read


class _Collector:
    """Turns manifests and imports of one context into the candidates to verify."""

    def __init__(self, ctx: AnalysisContext, environ: Mapping[str, str]) -> None:
        self.ctx = ctx
        self.pr = ctx.mode is Scope.PR_DIFF and ctx.base is not None
        self.notes: list[RegistryNote] = []
        self.candidates: list[Candidate] = []
        self.files = ctx.head.files()
        locks: LockCache = {}
        self.head = self._parse(ctx.head, locks)
        self.base = self._parse(ctx.base, locks) if self.pr and ctx.base is not None else None
        self.scoped = ctx.analysed_files(tests=ctx.policy.includes_tests("PHR"))
        self._declarations_in_source()
        links = getattr(ctx.head, "links", None)
        self.tracked = Tracked(ctx.repo, self.files, links() if links is not None else ())
        self.env: InstalledEnvironment | None = find_environment(
            ctx.policy.registry.python_env, self.tracked
        )
        settings = ctx.policy.registry
        self.explainer = Explainer(
            self.head,
            self.base,
            indexes=environment_indexes(environ),
            private_indexes={
                "pypi": settings.private_indexes.pypi,
                "npm": settings.private_indexes.npm,
            },
            paths=self.files,
        )
        self.skipped: set[str] = set()

    def _parse(self, snapshot: Snapshot, locks: LockCache) -> Manifests:
        paths = {p for p in snapshot.files() if not self.ctx.is_excluded(p)}
        links = getattr(snapshot, "links", None)
        paths |= {p for p in (links() if links is not None else ()) if not self.ctx.is_excluded(p)}
        return parse_manifests(paths, _linked_reader(snapshot), locks=locks)

    def _declarations_in_source(self) -> None:
        """Add PEP 723 inline dependencies and ``npm:`` specifiers of the files in scope."""
        before = len(self.head.declarations)
        for path in self.scoped:
            self._source_declarations(self.head, self.ctx.head, path, head=True)
        if self.base is None or self.ctx.base is None or len(self.head.declarations) == before:
            return
        # A name that any other script of the base already uses is not new either.
        for path in self.ctx.base_source_files():
            self._source_declarations(self.base, self.ctx.base, path, head=False)

    def _source_declarations(
        self, manifests: Manifests, snapshot: Snapshot, path: str, *, head: bool
    ) -> None:
        data = snapshot.read(path) or b""
        if self.ctx.language_at(path, head=head) == "python":
            found = inline_script_manifest(path, data)
            manifests.declarations += found.declarations
            manifests.problems |= found.problems
            manifests.indexes += found.indexes
            return
        if b"npm:" not in data:
            return
        module = self.ctx.head_module(path) if head else self.ctx.base_module(path)
        for item in module.imports if module else ():
            if item.module.startswith("npm:"):
                found_one = npm_specifier_declaration(item.module, path, item.line)
                manifests.declarations += [found_one] if found_one else []

    def add_note(self, code: str, message: str, path: str | None = None) -> None:
        note = RegistryNote(code, message, path)
        if note not in self.notes:
            self.notes.append(note)

    def _exempt(self, ecosystem: Ecosystem, name: str) -> bool:
        return policy_exempt(self.ctx.policy.registry, ecosystem, name)

    def collect(self) -> None:
        self._manifest_notes()
        self._declarations()
        imports = ImportCollector(
            self.ctx,
            self.scoped,
            self.explainer,
            self.env,
            self.tracked,
            exempt=self._exempt,
            note=self.add_note,
        )
        declared = {(c.ecosystem, c.name) for c in self.candidates}
        self.candidates += [c for c in imports.collect() if (c.ecosystem, c.name) not in declared]
        if self.skipped:
            self.add_note(
                "NOT_VERIFIED_SOURCES",
                f"{len(self.skipped)} package(s) were not looked up, because they come from a "
                "local path, a repository, a URL, jsr.io or a private index, or the policy exempts them: "
                f"{listed(self.skipped)}",
            )

    # -- what was not read ---------------------------------------------------

    def _is_test_data(self, path: str) -> bool:
        return self.explainer.layout.is_fixture(path, "pypi")

    def _manifest_notes(self) -> None:
        for item in self.head.notes:
            self.add_note(item.code, item.message, item.path)
        for problem in sorted(self.head.problems, key=lambda p: (p.path, p.line, p.reason)):
            if not self._is_blocking(problem):
                at = f"line {problem.line}: " if problem.line else ""
                self.add_note("MANIFEST_NOT_READ", f"{at}{problem.reason}", problem.path)
        for include in sorted(self.head.open_includes, key=lambda i: (i.path, i.line)):
            if not self._is_new_include(include):
                self.add_note(
                    "INCLUDE_NOT_FOLLOWED",
                    f"line {include.line} includes {include.reason}",
                    include.path,
                )
        for index in self.head.indexes:
            if self.pr and not index.public and self.explainer.is_new_index(index):
                message = f"the change adds a {index.ecosystem} package index on {index.host}"
                self.add_note("PACKAGE_INDEX_ADDED", message, index.path)
        self._foreign_note()

    def _foreign_note(self) -> None:
        before = self.base.foreign_names if self.base is not None else set()
        if foreign := self.head.foreign_names - before:
            self.add_note(
                "FOREIGN_PACKAGES_NOT_VERIFIED",
                f"names from conda or package.xml are not looked up: {listed(foreign)}",
            )

    def _is_blocking(self, problem: Problem) -> bool:
        """Whether the change itself makes a manifest unreadable, or edits what is."""
        if not self.pr or self._is_test_data(problem.path):
            return False
        before = {p.path for p in self.base.problems} if self.base is not None else set()
        if (self.ctx.base_path(problem.path) or problem.path) not in before:
            return True  # edited, or read only now because something new includes it
        if problem.line:
            return self.ctx.touches(problem.path, problem.line, problem.line)
        links = {link.path for link in self.ctx.links}
        return problem.path in self.ctx.changes or problem.path in links

    def _is_new_include(self, include: OpenInclude) -> bool:
        if self.base is None or self._is_test_data(include.path):
            return False
        before = {(i.path, i.reason) for i in self.base.open_includes}
        return (include.path, include.reason) not in before

    def problems(self) -> list[Problem]:
        found = [p for p in self.head.problems if self._is_blocking(p)]
        return sorted(found, key=lambda p: (p.path, p.line, p.reason))

    def new_includes(self) -> list[OpenInclude]:
        found = [i for i in self.head.open_includes if self._is_new_include(i)]
        return sorted(found, key=lambda i: (i.path, i.line, i.reason))

    # -- declarations --------------------------------------------------------

    def _existing(self) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
        """Registry names of the base: those really used, and those only in test data."""
        used, noted = set(), set()
        for item in self.base.declarations if self.base is not None else ():
            if item.kind is SourceKind.REGISTRY:
                (used if self.explainer.was_installed(item) else noted).add(item.key)
        return used, noted

    def _declarations(self) -> None:
        used, noted = self._existing()
        broken = self._broken_base_names()
        grouped: dict[tuple[Ecosystem, str], list[Declaration]] = {}
        for item in self.head.declarations:
            grouped.setdefault(item.key, []).append(item)
        for key, items in sorted(grouped.items()):
            ecosystem, name = key
            # A constraint installs nothing; an import that relies on it is judged as such.
            items = [i for i in items if not i.constraint]
            hand = [i for i in items if not i.locked]
            judged = [i for i in hand or items if not self.explainer.is_unchanged(i)]
            if not judged or key in used or name in broken:
                continue
            if key in noted and all(
                self.explainer.layout.is_fixture(i.path, ecosystem) for i in judged
            ):
                continue
            if self._exempt(ecosystem, name):
                self.skipped.add(name)
                continue
            places = [self.explainer.place(i) for i in judged]
            open_places = [p for p in places if p.best().strength is not Strength.RESOLVED]
            if not open_places:
                self.skipped.add(name)
                continue
            private = all(self.explainer.is_private(ecosystem, i.path) for i in judged)
            self.candidates.append(
                Candidate(ecosystem, name, open_places, lockfile_only=not hand, private=private)
            )

    def _broken_base_names(self) -> set[str]:
        """Words of base manifests that could not be parsed: those names are not new."""
        if self.base is None or self.ctx.base is None:
            return set()
        found: set[str] = set()
        for path in self.base.unparsed:
            text = (self.ctx.base.read(path) or b"").decode("utf-8", "replace")
            found.update(re.findall(r"@?[A-Za-z0-9][\w./-]*[A-Za-z0-9]", text))
        return found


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
        if collector.tracked.holds(directory):
            collector.add_note(
                "REGISTRY_CACHE_IGNORED", "the registry cache directory holds committed files"
            )
            return None
        return directory

    def _run(self, ctx: AnalysisContext) -> EngineResult[RegistryData]:
        environ = os.environ if self._environ is None else self._environ
        started = time.monotonic()
        collector = _Collector(ctx, environ)
        collector.collect()
        # Lookups get what parsing left of the engine's time, so that a slow registry
        # yields partial results instead of the hub giving up on the whole engine.
        limit = ctx.policy.engine(self.name).timeout_s
        budget = max(0.0, limit * 0.8 - (time.monotonic() - started))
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
        records = _verify(verifier, collector.candidates)
        records = _compare(ctx, collector, records, started + limit * 0.9)
        notes = sorted(collector.notes, key=lambda n: (n.code, n.path or "", n.message))
        data = RegistryData(records, notes, now, collector.problems(), collector.new_includes())
        return EngineResult(self.name, data=data)


def _verify(verifier: Verifier, candidates: list[Candidate]) -> list[PackageRecord]:
    candidates = sorted(candidates, key=lambda c: (c.ecosystem, c.name))
    keys = [(c.ecosystem, c.name) for c in candidates]
    lookups = verifier.verify(
        keys,
        offline_first=[k for k, c in zip(keys, candidates, strict=True) if c.lockfile_only],
        offline_only=[k for k, c in zip(keys, candidates, strict=True) if c.private],
    )
    absent = {key for key, found in lookups.items() if found.status in _NONEXISTENT}
    doubtful = [c for c in candidates if (c.ecosystem, c.name) in absent and not c.private]
    # A scope nobody owns cannot hold a private package either.
    unowned = verifier.missing_npm_scopes(
        c.scope for c in doubtful if c.scope and c.explanation().by_lock
    )
    records = []
    for candidate in candidates:
        lookup = lookups[candidate.ecosystem, candidate.name]
        explanation = candidate.explanation(
            missing=absent, trust_lock=candidate.scope not in unowned
        )
        # npm holds the names of Node's own modules with placeholders.
        if (
            lookup.status is Status.REMOVED
            and candidate.ecosystem == "npm"
            and candidate.name in import_data().node_builtins
        ):
            explanation = Evidence(Strength.KNOWN, "Node provides a module of this name")
        if candidate.imported_as and lookup.status in (Status.ABSENT, Status.UNLISTED):
            explanation = _respelled(verifier, candidate, explanation)
        places = {p.location for p in candidate.places}
        records.append(
            PackageRecord(
                candidate.ecosystem,
                candidate.name,
                lookup,
                tuple(sorted(places, key=lambda x: (x.path, x.line))),
                candidate.lockfile_only,
                candidate.imported_as,
                explanation,
            )
        )
    return records


def _respelled(verifier: Verifier, candidate: Candidate, found: Evidence) -> Evidence:
    """A module is often shipped by a distribution with a slightly different name."""
    if found.strength >= Strength.KNOWN:
        return found
    keys = [(candidate.ecosystem, n) for n in spellings(candidate.ecosystem, candidate.name)]
    answers = verifier.verify(keys, offline_only=keys if candidate.private else ())
    real = sorted(name for (_, name), a in answers.items() if a.status is Status.EXISTS)
    if real:
        return Evidence(Strength.KNOWN, f"{real[0]} exists and may provide this module")
    return found


def _compare(
    ctx: AnalysisContext, collector: _Collector, records: list[PackageRecord], deadline: float
) -> list[PackageRecord]:
    """Add the popular package each name resembles, as far as the time allows."""
    distance = int(ctx.policy.threshold("PHR-004", "max_distance"))
    top_n = int(ctx.policy.threshold("PHR-004", "top_n"))
    compared = []
    for position, record in enumerate(records):
        if time.monotonic() > deadline:
            left = len(records) - position
            collector.add_note(
                "TYPOSQUAT_NOT_CHECKED", f"{left} package(s) were not compared with popular names"
            )
            return compared + records[position:]
        # Transitive names of an existing tree are chosen upstream, not by this repository.
        if not (record.lockfile_only and not collector.pr):
            found = find_suspect(record.name, record.ecosystem, max_distance=distance, top_n=top_n)
            record = replace(record, resembles=found)
        compared.append(record)
    return compared
