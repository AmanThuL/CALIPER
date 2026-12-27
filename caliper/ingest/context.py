"""The AnalysisContext: everything engines and metrics are allowed to look at."""

from __future__ import annotations

import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from caliper.config.globs import match_any
from caliper.config.loader import (
    CONTRACT_PATHS,
    POLICY_PATHS,
    LoadedPolicy,
    load_contract,
    load_default_policy,
    load_languages,
    load_policy,
)
from caliper.config.models import ArchContract, Languages, Policy
from caliper.errors import ConfigError
from caliper.ingest.content_cache import ContentCache
from caliper.ingest.diff import FileChange, LinkChange, diff_snapshots
from caliper.ingest.gitio import GitRepo
from caliper.ingest.links import suspicious_links
from caliper.ingest.prmeta import PRMetadata
from caliper.ingest.regime import split_laundering_renames
from caliper.ingest.shebang import interpreter_of
from caliper.ingest.snapshot import WORKTREE_LABEL, GitSnapshot, Snapshot, WorktreeSnapshot
from caliper.schema.v1_1 import SCHEMA_VERSION, ConfigInfo, Coverage, Finding, Note, Scope

if TYPE_CHECKING:
    from caliper.graph.ir import ModuleIR

LatencyProfile = Literal["gate", "mcp", "scan"]

CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
_WORKFLOWS = (".github/workflows/*.yml", ".github/workflows/*.yaml", ".github/actions/**")
# A commented-out call no longer runs the gate, so comment lines do not count.
_RUNS_CALIPER = re.compile(rb"^(?![ \t]*#).*caliper", re.IGNORECASE | re.MULTILINE)

# Memory of a parsed file per byte of source, with the facts engines derive from it.
_MODULE_BYTES = 51

__all__ = [
    "CODEOWNERS_PATHS",
    "AnalysisContext",
    "FileChange",
    "LatencyProfile",
    "build_full_context",
    "build_longitudinal_context",
    "build_pr_context",
]


@dataclass(kw_only=True)
class AnalysisContext:
    """Inputs of one run.

    All methods are thread safe. Paths are repository-relative POSIX strings. Tests can
    construct a context directly from MemorySnapshot objects; the ``build_*_context``
    functions construct it from a git repository.
    """

    mode: Scope
    repo: Path
    head: Snapshot
    base: Snapshot | None = None
    """Merge base in PR_DIFF, None otherwise."""
    changes: dict[str, FileChange] = field(default_factory=dict)
    links: tuple[LinkChange, ...] = ()
    """Symbolic links and submodules the change adds, moves or points elsewhere."""
    policy: Policy = field(default_factory=load_default_policy)
    languages: Languages = field(default_factory=load_languages)
    contract: ArchContract | None = None
    pr: PRMetadata = field(default_factory=PRMetadata)
    notes: list[Note] = field(default_factory=list)
    profile: LatencyProfile = "gate"
    schema_version: str = SCHEMA_VERSION
    config: ConfigInfo = field(default_factory=ConfigInfo)
    window_days: int | None = None
    """History window of a LONGITUDINAL run."""
    cache: ContentCache = field(default_factory=ContentCache, repr=False)
    """What is known of file contents, possibly from earlier runs."""

    def __post_init__(self) -> None:
        self._lock = threading.RLock()
        self._abandoned: set[threading.Thread] = set()
        self._modules: dict[tuple[str, str], ModuleIR | None] = {}
        self._import_modules: dict[tuple[str, str], ModuleIR | None] = {}
        self._head_files: frozenset[str] | None = None
        self._base_files: frozenset[str] | None = None
        self._parse_failures: set[str] = set()
        self._too_large: set[str] = set()
        self._scripts: dict[tuple[str, str], str | None] = {}

    # -- classification ------------------------------------------------------

    def language(self, path: str) -> str | None:
        """Language key, ``other`` for source outside the matrix, None for non-source.

        A file without an extension is judged by its ``#!`` line. One that loses the line
        is still what it was: it can be run by naming the interpreter.
        """
        return self.language_at(path, head=True) or self.language_at(path, head=False)

    def language_at(self, path: str, *, head: bool) -> str | None:
        """Like :meth:`language`, looking at one side of the change only."""
        found = self.languages.detect(path)
        if found is not None or "." in path.rsplit("/", 1)[-1].lstrip("."):
            return found
        key = ("head" if head else "base", path)
        with self._lock:
            if key not in self._scripts:
                snapshot = self.head if head else self.base
                known = snapshot is not None and path in self._files(snapshot, head=head)
                name = interpreter_of(snapshot.read(path) or b"") if snapshot and known else None
                self._scripts[key] = self.languages.of_interpreter(name) if name else None
            return self._scripts[key]

    def is_excluded(self, path: str) -> bool:
        return self.policy.is_excluded(path)

    def is_supported(self, path: str) -> bool:
        """An analysable source file: active language and not excluded."""
        return not self.is_excluded(path) and self.languages.is_active(self.language(path))

    def is_test(self, path: str) -> bool:
        profile = self.languages.languages.get(self.language(path) or "")
        globs = (*(profile.test_globs if profile else ()), *self.policy.test_globs)
        return match_any(path, globs)

    # -- file sets -----------------------------------------------------------

    def _files(self, snapshot: Snapshot | None, *, head: bool) -> frozenset[str]:
        with self._lock:
            cached = self._head_files if head else self._base_files
            if cached is None:
                cached = frozenset(snapshot.files()) if snapshot is not None else frozenset()
                if head:
                    self._head_files = cached
                else:
                    self._base_files = cached
            return cached

    def scoped_files(self) -> list[str]:
        """Every head file in scope before filtering: changed files in PR_DIFF."""
        files = self._files(self.head, head=True)
        if self.mode is Scope.PR_DIFF:
            return sorted(
                p for p, c in self.changes.items() if c.status != "deleted" and p in files
            )
        return sorted(files)

    def analysed_files(self, *, tests: bool = True) -> list[str]:
        """Supported, non-excluded files in scope (changed files only in PR_DIFF)."""
        return [
            p
            for p in self.scoped_files()
            if self.is_supported(p) and (tests or not self.is_test(p))
        ]

    def all_source_files(self, *, tests: bool = True) -> list[str]:
        """Supported, non-excluded files of the whole head tree, for graph metrics."""
        return sorted(
            p
            for p in self._files(self.head, head=True)
            if self.is_supported(p) and (tests or not self.is_test(p))
        )

    def base_source_files(self, *, tests: bool = True) -> list[str]:
        """Supported, non-excluded files of the base tree (empty without a base)."""
        return sorted(
            p
            for p in self._files(self.base, head=False)
            if self.is_supported(p) and (tests or not self.is_test(p))
        )

    # -- changes -------------------------------------------------------------

    def changed_lines(self, path: str) -> frozenset[int]:
        """Head line numbers added by the change."""
        change = self.changes.get(path)
        return change.added_lines if change else frozenset()

    def touches(self, path: str, start_line: int, end_line: int) -> bool:
        """Whether a head line range is new or modified. Always True outside PR_DIFF.

        Deletion-only edits add no head lines; compare with ``base_module`` to see them.
        """
        if self.mode is not Scope.PR_DIFF:
            return True
        return any(start_line <= n <= end_line for n in self.changed_lines(path))

    def base_path(self, path: str) -> str | None:
        """Base path of a head file: its old name if renamed, None if it was added."""
        change = self.changes.get(path)
        if change is None:
            return path if path in self._files(self.base, head=False) else None
        if change.status == "added":
            return None
        return change.old_path or change.path

    @property
    def governance_changes(self) -> list[str]:
        """Files deciding whether and how this gate runs that the change adds, edits,
        moves or deletes: policy, contract, CODEOWNERS, workflows and local actions that call
        Caliper, and the ``governed_paths`` of the policy."""
        named = {*POLICY_PATHS, *CONTRACT_PATHS, *CODEOWNERS_PATHS}
        touched = {p for c in self.changes.values() for p in (c.path, c.old_path) if p}
        return sorted(
            p
            for p in touched
            if p in named or match_any(p, self.policy.governed_paths) or self._runs_caliper(p)
        )

    def _runs_caliper(self, path: str) -> bool:
        """Whether a workflow or local action calls Caliper at base or at head."""
        if not match_any(path, _WORKFLOWS):
            return False
        versions = (s.read(path) for s in (self.base, self.head) if s is not None)
        return any(_RUNS_CALIPER.search(data) for data in versions if data)

    def excluded_changes(self) -> list[str]:
        """Changed files at head that no engine looks at because they are excluded."""
        if self.mode is not Scope.PR_DIFF:
            return []
        return [p for p in self.scoped_files() if self.is_excluded(p)]

    def unannounced_exclusions(self) -> list[str]:
        """Changed source files that only Caliper's built-in list excludes.

        A repository that lists the path in ``extend_exclude``, or replaces ``exclude``,
        has decided this itself on the base branch.
        """
        return [
            p
            for p in self.excluded_changes()
            if self.language(p) is not None and not self.is_deliberately_excluded(p)
        ]

    def is_deliberately_excluded(self, path: str) -> bool:
        """Whether the repository's own policy, not just the built-in list, excludes it."""
        if self.policy.exclude != load_default_policy().exclude:
            return self.is_excluded(path)
        return match_any(path, self.policy.extend_exclude)

    # -- parsing -------------------------------------------------------------

    def abandon(self, thread: threading.Thread) -> None:
        """Make the next look of ``thread`` at a module fail: nobody waits for it any more."""
        self._abandoned.add(thread)

    def _module(self, snapshot: Snapshot, path: str, *, head: bool) -> ModuleIR | None:
        if threading.current_thread() in self._abandoned:
            raise TimeoutError("the engine ran out of time")
        key = ("head" if head else "base", path)
        with self._lock:
            if key not in self._modules:
                self._modules[key] = self._parse(snapshot, path, head=head)
            return self._modules[key]

    def _parse(self, snapshot: Snapshot, path: str, *, head: bool) -> ModuleIR | None:
        language = self.language(path)
        if language not in ("python", "typescript", "javascript"):
            return None
        if not self.languages.is_active(language) or path not in self._files(snapshot, head=head):
            return None
        data = snapshot.read(path)
        if data is None:
            return None
        if len(data) > self.policy.limits.max_file_bytes:
            if head:
                self._too_large.add(path)
            self.add_note("FILE_TOO_LARGE", "source file exceeds limits.max_file_bytes", path=path)
            return None
        from caliper.graph import parse_module

        try:
            return self.cache.get(
                ("module", path, language, data),
                len(data) * _MODULE_BYTES,
                lambda: parse_module(path, data, language),
            )
        except Exception as exc:
            # Recorded, never silent: parse_failures must make the run INCOMPLETE.
            self._parse_failures.add(path)
            self.add_note("PARSE_FAILED", f"{type(exc).__name__}: {exc}", path=path)
            return None

    def _imports_only(self, snapshot: Snapshot, path: str, *, head: bool) -> ModuleIR | None:
        if threading.current_thread() in self._abandoned:
            raise TimeoutError("the engine ran out of time")
        key = ("head" if head else "base", path)
        with self._lock:
            if key in self._modules:
                return self._modules[key]
            if key not in self._import_modules:
                self._import_modules[key] = self._parse_imports(snapshot, path, head=head)
            return self._import_modules[key]

    def _parse_imports(self, snapshot: Snapshot, path: str, *, head: bool) -> ModuleIR | None:
        language = self.language(path)
        if language not in ("python", "typescript", "javascript"):
            return None
        if not self.languages.is_active(language) or path not in self._files(snapshot, head=head):
            return None
        data = snapshot.read(path)
        if data is None:
            return None
        if len(data) > self.policy.limits.max_file_bytes:
            if head:
                self._too_large.add(path)
            self.add_note("FILE_TOO_LARGE", "source file exceeds limits.max_file_bytes", path=path)
            return None
        from caliper.graph import parse_imports

        try:
            return self.cache.get(
                ("imports", path, language, data),
                len(data) * _MODULE_BYTES,
                lambda: parse_imports(path, data, language),
            )
        except Exception as exc:
            self._parse_failures.add(path)
            self.add_note("PARSE_FAILED", f"{type(exc).__name__}: {exc}", path=path)
            return None

    def head_imports(self, path: str) -> ModuleIR | None:
        """Lightweight head parse containing imports and syntax tree only."""
        return self._imports_only(self.head, path, head=True)

    def base_imports(self, path: str) -> ModuleIR | None:
        """Lightweight base parse containing imports and syntax tree only."""
        if self.base is None:
            return None
        return self._imports_only(self.base, path, head=False)

    def head_module(self, path: str) -> ModuleIR | None:
        """Parsed head file, memoised. None if absent, unsupported, too large or failed."""
        return self._module(self.head, path, head=True)

    def base_module(self, path: str) -> ModuleIR | None:
        """Parsed base file; ``path`` is the path at base (see :meth:`base_path`)."""
        if self.base is None:
            return None
        return self._module(self.base, path, head=False)

    @property
    def parse_failures(self) -> frozenset[str]:
        """Files the parser crashed on. The pipeline must report them as INCOMPLETE."""
        with self._lock:
            return frozenset(self._parse_failures)

    # -- aggregates ----------------------------------------------------------

    def sloc(self, *, tests: bool = True) -> int:
        """SLOC of the analysed files (R5)."""
        modules = (self.head_module(p) for p in self.analysed_files(tests=tests))
        return sum(m.sloc for m in modules if m is not None)

    def coverage(self) -> Coverage:
        scoped = self.scoped_files()
        excluded = 0
        analysed: Counter[str] = Counter()
        unsupported: Counter[str] = Counter()
        for path in scoped:
            language = self.language(path)
            if self.is_excluded(path):
                excluded += 1
            elif language is None:
                continue
            elif self.languages.is_active(language):
                analysed[language] += 1
            else:
                unsupported[language] += 1
        sloc = self.sloc()
        with self._lock:
            skipped = sorted(self._too_large | self._parse_failures)
        return Coverage(
            total_files=len(scoped),
            analysed_files=sum(analysed.values()),
            excluded_files=excluded,
            unsupported_files=sum(unsupported.values()),
            skipped_files=skipped,
            links=self._link_count(),
            sloc=sloc,
            languages=dict(analysed),
            unsupported_languages=dict(unsupported),
        )

    def _link_count(self) -> int:
        if self.mode is Scope.PR_DIFF:
            return len(self.links)
        listed = getattr(self.head, "links", None)
        return len(listed()) if listed is not None else 0

    # -- reporting helpers ---------------------------------------------------

    def add_note(
        self, code: str, message: str, *, metric: str = "", path: str | None = None
    ) -> None:
        """Record a note once."""
        note = Note(code=code, message=message, metric=metric, path=path)
        with self._lock:
            if note not in self.notes:
                self.notes.append(note)

    def finding(self, rule_id: str, message: str, **fields: Any) -> Finding:
        """Shorthand for :meth:`Policy.finding`."""
        return self.policy.finding(rule_id, message, **fields)

    def close(self) -> None:
        """Release temporary checkouts."""
        for snapshot in (self.head, self.base):
            if close := getattr(snapshot, "close", None):
                close()


def _head_snapshot(git: GitRepo, ref: str | None) -> GitSnapshot | WorktreeSnapshot:
    return WorktreeSnapshot(git) if ref is None else GitSnapshot(git, ref)


def _config_source(snapshot: Snapshot) -> str:
    return "worktree" if snapshot.label == WORKTREE_LABEL else "head"


def _load_config(
    policy_snapshot: Snapshot,
    contract_snapshot: Snapshot,
    source: str,
    contract_source: str,
    policy_path: Path | None,
    contract_path: Path | None,
) -> tuple[Policy, ArchContract | None, ConfigInfo]:
    loaded = load_policy(policy_snapshot, path=policy_path)
    contract = load_contract(contract_snapshot, path=contract_path)
    info = ConfigInfo(
        policy_source="file" if policy_path else source if loaded.path else "defaults",
        policy_path=loaded.path,
        policy_digest=loaded.digest,
        contract_source=None if contract is None else "file" if contract_path else contract_source,
        contract_path=contract.path if contract else None,
        contract_digest=contract.digest if contract else None,
    )
    return loaded.policy, contract.contract if contract else None, info


def _check_head_config(ctx: AnalysisContext, changed: list[str]) -> None:
    """A PR may not break the configuration that will govern the base after merging."""
    for paths, load in ((POLICY_PATHS, load_policy), (CONTRACT_PATHS, load_contract)):
        touched = [p for p in paths if p in changed]
        if not touched:
            continue
        try:
            loaded = load(ctx.head)
            if isinstance(loaded, LoadedPolicy):
                load_languages(loaded.policy)
        except ConfigError as exc:
            ctx.add_note("INVALID_HEAD_CONFIG", str(exc), path=touched[0])


def _scope_notes(ctx: AnalysisContext) -> None:
    for path in ctx.excluded_changes():
        kind = "file" if ctx.language(path) is None else "source file"
        ctx.add_note("EXCLUDED_CHANGE", f"changed {kind} is excluded from analysis", path=path)
    for path in ctx.scoped_files() if ctx.mode is Scope.PR_DIFF else ():
        # Under another suffix it may as well be a template, which no parser could read.
        name = None if ctx.language(path) else interpreter_of(ctx.head.read(path) or b"")
        if name and ctx.languages.of_interpreter(name) and not ctx.is_excluded(path):
            message = f"script for {name} was not analysed, because of its file extension"
            ctx.add_note("SCRIPT_NOT_ANALYSED", message, path=path)
    suspicious = {link.path for link in suspicious_links(ctx)}
    for link in ctx.links:
        if link.path not in suspicious:
            what = "submodule" if link.is_submodule else "symbolic link"
            ctx.add_note("LINK_NOT_FOLLOWED", f"{what} to {link.target}", path=link.path)
    unsupported: Counter[str] = Counter()
    for path in ctx.scoped_files():
        if ctx.is_excluded(path):
            continue
        language = ctx.language(path)
        if language is not None and not ctx.languages.is_active(language):
            unsupported[language] += 1
    for language, count in sorted(unsupported.items()):
        ctx.add_note("UNSUPPORTED_LANGUAGE", f"{count} {language} file(s) were not analysed")


def build_pr_context(
    repo: Path | str,
    base: str = "HEAD",
    head: str | None = None,
    *,
    pr: PRMetadata | None = None,
    profile: LatencyProfile = "gate",
    policy_path: Path | None = None,
    contract_path: Path | None = None,
    cache: ContentCache | None = None,
) -> AnalysisContext:
    """PR_DIFF context from the merge base of ``base`` and ``head`` to ``head``.

    ``head=None`` analyses the worktree: staged, unstaged and untracked-unignored
    files. Policy and contract are read from ``base`` (R10). A ``cache`` that several runs
    share spares them reading and parsing the same contents again.
    """
    cache = ContentCache() if cache is None else cache
    cache.start_run()
    git = GitRepo(repo, cache)
    head_snapshot = _head_snapshot(git, head)
    base_tip = git.resolve_commit(base)
    head_commit = "HEAD" if head is None else head_snapshot.label
    base_snapshot = GitSnapshot(git, git.merge_base(base_tip, head_commit))
    diff = diff_snapshots(git, base_snapshot, head_snapshot)

    base_config = GitSnapshot(git, base_tip)
    contract_snapshot: Snapshot = base_config
    contract_source = "base"
    base_has_contract = any(p in base_config.entries() for p in CONTRACT_PATHS)
    if not base_has_contract:
        contract_snapshot, contract_source = head_snapshot, _config_source(head_snapshot)
    policy, contract, info = _load_config(
        base_config, contract_snapshot, "base", contract_source, policy_path, contract_path
    )
    ctx = AnalysisContext(
        mode=Scope.PR_DIFF,
        repo=git.root,
        head=head_snapshot,
        base=base_snapshot,
        changes=diff.changes,
        links=diff.links,
        policy=policy,
        languages=load_languages(policy),
        contract=contract,
        pr=pr or PRMetadata(),
        profile=profile,
        config=info,
        cache=cache,
    )
    ctx.changes = split_laundering_renames(ctx)
    for path in diff.stale:
        ctx.add_note(
            "STAGED_CONTENT_NOT_ANALYSED",
            "the staged version differs from the working copy, and only the latter was analysed",
            path=path,
        )
    if contract is not None and not base_has_contract and contract_path is None:
        ctx.add_note(
            "CONTRACT_FROM_HEAD", "no architecture contract at base; using the one at head"
        )
    changed = ctx.governance_changes
    if policy_path is None and info.policy_path is None and set(changed) & set(POLICY_PATHS):
        ctx.add_note("HEAD_POLICY_IGNORED", "no policy at base; built-in defaults are in force")
    _check_head_config(ctx, changed)
    _scope_notes(ctx)
    return ctx


def _tree_context(
    mode: Scope,
    repo: Path | str,
    ref: str | None,
    pr: PRMetadata | None,
    profile: LatencyProfile,
    policy_path: Path | None,
    contract_path: Path | None,
    cache: ContentCache | None = None,
) -> AnalysisContext:
    cache = ContentCache() if cache is None else cache
    git = GitRepo(repo, cache)
    head = _head_snapshot(git, ref)
    source = _config_source(head)
    policy, contract, info = _load_config(head, head, source, source, policy_path, contract_path)
    ctx = AnalysisContext(
        mode=mode,
        repo=git.root,
        head=head,
        policy=policy,
        languages=load_languages(policy),
        contract=contract,
        pr=pr or PRMetadata(),
        profile=profile,
        config=info,
        cache=cache,
    )
    _scope_notes(ctx)
    return ctx


def build_full_context(
    repo: Path | str,
    ref: str | None = None,
    *,
    pr: PRMetadata | None = None,
    profile: LatencyProfile = "scan",
    policy_path: Path | None = None,
    contract_path: Path | None = None,
    cache: ContentCache | None = None,
) -> AnalysisContext:
    """FULL_REPO context of ``ref`` (default: the worktree)."""
    return _tree_context(Scope.FULL_REPO, repo, ref, pr, profile, policy_path, contract_path, cache)


def build_longitudinal_context(
    repo: Path | str,
    ref: str | None = None,
    *,
    window_days: int | None = None,
    profile: LatencyProfile = "scan",
    policy_path: Path | None = None,
    contract_path: Path | None = None,
) -> AnalysisContext:
    """LONGITUDINAL context; history is read from ``repo`` by the history engine."""
    if window_days is not None and window_days <= 0:
        raise ConfigError("window must be a positive number of days")
    ctx = _tree_context(Scope.LONGITUDINAL, repo, ref, None, profile, policy_path, contract_path)
    ctx.window_days = window_days or ctx.policy.metrics.chr.window_days
    return ctx
