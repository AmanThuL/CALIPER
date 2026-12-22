"""The AnalysisContext: everything engines and metrics are allowed to look at."""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from caliper.config.globs import match_any
from caliper.config.loader import (
    CONTRACT_PATHS,
    POLICY_PATHS,
    load_contract,
    load_default_policy,
    load_languages,
    load_policy,
    parse_contract,
    parse_policy,
)
from caliper.config.models import ArchContract, Languages, Policy
from caliper.errors import ConfigError
from caliper.ingest.diff import FileChange, diff_snapshots
from caliper.ingest.gitio import GitRepo
from caliper.ingest.prmeta import PRMetadata
from caliper.ingest.snapshot import WORKTREE_LABEL, GitSnapshot, Snapshot, WorktreeSnapshot
from caliper.schema.v1_1 import SCHEMA_VERSION, ConfigInfo, Coverage, Finding, Note, Scope

if TYPE_CHECKING:
    from caliper.graph.ir import ModuleIR

LatencyProfile = Literal["gate", "mcp", "scan"]

__all__ = [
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

    def __post_init__(self) -> None:
        self._lock = threading.RLock()
        self._modules: dict[tuple[str, str], ModuleIR | None] = {}
        self._head_files: frozenset[str] | None = None
        self._base_files: frozenset[str] | None = None
        self._parse_failures: set[str] = set()
        self._too_large: set[str] = set()

    # -- classification ------------------------------------------------------

    def language(self, path: str) -> str | None:
        """Language key, ``other`` for source outside the matrix, None for non-source."""
        return self.languages.detect(path)

    def is_excluded(self, path: str) -> bool:
        return self.policy.is_excluded(path)

    def is_supported(self, path: str) -> bool:
        """An analysable source file: active language and not excluded."""
        return self.languages.is_active(self.language(path)) and not self.is_excluded(path)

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
        """Caliper policy or contract files the change adds, edits, moves or deletes."""
        governed = {*POLICY_PATHS, *CONTRACT_PATHS}
        touched = {p for c in self.changes.values() for p in (c.path, c.old_path) if p}
        return sorted(touched & governed)

    # -- parsing -------------------------------------------------------------

    def _module(self, snapshot: Snapshot, path: str, *, head: bool) -> ModuleIR | None:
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
            return parse_module(path, data, language)
        except Exception as exc:
            # Recorded, never silent: parse_failures must make the run INCOMPLETE.
            self._parse_failures.add(path)
            self.add_note("PARSE_FAILED", f"{type(exc).__name__}: {exc}", path=path)
            return None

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
            sloc=sloc,
            languages=dict(analysed),
            unsupported_languages=dict(unsupported),
        )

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
    for path in changed:
        data = ctx.head.read(path)
        if data is None:
            continue
        try:
            if path in POLICY_PATHS:
                load_languages(parse_policy(data, path))
            else:
                parse_contract(data, path)
        except ConfigError as exc:
            ctx.add_note("INVALID_HEAD_CONFIG", str(exc), path=path)


def _scope_notes(ctx: AnalysisContext) -> None:
    unsupported: Counter[str] = Counter()
    for path in ctx.scoped_files():
        language = ctx.language(path)
        if ctx.is_excluded(path):
            if ctx.mode is Scope.PR_DIFF and language is not None:
                ctx.add_note("EXCLUDED_CHANGE", "changed source file is excluded", path=path)
        elif language is not None and not ctx.languages.is_active(language):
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
) -> AnalysisContext:
    """PR_DIFF context from the merge base of ``base`` and ``head`` to ``head``.

    ``head=None`` analyses the worktree: staged, unstaged and untracked-unignored
    files. Policy and contract are read from ``base`` (R10).
    """
    git = GitRepo(repo)
    head_snapshot = _head_snapshot(git, head)
    base_tip = git.resolve_commit(base)
    head_commit = "HEAD" if head is None else head_snapshot.label
    base_snapshot = GitSnapshot(git, git.merge_base(base_tip, head_commit))
    changes = diff_snapshots(git, base_snapshot, head_snapshot)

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
        changes=changes,
        policy=policy,
        languages=load_languages(policy),
        contract=contract,
        pr=pr or PRMetadata(),
        profile=profile,
        config=info,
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
) -> AnalysisContext:
    git = GitRepo(repo)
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
) -> AnalysisContext:
    """FULL_REPO context of ``ref`` (default: the worktree)."""
    return _tree_context(Scope.FULL_REPO, repo, ref, pr, profile, policy_path, contract_path)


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
