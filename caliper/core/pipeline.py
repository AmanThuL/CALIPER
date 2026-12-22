"""Runs stages 2 to 4: engines, metrics, verdict and profile, into one Report.

Nothing here may turn a failure into silence: every engine, metric or parse failure ends
up as an incomplete cause.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib import import_module
from typing import Any

from caliper.core.metrics import METRIC_PILLARS, Metric, get_metric
from caliper.core.profile import build_profile
from caliper.core.redact import redact_report, repository_name
from caliper.core.verdict import decide
from caliper.engines.base import Engine, EngineResult
from caliper.engines.hub import EngineHub
from caliper.errors import UsageError
from caliper.ingest.context import AnalysisContext
from caliper.ingest.gitio import GitRepo
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    Criticality,
    EngineInfo,
    EngineStatus,
    Finding,
    IncompleteCause,
    MetricResult,
    MetricStatus,
    Note,
    Report,
    Scope,
)

__all__ = [
    "ENGINE_NAMES",
    "EngineFactory",
    "analyze",
    "analyze_scan",
    "default_base",
    "default_head",
    "engine_factory",
    "is_commit",
    "shared_engine_factories",
]

EngineFactory = Callable[[], Engine[Any]]

ENGINE_NAMES: tuple[str, ...] = (
    "biome",
    "clones",
    "codeql",
    "history",
    "import_graph",
    "integrity",
    "pmd",
    "pyright",
    "reachability",
    "registry",
    "ruff",
    "secrets",
    "semgrep",
    "tsc",
    "vulture",
)

# Metrics whose failure fails closed: they guard the BLOCK rules.
_SECURITY_METRICS = frozenset({"PHR", "SVD", "TIR"})
# These also raise ARCH-001 when the contract declares a blocking rule.
_CONTRACT_METRICS = frozenset({"AEI", "MCD"})
_MAX_LISTED = 5
_DEFAULT_BRANCHES = ("origin/main", "origin/master", "main", "master")
_MAX_DETAIL = 2000


def _load_engine(name: str) -> Engine[Any]:
    module = import_module(f"caliper.engines.{name}")
    for value in vars(module).values():
        if (
            isinstance(value, type)
            and value.__module__ == module.__name__
            and getattr(value, "name", None) == name
            and callable(getattr(value, "run", None))
        ):
            return value()
    raise ImportError(f"{module.__name__} defines no engine named {name!r}")


def engine_factory(name: str) -> EngineFactory:
    """Lazy factory of a shipped engine; importing happens on first use."""
    return lambda: _load_engine(name)


def shared_engine_factories() -> dict[str, EngineFactory]:
    """Factories that keep one instance per engine, so a long-running process reuses
    whatever the engine caches."""
    return {name: cache(engine_factory(name)) for name in ENGINE_NAMES}


class _LazyEngine:
    """Builds the real engine when the hub runs it, so an import failure is reported."""

    def __init__(self, name: str, factory: EngineFactory) -> None:
        self.name = name
        self._factory = factory

    def run(self, ctx: AnalysisContext) -> EngineResult[Any]:
        try:
            engine = self._factory()
        except ImportError as exc:
            return EngineResult(self.name, status=EngineStatus.MISSING, detail=str(exc))
        return engine.run(ctx)


@dataclass
class _Outcome:
    """What one context produced, before the verdict."""

    metrics: dict[str, MetricResult] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    causes: list[IncompleteCause] = field(default_factory=list)
    engines: list[EngineInfo] = field(default_factory=list)


def _criticality(ctx: AnalysisContext, abbr: str) -> Criticality:
    if abbr in _SECURITY_METRICS:
        return Criticality.SECURITY
    contract = ctx.contract
    if abbr in _CONTRACT_METRICS and contract is not None:
        rules = (*contract.layers, *contract.forbidden, *contract.cycles.forbidden)
        if any(rule.severity == "block" for rule in rules):
            return Criticality.SECURITY
    return Criticality.ADVISORY


def _listed(paths: Iterable[str]) -> str:
    ordered = sorted(paths)
    more = len(ordered) - _MAX_LISTED
    return ", ".join(ordered[:_MAX_LISTED]) + (f" (+{more} more)" if more > 0 else "")


def _metric_failure(ctx: AnalysisContext, abbr: str, detail: str) -> MetricResult:
    cause = IncompleteCause(
        engine=f"metric:{abbr}",
        code="ENGINE_FAILURE",
        criticality=_criticality(ctx, abbr),
        detail=detail[:_MAX_DETAIL],
    )
    return MetricResult(
        abbr=abbr,
        pillar=METRIC_PILLARS[abbr],
        scope=ctx.mode,
        status=MetricStatus.INCOMPLETE,
        incomplete=[cause],
    )


def _resolve(metrics: Sequence[Metric | str] | None) -> dict[str, Metric | Exception]:
    """Selected metrics by abbreviation; a metric that cannot be loaded stays visible."""
    resolved: dict[str, Metric | Exception] = {}
    for item in METRIC_ABBRS if metrics is None else metrics:
        if not isinstance(item, str):
            resolved[item.abbr] = item
            continue
        if item not in METRIC_ABBRS:
            raise ValueError(f"unknown metric: {item}")
        try:
            resolved[item] = get_metric(item)
        except Exception as exc:
            resolved[item] = exc
    return resolved


def _compute(ctx: AnalysisContext, hub: EngineHub, abbr: str, metric: Metric) -> MetricResult:
    try:
        result = metric.compute(ctx, hub)
        if not isinstance(result, MetricResult) or result.abbr != abbr:
            raise TypeError(f"metric returned {type(result).__name__} instead of a {abbr} result")
    except Exception as exc:
        return _metric_failure(ctx, abbr, f"{type(exc).__name__}: {exc}")
    # A failed engine is already accounted for by the hub (or is optional by policy).
    unexplained = result.status is MetricStatus.INCOMPLETE and not result.incomplete
    if unexplained and not any(hub.run(name).status.is_failure for name in metric.engines):
        return _metric_failure(ctx, abbr, "metric reported an incomplete analysis")
    return result


def _run(
    ctx: AnalysisContext,
    selected: Mapping[str, Metric | Exception],
    factories: Mapping[str, EngineFactory] | None,
    abbrs: Iterable[str],
) -> _Outcome:
    outcome = _Outcome()
    runnable: dict[str, Metric] = {}
    for abbr in abbrs:
        metric = selected.get(abbr)
        pillar = METRIC_PILLARS[abbr]
        if metric is None:
            outcome.metrics[abbr] = MetricResult.not_run(abbr, pillar, ctx.mode, "not selected")
        elif isinstance(metric, Exception):
            detail = f"metric cannot be loaded: {type(metric).__name__}: {metric}"
            outcome.metrics[abbr] = _metric_failure(ctx, abbr, detail)
        elif ctx.mode not in metric.scopes:
            reason = f"does not run in {ctx.mode.value}"
            outcome.metrics[abbr] = MetricResult.not_run(abbr, pillar, ctx.mode, reason)
        else:
            runnable[abbr] = metric

    needed = {name for metric in runnable.values() for name in metric.engines}
    known = {*needed, *ENGINE_NAMES} if factories is None else set(factories)
    hub = EngineHub(
        ctx,
        (
            _LazyEngine(n, factories[n] if factories is not None else engine_factory(n))
            for n in sorted(known)
        ),
    )
    hub.run_many(needed)
    for abbr, metric in runnable.items():
        outcome.metrics[abbr] = _compute(ctx, hub, abbr, metric)

    for result in outcome.metrics.values():
        outcome.findings.extend(result.findings)
        outcome.causes.extend(result.incomplete)
    outcome.causes.extend(hub.incomplete_causes())
    outcome.engines = hub.infos()
    return outcome


def _file_problem(ctx: AnalysisContext, path: str, *, head: bool) -> str | None:
    """Why a source file could not be fully analysed, None when it could."""
    module = ctx.head_module(path) if head else ctx.base_module(path)
    if module is not None:
        return "has a syntax error" if module.has_syntax_error else None
    snapshot = ctx.head if head else ctx.base
    data = snapshot.read(path) if snapshot is not None else None
    if data is not None and len(data) > ctx.policy.limits.max_file_bytes:
        return "is larger than limits.max_file_bytes"
    return None


def _unanalysable(ctx: AnalysisContext) -> list[IncompleteCause]:
    """Files whose content escaped analysis.

    A change that introduces such a file fails closed. A file that was already like that
    at base, or a whole-tree scan, is advisory: the change did not cause it.
    """
    groups: dict[Criticality, dict[str, str]] = {}
    for path in ctx.analysed_files():
        problem = _file_problem(ctx, path, head=True)
        if problem is None:
            continue
        introduced = False
        if ctx.mode is Scope.PR_DIFF:
            before = ctx.base_path(path)
            introduced = before is None or _file_problem(ctx, before, head=False) is None
        criticality = Criticality.SECURITY if introduced else Criticality.ADVISORY
        groups.setdefault(criticality, {})[path] = problem
        ctx.add_note("UNANALYSABLE_FILE", f"file {problem}", path=path)

    crashed = ctx.parse_failures
    for path in crashed:
        groups.setdefault(Criticality.SECURITY, {})[path] = "crashed the parser"

    causes = []
    for criticality, files in groups.items():
        detail = "; ".join(
            f"{problem}: {_listed(p for p, q in files.items() if q == problem)}"
            for problem in sorted(set(files.values()))
        )
        causes.append(
            IncompleteCause(
                engine="parser",
                code="ENGINE_FAILURE",
                criticality=criticality,
                detail=detail[:_MAX_DETAIL],
            )
        )
    return causes


def _governance(ctx: AnalysisContext, extra: Iterable[str]) -> list[Finding]:
    return [
        ctx.finding(
            "CFG-001",
            f"change edits the Caliper policy or architecture contract: {path}",
            path=path,
            evidence={"file": path},
            remediation=(
                "A code owner of the gate must approve this. The base version of the file "
                "stays in force for this change."
            ),
        )
        for path in sorted({*ctx.governance_changes, *(p for p in extra if p in ctx.changes)})
    ]


def _unique[M: (Finding, IncompleteCause, Note)](items: Iterable[M]) -> list[M]:
    return list({item.model_dump_json(): item for item in items}.values())


def _assemble(
    ctx: AnalysisContext,
    outcome: _Outcome,
    *,
    shadow: bool,
    approved: bool,
    selection_note: bool,
    governed: Sequence[str] = (),
) -> Report:
    findings = _unique([*_governance(ctx, governed), *outcome.findings])
    causes = _unique([*outcome.causes, *_unanalysable(ctx)])
    decision = decide(findings, causes, ctx.policy, shadow=shadow, approved=approved)
    coverage = ctx.coverage()
    if selection_note:
        ran = [a for a, m in outcome.metrics.items() if m.status is not MetricStatus.NOT_RUN]
        ctx.add_note(
            "METRICS_RESTRICTED", f"the verdict covers only these metrics: {', '.join(ran)}"
        )
    report = Report(
        mode=ctx.mode,
        repo=repository_name(ctx.repo),
        base=ctx.base.label if ctx.base is not None else None,
        head=ctx.head.label,
        verdict=decision.verdict,
        enforcement=decision.enforcement,
        triggers=decision.triggers,
        incomplete=causes,
        metrics=outcome.metrics,
        profile=build_profile(outcome.metrics, ctx.policy.advisory_weights),
        engines=outcome.engines,
        findings=findings,
        notes=_unique(ctx.notes),
        coverage=coverage,
        config=ctx.config,
    )
    return redact_report(report, ctx.repo)


def is_commit(git: GitRepo, ref: str) -> bool:
    if ref.startswith("-"):
        return False
    result = git.run("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
    return result.returncode == 0


def default_base(git: GitRepo) -> str:
    """The branch a pull request from here would target.

    ``$GITHUB_BASE_REF``, then the remote's HEAD, then ``main``/``master``. The diff
    starts at the merge base of that branch and the head.
    """
    candidates: list[str] = []
    if target := os.environ.get("GITHUB_BASE_REF"):
        candidates += [f"origin/{target}", target]
    head = git.run("symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD", check=False)
    if head.returncode == 0:
        candidates.append(head.stdout.decode("utf-8", "replace").strip())
    candidates += _DEFAULT_BRANCHES
    for candidate in candidates:
        if is_commit(git, candidate):
            return candidate
    raise UsageError("cannot detect the default branch; pass --base")


def default_head(git: GitRepo) -> str | None:
    """None (the worktree) when there are uncommitted changes, else ``HEAD``."""
    status = git.output("status", "--porcelain", "-z", "--untracked-files=normal")
    return None if status else "HEAD"


def analyze(
    ctx: AnalysisContext,
    metrics: Sequence[Metric | str] | None = None,
    *,
    engines: Mapping[str, EngineFactory] | None = None,
    shadow: bool = False,
    approved: bool = False,
    governed: Sequence[str] = (),
) -> Report:
    """Analyse one context and close it.

    ``metrics`` restricts the run (the others are reported as not_run); ``engines``
    replaces the shipped engine factories. ``governed`` names configuration files, on top
    of the standard ones, whose modification raises CFG-001.
    """
    try:
        outcome = _run(ctx, _resolve(metrics), engines, METRIC_ABBRS)
        return _assemble(
            ctx,
            outcome,
            shadow=shadow,
            approved=approved,
            selection_note=metrics is not None,
            governed=governed,
        )
    finally:
        ctx.close()


def analyze_scan(
    full: AnalysisContext,
    history: AnalysisContext,
    metrics: Sequence[Metric | str] | None = None,
    *,
    engines: Mapping[str, EngineFactory] | None = None,
    shadow: bool = False,
) -> Report:
    """One report for a whole-tree scan plus the longitudinal metrics (``scan --window``).

    ``full`` supplies everything except the metrics that only run on history, which are
    computed from ``history``. There is a single verdict over both. Closes both contexts.
    """
    try:
        selected = _resolve(metrics)
        longitudinal = [
            abbr
            for abbr, metric in selected.items()
            if not isinstance(metric, Exception)
            and history.mode in metric.scopes
            and full.mode not in metric.scopes
        ]
        outcome = _run(full, selected, engines, [a for a in METRIC_ABBRS if a not in longitudinal])
        past = _run(history, selected, engines, longitudinal)
        outcome.metrics.update(past.metrics)
        outcome.metrics = {a: outcome.metrics[a] for a in METRIC_ABBRS}
        outcome.findings += past.findings
        outcome.causes += past.causes
        names = {e.name for e in outcome.engines}
        outcome.engines += [e for e in past.engines if e.name not in names]
        for note in history.notes:
            full.add_note(note.code, note.message, metric=note.metric, path=note.path)
        return _assemble(
            full, outcome, shadow=shadow, approved=False, selection_note=metrics is not None
        )
    finally:
        full.close()
        history.close()
