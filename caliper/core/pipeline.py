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
from typing import TYPE_CHECKING, Any

from caliper.config.loader import CONTRACT_PATHS, POLICY_PATHS
from caliper.config.models import RULE_CATALOG, RuleBand
from caliper.core.metrics import METRIC_PILLARS, Metric, get_metric
from caliper.core.profile import build_profile
from caliper.core.redact import redact_report, repository_name
from caliper.core.source_rules import link_findings, obscured_findings
from caliper.core.unread import unread_causes
from caliper.core.verdict import PARSE_ERROR, decide
from caliper.engines.base import Engine, EngineResult
from caliper.engines.hub import EngineHub
from caliper.engines.second_parser import accepted_elsewhere, valid_but_unsupported
from caliper.errors import UsageError
from caliper.ingest.context import CODEOWNERS_PATHS, AnalysisContext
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

if TYPE_CHECKING:
    from caliper.graph.ir import ModuleIR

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
# These raise ARCH-001, which only a contract with a blocking rule can produce.
_CONTRACT_METRICS = frozenset({"AEI", "MCD"})
# Engines that supply only some rules of their metric; the others supply all of them.
_ENGINE_RULES = {"pyright": frozenset({"PHR-003"})}
# How an engine starts its detail when the mcp profile makes it leave a suspicion open.
_DEFERRED = "the mcp profile does not confirm suspects: "
_MAX_LISTED = 20
_MAX_EXCLUDED = 20
_MAX_EVIDENCE_FILES = 200
_DEFAULT_BRANCHES = ("origin/main", "origin/master", "main", "master")
_MAX_DETAIL = 2000
_SYNTAX_ERROR = "has a syntax error"
_UNSUPPORTED_SYNTAX = "uses valid syntax that Caliper cannot parse; the rest was analysed"
_MOSTLY_UNREAD = "uses valid syntax that Caliper cannot parse; a large part was not analysed"
_TOO_LARGE = "is larger than limits.max_file_bytes"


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
    hub: EngineHub | None = None


def _can_block(ctx: AnalysisContext, abbr: str, engine: str = "") -> bool:
    """Whether a metric, or what one engine gives it, can raise a BLOCK finding."""
    rules = {spec.rule_id for spec in RULE_CATALOG.values() if spec.metric == abbr}
    rules.discard("ARCH-001")
    contract = ctx.contract
    if abbr in _CONTRACT_METRICS and contract is not None:
        declared = (*contract.layers, *contract.forbidden, *contract.cycles.forbidden)
        if any(rule.severity == "block" for rule in (*declared, contract.cycles)):
            rules.add("ARCH-001")
    rules &= _ENGINE_RULES.get(engine, rules)
    return any(ctx.policy.rule(rule_id).band is RuleBand.BLOCK for rule_id in rules)


def _criticality(ctx: AnalysisContext, abbr: str) -> Criticality:
    critical = abbr in _SECURITY_METRICS or _can_block(ctx, abbr)
    return Criticality.SECURITY if critical else Criticality.ADVISORY


def _listed(items: Iterable[str]) -> str:
    ordered = sorted(items)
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


def _is_restricted(metrics: Sequence[Metric | str] | None) -> bool:
    if metrics is None:
        return False
    return {m if isinstance(m, str) else m.abbr for m in metrics} != set(METRIC_ABBRS)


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
    return _without_open_suspects(ctx, hub, metric, result)


def _without_open_suspects(
    ctx: AnalysisContext, hub: EngineHub, metric: Metric, result: MetricResult
) -> MetricResult:
    """Withdraw the score of a metric whose engine left a suspicion open.

    The mcp profile trades confirmation for latency. It may say that the check is
    pending, but not that the result is clean.
    """
    if ctx.profile != "mcp" or result.status is not MetricStatus.OK:
        return result
    details = [hub.run(name).detail for name in metric.engines]
    found = [d.removeprefix(_DEFERRED) for d in details if d.startswith(_DEFERRED)]
    if not found:
        return result
    ctx.add_note("SUSPECTS_UNCONFIRMED", "; ".join(found), metric=metric.abbr)
    return result.model_copy(update={"status": MetricStatus.INCOMPLETE, "score": None})


def _raise_criticality(ctx: AnalysisContext, metrics: Mapping[str, Metric]) -> None:
    """Make every engine that can hide a BLOCK critical, whatever the policy says.

    A metric that can block is only as good as its engines: without this, crashing one
    would turn a BLOCK into a fail-open INCOMPLETE. The policy itself is changed, because
    metrics report failures of their engines too.
    """
    critical = {
        name
        for abbr, metric in metrics.items()
        for name in metric.engines
        if _can_block(ctx, abbr, name)
    }
    raised = {
        name: ctx.policy.engine(name).model_copy(update={"criticality": Criticality.SECURITY})
        for name in critical
    }
    ctx.policy = ctx.policy.model_copy(update={"engines": {**ctx.policy.engines, **raised}})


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

    _raise_criticality(ctx, runnable)
    needed = {name for metric in runnable.values() for name in metric.engines}
    known = {*needed, *ENGINE_NAMES} if factories is None else set(factories)
    hub = EngineHub(
        ctx,
        (
            _LazyEngine(n, factories[n] if factories is not None else engine_factory(n))
            for n in sorted(known)
        ),
    )
    outcome.hub = hub
    hub.run_many(needed)
    for abbr, metric in runnable.items():
        outcome.metrics[abbr] = _compute(ctx, hub, abbr, metric)

    for result in outcome.metrics.values():
        outcome.findings.extend(result.findings)
        outcome.causes.extend(result.incomplete)
    outcome.causes.extend(hub.incomplete_causes())
    outcome.engines = hub.infos()
    return outcome


def _error_line(module: ModuleIR) -> int | None:
    """Line of the first thing the grammar could not make sense of.

    The innermost error counts: an outer one can start at the top of the file.
    """
    node, line = getattr(module.tree, "root_node", None), None
    while node is not None:
        if node.is_error or node.is_missing:
            line = node.start_point[0] + 1
        node = next((c for c in node.children if c.has_error or c.is_missing), None)
    return line


def _file_problem(ctx: AnalysisContext, path: str, *, head: bool) -> str | None:
    """Why a source file could not be fully analysed, None when it could."""
    module = ctx.head_module(path) if head else ctx.base_module(path)
    if module is not None:
        return _SYNTAX_ERROR if module.has_syntax_error else None
    snapshot = ctx.head if head else ctx.base
    data = snapshot.read(path) if snapshot is not None else None
    if data is not None and len(data) > ctx.policy.limits.max_file_bytes:
        return _TOO_LARGE
    return None


def _unanalysable(ctx: AnalysisContext, hub: EngineHub | None) -> list[IncompleteCause]:
    """Files whose content escaped analysis.

    A change that introduces such a file fails closed. It is advisory when the file was
    already like that at base, when another parser accepts it and only a small part was
    not understood, or in a whole-tree scan: the change is not at fault.
    """
    groups: dict[tuple[Criticality, str], dict[str, list[str]]] = {}

    def add(criticality: Criticality, problem: str, where: str) -> None:
        # Only a human can stand in for the parser, and only for a file of readable size.
        code = "ENGINE_FAILURE" if problem == _TOO_LARGE else PARSE_ERROR
        groups.setdefault((criticality, code), {}).setdefault(problem, []).append(where)

    found: dict[str, tuple[str, bool]] = {}
    for path in ctx.analysed_files():
        problem = _file_problem(ctx, path, head=True)
        if problem is None:
            continue
        introduced = False
        if ctx.mode is Scope.PR_DIFF:
            before = ctx.base_path(path)
            introduced = before is None or _file_problem(ctx, before, head=False) is None
        found[path] = (problem, introduced)
    doubtful = {p for p, (what, _) in found.items() if what == _SYNTAX_ERROR}
    if hub is not None and doubtful:
        partly = valid_but_unsupported(ctx, hub, doubtful)
        found |= dict.fromkeys(partly, (_UNSUPPORTED_SYNTAX, False))
        for path in accepted_elsewhere(ctx, hub, doubtful - partly):
            found[path] = (_MOSTLY_UNREAD, found[path][1])

    for path, (problem, introduced) in found.items():
        criticality = Criticality.SECURITY if introduced else Criticality.ADVISORY
        module = ctx.head_module(path)
        line = _error_line(module) if module is not None else None
        add(criticality, problem, f"{path}:{line}" if line else path)
        ctx.add_note("UNANALYSABLE_FILE", f"file {problem}", path=path)

    causes = unread_causes(ctx, ctx.parse_failures)
    for (criticality, code), problems in groups.items():
        detail = "; ".join(f"{p}: {_listed(files)}" for p, files in sorted(problems.items()))
        causes.append(
            IncompleteCause(
                engine="parser",
                code=code,
                criticality=criticality,
                detail=detail[:_MAX_DETAIL],
            )
        )
    return causes


def _governance(ctx: AnalysisContext, extra: Iterable[str]) -> list[Finding]:
    findings = []
    for path in sorted({*ctx.governance_changes, *(p for p in extra if p in ctx.changes)}):
        remediation = "A code owner of the gate must approve this."
        if path in POLICY_PATHS or path in CONTRACT_PATHS:
            what = "the Caliper policy or architecture contract"
            remediation += " The base version of the file stays in force for this change."
        elif path in CODEOWNERS_PATHS:
            what = "who has to approve changes"
        else:
            what = "how this gate runs"
        findings.append(
            ctx.finding(
                "CFG-001",
                f"change edits {what}: {path}",
                path=path,
                evidence={"file": path},
                remediation=remediation,
            )
        )
    return findings


def _excluded_sources(ctx: AnalysisContext) -> list[Finding]:
    """CFG-002: a change may not hide source code behind the built-in exclude list.

    A generated-code header is no excuse, since anyone can write one.
    """
    paths = ctx.unannounced_exclusions()
    remediation = (
        "Read the file: no engine looked at it. If it is generated or vendored, a code owner "
        "can add its path to extend_exclude in the policy on the base branch; otherwise move "
        "it out of the excluded path."
    )
    findings = [
        ctx.finding(
            "CFG-002",
            f"changed source file was not analysed; Caliper excludes its path by default: {path}",
            path=path,
            evidence={"file": path},
            remediation=remediation,
        )
        for path in paths[:_MAX_EXCLUDED]
    ]
    if rest := paths[_MAX_EXCLUDED:]:
        findings.append(
            ctx.finding(
                "CFG-002",
                f"{len(rest)} more changed source files were not analysed because Caliper "
                f"excludes their paths by default: {_listed(rest)}",
                value=len(rest),
                evidence={"files": rest[:_MAX_EVIDENCE_FILES]},
                remediation=remediation,
            )
        )
    return findings


def _unique[M: (Finding, IncompleteCause, Note)](items: Iterable[M]) -> list[M]:
    return list({item.model_dump_json(): item for item in items}.values())


def _assemble(
    ctx: AnalysisContext,
    outcome: _Outcome,
    *,
    shadow: bool,
    approved: bool,
    restricted: bool,
    governed: Sequence[str] = (),
) -> Report:
    findings = _unique(
        [
            *_governance(ctx, governed),
            *_excluded_sources(ctx),
            *obscured_findings(ctx),
            *link_findings(ctx),
            *outcome.findings,
        ]
    )
    causes = _unique([*outcome.causes, *_unanalysable(ctx, outcome.hub)])
    decision = decide(findings, causes, ctx.policy, shadow=shadow, approved=approved)
    coverage = ctx.coverage()
    if decision.waived:
        details = "; ".join(c.detail for c in decision.waived)
        ctx.add_note("PARSE_ERROR_APPROVED", f"accepted by the human approval: {details}")
    if restricted:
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
    return "HEAD" if git.is_clean() else None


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
            restricted=_is_restricted(metrics),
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
            full, outcome, shadow=shadow, approved=False, restricted=_is_restricted(metrics)
        )
    finally:
        full.close()
        history.close()
