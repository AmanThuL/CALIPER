"""AEI, Agentic Entropy Index (SDD 5.2.1): architecture drift introduced by a change.

Counts, never divided by the number of files (R1):

* layer and forbidden-import violations absent at base, one per (importer, imported) pair;
* net new import cycles (MCD reports them; they are only counted here);
* files changed outside the declared task scope.

A violation existed at base if the same importer broke the same rule there, either
towards the same target (renames followed) or with the same import statement. The second
form keeps an untouched import quiet when what it resolves to is moved or split.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from caliper.config.globs import match_any
from caliper.core import scoring
from caliper.core.metrics._structural import (
    Sources,
    graph_data,
    keep_for,
    snippet,
    sources,
    unmeasured,
)
from caliper.engines.import_graph import (
    ImportGraphData,
    Keep,
    base_loader,
    path_edges,
    path_lines,
)
from caliper.ingest.prmeta import in_scope
from caliper.schema.v1_1 import Finding, MetricResult, MetricStatus, Note, Pillar, Scope

if TYPE_CHECKING:
    from collections.abc import Callable

    from caliper.config.models import ArchContract, ForbiddenRule
    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import ImportGraph, ModuleIR
    from caliper.ingest.context import AnalysisContext

_EXTERNAL = "external:"


@dataclass(frozen=True)
class _Violation:
    source: str
    target: str
    """Imported path, or ``external:<name>``."""
    rule: str
    block: bool
    message: str
    line: int
    statements: frozenset[tuple[int, str, tuple[str, ...]]]
    """The import statements on that line, as written."""


class _Violations:
    """Every contract import rule broken in one tree."""

    def __init__(self, load: Callable[[str], ModuleIR | None]) -> None:
        self.load = load
        self.found: list[_Violation] = []

    def add(
        self, source: str, target: str, rule: str, severity: str, message: str, line: int
    ) -> None:
        module = self.load(source)
        statements = frozenset(
            (i.level, i.module, i.names)
            for i in (module.imports if module else [])
            if i.line == line
        )
        block = severity == "block"
        self.found.append(_Violation(source, target, rule, block, message, line, statements))

    def internal(self, graph: ImportGraph, contract: ArchContract, keep: Keep) -> None:
        lines = path_lines(graph)
        for source, targets in sorted(path_edges(graph, keep, types=True).items()):
            layer = contract.layer_of(source)
            for target in sorted(targets):
                other = contract.layer_of(target)
                line = lines[source, target]
                if layer and other and not contract.may_import(layer, other):
                    self.add(
                        source,
                        target,
                        f"layer:{layer.name}->{other.name}",
                        layer.severity,
                        f"layer '{layer.name}' must not import layer '{other.name}'",
                        line,
                    )
                for rule in contract.forbidden:
                    if match_any(source, rule.from_paths) and match_any(target, rule.to_paths):
                        self.forbidden(rule, source, target, line)

    def external(self, graph: ImportGraph, contract: ArchContract, keep: Keep) -> None:
        for rule in contract.forbidden:
            for name in rule.external:
                first: dict[str, int] = {}
                for source, item in graph.external.get(name, ()):
                    if keep(source) and match_any(source, rule.from_paths):
                        first[source] = min(item.line, first.get(source, item.line))
                for source, line in sorted(first.items()):
                    self.forbidden(rule, source, _EXTERNAL + name, line)

    def forbidden(self, rule: ForbiddenRule, source: str, target: str, line: int) -> None:
        message = rule.message or f"forbidden by rule '{rule.name}'"
        self.add(source, target, f"forbidden:{rule.name}", rule.severity, message, line)


def _violations(
    graph: ImportGraph,
    contract: ArchContract,
    keep: Keep,
    load: Callable[[str], ModuleIR | None],
) -> list[_Violation]:
    violations = _Violations(load)
    violations.internal(graph, contract, keep)
    violations.external(graph, contract, keep)
    return violations.found


def _new_violations(
    ctx: AnalysisContext, data: ImportGraphData, contract: ArchContract, keep: Keep
) -> list[_Violation]:
    head = _violations(data.head, contract, keep, ctx.head_module)
    if data.base is None:
        return head
    renames = data.renames
    known_targets = set()
    known_statements = set()

    for old in _violations(data.base, contract, keep, base_loader(ctx, renames)):
        source = renames.get(old.source, old.source)
        known_targets.add((source, renames.get(old.target, old.target), old.rule))
        known_statements.update((source, s, old.rule) for s in old.statements)
    return [
        v
        for v in head
        if v.source not in data.unjudged
        and (v.source, v.target, v.rule) not in known_targets
        and not any((v.source, s, v.rule) in known_statements for s in v.statements)
    ]


def _unscoped(ctx: AnalysisContext) -> tuple[list[str], str]:
    """Changed files outside the task scope, and a note when no scope is known."""
    declared = ctx.pr.declared_paths
    always: tuple[str, ...] = ()
    if ctx.contract:
        declared = declared or ctx.contract.scope.paths
        always = ctx.contract.scope.always_allowed
    if not declared:
        return [], "no declared task scope: unscoped files were not counted"

    def outside(path: str) -> bool:
        return not (in_scope(path, declared) or match_any(path, always))

    changes = sorted(ctx.changes.items())
    return [p for p, c in changes if outside(p) or (c.old_path and outside(c.old_path))], ""


@dataclass
class _Architecture:
    """What the import graphs show about a change."""

    violations: list[_Violation] = field(default_factory=list)
    new_cycles: int = 0
    unlayered: list[str] = field(default_factory=list)
    unjudged: list[str] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)


def _architecture(ctx: AnalysisContext, data: ImportGraphData, abbr: str) -> _Architecture:
    keep = keep_for(ctx, abbr)
    seen = _Architecture(unjudged=sorted(data.unjudged), unparsed=sorted(data.unparsed))
    delta = data.cycle_delta(keep)
    seen.new_cycles = sum(1 for c in delta.new if not data.unjudged.intersection(c))
    if (contract := ctx.contract) is not None:
        seen.violations = _new_violations(ctx, data, contract, keep)
        if contract.layers:
            modules = sources(ctx, abbr).modules
            seen.unlayered = [m.path for m in modules if contract.layer_of(m.path) is None]
    return seen


def _import_findings(ctx: AnalysisContext, violations: list[_Violation]) -> list[Finding]:
    """One finding per (importer, imported) pair, carrying its strictest rule."""
    pairs: dict[tuple[str, str], list[_Violation]] = {}
    for violation in violations:
        pairs.setdefault((violation.source, violation.target), []).append(violation)
    findings = []
    for (source, target), broken in sorted(pairs.items()):
        broken.sort(key=lambda v: (not v.block, v.rule))
        worst = broken[0]
        module = ctx.head_module(source)
        shown = target.removeprefix(_EXTERNAL)
        findings.append(
            ctx.finding(
                "ARCH-001" if worst.block else "AEI-001",
                f"{worst.message}: {source}:{worst.line} imports {shown}",
                path=source,
                start_line=worst.line,
                symbol=target,
                evidence={
                    "snippet": snippet(module, worst.line) if module else "",
                    "imports": target,
                    "rules": [v.rule for v in broken],
                },
                remediation=(
                    "Remove the import: depend on an interface in a layer this file may use, "
                    "or move the code to the layer that owns the dependency."
                ),
            )
        )
    return findings


def _notes(ctx: AnalysisContext, seen: _Architecture, scope_note: str, abbr: str) -> list[Note]:
    notes = []
    if ctx.contract is None:
        notes.append(("NO_CONTRACT", "no architecture contract: import rules were not checked"))
    if seen.unjudged:
        message = "base version unreadable, imports not judged as new: "
        notes.append(("NO_BASELINE", message + ", ".join(seen.unjudged)))
    if seen.unlayered:
        message = f"{len(seen.unlayered)} changed file(s) match no layer and are unconstrained: "
        notes.append(("UNLAYERED_FILES", message + ", ".join(seen.unlayered[:20])))
    if scope_note:
        notes.append(("NO_DECLARED_SCOPE", scope_note))
    return [Note(code=code, message=message, metric=abbr) for code, message in notes]


@dataclass(frozen=True)
class Aei:
    abbr: str = "AEI"
    pillar: Pillar = Pillar.P2_AGENTIC
    scopes: frozenset[Scope] = frozenset({Scope.PR_DIFF})
    engines: tuple[str, ...] = ("import_graph",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        if ctx.mode is not Scope.PR_DIFF:
            reason = "judges a change; runs in PR_DIFF only"
            return unmeasured(self.abbr, self.pillar, ctx, reason, MetricStatus.NOT_RUN)
        data = graph_data(ctx, hub, self.abbr, self.pillar)
        if not isinstance(data, MetricResult):
            seen = _architecture(ctx, data, self.abbr)
        elif data.status is MetricStatus.INCOMPLETE:
            return data
        else:
            seen = _Architecture()  # no source files: only the task scope can be judged

        imports = _import_findings(ctx, seen.violations)
        unscoped, scope_note = _unscoped(ctx)
        outside = [
            ctx.finding(
                "AEI-002",
                f"{path} was changed outside the declared task scope",
                path=path,
                remediation="Move the change to its own pull request, or declare it in scope.",
            )
            for path in unscoped
        ]
        counts = (len(imports), seen.new_cycles, len(unscoped))
        forbidden = sum(
            1 for f in imports if any(r.startswith("forbidden:") for r in f.evidence["rules"])
        )
        return Sources([], seen.unparsed, 0).result(
            self.abbr,
            self.pillar,
            ctx,
            score=scoring.score_aei(*counts),
            findings=[*imports, *outside],
            notes=_notes(ctx, seen, scope_note, self.abbr),
            values={
                "layer_violations": len(imports),
                "forbidden_imports": forbidden,
                "new_cycles": seen.new_cycles,
                "unscoped_files": len(unscoped),
                "penalty": scoring.aei_penalty(*counts),
                "unlayered_files": len(seen.unlayered),
            },
        )


METRIC = Aei()
