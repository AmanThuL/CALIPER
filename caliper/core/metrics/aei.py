"""AEI, Agentic Entropy Index (SDD 5.2.1): architecture drift introduced by a change.

Counts, never divided by the number of files (R1):

* layer and forbidden-import violations absent at base, one per (importer, imported) pair;
* net new import cycles (MCD reports them; they are only counted here);
* files changed outside the declared task scope.

A violation existed at base if the same importer broke the same rule there, either
towards the same target (renames followed) or with the same import statement. The second
form keeps an untouched import quiet when its target is moved or split. The engine enters
imports that only resolve differently in the base graph, so they are not new either. Nor
is an import that moved here together with its code from another file of the same layer.

An import whose target is missing or only guessed can break a rule as well. That is never
certain enough to block, so it is AEI-001 whatever the severity of the rule.
"""

from __future__ import annotations

from collections import Counter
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
    Atom,
    ImportGraphData,
    Keep,
    atoms,
    path_edges,
    path_lines,
    path_uses,
)
from caliper.ingest.prmeta import in_scope
from caliper.schema.v1_1 import Finding, MetricResult, MetricStatus, Note, Pillar, Scope

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from caliper.config.models import ArchContract, ForbiddenRule
    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import ImportGraph, ImportIR
    from caliper.ingest.context import AnalysisContext

_EXTERNAL = "external:"
_MAX_LISTED = 20


@dataclass(frozen=True)
class _Violation:
    source: str
    target: str
    """Imported path, or ``external:<name>``."""
    rule: str
    block: bool
    message: str
    line: int
    statements: frozenset[Atom]
    """What the importer takes from the target, as written."""
    layer: str
    """Layer of the importer, empty if it has none."""
    certain: bool = True


class _Violations:
    """Every contract import rule broken in one tree."""

    def __init__(self, contract: ArchContract, keep: Keep) -> None:
        self.contract = contract
        self.keep = keep
        self.found: list[_Violation] = []

    def add(
        self,
        source: str,
        target: str,
        rule: tuple[str, str, str],
        items: Iterable[ImportIR],
        line: int,
        certain: bool = True,
    ) -> None:
        name, severity, message = rule
        layer = self.contract.layer_of(source)
        self.found.append(
            _Violation(
                source,
                target,
                name,
                severity == "block",
                message,
                line,
                frozenset(atoms(items)),
                layer.name if layer else "",
                certain,
            )
        )

    def broken(self, source: str, target: str) -> Iterator[tuple[str, str, str]]:
        """(rule, severity, message) of every rule an import between two paths breaks."""
        layer, other = self.contract.layer_of(source), self.contract.layer_of(target)
        if layer and other and not self.contract.may_import(layer, other):
            message = f"layer '{layer.name}' must not import layer '{other.name}'"
            yield f"layer:{layer.name}->{other.name}", layer.severity, message
        for rule in self.contract.forbidden:
            if match_any(source, rule.from_paths) and match_any(target, rule.to_paths):
                yield self.described(rule)

    @staticmethod
    def described(rule: ForbiddenRule) -> tuple[str, str, str]:
        message = rule.message or f"forbidden by rule '{rule.name}'"
        return f"forbidden:{rule.name}", rule.severity, message

    def scan(self, graph: ImportGraph) -> list[_Violation]:
        lines, uses = path_lines(graph), path_uses(graph)
        for source, targets in sorted(path_edges(graph, self.keep, types=True).items()):
            for target in sorted(targets):
                pair = source, target
                for rule in self.broken(source, target):
                    self.add(source, target, rule, uses[pair], lines[pair])
        for unresolved in graph.unresolved:
            source, item = unresolved.source, unresolved.item
            if not self.keep(source):
                continue
            for target in unresolved.targets:
                for rule in self.broken(source, target):
                    self.add(source, target, rule, [item], item.line, certain=False)
        self.external(graph)
        return self.found

    def external(self, graph: ImportGraph) -> None:
        for rule in self.contract.forbidden:
            for name in rule.external:
                users: dict[str, list[ImportIR]] = {}
                for source, item in graph.external.get(name, ()):
                    if self.keep(source) and match_any(source, rule.from_paths):
                        users.setdefault(source, []).append(item)
                for source, items in sorted(users.items()):
                    line = min(i.line for i in items)
                    self.add(source, _EXTERNAL + name, self.described(rule), items, line)


def _written(ctx: AnalysisContext, path: str) -> set[Atom]:
    module = ctx.head_module(path)
    return atoms(module.imports) if module else set()


def _without_moved(
    ctx: AnalysisContext, new: list[_Violation], old: list[_Violation], renames: dict[str, str]
) -> list[_Violation]:
    """``new`` without the violations that moved here from another file of the same layer.

    An import has moved when a file that broke the same rule with it at base no longer
    contains it. Each import that left accounts for one that arrived.
    """
    left: Counter[tuple[str, str, str, str]] = Counter()
    for violation in old:
        source = renames.get(violation.source, violation.source)
        target = renames.get(violation.target, violation.target)
        for atom in violation.statements - _written(ctx, source):
            left[violation.layer, violation.rule, target, atom[2]] += 1
    kept = []
    for violation in new:
        keys = {
            (violation.layer, violation.rule, violation.target, a[2]) for a in violation.statements
        }
        if all(left[key] > 0 for key in keys):
            left.subtract(keys)
        else:
            kept.append(violation)
    return kept


def _new_violations(
    ctx: AnalysisContext, data: ImportGraphData, contract: ArchContract, keep: Keep
) -> list[_Violation]:
    head = _Violations(contract, keep).scan(data.head)
    if data.base is None:
        return head
    renames = data.renames
    base = _Violations(contract, keep).scan(data.base)
    known: set[tuple[bool, str, str | Atom, str]] = set()
    for old in base:
        source = renames.get(old.source, old.source)
        target = renames.get(old.target, old.target)
        # An import that led nowhere for certain is no precedent for one that does.
        for certain in (False, True) if old.certain else (False,):
            known.add((certain, source, target, old.rule))
            known.update((certain, source, atom, old.rule) for atom in old.statements)
    new = [
        v
        for v in head
        if v.source not in data.unjudged
        and not any((v.certain, v.source, k, v.rule) in known for k in (v.target, *v.statements))
    ]
    return _without_moved(ctx, new, base, renames)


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


def _unresolved(ctx: AnalysisContext, data: ImportGraphData, keep: Keep) -> list[str]:
    """New imports of local code that lead to no file, so no rule could be applied for sure."""
    found = []
    for unresolved in data.head.unresolved:
        source, item = unresolved.source, unresolved.item
        # Files of a kind the graph does not hold, such as .vue, are there all the same.
        missing = not any(ctx.head.read(target) is not None for target in unresolved.targets)
        if keep(source) and missing and not data.is_old(source, [item]):
            found.append(f"{source}:{item.line} ({'.' * item.level}{item.module})")
    return found


@dataclass
class _Architecture:
    """What the import graphs show about a change."""

    violations: list[_Violation] = field(default_factory=list)
    new_cycles: int = 0
    unlayered: list[str] = field(default_factory=list)
    unjudged: list[str] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)


def _architecture(ctx: AnalysisContext, data: ImportGraphData, abbr: str) -> _Architecture:
    keep = keep_for(ctx, abbr)
    seen = _Architecture(unjudged=sorted(data.unjudged), unparsed=sorted(data.unparsed))
    delta = data.cycle_delta(keep)
    seen.new_cycles = sum(1 for c in delta.new if not data.unjudged.intersection(c))
    if (contract := ctx.contract) is not None:
        seen.unresolved = _unresolved(ctx, data, keep)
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
        broken.sort(key=lambda v: (not v.certain, not v.block, v.rule))
        worst = broken[0]
        module = ctx.head_module(source)
        shown = target.removeprefix(_EXTERNAL)
        verb = "imports" if worst.certain else "seems to import"
        evidence = (
            {} if worst.certain else {"resolution": "the import does not resolve for certain"}
        )
        findings.append(
            ctx.finding(
                "ARCH-001" if worst.block and worst.certain else "AEI-001",
                f"{worst.message}: {source}:{worst.line} {verb} {shown}",
                path=source,
                start_line=worst.line,
                symbol=target,
                evidence={
                    "snippet": snippet(module, worst.line) if module else "",
                    "imports": target,
                    "rules": [v.rule for v in broken],
                    **evidence,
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
        notes.append(("UNLAYERED_FILES", message + ", ".join(seen.unlayered[:_MAX_LISTED])))
    if seen.unresolved:
        shown = ", ".join(seen.unresolved[:_MAX_LISTED])
        message = f"{len(seen.unresolved)} new import(s) lead to no file in the repository: {shown}"
        notes.append(("UNRESOLVED_IMPORT", message))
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
