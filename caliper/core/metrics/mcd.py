"""MCD, circular dependencies between modules (SDD 5.1.3).

A cycle is a strongly connected component of two or more modules in the runtime import
graph; the score counts all of them at head. Against the base, only what is new counts:

* a cycle that continues no base cycle is MCD-001, or ARCH-001 when the contract forbids
  it with ``severity: block``;
* a module under a ``block`` cycle scope that was in no cycle at base and is in one now is
  ARCH-001, even if it only joined an existing cycle;
* any other cycle is MCD-002, reported in PR_DIFF only when the change touches a member.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.config.globs import match_any
from caliper.core import scoring
from caliper.core.metrics._structural import TREE_SCOPES, graph_data, graph_result, keep_for
from caliper.engines.import_graph import (
    ImportGraphData,
    Keep,
    example_cycle,
    path_deferred,
    path_edges,
    path_lines,
)
from caliper.graph.scc import Cycle, CycleDelta, strongly_connected
from caliper.schema.v1_1 import Finding, MetricResult, Note, Pillar, Scope

if TYPE_CHECKING:
    from caliper.config.models import CycleRules
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext


class _Cycles:
    """Head cycles and what the base and the contract say about them."""

    def __init__(self, ctx: AnalysisContext, data: ImportGraphData, keep: Keep) -> None:
        self.ctx = ctx
        self.pr = data.base is not None
        self.unjudged = data.unjudged
        self.rules: CycleRules | None = ctx.contract.cycles if ctx.contract else None
        self.edges = path_edges(data.head, keep)
        self.lines = path_lines(data.head)
        self.deferred = path_deferred(data.head)
        self.cycles = strongly_connected(self.edges)
        self.delta: CycleDelta = data.cycle_delta(keep)
        self.new = set(self.delta.new)
        self.grown = set(self.delta.grown)

        base = path_edges(data.base, keep) if data.base else {}
        renamed = data.renames
        # Judged by the base path, so that moving a cyclic module into a scope counts.
        self.blocked_before = {
            renamed.get(m, m) for c in strongly_connected(base) for m in c if self.blocked(m)
        }
        before = {(renamed.get(s, s), renamed.get(t, t)) for s, ts in base.items() for t in ts}
        self.added = {(s, t) for s, targets in self.edges.items() for t in targets} - before

    def blocked(self, path: str) -> bool:
        """Under a cycle scope with ``severity: block``."""
        scopes = self.rules.forbidden if self.rules else ()
        return any(s.severity == "block" and match_any(path, s.paths) for s in scopes)

    def judged(self, members: Cycle) -> bool:
        """Whether the base is complete enough to call anything here new."""
        return not (self.pr and self.unjudged.intersection(members))

    def is_new(self, members: Cycle) -> bool:
        return self.pr and self.judged(members) and members in self.new

    def classify(self, members: Cycle) -> tuple[str, str] | None:
        """(rule id, description) of a cycle, or None when it is not worth reporting."""
        under_block = any(map(self.blocked, members))
        if not self.pr:
            return ("ARCH-001" if under_block else "MCD-002"), "import cycle"
        new = self.is_new(members)
        entered = self.judged(members) and any(
            self.blocked(m) and m not in self.blocked_before for m in members
        )
        all_block = self.rules is not None and self.rules.severity == "block"
        if entered or (new and (all_block or under_block)):
            return "ARCH-001", "new forbidden import cycle"
        if new:
            return "MCD-001", "new import cycle"
        if not any(m in self.ctx.changes for m in members):
            return None
        grew = self.judged(members) and members in self.grown
        return "MCD-002", "existing import cycle grew" if grew else "import cycle"

    def finding(self, members: Cycle, rule: str, lead: str) -> Finding:
        through = self.added if rule != "MCD-002" else ()
        chain = example_cycle(self.edges, members, through)
        steps = [
            {
                "importer": source,
                "imported": target,
                "line": self.lines[source, target],
                "deferred": (source, target) in self.deferred,
            }
            for source, target in chain
        ]
        text = ", ".join(f"{s['importer']}:{s['line']} imports {s['imported']}" for s in steps)
        return self.ctx.finding(
            rule,
            f"{lead} of {len(members)} modules: {text}",
            path=chain[0][0],
            start_line=self.lines[chain[0]],
            symbol=" <-> ".join(members),
            value=len(members),
            evidence={"cycle": list(members), "import_lines": steps},
            remediation=(
                "Break the loop: move what both sides need into a module neither imports "
                "back, or pass it in as a parameter."
            ),
        )


@dataclass(frozen=True)
class Mcd:
    abbr: str = "MCD"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ("import_graph",)

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        data = graph_data(ctx, hub, self.abbr, self.pillar)
        if isinstance(data, MetricResult):
            return data
        cycles = _Cycles(ctx, data, keep_for(ctx, self.abbr))
        findings = [
            cycles.finding(members, *verdict)
            for members in cycles.cycles
            if (verdict := cycles.classify(members))
        ]
        notes = [
            Note(
                code="NO_BASELINE",
                message="a member's base version is unreadable; cycle not judged as new: "
                + ", ".join(members),
                metric=self.abbr,
            )
            for members in cycles.cycles
            if not cycles.judged(members)
        ]
        return graph_result(
            self.abbr,
            self.pillar,
            ctx,
            data,
            score=scoring.score_mcd(len(cycles.cycles)),
            findings=findings,
            notes=notes,
            values={
                "cycles": len(cycles.cycles),
                "new_cycles": sum(map(cycles.is_new, cycles.cycles)),
                "resolved_cycles": len(cycles.delta.resolved),
                "modules_in_cycles": sum(map(len, cycles.cycles)),
            },
        )


METRIC = Mcd()
