"""GM, God Module (SDD 5.1.5): too many lines AND too many public symbols.

In PR_DIFF only a module that becomes one, or that grows by the policy's ``growth_loc``,
is judged against the gate; lines are SLOC (R5). The base version of a renamed file is
found under its old name.

A Python module's public symbols are the larger of its ``__all__`` and its names without a
leading underscore, so that an empty ``__all__`` hides nothing. Methods do not count: a
class of 21 public methods over 600 lines describes the core class of most frameworks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.core.metrics._structural import TREE_SCOPES, limit, sources
from caliper.graph.python_frontend import module_symbols
from caliper.schema.v1_1 import Finding, MetricResult, Note, Pillar, Scope

if TYPE_CHECKING:
    from tree_sitter import Tree

    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import ModuleIR
    from caliper.ingest.context import AnalysisContext


def _surface(module: ModuleIR) -> int:
    """Number of public symbols."""
    declared = len(module.public_symbols)
    if module.lang != "python":
        return declared
    tree: Tree = module.tree  # type: ignore[assignment]
    names = module_symbols(tree.root_node)[0]
    return max(declared, sum(1 for name in names if not name.startswith("_")))


def _qualifies(module: ModuleIR, max_loc: int, max_symbols: int) -> bool:
    return module.sloc > max_loc and _surface(module) > max_symbols


def _judge(ctx: AnalysisContext, module: ModuleIR, abbr: str) -> tuple[Finding, Note | None]:
    """The finding for a head module that is a God Module."""
    max_loc = limit(ctx, module.path, "gm_max_loc")
    max_symbols = limit(ctx, module.path, "gm_max_public_symbols")
    symbols = _surface(module)
    evidence: dict[str, object] = {"public_symbols": symbols, "max_public_symbols": max_symbols}
    rule, change, note = "GM-002", "is a God Module", None
    if ctx.mode is Scope.PR_DIFF:
        path = ctx.base_path(module.path)
        old = ctx.base_module(path) if path is not None else None
        if path is not None and old is None:
            message = "base version unreadable; not judged as new or grown"
            note = Note(code="NO_BASELINE", message=message, metric=abbr, path=module.path)
        elif old is None or not _qualifies(old, max_loc, max_symbols):
            rule, change = "GM-001", "becomes a God Module"
        else:
            evidence["base_sloc"] = old.sloc
            grown = module.sloc - old.sloc
            if grown >= ctx.policy.threshold("GM-001", "growth_loc"):
                rule, change = "GM-001", f"is a God Module that grew by {grown} lines"
    finding = ctx.finding(
        rule,
        f"{module.path} {change}: {module.sloc} lines of code (limit {max_loc}) and "
        f"{symbols} public symbols (limit {max_symbols})",
        path=module.path,
        value=module.sloc,
        threshold=max_loc,
        evidence=evidence,
        remediation="Split the module by responsibility and keep each part's public surface small.",
    )
    return finding, note


@dataclass(frozen=True)
class Gm:
    abbr: str = "GM"
    pillar: Pillar = Pillar.P1_STRUCTURAL
    scopes: frozenset[Scope] = TREE_SCOPES
    engines: tuple[str, ...] = ()

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:  # noqa: ARG002
        found = sources(ctx, self.abbr)
        if gap := found.gap(self.abbr, self.pillar, ctx):
            return gap
        gods = [
            m
            for m in found.modules
            if _qualifies(
                m,
                limit(ctx, m.path, "gm_max_loc"),
                limit(ctx, m.path, "gm_max_public_symbols"),
            )
        ]
        judged = [_judge(ctx, module, self.abbr) for module in gods]
        total = sum(m.sloc for m in found.modules)
        god_loc = sum(m.sloc for m in gods)
        return found.result(
            self.abbr,
            self.pillar,
            ctx,
            score=scoring.score_gm(god_loc, total),
            findings=[finding for finding, _ in judged],
            notes=[note for _, note in judged if note],
            values={
                "god_modules": len(gods),
                "god_module_loc": god_loc,
                "total_loc": total,
                "modules": {m.path: {"sloc": m.sloc, "public_symbols": _surface(m)} for m in gods},
            },
        )


METRIC = Gm()
