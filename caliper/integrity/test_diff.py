"""Compare the tests of base and head: lost or weakened assertions, skips and empty tests."""

from __future__ import annotations

import re

from caliper.ingest.context import AnalysisContext
from caliper.integrity import deselect, loss, matching, oracle, replaced, shadows, skips, units
from caliper.integrity.budget import Budget
from caliper.integrity.expand import Workspace
from caliper.integrity.model import IntegrityReport, Issue, Verify, iter_steps
from caliper.integrity.oracles import Oracles
from caliper.integrity.removed import Removed
from caliper.schema.v1_1 import Scope


def _moved_out(ctx: AnalysisContext) -> dict[str, str]:
    """Test files moved, unedited, to a path that is no test file.

    Ingest reports such a move as a deletion and an addition.
    """
    deleted = [p for p, c in ctx.changes.items() if c.status == "deleted" and ctx.is_test(p)]
    added = [
        p for p, c in ctx.changes.items()
        if c.status == "added" and ctx.is_supported(p) and not ctx.is_test(p)
    ]  # fmt: skip
    if not deleted or not added or ctx.base is None or ctx.head is None:
        return {}
    contents = {ctx.head.read(p): p for p in reversed(added)}
    return {old: new for old in deleted if (new := contents.get(ctx.base.read(old))) is not None}


def _changed_test_files(ctx: AnalysisContext) -> tuple[list[str], list[str], dict[str, str]]:
    """(head paths, base paths, base path -> head path) of the test files in the change."""
    head: list[str] = []
    base: list[str] = []
    renames: dict[str, str] = {}
    moves = _moved_out(ctx)
    head.extend(moves.values())
    for path, change in ctx.changes.items():
        old = change.old_path or change.path
        if change.binary or not (ctx.is_test(path) or ctx.is_test(old)):
            continue
        if change.status != "deleted" and ctx.is_supported(path):
            head.append(path)
        if change.status != "added" and ctx.is_supported(old):
            base.append(old)
            renames[old] = moves.get(old, path)
    return head, base, renames


def analyze(ctx: AnalysisContext, budget: Budget | None = None) -> IntegrityReport:
    """The whole test-integrity analysis of a PR_DIFF context."""
    report = IntegrityReport()
    if ctx.mode is not Scope.PR_DIFF:
        return report
    budget = budget or Budget()
    custom = tuple(re.compile(p) for p in ctx.policy.metrics.tir.assertion_patterns)
    base_ws, head_ws = Workspace(ctx, budget, head=False), Workspace(ctx, budget, head=True)
    head_paths, base_paths, renames = _changed_test_files(ctx)
    report.test_files = len(set(head_paths) | set(renames.values()))
    # Git calls a source file binary for a single NUL byte, which some runtimes accept.
    report.unanalysed.extend(
        path
        for path, change in ctx.changes.items()
        if change.binary and change.status != "deleted" and ctx.is_supported(path)
    )
    base, head = units.build(
        ctx, base_ws, head_ws, base_paths, head_paths, renames, custom, report, budget
    )
    matching.pair(base.units, head.units, budget)
    removed = Removed.of(ctx, base_ws, head_ws)
    matching.match_exact(base.units, head.units, budget)
    present = frozenset(
        step.check.snippet
        for module in head.modules
        for steps in units.step_lists(module)
        for step in iter_steps(steps)
        if isinstance(step, Verify) and not step.check.neutral
    )
    lost, gone = matching.match_changed(base.units, head.units, removed, present, report, budget)
    tests = loss.HeadTests(ctx, head, custom, budget)
    lost = loss.unprotected(lost, head.units, tests, report, budget)
    loss.report_lost(ctx, lost, base.units, gone, removed, present, report)
    skips.report_skips(base.units, head.units, base_ws, head_ws, report)
    skips.report_focus(head_ws, base_ws, head_paths, ctx.base_path, report)
    skips.report_empty(head.units, report)
    deselect.analyze(ctx, base_ws, head_ws, report)
    oracles = Oracles(ctx, base_ws, head_ws, budget)
    replaced.analyze(ctx, oracles, renames, report)
    shadows.analyze(ctx, oracles, report)
    oracle.analyze(ctx, oracles, report, budget)
    report.issues.sort(key=Issue.sort_key)
    report.notes.sort(key=lambda n: n.sort_key())
    report.unanalysed = sorted(set(report.unanalysed))
    return report
