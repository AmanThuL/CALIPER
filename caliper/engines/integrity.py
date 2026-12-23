"""The test-integrity analysis as a hub engine (``integrity``)."""

from __future__ import annotations

from caliper.engines.base import EngineResult, EngineStatus
from caliper.ingest.context import AnalysisContext
from caliper.integrity import IntegrityReport, analyze, deselect
from caliper.integrity.budget import Budget, BudgetExceeded
from caliper.schema.v1_1 import Scope

NAME = "integrity"
VERSION = "1"


def _relevant(ctx: AnalysisContext) -> bool:
    """Whether the change touches source code or test configuration."""
    for path, change in ctx.changes.items():
        if ctx.is_supported(path) or (change.old_path and ctx.is_supported(change.old_path)):
            return True
        if deselect.watches(path) or (change.old_path and deselect.watches(change.old_path)):
            return True
    return False


class IntegrityEngine:
    name = NAME

    def run(self, ctx: AnalysisContext) -> EngineResult[IntegrityReport]:
        if ctx.mode is not Scope.PR_DIFF or ctx.base is None:
            return EngineResult(NAME, VERSION, EngineStatus.SKIPPED, "only analyses a change")
        try:
            if not _relevant(ctx):
                return EngineResult(
                    NAME, VERSION, EngineStatus.SKIPPED, "no source or test configuration changed"
                )
            report = analyze(ctx, Budget(seconds=ctx.policy.engine(NAME).timeout_s))
        except BudgetExceeded as exc:
            return EngineResult(NAME, VERSION, EngineStatus.TIMEOUT, str(exc))
        except Exception as exc:  # Engine contract: a failure is a status, never "no findings".
            return EngineResult(NAME, VERSION, EngineStatus.CRASHED, f"{type(exc).__name__}: {exc}")
        return EngineResult(NAME, VERSION, data=report)


ENGINE = IntegrityEngine()
