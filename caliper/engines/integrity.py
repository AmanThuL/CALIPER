"""The test-integrity analysis as a hub engine (``integrity``)."""

from __future__ import annotations

from caliper.engines.base import EngineResult, EngineStatus
from caliper.ingest.context import AnalysisContext
from caliper.integrity import IntegrityReport, analyze
from caliper.integrity.test_diff import Deadline
from caliper.schema.v1_1 import Scope

NAME = "integrity"
VERSION = "1"

_CONFIG_NAMES = (
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "setup.cfg",
    "pyproject.toml",
    "package.json",
    "jest.config.json",
)


def _relevant(ctx: AnalysisContext) -> bool:
    """Whether the change touches source code or test configuration."""
    for path, change in ctx.changes.items():
        if ctx.is_supported(path) or (change.old_path and ctx.is_supported(change.old_path)):
            return True
        name = path.rsplit("/", 1)[-1]
        if name in _CONFIG_NAMES or name.startswith(".mocharc"):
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
            report = analyze(ctx, budget_s=ctx.policy.engine(NAME).timeout_s)
        except Deadline:
            return EngineResult(
                NAME, VERSION, EngineStatus.TIMEOUT, "test analysis ran out of time"
            )
        except Exception as exc:  # Engine contract: a failure is a status, never "no findings".
            return EngineResult(NAME, VERSION, EngineStatus.CRASHED, f"{type(exc).__name__}: {exc}")
        return EngineResult(NAME, VERSION, data=report)


ENGINE = IntegrityEngine()
