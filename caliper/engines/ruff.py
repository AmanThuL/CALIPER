"""Python smell detection with Ruff, on Caliper's rule selection only."""

from __future__ import annotations

import json
import tempfile
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from caliper.engines.base import EngineResult, EngineStatus, find_tool, run_process
from caliper.engines.staging import LintReport, Smell, source_files, stage

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["RuffEngine"]

# `--isolated` discards every configuration file, `--ignore-noqa` every in-source
# suppression. Preview is needed for PLR1702; with explicit codes it enables nothing else.
_FLAGS = (
    "check",
    "--isolated",
    "--preview",
    "--ignore-noqa",
    "--no-cache",
    "--no-respect-gitignore",
    "--no-force-exclude",
    "--target-version=py313",
    "--output-format=json",
)


@cache
def _version(executable: Path) -> str | None:
    proc = run_process([executable, "--version"], executable.parent, 30)
    words = proc.stdout_text.split()
    return words[-1] if proc.returncode == 0 and words else None


class RuffEngine:
    name = "ruff"

    def run(self, ctx: AnalysisContext) -> EngineResult[LintReport]:
        rules = ctx.policy.metrics.ssd.ruff
        codes = sorted({*rules.major, *rules.minor})
        paths = source_files(ctx, "SSD", "python")
        if not paths or not codes:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="nothing to lint")
        executable = find_tool("ruff", exclude_under=ctx.repo)
        if executable is None:
            return EngineResult(self.name, status=EngineStatus.MISSING, detail="ruff not found")
        version = _version(executable)
        timeout = ctx.policy.engine(self.name).timeout_s
        with tempfile.TemporaryDirectory(prefix="caliper-ruff-") as scratch:
            source = Path(scratch).resolve()
            names = stage(ctx.head.read, paths, source)
            argv = [executable, *_FLAGS, f"--select={','.join(codes)}", "."]
            proc = run_process(argv, source, timeout)

        def failed(status: EngineStatus, detail: str) -> EngineResult[LintReport]:
            return EngineResult(self.name, version, status, detail[:500], proc.duration_ms)

        if proc.failure_status is not None:
            return failed(proc.failure_status, proc.stderr_text)
        if proc.returncode not in (0, 1):
            return failed(EngineStatus.CRASHED, f"exit {proc.returncode}: {proc.stderr_text}")
        report = LintReport()
        unparsed: set[str] = set()
        try:
            for item in json.loads(proc.stdout):
                path = names[Path(item["filename"]).name]
                line = int(item["location"]["row"])
                if not item["code"] or item["code"] == "E999":
                    unparsed.add(path)
                    continue
                end = max(line, int(item["end_location"]["row"]))
                report.smells.append(Smell(path, line, end, item["code"], item["message"]))
        except (ValueError, KeyError, TypeError) as exc:
            return failed(EngineStatus.CRASHED, f"unparseable ruff output: {exc!r}")
        report.smells.sort()
        report.unparsed = sorted(unparsed)
        return EngineResult(self.name, version, duration_ms=proc.duration_ms, data=report)
