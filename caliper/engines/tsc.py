"""Optional TypeScript pass that locates implicit ``any`` parameters and bindings."""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from caliper.engines.base import (
    EngineResult,
    EngineStatus,
    ProcResult,
    find_tool,
    run_process,
)
from caliper.engines.staging import source_files, stage

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["TscEngine", "TypeReport"]

_DIAGNOSTIC = re.compile(r"^(?:\./)?src/(f\d+\.\w+)\((\d+),\d+\): error TS(\d+):", re.MULTILINE)
# Only codes that need no type definitions: the project's dependencies are never loaded.
_IMPLICIT_ANY = frozenset({7006, 7019, 7031})
_FIRST_SEMANTIC_CODE = 2000  # lower codes are syntax errors
# Directives would hide the diagnostics being counted.
_SUPPRESSIONS = ((b"@ts-", b"@ts_"),)
_OPTIONS = {
    "noEmit": True,
    "strict": False,
    "noImplicitAny": True,
    "skipLibCheck": True,
    "noResolve": True,
    "types": [],
    "target": "esnext",
    "module": "preserve",
    "jsx": "preserve",
}


@dataclass
class TypeReport:
    implicit_any: list[tuple[str, int]] = field(default_factory=list)
    """Sorted (path, line) of parameters and bindings typed ``any`` by omission."""
    unparsed: list[str] = field(default_factory=list)


@cache
def _version(executable: Path) -> str | None:
    proc = run_process([executable, "--version"], executable.parent, 30)
    words = proc.stdout_text.split()
    return words[-1] if proc.returncode == 0 and words else None


class TscEngine:
    name = "tsc"

    def run(self, ctx: AnalysisContext) -> EngineResult[TypeReport]:
        paths = source_files(ctx, "TSI", "typescript")
        if not paths or ctx.profile == "mcp":
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="not needed")
        executable = find_tool("tsc", exclude_under=ctx.repo)
        if executable is None:
            return EngineResult(self.name, status=EngineStatus.MISSING, detail="tsc not found")
        version = _version(executable)
        timeout = ctx.policy.engine(self.name).timeout_s
        with tempfile.TemporaryDirectory(prefix="caliper-tsc-") as scratch:
            root = Path(scratch).resolve()
            names = stage(ctx.head.read, paths, root / "src", replacements=_SUPPRESSIONS)
            found, proc = _check(executable, root, list(names), timeout)
            # A syntax error makes tsc skip type checking altogether, so retry without it.
            broken = {name for name, _, code in found if code < _FIRST_SEMANTIC_CODE}
            if broken:
                rest = [name for name in names if name not in broken]
                found, proc = _check(executable, root, rest, timeout)
        status = proc.failure_status
        silent = proc.returncode != 0 and not found
        if status is None and (proc.returncode not in (0, 1, 2) or silent):
            status = EngineStatus.CRASHED
        if status is not None:
            detail = (proc.stderr_text or proc.stdout_text)[:500]
            return EngineResult(self.name, version, status, detail, proc.duration_ms)
        report = TypeReport(
            sorted({(names[n], line) for n, line, code in found if code in _IMPLICIT_ANY}),
            sorted(names[n] for n in broken),
        )
        return EngineResult(self.name, version, duration_ms=proc.duration_ms, data=report)


def _check(
    executable: Path, root: Path, names: list[str], timeout: float
) -> tuple[list[tuple[str, int, int]], ProcResult]:
    """Type check the staged ``names``; returns (name, line, code) per diagnostic."""
    config = {"compilerOptions": _OPTIONS, "files": [f"src/{name}" for name in names]}
    (root / "tsconfig.json").write_text(json.dumps(config), "utf-8")
    proc = run_process([executable, "-p", "tsconfig.json", "--pretty", "false"], root, timeout)
    found = [
        (name, int(line), int(code))
        for name, line, code in _DIAGNOSTIC.findall(proc.stdout_text)
        if name in names
    ]
    return found, proc
