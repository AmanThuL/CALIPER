"""Unreachable Python code according to Vulture.

Only Vulture's control-flow results are used: its unused-name results are heuristics,
and unused definitions are judged by the reachability engine. Vulture runs in an
isolated interpreter over staged copies, so it reads no project configuration, and it
is used as a library because its command line reports no line ranges.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import tempfile
import textwrap
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from caliper.engines.base import EngineResult, EngineStatus, run_process
from caliper.engines.staging import source_files, stage

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["DeadRange", "VultureEngine", "VultureReport"]

_NOT_INSTALLED = 7
_DRIVER = f"""
import ast, json, sys
from pathlib import Path
try:
    from vulture import Vulture
    from vulture.utils import read_file
    from vulture.version import __version__
except ImportError:
    sys.exit({_NOT_INSTALLED})
scanner, unparsed = Vulture(), []
for name in json.load(sys.stdin):
    try:
        code = read_file(Path(name))
        ast.parse(code)
    except (SyntaxError, ValueError, SystemExit, RecursionError, MemoryError):
        unparsed.append(name)
        continue
    scanner.scan(code, filename=Path(name))
items = [
    [Path(i.filename).name, i.first_lineno, i.last_lineno, i.message]
    for i in scanner.get_unused_code(min_confidence=100)
    if i.typ == "unreachable_code"
]
json.dump({{"version": __version__, "items": items, "unparsed": unparsed}}, sys.stdout)
"""
# "redundant if-condition" and the ternary messages describe lines that still execute.
_DEAD_MESSAGES = (
    "unreachable code after",
    "unreachable 'else' block",
    "unsatisfiable 'if' condition",
    "unsatisfiable 'while' condition",
)
_YIELD = re.compile(r"\byield\b")
# Vulture drops findings on lines marked noqa: that would honour an in-source suppression.
_SUPPRESSIONS = ((b"noqa", b"n0qa"), (b"NOQA", b"N0QA"))


@dataclass(frozen=True, order=True)
class DeadRange:
    path: str
    start_line: int
    end_line: int
    reason: str


@dataclass
class VultureReport:
    spans: list[DeadRange] = field(default_factory=list)
    base_spans: list[DeadRange] = field(default_factory=list)
    """Dead ranges of the changed files at base, so that moved dead code is not new."""
    unparsed: list[str] = field(default_factory=list)


def _import_only(node: ast.stmt) -> bool:
    if isinstance(node, ast.If):
        return all(_import_only(child) for child in node.body) and not node.orelse
    return isinstance(node, ast.Import | ast.ImportFrom | ast.Pass)


def _deliberate(lines: Sequence[str]) -> bool:
    """Idioms Vulture reports although removing them would change the program."""
    text = "\n".join(lines)
    if _YIELD.search(text):  # `return; yield` turns a function into a generator
        return True
    try:
        body = ast.parse(textwrap.dedent(text)).body
    except (SyntaxError, ValueError, RecursionError):
        return False
    return all(_import_only(node) for node in body)  # `if False: import x` for type checkers


class VultureEngine:
    name = "vulture"

    def run(self, ctx: AnalysisContext) -> EngineResult[VultureReport]:
        paths = source_files(ctx, "GCR", "python")
        if not paths:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="no Python files")
        report = VultureReport()
        head = self._scan(ctx, ctx.head.read, paths)
        if head.data is None:
            return EngineResult(self.name, head.version, head.status, head.detail, head.duration_ms)
        report.spans, report.unparsed = head.data
        duration = head.duration_ms
        added = any(ctx.touches(s.path, s.start_line, s.end_line) for s in report.spans)
        if ctx.base is not None and added:
            base_paths = sorted(
                change.old_path or change.path
                for change in ctx.changes.values()
                if change.status != "added"
                and ctx.language(change.old_path or change.path) == "python"
                and ctx.base_module(change.old_path or change.path) is not None
            )
            base = self._scan(ctx, ctx.base.read, base_paths)
            if base.data is None:
                return EngineResult(
                    self.name, base.version, base.status, base.detail, base.duration_ms
                )
            report.base_spans = base.data[0]
            duration += base.duration_ms
        return EngineResult(self.name, head.version, duration_ms=duration, data=report)

    def _scan(
        self, ctx: AnalysisContext, read: Callable[[str], bytes | None], paths: list[str]
    ) -> EngineResult[tuple[list[DeadRange], list[str]]]:
        with tempfile.TemporaryDirectory(prefix="caliper-vulture-") as scratch:
            source = Path(scratch).resolve()
            names = stage(read, paths, source, replacements=_SUPPRESSIONS)
            proc = run_process(
                [sys.executable, "-I", "-c", _DRIVER],
                source,
                ctx.policy.engine(self.name).timeout_s,
                input_data=json.dumps(list(names)).encode(),
            )

        def failed(status: EngineStatus, detail: str) -> EngineResult:
            return EngineResult(self.name, None, status, detail[:500], proc.duration_ms)

        if proc.failure_status is not None:
            return failed(proc.failure_status, proc.stderr_text)
        if proc.returncode == _NOT_INSTALLED:
            return failed(EngineStatus.MISSING, "vulture is not installed")
        if proc.returncode != 0:
            return failed(EngineStatus.CRASHED, f"exit {proc.returncode}: {proc.stderr_text}")
        spans: list[DeadRange] = []
        sources: dict[str, list[str]] = {}
        try:
            output = json.loads(proc.stdout)
            for name, first, last, message in output["items"]:
                if not message.startswith(_DEAD_MESSAGES):
                    continue
                path = names[name]
                if path not in sources:
                    data = read(path) or b""
                    sources[path] = data.decode("utf-8", "replace").split("\n")
                if not _deliberate(sources[path][first - 1 : last]):
                    spans.append(DeadRange(path, first, last, message))
            unparsed = sorted(names[name] for name in output["unparsed"])
            version = str(output["version"])
        except (ValueError, KeyError, TypeError) as exc:
            return failed(EngineStatus.CRASHED, f"unparseable vulture output: {exc!r}")
        return EngineResult(
            self.name, version, duration_ms=proc.duration_ms, data=(sorted(spans), unparsed)
        )
