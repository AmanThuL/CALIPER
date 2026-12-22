"""Dead code from Caliper's own reachability analysis of the parsed modules.

Judging whether a definition is used needs the modules that might use it. Only files
that mention one of the candidate names can change a result, so those are parsed
instead of the whole repository.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from caliper._version import __version__
from caliper.engines.base import EngineResult, EngineStatus
from caliper.engines.staging import ECMA, source_files
from caliper.graph.ir import ModuleIR
from caliper.graph.reachability import DeadSpan, find_dead_code

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["ReachabilityEngine", "ReachabilityReport"]

# Kinds whose verdict depends on what other Python modules mention.
_PROJECT_KINDS = frozenset(
    {"unused_import", "unused_function", "unused_class", "unused_variable", "unreferenced_symbol"}
)
_MCP_PROJECT_FILES = 60


@dataclass
class ReachabilityReport:
    spans: list[DeadSpan] = field(default_factory=list)
    base_spans: list[DeadSpan] = field(default_factory=list)
    """Dead spans of the changed files at base, so that moved dead code is not new."""
    unchecked: int = 0
    """Candidates dropped because checking them exceeded the latency profile."""


def _stem(path: str) -> str:
    base = posixpath.basename(path).rsplit(".", 1)[0]
    return posixpath.basename(posixpath.dirname(path)) if base == "__init__" else base


def _needs_project(span: DeadSpan) -> bool:
    return span.kind in _PROJECT_KINDS and span.path.endswith(".py")


def _key(span: DeadSpan) -> tuple[str, int, int, str, str]:
    return span.path, span.start_line, span.end_line, span.kind, span.symbol


def _mentioners(
    spans: list[DeadSpan], files: list[str], read: Callable[[str], bytes | None]
) -> dict[tuple[str, int, int, str, str], set[str]]:
    """For each candidate, the other files that could make it live."""
    words: dict[tuple[str, int, int, str, str], str] = {}
    for span in spans:
        imported = span.kind == "unused_import"
        words[_key(span)] = _stem(span.path) if imported else span.symbol.rsplit(".", 1)[-1]
    wanted = sorted({w.encode() for w in words.values() if w})
    if not wanted:
        return {key: set() for key in words}
    pattern = re.compile(rb"\b(?:" + b"|".join(map(re.escape, wanted)) + rb")\b")
    containing: dict[str, set[str]] = {}
    stems: dict[str, set[str]] = {}
    for path in files:
        stems.setdefault(_stem(path), set()).add(path)
        for word in set(pattern.findall(read(path) or b"")):
            containing.setdefault(word.decode(), set()).add(path)
    needed = {}
    for span in spans:
        found = set(containing.get(words[_key(span)], ()))
        if span.kind == "unused_import":  # the imported name may be a submodule
            found |= stems.get(span.symbol, set())
        needed[_key(span)] = found
    return needed


class ReachabilityEngine:
    name = "reachability"

    def run(self, ctx: AnalysisContext) -> EngineResult[ReachabilityReport]:
        paths = source_files(ctx, "GCR", "python", *ECMA)
        if not paths:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="no source files")
        report = ReachabilityReport()
        targets = [m for p in paths if (m := ctx.head_module(p)) is not None]
        report.spans, report.unchecked = self._analyse(
            ctx, targets, ctx.all_source_files(), ctx.head.read, ctx.head_module
        )
        added = any(
            s.provable and ctx.touches(s.path, s.start_line, s.end_line) for s in report.spans
        )
        if ctx.base is not None and added:
            changed = sorted(
                change.old_path or change.path
                for change in ctx.changes.values()
                if change.status != "added"
            )
            base = [m for p in changed if (m := ctx.base_module(p)) is not None]
            report.base_spans, _ = self._analyse(
                ctx, base, ctx.base_source_files(), ctx.base.read, ctx.base_module
            )
        return EngineResult(self.name, __version__, data=report)

    def _analyse(
        self,
        ctx: AnalysisContext,
        targets: list[ModuleIR],
        files: list[str],
        read: Callable[[str], bytes | None],
        load: Callable[[str], ModuleIR | None],
    ) -> tuple[list[DeadSpan], int]:
        own = {m.path for m in targets}
        others = [p for p in files if p not in own and p.endswith(".py")]
        first = find_dead_code(targets, project=targets, is_test=ctx.is_test)
        candidates = sorted(filter(_needs_project, first), key=_key)
        if not candidates or not others:
            return first, 0
        needed = _mentioners(candidates, others, read)
        chosen: set[str] = set()
        unchecked: set[tuple[str, int, int, str, str]] = set()
        for key, paths in needed.items():
            if ctx.profile == "mcp" and len(chosen | paths) > _MCP_PROJECT_FILES:
                unchecked.add(key)
            else:
                chosen |= paths
        project = [*targets, *(m for p in sorted(chosen) if (m := load(p)) is not None)]
        spans = find_dead_code(targets, project=project, is_test=ctx.is_test)
        return [s for s in spans if _key(s) not in unchecked], len(unchecked)
