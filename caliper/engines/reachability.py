"""Dead code from Caliper's own reachability analysis of the parsed modules.

Judging whether a definition is used needs the modules that might use it. Only files
that mention one of the candidate names can change a result, so those are parsed
instead of the whole repository.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import cache
from typing import TYPE_CHECKING

from caliper._version import __version__
from caliper.engines.base import EngineResult, EngineStatus
from caliper.engines.staging import ECMA, source_files
from caliper.graph.ir import ModuleIR
from caliper.graph.reachability import DeadSpan, find_dead_code
from caliper.graph.syntax import meets
from caliper.schema.v1_1 import Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["ReachabilityEngine", "ReachabilityReport", "touch_test"]

# Kinds whose verdict depends on what other Python modules mention.
_PROJECT_KINDS = frozenset(
    {"unused_import", "unused_function", "unused_class", "unused_variable", "unreferenced_symbol"}
)
_MCP_PROJECT_FILES = 60
# Python definitions that something other than Python can name: an entry point in
# pyproject.toml, a handler in a deployment file, a function called from a template.
_NAMED_KINDS = frozenset({"unused_function", "unused_class", "unused_variable"})
_NAMING_FILE = re.compile(
    r"(\.(toml|ya?ml|json|cfg|ini|conf|env|html?|jinja2?|j2|xml|sh|tf|ipynb|pyx|pxd)"
    r"|(^|/)(Dockerfile|Makefile|Procfile|Justfile)[^/]*)$",
    re.IGNORECASE,
)
_WORD = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_LOCKFILE = re.compile(r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml)$")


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


def touch_test(ctx: AnalysisContext) -> Callable[[DeadSpan], bool]:
    """Whether the change added or modified a line of a span; for asking about many spans."""

    @cache
    def lines(path: str) -> list[int]:
        return sorted(ctx.changed_lines(path))

    if ctx.mode is not Scope.PR_DIFF:
        return lambda _span: True
    return lambda span: meets(lines(span.path), span.start_line, span.end_line)


def _doubt_named(
    ctx: AnalysisContext, spans: list[DeadSpan], touched: Callable[[DeadSpan], bool]
) -> list[DeadSpan]:
    """``spans`` without certainty about definitions that a non-source file names."""

    def name(span: DeadSpan) -> str:
        """The name to look for, empty if nothing outside the code can use the definition."""
        eligible = (
            span.provable and span.kind in _NAMED_KINDS and span.path.endswith((".py", ".pyw"))
        )
        return span.symbol.rsplit(".", 1)[-1] if eligible else ""

    names = {n for span in spans if (n := name(span)) and touched(span)}
    if not names:
        return spans
    found: set[str] = set()
    for path in ctx.head.files():
        if not _NAMING_FILE.search(path) or _LOCKFILE.search(path) or ctx.is_excluded(path):
            continue
        data = ctx.head.read(path) or b""
        if len(data) <= ctx.policy.limits.max_file_bytes:
            found |= names & {word.decode() for word in _WORD.findall(data)}
    reason = "a configuration file or template uses this name"
    return [
        replace(span, provable=False, reason=reason) if name(span) in found else span
        for span in spans
    ]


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
        touched = touch_test(ctx)
        report.spans = _doubt_named(ctx, report.spans, touched)
        added = any(s.provable and touched(s) for s in report.spans)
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
