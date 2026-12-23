"""A second opinion on files that the bundled grammars reject.

The tree-sitter grammars trail the languages: type parameter defaults (Python 3.13) or
``export type * from`` (TypeScript 5.0) are errors to them. A file that a current parser
accepts is a gap in Caliper, not a defect of the change.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from caliper.engines.base import run_process
from caliper.engines.staging import ECMA, LintReport, source_files

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.graph.ir import ModuleIR
    from caliper.ingest.context import AnalysisContext

__all__ = ["accepted_elsewhere", "valid_but_unsupported"]

_MAX_BYTES = 1_000_000
_TIMEOUT_S = 20.0
# The grammars recover right after an unknown construct. A larger hole can hold code that
# no rule has seen, so it is not waved through.
_MAX_HOLE_LINES = 3

# ast.parse() builds a tree and executes nothing. Deep nesting can still exhaust the C
# stack or the memory, hence a process of its own: what it does not answer is rejected.
_DRIVER = """
import ast, sys, warnings
warnings.simplefilter("ignore")
stream = sys.stdin.buffer
while size := stream.read(8):
    source = stream.read(int.from_bytes(size, "big"))
    try:
        ast.parse(source)
        valid = 1
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        valid = 0
    print(valid, flush=True)
"""


def _python_accepts(ctx: AnalysisContext, paths: list[str]) -> set[str]:
    sources = {p: data for p in paths if len(data := ctx.head.read(p) or b"") <= _MAX_BYTES}
    if not sources:
        return set()
    proc = run_process(
        [sys.executable, "-I", "-S", "-c", _DRIVER],
        Path(sys.executable).parent,
        _TIMEOUT_S,
        input_data=b"".join(len(d).to_bytes(8, "big") + d for d in sources.values()),
    )
    answers = proc.stdout_text.split()
    return {path for path, answer in zip(sources, answers, strict=False) if answer == "1"}


def _biome_accepts(ctx: AnalysisContext, hub: EngineHub, paths: list[str]) -> set[str]:
    result = hub.run("biome")
    if not result.ok or not isinstance(result.data, LintReport):
        return set()
    judged = set(source_files(ctx, "SSD", *ECMA)) - set(result.data.unparsed)
    return judged.intersection(paths)


def _is_small_gap(module: ModuleIR) -> bool:
    if b"\0" in module.source:
        # JavaScript allows it in a comment, but the diff of a binary file has no lines, so
        # nothing in it would count as new.
        return False
    tree: Any = module.tree
    if not tree.root_node.has_error:
        return False  # the frontend gave up on the file and kept an empty tree
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.is_error:
            if node.end_point[0] - node.start_point[0] >= _MAX_HOLE_LINES:
                return False
        else:
            pending.extend(child for child in node.children if child.has_error)
    return True


def accepted_elsewhere(
    ctx: AnalysisContext, hub: EngineHub, paths: Iterable[str]
) -> frozenset[str]:
    """Those of ``paths`` (head files with syntax errors) that a current parser accepts."""
    ordered = sorted(paths)
    python = [p for p in ordered if ctx.language(p) == "python"]
    ecma = [p for p in ordered if ctx.language(p) in ECMA]
    accepted = _python_accepts(ctx, python) if python else set()
    if ecma:
        accepted |= _biome_accepts(ctx, hub, ecma)
    return frozenset(accepted)


def valid_but_unsupported(
    ctx: AnalysisContext, hub: EngineHub, paths: Iterable[str]
) -> frozenset[str]:
    """Those of :func:`accepted_elsewhere` of which only small parts were not understood."""
    modules = ((path, ctx.head_module(path)) for path in paths)
    return accepted_elsewhere(ctx, hub, [p for p, m in modules if m and _is_small_gap(m)])
