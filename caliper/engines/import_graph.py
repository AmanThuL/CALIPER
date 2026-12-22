"""Engine ``import_graph``: the internal import graph of the head tree and of the base tree.

Shared by MCD, DEP and AEI. Graphs cover every supported, non-excluded source file,
tests included; each metric narrows them with a ``keep`` predicate. Everything a metric
reads from here is keyed by repository path, because Python module ids depend on where
source roots are found and may differ between base and head.

A base file whose content equals a head file (unchanged, or renamed without edits) is
not parsed again. Module resolution depends on the set of files, so edges are always
resolved per tree.
"""

from __future__ import annotations

import posixpath
import time
from collections import deque
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field

from caliper._version import __version__
from caliper.engines.base import EngineResult
from caliper.graph.imports import _NODE_BUILTINS, build_import_graph
from caliper.graph.ir import ImportGraph, ImportIR, ModuleIR
from caliper.graph.scc import Cycle, CycleDelta, compare_cycles
from caliper.ingest.context import AnalysisContext
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = [
    "ImportGraphData",
    "ImportGraphEngine",
    "base_loader",
    "example_cycle",
    "path_deferred",
    "path_edges",
    "path_lines",
]

Keep = Callable[[str], bool]
Pair = tuple[str, str]


def path_edges(graph: ImportGraph, keep: Keep, *, types: bool = False) -> dict[str, set[str]]:
    """Edges between kept files. ``types`` adds the edges only the type checker sees."""
    paths = graph.modules
    edges = graph.all_edges() if types else graph.edges
    return {
        paths[source]: {paths[t] for t in targets if keep(paths[t])}
        for source, targets in edges.items()
        if keep(paths[source])
    }


def path_lines(graph: ImportGraph) -> dict[Pair, int]:
    """Line of the import behind every edge, keyed by (importer path, imported path)."""
    paths = graph.modules
    return {(paths[s], paths[t]): line for (s, t), line in graph.edge_lines.items()}


def path_deferred(graph: ImportGraph) -> set[Pair]:
    """Edges whose every import is function-level."""
    paths = graph.modules
    return {(paths[s], paths[t]) for s, t in graph.deferred_edges}


def _loop(
    edges: Mapping[str, Collection[str]], members: set[str], first: Pair
) -> list[Pair] | None:
    """The shortest import cycle inside ``members`` that starts with the edge ``first``."""
    start, second = first
    came_from: dict[str, str] = {second: start}
    queue = deque([second])
    while queue:
        node = queue.popleft()
        for target in sorted(edges.get(node, ())):
            if target == start:
                chain = [(node, start)]
                while node != start:
                    chain.append((came_from[node], node))
                    node = came_from[node]
                return chain[::-1]
            if target in members and target not in came_from:
                came_from[target] = node
                queue.append(target)
    return None


def example_cycle(
    edges: Mapping[str, Collection[str]], members: Cycle, through: Collection[Pair] = ()
) -> list[Pair]:
    """One shortest concrete loop of a strongly connected component, as consecutive edges.

    With ``through``, the loop starts with one of those edges (the ones a change added).
    """
    inside = set(members)
    starts = sorted(e for e in through if e[0] in inside and e[1] in inside)[:20]
    if not starts:
        starts = [(members[0], t) for t in sorted(edges.get(members[0], ())) if t in inside]
    loops = [loop for first in starts if (loop := _loop(edges, inside, first))]
    return min(loops, key=lambda loop: (len(loop), loop), default=[])


def base_loader(
    ctx: AnalysisContext, renames: Mapping[str, str]
) -> Callable[[str], ModuleIR | None]:
    """Base modules by base path, taken from the head parse where the content is equal."""

    def load(path: str) -> ModuleIR | None:
        now = renames.get(path, path)
        change = ctx.changes.get(now)
        same = change is None or (
            change.status == "renamed"
            and not (change.added_lines or change.deleted_lines or change.binary)
            and posixpath.splitext(path)[1] == posixpath.splitext(now)[1]
        )
        # None when the head tree has no such file, e.g. it became excluded.
        head = ctx.head_module(now) if same else None
        return head if head is not None else ctx.base_module(path)

    return load


@dataclass
class ImportGraphData:
    head: ImportGraph
    base: ImportGraph | None
    """None outside PR_DIFF."""
    renames: dict[str, str] = field(default_factory=dict)
    """Base path -> head path."""
    unjudged: frozenset[str] = frozenset()
    """Head paths whose base version could not be read, so nothing they import can be
    called new."""
    unparsed: frozenset[str] = frozenset()
    """Files of either tree the parser failed on; the graphs lack their imports."""

    def cycle_delta(self, keep: Keep) -> CycleDelta:
        """Head cycles classified against base cycles, over the kept files."""
        head = path_edges(self.head, keep)
        base = head if self.base is None else path_edges(self.base, keep)
        return compare_cycles(base, head, self.renames)


def _with_builtins(graph: ImportGraph, load: Callable[[str], ModuleIR | None]) -> ImportGraph:
    """Add Node builtins to ``external``, so that a contract can forbid them."""
    found: dict[str, list[tuple[str, ImportIR]]] = {}
    for path in graph.modules.values():
        module = load(path)
        if module is None or module.lang == "python":
            continue
        for item in module.imports:
            name = item.module.removeprefix("node:").split("/")[0]
            if item.module.startswith("node:") or name in _NODE_BUILTINS:
                found.setdefault(name, []).append((path, item))
    for name, uses in found.items():
        graph.external[name] = sorted(
            [*graph.external.get(name, []), *uses], key=lambda u: (u[0], u[1].line, u[1].module)
        )
    return graph


class ImportGraphEngine:
    name = "import_graph"

    def run(self, ctx: AnalysisContext) -> EngineResult[ImportGraphData]:
        started = time.monotonic()
        try:
            data = self._build(ctx)
        except Exception as exc:
            return EngineResult(
                self.name,
                __version__,
                EngineStatus.CRASHED,
                f"{type(exc).__name__}: {exc}",
                int((time.monotonic() - started) * 1000),
            )
        status, detail = EngineStatus.OK, ""
        if data is None:
            status, detail = EngineStatus.SKIPPED, "no supported source files"
        return EngineResult(
            self.name,
            __version__,
            status,
            detail,
            int((time.monotonic() - started) * 1000),
            data,
        )

    def _build(self, ctx: AnalysisContext) -> ImportGraphData | None:
        head_files = ctx.all_source_files()
        base = ctx.base if ctx.mode is Scope.PR_DIFF else None
        base_files = ctx.base_source_files() if base is not None else []
        if not head_files and not base_files:
            return None

        renames = {c.old_path: c.path for c in ctx.changes.values() if c.old_path}
        load_base = base_loader(ctx, renames)
        head = _with_builtins(
            build_import_graph(head_files, ctx.head_module, read=ctx.head.read), ctx.head_module
        )
        old = None
        unjudged: set[str] = set()
        if base is not None:
            old = _with_builtins(
                build_import_graph(base_files, load_base, read=base.read), load_base
            )
            unjudged = {renames.get(p, p) for p in base_files if load_base(p) is None}
        failed = ctx.parse_failures
        unparsed = failed & (set(head_files) | set(base_files))
        return ImportGraphData(head, old, renames, frozenset(unjudged), frozenset(unparsed))
