"""Engine ``import_graph``: the internal import graph of the head tree and of the base tree.

Shared by MCD, DEP and AEI. Graphs cover every supported, non-excluded source file,
tests included; each metric narrows them with a ``keep`` predicate. Everything a metric
reads from here is keyed by repository path, because Python module ids depend on where
source roots are found and may differ between base and head.

A base file whose content equals a head file (unchanged, or renamed without edits) is
not parsed again. Module resolution depends on the set of files, so edges are always
resolved per tree. What an old import resolves to can therefore change without anybody
touching it, for example when an ``__init__.py`` or a path alias is added. Such an edge is
not new: when both the statement and its target existed at base, the edge is entered in
the base graph as well.
"""

from __future__ import annotations

import posixpath
import time
from collections import deque
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from functools import cache

from packaging.utils import canonicalize_name

from caliper._version import __version__
from caliper.engines.base import EngineResult
from caliper.graph.imports import NODE_BUILTINS, build_import_graph
from caliper.graph.ir import ImportGraph, ImportIR, ModuleIR
from caliper.graph.scc import Cycle, CycleDelta, compare_cycles
from caliper.ingest.context import AnalysisContext
from caliper.ingest.manifests import SourceKind, manifest_kind, parse_manifests
from caliper.ingest.snapshot import Snapshot
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = [
    "ImportGraphData",
    "ImportGraphEngine",
    "atoms",
    "base_loader",
    "example_cycle",
    "path_deferred",
    "path_edges",
    "path_lines",
    "path_uses",
]

Keep = Callable[[str], bool]
Pair = tuple[str, str]
Load = Callable[[str], ModuleIR | None]
Atom = tuple[int, str, str]
"""One imported name as written: level, module, name ("" for the module itself)."""

_PYTHON_MANIFESTS = frozenset(
    {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "requirements", "constraints"}
)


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


def path_uses(graph: ImportGraph) -> dict[Pair, list[ImportIR]]:
    """The statements behind every edge, keyed like :func:`path_lines`."""
    paths = graph.modules
    return {(paths[s], paths[t]): items for (s, t), items in graph.uses.items()}


def path_deferred(graph: ImportGraph) -> set[Pair]:
    """Edges whose every import is function-level."""
    paths = graph.modules
    return {(paths[s], paths[t]) for s, t in graph.deferred_edges}


def atoms(items: Iterable[ImportIR]) -> set[Atom]:
    """What import statements say, one entry per imported name."""
    return {(i.level, i.module, name) for i in items for name in i.names or ("",)}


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
    ctx: AnalysisContext,
    renames: Mapping[str, str],
    *,
    load_head: Load | None = None,
    load_base: Load | None = None,
) -> Load:
    """Base modules by base path, taken from the head parse where the content is equal."""
    head_fn = load_head or ctx.head_module
    base_fn = load_base or ctx.base_module

    def load(path: str) -> ModuleIR | None:
        now = renames.get(path, path)
        change = ctx.changes.get(now)
        same = change is None or (
            change.status == "renamed"
            and not (change.added_lines or change.deleted_lines or change.binary)
            and posixpath.splitext(path)[1] == posixpath.splitext(now)[1]
        )
        # None when the head tree has no such file, e.g. it became excluded.
        head = head_fn(now) if same else None
        return head if head is not None else base_fn(path)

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
    """Files of either tree the parser failed on, and configuration files that the change
    made too large or too deep to read; the graphs lack the imports they decide."""
    statements: dict[str, tuple[set[Atom], set[Atom]]] = field(default_factory=dict)
    """What each changed head file already imported at base, and which of it at run time;
    empty for an added file."""

    def is_old(self, source: str, items: Iterable[ImportIR], *, runtime: bool = False) -> bool:
        """Whether a head file had one of these import statements at base."""
        if source not in self.statements:
            return True
        return not self.statements[source][runtime].isdisjoint(atoms(items))

    def cycle_delta(self, keep: Keep) -> CycleDelta:
        """Head cycles classified against base cycles, over the kept files."""
        head = path_edges(self.head, keep)
        base = head if self.base is None else path_edges(self.base, keep)
        return compare_cycles(base, head, self.renames)


def _with_builtins(graph: ImportGraph, load: Load) -> ImportGraph:
    """Add Node builtins to ``external``, so that a contract can forbid them."""
    found: dict[str, list[tuple[str, ImportIR]]] = {}
    for path in graph.modules.values():
        module = load(path)
        if module is None or module.lang == "python":
            continue
        for item in module.imports:
            name = item.module.removeprefix("node:").split("/")[0]
            if item.module.startswith("node:") or name in NODE_BUILTINS:
                found.setdefault(name, []).append((path, item))
    for name, uses in found.items():
        graph.external[name] = sorted(
            [*graph.external.get(name, []), *uses], key=lambda u: (u[0], u[1].line, u[1].module)
        )
    return graph


def _third_party(
    files: Iterable[str], read: Callable[[str], bytes | None]
) -> Callable[[str], bool]:
    """Whether a top-level Python module carries the name of a declared dependency."""
    paths = [p for p in files if manifest_kind(p) in _PYTHON_MANIFESTS]

    @cache
    def declared() -> set[str]:
        found = parse_manifests(paths, read)
        elsewhere = {
            d.name
            for d in found.declarations
            if d.ecosystem == "pypi" and d.kind is not SourceKind.LOCAL
        }
        return elsewhere - {name for ecosystem, name in found.local_names if ecosystem == "pypi"}

    return lambda name: canonicalize_name(name) in declared()


def _carry_over(data: ImportGraphData, base: ImportGraph, base_paths: Mapping[str, str]) -> None:
    """Enter in the base graph what only a changed resolution makes visible at head.

    ``base_paths`` maps the head path of every base file to its base path.
    """
    head = data.head
    ids = {path: module_id for module_id, path in base.modules.items()}
    for (head_source, head_target), items in sorted(head.uses.items()):
        path = head.modules[head_source]
        old_source = base_paths.get(path)
        old_target = base_paths.get(head.modules[head_target])
        if old_source is None or old_target is None:
            continue
        source, target = ids[old_source], ids[old_target]
        runtime = head_target in head.edges[head_source]
        if target in base.edges[source]:
            continue
        if runtime and data.is_old(path, [i for i in items if not i.type_only], runtime=True):
            base.edges[source].add(target)
        elif data.is_old(path, items):
            base.type_edges.setdefault(source, set()).add(target)
        else:
            continue
        base.uses.setdefault((source, target), items)
        base.edge_lines.setdefault((source, target), head.edge_lines[head_source, head_target])
    for name, uses in sorted(head.external.items()):
        known = {path for path, _ in base.external.get(name, ())}
        for path, item in uses:
            old_source = base_paths.get(path)
            if old_source is None or old_source in known or not data.is_old(path, [item]):
                continue
            base.external.setdefault(name, []).append((old_source, item))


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
        load_base = base_loader(
            ctx, renames, load_head=ctx.head_imports, load_base=ctx.base_imports
        )
        limit = ctx.policy.limits.max_file_bytes

        def graph(snapshot: Snapshot, files: list[str], load: Load) -> ImportGraph:
            found = build_import_graph(
                files,
                load,
                read=snapshot.read,
                third_party=_third_party(snapshot.files(), snapshot.read),
                max_config_bytes=limit,
            )
            return _with_builtins(found, load)

        data = ImportGraphData(graph(ctx.head, head_files, ctx.head_imports), None, renames)
        unread = set(data.head.unread_configs)
        if base is not None:
            data.base = graph(base, base_files, load_base)
            unread -= {renames.get(p, p) for p in data.base.unread_configs}
            data.unjudged = frozenset(renames.get(p, p) for p in base_files if load_base(p) is None)
            data.statements = self._statements(ctx, load_base)
            _carry_over(data, data.base, {renames.get(p, p): p for p in base_files})
        else:
            unread = set()
        failed = ctx.parse_failures & {*head_files, *base_files}
        data.unparsed = frozenset(failed | unread)
        return data

    @staticmethod
    def _statements(
        ctx: AnalysisContext, load_base: Load
    ) -> dict[str, tuple[set[Atom], set[Atom]]]:
        found = {}
        for path in ctx.changes:
            old = ctx.base_path(path)
            module = load_base(old) if old is not None else None
            imports = module.imports if module else []
            found[path] = atoms(imports), atoms(i for i in imports if not i.type_only)
        return found
