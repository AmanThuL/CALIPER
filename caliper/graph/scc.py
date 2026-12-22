"""Strongly connected components and the difference between two cycle sets."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass

Edges = Mapping[str, Iterable[str]]
Cycle = tuple[str, ...]


class _Tarjan:
    """Tarjan's algorithm with an explicit work stack instead of recursion."""

    def __init__(self, edges: Edges) -> None:
        self.graph = {node: sorted(set(targets)) for node, targets in edges.items()}
        self.index: dict[str, int] = {}
        self.low: dict[str, int] = {}
        self.stack: list[str] = []
        self.on_stack: set[str] = set()
        self.found: list[Cycle] = []

    def discover(self, node: str) -> tuple[str, Iterator[str]]:
        self.index[node] = self.low[node] = len(self.index)
        self.stack.append(node)
        self.on_stack.add(node)
        return node, iter(self.graph.get(node, ()))

    def next_unvisited(self, node: str, targets: Iterator[str]) -> str | None:
        for target in targets:
            if target not in self.index:
                return target
            if target in self.on_stack:
                self.low[node] = min(self.low[node], self.index[target])
        return None

    def close(self, node: str) -> None:
        """Pop the component rooted at ``node``."""
        component: list[str] = []
        while not component or component[-1] != node:
            component.append(self.stack.pop())
            self.on_stack.discard(component[-1])
        if len(component) > 1:
            self.found.append(tuple(sorted(component)))

    def search(self, root: str) -> None:
        work = [self.discover(root)]
        while work:
            node, targets = work[-1]
            child = self.next_unvisited(node, targets)
            if child is not None:
                work.append(self.discover(child))
                continue
            work.pop()
            if self.low[node] == self.index[node]:
                self.close(node)
            if work:
                parent = work[-1][0]
                self.low[parent] = min(self.low[parent], self.low[node])


def strongly_connected(edges: Edges) -> list[Cycle]:
    """Components of two or more nodes (iterative Tarjan); members and list are sorted."""
    tarjan = _Tarjan(edges)
    for root in sorted(tarjan.graph):
        if root not in tarjan.index:
            tarjan.search(root)
    return sorted(tarjan.found)


@dataclass(frozen=True)
class CycleDelta:
    new: list[Cycle]  # head cycles that continue no base cycle
    grown: list[Cycle]  # head cycles continuing a base cycle but with other members added
    resolved: list[Cycle]  # base cycles (in head names) that no head cycle continues


def compare_cycles(
    base_edges: Edges, head_edges: Edges, renames: Mapping[str, str] | None = None
) -> CycleDelta:
    """Classify head cycles against base cycles.

    A head cycle *continues* a base cycle when the two share at least two modules,
    after mapping base ids through ``renames`` (base id -> head id). So adding a
    module to a tangle, renaming one inside a tangle of three or more, merging two
    tangles or splitting one are not new cycles, while a loop that has at most one
    module in common with every old one is new. Without rename information, renaming
    one side of a two-module cycle reads as a new cycle.
    """
    renames = renames or {}
    base = [tuple(sorted(renames.get(m, m) for m in c)) for c in strongly_connected(base_edges)]
    head = strongly_connected(head_edges)

    def continues(one: Cycle, other: Cycle) -> bool:
        return len(set(one) & set(other)) >= 2

    new: list[Cycle] = []
    grown: list[Cycle] = []
    for cycle in head:
        previous = [old for old in base if continues(cycle, old)]
        if not previous:
            new.append(cycle)
        elif not set(cycle) <= set().union(*previous):
            grown.append(cycle)
    resolved = [old for old in base if not any(continues(old, cycle) for cycle in head)]
    return CycleDelta(new, grown, sorted(resolved))


def net_new_cycles(
    base_edges: Edges, head_edges: Edges, renames: Mapping[str, str] | None = None
) -> list[Cycle]:
    """Head cycles introduced since base; see :func:`compare_cycles` for the rule."""
    return compare_cycles(base_edges, head_edges, renames).new
