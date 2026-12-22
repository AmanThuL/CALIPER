"""Strongly connected components and the difference between two cycle sets."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

Edges = Mapping[str, Iterable[str]]
Cycle = tuple[str, ...]


def strongly_connected(edges: Edges) -> list[Cycle]:
    """Components of two or more nodes (iterative Tarjan); members and list are sorted."""
    graph = {node: sorted(set(targets)) for node, targets in edges.items()}
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    found: list[Cycle] = []
    for root in sorted(graph):
        if root in index:
            continue
        work = [(root, 0)]
        while work:
            node, position = work.pop()
            if position == 0:
                index[node] = low[node] = len(index)
                stack.append(node)
                on_stack.add(node)
            targets = graph.get(node, [])
            while position < len(targets):
                target = targets[position]
                position += 1
                if target not in index:
                    work.append((node, position))
                    work.append((target, 0))
                    break
                if target in on_stack:
                    low[node] = min(low[node], index[target])
            else:
                if low[node] == index[node]:
                    component: list[str] = []
                    while not component or component[-1] != node:
                        component.append(stack.pop())
                        on_stack.discard(component[-1])
                    if len(component) > 1:
                        found.append(tuple(sorted(component)))
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
    return sorted(found)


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
