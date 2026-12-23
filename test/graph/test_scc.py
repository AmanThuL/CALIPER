from __future__ import annotations

import time

from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.graph import compare_cycles, net_new_cycles, strongly_connected


def naive(edges: dict[str, set[str]]) -> list[tuple[str, ...]]:
    nodes = set(edges) | {t for targets in edges.values() for t in targets}

    def reachable(start: str) -> set[str]:
        seen, pending = set(), [start]
        while pending:
            for target in edges.get(pending.pop(), ()):
                if target not in seen:
                    seen.add(target)
                    pending.append(target)
        return seen

    reach = {node: reachable(node) for node in nodes}
    components = {tuple(sorted({a} | {b for b in reach[a] if a in reach[b]})) for a in nodes}
    return sorted(c for c in components if len(c) > 1)


_names = st.sampled_from("abcdefghij")


@settings(max_examples=400)
@given(st.dictionaries(_names, st.sets(_names, max_size=4), max_size=10))
def test_tarjan_matches_naive_reachability(edges):
    assert strongly_connected(edges) == naive(edges)


def test_long_chain_does_not_recurse():
    size = 50_000
    edges = {f"{i:06}": {f"{(i + 1) % size:06}"} for i in range(size)}
    assert len(strongly_connected(edges)[0]) == size


def test_self_loop_is_not_a_cycle():
    assert strongly_connected({"a": {"a"}}) == []


def ring(*nodes: str) -> dict[str, set[str]]:
    return {node: {nodes[(i + 1) % len(nodes)]} for i, node in enumerate(nodes)}


def test_new_grown_and_resolved_cycles():
    base = ring("a", "b")
    assert net_new_cycles(base, base) == []
    assert net_new_cycles({}, base) == [("a", "b")]

    grown = compare_cycles(base, ring("a", "b", "c"))
    assert (grown.new, grown.grown, grown.resolved) == ([], [("a", "b", "c")], [])

    replaced = compare_cycles(base, ring("a", "c"))
    assert (replaced.new, replaced.resolved) == ([("a", "c")], [("a", "b")])

    split = compare_cycles(ring("a", "b", "c", "d"), ring("a", "b") | ring("c", "d"))
    assert (split.new, split.grown, split.resolved) == ([], [], [])

    merged = compare_cycles(ring("a", "b") | ring("c", "d"), ring("a", "b", "c", "d"))
    assert (merged.new, merged.grown) == ([], [])


def test_renames_inside_a_cycle():
    base, head = ring("a", "b"), ring("a", "b2")
    assert net_new_cycles(base, head) == [("a", "b2")]
    assert net_new_cycles(base, head, {"b": "b2"}) == []
    assert net_new_cycles(ring("a", "b", "c"), ring("a", "b2", "c")) == []


@given(st.dictionaries(_names, st.sets(_names, max_size=4), max_size=10))
def test_unchanged_graph_has_no_delta(edges):
    delta = compare_cycles(edges, edges)
    assert (delta.new, delta.grown, delta.resolved) == ([], [], [])


def test_comparing_many_cycles_takes_linear_time():
    pairs = {f"a{n}": {f"b{n}"} for n in range(10_000)} | {
        f"b{n}": {f"a{n}"} for n in range(10_000)
    }
    started = time.process_time()
    delta = compare_cycles(pairs, {**pairs, "x": {"y"}, "y": {"x"}})
    assert (delta.new, delta.grown, delta.resolved) == ([("x", "y")], [], [])
    assert time.process_time() - started < 5
