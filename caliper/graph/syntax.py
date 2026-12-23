"""Shared tree-sitter plumbing: grammars, per-thread parsers, compiled queries."""

from __future__ import annotations

import threading
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Sequence
from functools import cache

import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser, Query, QueryCursor, Tree

# Tree-sitter's query cursor turns quadratic past a nesting depth of 65,535 and on error
# nodes with many children, and nested names are quadratic by nature. Real sources stay far
# below these limits: the deepest of 60,000 open-source files is 406 levels, and the largest
# file under the default size limit has 672,000 nodes.
MAX_DEPTH = 4_000
MAX_NODES = 1_500_000
_MAX_ERROR_WIDTH = 10_000
_DEPTH_STEP = 256

_BOM = b"\xef\xbb\xbf"
_BLANK = bytes(10 if byte == 10 else 32 for byte in range(256))
_local = threading.local()


@cache
def language(grammar: str) -> Language:
    factories = {
        "python": tree_sitter_python.language,
        "javascript": tree_sitter_javascript.language,
        "typescript": tree_sitter_typescript.language_typescript,
        "tsx": tree_sitter_typescript.language_tsx,
    }
    return Language(factories[grammar]())


def parse_tree(grammar: str, source: bytes) -> Tree:
    """Parse with a parser private to the calling thread (parsers are not thread-safe)."""
    parsers: dict[str, Parser] | None = getattr(_local, "parsers", None)
    if parsers is None:
        parsers = _local.parsers = {}
    parser = parsers.get(grammar)
    if parser is None:
        parser = parsers[grammar] = Parser(language(grammar))
    return parser.parse(source)


class TooComplexError(ValueError):
    """A source file that would take unreasonably long to analyse."""


def check_budget(root: Node) -> None:
    """Raise :class:`TooComplexError` for a tree outside the analysis budget.

    The budget counts nodes and levels rather than time, so that a file is judged the same
    way on every machine. In pre-order, depth grows by at most one per node: looking at
    every 256th node misses at most 255 levels.
    """
    nodes = root.descendant_count
    if nodes > MAX_NODES:
        raise TooComplexError(f"{nodes} syntax nodes (limit {MAX_NODES})")
    if nodes <= MAX_DEPTH:
        return
    cursor = root.walk()
    for index in range(0, nodes, _DEPTH_STEP):
        cursor.goto_descendant(index)
        if cursor.depth > MAX_DEPTH:
            raise TooComplexError(f"code nested more than {MAX_DEPTH} levels deep")


def is_wreck(root: Node) -> bool:
    """Whether error recovery gave up on a large part of the file."""
    pending = [root] if root.has_error else []
    while pending:
        node = pending.pop()
        if node.is_error and node.child_count > _MAX_ERROR_WIDTH:
            return True
        pending.extend(child for child in node.children if child.has_error)
    return False


@cache
def compiled(grammar: str, pattern: str) -> Query:
    return Query(language(grammar), pattern)


def captures(grammar: str, pattern: str, node: Node) -> dict[str, list[Node]]:
    return QueryCursor(compiled(grammar, pattern)).captures(node)


def ordered(found: dict[str, list[Node]], *names: str) -> list[tuple[Node, str]]:
    """Captured nodes in pre-order (an enclosing node always precedes its content)."""
    keep = names or tuple(found)
    items = [
        (node.start_byte, -node.end_byte, name, node)
        for name in keep
        for node in found.get(name, ())
    ]
    items.sort(key=lambda item: item[:3])
    return [(node, name) for _, _, name, node in items]


def text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def start_line(node: Node) -> int:
    return node.start_point[0] + 1


def end_line(node: Node) -> int:
    row, column = node.end_point
    # A node that ends with a newline stops at column 0 of the following row.
    return row if column == 0 and row > node.start_point[0] else row + 1


def body_sloc(node: Node, ordered_code_lines: list[int]) -> int:
    """Code lines within the ``body`` of a definition."""
    body = node.child_by_field_name("body")
    if body is None:
        return 0
    first = bisect_left(ordered_code_lines, start_line(body))
    return bisect_right(ordered_code_lines, end_line(body)) - first


def meets(ordered_lines: Sequence[int], first: int, last: int) -> bool:
    """Whether a sorted list of lines has one in the inclusive range."""
    index = bisect_left(ordered_lines, first)
    return index < len(ordered_lines) and ordered_lines[index] <= last


def span(node: Node) -> tuple[int, int]:
    return node.start_byte, node.end_byte


def named(node: Node) -> list[Node]:
    """Named children without comments."""
    return [child for child in node.named_children if child.type != "comment"]


def has_token(node: Node, token: str) -> bool:
    return any(child.type == token for child in node.children)


def code_lines(source: bytes, noncode: Iterable[tuple[int, int]]) -> frozenset[int]:
    """Lines that still hold something once comment and docstring spans are blanked."""
    masked = bytearray(source)
    if masked.startswith(_BOM):
        masked[: len(_BOM)] = b" " * len(_BOM)
    for start, end in noncode:
        masked[start:end] = masked[start:end].translate(_BLANK)
    return frozenset(number for number, line in enumerate(masked.split(b"\n"), 1) if line.strip())
