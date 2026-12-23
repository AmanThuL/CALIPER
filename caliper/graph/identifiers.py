"""Identifiers whose spelling differs from the name the language uses.

Python compares identifiers in NFKC form, so a mathematical italic ``s`` is an ``s``.
JavaScript and TypeScript allow ``\\u0069`` in an identifier for ``i``. The source is
rewritten to the real names before anything looks at it. No identifier contains a line
break, so line numbers stay valid; columns do not.
"""

from __future__ import annotations

import re
import unicodedata

from tree_sitter import Tree

from caliper.graph import syntax
from caliper.graph.ir import Alias

_ESCAPE = re.compile(r"\\u(?:([0-9a-fA-F]{4})|\{([0-9a-fA-F]{1,6})\})")
_ECMA_KINDS = (
    "identifier",
    "property_identifier",
    "private_property_identifier",
    "shorthand_property_identifier",
    "shorthand_property_identifier_pattern",
    "statement_identifier",
)


def _unescape(match: re.Match[str]) -> str:
    code = int(match[1] or match[2], 16)
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return match[0]
    return chr(code)


def _real_name(grammar: str, written: str) -> str:
    if grammar == "python":
        return unicodedata.normalize("NFKC", written)
    return _ESCAPE.sub(_unescape, written)


def _may_have_aliases(grammar: str, source: bytes) -> bool:
    if grammar == "python":
        return not source.isascii() and not unicodedata.is_normalized(
            "NFKC", source.decode("utf-8", "replace")
        )
    return b"\\u" in source


def _pattern(grammar: str) -> str:
    if grammar == "python":
        return "(identifier) @name"
    kinds = [*_ECMA_KINDS, *(() if grammar == "javascript" else ("type_identifier",))]
    return "[" + " ".join(f"({kind})" for kind in kinds) + "] @name"


def resolve_names(grammar: str, source: bytes, tree: Tree) -> tuple[bytes, Tree, tuple[Alias, ...]]:
    """The source with real names, its tree, and the identifiers that were respelt."""
    if not _may_have_aliases(grammar, source):
        return source, tree, ()
    aliases = []
    pieces = []
    position = 0
    for node, _ in syntax.ordered(syntax.captures(grammar, _pattern(grammar), tree.root_node)):
        written = syntax.text(node)
        name = _real_name(grammar, written)
        if name == written or node.start_byte < position:
            continue
        aliases.append(Alias(syntax.start_line(node), written, name))
        pieces += [source[position : node.start_byte], name.encode()]
        position = node.end_byte
    if not aliases:
        return source, tree, ()
    resolved = b"".join([*pieces, source[position:]])
    reparsed = syntax.parse_tree(grammar, resolved)
    if reparsed.root_node.has_error and not tree.root_node.has_error:
        # An escaped name can equal a keyword, which only the original tells apart.
        return source, tree, tuple(aliases)
    return resolved, reparsed, tuple(aliases)
