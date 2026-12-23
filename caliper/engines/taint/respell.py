"""Source rewritten so that the pattern engine sees what the interpreter sees.

semgrep-core compares names as they are written and rejects a few valid constructs. The
copy it gets spells names the way the language resolves them. Lines never move.
"""

from __future__ import annotations

import encodings.aliases
import re
from collections.abc import Callable, Iterator

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.graph import syntax
from caliper.graph.identifiers import resolve_names
from caliper.ingest.obscured import declared_codec

__all__ = ["respell"]

_Edit = tuple[int, int, bytes]
_IDENTIFIER = re.compile(r"^[A-Za-z_$][\w$]*$")
_KEYWORDS = frozenset(
    [
        "False",
        "None",
        "True",
        "and",
        "as",
        "assert",
        "async",
        "await",
        "break",
        "class",
        "continue",
        "def",
        "del",
        "elif",
        "else",
        "except",
        "finally",
        "for",
        "from",
        "global",
        "if",
        "import",
        "in",
        "is",
        "lambda",
        "nonlocal",
        "not",
        "or",
        "pass",
        "raise",
        "return",
        "try",
        "while",
        "with",
        "yield",
    ]
)
# The core reads these itself. Multi-byte codecs of legacy files matter for their strings.
_PLAIN_CODECS = frozenset({"utf_8", "utf_8_sig", "ascii"})
_TEXT_CODECS = frozenset(encodings.aliases.aliases.values()) - {
    *("base64_codec", "bz2_codec", "hex_codec", "quopri_codec", "rot_13", "uu_codec"),
    *("zlib_codec", "mbcs"),
}


def _decoded(source: bytes) -> bytes:
    """Python source in UTF-8, if it declares another encoding."""
    declared = declared_codec(source)
    if declared is None or declared[1] in _PLAIN_CODECS or declared[1] not in _TEXT_CODECS:
        return source
    try:
        text = source.decode(declared[1]).encode()
    except (UnicodeError, LookupError):
        return source
    # An encoded line break would move every line behind it. CFG-003 reports such a file.
    return text if text.count(b"\n") == source.count(b"\n") else source


def _replace(node: Node, text: str) -> _Edit:
    breaks = t.text(node).count("\n")
    return node.start_byte, node.end_byte, (text + "\n" * breaks).encode()


# -- Python ------------------------------------------------------------------


def _mapping_patterns(root: Node) -> Iterator[_Edit]:
    """``{**rest}``, ``{K.A: x}`` and ``{"a" "b": x}`` in a ``case`` are syntax errors to the
    core. Which key is asked for does not matter to any rule; the names it binds do."""
    for pattern in syntax.captures("python", "(dict_pattern) @p", root).get("p", ()):
        for child in pattern.named_children:
            if child.type == "splat_pattern":
                yield (
                    child.start_byte,
                    child.end_byte,
                    f'"**": {t.text(t.named(child)[0])}'.encode(),
                )
        for key in pattern.children_by_field_name("key"):
            if key.type in ("dotted_name", "concatenated_string"):
                yield _replace(key, '"key"')


def _keyword_dictionaries(root: Node) -> Iterator[_Edit]:
    """``f(**{"shell": True})`` is ``f(shell=True)``."""
    query = "(argument_list (dictionary_splat (dictionary) @d) @p)"
    for splat in syntax.captures("python", query, root).get("p", ()):
        pairs = t.named(t.named(splat)[0])
        keywords = []
        for pair in pairs:
            key, value = t.literal(t.field(pair, "key")), t.field(pair, "value")
            if key is None or value is None or not _IDENTIFIER.match(key) or key in _KEYWORDS:
                break
            keywords.append(f"{key}={t.text(value)}")
        else:
            text = ", ".join(keywords)
            breaks = t.text(splat).count("\n") - text.count("\n")
            if keywords:
                yield splat.start_byte, splat.end_byte, (text + "\n" * breaks).encode()


def _constant_getattr(root: Node) -> Iterator[_Edit]:
    """``getattr(os, "system")(x)`` is ``os.system(x)``."""
    for call in syntax.captures("python", "(call function: (call) @f)", root).get("f", ()):
        given = t.arguments(call)
        if t.call_name(call) != "getattr" or len(given) != 2:
            continue
        name = t.literal(given[1])
        if name is not None and _IDENTIFIER.match(name) and t.path_of(given[0]) is not None:
            yield _replace(call, f"{t.text(given[0])}.{name}")


# Type parameters with a default (PEP 696). Lines with brackets inside are left alone.
_TYPE_DEFAULTS = re.compile(
    rb"^([ \t]*(?:class|def|async[ \t]+def|type)[ \t]+\w+\[)([^\[\]()\n]*=[^\[\]()\n]*)(\])",
    re.MULTILINE,
)


def _without_defaults(match: re.Match[bytes]) -> bytes:
    return match[1] + re.sub(rb"[ \t]*=[^,]*", b"", match[2]) + match[3]


# -- JavaScript and TypeScript -----------------------------------------------

_SPECIFIER = re.compile(
    rb"""(\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)(["'])(node:[a-z_/]+|fs/promises|fs-extra)\2"""
)
_DEFAULT_IMPORT = re.compile(
    rb"""^([ \t]*)import[ \t]+([A-Za-z_$][\w$]*)([ \t]*,[ \t]*(\{[^}\n]*\}))?[ \t]+from[ \t]+(["'](?:fs|child_process|jsonwebtoken)["'])""",
    re.MULTILINE,
)
_TYPE_REEXPORT = re.compile(rb"^([ \t]*export[ \t]+)type([ \t]*\*)", re.MULTILINE)


def _specifier(match: re.Match[bytes]) -> bytes:
    name = match[3].removeprefix(b"node:")
    if name in (b"fs/promises", b"fs-extra"):
        name = b"fs"
    return match[1] + match[2] + name + match[2]


def _default_import(match: re.Match[bytes]) -> bytes:
    indent, name, _, named, module = match.groups()
    out = indent + b"import * as " + name + b" from " + module
    return out + (b"; import " + named + b" from " + module if named else b"")


def _computed_methods(root: Node, grammar: str) -> Iterator[_Edit]:
    """``cp["exec"](x)`` is ``cp.exec(x)``."""
    query = "(call_expression function: (subscript_expression) @f)"
    for target in syntax.captures(grammar, query, root).get("f", ()):
        owner, index = t.field(target, "object"), t.field(target, "index")
        name = t.literal(index)
        if owner is None or name is None or not _IDENTIFIER.match(name):
            continue
        breaks = t.text(target).count("\n") - t.text(owner).count("\n")
        yield owner.end_byte, target.end_byte, (("\n" * breaks) + f".{name}").encode()


# -- putting it together -----------------------------------------------------


def _apply(source: bytes, edits: list[_Edit]) -> bytes:
    pieces, position = [], 0
    for start, end, text in sorted(edits):
        if start < position:
            continue  # inside an earlier edit: left for the next round
        pieces += [source[position:start], text]
        position = end
    return b"".join([*pieces, source[position:]])


def _rewrite(grammar: str, source: bytes, passes: list[Callable[[Node], Iterator[_Edit]]]) -> bytes:
    for _ in range(4):  # an edit can hide another one, `**{"a": f(**{...})}`
        tree = syntax.parse_tree(grammar, source)
        if syntax.is_wreck(tree.root_node):
            break
        edits = [edit for find in passes for edit in find(tree.root_node)]
        if not edits:
            break
        source = _apply(source, edits)
    return source


def respell(grammar: str, source: bytes) -> bytes:
    """The copy of a file that the engine analyses."""
    if grammar == "python":
        source = _decoded(source)
    if not source.isascii() or b"\\u" in source:
        tree = syntax.parse_tree(grammar, source)
        if not syntax.is_wreck(tree.root_node):
            source = resolve_names(grammar, source, tree)[0]
    passes: list[Callable[[Node], Iterator[_Edit]]] = []
    if grammar == "python":
        source = _TYPE_DEFAULTS.sub(_without_defaults, source)
        if b"case" in source:
            passes.append(_mapping_patterns)
        if b"**{" in source or b"** {" in source:
            passes.append(_keyword_dictionaries)
        if b"getattr" in source:
            passes.append(_constant_getattr)
    else:
        source = _DEFAULT_IMPORT.sub(_default_import, _SPECIFIER.sub(_specifier, source))
        source = _TYPE_REEXPORT.sub(rb"\1    \2", source)
        if re.search(rb"\[\s*[\"'`]\w+[\"'`]\s*\]\s*\(", source):
            passes.append(lambda root: _computed_methods(root, grammar))
    return _rewrite(grammar, source, passes) if passes else source
