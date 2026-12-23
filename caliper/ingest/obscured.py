"""Source whose text does not read as it executes.

People, parsers and rules all read the text of a file. These tricks make the interpreter
run something else, so each of them is a reason for a person to look, whatever else the
analysis says about the file.
"""

from __future__ import annotations

import encodings.aliases
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from caliper.graph.ir import Alias

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

# Python ends a line at a lone CR; git, editors and tree-sitter do not. One that is
# followed by a line end or by nothing hides nothing.
_LONE_CR = re.compile(rb"\r(?![\r\n]|\Z)")
# The embedding, override and isolate characters U+202A-202E and U+2066-2069 reorder the
# text around them on screen ("Trojan Source", CVE-2021-42574).
_BIDI = re.compile(rb"\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]")

# PEP 263, as in the reference implementation.
_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)")
# Python reads `utf-8-unix`, as Emacs writes it, as `utf-8`.
_EDITOR_SUFFIX = re.compile(r"^(utf_8|latin_1|iso_8859_1|iso_latin_1)_.*$")
_BLANK = re.compile(rb"^[ \t\f]*(?:[#\r\n]|$)")
# Codecs that read every ASCII byte as itself and never join two bytes: what they do to
# the other bytes cannot change the structure of the program.
_READABLE = re.compile(
    r"utf_8(_sig)?|ascii|latin_1|iso8859_\d+|koi8_[rtu]|kz1048|ptcp154|tis_620|hp_roman8|"
    r"mac_\w+|cp(?!037$|273$|424$|500$|875$|932$|949$|950$|1026$|1140$|65001$)\d+"
)
# Multi-byte codecs of legacy source files. They read a line break as a line break.
_LEGACY = re.compile(r"big5(hkscs)?|cp9(32|49|50)|euc_\w+|gb\w+|johab|shift_jis\w*")


@dataclass(frozen=True, order=True)
class Obscured:
    path: str
    line: int
    kind: str
    """``carriage_return``, ``encoding``, ``identifier`` or ``bidi``."""
    detail: str


def declared_codec(source: bytes) -> tuple[int, str] | None:
    """Line and normalised name of the encoding a Python file declares."""
    for number, line in enumerate(source.removeprefix(b"\xef\xbb\xbf").split(b"\n", 2)[:2], 1):
        if found := _COOKIE.match(line):
            # Looked up in the alias table alone: codecs.lookup() would import a module
            # named by the analysed file.
            name = encodings.normalize_encoding(found[1].decode("ascii")).lower()
            name = _EDITOR_SUFFIX.sub(r"\1", name)
            return number, encodings.aliases.aliases.get(name, name)
        if not _BLANK.match(line):
            return None
    return None


def _line_of(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1


def _hides_ascii(alias: Alias) -> bool:
    """Whether a name that looks foreign is, at least in part, an ASCII name.

    Composed accents and the micro sign change under NFKC as well, but they are read as
    what they are, and no rule looks for them.
    """
    return any(
        ord(c) > 127 and any(ord(n) < 128 for n in unicodedata.normalize("NFKC", c))
        for c in alias.written
    )


def _encoding(
    source: bytes, before: bytes | None, added: frozenset[int]
) -> Iterator[tuple[int, str]]:
    declared = declared_codec(source)
    if declared is None or _READABLE.fullmatch(declared[1]):
        return
    line, codec = declared
    known = declared_codec(before) if before else None
    if known is None or known[1] != codec:
        yield line, f"declares the encoding {codec}, and is read as UTF-8 by everything but Python"
    elif added and not _LEGACY.fullmatch(codec):
        yield (
            min(added),
            f"changes text that Python decodes as {codec} (declared on line {line}), which can "
            "turn a comment into code",
        )


def _describe(char: bytes) -> str:
    return f"U+{ord(char.decode()):04X}"


def _in_file(
    language: str, source: bytes, aliases: tuple[Alias, ...]
) -> Iterator[tuple[int, str, str]]:
    for match in _BIDI.finditer(source):
        yield (
            _line_of(source, match.start()),
            "bidi",
            f"contains the bidirectional control character {_describe(match[0])}, which shows "
            "the text in another order than it is executed",
        )
    if language == "python":
        for match in _LONE_CR.finditer(source):
            yield (
                _line_of(source, match.start()),
                "carriage_return",
                "contains a carriage return without a line feed: Python starts a new line "
                "there, viewers and analysers do not",
            )
    for alias in aliases:
        if language != "python":
            yield (
                alias.line,
                "identifier",
                f"writes the identifier {alias.name!r} with escapes: {alias.written}",
            )
        elif _hides_ascii(alias):
            points = " ".join(f"U+{ord(c):04X}" for c in alias.written if ord(c) > 127)
            yield (
                alias.line,
                "identifier",
                f"writes the identifier {alias.name!r} with look-alike characters ({points})",
            )


def obscured_sources(ctx: AnalysisContext) -> list[Obscured]:
    """What the change itself introduces, one entry per line and kind, sorted."""
    found: dict[tuple[str, int, str], Obscured] = {}
    for path in ctx.scoped_files():
        language = ctx.language(path)
        if language is None or ctx.is_excluded(path):
            continue
        source = ctx.head.read(path)
        if source is None or len(source) > ctx.policy.limits.max_file_bytes:
            continue
        module = ctx.head_module(path)
        aliases = module.aliases if module is not None else ()
        added = ctx.changed_lines(path)
        for line, kind, detail in _in_file(language, source, aliases):
            if line in added:
                found.setdefault((path, line, kind), Obscured(path, line, kind, detail))
        if language == "python":
            old = ctx.base_path(path)
            before = ctx.base.read(old) if ctx.base is not None and old else None
            for line, detail in _encoding(source, before, added):
                found[path, line, "encoding"] = Obscured(path, line, "encoding", detail)
    return sorted(found.values())
