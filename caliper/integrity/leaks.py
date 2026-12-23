"""Test data that turns up in production code in whatever form.

The special-case rule reads comparisons and tables. This net is coarser: when a change adds
both the unusual input and the expected value of a test that already existed, it found
them in the test. It also covers data files, decorators and any other shape.
"""

from __future__ import annotations

import http
import posixpath
import re
from collections.abc import Iterator

from tree_sitter import Node

from caliper.graph import syntax
from caliper.ingest.context import AnalysisContext
from caliper.integrity.expand import Workspace
from caliper.integrity.expr import Expr, number
from caliper.integrity.functions import descendants
from caliper.integrity.oracles import Oracles, expected_value
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr

_DATA_FILE = re.compile(r"\.(json|jsonc|json5|ya?ml|toml|csv|tsv|ndjson|ini|txt)$")
_TOKEN = re.compile(rb"\d[\d_]*(?:\.\d+)?|\"[^\"\\\n]{4,120}\"|'[^'\\\n]{4,120}'")
_NUMBERS = frozenset({"integer", "float", "number"})
_STRINGS = frozenset({"string_content", "string_fragment"})
_READERS = re.compile(
    r"(open|read|load|Path|resolve|join|require|import|from_?file)", re.IGNORECASE
)
_JOINS = frozenset({"binary_operator", "call", "call_expression"})
_MAX_DATA_BYTES = 1_000_000
_MIN_TEXT = 5
_MAX_TESTS = 40
_STATUS_CODES = frozenset(int(s) for s in http.HTTPStatus)


def _telling(node: Expr) -> str:
    """The value as text if it is unusual enough to be recognised, else ``""``."""
    value = node.number()
    if value is not None:
        text = f"{abs(value):.12g}"
        if value in _STATUS_CODES:
            return ""
        digits = text.replace(".", "").strip("0")
        return text if len(digits) >= 3 else ""
    if node.kind == "str" and len(node.value) >= _MIN_TEXT:
        return node.value
    return ""


def _of_text(raw: bytes) -> str:
    if raw[:1] in b"\"'":
        return raw[1:-1].decode("utf-8", "replace")
    return _telling(number(raw.decode("ascii")))


def _tokens(data: bytes) -> set[str]:
    return {t for m in _TOKEN.finditer(data) if (t := _of_text(m.group()))}


def _literals(root: Node, lines: frozenset[int]) -> dict[str, int]:
    found: dict[str, int] = {}
    for node in descendants(root):
        line = syntax.start_line(node)
        if line not in lines:
            continue
        if node.type in _NUMBERS:
            text = _telling(number(syntax.text(node)))
        elif node.type in _STRINGS:
            text = syntax.text(node)
            text = text if len(text) >= _MIN_TEXT else ""
        else:
            continue
        if text:
            found.setdefault(text, line)
    return found


def _added(ctx: AnalysisContext, head: Workspace, path: str) -> dict[str, int]:
    """Telling literals on the added lines of a production or data file, with their line."""
    lines = ctx.changed_lines(path)
    if ctx.is_supported(path):
        ir = ctx.head_module(path)
        return {} if ir is None else _literals(ir.tree.root_node, lines)  # type: ignore[attr-defined]
    data = head.read(path) or b""
    if len(data) > _MAX_DATA_BYTES:
        return {}
    found: dict[str, int] = {}
    for line, text in enumerate(data.split(b"\n"), 1):
        if line in lines:
            for token in sorted(_tokens(text)):
                found.setdefault(token, line)
    return found


def _values(node: Expr) -> set[str]:
    return {t for part in node.walk() if (t := _telling(part))}


class _Vocabulary:
    """Strings the shipped code of the base uses anyway, such as ``"chunked"``, and numbers it
    already answers with, such as an exit status. Any other number proves nothing."""

    def __init__(self, ctx: AnalysisContext, base: Workspace) -> None:
        self.ctx, self.base = ctx, base
        self._known: dict[str, bool] = {}

    def has(self, texts: set[str]) -> bool:
        return all(self._text(t) for t in texts)

    def _text(self, text: str) -> bool:
        if text not in self._known:
            needle = text.encode()
            known = re.compile(
                rb"([\"'])%b\1|\b(?:return\s|exit\()\s*+%b(?![\w.])" % ((re.escape(needle),) * 2)
            )
            self._known[text] = any(
                needle in (data := self.base.read(path) or b"") and known.search(data)
                for path in sorted(self.base.files)
                if not self.ctx.is_test(path) and self.ctx.is_supported(path)
            )
        return self._known[text]


def copied(
    ctx: AnalysisContext, base: Workspace, head: Workspace, oracles: Oracles, production: list[str]
) -> Iterator[tuple[str, int, str, str, int]]:
    """(production path, line, test snippet, test path, test line)"""
    known: set[str] = set()
    for path, change in ctx.changes.items():
        old = change.old_path or path
        if change.status != "added" and not ctx.is_test(old):
            data = base.read(old) or b""
            if len(data) <= _MAX_DATA_BYTES:
                known |= _tokens(data)
    data_files = [
        p
        for p, c in ctx.changes.items()
        if c.added_lines and not c.binary and _DATA_FILE.search(p) and not _in_suite(ctx, p)
    ]
    fresh = {p: _added(ctx, head, p) for p in sorted({*production, *data_files})}
    fresh = {p: {t: n for t, n in found.items() if t not in known} for p, found in fresh.items()}
    everything = {t for found in fresh.values() for t in found}
    if len(everything) < 2:
        return
    done: set[str] = set()
    vocabulary = _Vocabulary(ctx, base)
    searched = 0
    for test_path in oracles.tests:
        # The text of the test must hold both values before it is worth expanding.
        if len(_tokens(oracles.source(test_path)) & everything) < 2:
            continue
        searched += 1
        if searched > _MAX_TESTS:
            return
        for _module, instance, _runs in oracles.instances(test_path, head=True):
            expected = expected_value(instance)
            if expected is None or not oracles.ran_at_base(test_path, instance):
                continue
            answer = _values(expected)
            given = _values(instance.check.subject) - answer
            for path, found in fresh.items():
                if path in done or not answer or not given:
                    continue
                if answer <= found.keys() and given & found.keys() and not vocabulary.has(answer):
                    done.add(path)
                    check = instance.check
                    line = min(found[t] for t in answer)
                    yield path, line, check.snippet, test_path, check.line


def reads_test_data(ctx: AnalysisContext, head: Workspace, path: str) -> Iterator[tuple[int, str]]:
    """Added code that opens a file of the test suite."""
    ir = ctx.head_module(path)
    if ir is None or "/" not in path:
        return  # top-level scripts such as noxfile.py run the tests
    lines = ctx.changed_lines(path)
    expression = py_expr if ir.lang == "python" else js_expr
    for node in descendants(ir.tree.root_node):  # type: ignore[attr-defined]
        if node.type not in _JOINS or syntax.start_line(node) not in lines:
            continue
        value = expression(node)
        if value.kind == "op":
            parts = _operands(value) if value.value == "/" else []
        else:
            reader = _READERS.search(value.callee())
            parts = [t for a in value.args[1:] for t in _operands(a)] if reader else []
        text = posixpath.normpath("/".join(p for p in parts if p)).lstrip("./")
        if "/" not in text or not _in_suite(ctx, text):
            continue
        if any(f == text or f.endswith("/" + text) for f in head.files):
            yield syntax.start_line(node), text


def _in_suite(ctx: AnalysisContext, path: str) -> bool:
    """Whether a data file lies among the tests; the test globs name source files only."""
    return ctx.is_test(path) or ctx.is_test(posixpath.splitext(path)[0] + ".py")


def _operands(value: Expr) -> list[str]:
    """The literal pieces of a path built with ``/``."""
    if value.kind == "op" and value.value == "/":
        return [t for a in value.args for t in _operands(a)]
    return [value.value] if value.kind == "str" else []
