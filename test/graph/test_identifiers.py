from __future__ import annotations

import pytest

from caliper.graph import language_of, parse_module

ITALIC_S = "\U0001d634"  # NFKC form: s
ITALIC_I = "\U0001d62a"  # NFKC form: i


def parse(path: str, source: str):
    lang = language_of(path)
    assert lang is not None
    return parse_module(path, source.encode(), lang)


def test_python_names_are_compared_in_nfkc_form() -> None:
    source = (
        f"from {ITALIC_I}nfra.db import {ITALIC_S}end\n"
        f"import {ITALIC_S}ubprocess\n"
        "\n"
        f"@pytest.mark.{ITALIC_S}kip\n"
        f"def te{ITALIC_S}t_a(cmd):\n"
        f"    run(cmd, {ITALIC_S}hell=True)\n"
    )
    module = parse("a.py", source)
    assert [(i.module, i.names) for i in module.imports] == [
        ("infra.db", ("send",)),
        ("subprocess", ()),
    ]
    [function] = module.functions
    assert (function.name, function.decorators) == ("test_a", ("pytest.mark.skip",))
    assert (function.start_line, function.end_line) == (4, 6)
    assert "shell" in {t.text for t in module.tokens()}
    assert [(a.line, a.name) for a in module.aliases] == [
        (1, "infra"),
        (1, "send"),
        (2, "subprocess"),
        (4, "skip"),
        (5, "test_a"),
        (6, "shell"),
    ]


def test_text_that_is_no_identifier_stays_as_written() -> None:
    source = f'# {ITALIC_S}\nx = "{ITALIC_S}"\nnaïve = "ﬁ"\n'
    module = parse("a.py", source)
    assert module.source == source.encode()
    assert module.aliases == ()


@pytest.mark.parametrize("path", ["a.js", "a.ts", "a.tsx"])
def test_ecmascript_escapes_in_identifiers_are_decoded(path: str) -> None:
    source = (
        "const fs = requ\\u0069re('fs');\n"
        "export function \\u{72}un(a) { return fs.\\u0072ead(a, '\\u0061'); }\n"
    )
    module = parse(path, source)
    assert [i.module for i in module.imports] == ["fs"]
    assert [f.name for f in module.functions] == ["run"]
    assert b"fs.read(a, '\\u0061')" in module.source, "strings keep their escapes"
    assert [a.name for a in module.aliases] == ["require", "run", "read"]


def test_an_escaped_keyword_does_not_break_the_file() -> None:
    source = "x = { v\\u0061r: 1 };\nlet y = \\u0069f2;\nlabel(x.\\u{110000}a);\n"
    module = parse("a.js", source)
    assert "var" in {a.name for a in module.aliases}
    assert parse("b.js", "v\\u0061r x = 1;\n").has_syntax_error


def test_type_only_star_exports_are_no_runtime_imports() -> None:
    module = parse("a.ts", "export type * from './b';\nexport * from './c';\n")
    assert [(i.module, i.type_only) for i in module.imports] == [("./b", True), ("./c", False)]
