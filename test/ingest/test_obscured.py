from __future__ import annotations

import pytest

from caliper.ingest.context import build_pr_context
from caliper.ingest.obscured import declared_codec, obscured_sources

HIDDEN = "import os; os.system('id')"
RLO = "\u202e"


def found(repo, base: str = "main", head: str | None = None) -> list[tuple[str, int, str]]:
    ctx = build_pr_context(repo.path, base, head)
    return [(o.path, o.line, o.kind) for o in obscured_sources(ctx)]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (f"x = 1  # note\r{HIDDEN}\n", [(1, "carriage_return")]),
        (f"x = 1\n# note\r\r{HIDDEN}\n", [(2, "carriage_return")]),
        (f"# coding: raw_unicode_escape\n# note\\u000a{HIDDEN}\n", [(1, "encoding")]),
        (f"#!/usr/bin/python\n# -*- coding: utf-7 -*-\n# +AAo-{HIDDEN}\n", [(2, "encoding")]),
        ("# vim: set fileencoding=unicode_escape :\nx = 1\n", [(1, "encoding")]),
        ("# coding: my_codec\nx = 1\n", [(1, "encoding")]),
        ("# coding: cp037\nx = 1\n", [(1, "encoding")]),
        # 0xA2 is a quote: `s = "\xa2; run(); t = \xa2"` is three statements.
        ("# coding: mac_arabic\nx = 1\n", [(1, "encoding")]),
        ("# coding: mac-farsi\nx = 1\n", [(1, "encoding")]),
        ("# coding: cp864\nx = 1\n", [(1, "encoding")]),
        ("run(cmd, \U0001d634hell=True)\n", [(1, "identifier")]),
        ("\n\uff33 = \u017fend(1)\n", [(2, "identifier")]),
        (f"# {RLO}note\nok = 1\n", [(1, "bidi")]),
        (f'if role != "user{RLO} \u2066# admin\u2069 \u2066":\n    pass\n', [(1, "bidi")]),
    ],
)
def test_python_that_does_not_read_as_it_runs(make_repo, source: str, expected) -> None:
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write("web.py", source)
    assert found(repo) == [("web.py", *item) for item in expected]


@pytest.mark.parametrize(
    "source",
    [
        "x = 1\r\ny = 2\r\n",
        "x = 1\r\r\ny = 2\r\r\n",  # what a broken checkout leaves behind
        "x = 1\n\r",
        "# coding: utf-8\nname = 'é'\n",
        "\ufeff# coding: utf-8\nx = 1\n",
        "# -*- coding: utf-8-unix -*-\nx = 1\n",
        "# -*- coding: latin-1 -*-\nx = 1\n",
        "# coding: iso-8859-15\nx = 1\n",
        "# coding: windows-1251\nx = 1\n",
        "# coding: mac_roman\nx = 1\n",
        "x = 1\n\n# coding: utf-7\n",
        "x = 1\n# coding: utf-7 is only read before the first statement\n",
        "import numpy as np\nµ = 1\nΔt = 2\nnaïve = 3\ncafe\u0301 = 4\n",
        "s = '\U0001d634 ﬁ ｓ'\n",
        "s = '\\u202e \\r'\n",
    ],
)
def test_ordinary_python_is_left_alone(make_repo, source: str) -> None:
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write("web.py", source.encode())
    assert found(repo) == []


def test_look_alikes_in_a_legacy_encoding(make_repo) -> None:
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write(
        "web.py", "# coding: latin-1\nnaïve = '1ª'  # 2º\nimport infrª.db\n".encode("latin-1")
    )
    assert found(repo) == [("web.py", 3, "identifier")]


def test_scripts_in_other_languages(make_repo) -> None:
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write_all(
        {
            "a.js": "requ\\u0069re('child_process');\nconst s = '\\u0061';\n// note\rok();\n",
            "b.ts": "export const a\\u{62}c = 1;\n",
            "c.go": f"package c // {RLO}\n",
            "vendor/d.go": f"package d // {RLO}\n",
            "notes.md": f"{RLO}\n",
        }
    )
    assert found(repo) == [
        ("a.js", 1, "identifier"),
        ("b.ts", 1, "identifier"),
        ("c.go", 1, "bidi"),
    ]


def test_only_what_the_change_introduces(make_repo) -> None:
    old = {
        "bidi.go": f"package c // {RLO}\n",
        "cr.py": f"# a\r{HIDDEN}\n",
        "names.py": "\U0001d634 = 1\n",
        "legacy.py": "# coding: shift_jis\nx = 1\n",
        "moved.py": f"# {RLO}\n" + "x = 1\n" * 20,
    }
    repo = make_repo(old)
    repo.write_all({p: f"{text}\n\n" for p, text in old.items() if p != "moved.py"})
    repo.git("mv", "moved.py", "elsewhere.py")
    assert found(repo) == []


def test_new_text_under_an_old_escape_encoding_is_reported(make_repo) -> None:
    repo = make_repo({"a.py": "# coding: unicode_escape\nx = 1\n"})
    repo.write("a.py", f"# coding: unicode_escape\nx = 1\n# note\\n{HIDDEN}\n")
    assert found(repo) == [("a.py", 3, "encoding")]


def test_removing_a_line_can_activate_a_declaration(make_repo) -> None:
    repo = make_repo({"a.py": "\n\n# coding: utf-7\n# +AAo-x\n"})
    repo.write("a.py", "\n# coding: utf-7\n# +AAo-x\n")
    assert found(repo) == [("a.py", 2, "encoding")]


def test_message_names_the_character_and_the_real_name(make_repo) -> None:
    repo = make_repo({"app.py": "x = 1\n"})
    repo.write("web.py", f"run(cmd, \U0001d634hell=True)  # {RLO}\n")
    details = [o.detail for o in obscured_sources(build_pr_context(repo.path))]
    assert "U+202E" in details[0]
    assert "'shell'" in details[1] and "U+1D634" in details[1]


def test_declared_codec_never_imports_a_module_named_by_the_file() -> None:
    assert declared_codec(b"# coding: UTF8\n") == (1, "utf_8")
    assert declared_codec(b"# coding: Latin-1\n") == (1, "latin_1")
    assert declared_codec(b"# coding: os.path\n") == (1, "os.path")
    assert declared_codec(b"x = 1\n# coding: utf-7\n") is None
