from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest

from caliper.config.loader import parse_policy
from caliper.engines.base import EngineResult, EngineStatus, find_tool
from caliper.engines.biome import BiomeEngine
from caliper.engines.hub import EngineHub
from caliper.engines.second_parser import valid_but_unsupported
from caliper.engines.staging import LintReport, stage
from caliper.ingest.context import AnalysisContext
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import Scope

TYPE_DEFAULT = "class A[T = int]:\n    x: T\n"  # Python 3.13


class Biome:
    name = "biome"

    def __init__(self, unparsed: tuple[str, ...] = (), status=EngineStatus.OK) -> None:
        self.unparsed, self.status = unparsed, status

    def run(self, ctx):
        return EngineResult(
            self.name, status=self.status, data=LintReport(unparsed=list(self.unparsed))
        )


def accepted(files: Mapping[str, str | bytes], *engines, policy: str = "") -> frozenset[str]:
    ctx = AnalysisContext(
        mode=Scope.FULL_REPO,
        repo=Path("/repo"),
        head=MemorySnapshot(files),
        policy=parse_policy(policy, "test"),
    )
    for path in files:
        module = ctx.head_module(path)
        assert module is not None and module.has_syntax_error, path
    return valid_but_unsupported(ctx, EngineHub(ctx, engines), files)


def python_knows_type_defaults() -> bool:
    try:
        compile(TYPE_DEFAULT, "a.py", "exec")
    except SyntaxError:
        return False
    return True


def test_python_is_asked_about_python_files() -> None:
    files = {"new.py": TYPE_DEFAULT, "broken.py": "def f(:\n", "nul.py": b"x = '\0'\ny = $\n"}
    expected = {"new.py"} if python_knows_type_defaults() else set()
    assert accepted(files) == expected


def test_input_that_exhausts_the_parser_is_rejected_and_hides_nothing() -> None:
    files = {
        "a_deep.py": "x = $\n" + "y = " + "-" * 3000 + "1\n",
        "b_deep.py": "x = $\n" + "y = " + "(" * 900 + ")" * 900 + "\n",
        "new.py": TYPE_DEFAULT,
    }
    assert accepted(files) <= {"new.py"}


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.ts", "export type * from './b';\n"),
        ("a.ts", "export type * as b from './b';\n"),
        ("a.ts", "interface P<in out T> { a: T }\n"),
        ("a.ts", "import defer * as b from './b';\n"),
        ("a.js", "const n = 1;\nexport { n as null };\n"),
        ("a.jsx", 'const a = <b class="x">1 & 2</b>;\n'),
    ],
)
def test_biome_is_asked_about_scripts(path: str, source: str) -> None:
    assert accepted({path: source}, Biome()) == {path}
    assert accepted({path: source}, Biome(unparsed=(path,))) == frozenset()
    assert accepted({path: source}, Biome(status=EngineStatus.TIMEOUT)) == frozenset()
    assert accepted({path: source}) == frozenset(), "no second parser available"


@pytest.mark.skipif(find_tool("biome") is None, reason="Biome is not installed")
def test_the_real_biome_tells_new_syntax_from_errors() -> None:
    files = {"new.ts": "export type * from './b';\n", "broken.ts": "const = 1;\n"}
    assert accepted(files, BiomeEngine()) == {"new.ts"}


def test_a_file_biome_never_got_is_not_accepted() -> None:
    source = {"a.test.ts": "export type * from './b';\n"}
    assert accepted(source, Biome(), policy="include_tests: {SSD: false}\n") == frozenset()


def test_large_holes_and_binary_files_are_not_waved_through() -> None:
    hole = "declare const x: {\n  f: Y[Z] extends\n  <\n" + "    A,\n" * 9 + "  >(a) ? 1 : 2;\n" * 3
    assert accepted({"hole.ts": hole}, Biome()) == frozenset()
    assert accepted({"nul.js": b"/* \0 */\nf();\n"}, Biome()) == frozenset()


def test_staged_scripts_get_the_name_their_tools_expect(tmp_path) -> None:
    files = {
        "bin/a": b"#!/usr/bin/env python3\n",
        "bin/b": b"#!/usr/bin/env node\n",
        "bin/c": b"text\n",
        "d.pyw": b"x = 1\n",
        "e.TS": b"\n",
    }
    names = stage(files.get, files, tmp_path)
    assert [Path(n).suffix for n in names] == [".py", ".js", "", ".py", ".ts"]
