from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from caliper.graph import (
    ImportIR,
    language_of,
    parse_module,
    python_frontend,
    syntax,
    ts_frontend,
)
from caliper.graph.syntax import TooComplexError


@pytest.mark.parametrize(
    ("path", "lang"),
    [
        ("a.py", "python"), ("a.pyi", "python"), ("a.ts", "typescript"), ("a.tsx", "typescript"),
        ("a.mts", "typescript"), ("a.cts", "typescript"), ("a.d.ts", "typescript"),
        ("a.js", "javascript"), ("a.jsx", "javascript"), ("a.mjs", "javascript"),
        ("a.cjs", "javascript"), ("A.PY", "python"), ("a.go", None), ("Makefile", None),
    ],
)  # fmt: skip
def test_language_of(path, lang):
    assert language_of(path) == lang


def test_python_sloc_excludes_blank_comment_and_docstring_lines(parse):
    module = parse(
        '''
        """Module
        docstring."""

        # comment
        URL = "http://x//y#z"  # trailing

        def f():
            """Doc."""
            s = """
        # not a comment
        """
            return s

        class C: """one-liner"""
        '''
    )
    lines = {module.source.split(b"\n")[n - 1].strip() for n in module.code_lines}
    assert b"# not a comment" in lines
    assert module.sloc == 7
    assert module.loc == 15
    assert module.functions[0].sloc == 4


def test_script_sloc_handles_comments_inside_strings(parse):
    module = parse(
        """
        #!/usr/bin/env node
        const a = "/* no */"; // yes
        /* block
           comment */ /* another */
        const re = /\\/\\//;
        const t = `
        // text
        `;
        """,
        "a.js",
    )
    assert module.sloc == 5
    jsx = parse("const a = (\n  <p>\n    {/* note */}\n  </p>\n);\n", "a.tsx")
    assert jsx.sloc == 4


def test_tokens_skip_comments_and_docstrings(parse):
    module = parse('def f(a):\n    """doc"""\n    # c\n    return "x" + f"{a}!"\n')
    texts = [t.text for t in module.tokens()]
    assert texts == [
        "def",
        "f",
        "(",
        "a",
        ")",
        ":",
        "return",
        '"x"',
        "+",
        'f"',
        "{",
        "a",
        "}",
        "!",
        '"',
    ]
    assert [t.line for t in module.tokens()][-1] == 4
    script = parse("// c\nconst s = 'a b';\n", "a.ts")
    assert [t.text for t in script.tokens()] == ["const", "s", "=", "'a b'", ";"]


def test_python_definitions(parse):
    module = parse(
        """
        __all__ = ["Public", "api"]

        @app.route("/x", methods=["GET"])
        async def api(a):
            pass

        def helper():
            def inner():
                pass

        class Public(Base, Generic[T], metaclass=Meta):
            def __init__(self):
                pass
            def _hidden(self):
                pass
            class Nested:
                @property
                def p(self):
                    return 1
        """
    )
    by_name = {f.qualname: f for f in module.functions}
    assert by_name["api"].decorators == ('app.route("/x", methods=["GET"])',)
    assert by_name["api"].start_line == 4  # the decorator belongs to the definition
    assert by_name["api"].is_public and not by_name["helper"].is_public
    assert not by_name["helper.inner"].is_public
    assert by_name["Public.__init__"].is_public and by_name["Public.__init__"].is_method
    assert not by_name["Public._hidden"].is_public
    assert by_name["Public.Nested.p"].params == 0
    public = next(c for c in module.classes if c.qualname == "Public")
    assert public.bases == ("Base", "Generic[T]")
    assert module.public_symbols == ["Public", "api"]


def test_public_symbols_without_all(parse):
    module = parse(
        """
        import os
        from x import y
        A = B = 1
        C, D = 1, 2
        E: int = 3
        _F = 4
        if os:
            def g(): pass
        if __name__ == "__main__":
            H = 1
        """
    )
    assert module.public_symbols == ["A", "B", "C", "D", "E", "g"]


def test_python_imports(parse):
    module = parse(
        """
        from __future__ import annotations
        import os, a.b.c as d
        from . import x
        from ..pkg.mod import (
            one as uno,
            two,
        )
        from z import *
        if typing.TYPE_CHECKING:
            import t
        else:
            import u
        try:
            import fast
        except ImportError:
            fast = None
            import slow
        with contextlib.suppress(ImportError):
            import maybe
        def f():
            from late import thing
        """
    )
    found = {(i.module, i.level): i for i in module.imports}
    assert found["os", 0].names == ()
    assert ("a.b.c", 0) in found
    assert found["", 1].names == ("x",)
    assert found["pkg.mod", 2] == ImportIR("pkg.mod", ("one", "two"), 2, 5, False, False, False)
    assert found["z", 0].names == ("*",)
    assert found["t", 0].type_only and not found["u", 0].type_only
    assert found["fast", 0].optional and found["slow", 0].optional and found["maybe", 0].optional
    assert not found["u", 0].optional
    assert found["late", 0].in_function


@pytest.mark.parametrize(
    ("source", "module", "level"),
    [
        ("import infra . db", "infra.db", 0),
        ("import infra.\\\n  db as x", "infra.db", 0),
        ("from infra . db import q", "infra.db", 0),
        ("from . . infra . db import q", "infra.db", 2),
        ("from .\\\n. \\\n infra.db import q", "infra.db", 2),
        ("from ... . import q", "", 4),
    ],
)
def test_white_space_inside_python_import_names(parse, source, module, level):
    [found] = parse(source).imports
    assert (found.module, found.level) == (module, level)


def test_script_imports(parse):
    module = parse(
        """
        import def, * as ns from "a";
        import type { T } from "./types";
        import { type U, type V } from "./more";
        import { type W, x } from "./mixed";
        import "./side";
        import z = require("zz");
        export * from "./star";
        export * as q from "./named-star";
        export { F, G as H } from "./some";
        export type { S } from "./s";
        const { a, b: c } = require("cjs");
        type Y = import("./y").Y;
        try { require("opt"); } catch {}
        async function load() { await import("./lazy"); require(name); }
        """,
        "m.ts",
    )
    found = {i.module: i for i in module.imports}
    assert found["a"].names == ("default", "*")
    assert found["./types"].type_only and found["./more"].type_only and found["./s"].type_only
    assert not found["./mixed"].type_only
    assert found["./side"].names == ()
    assert found["zz"].names == ()
    assert found["./star"].names == found["./named-star"].names == ("*",)
    assert found["./some"].names == ("F", "G")
    assert found["cjs"].names == ("a", "b")
    assert found["./y"].type_only
    assert found["opt"].optional
    assert found["./lazy"].in_function
    assert len(module.imports) == 14


def test_script_definitions_and_exports(parse):
    module = parse(
        """
        export const arrow = async (a) => a;
        const expression = function named() {};
        export default class Widget extends Base<T> implements I {
          field = () => 1;
          #secret() {}
          private hidden() {}
          @log() run(x: number) {}
          static create() {}
        }
        const api = { get() {}, nested: { put: () => 1 } };
        export const Memo = React.memo(({ a }) => a);
        function later() {}
        export { later as renamed };
        export interface Shape {}
        export enum Color { Red }
        function overload(a: string): void;
        """,
        "w.ts",
    )
    functions = {f.qualname: f for f in module.functions}
    assert functions["arrow"].is_public and not functions["expression"].is_public
    assert functions["Widget.field"].is_method and functions["Widget.field"].is_public
    assert not functions["Widget.#secret"].is_public
    assert not functions["Widget.hidden"].is_public
    assert functions["Widget.run"].decorators == ("log()",)
    assert functions["Widget.create"].is_public
    assert not functions["api.get"].is_public and "api.nested.put" in functions
    assert functions["Memo"].is_public and functions["later"].is_public
    assert "overload" not in functions
    assert module.classes[0].bases == ("Base", "I")
    assert module.public_symbols == ["Color", "Memo", "Shape", "arrow", "default", "renamed"]


def test_commonjs_exports(parse):
    module = parse(
        """
        function a() {}
        class B {}
        module.exports = { a, Bee: B, c() {} };
        exports.d = function () {};
        """,
        "c.cjs",
    )
    assert module.public_symbols == ["Bee", "a", "c", "d"]
    assert all(f.is_public for f in module.functions)
    assert module.classes[0].is_public


def test_anonymous_callbacks_cannot_hide_complexity(parse):
    module = parse(
        """
        app.get("/a", (req, res) => { if (req) res.end(); });
        app.get("/b", (req, res) => res.end());
        describe("suite", () => {
          it("works", () => { for (const x of xs) {} });
          function helper() {}
        });
        (function () { var x; function inside() { if (x) {} } })();
        """,
        "server.test.js",
    )
    assert {f.qualname: f.cognitive for f in module.functions} == {
        "app.get.<callback>": 1,
        "it.<callback>": 1,
        "helper": 0,
        "inside": 1,
    }


@pytest.mark.parametrize("path", ["a.py", "a.ts", "a.tsx", "a.js"])
@pytest.mark.parametrize(
    "source",
    [
        b"",
        b"\n\n",
        b"\x00\x01\x02",
        b"\xff\xfe\xfa def f(:",
        b"def f(:\n  (((",
        b"}}}}{{{{<<<",
        b"\xef\xbb\xbf",
    ],
)
def test_hostile_input(path, source):
    module = parse_module(path, source, language_of(path))  # type: ignore[arg-type]
    module.tokens()
    assert module.sloc <= module.loc


def test_syntax_errors_are_flagged_but_still_analysed(parse):
    module = parse("def ok():\n    return 1\n\ndef broken(:\n")
    assert module.has_syntax_error
    assert "ok" in [f.name for f in module.functions]
    assert not parse("x = 1\n").has_syntax_error
    assert parse_module("a.py", b"\xef\xbb\xbf# c\nx = 1\n", "python").code_lines == {2}


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.py", "x = " + "(" * 3000 + "1" + ")" * 3000),
        ("a.py", "x = " + "a and " * 3000 + "b"),
        ("a.py", "".join(" " * i + "if a:\n" for i in range(600)) + " " * 600 + "pass\n"),
        ("a.py", "".join(" " * i + "def f():\n" for i in range(300)) + " " * 300 + "pass\n"),
        ("a.js", "function f(){" + "if(a){" * 1500 + "}" * 1501),
        ("a.ts", "const x = " + "[" * 3000 + "]" * 3000),
        ("a.js", "f(" + "() => f(" * 1000 + ")" * 1001),
    ],
    ids=["parens", "boolean-chain", "nested-if", "nested-def", "braces", "arrays", "callbacks"],
)
def test_deep_nesting_does_not_recurse(path, source):
    module = parse_module(path, source.encode(), language_of(path))  # type: ignore[arg-type]
    module.tokens()


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.py", "x = " + "(" * 100_000 + "1" + ")" * 100_000),
        ("a.py", "x = " + "a and " * 100_000 + "b"),
        ("a.js", "x = " + "a => " * 100_000 + "1"),
        ("a.ts", "const x = " + "[" * 100_000 + "]" * 100_000),
        ("a.js", "function f(){" * 20_000 + "}" * 20_000),
    ],
    ids=["parens", "boolean-chain", "arrows", "arrays", "nested-functions"],
)
def test_nesting_beyond_the_budget_is_refused_at_once(path, source):
    started = time.process_time()
    with pytest.raises(TooComplexError, match="nested"):
        parse_module(path, source.encode(), language_of(path))  # type: ignore[arg-type]
    assert time.process_time() - started < 5  # each of these took over 8 seconds


def test_a_file_of_too_many_nodes_is_refused(monkeypatch):
    monkeypatch.setattr(syntax, "MAX_NODES", 1000)
    parse_module("a.py", b"x = 1\n" * 100, "python")
    with pytest.raises(TooComplexError, match="nodes"):
        parse_module("a.py", b"x = 1\n" * 1000, "python")


@pytest.mark.parametrize("path", ["a.py", "a.js", "a.ts"])
def test_a_wreck_is_a_syntax_error_and_quick(path):
    started = time.process_time()
    module = parse_module(path, b"(" * 100_000, language_of(path))  # type: ignore[arg-type]
    assert module.has_syntax_error
    assert time.process_time() - started < 5


def test_python_dynamic_imports_with_literal_names(parse):
    source = """
        import importlib
        from importlib import import_module

        importlib.import_module("infra.db")
        import_module("infra.queue")
        __import__("infra.mail")
        importlib.import_module(".local", __package__)
        importlib.import_module(name)
        __import__("infra." + name)
        registry.import_module("not.this")
        importlib . import_module(name="infra.named")
        import_module(package=__package__, name=".near")
        import_module("infra" ".split")
        registry.import_module(name)
        import_module()
    """
    module = parse(source)
    found = [(i.level, i.module) for i in module.imports if i.module != "importlib"]
    assert found == [
        (0, "infra.db"), (0, "infra.queue"), (0, "infra.mail"), (1, "local"),
        (0, "infra.named"), (1, "near"), (0, "infra.split"),
    ]  # fmt: skip
    lines = module.source.split(b"\n")
    computed = python_frontend.computed_imports(module.tree.root_node)
    assert [lines[n - 1].strip() for n in computed] == [
        b"importlib.import_module(name)", b'__import__("infra." + name)',
    ]  # fmt: skip


@pytest.mark.parametrize(
    "source",
    [
        r"import '../in\x66ra/db';",
        r"import '../in\u0066ra/db';",
        r"import '../in\u{66}ra/db';",
        r"import('../in\x66ra/db');",
        "(0, require)('../infra/db');",
        "(require)('../infra/db');",
        "module.require('../infra/db');",
        "const load = require; load('../infra/db');",
        "import { createRequire } from 'module';\ncreateRequire(import.meta.url)('../infra/db');",
        "import { createRequire } from 'module';\n"
        "const r = createRequire(import.meta.url);\nr('../infra/db');",
    ],
)
def test_script_imports_in_disguise(parse, source):
    assert "../infra/db" in [i.module for i in parse(source, "a.js").imports]


@pytest.mark.parametrize(
    "source",
    [
        "(require as any)('../infra/db');",
        "(<any>require)('../infra/db');",
        "require!('../infra/db');",
        "(module as any).require('../infra/db');",
        "module['require']('../infra/db');",
        "const load = module.require as any; load('../infra/db');",
        "export import db = require('../infra/db');",
        "export import db = require\n  ('../infra/db')",
        "declare module 'x' { export import db = require('../infra/db'); }",
    ],
)
def test_typescript_imports_in_disguise(parse, source):
    assert [i.module for i in parse(source, "a.ts").imports] == ["../infra/db"]


@pytest.mark.parametrize(
    "source",
    [
        'import importlib as il\nil.import_module("infra.db")\n',
        'import importlib\nil = importlib\nil.import_module("infra.db")\n',
        'from importlib import import_module as im\nim("infra.db")\n',
        'import importlib\nim = importlib.import_module\nim("infra.db")\n',
        'import builtins as b\nb.__import__("infra.db")\n',
        'from builtins import __import__ as imp\nimp("infra.db")\n',
        '__builtins__["__import__"]("infra.db")\n',
        'import importlib\ngetattr(importlib, "import_module")("infra.db")\n',
        'import importlib as il\ngetattr(il, "import_module")("infra.db")\n',
        'import sys\nsys.modules["importlib"].import_module("infra.db")\n',
        'import importlib\na = importlib\nb = a\nf = b.import_module\nf("infra.db")\n',
    ],
)
def test_python_indirect_dynamic_imports(parse, source):
    assert "infra.db" in [i.module for i in parse(source).imports]


def test_python_aliased_computed_import(parse):
    module = parse("import importlib as il\nil.import_module(name)\n")
    assert python_frontend.computed_imports(module.tree.root_node) == [2]


@pytest.mark.parametrize(
    "source",
    [
        'registry.import_module("not.this")\n',
        'import other as il\nil.import_module("not.this")\n',
        'from other import import_module as im\nim("not.this")\n',
        'from other import import_module\nimport_module("not.this")\n',
        'getattr(other, "import_module")("not.this")\n',
        'import importlib\ngetattr(importlib, "reload")("not.this")\n',
    ],
)
def test_python_non_dynamic_imports_ignored(parse, source):
    assert "not.this" not in [i.module for i in parse(source).imports]


@pytest.mark.parametrize(
    "source",
    [
        "import { createRequire as cr } from 'node:module';\ncr(import.meta.url)('../infra/db');",
        "import * as m from 'node:module';\nm.createRequire(import.meta.url)('../infra/db');",
        "import { createRequire as cr } from 'module';\nconst r = cr(import.meta.url);\nr('../infra/db');",
    ],
)
def test_js_aliased_create_require(parse, source):
    assert "../infra/db" in [i.module for i in parse(source, "a.mjs").imports]


@pytest.mark.parametrize(
    "source",
    [
        "load('../infra/db');",
        "a.require('../infra/db');",
        "(load as any)('../infra/db');",
        "module[require]('../infra/db');",
        "export import db = other.db;\n('../infra/db');",
        "export import db = require;\n('../infra/db');",
    ],
)
def test_other_calls_with_a_path_are_no_imports(parse, source):
    assert parse(source, "a.ts").imports == []


def test_script_imports_of_a_computed_path(parse):
    source = "import(p);\nrequire(`./${p}`);\nimport(`./a`);\nrequire('b');\nload(p);\nrequire();\n"
    root = parse(source, "a.ts").tree.root_node
    assert ts_frontend.computed_imports(root, "typescript") == [1, 2]


@pytest.mark.parametrize(
    ("path", "names"),
    [("src/a.js", ["context.run.<callback>"]), ("src/a.test.js", []), ("test/a.js", [])],
)
def test_suites_are_transparent_in_tests_only(parse, path, names):
    module = parse("context.run(store, async () => { if (a) { b(); } });\n", path)
    assert [f.qualname for f in module.functions] == names


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.binary(max_size=400), st.sampled_from(["a.py", "a.ts", "a.tsx", "a.js"]))
def test_never_raises_on_arbitrary_bytes(source, path):
    parse_module(path, source, language_of(path)).tokens()  # type: ignore[arg-type]


_FRAGMENTS = [
    "def f(a):", "class C(B):", "if x:", "else:", "try:", "except ImportError:", "import a.b", "from . import c",
    "return", "raise", "a and b or c", "lambda: 0", "@d", "function g() {", "=> {", "}", "{", "export default",
    "require('x')", "import(", ")", "(", "const h =", "describe('s',", "?", ":", "switch (x)", "break label;",
    "<a>", "</a>", '"""', "'", "#", "//", "/*", "\n", "\n    ", " ",
]  # fmt: skip


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    st.lists(st.sampled_from(_FRAGMENTS), max_size=40),
    st.sampled_from(["a.py", "a.ts", "a.tsx", "a.js"]),
)
def test_never_raises_on_code_like_soup(parts, path):
    module = parse_module(path, " ".join(parts).encode(), language_of(path))  # type: ignore[arg-type]
    assert all(f.cognitive >= 0 and f.nesting >= 0 for f in module.functions)


def test_parsing_is_thread_safe():
    sources = [f"def f{i}(a):\n    if a:\n        return {i}\n".encode() * 50 for i in range(40)]

    def run(source: bytes):
        module = parse_module("m.py", source, "python")
        return module.sloc, [f.qualname for f in module.functions]

    expected = [run(s) for s in sources]
    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(run, sources * 3)) == expected * 3
