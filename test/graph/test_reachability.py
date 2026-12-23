from __future__ import annotations

import time

import pytest

from caliper.graph import dead_lines, find_dead_code


def dead(repo, files: dict[str, str], *, project: bool = True):
    modules = repo(files)
    return find_dead_code(modules.values(), project=modules.values() if project else None)


def summary(spans, kind: str | None = None) -> set[tuple[str, bool]]:
    return {(s.symbol or s.kind, s.provable) for s in spans if kind is None or s.kind == kind}


def test_unused_python_imports(repo):
    spans = dead(
        repo,
        {
            "app.py": """
            import os
            import json
            import requests
            import signals_pkg.receivers
            from x import used, unused, also_unused as alias
            from y import same as same
            from z import kept  # noqa: F401
            from typing import List
            from . import handlers
            try:
                from fast import speedup
            except ImportError:
                speedup = None

            def f(a: "List[int]"):
                return used(json.dumps(a))
            """,
            "handlers.py": "",
        },
    )
    assert summary(spans, "unused_import") == {
        ("os", True),
        ("requests", False),
        ("signals_pkg", False),
        ("unused", True),
        ("alias", True),
        ("kept", False),
        ("handlers", False),
        ("speedup", False),
    }
    partial = [s for s in spans if s.symbol in ("unused", "alias")]
    assert not any(s.whole_lines for s in partial)


def test_reexports_are_not_unused(repo):
    files = {
        "pkg/__init__.py": "from .impl import thing\n",
        "pkg/compat.py": "from .impl import thing\n\ndef f(): pass\nf()\n",
        "pkg/user.py": "from .compat import thing\nthing()\n",
        "pkg/facade.py": "from .impl import thing, other\n",
        "pkg/impl.py": "def thing(): pass\nother = 1\n",
    }
    assert [s for s in dead(repo, files) if s.kind == "unused_import" and s.provable] == []


def test_unused_python_definitions(repo):
    spans = dead(
        repo,
        {
            "m.py": """
            import functools

            _USED = 1
            _UNUSED = 2
            _COMPUTED = build()

            def _dead():
                return _dead()

            def _live():
                return _USED

            @registry.register
            def _registered():
                pass

            @functools.lru_cache
            def _cached():
                pass

            def _patched():
                pass

            class Plain:
                def _unused_method(self):
                    pass
                def __repr__(self):
                    return ""

            class Child(Base):
                def _hook(self):
                    pass

            def public():
                def nested():
                    pass
                return _live(), Plain, Child, "m._patched"
            """,
            "other.py": "def orphan():\n    pass\n\ndef main():\n    pass\n",
        },
    )
    assert summary(spans) == {
        ("_UNUSED", True),
        ("_COMPUTED", False),
        ("_dead", True),
        ("_registered", False),
        ("_cached", True),
        ("Plain._unused_method", True),
        ("Child._hook", False),
        ("public.nested", True),
        ("public", False),
        ("orphan", False),
    }
    assert {s.kind for s in spans if s.symbol in ("public", "orphan")} == {"unreferenced_symbol"}


def test_dynamic_lookup_and_tests_remove_certainty(repo):
    spans = dead(
        repo,
        {
            "dyn.py": "def _a():\n    pass\n\nx = globals()[name]\n",
            "ref.py": "def _b():\n    pass\n\ny = getattr(obj, name)\n",
            "tests/test_x.py": "import os\n\ndef _c():\n    pass\n",
            "star.py": "__all__ = ['_d']\n\ndef _d():\n    pass\n",
        },
    )
    assert summary(spans) == {("_a", False), ("_b", False), ("os", False), ("_c", False)}


def test_public_symbols_need_the_whole_project(repo):
    assert dead(repo, {"lib.py": "def orphan():\n    pass\n"}, project=False) == []


def test_unreachable_statements(repo):
    spans = dead(
        repo,
        {
            "m.py": """
            def f(x):
                for i in x:
                    continue
                    print(i)
                return 1
                # a comment is not code
                y = 2
                print(y)

            def gen():
                return
                yield

            def g():
                raise E(); h()

            if False:
                never()
            elif 0:
                never()
            if True:
                pass
            else:
                never()
            if False:
                import typing_only
            class A:
                def m(self):
                    while False:
                        yield None
            """
        },
    )
    unreachable = [
        (s.start_line, s.end_line, s.whole_lines) for s in spans if s.kind == "unreachable_code"
    ]
    assert unreachable == [(5, 5, True), (8, 9, True), (16, 16, False)]
    assert [s.start_line for s in spans if s.kind == "constant_condition"] == [19, 21, 24]
    assert all(s.provable for s in spans if s.kind in ("unreachable_code", "constant_condition"))
    module = repo({"m.py": "def f():\n    return 1\n\n    # c\n    x = 1\n    return x\n"})["m.py"]
    assert dead_lines(module, find_dead_code([module])) == {5, 6}


def test_python_noop_statements(repo):
    spans = dead(
        repo,
        {
            "m.py": """
            \"\"\"Doc.\"\"\"
            CONSTANT = 1
            \"\"\"Attribute doc.\"\"\"

            def f(a, b):
                a == b
                a
                "stray"
                ...
                a.prop
                a >> b
                a + g()
                await_ = 1
                try:
                    unicode
                except NameError:
                    pass
            """
        },
    )
    noops = [(s.start_line, s.provable) for s in spans if s.kind == "noop_statement"]
    assert noops == [(7, True), (8, True), (9, True), (11, False), (16, False)]


def test_script_dead_code(repo):
    spans = dead(
        repo,
        {
            "m.ts": """
            import React from "react";
            import { used, unused } from "./a";
            import type { Unused } from "./types";
            import "./side-effect";

            const helper = () => 1;
            function dead() { return dead(); }
            function live() {
              return used;
              function hoisted() {}
              live();
            }
            interface Lonely {}
            export class K {
              private never() {}
              private called() {}
              run() { this.called(); if (false) { live(); } }
            }
            export function api() { "use strict"; value === 1; obj.prop; throw new Error(); }
            """,
        },
    )
    assert summary(spans) == {
        ("React", True),
        ("unused", True),
        ("Unused", True),
        ("helper", True),
        ("dead", True),
        ("unreachable_code", True),
        ("Lonely", True),
        ("hoisted", True),
        ("never", True),
        ("constant_condition", True),
        ("value === 1", True),
        ("obj.prop", False),
    }


def test_script_exports_jsx_and_globals(repo):
    spans = dead(
        repo,
        {
            "view.tsx": """
            import React from "react";
            import { Button } from "./button";
            const Row = () => <Button />;
            export default function View() { return <Row />; }
            """,
            "global.js": "function onClick() {}\n",
            "cjs.js": "function a() {}\nfunction b() {}\nmodule.exports = { a };\n",
            "lists.ts": "export const run = () => 1;\nconst x = 1;\nexport { x };\nfunction y() {}\nexport default y;\n",
        },
    )
    assert summary(spans) == {("onClick", False), ("b", True)}


def test_syntax_errors_remove_certainty(repo):
    spans = dead(repo, {"m.py": "import os\n\ndef broken(:\n    pass\n"})
    assert spans and not any(s.provable for s in spans)


def test_uses_on_the_definition_line_still_count(repo):
    spans = dead(
        repo,
        {
            "min.js": "function a(){return 1}function b(){return a()}function c(){c()}module.exports=b;",
            "one.py": "def _a(): pass\ndef _b(): _a()\n_b()\n",
        },
    )
    assert summary(spans) == {("c", True)}


def test_bare_expressions_in_tests_are_not_provable(repo):
    spans = dead(repo, {"a.test.ts": "import { z } from './z';\nz;\n"})
    assert summary(spans) == {("z", False)}


def test_augmentations_shebangs_and_generator_idioms_are_left_alone(repo):
    spans = dead(
        repo,
        {
            "types.ts": """
            import { User } from "./user";
            declare global { interface Window { user: User } }
            declare module "express" { interface Request { user?: User } }
            export {};
            """,
            "bin.js": "#!/usr/bin/env node\n'use strict';\nrequire('x');\n",
            "gen.py": "def f():\n    raise NotImplementedError\n    yield from ()\n",
        },
        project=False,
    )
    assert spans == []


PY_HOOKS = {
    "protocol": "class T:\n    def _repr_html_(self):\n        return '<b>'\n",
    "metaclass": "class T(metaclass=Reg):\n    def _setup(self):\n        return 1\n",
    "class-argument": "class T(table=True):\n    def _setup(self):\n        return 1\n",
    "decorated-class": "@register\nclass T:\n    def _setup(self):\n        return 1\n",
    "type-alias-doc": 'type X = int\n"""Doc for X."""\n',
    "receiving-generator": "def f():\n    raise NotImplementedError\n    x = yield\n",
    "streamlit": "import streamlit as st\n\ndf = 1\ndf\n",
    "notebook": "# %%\ndf = 1\ndf\n",
}


@pytest.mark.parametrize("source", PY_HOOKS.values(), ids=PY_HOOKS)
def test_python_code_used_behind_the_scenes_is_not_provable(repo, source):
    assert not [s for s in dead(repo, {"a.py": source}) if s.provable]


def test_plain_python_classes_keep_their_verdict(repo):
    source = "@dataclass\nclass T:\n    def _setup(self):\n        return 1\n\n\ndf = 1\ndf\n"
    spans = dead(repo, {"a.py": source})
    assert {("T._setup", True), ("df", True)} <= summary(spans)


def test_script_methods_that_something_else_may_call(repo):
    def method(before: str = "", name: str = "nightly") -> str:
        return f"export class A {{\n  {before}private {name}() {{ return 1; }}\n}}\n"

    files = {
        "own-line.ts": method("@Cron('0 0 * * *')\n  "),
        "same-line.ts": method("@Cron('0 0 * * *') "),
        "commented.ts": method("@Cron('0 0 * * *')\n  // every night\n  "),
        "tested.ts": method(name="checked"),
        "tested.spec.ts": "new A()['checked']();\n",
        "by-string.ts": method(name="booted"),
        "other.ts": "export const b = (a: any) => a['booted']();\n",
        "dead.ts": method(name="orphan"),
        "neighbour.ts": "class B {\n  @In() x = 1;\n  private lone() { return 1; }\n}\nnew B();\n",
    }
    spans = {s.path: s.provable for s in dead(repo, files) if s.kind == "unused_function"}
    assert spans == {
        "own-line.ts": False, "same-line.ts": False, "commented.ts": False, "tested.ts": False,
        "by-string.ts": False,
        "dead.ts": True, "neighbour.ts": True,
    }  # fmt: skip


def test_a_const_enum_after_a_jump_is_live(repo):
    source = "export function f() {\n  return E.A;\n  const enum E { A }\n}\n"
    assert not [s for s in dead(repo, {"a.ts": source}) if s.provable]


def test_a_type_that_only_asserts_is_not_provable(repo):
    source = "export const a = 1;\ntype _ = Assert<typeof a>;\ntype Unused = 1;\n"
    spans = dead(repo, {"a.ts": source})
    assert summary(spans, "unused_type") == {("_", False), ("Unused", True)}


def test_many_imports_and_definitions_take_linear_time(repo):
    names = [f"n{i}" for i in range(20_000)]
    files = {
        "a.py": "from m import (\n" + "".join(f"    {n},\n" for n in names) + ")\nn0\n",
        "b.ts": "".join(f"import {{ {n} }} from 'm';\n" for n in names),
        "c.ts": "".join(f"export {{ {n} }};\nconst {n} = 1;\n" for n in names),
    }
    started = time.process_time()
    dead(repo, files)
    assert time.process_time() - started < 20


def test_white_space_in_a_dotted_import_does_not_make_it_unused(repo):
    source = "import infra . db\nimport other . thing\n\ninfra.db.connect()\n"
    assert {s.symbol for s in dead(repo, {"app.py": source})} == {"other"}
