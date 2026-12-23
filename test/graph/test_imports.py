from __future__ import annotations

import time

import pytest

from caliper.graph import build_import_graph, imports, strongly_connected
from caliper.graph.imports import load_jsonc


def build(repo, files, roots=("",)):
    modules = repo(files)
    read = {path: text.encode() for path, text in files.items()}.get
    return build_import_graph(list(files), modules.get, roots, read=read)


def test_src_layout_and_submodule_imports(repo):
    graph = build(
        repo,
        {
            "src/pkg/__init__.py": "from pkg.a import A\n",
            "src/pkg/a.py": "from pkg import b\nA = 1\n",
            "src/pkg/b.py": "import requests\n",
        },
    )
    assert graph.modules == {
        "pkg": "src/pkg/__init__.py",
        "pkg.a": "src/pkg/a.py",
        "pkg.b": "src/pkg/b.py",
    }
    # `from pkg import b` depends on pkg.b, not on the package that happens to contain it.
    assert graph.edges == {"pkg": {"pkg.a"}, "pkg.a": {"pkg.b"}, "pkg.b": set()}
    assert strongly_connected(graph.edges) == []
    assert list(graph.external) == ["requests"]


def test_taking_a_name_from_the_package_is_a_real_cycle(repo):
    graph = build(
        repo,
        {
            "pkg/__init__.py": "VERSION = 1\nfrom . import a\n",
            "pkg/a.py": "from pkg import VERSION\n",
        },
    )
    assert strongly_connected(graph.edges) == [("pkg", "pkg.a")]
    assert graph.edge_lines["pkg", "pkg.a"] == 2


def test_relative_levels_and_namespace_packages(repo):
    graph = build(
        repo,
        {
            "ns/sub/__init__.py": "",
            "ns/sub/mod.py": "from .. import other\nfrom .sibling import x\nfrom . import sibling\n",
            "ns/sub/sibling.py": "x = 1\n",
            "ns/other.py": "from ns.sub import mod\nimport ns\nimport ns.sub.mod\nfrom ns import sub\n",
        },
    )
    assert graph.edges["ns.sub.mod"] == {"ns.other", "ns.sub.sibling"}
    assert graph.edges["ns.other"] == {"ns.sub.mod", "ns.sub"}
    assert strongly_connected(graph.edges) == [("ns.other", "ns.sub.mod")]
    assert graph.external == {}


def test_script_directories_and_nested_projects(repo):
    graph = build(
        repo,
        {
            "tools/run.py": "import helpers\n",
            "tools/helpers.py": "",
            "services/api/api/__init__.py": "",
            "services/api/api/core.py": "",
            "services/api/tests/test_core.py": "from api import core\n",
        },
    )
    assert graph.edges["tools.run"] == {"tools.helpers"}
    assert graph.edges["services.api.tests.test_core"] == {"services.api.api.core"}


def test_local_directories_do_not_capture_installed_packages(repo):
    graph = build(
        repo,
        {
            "docker/build.py": "",
            "app/integrations/redis/__init__.py": "",
            "app/integrations/redis/client.py": "import redis\n",
            "app/__init__.py": "",
            "app/main.py": "import docker\nimport logging\n",
            "logging/setup.py": "",
        },
    )
    assert graph.edges["app.integrations.redis.client"] == set()
    assert sorted(graph.external) == ["docker", "logging", "redis"]


def test_type_only_and_deferred_edges(repo):
    graph = build(
        repo,
        {
            "a.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import b\n",
            "b.py": "import a\n",
            "c.py": "def f():\n    import d\n",
            "d.py": "import c\n",
            "e.pyi": "import a\n",
        },
    )
    assert strongly_connected(graph.edges) == [("c", "d")]
    assert graph.type_edges == {"a": {"b"}, "e": {"a"}}
    assert graph.all_edges()["a"] == {"b"}
    assert graph.deferred_edges == {("c", "d")}
    assert graph.edge_lines["a", "b"] == 3


def test_typescript_resolution(repo):
    graph = build(
        repo,
        {
            "tsconfig.json": """{
              // aliases
              "extends": "./tsconfig.base",
              "compilerOptions": { "strict": true, },
            }""",
            "tsconfig.base.json": """{"compilerOptions": {"baseUrl": "./src",
              "paths": {"@app/*": ["app/*"], "exact": ["app/util.ts"], "@gone/*": ["nowhere/*"]}}} /* c */""",
            "src/main.ts": """
              import a from "./app/util.js";
              import b from "./app";
              import c from "@app/view";
              import d from "exact";
              import e from "app/util";
              import type F from "./types";
              import g from "@scope/pkg/deep";
              import h from "lodash/fp";
              import fs from "node:fs";
              import p from "path";
              import x from "@gone/thing";
              import y from "@/unconfigured";
              import z from "virtual:thing";
              import css from "./style.css";
            """,
            "src/app/util.ts": "export default 1;",
            "src/app/index.ts": "export default 1;",
            "src/app/view.tsx": "import m from '../main';",
            "src/types.d.ts": "export default 1;",
        },
    )
    assert graph.edges["src/main.ts"] == {"src/app/util.ts", "src/app/index.ts", "src/app/view.tsx"}
    assert graph.type_edges == {"src/main.ts": {"src/types.d.ts"}}
    assert sorted(graph.external) == ["@scope/pkg", "lodash"]
    assert strongly_connected(graph.edges) == [("src/app/view.tsx", "src/main.ts")]


def test_referenced_tsconfig_and_javascript(repo):
    graph = build(
        repo,
        {
            "web/tsconfig.json": '{"files": [], "references": [{"path": "./tsconfig.app.json"}]}',
            "web/tsconfig.app.json": '{"compilerOptions": {"paths": {"~/*": ["./src/*"]}}}',
            "web/src/a.ts": 'import b from "~/b"; export * from ".";',
            "web/src/b.ts": "export default 1;",
            "web/src/index.ts": "export * from './a';",
            "lib/x.js": "const y = require('./y'); require('express');",
            "lib/y.js": "module.exports = 1;",
        },
    )
    assert graph.edges["web/src/a.ts"] == {"web/src/b.ts", "web/src/index.ts"}
    assert graph.edges["lib/x.js"] == {"lib/y.js"}
    assert list(graph.external) == ["express"]


def test_unreadable_inputs_are_ignored(repo):
    files = {"tsconfig.json": "{oops", "a.ts": "import x from '../../escape'; import y from 'pkg';"}
    graph = build(repo, files)
    assert graph.edges == {"a.ts": set()}
    assert list(graph.external) == ["pkg"]
    empty = build_import_graph(["a.py", "README.md"], lambda _: None)
    assert empty.modules == {"a": "a.py"} and empty.edges == {"a": set()}


def test_stdlib_names_are_not_captured_by_sibling_files(repo):
    graph = build(
        repo, {"utils/logging.py": "from utils import foo\n", "utils/foo.py": "import logging\n"}
    )
    assert strongly_connected(graph.edges) == []
    assert list(graph.external) == ["logging"]


def edges(graph) -> set[tuple[str, str]]:
    """Runtime edges between paths."""
    return {(graph.modules[s], graph.modules[t]) for s, ts in graph.edges.items() for t in ts}


@pytest.mark.parametrize(
    ("statement", "extra"),
    [
        ("import json\n", {"tests/fixtures/pkg/__init__.py": "", "tests/fixtures/json.py": ""}),
        ("import requests\n", {"typings/requests/__init__.pyi": "def get(): ...\n"}),
        (
            "import requests\n",
            {"examples/pyproject.toml": "[project]\n", "examples/requests.py": ""},
        ),
        ("import logging.config\n", {"src/logging/__init__.py": "", "src/logging/config.py": ""}),
    ],
    ids=["fixture-named-like-stdlib", "stub", "example-project", "stdlib-package"],
)
def test_a_library_is_not_taken_for_a_file_of_the_same_name(repo, statement, extra):
    graph = build(repo, {"src/svc/__init__.py": "", "src/svc/s.py": statement, **extra})
    assert edges(graph) == set()
    assert graph.unresolved == []
    assert set(graph.external) == {statement.split()[1].split(".")[0]}


def test_tests_may_still_import_their_own_helpers(repo):
    files = {"tests/fixtures/pkg/__init__.py": "", "tests/fixtures/pkg/a.py": "X = 1\n"}
    graph = build(repo, {**files, "tests/fixtures/run.py": "from pkg.a import X\n"})
    assert edges(graph) == {("tests/fixtures/run.py", "tests/fixtures/pkg/a.py")}


@pytest.mark.parametrize("prefix", ["backend/", "services/api/src/"])
@pytest.mark.parametrize("init", [True, False], ids=["package", "namespace-package"])
def test_nested_layouts_resolve_with_and_without_init(repo, prefix, init):
    source, target = f"{prefix}app/domain/a.py", f"{prefix}app/infra/db.py"
    files = {source: "from app.infra.db import y\n", target: "y = 1\n"}
    if init:
        files[f"{prefix}app/__init__.py"] = ""
    graph = build(repo, files)
    assert edges(graph) == {(source, target)}
    assert graph.external == {}


def test_a_declared_dependency_beats_a_folder_that_only_looks_like_it(repo):
    files = {
        "svc/clients/redis/client.py": "",
        "svc/clients/main.py": "from redis.client import R\n",
    }
    assert edges(build(repo, files)) == {("svc/clients/main.py", "svc/clients/redis/client.py")}
    modules = repo(files)
    graph = build_import_graph(files, modules.get, third_party=lambda name: name == "redis")
    assert edges(graph) == set()
    assert list(graph.external) == ["redis"]
    [doubt] = graph.unresolved
    assert doubt.targets == ("svc/clients/redis/client.py",)


def test_a_name_held_by_two_projects_is_a_guess(repo):
    files = {
        "one/pyproject.toml": "[project]\n", "one/shared/__init__.py": "X = 1\n",
        "two/pyproject.toml": "[project]\n", "two/shared/__init__.py": "X = 1\n",
        "app/main.py": "from shared import X\n",
    }  # fmt: skip
    graph = build(repo, files)
    assert edges(graph) == set()
    assert [u.targets for u in graph.unresolved] == [
        ("one/shared/__init__.py", "two/shared/__init__.py")
    ]
    del files["two/shared/__init__.py"]
    assert edges(build(repo, files)) == {("app/main.py", "one/shared/__init__.py")}


def test_missing_local_modules_are_unresolved(repo):
    graph = build(
        repo,
        {
            "app/__init__.py": "",
            "app/a.py": "from app.gone import x\nfrom .lost import y\nimport numpy\n",
            "web/a.ts": "import '../infra/gone';\nimport './a.css';\nimport 'react';\n",
        },
    )
    assert [(u.source, u.targets) for u in graph.unresolved] == [
        ("app/a.py", ("app/gone.py",)),
        ("app/a.py", ("app/lost.py",)),
        ("web/a.ts", ("infra/gone.ts",)),
    ]
    assert set(graph.external) == {"numpy", "react"}


def test_package_json_imports_exports_and_workspaces(repo):
    graph = build(
        repo,
        {
            "package.json": '{"name": "root", "workspaces": ["packages/*"]}',
            "packages/core/package.json": """{
                "name": "@acme/core",
                "imports": {"#infra/*": "./src/infra/*.js", "#left": "left-pad"},
                "exports": {".": "./dist/index.js", "./db": {"import": "./dist/infra/db.js"}}
            }""",
            "packages/core/src/index.ts": "",
            "packages/core/src/infra/db.ts": "",
            "packages/core/src/sub.ts": "import '#infra/db';\nimport '#left';\n",
            "packages/core/src/self.ts": "import '@acme/core/db';\n",
            "packages/app/package.json": '{"name": "app"}',
            "packages/app/main.ts": "import '@acme/core';\nimport 'app';\n",
        },
    )
    core = "packages/core/src"
    assert edges(graph) == {
        (f"{core}/sub.ts", f"{core}/infra/db.ts"),
        (f"{core}/self.ts", f"{core}/infra/db.ts"),
        ("packages/app/main.ts", f"{core}/index.ts"),
    }
    assert set(graph.external) == {"left-pad", "@acme/core", "app"}


def test_the_most_specific_export_pattern_wins(repo):
    exports = '{"./*.js": "./*.js", "./*": "./*.js", "./deep/*": "./other/*.js"}'
    files = {
        "package.json": f'{{"name": "lib", "exports": {exports}}}',
        "a/b.ts": "", "other/c.ts": "", "deep/c.ts": "",
        "main.ts": "import 'lib/a/b.js';\nimport 'lib/deep/c';\nimport 'lib/a/lost.js';\n",
    }  # fmt: skip
    graph = build(repo, files)
    assert edges(graph) == {("main.ts", "a/b.ts"), ("main.ts", "other/c.ts")}
    assert [u.targets for u in graph.unresolved] == [("a/lost.js",)]


@pytest.mark.parametrize(
    "files",
    [
        {"examples/celery/src/app/__init__.py": "from celery import Celery\n"},
        {"docs_src/opentelemetry/one.py": "from opentelemetry.sdk.trace import T\n"},
        {
            "package.json": '{"name": "r", "workspaces": ["packages/*"]}',
            "sample/06/package.json": '{"name": "mongoose"}',
            "sample/06/index.ts": "",
            "sample/14/a.ts": "import 'mongoose';\n",
        },
    ],
    ids=["folder-of-an-example", "folder-of-a-tutorial", "sample-named-like-a-package"],
)
def test_an_example_is_not_the_library_it_is_named_after(repo, files):
    graph = build(repo, files)
    assert edges(graph) == set()
    assert graph.unresolved == []
    assert len(graph.external) == 1


def test_uses_hold_only_what_comes_from_the_target(repo):
    graph = build(
        repo,
        {
            "pkg/__init__.py": "",
            "pkg/a.py": "X = 1\n",
            "pkg/b.py": "",
            "main.py": "import pkg.a, pkg.b\nfrom pkg import a, b\n",
        },
    )
    said = [(i.line, i.module, i.names) for i in graph.uses["main", "pkg.b"]]
    assert said == [(1, "pkg.b", ()), (2, "pkg", ("b",))]


def chain(length: int) -> dict[str, str]:
    links = {f"c/{n}.json": f'{{"extends": "./{n + 1}.json"}}' for n in range(length)}
    paths = '{"compilerOptions": {"paths": {"@db": ["../infra/db"]}}}'
    return {**links, f"c/{length}.json": paths, "tsconfig.json": '{"extends": "./c/0.json"}'}


def test_a_long_extends_chain_is_reported_not_a_crash(repo):
    code = {"a.ts": "import '@db';\nimport './b';\n", "b.ts": "", "infra/db.ts": ""}
    graph = build(repo, {**code, **chain(10)})
    assert edges(graph) == {("a.ts", "infra/db.ts"), ("a.ts", "b.ts")}
    assert graph.unread_configs == set()
    graph = build(repo, {**code, **chain(600)})
    assert edges(graph) == {("a.ts", "b.ts")}
    assert graph.unread_configs


@pytest.mark.parametrize(
    "config",
    [
        '{"compilerOptions": {}, "x": "' + "y" * 5000 + '"}',
        '{"compilerOptions": {"paths": {',
        '{"a": ' + "[" * 1500 + "]" * 1500 + ', "b": ]}',
        '{"compilerOptions": {"paths": {' + ",".join(f'"@{n}/*": []' for n in range(300)) + "}}}",
    ],
    ids=["too-large", "malformed", "nested", "too-many-aliases"],
)
def test_configuration_that_cannot_be_used_is_named(repo, monkeypatch, config):
    monkeypatch.setattr(imports, "_MAX_WILDCARDS", 200)
    files = {"a.ts": "import 'x';\n", "tsconfig.json": config}
    read = {path: text.encode() for path, text in files.items()}.get
    graph = build_import_graph(files, repo(files).get, read=read, max_config_bytes=4500)
    assert graph.unread_configs == {"tsconfig.json"}


@pytest.mark.parametrize("unit", ["/*", '"\\', ", ", '"a', "/* "])
def test_reading_jsonc_takes_linear_time(unit):
    started = time.process_time()
    load_jsonc((unit * (400_000 // len(unit))).encode())
    assert time.process_time() - started < 5  # 48 KB used to take 15 seconds


def test_scripts_without_an_extension_take_part(repo, parse):
    files = {"pkg/__init__.py": "", "serve.py": "", "lib.js": "", "README": "import pkg\n"}
    modules = {
        **repo(files),
        "bin/serve": parse("import pkg\nimport serve\n", "x.py"),
        "bin/run": parse("require('../lib');\nrequire('./tool');\n", "x.js"),
        "bin/tool": parse("", "x.js"),
    }
    graph = build_import_graph([*files, *modules], modules.get)
    assert "README" not in graph.modules
    assert edges(graph) == {
        ("bin/serve", "pkg/__init__.py"), ("bin/serve", "serve.py"),
        ("bin/run", "lib.js"), ("bin/run", "bin/tool"),
    }  # fmt: skip


def test_files_shipped_in_a_package_import_their_neighbours(repo):
    app = "lib/pkg/.assets/app"
    files = {
        "lib/pkg/__init__.py": "",
        f"{app}/main.py": "from data import X\n",
        f"{app}/data.py": "X = 1\n",
    }
    assert edges(build(repo, files)) == {(f"{app}/main.py", f"{app}/data.py")}
