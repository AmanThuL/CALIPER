from __future__ import annotations

from caliper.graph import build_import_graph, strongly_connected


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
