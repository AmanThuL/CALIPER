"""Which imports are questioned: new ones that nothing known provides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from caliper.ingest.projects import _matches
from caliper.registry.names import Tracked, find_environment
from caliper.schema.v1_1 import MetricResult
from test.registry.test_names import install

GHOST = "zz_ghost_lib"
PACKAGE = json.dumps({"name": "web", "dependencies": {}})


def rules(result: MetricResult) -> dict[str, str]:
    """Rule by the name as it is imported or declared."""
    return {str(f.symbol).replace("-", "_"): f.rule_id for f in result.findings}


# -- Python ------------------------------------------------------------------


def test_similar_names_of_known_projects_explain_nothing(analyse, registry) -> None:
    base = {
        "requirements.txt": "requests\nnumpy\n",
        "uv.lock": 'version = 1\n[[package]]\nname = "zz-obscure"\nversion = "1"\n',
    }
    source = "import requests_retry_magic\nimport zz_obscure_tools\n"
    assert rules(analyse(base, {"a.py": source})) == {
        "requests_retry_magic": "PHR-007",
        "zz_obscure_tools": "PHR-007",
    }


def test_a_similar_dependency_explains_only_if_it_was_there_before(analyse, registry) -> None:
    registry.add_pypi("ghost-vendor-kit")
    listed = {"requirements.txt": "ghost-vendor-kit\n"}
    assert rules(analyse(listed, {"a.py": "import ghostvendorkit_x\n"})) == {
        "ghostvendorkit_x": "PHR-006"
    }
    assert rules(analyse({}, {**listed, "a.py": "import ghostvendorkit_x\n"})) == {
        "ghostvendorkit_x": "PHR-007"
    }


def test_spellings_that_cannot_be_looked_up_do_not_excuse(analyse, registry, monkeypatch) -> None:
    from caliper.registry.clients import HttpResponse

    answer = registry.__class__.__call__

    def flaky(self, url, headers, timeout, max_bytes):
        if "ghost" in url and not url.endswith("/zz-ghost-lib/"):
            return HttpResponse(503)
        return answer(self, url, headers, timeout, max_bytes)

    monkeypatch.setattr(registry.__class__, "__call__", flaky)
    assert rules(analyse({}, {"a.py": f"import {GHOST}\n"})) == {GHOST: "PHR-007"}


@pytest.mark.parametrize(
    ("base", "head"),
    [
        (f"import os, {GHOST}\n", f"import {GHOST}\n"),
        (f"import os.path as p, {GHOST}.sub\n", f"from {GHOST} import x\n"),
        (f"try:\n    from {GHOST} import x\nexcept ImportError:\n    x = 1\n", f"import {GHOST}\n"),
    ],
)
def test_a_name_imported_at_base_is_known_however_written(analyse, base, head) -> None:
    assert analyse({"a.py": base}, {"b.py": head}).findings == []


def test_mention_of_the_name_at_base_is_not_an_import(analyse) -> None:
    base = {"a.py": f'TEXT = """\nimport {GHOST}\n"""\n'}
    assert rules(analyse(base, {"b.py": f"import {GHOST}\n"})) == {GHOST: "PHR-007"}


def test_continued_statements_count_as_a_whole(analyse) -> None:
    before = "import os, \\\n    sys\n"
    after = f"import os, \\\n    {GHOST}\n"
    assert rules(analyse({"a.py": before}, {"a.py": after})) == {GHOST: "PHR-007"}


@pytest.mark.parametrize(
    "source",
    [
        f"# sys.path is left alone\nimport {GHOST}\n",
        f"if True:\n    import {GHOST}\n",
        f"import ui_{GHOST}\n",
    ],
)
def test_words_and_wrappers_do_not_excuse(analyse, source: str) -> None:
    (finding,) = analyse({}, {"a.py": source}).findings
    assert finding.rule_id == "PHR-007"
    assert "no manifest declares it" in finding.message


@pytest.mark.parametrize(
    ("extra", "source"),
    [
        ({"environment.yml": "dependencies:\n  - hoomd\n"}, "import hoomd\n"),
        (
            {"package.xml": "<package><depend>nav_zz_msgs</depend></package>"},
            "import nav_zz_msgs\n",
        ),
        ({"requirements.txt": "pywin32\n"}, "import winerror\nimport ntsecuritycon\n"),
        ({"forms/main.ui": "<ui/>"}, "import ui_main\n"),
        ({"rs/Cargo.toml": '[lib]\nname = "zz_fast"\n', "rs/src/lib.rs": ""}, "import zz_fast\n"),
        ({}, "import geometry_msgs.msg\nimport usocket\nimport RPi.GPIO\nimport awsglue\n"),
        ({}, "import Tkinter\nimport dummy_threading\n"),
    ],
)
def test_modules_that_come_from_elsewhere_are_quiet(analyse, registry, extra, source) -> None:
    registry.add_pypi("pywin32")
    assert analyse(extra, {"a.py": source}).findings == []


def test_a_directory_without_source_leaves_a_note(analyse) -> None:
    result = analyse({f"docs/{GHOST}/x.md": ""}, {"a.py": f"import {GHOST}\n"})
    assert result.findings == []
    assert "IMPORT_MATCHES_DIRECTORY" in {n.code for n in result.notes}


@pytest.mark.parametrize(
    "extra",
    [
        {f"docs/{GHOST}/x.md": ""},
        {"x/pyproject.toml": f'[project]\nname = "{GHOST}"\nversion = "1"\n'},
    ],
)
def test_a_path_that_the_change_adds_explains_no_import(analyse, extra) -> None:
    source = {"a.py": f"import {GHOST}\n"}
    (finding,) = analyse({}, {**extra, **source}).findings
    assert (finding.rule_id, finding.path) == ("PHR-007", "a.py")
    assert "this change adds a path of that name" in finding.message
    assert analyse({}, {f"lib/{GHOST}/x.py": "", **source}).findings == []


def test_generated_protocol_modules(analyse) -> None:
    source = {"a.py": "import zz_api_pb2\nimport zz_api_pb2_grpc\n"}
    noted = analyse({}, source)
    assert noted.findings == []
    assert "GENERATED_IMPORT_NOT_CHECKED" in {n.code for n in noted.notes}
    for known in ({"proto/zz-api.proto": ""}, {"zz_api_pb2.py": "", "zz_api_pb2_grpc.py": ""}):
        found = analyse({}, {**known, **source})
        assert "GENERATED_IMPORT_NOT_CHECKED" not in {n.code for n in found.notes}


def test_computed_imports_leave_a_note(analyse) -> None:
    base = {"a.py": "import importlib\nimportlib.import_module(OLD)\n"}
    head = {
        "a.py": base["a.py"] + "importlib.import_module(NEW)\n",
        "b.ts": "import(path);\nimport('./a');\n",
        "tests/test_a.py": "__import__(NAME)\n",
    }
    (note,) = [n for n in analyse(base, head).notes if n.code == "IMPORT_NAME_COMPUTED"]
    assert note.message.startswith("2 import(s)") and note.message.endswith(": a.py:3, b.ts:1")


def test_a_shared_namespace_is_not_taken_for_checked(analyse, registry) -> None:
    registry.add_pypi("google-zz-widgets")
    source = {"a.py": "import google.zz_widgets\n"}
    result = analyse({}, source)
    assert "NAMESPACE_IMPORT_NOT_CHECKED" in {n.code for n in result.notes}
    declared = analyse({"requirements.txt": "google-zz-widgets\n"}, source)
    assert "NAMESPACE_IMPORT_NOT_CHECKED" not in {n.code for n in declared.notes}


def test_the_mcp_profile_stops_looking_after_its_own_budget(analyse, monkeypatch) -> None:
    from caliper.engines import registry as engine

    budgets = []
    original = engine.open_verifier

    def recording(*args, budget_s, **options):
        budgets.append(budget_s)
        return original(*args, budget_s=budget_s, **options)

    monkeypatch.setattr(engine, "open_verifier", recording)
    analyse({}, {"requirements.txt": "six\n"}, profile="mcp")
    analyse({}, {"requirements.txt": "six\n"})
    assert budgets[0] <= 2.0 < budgets[1]


# -- the environment ---------------------------------------------------------


def test_an_environment_behind_a_committed_link_is_not_believed(tmp_path: Path) -> None:
    install(tmp_path / "env", "kit", "kit")
    (tmp_path / ".venv").symlink_to("env")
    committed = ["env/lib/python3.13/site-packages/kit/__init__.py"]
    assert find_environment(None, Tracked(tmp_path, committed)) is None
    assert find_environment(None, Tracked(tmp_path, [], [".venv"])) is None
    assert find_environment(None, Tracked(tmp_path, ["README.md"])) is not None


def test_a_committed_node_modules_proves_nothing(analyse) -> None:
    source = f'import x from "{GHOST}";\n'
    head = {f"node_modules/{GHOST}/package.json": "{}", "a.ts": source, "package.json": PACKAGE}
    assert rules(analyse({}, head)) == {GHOST: "PHR-007"}


# -- TypeScript and JavaScript -----------------------------------------------


@pytest.mark.parametrize("path", ["a.ts", "types/a.d.ts"])
def test_types_only_packages_provide_their_module(analyse, registry, path: str) -> None:
    registry.add_npm("@types/estree")
    manifest = json.dumps({"dependencies": {"@types/estree": "1"}})
    source = 'import * as ESTree from "estree";\nimport { Node } from "estree";\n'
    assert analyse({"package.json": manifest}, {path: source}).findings == []


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ('import {\n  a,\n} from "react";\n', 'import {\n  a,\n} from "%s";\n'),
        ('export {\n  a,\n} from "react";\n', 'export {\n  a,\n} from "%s";\n'),
    ],
)
def test_the_specifier_of_a_long_import_may_be_all_that_changed(analyse, before, after) -> None:
    result = analyse({"package.json": PACKAGE, "a.ts": before}, {"a.ts": after % GHOST})
    assert rules(result) == {GHOST: "PHR-007"}


@pytest.mark.parametrize(
    ("config", "text", "rule"),
    [
        ("vite.config.js", 'export default {resolve: {alias: {"%s": "./x"}}}', "PHR-006"),
        ("vite.config.js", 'export default {resolve: {alias: {"other": "./x"}}}', "PHR-007"),
        ("examples/x/vite.config.js", 'export default {alias: {"%s": "./x"}}', "PHR-007"),
        ("webpack.config.js", 'module.exports = {remotes: {"%s": "x@/r.js"}}', "PHR-006"),
        ("deno.json", '{"tasks": {"dev": "run"}}', "PHR-007"),
    ],
)
def test_an_alias_explains_the_name_it_defines_below_it(analyse, config, text, rule) -> None:
    base = {"package.json": PACKAGE, config: text.replace("%s", GHOST)}
    result = analyse(base, {"src/a.ts": f'import x from "{GHOST}";\n'})
    assert rules(result) == {GHOST: rule}


def test_an_npm_name_needs_a_path_of_the_base(analyse) -> None:
    path, source = {f"{GHOST}/readme.md": ""}, {"src/a.ts": f'import x from "{GHOST}";\n'}
    base = {"package.json": PACKAGE}
    assert rules(analyse({**base, **path}, source)) == {GHOST: "PHR-006"}
    assert rules(analyse(base, {**path, **source})) == {GHOST: "PHR-007"}
    stray = {f"x/{GHOST}/package.json": json.dumps({"name": GHOST})}
    assert rules(analyse(base, {**stray, **source})) == {GHOST: "PHR-007"}


def test_a_new_member_of_the_workspace_can_be_imported(analyse) -> None:
    base = {"package.json": json.dumps({"workspaces": ["packages/*"]}), "src/a.ts": ""}
    head = {
        "packages/x/package.json": json.dumps({"name": GHOST}),
        "src/a.ts": f'import x from "{GHOST}";\n',
    }
    assert analyse(base, head).findings == []


def test_npm_specifiers_declare_what_they_import(analyse) -> None:
    source = f'import x from "npm:{GHOST}@1/sub";\n'
    assert rules(analyse({}, {"a.ts": source})) == {GHOST: "PHR-001"}
    assert analyse({"a.ts": source}, {"b.ts": source}).findings == []


def test_inline_dependencies_are_new_only_once(analyse) -> None:
    script = f'# /// script\n# dependencies = ["{GHOST}"]\n# ///\n'
    assert rules(analyse({}, {"a.py": script})) == {GHOST: "PHR-001"}
    assert analyse({"a.py": script}, {"b.py": script}).findings == []


@pytest.mark.parametrize(
    ("directory", "pattern", "member"),
    [
        ("packages/a", "packages/*", True),
        ("packages/a", "./packages/*/", True),
        ("packages/a/b", "packages/*", False),
        ("packages/a/b", "packages/**", True),
        ("apps/x", "{apps,packages}/*", True),
        ("bc", "{a,b}{,c}", True),
        ("tools/web", "web", False),
    ],
)
def test_workspace_globs(directory: str, pattern: str, member: bool) -> None:
    assert _matches(directory, pattern) is member
