from __future__ import annotations

import pytest

from caliper.errors import ConfigError
from caliper.ingest.context import (
    AnalysisContext,
    build_full_context,
    build_longitudinal_context,
    build_pr_context,
)
from caliper.ingest.prmeta import build_metadata
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import Scope

FUNC = "def f(a):\n    # note\n    return a\n"


def codes(ctx) -> set[str]:
    return {n.code for n in ctx.notes}


def test_pr_context_diffs_from_merge_base_and_reads_config_from_base(make_repo) -> None:
    repo = make_repo(
        {
            "caliper.policy.yaml": "rules: {COC-001: {thresholds: {max_cognitive: 9}}}\n",
            "src/a.py": FUNC,
            "tests/test_a.py": "def test_a():\n    assert True\n",
            "old.py": FUNC * 3,
        }
    )
    repo.branch("feature")
    repo.commit(
        {
            "caliper.policy.yaml": "rules: {COC-001: {thresholds: {max_cognitive: 99}}}\n",
            "src/a.py": FUNC + "\ndef g():\n    return 1\n",
            "new.py": FUNC,
            "old.py": None,
            "renamed.py": FUNC * 3,
            "main.go": "package main\n",
            "vendor/v.py": "x = 1\n",
            "notes.md": "n\n",
            "dist/site.css": "a{}\n",
        }
    )
    repo.checkout("main")
    repo.commit({"only_on_main.py": FUNC})
    ctx = build_pr_context(repo.path, "main", "feature", pr=build_metadata(title="feat: x"))

    assert ctx.mode is Scope.PR_DIFF
    assert "only_on_main.py" not in ctx.changes, "diffed from the merge base"
    assert ctx.policy.threshold("COC-001", "max_cognitive") == 9
    assert ctx.config.policy_source == "base"
    assert ctx.governance_changes == ["caliper.policy.yaml"]
    assert ctx.analysed_files() == ["new.py", "renamed.py", "src/a.py"]
    assert ctx.all_source_files() == ["new.py", "renamed.py", "src/a.py", "tests/test_a.py"]
    assert ctx.base_source_files(tests=False) == ["old.py", "src/a.py"]
    assert ctx.base_path("renamed.py") == "old.py"
    assert ctx.base_path("new.py") is None
    assert ctx.base_path("src/a.py") == "src/a.py"
    assert ctx.base_path("tests/test_a.py") == "tests/test_a.py"
    assert ctx.is_test("tests/test_a.py") and not ctx.is_test("src/a.py")
    assert ctx.touches("src/a.py", 4, 6) and not ctx.touches("src/a.py", 1, 3)

    head = ctx.head_module("src/a.py")
    base = ctx.base_module("src/a.py")
    assert head is not None and base is not None
    assert [f.name for f in head.functions] == ["f", "g"]
    assert [f.name for f in base.functions] == ["f"]
    assert ctx.head_module("src/a.py") is head
    assert ctx.head_module("main.go") is None
    assert ctx.head_module("old.py") is None
    assert ctx.base_module("old.py") is not None

    assert ctx.sloc() == 2 + 6 + 4
    coverage = ctx.coverage()
    assert coverage.languages == {"python": 3}
    assert coverage.unsupported_languages == {"go": 1}
    assert coverage.unsupported_files == 1
    assert coverage.excluded_files == 2
    assert ctx.excluded_changes() == ["dist/site.css", "vendor/v.py"]
    assert ctx.unannounced_exclusions() == ["vendor/v.py"]
    assert coverage.sloc == 12
    assert {"UNSUPPORTED_LANGUAGE", "EXCLUDED_CHANGE"} <= codes(ctx)
    assert not ctx.parse_failures
    ctx.close()


def test_worktree_pr_context_and_first_time_policy(make_repo) -> None:
    repo = make_repo({"a.py": FUNC})
    repo.write("b.py", FUNC)
    repo.write("caliper.policy.yaml", "rules: {COC-001: {enforced: false}}\n")
    repo.write("caliper.arch.yaml", "layers: [{name: core, paths: ['**/*.py']}]\n")
    ctx = build_pr_context(repo.path, profile="mcp")
    assert ctx.head.label == "worktree"
    assert ctx.profile == "mcp"
    assert ctx.analysed_files() == ["b.py"]
    assert ctx.policy.rule("COC-001").enforced, "policy absent at base: defaults"
    assert ctx.config.policy_source == "defaults"
    assert ctx.contract is not None
    assert ctx.config.contract_source == "worktree"
    assert {"HEAD_POLICY_IGNORED", "CONTRACT_FROM_HEAD"} <= codes(ctx)


@pytest.mark.parametrize(
    ("path", "before", "after", "governs"),
    [
        ("gate/action.yml", "run: caliper gate\n", "run: true\n", True),
        ("gate/run.sh", "#!/bin/sh\ncaliper gate\n", "#!/bin/sh\ntrue\n", True),
        ("gate/action.yml", "run: ./check\n", "run: caliper gate --approved\n", True),
        ("setup/action.yml", "run: npm ci\n", "run: npm install\n", False),
        ("setup/run.sh", "# caliper runs later\nnpm ci\n", "npm install\n", False),
    ],
)
def test_a_local_action_that_calls_the_gate_governs_it(
    make_repo, path, before, after, governs
) -> None:
    path = f".github/actions/{path}"
    repo = make_repo({path: before})
    repo.write(path, after)
    assert build_pr_context(repo.path).governance_changes == [path] * governs


def test_a_script_under_a_foreign_extension_is_named(make_repo) -> None:
    repo = make_repo({"old.txt": "#!/usr/bin/env python3\nprint(1)\n"})
    repo.write("run.tpl", "#!/usr/bin/env python3\nprint(1)\n")
    repo.write("run.py", "#!/usr/bin/env python3\nprint(1)\n")
    repo.write("notes.tpl", "print(1)\n")
    repo.write("vendor/run.tpl", "#!/usr/bin/env python3\n")
    notes = build_pr_context(repo.path).notes
    assert [n.path for n in notes if n.code == "SCRIPT_NOT_ANALYSED"] == ["run.tpl"]


def test_contract_from_base_and_invalid_head_config(make_repo) -> None:
    repo = make_repo({"caliper.arch.yaml": "layers: [{name: a, paths: ['a/**']}]\n", "x.py": FUNC})
    repo.write("caliper.arch.yaml", "layers: []\n")
    repo.write(".caliper/policy.yaml", "rules: {NOPE-001: {}}\n")
    ctx = build_pr_context(repo.path)
    assert ctx.contract is not None and len(ctx.contract.layers) == 1
    assert ctx.config.contract_source == "base"
    assert ctx.governance_changes == [".caliper/policy.yaml", "caliper.arch.yaml"]
    assert "INVALID_HEAD_CONFIG" in codes(ctx)


@pytest.mark.parametrize(
    "text",
    ["a: 2020-13-45\n", f"a: {'1' * 5000}\n", "a: !!bool maybe\n", "a: !!timestamp x\n"],
)
def test_head_config_that_breaks_the_yaml_constructors_is_noted(make_repo, text: str) -> None:
    repo = make_repo({"x.py": FUNC})
    repo.write("caliper.policy.yaml", text)
    ctx = build_pr_context(repo.path)
    [note] = [n for n in ctx.notes if n.code == "INVALID_HEAD_CONFIG"]
    assert note.path == "caliper.policy.yaml" and "invalid YAML" in note.message


def test_second_policy_file_that_would_break_the_next_gate_is_noted(make_repo) -> None:
    repo = make_repo({"caliper.policy.yaml": "version: 1\n", "caliper.arch.yaml": "version: 1\n"})
    repo.write(".caliper/policy.yaml", "version: 1\n")
    notes = [n for n in build_pr_context(repo.path).notes if n.code == "INVALID_HEAD_CONFIG"]
    assert [n.path for n in notes] == [".caliper/policy.yaml"]
    assert "ambiguous policy" in notes[0].message


def test_moving_the_policy_file_is_fine(make_repo) -> None:
    repo = make_repo({"caliper.policy.yaml": "version: 1\n"})
    (repo.path / ".caliper").mkdir()
    repo.git("mv", "caliper.policy.yaml", ".caliper/policy.yaml")
    assert "INVALID_HEAD_CONFIG" not in codes(build_pr_context(repo.path))


def test_staged_content_that_was_not_analysed_is_noted(make_repo) -> None:
    repo = make_repo({"a.py": FUNC})
    repo.write("a.py", FUNC + "bad()\n")
    repo.git("add", "a.py")
    repo.write("a.py", FUNC)
    ctx = build_pr_context(repo.path)
    assert ctx.changes == {}
    assert [n.path for n in ctx.notes if n.code == "STAGED_CONTENT_NOT_ANALYSED"] == ["a.py"]


def test_invalid_base_policy_and_explicit_policy_file(make_repo, tmp_path) -> None:
    repo = make_repo({"caliper.policy.yaml": "bogus: 1\n", "a.py": FUNC})
    with pytest.raises(ConfigError):
        build_pr_context(repo.path)
    override = tmp_path / "p.yaml"
    override.write_text("enforcement: {mode: shadow}\n")
    ctx = build_pr_context(repo.path, policy_path=override)
    assert ctx.config.policy_source == "file"
    assert ctx.policy.enforcement.mode.value == "shadow"


def test_full_and_longitudinal_contexts(make_repo) -> None:
    repo = make_repo({"a.py": FUNC, "tests/test_a.py": FUNC, "s.sh": "echo\n"})
    repo.write("b.ts", "export const x = 1;\n")
    full = build_full_context(repo.path)
    assert full.mode is Scope.FULL_REPO and full.base is None and full.changes == {}
    assert full.analysed_files() == ["a.py", "b.ts", "tests/test_a.py"]
    assert full.analysed_files(tests=False) == ["a.py", "b.ts"]
    assert full.touches("a.py", 1, 1)
    assert full.base_module("a.py") is None
    assert full.coverage().unsupported_languages == {"bash": 1}
    at_head = build_full_context(repo.path, "HEAD")
    assert at_head.analysed_files() == ["a.py", "tests/test_a.py"]
    history = build_longitudinal_context(repo.path)
    assert (history.mode, history.window_days) == (Scope.LONGITUDINAL, 14)
    assert build_longitudinal_context(repo.path, window_days=30).window_days == 30
    with pytest.raises(ConfigError):
        build_longitudinal_context(repo.path, window_days=0)


def test_direct_construction_limits_and_parse_failures(tmp_path, monkeypatch) -> None:
    ctx = AnalysisContext(
        mode=Scope.FULL_REPO,
        repo=tmp_path,
        head=MemorySnapshot({"ok.py": "x = 1\n", "big.py": "x = 1\n" * 400_000, "bad.py": "y=1\n"}),
    )
    import caliper.graph

    real = caliper.graph.parse_module

    def flaky(path, source, lang):
        if path == "bad.py":
            raise RecursionError("too deep")
        return real(path, source, lang)

    monkeypatch.setattr(caliper.graph, "parse_module", flaky)
    assert ctx.sloc() == 1
    assert ctx.parse_failures == {"bad.py"}
    assert ctx.coverage().skipped_files == ["bad.py", "big.py"]
    assert {"FILE_TOO_LARGE", "PARSE_FAILED"} <= codes(ctx)
    ctx.add_note("A", "b")
    ctx.add_note("A", "b")
    assert sum(n.code == "A" for n in ctx.notes) == 1
