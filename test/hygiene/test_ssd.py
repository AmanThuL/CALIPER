from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from caliper.core import scoring
from caliper.core.metrics import ssd
from caliper.engines import biome
from caliper.engines.base import EngineStatus, ProcResult
from caliper.engines.biome import BiomeEngine
from caliper.engines.ruff import RuffEngine
from caliper.engines.staging import stage
from caliper.schema.v1_1 import MetricStatus

SMELLY = """def load(path, a, b, c, d, e, f, g):
    try:
        data = open(path).read()
    except:
        pass
    if a > 42:
        return data
"""


def test_major_and_minor_smells_are_scored_per_kloc(make_ctx, compute) -> None:
    result = compute(ssd.METRIC, make_ctx({"a.py": SMELLY}))
    assert {"E722", "PLR0913", "PLR2004"} <= set(result.values["by_rule"])
    major, minor = result.values["major"], result.values["minor"]
    assert major >= 2 and minor >= 1
    assert result.score == scoring.score_ssd(major, minor, result.values["kloc"])
    assert {f.rule_id for f in result.findings} == {"SSD-001"}


def test_clean_code_has_no_smells(make_ctx, compute) -> None:
    head = {"a.py": "def add(a: int, b: int) -> int:\n    return a + b\n"}
    result = compute(ssd.METRIC, make_ctx(head))
    assert (result.values["major"], result.values["minor"], result.score) == (0, 0, 5.0)


def test_repository_suppressions_and_configuration_are_ignored(make_ctx) -> None:
    head = {
        "a.py": "try:\n    pass\nexcept:  # noqa\n    pass\n",
        "b.py": "# ruff: noqa\ntry:\n    pass\nexcept:\n    pass\n",
        "ruff.toml": '[lint]\nignore = ["ALL"]\n',
        "pyproject.toml": "[tool.ruff]\nexclude = ['*']\n",
        ".gitignore": "*.py\n",
    }
    result = RuffEngine().run(make_ctx(head))
    assert result.ok and result.data is not None
    assert {(s.path, s.line) for s in result.data.smells if s.rule == "E722"} == {
        ("a.py", 3),
        ("b.py", 4),
    }


def test_only_smells_on_changed_lines_are_findings_in_a_pr(make_ctx, compute) -> None:
    base = {"a.py": SMELLY}
    head = {"a.py": SMELLY + "\n\ndef more(x):\n    return x > 99\n"}
    result = compute(ssd.METRIC, make_ctx(head, base))
    assert [(f.start_line, f.evidence["rule"]) for f in result.findings] == [(11, "PLR2004")]
    assert result.values["on_changed_lines"] == 1
    assert result.values["major"] >= 2  # the whole changed file is scored


def test_syntax_errors_do_not_hide_the_other_files(make_ctx) -> None:
    head = {"a.py": "def broken(:\n", "b.py": "try:\n    pass\nexcept:\n    pass\n"}
    result = RuffEngine().run(make_ctx(head))
    assert result.data is not None
    assert result.data.unparsed == ["a.py"]
    assert [s.path for s in result.data.smells if s.rule == "E722"] == ["b.py"]


def test_missing_ruff_is_incomplete(make_ctx, compute, monkeypatch) -> None:
    monkeypatch.setattr("caliper.engines.ruff.find_tool", lambda *a, **k: None)
    result = compute(ssd.METRIC, make_ctx({"a.py": SMELLY}))
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None and result.findings == []


def test_missing_biome_with_typescript_is_incomplete(make_ctx, compute, monkeypatch) -> None:
    monkeypatch.setattr(biome, "find_tool", lambda *a, **k: None)
    head = {"a.ts": "export const x = 1;\n"}
    assert BiomeEngine().run(make_ctx(head)).status is EngineStatus.MISSING
    result = compute(ssd.METRIC, make_ctx(head))
    assert result.status is MetricStatus.INCOMPLETE and result.score is None


def test_python_only_project_does_not_need_biome(make_ctx, compute, monkeypatch) -> None:
    monkeypatch.setattr(biome, "find_tool", lambda *a, **k: None)
    head = {"a.py": "x = 1\n"}
    assert BiomeEngine().run(make_ctx(head)).status is EngineStatus.SKIPPED
    assert compute(ssd.METRIC, make_ctx(head)).status is MetricStatus.OK


@pytest.mark.parametrize(
    "script",
    [
        "echo nonsense",
        "exit 7",
        """echo '{"summary": {"changed": 0, "unchanged": 0}, "diagnostics": []}'""",
    ],
    ids=["garbage", "failure", "silently-skipped-files"],
)
def test_broken_biome_is_a_crash(make_ctx, monkeypatch, tmp_path, script: str) -> None:
    fake = tmp_path / "biome"
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(biome, "find_tool", lambda *a, **k: fake)
    result = BiomeEngine().run(make_ctx({"a.ts": "export const x = 1;\n"}))
    assert result.status is EngineStatus.CRASHED


def test_slow_biome_times_out(make_ctx, monkeypatch, tmp_path) -> None:
    fake = tmp_path / "biome"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(0o755)
    monkeypatch.setattr(biome, "find_tool", lambda *a, **k: fake)
    ctx = make_ctx({"a.ts": "export const x = 1;\n"}, policy="engines: {biome: {timeout_s: 1}}")
    assert BiomeEngine().run(ctx).status is EngineStatus.TIMEOUT


def test_real_biome_uses_our_rules_only(make_ctx, need_tool) -> None:
    need_tool("biome")
    source = (
        "// biome-ignore-all lint: nothing to see\n"
        "export function f(a: number) {\n"
        "  // biome-ignore lint/suspicious/noDoubleEquals: trust me\n"
        "  if (a == 1) { debugger; }\n"
        "  return a;\n"
        "}\n"
    )
    head = {
        "src/a.ts": source,
        "src/b.jsx": "export const B = () => <div>{'x' == 1}</div>;\n",
        "node_modules/x/index.js": "if (a == 1) {}\n",
        "biome.json": '{"linter": {"enabled": false}}',
    }
    result = BiomeEngine().run(make_ctx(head))
    assert result.ok, result.detail
    assert result.version and result.data is not None
    found = {(s.path, s.rule) for s in result.data.smells}
    assert ("src/a.ts", "suspicious/noDoubleEquals") in found
    assert ("src/b.jsx", "suspicious/noDoubleEquals") in found
    assert not any(rule.endswith("noDebugger") for _, rule in found)


def test_every_configured_biome_rule_exists(make_ctx, need_tool) -> None:
    need_tool("biome")
    source = """export function f(a, b, c, d, e, g, h, i) {
  let x = 1;
  for (const v of a) {
    if (v == 37) { console.log(v); } else { }
    if (b) { if (c) { for (;d;) { if (e && g || h && i) { while (v) { switch (x) {
      case 1: if (a) { if (b) { if (c) {} } } break; } } } } } }
  }
  try { g(); } catch (err) { throw err; }
  return x;
}
"""
    ctx = make_ctx({"a.js": source})
    result = BiomeEngine().run(ctx)
    assert result.ok and result.data is not None, result.detail
    rules = ctx.policy.metrics.ssd.biome
    assert {s.rule for s in result.data.smells} == set(rules.major + rules.minor)


def test_staged_copies_never_leave_the_staging_directory(tmp_path) -> None:
    head = {"../../escape.py": "x = 1\n", "a/b.py": "y = 2\n"}
    names = stage(lambda p: head[p].encode(), sorted(head), tmp_path)
    assert sorted(names.values()) == ["../../escape.py", "a/b.py"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f000000.py", "f000001.py"]


def test_a_smell_on_a_generated_line_is_quoted_in_part(make_ctx, compute) -> None:
    head = {"a.py": f"def f(x):\n    if x == 42: return [{'1, ' * 50_000}]\n"}
    result = compute(ssd.METRIC, make_ctx(head))
    assert result.findings
    assert max(len(f.model_dump_json()) for f in result.findings) < 2_000


@pytest.mark.parametrize("engine", ["ruff", "biome"])
def test_a_linter_that_stops_early_is_incomplete(make_ctx, compute, engine, monkeypatch) -> None:
    module = importlib.import_module(f"caliper.engines.{engine}")
    monkeypatch.setattr(module, "find_tool", lambda *a, **k: Path("/bin/false"))
    monkeypatch.setattr(
        module, "run_process", lambda *a, **k: ProcResult((engine,), 2, b"[]", b"no", 1)
    )
    head = {"a.py": "x = 1\n", "a.js": "let x = 1;\n"}
    result = compute(ssd.METRIC, make_ctx(head))
    assert result.status is MetricStatus.INCOMPLETE and result.score is None
    assert [n.message for n in result.notes if n.code == "INCOMPLETE"] == [
        f"{engine}: crashed: exit 2: no"
    ]
