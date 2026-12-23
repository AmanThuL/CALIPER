from __future__ import annotations

import time

import pytest

from caliper.core.metrics import tsi
from caliper.engines import tsc
from caliper.engines.base import EngineStatus
from caliper.engines.tsc import TscEngine
from caliper.graph.frontend import language_of, parse_module
from caliper.schema.v1_1 import MetricStatus, Severity

# Assembled at runtime so that this file does not itself contain the suppressions.
IGNORE = "# type" + ": ignore"
PYRIGHT = "# pyright" + ": ignore"
TS_IGNORE = "@ts" + "-ignore"
TS_EXPECT = "@ts" + "-expect-error"
TS_NOCHECK = "@ts" + "-nocheck"


def kinds(path: str, source: str) -> list[str]:
    language = language_of(path)
    assert language is not None
    module = parse_module(path, source.encode(), language)
    return sorted(e.kind for e in tsi.escapes(module))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (f"x = f()  {IGNORE}[attr-defined]\n", ["# type: ignore"]),
        (f"x = f()  {PYRIGHT}\n", ["# pyright: ignore"]),
        ("def f(a: Any) -> list[Any]:\n    return []\n", ["Any", "Any"]),
        ("x: typing.Any = 1\n", ["Any"]),
        ("def f(a: 'dict[str, Any]') -> None: ...\n", ["Any"]),
        ("x = cast(Any, y)\n", ["cast(Any)"]),
        ("x = typing.cast('Any', y)\n", ["cast(Any)"]),
        ("x: Annotated[int, Any] = 1\n", []),
        ("x: Literal['Any'] = 'Any'\n", []),
        ("from typing import Any\nAny_ = 1\nx: AnyStr = 'a'\n", []),
        (f'message = "use {IGNORE} or Any"\n', []),
        (f'"""Docs mention `{IGNORE}` and cast(Any, x)."""\n', []),
        ("# Any value is accepted\nx: object = 1\n", []),
        ("x = cast(int, y)\n", []),
        ("from typing import Any as A\nx: A = 1\ny: list[A] = []\n", ["Any", "Any"]),
        ("J = Any\nx: J = 1\n", ["Any"]),
        ("type J = Any\nx: J = 1\n", ["Any", "Any"]),
        ("from lib import Thing as A\nx: A = 1\n", []),
        ("J = dict[str, int]\nx: J = {}\n", []),
        ("@no_type_check\ndef f(a): ...\n", ["@no_type_check"]),
        ("@typing.no_type_check\ndef f(a): ...\n", ["@no_type_check"]),
        ("# mypy: strict\n# pyright: strict\nx = 1\n", []),
    ],
)
def test_python_escapes(source: str, expected: list[str]) -> None:
    assert kinds("a.py", source) == sorted(expected)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("function f(a: any): any[] { return []; }\n", ["any", "any"]),
        ("const x = y as any;\n", ["as any"]),
        (f"// {TS_IGNORE}\nfoo();\n", ["@ts-ignore"]),
        (f"/* {TS_EXPECT}: legacy */\nfoo();\n", ["@ts-expect-error"]),
        (f"// {TS_NOCHECK}\n", ["@ts-nocheck"]),
        (f'const s = "{TS_IGNORE} as any";\n', []),
        (f"// Do not write {TS_IGNORE} here.\n", []),
        ("const any = 1; const x: unknown = any;\n", []),
        ("const x = y as unknown as string;\n", ["as unknown as"]),
        ("const x = y as unknown;\n", []),
        ("/** @type {any} */\nlet x;\n", []),  # TypeScript does not read types from comments
    ],
)
def test_typescript_escapes(source: str, expected: list[str]) -> None:
    assert kinds("a.ts", source) == sorted(expected)


def test_types_in_comments_count_where_the_compiler_reads_them() -> None:
    source = "/** @type {any} */\nlet x;\n/** @param {*} a */\nfunction f(a) {}\n"
    assert len(kinds("a.js", "// @ts" + "-check\n" + source)) == 2
    assert kinds("a.js", source) == []


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.py", f"{IGNORE}\nx = 1\n"),
        ("a.py", "# mypy" + ": ignore-errors\nx = 1\n"),
        ("a.ts", f"// {TS_NOCHECK}\nconst x = 1;\n"),
    ],
)
def test_one_switch_for_a_whole_file_needs_review(make_ctx, compute, path, source) -> None:
    (gate,) = rules(compute(tsi.METRIC, make_ctx({path: source}, {})), "TSI-001")
    assert gate.path == path and gate.severity is Severity.REVIEW
    grown = compute(tsi.METRIC, make_ctx({path: source + "\n"}, {path: source}))
    assert grown.findings == []


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.py", f"import os\n{IGNORE}\nx = os.sep\n"),  # not at the top: one line only
        ("a.py", "# mypy" + ': disable-error-code="misc"\nx = 1\n'),
        ("a.js", f"// {TS_NOCHECK}\nconst x = 1;\n"),  # JavaScript is not checked anyway
    ],
)
def test_other_comments_count_at_most_once(make_ctx, compute, path, source) -> None:
    result = compute(tsi.METRIC, make_ctx({path: source}, {}))
    assert result.values["new_escapes"] <= 1 and rules(result, "TSI-001") == []


THREE = f"from typing import Any\n\n\ndef f(a: Any) -> Any:\n    return a.b  {IGNORE}\n"


def rules(result, rule: str) -> list:
    return [f for f in result.findings if f.rule_id == rule]


def test_tsi001_needs_three_new_escapes(make_ctx, compute) -> None:
    base = {"a.py": "x = 1\n"}
    two = compute(tsi.METRIC, make_ctx({"a.py": "x: Any = 1\ny: Any = 2\n"}, base))
    assert two.values["new_escapes"] == 2 and rules(two, "TSI-001") == []
    three = compute(tsi.METRIC, make_ctx({"a.py": THREE}, base))
    (gate,) = rules(three, "TSI-001")
    assert gate.value == 3 and len(rules(three, "TSI-002")) == 3
    assert three.score is None


def test_moving_and_splitting_is_not_new(make_ctx, compute) -> None:
    base = {"a.py": THREE}
    head = {
        "a.py": "x = 1\n",
        "b.py": f"import os\n\nfrom typing import Any\n\n\ndef f(a: Any) -> Any:\n    return a.b  {IGNORE}\n",
    }
    result = compute(tsi.METRIC, make_ctx(head, base))
    assert result.values["new_escapes"] == 0 and result.findings == []


def test_removing_one_kind_does_not_pay_for_another(make_ctx, compute) -> None:
    base = {"a.py": f"x = f()  {IGNORE}\ny = g()  {IGNORE}\n"}
    head = {"a.py": "x: Any = f()\ny: Any = g()\n"}
    result = compute(tsi.METRIC, make_ctx(head, base))
    assert result.values["new_escapes"] == 2


def test_one_python_ignore_spelling_replaces_another(make_ctx, compute) -> None:
    base = {"a.py": f"x = f()  {IGNORE}\n"}
    head = {"a.py": f"x = f()  {PYRIGHT}\n"}
    assert compute(tsi.METRIC, make_ctx(head, base)).values["new_escapes"] == 0


def test_tests_are_not_counted(make_ctx, compute) -> None:
    head = {"tests/test_a.py": THREE, "a.test.ts": "const x = y as any;\n"}
    result = compute(tsi.METRIC, make_ctx(head, {}))
    assert result.values.get("new_escapes", 0) == 0 and result.findings == []


def test_full_mode_reports_totals_without_findings_to_gate(make_ctx, compute) -> None:
    result = compute(tsi.METRIC, make_ctx({"a.py": THREE}))
    assert result.values["total_escapes"] == 3
    assert result.values["by_kind"] == {"# type: ignore": 1, "Any": 2}
    assert rules(result, "TSI-001") == []


def test_no_source_is_not_applicable(make_ctx, compute) -> None:
    result = compute(tsi.METRIC, make_ctx({"README.md": "Any\n"}))
    assert result.status is MetricStatus.NOT_APPLICABLE


def test_absent_tsc_is_optional(make_ctx, compute, monkeypatch) -> None:
    monkeypatch.setattr(tsc, "find_tool", lambda *a, **k: None)
    head = {"a.ts": "const x = y as any;\n"}
    assert TscEngine().run(make_ctx(head)).status is EngineStatus.MISSING
    result = compute(tsi.METRIC, make_ctx(head, {}))
    assert result.status is MetricStatus.OK
    assert result.values["new_escapes"] == 1 and "implicit_any" not in result.values


def test_tsc_is_skipped_for_python_and_mcp(make_ctx) -> None:
    assert TscEngine().run(make_ctx({"a.py": "x = 1\n"})).status is EngineStatus.SKIPPED
    mcp = make_ctx({"a.ts": "const x = 1;\n"}, profile="mcp")
    assert TscEngine().run(mcp).status is EngineStatus.SKIPPED


def test_real_tsc_reports_implicit_any_despite_project_settings(make_ctx, need_tool) -> None:
    need_tool("tsc")
    head = {
        "src/a.ts": f"// {TS_NOCHECK}\nexport function f(a) {{ return a; }}\n",
        "src/broken.ts": "export function (\n",
        "src/c.ts": f'import {{ z }} from "zod";\n// {TS_IGNORE}\nexport const g = (b) => z(b);\n',
        "tsconfig.json": '{"compilerOptions": {"noImplicitAny": false}, "files": []}',
    }
    result = TscEngine().run(make_ctx(head))
    assert result.ok, result.detail
    assert result.data is not None
    assert result.data.implicit_any == [("src/a.ts", 2), ("src/c.ts", 3)]
    assert result.data.unparsed == ["src/broken.ts"]


def test_deeply_nested_annotations_do_not_exhaust_the_stack() -> None:
    source = "x: " + "list[" * 1200 + "Any" + "]" * 1200 + " = 1\n"
    assert kinds("a.py", source) == ["Any"]


def test_directives_after_many_blank_lines_take_linear_time() -> None:
    blank = "\n" * 50_000  # used to take minutes
    source = f"/*{blank}\t * {TS_IGNORE} */\nfoo();\r\n\r\n  // {TS_EXPECT}\r\nbar();\n"
    started = time.process_time()
    assert kinds("a.ts", source) == ["@ts-expect-error", "@ts-ignore"]
    assert time.process_time() - started < 5
