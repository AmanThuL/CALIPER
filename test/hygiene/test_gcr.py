from __future__ import annotations

import pytest

from caliper.core import scoring
from caliper.core.metrics import gcr
from caliper.engines.reachability import ReachabilityEngine
from caliper.engines.vulture import VultureEngine
from caliper.schema.v1_1 import Confidence, MetricStatus


def dead_tail(lines: int, name: str = "work") -> str:
    """A used function with ``lines`` statements after its return."""
    body = "".join(f"    print(x, {i})\n" for i in range(lines))
    return f"def {name}(x):\n    return x\n{body}\n\n{name}(1)\n"


def rules(result, rule: str) -> list:
    return [f for f in result.findings if f.rule_id == rule]


def test_gcr001_needs_twenty_added_unreachable_lines(make_ctx, compute) -> None:
    for lines, expected in ((19, 0), (20, 1)):
        result = compute(gcr.METRIC, make_ctx({"a.py": dead_tail(lines)}, {}))
        assert result.values["new_unreachable_lines"] == lines
        assert len(rules(result, "GCR-001")) == expected
    (gate,) = rules(result, "GCR-001")
    assert (gate.path, gate.start_line, gate.end_line, gate.value) == ("a.py", 3, 22, 20)
    assert result.score == scoring.score_gcr(20, result.values["total_loc"])


def test_dead_code_that_was_there_is_not_new(make_ctx, compute) -> None:
    base = {"a.py": dead_tail(30)}
    head = {"a.py": dead_tail(30) + "\nprint(work(2))\n"}
    result = compute(gcr.METRIC, make_ctx(head, base))
    assert result.values["dead_loc"] == 30
    assert result.values["new_unreachable_lines"] == 0
    assert rules(result, "GCR-001") == []


def test_moved_dead_code_is_not_new(make_ctx, compute) -> None:
    base = {"a.py": dead_tail(30)}
    head = {"a.py": "x = 1\nprint(x)\n", "b.py": dead_tail(30)}
    result = compute(gcr.METRIC, make_ctx(head, base))
    assert result.values["new_unreachable_lines"] == 0
    assert rules(result, "GCR-001") == []


def test_an_unused_private_function_counts_and_a_public_one_does_not(make_ctx, compute) -> None:
    body = "".join(f"    y{i} = x\n    print(y{i})\n" for i in range(12))
    private = compute(gcr.METRIC, make_ctx({"a.py": f"def _helper(x):\n{body}"}, {}))
    assert len(rules(private, "GCR-001")) == 1
    public = compute(gcr.METRIC, make_ctx({"a.py": f"def helper(x):\n{body}"}, {}))
    assert rules(public, "GCR-001") == []
    assert public.values["dead_loc"] == 0 and public.values["candidate_dead_loc"] == 25
    assert [f.confidence for f in rules(public, "GCR-002")] == [Confidence.LOW]


def test_a_use_in_an_unchanged_file_keeps_a_definition_alive(make_ctx, compute) -> None:
    body = "".join(f"    print(x, {i})\n" for i in range(25))
    base = {"user.py": "from lib import _helper\n\n_helper(1)\n"}
    head = {**base, "lib.py": f"def _helper(x):\n{body}"}
    result = compute(gcr.METRIC, make_ctx(head, base))
    assert result.values["dead_loc"] == 0


@pytest.mark.parametrize(
    "source",
    [
        "def gen():\n    return\n    yield\n",
        "def gen():\n    raise NotImplementedError\n    yield None\n",
        "def gen():\n    while False:\n        yield\n",
        "if False:\n    from typing import Protocol\n",
    ],
    ids=["return-yield", "raise-yield", "while-false-yield", "if-false-import"],
)
def test_deliberate_idioms_are_not_dead(make_ctx, compute, source: str) -> None:
    result = compute(gcr.METRIC, make_ctx({"a.py": source}, {}))
    assert result.values["dead_loc"] == 0


def test_vulture_adds_what_reachability_misses_and_ignores_noqa(make_ctx) -> None:
    source = (
        "def loop(x):\n"
        "    while True:\n"
        "        x()\n"
        "    print('after')  # noqa\n"
        "\n"
        "def both(x):\n"
        "    if x:\n"
        "        return 1\n"
        "    else:\n"
        "        return 2\n"
        "    print('dead')\n"
    )
    result = VultureEngine().run(make_ctx({"a.py": source}))
    assert result.ok and result.data is not None and result.version
    assert [(s.start_line, s.end_line) for s in result.data.spans] == [(4, 4), (11, 11)]


def test_vulture_reads_no_project_configuration(make_ctx) -> None:
    head = {
        "a.py": "def f():\n    return 1\n    print()\n",
        "pyproject.toml": '[tool.vulture]\nexclude = ["a.py"]\nmin_confidence = 101\n',
    }
    result = VultureEngine().run(make_ctx(head))
    assert result.data is not None and len(result.data.spans) == 1


def test_a_string_used_as_a_comment_does_not_gate(make_ctx, compute) -> None:
    block = '"""\n' + "old code\n" * 30 + '"""\n'
    source = "def f(x):\n    x += 1\n    " + block + "    return x\n"
    result = compute(gcr.METRIC, make_ctx({"a.py": source}, {}))
    assert rules(result, "GCR-001") == []


def test_tests_are_not_judged(make_ctx, compute) -> None:
    head = {"tests/test_a.py": dead_tail(30), "a.py": "x = 1\n"}
    result = compute(gcr.METRIC, make_ctx(head, {}))
    assert result.values["dead_loc"] == 0


def test_typescript_is_analysed_without_vulture(make_ctx, make_hub) -> None:
    body = "".join(f"  console.log(x, {i});\n" for i in range(22))
    source = f"export function f(x: number) {{\n  return x;\n{body}}}\n"
    ctx = make_ctx({"a.ts": source}, {})
    hub = make_hub(ctx)
    result = gcr.METRIC.compute(ctx, hub)
    assert len(rules(result, "GCR-001")) == 1
    assert "vulture" not in hub.results()


@pytest.mark.parametrize("engine", [VultureEngine, ReachabilityEngine])
def test_a_failed_engine_is_incomplete(make_ctx, compute, monkeypatch, engine) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(engine, "run", boom)
    result = compute(gcr.METRIC, make_ctx({"a.py": dead_tail(30)}, {}))
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None and result.findings == []


def test_unparsable_python_is_reported_not_hidden(make_ctx) -> None:
    result = VultureEngine().run(make_ctx({"a.py": "def broken(:\n", "b.py": "x = 1\n"}))
    assert result.ok and result.data is not None
    assert result.data.unparsed == ["a.py"]


def test_mcp_drops_candidates_it_cannot_afford_to_check(make_ctx) -> None:
    head = {"lib.py": "def _common():\n    return 1\n"}
    head.update({f"m{i:03d}.py": "# _common\nx = 1\n" for i in range(80)})
    base = {k: v for k, v in head.items() if k != "lib.py"}
    result = ReachabilityEngine().run(make_ctx(head, base, profile="mcp"))
    assert result.data is not None
    assert result.data.unchecked == 1 and result.data.spans == []
    full = ReachabilityEngine().run(make_ctx(head, base))
    assert full.data is not None and [s.symbol for s in full.data.spans] == ["_common"]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("pyproject.toml", "[project.scripts]\na = 'app:_main'\n"),
        ("setup.cfg", "[options.entry_points]\nconsole_scripts =\n    a = app:_main\n"),
    ],
)
def test_a_private_function_named_in_a_project_file_is_not_provable(
    make_ctx, compute, path, text
) -> None:
    body = "".join(f"    print({i})\n" for i in range(25))
    head = {
        "app.py": f"def _main():\n{body}",
        path: text,
    }
    assert rules(compute(gcr.METRIC, make_ctx(head, {})), "GCR-001") == []
    del head[path]
    assert len(rules(compute(gcr.METRIC, make_ctx(head, {})), "GCR-001")) == 1


@pytest.mark.parametrize(
    ("use", "expected"),
    [
        ("this['on' + n]()", 0),
        ("this[`on${n}`]()", 0),
        ("(this as Record<string, () => void>)[pick(n)]()", 0),
        ("const f = (<any>this)['on' + n]; f()", 0),
        ("const self = this; self['on' + n]()", 0),
        ("this.names[n + 1] = n", 1),  # reads an element of a field, no member of the class
        ("this['other']()", 1),
    ],
)
def test_a_private_method_reached_by_a_computed_name_is_not_provable(
    make_ctx, compute, use, expected
) -> None:
    body = "".join(f"    console.log({i});\n" for i in range(25))
    code = f"export class A {{\n  run(n) {{ {use}; }}\n  private onOpen() {{\n{body}  }}\n}}\n"
    result = compute(gcr.METRIC, make_ctx({"a.ts": code}, {}))
    assert len(rules(result, "GCR-001")) == expected
