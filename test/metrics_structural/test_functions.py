"""CoC, FLOC and NCS."""

from __future__ import annotations

import textwrap
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.core import scoring
from caliper.core.metrics._structural import JudgedFunction, outermost
from caliper.graph.ir import FunctionIR
from caliper.ingest.context import AnalysisContext
from caliper.schema.v1_1 import MetricStatus

from .conftest import Change, of, run


def nested_ifs(name: str, depth: int, tail: str = "return 0", args: str = "x") -> str:
    """A function of cognitive complexity depth*(depth+1)/2 and nesting ``depth``."""
    lines = [f"def {name}({args}):"]
    lines += ["    " * (level + 1) + f"if x > {level}:" for level in range(depth)]
    lines.append("    " * (depth + 1) + "x += 1")
    lines.append(f"    {tail}")
    return "\n".join(lines) + "\n"


HOT = nested_ifs("hot", 7)  # complexity 28
WARM = nested_ifs("warm", 6)  # complexity 21
CALM = "def calm(x):\n    return x\n"


def test_new_complex_function_is_reviewed(change: Change) -> None:
    result = run(change({"a.py": CALM}, {"a.py": CALM + "\n\n" + HOT}), "CoC")
    [finding] = of(result, "COC-001")
    assert (finding.symbol, finding.value, finding.threshold) == ("hot", 28, 25)
    assert finding.severity == "review"
    assert finding.start_line == 5
    assert finding.evidence["snippet"] == "def hot(x):"
    assert result.values["max_cognitive"] == 28
    total = result.values["total_loc"]
    assert result.score == scoring.score_coc([0, 28], total)


def test_untouched_complex_function_in_a_changed_file_is_only_information(change: Change) -> None:
    result = run(change({"a.py": HOT + CALM}, {"a.py": HOT + CALM + "\n\ny = 1\n"}), "CoC")
    assert not of(result, "COC-001")
    [finding] = of(result, "COC-002")
    assert (finding.symbol, finding.threshold, finding.severity) == ("hot", 15, "info")


def test_elevated_new_function_is_information(change: Change) -> None:
    result = run(change({"a.py": CALM}, {"a.py": CALM + WARM}), "CoC")
    assert [f.rule_id for f in result.findings] == ["COC-002"]


def test_the_limit_itself_passes(change: Change) -> None:
    # 1+2+3+4+5+6 = 21, plus four flat `if`s = 25.
    source = nested_ifs("edge", 6, tail="\n    ".join(["if x: x = 1"] * 4) + "\n    return 0")
    result = run(change({"a.py": CALM}, {"a.py": source}), "CoC")
    assert result.values["max_cognitive"] == 25
    assert not of(result, "COC-001")


def test_only_added_complexity_is_reviewed(change: Change) -> None:
    before = nested_ifs("hot", 7, tail="x += 2\n    return x")
    edits = {
        "same": before.replace("x += 2", "x += 3"),
        "deletion": before.replace("    x += 2\n", ""),
        "simpler": before.replace("                            if x > 6:\n", "", 1),
    }
    for what, after in edits.items():
        found = run(change({"a.py": before + CALM}, {"a.py": after + CALM}), "CoC").findings
        assert [f.rule_id for f in found] == ["COC-002"], what
        assert "it was 28 at base" in found[0].message
    worse = before.replace("    x += 2\n", "    x += 2 if x else 3\n")
    [finding] = of(run(change({"a.py": before}, {"a.py": worse}), "CoC"), "COC-001")
    assert finding.value == 29 and "it was 28 at base" in finding.message


def test_growing_past_the_limit_is_reviewed(change: Change) -> None:
    head = nested_ifs("warm", 7)
    [finding] = of(run(change({"a.py": WARM}, {"a.py": head}), "CoC"), "COC-001")
    assert "it was 21 at base" in finding.message


@pytest.mark.parametrize(
    "edit",
    [
        lambda s: s.replace("def hot(x):\n", "def hot(x):\n    # why\n"),
        lambda s: s.replace("def hot(x):\n", 'def hot(x):\n    """Explain."""\n'),
        lambda s: s + "\n\nZ = 1\n",
    ],
    ids=["comment", "docstring", "elsewhere"],
)
def test_edits_that_do_not_touch_the_code_of_a_function(change: Change, edit) -> None:
    result = run(change({"a.py": HOT}, {"a.py": edit(HOT)}), "CoC")
    assert not of(result, "COC-001")


def test_reformatting_and_moving_do_not_modify_a_function(change: Change) -> None:
    long = long_function("long", 70)
    reflowed = long.replace("v1 = 1\n", "v1 = (\n        1\n    )\n")
    split = long.replace("def long():", "def long(\n):")
    head = {"moved": CALM + "\n\n" + long, "split": split + "\n\n" + CALM}
    for what, after in head.items():
        ctx = change({"a.py": long + "\n\n" + CALM}, {"a.py": after})
        assert not run(ctx, "FLOC").findings, what
    # Parentheses are tokens, so this one counts.
    assert run(change({"a.py": long}, {"a.py": reflowed}), "FLOC").findings


def test_indenting_a_line_modifies_a_function(change: Change) -> None:
    before = nested_ifs("hot", 7, tail="if x:\n        x = 1\n    if x:\n        x = 2")
    after = before.replace("    if x:\n        x = 2", "        if x:\n            x = 2")
    [finding] = of(run(change({"a.py": before}, {"a.py": after}), "CoC"), "COC-001")
    assert "it was 30 at base" in finding.message


def test_deleting_the_function_after_it_does_not_modify_it(change: Change) -> None:
    result = run(change({"a.py": HOT + "\n\n" + CALM}, {"a.py": HOT}), "CoC")
    assert not of(result, "COC-001")


def test_renamed_file_is_not_new_code(change: Change) -> None:
    ctx = change({"a.py": HOT}, {"a.py": None, "b.py": HOT})
    assert ctx.changes["b.py"].status == "renamed"
    assert not of(run(ctx, "CoC"), "COC-001")


def test_added_file(change: Change) -> None:
    result = run(change({"a.py": CALM}, {"b.py": HOT}), "CoC")
    assert [f.path for f in of(result, "COC-001")] == ["b.py"]


def test_outer_function_reports_the_nest_once(change: Change) -> None:
    inner = textwrap.indent(HOT, "    ")
    source = "def outer(x):\n    if x:\n        x = 2\n" + inner + "    return hot\n"
    result = run(change({"a.py": CALM}, {"a.py": source}), "CoC")
    [finding] = result.findings
    assert finding.symbol == "outer"
    assert finding.evidence["nested"] == [{"name": "outer.hot", "cognitive": 28}]
    assert result.values["functions"] == 1


def test_decorator_factory_reports_the_function_that_holds_the_logic(change: Change) -> None:
    inner = textwrap.indent(HOT, "    ")
    source = "def factory():\n" + inner + "    return hot\n"
    result = run(change({"a.py": CALM}, {"a.py": source}), "CoC")
    assert [f.symbol for f in result.findings] == ["factory.hot"]


def test_typescript_namespace_function_is_judged_by_its_members(change: Change) -> None:
    member = """
      function m{n}(x: number) {{
        if (x > 0) {{ if (x > 1) {{ if (x > 2) {{ return 1; }} }} }}
        return 0;
      }}
    """
    body = "".join(textwrap.dedent(member.format(n=n)) for n in range(6))
    source = f"export function api() {{\n{body}\n  return {{ m0 }};\n}}\n"
    result = run(change({"a.ts": "export const a = 1;\n"}, {"a.ts": source}), "CoC")
    assert result.values["max_cognitive"] == 6  # not 36 for the wrapper
    assert not result.findings


def test_typescript_complex_method(change: Change) -> None:
    opening = "".join(f"if (x > {n}) {{ " for n in range(7))
    source = f"export class A {{\n  run(x: number) {{\n    {opening}x++; {'}' * 7}\n  }}\n}}\n"
    result = run(change({"a.ts": "export const a = 1;\n"}, {"a.ts": source}), "CoC")
    assert [(f.rule_id, f.symbol) for f in result.findings] == [("COC-001", "A.run")]


def test_full_repository_scan_gates_every_function(full) -> None:
    result = run(full({"a.py": HOT, "b.py": CALM}), "CoC")
    assert [f.rule_id for f in result.findings] == ["COC-001"]
    assert result.scope == "FULL_REPO"


def test_no_source_in_the_change_is_not_scored(change: Change) -> None:
    ctx = change({"a.py": CALM, "README.md": "a\n"}, {"README.md": "b\n"})
    for abbr in ("CoC", "FLOC", "NCS", "GM", "DEP"):
        result = run(ctx, abbr)
        assert (result.status, result.score) == (MetricStatus.NOT_APPLICABLE, None), abbr


def test_oversized_file_is_not_scored_as_clean(change: Change) -> None:
    big = "x = 1\n" * 400_000
    result = run(change({"a.py": CALM}, {"b.py": big}), "CoC")
    assert (result.status, result.score) == (MetricStatus.NOT_RUN, None)


def test_parser_failure_is_incomplete(change: Change, monkeypatch: pytest.MonkeyPatch) -> None:
    import caliper.graph

    def broken(path: str, *_: object) -> None:
        raise RecursionError(path)

    ctx: AnalysisContext = change({"a.py": CALM}, {"a.py": HOT})
    monkeypatch.setattr(caliper.graph, "parse_module", broken)
    for abbr in ("CoC", "FLOC", "NCS", "GM", "MCD", "DEP", "AEI"):
        result = run(ctx, abbr)
        assert (result.status, result.score) == (MetricStatus.INCOMPLETE, None), abbr
        assert [c.engine for c in result.incomplete] == ["parser"], abbr


def long_function(name: str, lines: int) -> str:
    return f"def {name}():\n" + "".join(f"    v{n} = {n}\n" for n in range(lines))


def test_floc_flags_new_long_functions_only(change: Change) -> None:
    old = long_function("old", 70)
    head = old + long_function("fits", 60) + long_function("new", 61)
    result = run(change({"a.py": old}, {"a.py": head}), "FLOC")
    assert [(f.rule_id, f.symbol, f.value, f.threshold) for f in result.findings] == [
        ("FLOC-001", "new", 61, 60)
    ]
    assert result.values == {"functions": 3, "max_sloc": 70, "functions_over_limit": 2}
    assert result.score is None


def test_floc_reports_a_long_nest_once(change: Change) -> None:
    inner = textwrap.indent(long_function("inner", 80), "    ")
    source = "def outer():\n" + inner + "    return inner\n"
    result = run(change({"a.py": CALM}, {"a.py": source}), "FLOC")
    assert [f.symbol for f in result.findings] == ["outer"]


def test_ncs_and_policy_override(change: Change) -> None:
    ctx = change({"a.py": CALM}, {"a.py": CALM + nested_ifs("deep", 5) + nested_ifs("ok", 4)})
    result = run(ctx, "NCS")
    assert [(f.rule_id, f.symbol, f.value, f.threshold) for f in result.findings] == [
        ("NCS-001", "deep", 5, 4)
    ]
    assert result.values["max_depth"] == 5

    policy = {
        "caliper.policy.yaml": "languages:\n  python: {ncs_max_depth: 3}\n",
        "a.py": CALM,
    }
    result = run(change(policy, {"a.py": CALM + nested_ifs("ok", 4)}), "NCS")
    assert [f.threshold for f in result.findings] == [3]


@st.composite
def functions(draw: st.DrawFn, qualname: str = "f", start: int = 1, depth: int = 0):
    """A nest of functions with line ranges inside each other, and its last line."""
    own = draw(st.integers(0, 3))
    found: list[FunctionIR] = []
    inner_total = 0
    line = start + 1
    for index in range(draw(st.integers(0, 0 if depth > 2 else 3))):
        nested, line = draw(functions(f"{qualname}.g{index}", line, depth + 1))
        found += nested
        inner_total += nested[0].cognitive
        line += 1
    name = qualname.rsplit(".", 1)[-1]
    outer = FunctionIR(qualname, name, start, line, 1, own + inner_total, 0, 0, True, False, ())
    return [outer, *found], line


@given(st.lists(functions(), max_size=3))
def test_every_complexity_is_attributed_exactly_once(trees) -> None:
    judged = []
    offset = 0
    for index, (tree, last) in enumerate(trees):
        for f in tree:
            qualname = f"f{index}{f.qualname[1:]}"
            moved = FunctionIR(
                qualname, f.name, f.start_line + offset, f.end_line + offset,
                1, f.cognitive, 0, 0, True, False, (),
            )  # fmt: skip
            judged.append(JudgedFunction(moved, True, None))
        offset += last
    chosen = outermost(judged, lambda o, i: o.cognitive != sum(f.cognitive for f in i))
    names = [c.function.qualname for c, _ in chosen]
    assert not any(a.startswith(b + ".") for a in names for b in names)
    roots = [j.function for j in judged if "." not in j.function.qualname]
    assert sum(c.function.cognitive for c, _ in chosen) == sum(f.cognitive for f in roots)


LEGACY = nested_ifs("legacy", 7, "return calm(x)")


def test_a_function_moved_to_another_file_is_not_new(change: Change) -> None:
    base = {"big.py": CALM + LEGACY}
    moved = {"big.py": CALM, "small.py": "# Taken out of big.\n" + LEGACY}
    for abbr in ("CoC", "FLOC", "NCS"):
        result = run(change(base, moved), abbr)
        assert not [f for f in result.findings if f.severity == "review"]
    [finding] = run(change(base, moved), "CoC").findings
    assert finding.rule_id == "COC-002"
    assert "it was 28 at base" in finding.message


def test_moving_does_not_excuse_other_code(change: Change) -> None:
    base = {"big.py": CALM + LEGACY, "test/test_big.py": nested_ifs("helper", 7)}
    changes = {
        "a copy": {"small.py": LEGACY},
        "a new branch": {
            "big.py": CALM,
            "small.py": LEGACY.replace("x += 1", "x += 2 if x else 3"),
        },
        "two arrivals": {"big.py": CALM, "small.py": LEGACY, "other.py": LEGACY},
        "out of a test": {"test/test_big.py": None, "small.py": nested_ifs("helper", 7)},
    }
    for what, head in changes.items():
        found = of(run(change(base, head), "CoC"), "COC-001")
        assert len(found) == 1, what


def test_a_rewritten_function_keeps_its_history(change: Change) -> None:
    edited = LEGACY.replace("x += 1", "x += 2")
    renamed = edited.replace("def legacy", "def modern")
    for what, base, head in (
        ("moved", {"a.py": CALM + LEGACY}, {"a.py": CALM, "b.py": edited}),
        ("renamed", {"a.py": CALM + LEGACY}, {"a.py": CALM + renamed}),
        ("both", {"a.py": CALM + LEGACY}, {"a.py": CALM, "b.py": renamed}),
        ("callback", {"a.ts": callbacks(6, 7)}, {"a.ts": callbacks(3, 6, 7).replace("n++", "n--")}),
    ):
        found = run(change(base, head), "CoC").findings
        assert "COC-001" not in [f.rule_id for f in found], what


def callbacks(*depths: int) -> str:
    """Anonymous functions, which all have the same name."""
    return "".join(
        "on(function (n) {\n" + "".join(f"if (n > {i}) {{\n" for i in range(depth)) + "n++;\n"
        "}\n" * depth + "});\n"
        for depth in depths
    )


def test_a_name_or_a_copy_does_not_make_room_for_a_new_function(change: Change) -> None:
    other = LEGACY.replace("x >", "len(y) ==").replace("(x)", "(y)").replace("x += 1", "y = []")
    for what, base, head in (
        ("name freed by a move", {"a.py": LEGACY}, {"a.py": other, "b.py": LEGACY}),
        ("name freed by renaming", {"a.py": LEGACY}, {"a.py": LEGACY.replace("legacy", "old") + other}),
        ("unrelated function", {"a.py": CALM + LEGACY}, {"a.py": CALM, "b.py": other}),
        ("copied callback", {"a.ts": callbacks(7)}, {"a.ts": callbacks(7, 7)}),
    ):  # fmt: skip
        assert len(of(run(change(base, head), "CoC"), "COC-001")) == 1, what


def test_moving_a_method_into_a_class_is_not_new(change: Change) -> None:
    method = "\n".join(f"    {line}" if line else "" for line in HOT.split("\n"))
    head = {"a.py": CALM, "b.py": f"class Service:\n{method}\n"}
    assert not of(run(change({"a.py": CALM + HOT}, head), "CoC"), "COC-001")


def test_many_small_functions_take_linear_time(change: Change) -> None:
    source = "".join(f"def f{n}(): return {n}\n" for n in range(40_000))
    ctx = change({"a.py": "x = 1\n"}, {"b.py": source})
    started = time.process_time()
    assert run(ctx, "CoC").values["functions"] == 40_000
    assert time.process_time() - started < 15  # 8,000 used to take 4 seconds, 120,000 took 775
