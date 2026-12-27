from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.engines.clones import CloneEngine, CloneReport
from caliper.ingest.context import AnalysisContext


def function(name: str, row: str = "row", total: str = "total", key: str = "id") -> str:
    return f"""def {name}({row}s, limit):
    {total} = 0
    seen = set()
    for {row} in {row}s:
        key = {row}.get("{key}")
        if key is None or key in seen:
            continue
        seen.add(key)
        value = {row}.get("value", 0)
        if value > limit:
            {total} += value * 2
        else:
            {total} -= 1
    return {total}, len(seen)
"""


def detect(ctx: AnalysisContext) -> CloneReport:
    result = CloneEngine().run(ctx)
    assert result.ok, result.detail
    assert result.data is not None
    return result.data


def count(lines: dict[str, set[int]]) -> int:
    return sum(map(len, lines.values()))


def test_exact_copy_is_found_with_both_regions(make_ctx) -> None:
    report = detect(make_ctx({"a.py": function("alpha"), "b.py": function("alpha")}))
    (pair,) = report.pairs
    assert (pair.first.path, pair.second.path) == ("a.py", "b.py")
    assert (pair.first.start_line, pair.first.end_line) == (1, 14)
    assert report.duplicated == {"a.py": set(range(1, 15)), "b.py": set(range(1, 15))}


def test_renamed_identifiers_and_literals_are_type_2(make_ctx) -> None:
    renamed = function("beta", "item", "acc", "uid").replace("0", "7").replace("2", "9")
    report = detect(make_ctx({"a.py": function("alpha"), "b.py": renamed}))
    assert count(report.duplicated) == 28


def test_overlapping_copies_count_each_line_once(make_ctx) -> None:
    report = detect(make_ctx({f"{name}.py": function("f") for name in "abc"}))
    assert report.duplicated == {f"{name}.py": set(range(1, 15)) for name in "abc"}


def test_different_logic_is_not_a_clone(make_ctx) -> None:
    other = """def group(events, window):
    buckets = {}
    for event in sorted(events, key=lambda item: item.when):
        slot = event.when // window
        buckets.setdefault(slot, []).append(event)
    while len(buckets) > window:
        buckets.pop(min(buckets))
    return {slot: tuple(found) for slot, found in buckets.items() if found}
"""
    assert detect(make_ctx({"a.py": function("alpha"), "b.py": other})).pairs == []


def test_minimum_token_count_comes_from_the_policy(make_ctx) -> None:
    files = {"a.py": function("alpha"), "b.py": function("alpha")}
    strict = make_ctx(files, policy="metrics: {sc: {min_tokens: 500}}")
    assert detect(strict).pairs == []


IMPORTS = "".join(f"from package.module{i} import name{i}, other{i}\n" for i in range(30))
ASSIGNMENTS = "class {name}:\n    def __init__(self, {args}):\n" + "".join(
    f"        self.{{p}}{i} = {{p}}{i}\n" for i in range(14)
)


def constructor(name: str, prefix: str) -> str:
    args = ", ".join(f"{prefix}{i}: int = {i}" for i in range(14))
    return ASSIGNMENTS.format(name=name, args=args, p=prefix)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (IMPORTS, IMPORTS),
        (
            "TABLE = {\n" + "".join(f'    "k{i}": {i},\n' for i in range(40)) + "}\n",
            "CODES = {\n" + "".join(f'    "e{i}": {i * 7},\n' for i in range(40)) + "}\n",
        ),
        (
            "__all__ = [\n" + "".join(f'    "name{i}",\n' for i in range(60)) + "]\n",
            "NAMES = [\n" + "".join(f'    "other{i}",\n' for i in range(60)) + "]\n",
        ),
        (
            "".join(f'parser.add_argument("--a{i}", help="text")\n' for i in range(12)),
            "".join(f'options.add_argument("--b{i}", help="more")\n' for i in range(12)),
        ),
    ],
    ids=["imports", "dict-table", "string-list", "argparse"],
)
def test_boilerplate_is_not_a_clone(make_ctx, first: str, second: str) -> None:
    assert detect(make_ctx({"a.py": first, "b.py": second})).pairs == []


def test_field_assignments_alone_are_collapsed(make_ctx) -> None:
    head = {"a.py": constructor("A", "x"), "b.py": constructor("B", "y")}
    report = detect(make_ctx(head))
    # The signatures repeat a unit too, so what is left is shorter than a clone.
    assert report.pairs == []


def test_typescript_imports_and_requires_are_ignored(make_ctx) -> None:
    head = "".join(f'import {{a{i}, b{i}}} from "./m{i}";\n' for i in range(20))
    head += "".join(f'const c{i} = require("pkg{i}");\n' for i in range(20))
    assert detect(make_ctx({"a.ts": head, "b.ts": head})).pairs == []


def test_copied_data_table_is_still_a_clone(make_ctx) -> None:
    table = "PRICES = {\n" + "".join(f'    "item{i}": {i * 3},\n' for i in range(30)) + "}\n"
    report = detect(make_ctx({"a.py": table, "b.py": table}))
    assert count(report.duplicated) >= 60


def test_typescript_type_2(make_ctx) -> None:
    code = """export function sum(rows: number[], limit: number) {
  let total = 0;
  for (const row of rows) {
    if (row > limit) {
      total += row * 2;
    } else {
      total -= 1;
    }
  }
  return total;
}
"""
    other = code.replace("rows", "items").replace("total", "acc").replace("row", "item")
    report = detect(make_ctx({"a.ts": code, "b.ts": other}))
    assert count(report.duplicated) == 22


def test_test_files_are_not_measured(make_ctx) -> None:
    head = {"src/a.py": function("alpha"), "tests/test_a.py": function("alpha")}
    assert detect(make_ctx(head)).pairs == []


def test_copying_existing_code_is_new_duplication(make_ctx) -> None:
    base = {"a.py": function("alpha")}
    report = detect(make_ctx({**base, "b.py": function("beta")}, base))
    assert report.new == {"b.py": set(range(1, 15))}


def test_two_new_identical_functions_both_count(make_ctx) -> None:
    head = {"a.py": function("alpha"), "b.py": function("beta")}
    assert count(detect(make_ctx(head, {})).new) == 28


def test_moving_duplicated_code_is_not_new(make_ctx) -> None:
    base = {"a.py": function("alpha"), "b.py": "x = 1\n\n\n" + function("alpha")}
    head = {"a.py": function("alpha"), "b.py": "x = 1\n", "c.py": function("alpha")}
    report = detect(make_ctx(head, base))
    assert report.new == {}
    assert count(report.duplicated) == 14  # still duplicated, just not by this change


def test_renaming_inside_a_clone_is_not_new(make_ctx) -> None:
    base = {"a.py": function("alpha"), "b.py": function("alpha")}
    head = {"a.py": function("alpha"), "b.py": function("gamma", "record", "amount")}
    assert detect(make_ctx(head, base)).new == {}


def test_code_moved_out_of_a_test_is_not_new(make_ctx) -> None:
    base = {"a.py": function("alpha"), "tests/test_a.py": function("alpha")}
    head = {"a.py": function("alpha"), "b.py": function("alpha"), "tests/test_a.py": "x = 1\n"}
    assert detect(make_ctx(head, base)).new == {}


def test_renamed_file_in_git_adds_nothing(make_repo) -> None:
    from caliper.ingest.context import build_pr_context

    repo = make_repo({"a.py": function("alpha"), "b.py": function("alpha")})
    repo.git("mv", "b.py", "moved.py")
    repo.commit(message="refactor: move")
    ctx = build_pr_context(repo.path, "HEAD~1", "HEAD")
    try:
        assert detect(ctx).new == {}
    finally:
        ctx.close()


def test_mcp_profile_finds_a_renamed_copy_of_an_unchanged_file(make_ctx) -> None:
    base = {"deep/pkg/source.py": function("alpha")}
    base.update({f"other/m{i}.py": f"def f{i}():\n    return {i}\n" for i in range(60)})
    head = {**base, "new.py": function("beta", "item", "acc", "uid")}
    report = detect(make_ctx(head, base, profile="mcp"))
    assert report.new == {"new.py": set(range(1, 15))}
    assert report.compared_files == 2


def test_semantic_stage_is_off_by_default_and_finds_type_3(make_ctx) -> None:
    edited = function("beta").replace(
        "        seen.add(key)\n", "        seen.add(key)\n        audit(key)\n"
    )
    head = {"a.py": function("alpha"), "b.py": edited}
    assert detect(make_ctx(head, policy="metrics: {sc: {min_tokens: 60}}")).semantic == {}
    report = detect(
        make_ctx(head, policy="metrics: {sc: {min_tokens: 60, semantic_enabled: true}}")
    )
    assert report.pairs == []
    assert count(report.semantic) == 29


def test_semantic_stage_rejects_unrelated_functions(make_ctx) -> None:
    other = """def render(tree, depth):
    pieces = []
    while tree is not None:
        pieces.append(" " * depth + str(tree))
        tree, depth = tree.parent, depth - 1
    try:
        return "".join(reversed(pieces))
    finally:
        pieces.clear()
"""
    head = {"a.py": function("alpha"), "b.py": other}
    policy = "metrics: {sc: {min_tokens: 20, semantic_enabled: true}}"
    assert detect(make_ctx(head, policy=policy)).semantic_pairs == []


STATEMENTS = st.sampled_from(
    [
        "{a} = {b} + {n}",
        "if {a} > {n}:\n        return {b}",
        "for {a} in {b}:\n        {b}.append({a} * {n})",
        "{a}.update({b}={n})",
        "{a} = [x for x in {b} if x != {n}]",
        "while {a}:\n        {a} = {a}[{n}:]",
        "raise ValueError({a}, {n})",
        'print("{a}", {b}, sep="")',
    ]
)
NAMES = st.sampled_from(["alpha", "beta", "gamma", "delta"])
BODIES = st.lists(
    st.tuples(STATEMENTS, NAMES, NAMES, st.integers(0, 9)),
    min_size=7,
    max_size=8,
    unique_by=lambda statement: statement[0],  # a repeated unit is collapsed as boilerplate
)


def build(body: list[tuple[str, str, str, int]], suffix: str = "") -> str:
    lines = [s.format(a=a + suffix, b=b + suffix, n=n) for s, a, b, n in body]
    return "def f(alpha, beta, gamma, delta):\n" + "".join(f"    {line}\n" for line in lines)


@settings(max_examples=40, deadline=None)
@given(BODIES)
def test_a_copy_is_always_found_and_renaming_changes_nothing(tmp_path_factory, body) -> None:
    from caliper.ingest.snapshot import MemorySnapshot
    from caliper.schema.v1_1 import Scope

    def run(files: dict[str, str]) -> CloneReport:
        return detect(
            AnalysisContext(
                mode=Scope.FULL_REPO,
                repo=tmp_path_factory.getbasetemp(),
                head=MemorySnapshot(files),
            )
        )

    original = build(body)
    exact = run({"a.py": original, "b.py": original})
    renamed = run({"a.py": original, "b.py": build(body, "_x")})
    lines = set(range(1, original.count("\n") + 1))
    assert exact.duplicated.get("a.py", set()) == exact.duplicated.get("b.py", set())
    assert exact.duplicated.get("a.py", set()) <= lines
    assert exact.duplicated["a.py"] == lines
    assert renamed.duplicated.get("b.py", set()) <= lines
    assert renamed == run({"b.py": build(body, "_x"), "a.py": original})


def test_prefilter_matches_unfiltered_on_large_repo(monkeypatch, make_repo) -> None:
    import caliper.engines.clones as clones_mod
    from caliper.ingest.context import build_pr_context

    base_files = {
        f"mod_{i}.py": f"def unique_{i}(v):\n    return v + {i * 3} * 7\n" for i in range(120)
    }
    base_files["target_exact.py"] = function("alpha")
    base_files["target_type2.py"] = function("beta", "item", "acc", "uid")
    base_files["target_fstr.py"] = (
        function("gamma", "rec", "out", "cid") + 'def note(x):\n    return f"id={x}"\n'
    )
    repo = make_repo(base_files)
    repo.commit(
        {
            "changed_exact.py": function("alpha"),
            "changed_type2.py": function("delta", "entry", "sum_v", "eid")
            .replace("0", "5")
            .replace("2", "4"),
            "changed_fstr.py": function("epsilon", "row", "total", "id")
            + 'def tag(v):\n    return f"id={v}"\n',
        }
    )
    ctx_filtered = build_pr_context(repo.path, "HEAD~1", "HEAD")
    filtered = detect(ctx_filtered)

    monkeypatch.setattr(clones_mod, "_PREFILTER_MIN_OTHERS", 10_000)
    ctx_full = build_pr_context(repo.path, "HEAD~1", "HEAD")
    unfiltered = detect(ctx_full)

    assert filtered.pairs == unfiltered.pairs
    assert filtered.duplicated == unfiltered.duplicated
    assert filtered.new == unfiltered.new
    assert filtered.compared_files < unfiltered.compared_files
