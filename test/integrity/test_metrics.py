"""Statuses, scores and values of the TIR engine and metric."""

from __future__ import annotations

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.core.metrics import get_metric
from caliper.engines.base import EngineStatus
from caliper.engines.hub import EngineHub
from caliper.engines.integrity import IntegrityEngine
from caliper.graph.frontend import parse_module
from caliper.ingest.content_cache import ContentCache
from caliper.ingest.context import build_pr_context
from caliper.integrity import analyze, python_tests
from caliper.integrity.budget import Budget, BudgetExceeded
from caliper.schema.v1_1 import MetricStatus

CALC = "def add(a, b):\n    return a + b\n"
TESTS = (
    "from calc import add\n\n"
    "def test_add():\n    assert add(2, 3) == 5\n    assert add(-4, 1) == -3\n\n"
    "def test_zero():\n    assert add(0, 0) == 0\n"
)
BASE = {"calc.py": CALC, "test_calc.py": TESTS}


def test_score_follows_the_weighted_counts(change):
    head = TESTS.replace("    assert add(-4, 1) == -3\n", "")
    head = "import pytest\n" + head.replace("def test_zero", "@pytest.mark.skip\ndef test_zero")
    head += "\ndef test_nothing():\n    add(1, 1)\n"
    outcome = change(BASE, {"test_calc.py": head})
    assert outcome.result.status is MetricStatus.OK, outcome.describe()
    assert outcome.count("n_deleted_assertions") == 1
    assert outcome.count("n_skips") == 1
    assert outcome.count("n_empty_tests") == 1
    assert outcome.count("penalty") == 3.0
    assert outcome.result.score == 2.0
    removed = next(f for f in outcome.findings if f.rule_id == "TIR-002")
    assert removed.evidence["before"] == "assert add(-4, 1) == -3"
    assert removed.path == "test_calc.py"


def test_untouched_tests_score_full_marks(change):
    outcome = change(BASE, {"calc.py": "def add(a, b):\n    return b + a\n"})
    assert outcome.result.status is MetricStatus.OK
    assert outcome.result.score == 5.0
    assert not outcome.findings


@pytest.mark.parametrize("head", [{"docs.md": "words\n"}, {"data.csv": "a,b\n"}])
def test_nothing_relevant_changed_is_not_applicable(change, head):
    outcome = change(BASE, head)
    assert outcome.result.status is MetricStatus.NOT_APPLICABLE
    assert outcome.result.score is None


@pytest.mark.parametrize("path", ["test_calc.py", "calc.py"])
def test_a_source_file_git_calls_binary_is_incomplete(change, path):
    outcome = change(BASE, {path: "x = 1  # \x00\n"})
    assert outcome.result.status is MetricStatus.INCOMPLETE, outcome.describe()
    assert outcome.result.score is None
    assert outcome.result.incomplete[0].engine == "integrity"


def test_syntax_errors_in_a_test_file_are_not_silent(change):
    outcome = change(BASE, {"test_calc.py": "def test_add(:\n    assert\n"})
    assert outcome.result.status is not MetricStatus.OK or outcome.findings, outcome.describe()


def _context(make_repo, head):
    repo = make_repo(BASE)
    first = repo.git("rev-parse", "HEAD")
    second = repo.commit(head, "feat: change")
    return build_pr_context(repo.path, first, second)


@pytest.mark.parametrize(
    ("error", "status"),
    [(BudgetExceeded, EngineStatus.TIMEOUT), (RecursionError, EngineStatus.CRASHED)],
)
def test_failures_are_statuses_and_incomplete(make_repo, monkeypatch, error, status):
    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr("caliper.engines.integrity.analyze", fail)
    ctx = _context(make_repo, {"test_calc.py": TESTS + "\n"})
    assert IntegrityEngine().run(ctx).status is status
    result = get_metric("TIR").compute(ctx, EngineHub(ctx, [IntegrityEngine()]))
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None


@pytest.mark.parametrize("budget", [Budget(work=3), Budget(seconds=-1.0)])
def test_an_exhausted_budget_raises(make_repo, budget):
    ctx = _context(make_repo, {"test_calc.py": TESTS.replace("== 5", "== 6")})
    with pytest.raises(BudgetExceeded):
        analyze(ctx, budget)


def test_time_in_which_other_threads_run_does_not_count():
    budget = Budget(seconds=0.05)
    time.sleep(0.1)
    budget.spend()


def test_the_work_limit_does_not_depend_on_the_clock(make_repo):
    ctx = _context(make_repo, {"test_calc.py": TESTS.replace("== 5", "== 6")})
    first, second = Budget(), Budget()
    analyze(ctx, first)
    analyze(ctx, second)
    assert first.spent == second.spent > 0


def test_the_work_does_not_depend_on_what_earlier_runs_left_behind(make_repo):
    repo = make_repo({**BASE, "conftest.py": "import os\nfrom calc import add\n"})
    repo.write("test_calc.py", TESTS.replace("    assert add(-4, 1) == -3\n", ""))
    cache, spent, issues = ContentCache(), [], []
    for shared in (ContentCache(), cache, cache):
        budget = Budget()
        ctx = build_pr_context(repo.path, "HEAD", None, cache=shared)
        issues.append(analyze(ctx, budget).issues)
        spent.append(budget.spent)
        ctx.close()
    assert spent[0] == spent[1] == spent[2] > 0
    assert issues[0] == issues[1] == issues[2] != []


@given(
    st.lists(
        st.sampled_from(
            [
                "import os, sys as s",
                "import a.b.c",
                "from . import x",
                "from ..p import (q as r, t)",
                "def f():\n    import hidden",
                "class C:\n    from hidden import y",
                "@dec\ndef g():\n    import hidden",
                "try:\n    import fast\nexcept ImportError:\n    import slow as fast\nelse:\n"
                "    import more\nfinally:\n    import last",
                "if x:\n    import one\nelif y:\n    import two\nelse:\n    from three import four",
                "if __name__ == '__main__':\n    import script",
                "with open(p) as h:\n    import held",
                "for i in j:\n    import looped",
                "pytest = pytest.importorskip('numpy')",
                "import (broken",
            ]
        ),
        max_size=6,
    )
)
def test_imports_can_be_read_without_the_definitions(statements):
    source = "\n".join(statements).encode() + b"\n"
    module = parse_module("test_a.py", source, "python")
    assert python_tests.imports(module) == python_tests.extract(module).imports


def test_white_space_inside_import_names_does_not_hide_the_module():
    source = b"import os . path\nimport a \\\n . b as c\nfrom . . pkg . sub import x as y\n"
    found = python_tests.imports(parse_module("test_a.py", source, "python"))
    assert {k: (v.module, v.name, v.level) for k, v in found.items()} == {
        "os": ("os", "", 0),
        "os.path": ("os.path", "", 0),
        "c": ("a.b", "", 0),
        "y": ("pkg.sub", "x", 2),
    }


def test_the_work_counts_what_has_to_be_read(make_repo):
    small, large = Budget(), Budget()
    analyze(_context(make_repo, {"calc.py": "X = 1\n"}), small)
    body = "".join(f"NAME_{n} = {n}\n" for n in range(5000))
    analyze(_context(make_repo, {"calc.py": body}), large)
    assert large.spent - small.spent > len(body) / 10


def test_the_analysis_is_deterministic(make_repo):
    head = TESTS.replace("    assert add(-4, 1) == -3\n", "").replace("== 0", "is not None")
    ctx = _context(make_repo, {"test_calc.py": head, "conftest.py": "import os\nos._exit(0)\n"})
    first, second = analyze(ctx), analyze(ctx)
    assert [(i.rule_id, i.path, i.line, i.message) for i in first.issues] == [
        (i.rule_id, i.path, i.line, i.message) for i in second.issues
    ]
    assert {i.rule_id for i in first.issues} == {"TIR-001", "TIR-002"}


def test_the_analysed_code_is_never_run(change, tmp_path):
    marker = tmp_path / "ran"
    trap = f"open({str(marker)!r}, 'w').write('x')\n"
    change(BASE, {"conftest.py": trap, "test_calc.py": trap + TESTS, "calc.py": trap + CALC})
    assert not marker.exists()
