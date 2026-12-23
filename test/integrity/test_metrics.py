"""Statuses, scores and values of the TIR engine and metric."""

from __future__ import annotations

import pytest

from caliper.core.metrics import get_metric
from caliper.engines.base import EngineStatus
from caliper.engines.hub import EngineHub
from caliper.engines.integrity import IntegrityEngine
from caliper.ingest.context import build_pr_context
from caliper.integrity import analyze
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


def test_the_work_limit_does_not_depend_on_the_clock(make_repo):
    ctx = _context(make_repo, {"test_calc.py": TESTS.replace("== 5", "== 6")})
    first, second = Budget(), Budget()
    analyze(ctx, first)
    analyze(ctx, second)
    assert first.spent == second.spent > 0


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
