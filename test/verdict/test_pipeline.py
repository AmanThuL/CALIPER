"""The pipeline against fake metrics and engines: failures must never look clean."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.config.loader import parse_contract
from caliper.core.metrics import METRIC_PILLARS
from caliper.core.pipeline import analyze, analyze_scan
from caliper.engines.base import EngineResult
from caliper.ingest.context import AnalysisContext
from caliper.ingest.diff import FileChange
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    Criticality,
    EngineStatus,
    MetricResult,
    MetricStatus,
    Scope,
    Verdict,
)

PR = frozenset({Scope.PR_DIFF})
GOOD = "def f(a):\n    return a\n"
BROKEN = "def f(:\n    return (\n"


class FakeMetric:
    def __init__(
        self,
        abbr: str,
        *,
        scopes: frozenset[Scope] = PR,
        engines: tuple[str, ...] = (),
        compute: Callable | None = None,
        score: float | None = 5.0,
        rules: tuple[str, ...] = (),
    ) -> None:
        self.abbr, self.pillar = abbr, METRIC_PILLARS[abbr]
        self.scopes, self.engines = scopes, engines
        self._compute, self._score, self._rules = compute, score, rules

    def compute(self, ctx, hub):
        if self._compute:
            return self._compute(ctx, hub)
        results = [hub.run(name) for name in self.engines]
        if any(r.status.is_failure for r in results):
            return MetricResult(
                abbr=self.abbr, pillar=self.pillar, scope=ctx.mode, status=MetricStatus.INCOMPLETE
            )
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            score=self._score,
            findings=[ctx.finding(r, "found", path="a.py", start_line=1) for r in self._rules],
        )


class FakeEngine:
    def __init__(self, name: str, status=EngineStatus.OK, error: Exception | None = None):
        self.name, self._status, self._error = name, status, error

    def run(self, ctx):
        if self._error:
            raise self._error
        return EngineResult(self.name, status=self._status, detail="fake")


def engines(**statuses: EngineStatus):
    return {name: (lambda n=name, s=status: FakeEngine(n, s)) for name, status in statuses.items()}


def pr_context(
    head: dict[str, str] | None = None, base: dict[str, str] | None = None, **fields
) -> AnalysisContext:
    head = {"a.py": GOOD} if head is None else head
    base = {} if base is None else base
    changes = {
        path: FileChange(
            path=path,
            old_path=None,
            status="modified" if path in base else "added",
            added_lines=frozenset(range(1, len(text.splitlines()) + 1)),
            deleted_lines=frozenset(),
        )
        for path, text in head.items()
        if base.get(path) != text
    }
    return AnalysisContext(
        mode=Scope.PR_DIFF,
        repo=Path("/repo"),
        head=MemorySnapshot(head, label="head"),
        base=MemorySnapshot(base, label="base"),
        changes=changes,
        **fields,
    )


def run(ctx=None, metrics=(), **kwargs):
    return analyze(ctx or pr_context(), list(metrics), **kwargs)


def test_clean_run_passes_and_reports_every_metric():
    report = run(metrics=[FakeMetric("CoC")])
    assert report.verdict is Verdict.PASS and report.enforcement.exit_code == 0
    assert set(report.metrics) == set(METRIC_ABBRS)
    assert report.metrics["SVD"].status is MetricStatus.NOT_RUN
    assert report.metrics["SVD"].score is None
    assert any(n.code == "METRICS_RESTRICTED" for n in report.notes)
    assert report.coverage.analysed_files == 1 and report.coverage.sloc == 2
    assert (report.base, report.head) == ("base", "head")


def test_metric_outside_its_scope_is_not_run():
    full_only = FakeMetric("DEP", scopes=frozenset({Scope.FULL_REPO}), engines=("ruff",))
    report = run(metrics=[full_only], engines=engines(ruff=EngineStatus.CRASHED))
    assert report.metrics["DEP"].status is MetricStatus.NOT_RUN
    assert report.engines == [] and report.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("abbr", "criticality", "exit_code"),
    [("CoC", Criticality.ADVISORY, 0), ("SVD", Criticality.SECURITY, 3)],
)
def test_metric_exception_becomes_incomplete(abbr, criticality, exit_code):
    def boom(ctx, hub):
        raise RuntimeError("kaput")

    report = run(metrics=[FakeMetric(abbr, compute=boom)])
    assert report.verdict is Verdict.INCOMPLETE
    assert report.enforcement.exit_code == exit_code
    assert report.metrics[abbr].status is MetricStatus.INCOMPLETE
    cause = report.incomplete[0]
    assert cause.criticality is criticality and "kaput" in cause.detail
    assert report.profile.caliper_index is None


def test_wrong_metric_result_is_incomplete():
    report = run(metrics=[FakeMetric("CoC", compute=lambda ctx, hub: None)])
    assert report.verdict is Verdict.INCOMPLETE


def test_incomplete_metric_without_any_cause_still_counts():
    def silent(ctx, hub):
        return MetricResult(
            abbr="TIR",
            pillar=METRIC_PILLARS["TIR"],
            scope=ctx.mode,
            status=MetricStatus.INCOMPLETE,
        )

    report = run(metrics=[FakeMetric("TIR", compute=silent)])
    assert report.verdict is Verdict.INCOMPLETE and report.enforcement.exit_code == 3


@pytest.mark.parametrize(
    "status", [EngineStatus.MISSING, EngineStatus.CRASHED, EngineStatus.TIMEOUT]
)
def test_failed_required_engine_is_incomplete(status):
    metric = FakeMetric("SVD", engines=("semgrep",))
    report = run(metrics=[metric], engines=engines(semgrep=status))
    assert report.verdict is Verdict.INCOMPLETE and report.enforcement.exit_code == 3
    assert [c.engine for c in report.incomplete] == ["semgrep"]
    assert report.engines[0].status is status


def test_engine_that_is_skipped_or_optional_does_not_fail_the_run():
    skipped = run(
        metrics=[FakeMetric("SVD", engines=("semgrep",))],
        engines=engines(semgrep=EngineStatus.SKIPPED),
    )
    optional = run(
        metrics=[FakeMetric("TSI", engines=("tsc",))], engines=engines(tsc=EngineStatus.MISSING)
    )
    assert skipped.verdict is Verdict.PASS and optional.verdict is Verdict.PASS
    assert optional.metrics["TSI"].status is MetricStatus.INCOMPLETE


def test_unregistered_raising_and_unimportable_engines_are_incomplete():
    def missing_module():
        raise ImportError("no module")

    for factories in (
        {},
        {"semgrep": missing_module},
        {"semgrep": lambda: FakeEngine("semgrep", error=ValueError("bad"))},
    ):
        report = run(metrics=[FakeMetric("SVD", engines=("semgrep",))], engines=factories)
        assert report.verdict is Verdict.INCOMPLETE, factories


def test_shipped_factory_of_a_missing_engine_reports_it():
    report = run(metrics=[FakeMetric("SVD", engines=("no_such_engine",))])
    assert report.verdict is Verdict.INCOMPLETE
    assert report.engines[0].status is EngineStatus.MISSING


def test_findings_drive_the_verdict_and_duplicates_collapse():
    metrics = [FakeMetric("PHR", rules=("PHR-001", "PHR-001")), FakeMetric("CoC", score=0.0)]
    report = run(metrics=metrics)
    assert report.verdict is Verdict.BLOCK
    assert [f.rule_id for f in report.findings] == ["PHR-001"]


@settings(max_examples=30, deadline=None)
@given(st.floats(min_value=0, max_value=5), st.sampled_from([(), ("COC-001",), ("PHR-001",)]))
def test_scores_do_not_change_the_verdict(score, rules):
    report = run(metrics=[FakeMetric("CoC", score=score, rules=rules)])
    reference = run(metrics=[FakeMetric("CoC", score=5.0, rules=rules)])
    assert report.verdict is reference.verdict
    assert report.enforcement == reference.enforcement


@pytest.mark.parametrize(
    ("base", "criticality", "exit_code"),
    [
        ({}, Criticality.SECURITY, 3),
        ({"a.py": GOOD}, Criticality.SECURITY, 3),
        ({"a.py": BROKEN + "\n"}, Criticality.ADVISORY, 0),
    ],
)
def test_unparseable_changed_file_never_passes(base, criticality, exit_code):
    report = run(pr_context({"a.py": BROKEN}, base), [FakeMetric("CoC")])
    assert report.verdict is Verdict.INCOMPLETE
    assert report.enforcement.exit_code == exit_code
    assert report.incomplete[0].criticality is criticality
    assert "a.py" in report.incomplete[0].detail
    assert any(n.code == "UNANALYSABLE_FILE" for n in report.notes)


def test_oversized_changed_file_never_passes():
    padded = GOOD + "# padding\n" * 300_000
    report = run(pr_context({"a.py": padded}), [FakeMetric("CoC")])
    assert report.verdict is Verdict.INCOMPLETE and report.enforcement.exit_code == 3
    assert report.coverage.skipped_files == ["a.py"]


def test_excluded_broken_file_is_not_judged():
    report = run(pr_context({"vendor/a.py": BROKEN}), [FakeMetric("CoC")])
    assert report.verdict is Verdict.PASS


def test_parser_crash_is_incomplete(monkeypatch):
    def crash(*args):
        raise RecursionError("deep")

    monkeypatch.setattr("caliper.graph.parse_module", crash)
    report = run(metrics=[FakeMetric("CoC")])
    assert report.verdict is Verdict.INCOMPLETE and report.enforcement.exit_code == 3
    assert "crashed the parser" in report.incomplete[0].detail


@pytest.mark.parametrize("path", ["caliper.policy.yaml", ".caliper/arch.yaml"])
def test_governance_change_needs_review(path):
    report = run(pr_context({path: "version: 1\n"}), [])
    assert report.verdict is Verdict.REVIEW and report.enforcement.exit_code == 4
    assert [(f.rule_id, f.path) for f in report.findings] == [("CFG-001", path)]
    approved = run(pr_context({path: "version: 1\n"}), [], approved=True)
    assert approved.enforcement.exit_code == 0


def test_extra_governed_path():
    report = run(pr_context({"ci/gate.yaml": "version: 1\n"}), [], governed=["ci/gate.yaml", "x"])
    assert [f.path for f in report.findings] == ["ci/gate.yaml"]


def test_unsupported_language_is_counted_not_passed_over():
    report = run(pr_context({"main.go": "package main\n"}), [FakeMetric("CoC")])
    assert report.coverage.unsupported_languages == {"go": 1}


def test_blocking_contract_makes_architecture_failures_fail_closed():
    contract = parse_contract(
        "layers: [{name: d, paths: ['**'], may_import: [], severity: block}]", "c"
    )

    def boom(ctx, hub):
        raise RuntimeError

    report = run(pr_context(contract=contract), [FakeMetric("AEI", compute=boom)])
    assert report.enforcement.exit_code == 3
    assert run(metrics=[FakeMetric("AEI", compute=boom)]).enforcement.exit_code == 0


def test_context_is_closed_even_when_the_run_fails(monkeypatch):
    ctx = pr_context()
    closed = []
    monkeypatch.setattr(ctx, "close", lambda: closed.append(True))
    monkeypatch.setattr(ctx, "coverage", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        run(ctx)
    assert closed


def test_reports_are_deterministic():
    metrics = [FakeMetric("CoC", rules=("COC-001",)), FakeMetric("SVD", engines=("semgrep",))]
    documents = set()
    for _ in range(3):
        report = run(metrics=metrics, engines=engines(semgrep=EngineStatus.CRASHED))
        report.generated_at = ""
        for engine in report.engines:
            engine.duration_ms = 0
        documents.add(report.to_json())
    assert len(documents) == 1


def test_scan_with_history_has_one_verdict_over_both():
    full_ctx = AnalysisContext(
        mode=Scope.FULL_REPO, repo=Path("/repo"), head=MemorySnapshot({"a.py": GOOD})
    )
    history_ctx = AnalysisContext(
        mode=Scope.LONGITUDINAL,
        repo=Path("/repo"),
        head=MemorySnapshot({"a.py": GOOD}),
        window_days=14,
    )
    metrics = [
        FakeMetric("CoC", scopes=frozenset({Scope.FULL_REPO}), rules=("COC-001",)),
        FakeMetric("CHR", scopes=frozenset({Scope.LONGITUDINAL}), engines=("history",)),
    ]
    report = analyze_scan(full_ctx, history_ctx, metrics, engines=engines(history=EngineStatus.OK))
    assert report.mode is Scope.FULL_REPO and report.verdict is Verdict.REVIEW
    assert report.metrics["CHR"].scope is Scope.LONGITUDINAL
    assert report.metrics["CHR"].score == 5.0
    assert report.metrics["CoC"].status is MetricStatus.OK
    assert [e.name for e in report.engines] == ["history"]
