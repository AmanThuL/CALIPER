"""The pipeline against fake metrics and engines: failures must never look clean."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.config.loader import parse_contract, parse_policy
from caliper.core.metrics import METRIC_PILLARS
from caliper.core.pipeline import analyze, analyze_scan
from caliper.engines.base import EngineResult
from caliper.ingest.context import AnalysisContext
from caliper.ingest.diff import FileChange
from caliper.ingest.snapshot import MemorySnapshot
from caliper.report.common import next_step
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    Criticality,
    EngineStatus,
    IncompleteCause,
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
    policy = parse_policy("extend_exclude: ['vendor/**']", "p")
    report = run(pr_context({"vendor/a.py": BROKEN}, policy=policy), [FakeMetric("CoC")])
    assert report.verdict is Verdict.PASS


@pytest.mark.parametrize(
    "path",
    ["app/build/run.py", "app/run_pb2.py", "vendor/x/a.ts", "third_party/a.go", "a.generated.js"],
)
def test_source_hidden_by_the_builtin_exclude_list_needs_review(path):
    header = "# Generated by the protocol buffer compiler.  DO NOT EDIT!\n"
    report = run(pr_context({path: header + GOOD, "dist/app.css": "a{}"}), [FakeMetric("CoC")])
    assert report.verdict is Verdict.REVIEW and report.enforcement.exit_code == 4
    assert [(f.rule_id, f.code, f.path) for f in report.findings] == [
        ("CFG-002", "EXCLUDED_SOURCE", path)
    ]


@pytest.mark.parametrize(
    "policy", ["extend_exclude: ['**/build/**']", "exclude: ['**/build/**', '*.min.js']"]
)
def test_an_exclusion_the_repository_chose_is_not_a_finding(policy):
    ctx = pr_context({"app/build/run.py": GOOD}, policy=parse_policy(policy, "p"))
    assert run(ctx, [FakeMetric("CoC")]).verdict is Verdict.PASS


def test_only_changed_files_that_still_exist_count_as_hidden():
    deleted = FileChange("build/a.py", None, "deleted", frozenset(), frozenset({1, 2}))
    ctx = pr_context({"build/b.py": GOOD}, {"build/a.py": GOOD, "build/b.py": GOOD})
    ctx.changes["build/a.py"] = deleted
    assert run(ctx, [FakeMetric("CoC")]).verdict is Verdict.PASS


def test_many_hidden_files_are_capped_without_losing_the_count():
    files = {f"build/m{n:03}.py": GOOD for n in range(50)}
    report = run(pr_context(files), [FakeMetric("CoC")])
    assert len(report.findings) == 21
    [rest] = [f for f in report.findings if f.path is None]
    assert rest.value == 30 and "build/m049.py" in rest.evidence["files"]


def test_parser_crash_is_incomplete(monkeypatch):
    def crash(*args):
        raise RecursionError("deep")

    monkeypatch.setattr("caliper.graph.parse_module", crash)
    report = run(metrics=[FakeMetric("CoC")])
    assert report.verdict is Verdict.INCOMPLETE and report.enforcement.exit_code == 3
    assert "crashed the parser" in report.incomplete[0].detail


DEEP = "x = " + "-" * 5_000 + "1\n"  # nested deeper than any analysis goes


@pytest.mark.parametrize(
    ("head", "exit_code"),
    [
        ({"a.py": GOOD, "README.md": "new\n"}, 0),  # somebody else's file
        ({"a.py": GOOD, "big.py": DEEP + "y = 1\n"}, 3),
        ({"a.py": GOOD, "new.py": DEEP}, 3),
        ({"a.py": GOOD, "big.py": GOOD}, 0),  # repaired
    ],
)
def test_only_a_change_to_an_unreadable_file_fails_closed(head, exit_code):
    base = {"a.py": GOOD, "big.py": DEEP}
    metrics = ["AEI", "MCD", "DEP", "CoC"]

    def result(**kwargs):
        ctx = pr_context({**base, **head}, base, contract=parse_contract("version: 1\n", "c"))
        return run(ctx, metrics, **kwargs)

    report = result()
    assert report.verdict is Verdict.INCOMPLETE, "never silent"
    assert report.enforcement.exit_code == exit_code
    assert {c.code for c in report.incomplete} == {"PARSE_ERROR"}
    assert "crashed the parser" in report.incomplete[0].detail
    assert result(approved=True).enforcement.exit_code == 0, "a person can read the file"


def test_an_unreadable_base_fails_closed_where_a_contract_can_block():
    contract = parse_contract("cycles: {severity: block}", "c")
    ctx = pr_context({"big.py": GOOD}, {"big.py": DEEP}, contract=contract)
    assert run(ctx, ["MCD"]).enforcement.exit_code == 3
    # Moving the file changes nothing in it.
    ctx = pr_context({"moved.py": DEEP}, {"big.py": DEEP}, contract=contract)
    ctx.changes["moved.py"] = FileChange("moved.py", "big.py", "renamed", frozenset(), frozenset())
    assert run(ctx, ["MCD"]).enforcement.exit_code == 0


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


@pytest.mark.parametrize("abbr", ["AEI", "MCD"])
@pytest.mark.parametrize(
    ("contract", "exit_code"),
    [
        ("layers: [{name: d, paths: ['**'], may_import: [], severity: block}]", 3),
        ("cycles: {severity: block}", 3),
        ("layers: [{name: d, paths: ['**'], may_import: []}]", 0),
    ],
)
def test_crashed_engine_behind_a_blocking_contract_fails_closed(abbr, contract, exit_code):
    crash = {"import_graph": lambda: FakeEngine("import_graph", error=RecursionError("deep"))}
    report = run(
        pr_context(contract=parse_contract(contract, "c")),
        [FakeMetric(abbr, engines=("import_graph",))],
        engines=crash,
    )
    assert report.verdict is Verdict.INCOMPLETE
    assert report.enforcement.exit_code == exit_code
    criticality = Criticality.SECURITY if exit_code else Criticality.ADVISORY
    assert [c.criticality for c in report.incomplete] == [criticality]
    assert [e.criticality for e in report.engines] == [criticality]


def test_only_what_can_hide_a_block_fails_closed():
    """Pyright serves PHR, but only its REVIEW rule; a policy can change that."""

    def exit_code(policy="", abbr="PHR", engine="pyright"):
        return run(
            pr_context(policy=parse_policy(policy, "p")),
            [FakeMetric(abbr, engines=(engine,))],
            engines=engines(**{engine: EngineStatus.CRASHED}),
        ).enforcement.exit_code

    assert exit_code() == 0
    assert exit_code("rules: {PHR-003: {band: BLOCK}}") == 3
    assert exit_code(abbr="GCR", engine="vulture") == 0
    assert exit_code("rules: {GCR-001: {band: BLOCK}}", "GCR", "vulture") == 3
    # The engine stays critical where a policy file declares it advisory.
    assert exit_code("engines: {semgrep: {criticality: advisory}}", "SVD", "semgrep") == 3


def test_a_policy_cannot_make_what_a_metric_reports_about_its_engine_advisory():
    def unverified(ctx, hub):
        cause = IncompleteCause(
            engine="registry",
            code="REGISTRY_UNAVAILABLE",
            criticality=ctx.policy.engine("registry").criticality,
            detail="cannot verify a package",
        )
        return MetricResult(
            abbr="PHR",
            pillar=METRIC_PILLARS["PHR"],
            scope=ctx.mode,
            status=MetricStatus.INCOMPLETE,
            incomplete=[cause],
        )

    def exit_code(rules):
        policy = parse_policy(f"engines: {{registry: {{criticality: advisory}}}}\n{rules}", "p")
        metric = FakeMetric("PHR", engines=("registry",), compute=unverified)
        report = run(pr_context(policy=policy), [metric], engines=engines(registry=EngineStatus.OK))
        return report.enforcement.exit_code

    assert exit_code("") == 3
    assert exit_code("rules: {PHR-001: {band: REVIEW}}") == 0, "nothing can block"


def test_secrets_in_quoted_commands_reach_no_part_of_a_report():
    secret = "-".join(("hunter2", "Xk93qLmZ81"))
    command = f"API_KEY={secret} pytest -k 'not login' || true"

    def quoting(ctx, hub):
        findings = [
            ctx.finding("TIR-004", f"can no longer fail: {command}", symbol=command),
            ctx.finding("TIR-004", f"special case when p == '{secret}'", evidence={"n": [secret]}),
        ]
        return MetricResult(
            abbr="TIR", pillar=METRIC_PILLARS["TIR"], scope=ctx.mode, score=1.0, findings=findings
        )

    report = run(metrics=[FakeMetric("TIR", compute=quoting)])
    assert secret not in report.to_json()
    assert {f.message for f in report.findings} == {
        "can no longer fail: API_KEY=[REDACTED] pytest -k 'not login' || true",
        "special case when p == '[REDACTED]'",
    }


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


def test_unparsed_file_is_named_with_its_line_and_can_be_approved():
    broken = GOOD + "\n\ndef g(:\n    return (\n"
    report = run(pr_context({"src/a.py": broken}), [FakeMetric("CoC")])
    assert report.enforcement.exit_code == 3
    assert report.incomplete[0].detail == "has a syntax error: src/a.py:5"
    advice = next_step(report)
    assert "src/a.py:5" in advice and "read it and approve" in advice
    assert "doctor" not in advice

    approved = run(pr_context({"src/a.py": broken}), [FakeMetric("CoC")], approved=True)
    assert approved.verdict is Verdict.INCOMPLETE and approved.enforcement.exit_code == 0
    [note] = [n for n in approved.notes if n.code == "PARSE_ERROR_APPROVED"]
    assert "src/a.py:5" in note.message
    assert "human approval covers" in next_step(approved)


def test_a_file_too_large_to_read_cannot_be_approved():
    report = run(
        pr_context({"a.py": GOOD + "# padding\n" * 300_000}), [FakeMetric("CoC")], approved=True
    )
    assert report.enforcement.exit_code == 3 and "too large" in next_step(report)


WORKFLOW = "jobs:\n  gate:\n    steps:\n      - run: caliper gate\n"


@pytest.mark.parametrize(
    ("path", "before", "after"),
    [
        (".github/workflows/caliper.yml", WORKFLOW, WORKFLOW.replace("caliper gate", "true")),
        (".github/workflows/other.yaml", "on: push\n", WORKFLOW),
        (".github/CODEOWNERS", "* @owner\n", "* @agent-bot\n"),
        ("CODEOWNERS", "* @owner\n", ""),
        ("ci/gate.sh", "a\n", "b\n"),
    ],
)
def test_disabling_the_gate_is_a_governance_change(path, before, after):
    policy = parse_policy("governed_paths: ['ci/**']", "p")
    report = run(pr_context({path: after}, {path: before}, policy=policy), [FakeMetric("CoC")])
    assert [(f.rule_id, f.path) for f in report.findings] == [("CFG-001", path)]
    assert report.enforcement.exit_code == 4


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".github/workflows/test.yml", "jobs: {}  \n# no caliper here\n"),
        ("docs/workflows/caliper.yml", WORKFLOW),
        ("ci/gate.sh", "caliper gate\n"),
    ],
)
def test_unrelated_ci_files_are_not_governance(path, text):
    assert run(pr_context({path: text}), [FakeMetric("CoC")]).verdict is Verdict.PASS


def test_naming_every_metric_is_not_a_restriction():
    metrics = [FakeMetric(abbr) for abbr in METRIC_ABBRS]
    assert not any(n.code == "METRICS_RESTRICTED" for n in run(metrics=metrics).notes)


@pytest.mark.parametrize(("edit", "exit_code"), [("y = 1\n", 3), ("", 0)], ids=["edit", "move"])
def test_an_unreadable_test_file_can_be_approved(edit, exit_code):
    old, new = "tests/test_big.py", "tests/unit/test_big.py"
    lines = frozenset({2}) if edit else frozenset()
    change = FileChange(new, old, "renamed", lines, frozenset())

    def result(**kwargs):
        ctx = pr_context({new: DEEP + edit}, {old: DEEP})
        ctx.changes = {new: change}
        return run(ctx, ["TIR"], **kwargs)

    assert result().verdict is Verdict.INCOMPLETE
    assert result().enforcement.exit_code == exit_code
    assert result(approved=True).enforcement.exit_code == 0
