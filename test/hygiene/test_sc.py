from __future__ import annotations

from caliper.core import scoring
from caliper.core.metrics import sc
from caliper.schema.v1_1 import MetricStatus


def block(lines: int) -> str:
    """One function of ``lines`` lines with no repeated unit."""
    operators = ["+", "-", "*", "//", "%", "**", "&", "|", "^", ">>", "<<"]
    body = [
        f"    v{i} = a {operators[i % 11]} b.f{i}(a, {operators[i % 7] != '+'})"
        if i % 3
        else f"    if v{max(i - 1, 0)}[a:{i}] is not None: a = [b, a, {i}]"
        for i in range(lines - 1)
    ]
    return "def work(a, b):\n" + "\n".join(body) + "\n"


def test_sc001_fires_at_the_threshold_and_not_below(make_ctx, compute) -> None:
    for lines, expected in ((59, 0), (60, 1)):
        base = {"a.py": block(lines)}
        result = compute(sc.METRIC, make_ctx({**base, "b.py": block(lines)}, base))
        assert result.values["new_duplicated_lines"] == lines
        assert len([f for f in result.findings if f.rule_id == "SC-001"]) == expected
    (gate,) = [f for f in result.findings if f.rule_id == "SC-001"]
    assert (gate.path, gate.start_line, gate.end_line, gate.value) == ("b.py", 1, 60, 60)
    assert gate.evidence["locations"][0]["duplicates"]["path"] == "a.py"


def test_score_and_values_follow_the_formula(make_ctx, compute) -> None:
    head = {"a.py": block(30), "b.py": block(30), "c.py": "x = 1\n" * 40}
    result = compute(sc.METRIC, make_ctx(head))
    assert result.values["duplicated_lines"] == 60
    assert result.values["total_loc"] == 100
    assert result.score == scoring.score_sc(60, 100)
    assert result.values["detector"].endswith("native") or "pmd" in result.values["detector"]
    assert [f.rule_id for f in result.findings] == ["SC-002"]
    assert "new_duplicated_lines" not in result.values


def test_findings_keep_their_identity_when_code_moves(make_ctx, compute) -> None:
    def fingerprint(prefix: str) -> str:
        head = {"a.py": prefix + block(30), "b.py": block(30)}
        (finding,) = compute(sc.METRIC, make_ctx(head)).findings
        return finding.fingerprint

    assert fingerprint("") == fingerprint("import os\n\nx = os.sep\n")


def test_no_source_is_not_applicable(make_ctx, compute) -> None:
    result = compute(sc.METRIC, make_ctx({"README.md": "hello\n"}))
    assert result.status is MetricStatus.NOT_APPLICABLE
    assert result.score is None


def test_required_pmd_that_is_absent_is_incomplete(make_ctx, compute, monkeypatch) -> None:
    monkeypatch.setattr("caliper.engines.pmd.find_tool", lambda *a, **k: None)
    head = {"a.py": block(20), "b.py": block(20)}
    required = "engines: {pmd: {required: true}}"

    result = compute(sc.METRIC, make_ctx(head, policy=required))
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None and result.findings == []

    optional = compute(sc.METRIC, make_ctx(head))
    assert optional.status is MetricStatus.OK
    assert optional.values["detector"] == "native"
    assert "CLONE_DETECTOR" in {n.code for n in optional.notes}

    # The mcp latency profile always uses the native detector.
    mcp = compute(sc.METRIC, make_ctx(head, policy=required, profile="mcp"))
    assert mcp.status is MetricStatus.OK
    assert mcp.values["detector"] == "native"


def test_failed_native_detector_is_incomplete(make_ctx, compute, monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr("caliper.engines.clones._Corpus.build", boom)
    result = compute(sc.METRIC, make_ctx({"a.py": block(20)}))
    assert result.status is MetricStatus.INCOMPLETE


def test_snippets_of_minified_clones_are_short(make_ctx, compute) -> None:
    text = block(30).replace("def work(a, b):", f"def work(a, b, c=[{'1, ' * 20_000}]):")
    result = compute(sc.METRIC, make_ctx({"a.py": text, "b.py": text}))
    assert result.findings
    assert max(len(f.model_dump_json()) for f in result.findings) < 10_000
