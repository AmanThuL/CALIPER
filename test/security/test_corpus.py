"""Precision and recall of the BLOCK tier (SVD-001) on an in-house corpus.

The snippets in ``corpus/`` were written for this project, by the same authors as the
rules. They check that each rule family does what it claims and that the common safe
idioms stay quiet. They are NOT an independent benchmark and say nothing about precision
or recall on code the rules were not written against.

A case is one file. A vulnerable case counts as found only when SVD-001 reports its CWE
in that file; every other SVD-001 finding, in a safe case or for another CWE, is a false
positive unless the case lists that CWE under ``also``.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

import pytest
import yaml

CORPUS = Path(__file__).parent / "corpus"
CRITICAL_CWES = (89, 78, 94, 22, 918, 79, 502)
# Flows the engine is known not to follow (it analyses one function at a time).
KNOWN_MISSES = {"cwe078/py-class-attribute-flow.py", "cwe089/py-helper-function.py"}


def _cases():
    for path in sorted(CORPUS.glob("*.yaml")):
        document = yaml.safe_load(path.read_text("utf-8"))
        for case in document["cases"]:
            yield f"cwe{document['cwe']:03d}/{case['name']}.{case['ext']}", document["cwe"], case


def test_corpus_covers_every_critical_class_in_both_languages():
    counts = defaultdict(int)
    for _, cwe, case in _cases():
        counts[cwe, "py" if case["ext"] == "py" else "js", case["label"]] += 1
    for cwe in CRITICAL_CWES:
        for language in ("py", "js"):
            assert counts[cwe, language, "vuln"] >= 3, (cwe, language)
            assert counts[cwe, language, "safe"] >= 2, (cwe, language)


@pytest.fixture(scope="module")
def reported(tmp_path_factory) -> dict[str, set[int]]:
    """CWEs of the SVD-001 findings per case file."""
    from caliper.core.metrics.svd import METRIC
    from caliper.engines.codeql import CodeqlEngine
    from caliper.engines.hub import EngineHub
    from caliper.engines.secrets import SecretsEngine
    from caliper.engines.semgrep import SemgrepEngine
    from caliper.ingest.context import AnalysisContext
    from caliper.ingest.snapshot import MemorySnapshot
    from caliper.schema.v1_1 import MetricStatus, Scope

    ctx = AnalysisContext(
        mode=Scope.FULL_REPO,
        repo=tmp_path_factory.mktemp("corpus"),
        head=MemorySnapshot({name: case["code"] for name, _, case in _cases()}),
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("CALIPER_CODEQL_SARIF", raising=False)
        engines = (SemgrepEngine(), SecretsEngine(), CodeqlEngine())
        result = METRIC.compute(ctx, EngineHub(ctx, engines))
    assert result.status is MetricStatus.OK, result.notes
    assert not ctx.notes, ctx.notes  # every snippet parses
    blocked: dict[str, set[int]] = defaultdict(set)
    for finding in result.findings:
        if finding.rule_id == "SVD-001":
            blocked[str(finding.path)].add(int(str(finding.value).removeprefix("CWE-")))
    return blocked


def test_block_tier_precision_and_recall(reported):
    true_positives, false_positives, missed = 0, [], []
    for name, cwe, case in _cases():
        got = reported.get(name, set())
        expected = {cwe} if case["label"] == "vuln" else set()
        true_positives += len(expected & got)
        missed += [name for _ in expected - got]
        false_positives += [(name, c) for c in got - expected - set(case.get("also", ()))]
    precision = true_positives / (true_positives + len(false_positives))
    recall = true_positives / (true_positives + len(missed))
    print(f"SVD-001 in-house corpus: precision={precision:.3f} recall={recall:.3f}")
    assert precision >= 0.90, false_positives
    assert recall >= 0.75, missed
    # Stricter than the targets: a change in what is found has to be looked at.
    assert set(missed) == KNOWN_MISSES
    assert false_positives == []
