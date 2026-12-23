"""What the security rules report on four sets of snippets.

* ``corpus/cwe*.yaml``: written together with the rules.
* ``corpus/review/``: written by a reviewer who had read the rules, partly to defeat them.
* ``corpus/idioms/``: written while the findings of that review were fixed. The two
  ``unseen`` files record how the rules did before they were corrected against them.
* ``corpus/helpers/``: flows through functions of the same file, and further frameworks.

None of them is independent. The rules were corrected against every one, so the figures
printed here show that nothing regressed. They do not estimate precision or recall on
other code; for that, see the measurement on published packages in wiki/Metrics-Reference.md.

A case is one file with the tier it belongs in: BLOCK (SVD-001) for the classes whose
precision allows it, REVIEW (SVD-002) for the others, nothing for safe code. ``tier: review``
marks a flow that is found, but by design not certain enough for BLOCK. Every known
deviation is listed in ``DEVIATIONS``, and anything else fails, in both directions.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

import pytest
import yaml

CORPUS = Path(__file__).parent / "corpus"
SETS = {
    "in-house": "cwe*.yaml",
    "review": "review/*.yaml",
    "idioms": "idioms/*.yaml",
    "helpers": "helpers/*.yaml",
}
BLOCKING = {78, 89, 94, 502}
REVIEWED = {22, 79, 918}
DEVIATIONS = {
    # The value crosses methods through an attribute; the engine follows one function.
    "in-house/cwe078/py-class-attribute-flow.py": "none",
    # Followed through a function of the same file, but not proven.
    "in-house/cwe089/py-helper-function.py": "review",
    "idioms/idioms/helper-two-files.py": "review",
    # The request model is declared in another file, so its field may be a number.
    "review/c/fastapi-model-attr-update.py": "review",
    # A list of forbidden words restricts the value, if badly.
    "idioms/idioms/blocklist.py": "review",
    "idioms/unseen-2/78-check-other-case.py": "review",
    "idioms/unseen-2/78-search-unanchored.py": "review",
    # Followed into a function of the same file.
    "idioms/unseen-2/78-global-helper.py": "review",
    # The match object of a regular expression with a closed form.
    "idioms/unseen-1/js-match.js": "review",
    # These calls take a path or an open file, and which one it is, is not known.
    "helpers/frameworks/22-p-zip.py": "none",
    "helpers/frameworks/22-p-gzip.py": "none",
    # Handed to a thread, or as a whole request model.
    "helpers/functions/78-h-thread.py": "none",
    "helpers/functions/78-h-fastapi-model.py": "none",
    # Through the result of one local function in another.
    "helpers/unseen/22-5-static.py": "none",
    # The statement is built from strings, and that the parts are harmless is not evident.
    "helpers/unseen/14-where-dict.py": "review",
    "helpers/unseen/21-zod.js": "review",
    "helpers/unseen/29-token.js": "review",
}


def _cases():
    """(set, file name, CWE or None if safe, case)."""
    for name, pattern in SETS.items():
        for path in sorted(CORPUS.glob(pattern)):
            document = yaml.safe_load(path.read_text("utf-8"))
            for case in document["cases"]:
                cwe = document.get("cwe", case.get("cwe")) if case["label"] == "vuln" else None
                yield name, f"{name}/{path.stem}/{case['name']}.{case['ext']}", cwe, case


def _expected(cwe: int | None, case) -> str:
    if cwe is None:
        return "none"
    return case.get("tier", "block" if cwe in BLOCKING else "review")


def test_the_first_corpus_covers_every_class_in_both_languages():
    counts: Counter = Counter()
    for name, path, _, case in _cases():
        if name == "in-house":
            language = "py" if case["ext"] == "py" else "js"
            counts[path.split("/")[1], language, case["label"]] += 1
    for cwe in BLOCKING | REVIEWED:
        for language in ("py", "js"):
            assert counts[f"cwe{cwe:03d}", language, "vuln"] >= 3, (cwe, language)
            assert counts[f"cwe{cwe:03d}", language, "safe"] >= 2, (cwe, language)


def test_case_names_are_unique():
    names = [path for _, path, _, _ in _cases()]
    assert len(names) == len(set(names))


@pytest.fixture(scope="module")
def reported(tmp_path_factory) -> dict[str, dict[int, str]]:
    """Per case file: the tier in which each CWE is reported."""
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
        head=MemorySnapshot({path: case["code"] for _, path, _, case in _cases()}),
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("CALIPER_CODEQL_SARIF", raising=False)
        engines = (SemgrepEngine(), SecretsEngine(), CodeqlEngine())
        result = METRIC.compute(ctx, EngineHub(ctx, engines))
    assert result.status is MetricStatus.OK, result.notes
    assert not ctx.notes, ctx.notes  # every snippet parses
    tiers: dict[str, dict[int, str]] = defaultdict(dict)
    for finding in result.findings:
        tier = {"SVD-001": "block", "SVD-002": "review"}.get(finding.rule_id)
        if tier is not None:
            cwe = int(str(finding.value).removeprefix("CWE-"))
            seen = tiers[str(finding.path)].get(cwe)
            tiers[str(finding.path)][cwe] = "block" if "block" in (seen, tier) else tier
    return tiers


@pytest.mark.parametrize("name", SETS)
def test_every_case_is_reported_in_its_tier(reported, name):
    unexpected = {}
    counts: Counter = Counter()
    for owner, path, cwe, case in _cases():
        if owner != name:
            continue
        tiers = reported.get(path, {})
        got = max(tiers.values(), key=["review", "block"].index, default="none")
        if cwe is not None:
            got = tiers.get(cwe, "none")
        counts[_expected(cwe, case), got] += 1
        if got != DEVIATIONS.get(path, _expected(cwe, case)):
            unexpected[path] = got
        others = {
            c: tier for c, tier in tiers.items() if c != cwe and c not in case.get("also", ())
        }
        if cwe is not None and others:
            unexpected[f"{path} (other classes)"] = others
        counts["wrong", "block"] += "block" in others.values() and cwe is not None

    blocks = counts["block", "block"]
    wrong = counts["none", "block"] + counts["review", "block"] + counts["wrong", "block"]
    due = sum(n for (want, _), n in counts.items() if want == "block")
    flagged = sum(counts[want, got] for want in ("block", "review") for got in ("block", "review"))
    vulnerable = due + sum(n for (want, _), n in counts.items() if want == "review")
    print(
        f"{name}: BLOCK precision {blocks}/{blocks + wrong}, recall {blocks}/{due}; "
        f"BLOCK or REVIEW recall {flagged}/{vulnerable}; safe files reported "
        f"{counts['none', 'block'] + counts['none', 'review']}/{sum(n for (w, _), n in counts.items() if w == 'none')}"
    )
    assert unexpected == {}


def test_deviations_name_existing_cases():
    assert set(DEVIATIONS) <= {path for _, path, _, _ in _cases()}
