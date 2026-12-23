"""PRV: title, declared scope, size and test ratio. Advisory only."""

from __future__ import annotations

import pytest

from caliper.ingest.prmeta import PRMetadata
from caliper.integrity.prv import described
from caliper.schema.v1_1 import MetricStatus, Severity

BASE = {
    "src/app.py": "def one():\n    return 1\n",
    "tests/test_app.py": "def test_x():\n    assert 1\n",
}
MANY_LINES = "".join(f"def f{n}():\n    return {n}\n\n\n" for n in range(12))


def metadata(**fields) -> PRMetadata:
    values = {"title": "feat: add helpers", "body": "Adds helpers.", "declared_paths": ()}
    return PRMetadata(**{**values, **fields})


def test_without_metadata_nothing_is_penalised(change):
    outcome = change(BASE, {"src/app.py": MANY_LINES}, "PRV", PRMetadata())
    assert outcome.result.status is MetricStatus.NOT_APPLICABLE
    assert not outcome.findings


def test_a_compliant_change_has_no_findings(change):
    head = {"src/app.py": "def one():\n    return 2\n"}
    outcome = change(BASE, head, "PRV", metadata(declared_paths=("src/",)))
    assert outcome.result.status is MetricStatus.OK
    assert outcome.result.score is None
    assert not outcome.findings, outcome.describe()


@pytest.mark.parametrize("title", ["Add helpers", "feature - helpers", "WIP"])
def test_title_must_be_a_conventional_commit(change, title):
    outcome = change(BASE, {"src/app.py": "x = 1\n"}, "PRV", metadata(title=title))
    assert outcome.rules == {"PRV-001"}


def test_files_outside_the_declared_scope(change):
    head = {"src/app.py": "x = 1\n", "infra/deploy.py": "y = 2\n"}
    outcome = change(BASE, head, "PRV", metadata(declared_paths=("src/",)))
    finding = next(f for f in outcome.findings if f.rule_id == "PRV-002")
    assert finding.evidence["files"] == ["infra/deploy.py"]
    assert finding.severity is Severity.WARNING


def test_too_many_files(change):
    head = {f"src/m{n}.py": "x = 1\n" for n in range(31)}
    outcome = change(BASE, head, "PRV", metadata())
    finding = next(f for f in outcome.findings if f.rule_id == "PRV-002")
    assert finding.value == 31


def test_low_test_ratio_is_only_information(change):
    outcome = change(BASE, {"src/app.py": MANY_LINES}, "PRV", metadata())
    finding = next(f for f in outcome.findings if f.rule_id == "PRV-003")
    assert finding.severity is Severity.INFO
    tested = change(
        BASE,
        {
            "src/app.py": MANY_LINES,
            "tests/test_new.py": "def test_f():\n    assert f1() == 1\n" * 2,
        },
        "PRV",
        metadata(),
    )
    assert "PRV-003" not in tested.rules


def test_a_missing_description_is_a_note(change):
    outcome = change(BASE, {"src/app.py": "x = 1\n"}, "PRV", metadata(body=""))
    assert "PR_DESCRIPTION_MISSING" in outcome.note_codes
    assert not outcome.findings


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Fixes the parser.", True),
        ("## Summary\n\nFixes it.", True),
        ("", False),
        ("## Summary\n\n## Testing\n", False),
        ("<!-- describe your change -->\n- [ ] tests\n", False),
        ("Co-Authored-By: Someone <s@example.com>\n", False),
    ],
)
def test_template_boilerplate_is_not_a_description(body, expected):
    assert described(body) is expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [("\n" * 60_000 + "x", True), ("<!--" * 16_000, False), ("# " + "a" * 60_000, False)],
)
def test_hostile_descriptions_are_handled_in_linear_time(body, expected):
    assert described(body) is expected


def test_the_old_path_of_a_rename_is_in_scope_too(change):
    base = {"infra/a.py": "".join(f"x{n} = {n}\n" for n in range(20))}
    head = {"infra/a.py": None, "src/a.py": base["infra/a.py"]}
    pr = metadata(declared_paths=("src/",))
    outcome = change(base, head, "PRV", pr)
    assert "PRV-002" in outcome.rules, outcome.describe()


@pytest.mark.parametrize(
    "title",
    ['Revert "feat: add a cache"', 'Reapply "fix: x"', "Merge branch 'main' into release",
     "Merge pull request #12 from acme/topic"],
)  # fmt: skip
def test_titles_that_the_platform_writes_are_accepted(change, title):
    outcome = change(BASE, {"src/app.py": "x = 1\n"}, "PRV", metadata(title=title))
    assert "PRV-001" not in outcome.rules, outcome.describe()


@pytest.mark.parametrize("title", ["Revert the cache", "Merge stuff"])
def test_similar_titles_still_need_the_convention(change, title):
    outcome = change(BASE, {"src/app.py": "x = 1\n"}, "PRV", metadata(title=title))
    assert "PRV-001" in outcome.rules, outcome.describe()
