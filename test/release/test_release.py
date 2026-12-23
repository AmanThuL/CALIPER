"""build_tools/release.py: the versioning standard of wiki/Versioning-Standard.md."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.cli import versions
from caliper.config.loader import load_default_policy, load_languages
from caliper.config.models import ThresholdOverride

ROOT = Path(__file__).resolve().parents[2]
# release.py imports its sibling module, as it does when run as a script.
sys.path.insert(0, str(ROOT / "build_tools"))


def _load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "caliper_release", ROOT / "build_tools/release.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


release = _load()
classify_module = sys.modules["release_classify"]
contracts_module = sys.modules["release_contracts"]
normalise_schema = contracts_module.normalise_schema
classify_commits = sys.modules["release_versions"].classify_commits
CONTRACTS = release.load_contracts()


def _v(text: str) -> Any:
    return release.parse_version(text)


def _changed(mutate) -> Any:
    data = copy.deepcopy(CONTRACTS.data)
    schema = copy.deepcopy(CONTRACTS.schema)
    mutate(data, schema)
    return release.Contracts(data, schema)


# -- version spelling --------------------------------------------------------


@pytest.mark.parametrize(
    ("package", "tag"),
    [
        ("1.0.0a1", "v1.0.0-alpha.1"),
        ("1.0.0b1", "v1.0.0-beta.1"),
        ("1.0.0rc2", "v1.0.0-rc.2"),
        ("1.0.0", "v1.0.0"),
        ("12.3.45", "v12.3.45"),
    ],
)
def test_package_and_tag_spellings_map_both_ways(package: str, tag: str) -> None:
    assert release.tag_for(_v(package)) == tag
    assert str(release.version_from_tag(tag)) == package


@pytest.mark.parametrize(
    "text",
    [
        "1.0",
        "1.0.0.1",
        "1.0.0-beta.1",
        "v1.0.0",
        "1.0.0b0",
        "1.0.0.post1",
        "1.0.0.dev1",
        "1.0.0+local",
        "1!1.0.0",
        "01.0.0",
        "one",
    ],
)
def test_non_canonical_package_versions_are_rejected(text: str) -> None:
    with pytest.raises(release.ReleaseError):
        _v(text)


@pytest.mark.parametrize(
    "tag", ["1.0.0", "v1.0", "v1.0.0b1", "v1.0.0-beta1", "v1.0.0-beta.0", "v01.0.0", "v1.0.0-dev.1"]
)
def test_non_canonical_tags_are_rejected(tag: str) -> None:
    with pytest.raises(release.ReleaseError):
        release.version_from_tag(tag)


_parts = st.integers(min_value=0, max_value=40)
_versions = st.builds(
    lambda release_, stage, number: release.make_version(release_, stage, number),
    st.tuples(_parts, _parts, _parts),
    st.sampled_from([None, "alpha", "beta", "rc"]),
    st.integers(min_value=1, max_value=20),
)


def _semver_key(tag: str) -> tuple[Any, ...]:
    """SemVer 2.0 precedence for the forms Caliper uses."""
    core, _, pre = tag[1:].partition("-")
    numbers = tuple(int(n) for n in core.split("."))
    if not pre:
        return (numbers, 1, "", 0)
    stage, number = pre.split(".")
    return (numbers, 0, stage, int(number))


@given(_versions, _versions)
def test_mapping_round_trips_and_preserves_precedence(a, b) -> None:
    assert release.version_from_tag(release.tag_for(a)) == a
    assert release.parse_version(str(a)) == a
    assert (a < b) == (_semver_key(release.tag_for(a)) < _semver_key(release.tag_for(b)))


# -- bumping -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "part", "pre", "released", "expected"),
    [
        ("1.0.0b1", "current", None, False, "1.0.0b1"),
        ("1.0.0b1", "beta", None, True, "1.0.0b2"),
        ("1.0.0b1", "rc", None, True, "1.0.0rc1"),
        ("1.0.0b1", "rc", None, False, "1.0.0rc1"),
        ("1.0.0a2", "beta", None, True, "1.0.0b1"),
        ("1.0.0rc2", "final", None, True, "1.0.0"),
        ("1.2.3", "patch", None, True, "1.2.4"),
        ("1.2.3", "minor", None, True, "1.3.0"),
        ("1.2.3", "major", None, True, "2.0.0"),
        ("1.2.3", "minor", "beta", True, "1.3.0b1"),
        ("1.3.0b1", "major", "beta", True, "2.0.0b1"),
    ],
)
def test_bump(current: str, part: str, pre: str | None, released: bool, expected: str) -> None:
    assert str(release.next_version(_v(current), part, pre=pre, released=released)) == expected


@pytest.mark.parametrize(
    ("current", "part", "pre", "released"),
    [
        ("1.0.0b1", "current", None, True),
        ("1.0.0b1", "beta", None, False),  # b1 itself was never released
        ("1.0.0b1", "alpha", None, True),
        ("1.0.0rc1", "beta", None, True),
        ("1.0.0b1", "patch", None, True),
        ("1.0.0", "final", None, True),
        ("1.0.0", "beta", None, True),
        ("1.0.0b1", "final", "rc", True),
    ],
)
def test_bump_refuses(current: str, part: str, pre: str | None, released: bool) -> None:
    with pytest.raises(release.ReleaseError):
        release.next_version(_v(current), part, pre=pre, released=released)


@given(_versions, st.sampled_from(release.PARTS), st.sampled_from([None, *release.STAGES]))
def test_bump_never_goes_backwards(current, part, pre) -> None:
    try:
        new = release.next_version(current, part, pre=pre, released=True)
    except release.ReleaseError:
        return
    assert new > current


# -- conventional commits ----------------------------------------------------


@pytest.mark.parametrize(
    ("messages", "level"),
    [
        ([], None),
        (["docs: x", "chore(ci): y", "test: z"], None),
        (["fix: x"], "patch"),
        (["perf(graph): x"], "patch"),
        (["fix: x", "feat(cli): y"], "minor"),
        (["feat!: x", "fix: y"], "major"),
        (["refactor(schema)!: rename"], "major"),
        (["fix: x\n\nBREAKING CHANGE: exit code 4 removed"], "major"),
        (["fix: x\n\nGate-Behaviour: TIR-002 now sees unittest asserts"], "minor"),
        (["Merge branch 'main'", "fix: x"], "patch"),
    ],
)
def test_commit_classification(messages: list[str], level: str | None) -> None:
    assert classify_commits(messages) == (level, [])


def test_unconventional_commits_are_reported_not_counted() -> None:
    level, other = classify_commits(["update stuff", 'Revert "feat: x"'])
    assert level is None
    assert other == ["update stuff", 'Revert "feat: x"']


@pytest.mark.parametrize(
    ("current", "level", "last_final", "released", "expected"),
    [
        ("1.0.0b1", "major", None, False, "1.0.0b1"),
        ("1.0.0b1", "minor", None, True, "1.0.0b2"),
        ("1.2.3", "patch", "1.2.3", True, "1.2.4"),
        ("1.2.3", None, "1.2.3", True, None),
        ("1.3.0b1", "patch", "1.2.3", True, "1.3.0b2"),
        ("1.3.0b1", "major", "1.2.3", True, "2.0.0b1"),
    ],
)
def test_suggested_version(current, level, last_final, released, expected) -> None:
    result = release.suggest_version(
        _v(current), level, _v(last_final) if last_final else None, released=released
    )
    assert (str(result) if result else None) == expected


# -- changelog ---------------------------------------------------------------

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- The first thing.

[Unreleased]: https://example.invalid/o/r/commits/main
"""


def test_release_moves_unreleased_into_a_dated_section_with_links() -> None:
    first = release.release_changelog(CHANGELOG, _v("1.0.0b1"), date(2026, 3, 1))
    sections = release.parse_changelog(first)
    assert [(s.name, s.date) for s in sections] == [
        ("Unreleased", None),
        ("1.0.0-beta.1", "2026-03-01"),
    ]
    assert not sections[0].has_entries
    assert "The first thing" in sections[1].body
    assert "[1.0.0-beta.1]: https://example.invalid/o/r/releases/tag/v1.0.0-beta.1" in first
    assert "[Unreleased]: https://example.invalid/o/r/compare/v1.0.0-beta.1...HEAD" in first

    second = release.release_changelog(
        first.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Fixed\n\n- A bug.\n"),
        _v("1.0.0rc1"),
        date(2026, 4, 1),
    )
    assert "[1.0.0-rc.1]: https://example.invalid/o/r/compare/v1.0.0-beta.1...v1.0.0-rc.1" in second
    assert second.count("[Unreleased]:") == 1


def test_final_may_be_promoted_from_a_candidate_without_entries() -> None:
    candidate = release.release_changelog(CHANGELOG, _v("1.0.0rc1"), date(2026, 3, 1))
    final = release.release_changelog(candidate, _v("1.0.0"), date(2026, 3, 20))
    section = release.find_section(release.parse_changelog(final), "1.0.0")
    assert section.body == "- Promoted from 1.0.0-rc.1 without changes."


def test_empty_unreleased_cannot_be_released() -> None:
    empty = "## [Unreleased]\n\n[Unreleased]: https://example.invalid/o/r/commits/main\n"
    with pytest.raises(release.ReleaseError, match="no entries"):
        release.release_changelog(empty, _v("1.0.1"), date(2026, 3, 1))


# -- contracts ---------------------------------------------------------------


def _classify(mutate, changelog: str = "") -> Any:
    return release.classify(CONTRACTS, _changed(mutate), changelog)


def test_identical_contracts_have_no_change() -> None:
    changes = release.classify(CONTRACTS, CONTRACTS)
    assert (changes.major, changes.minor, changes.undecided) == ([], [], [])


def _new_rule(band: str):
    def mutate(data, schema) -> None:
        data["rules"]["XYZ-001"] = {
            "code": "NEW", "metric": "", "band": band, "enforced": True, "thresholds": {}
        }  # fmt: skip

    return mutate


def _set(rule: str, **changes):
    return lambda data, schema: data["rules"][rule].update(changes)


def _put(path: str, value: Any):
    """Set one key of the contracts, named as `check` names it."""

    def mutate(data, schema) -> None:
        *parents, key = path.split(".")
        for parent in parents:
            data = data[parent]
        data[key] = value

    return mutate


def _without(path: str, *items: str):
    """Remove items from a list of the contracts."""

    def mutate(data, schema) -> None:
        for key in path.split("."):
            data = data[key]
        for item in items:
            data.remove(item)

    return mutate


POLICY_FORMAT = "formats.policy.schema.properties"
MAJOR = [
    # The gate gets stricter.
    _new_rule("REVIEW"),
    _new_rule("BLOCK"),
    _new_rule("INCOMPLETE"),
    _set("PHR-004", band="REVIEW"),
    _set("SVD-002", band="BLOCK"),
    _set("COC-001", thresholds={"max_cognitive": 20}),
    _put("policy.engines.tsc.required", True),
    _put("policy.engines.ruff.criticality", "security"),
    _put("policy.engines.semgrep.timeout_s", 1.0),
    _put("policy.enforcement.incomplete_advisory", "fail_closed"),
    _put("policy.metrics.sc.min_tokens", 10),
    _put("policy.include_tests.SC", True),
    _without("policy.exclude", "**/build/**"),
    _put("languages.python.thresholds.gm_max_loc", 100),
    _put("languages.go.status", "active"),
    # It protects less.
    _set("PHR-001", band="warning"),
    lambda data, schema: data["rules"].pop("SVD-001"),
    lambda data, schema: data["rules"].pop("PHR-006"),
    _put("policy.engines.semgrep.required", False),
    _put("policy.engines.semgrep.criticality", "advisory"),
    _put("policy.enforcement.incomplete_security", "fail_open"),
    _put("policy.enforcement.mode", "shadow"),
    _put("policy.include_tests.SVD", False),
    _put("policy.extend_exclude", ["**/*.py"]),
    _put("languages.python.status", "deferred"),
    _without("languages.python.extensions", ".pyi"),
    # Something users wrote stops working.
    lambda data, schema: data["policy"]["engines"].pop("vulture"),
    _set("COC-001", thresholds={}),
    lambda data, schema: data["exit_codes"].update(REVIEW=5),
    lambda data, schema: data.update(fingerprint_probe="0" * 32),
    lambda data, schema: data["cli"].pop("caliper gate"),
    lambda data, schema: data["cli"].pop("caliper-mcp"),
    lambda data, schema: data["cli"]["caliper gate"].pop("--shadow"),
    lambda data, schema: data["cli"]["caliper gate"].pop("-C"),
    lambda data, schema: data["cli"]["caliper-mcp"].pop("--root"),
    lambda data, schema: data["cli"]["install-engines"].pop("--check"),
    lambda data, schema: data["cli"]["caliper gate"]["--shadow"].update(takes_value=True),
    lambda data, schema: data["cli"]["caliper gate"]["--format"].update(default="json"),
    lambda data, schema: data["cli"]["caliper gate"]["--format"]["choices"].remove("sarif"),
    lambda data, schema: data["cli"]["caliper gate"]["--title"].update(choices=["a"]),
    lambda data, schema: data["cli"]["caliper gate"]["--base"].update(required=True),
    lambda data, schema: data["mcp"].pop("caliper_schema"),
    lambda data, schema: data["mcp"]["caliper_gate_diff"]["parameters"].remove("base"),
    lambda data, schema: data["mcp"]["caliper_gate_diff"]["required"].append("base"),
    lambda data, schema: schema["properties"].pop("notes"),
    lambda data, schema: schema["$defs"]["Finding"]["properties"]["path"].clear(),
    lambda data, schema: schema["$defs"]["Verdict"]["enum"].remove("REVIEW"),
    _put("formats.contract.version", 2),
    _put("formats.languages.version", 2),
    _put(f"{POLICY_FORMAT}.metrics.properties.sc.properties", {"min_tokens": {}}),
    _put(f"{POLICY_FORMAT}.registry.properties.ttl_days.type", "string"),
    _put(f"{POLICY_FORMAT}.registry.properties.ttl_days.maximum", 30),
    _put(f"{POLICY_FORMAT}.enforcement.properties.mode.enum", ["enforce"]),
    _put("formats.contract.schema.required", ["layers"]),
]


@pytest.mark.parametrize("mutate", MAJOR)
def test_tightening_removed_protection_and_removals_are_major(mutate) -> None:
    changes = _classify(mutate)
    assert changes.major
    assert not changes.undecided


MINOR = [
    _new_rule("warning"),
    _new_rule("info"),
    _set("PHR-001", enforced=False),
    _set("COC-001", thresholds={"max_cognitive": 30}),
    _set("PHR-004", thresholds={"max_distance": 1, "top_n": 9000}),
    _set("TSI-001", band="warning"),
    _put("policy.engines.vulture.required", False),
    _put("policy.engines.semgrep.timeout_s", 300.0),
    _put("policy.engines.codeql.criticality", "advisory"),
    _put("policy.metrics.sc.min_tokens", 70),
    _put("policy.metrics.sc.semantic_weight", 1.5),
    _put("policy.metrics.chr.window_days", 21),
    _put("policy.advisory_weights.p1_struct", 0.4),
    _put("policy.include_tests.CoC", False),
    _put("languages.python.thresholds.gm_max_loc", 900),
    _put("languages.python.thresholds.floc_max", 40),
    _put("languages.go.thresholds.gm_max_loc", 100),
    lambda data, schema: data["cli"]["caliper gate"].update(
        {"--new": {"required": False, "default": None, "choices": None, "takes_value": True}}
    ),
    lambda data, schema: data["mcp"].update(caliper_new={"parameters": [], "required": []}),
    lambda data, schema: (
        data.update(schema_version="1.2"),
        schema["properties"].update(extra={"type": "string"}),
    ),
    _put(f"{POLICY_FORMAT}.registry.properties.extra", {"type": "string"}),
    _put("formats.contract.schema.properties.cycles.properties.severity.enum",
         ["review", "block", "warning"]),
    _put("engine_pins.ruff", "99.0"),
]  # fmt: skip


@pytest.mark.parametrize("mutate", MINOR)
def test_loosening_additions_and_advisory_changes_are_minor(mutate) -> None:
    changes = _classify(mutate)
    assert changes.minor
    assert (changes.major, changes.undecided) == ([], [])


@pytest.mark.parametrize(
    ("mutate", "text"),
    [
        (_put("policy.registry.ttl_days", 1), "`policy.registry.ttl_days` 7 -> 1"),
        (_put("policy.brand_new", True), "`policy.brand_new` absent -> true"),
        (_put("policy.engines.semgrep.jobs", 4), "`policy.engines.semgrep.jobs` absent -> 4"),
        (
            _set("SC-001", thresholds={"new_duplicated_lines": 60, "min_files": 2}),
            "`rules.SC-001.thresholds.min_files` absent -> 2",
        ),
        (_put("policy.test_globs", ["qa/**"]), '`policy.test_globs` +"qa/**"'),
        (
            _put("languages.python.extensions", [".py", ".pyi", ".pyw", ".pyx"]),
            '`languages.python.extensions` +".pyx"',
        ),
        (_put("requires_python", ">=3.14"), '`requires_python` ">=3.12" -> ">=3.14"'),
    ],
)
def test_changed_defaults_nobody_classified_are_undecided_until_declared(mutate, text) -> None:
    assert _classify(mutate).undecided == [text]
    entry = "### Gate behaviour\n\n- [{}] {}: measured on\n  the corpus.\n"
    assert _classify(mutate, entry.format("major", text)).major == [text]
    assert _classify(mutate, entry.format("minor", text)).minor == [text]
    patch = _classify(mutate, entry.format("patch", text))
    assert (patch.major, patch.minor, patch.undecided) == ([], [], [])
    # An entry about another value, or without a reason, declares nothing.
    assert _classify(mutate, entry.format("minor", text + "0")).undecided == [text]
    assert _classify(mutate, f"- [minor] {text}").undecided == [text]


def test_a_metric_key_is_undecided_once_a_rule_that_reads_it_gates() -> None:
    def mutate(data, schema) -> None:
        data["policy"]["metrics"]["dep"]["max_fan_out"] = 10

    old = _changed(_set("DEP-001", band="REVIEW"))
    new = _changed(lambda data, schema: (_set("DEP-001", band="REVIEW")(data, schema),
                                         mutate(data, schema)))  # fmt: skip
    assert _classify(mutate).undecided == []
    assert release.classify(old, new).undecided == ["`policy.metrics.dep.max_fan_out` 15 -> 10"]


def test_every_default_of_the_policy_and_the_languages_is_in_the_snapshot() -> None:
    policy = load_default_policy().model_dump(mode="json")
    recorded = CONTRACTS.data["policy"]
    assert set(policy) - set(recorded) == {"version", "rules", "languages"}
    assert all(recorded[key] == policy[key] for key in recorded)
    for name, language in load_languages(load_default_policy()).languages.items():
        assert CONTRACTS.data["languages"][name] == language.model_dump(mode="json")


def test_threshold_overrides_of_the_default_policy_reach_the_snapshot(monkeypatch) -> None:
    override = {"python": ThresholdOverride(gm_max_loc=100)}
    policy = load_default_policy().model_copy(update={"languages": override})
    monkeypatch.setattr("caliper.config.loader.load_default_policy", lambda: policy)
    changed = release.load_contracts()
    assert release.classify(CONTRACTS, changed).major == [
        "`languages.python.thresholds.gm_max_loc` 600 -> 100"
    ]


def test_every_spelling_and_every_entry_point_is_recorded() -> None:
    cli = CONTRACTS.data["cli"]
    assert {"-C", "--repo"} <= set(cli["caliper"])
    assert {"--root", "--offline"} <= set(cli["caliper-mcp"])
    assert {"--check", "--list", "--only"} <= set(cli["install-engines"])


def test_an_entry_point_without_a_parser_is_refused() -> None:
    with pytest.raises(TypeError, match="argparse"):
        contracts_module.parser_of(lambda argv: 0)


def test_printed_format_versions_are_those_the_models_accept() -> None:
    printed = versions()
    formats = CONTRACTS.data["formats"]
    assert printed["policy"] == formats["policy"]["version"]
    assert printed["architecture_contract"] == formats["contract"]["version"]
    assert printed["languages"] == formats["languages"]["version"]


def test_docstring_edits_are_not_schema_changes() -> None:
    left = {"properties": {"title": {"type": "string", "title": "Title", "description": "a"}}}
    right = {"properties": {"title": {"type": "string", "default": "b"}}}
    assert normalise_schema(left) == normalise_schema(right)
    assert "title" in normalise_schema(left)["properties"]


def test_snapshot_schema_carries_no_product_version() -> None:
    assert str(_v(release.read_version(ROOT).public)) not in json.dumps(CONTRACTS.schema)


# -- repository-level behaviour ----------------------------------------------


@pytest.fixture
def project(make_repo):
    repo = make_repo(name="project")
    repo.write("caliper/_version.py", '__version__ = "1.0.0b1"\n')
    repo.write(
        "pyproject.toml",
        '[project]\nname = "x"\ndynamic = ["version"]\n\n'
        '[tool.hatch.version]\npath = "caliper/_version.py"\n',
    )
    repo.write("README.md", "# x\n\nCurrent version: `1.0.0b1`\n")
    repo.write("CHANGELOG.md", CHANGELOG)
    repo.write("docs/SCHEMA_CHANGELOG.md", "# Schema\n\n## 1.1\n\nInitial.\n")
    release.write_snapshot(repo.path, CONTRACTS)
    repo.commit(message="feat: first")
    return repo


def _main(repo, *argv: str, contracts=CONTRACTS) -> int:
    return release.main(["--root", str(repo.path), *argv], contracts=lambda: contracts)


def _errors(repo, contracts=CONTRACTS, tag: str | None = None) -> str:
    return "\n".join(release.check(repo.path, contracts, tag=tag).errors)


def _cut(repo, part: str, day: str = "2026-03-01", contracts=CONTRACTS) -> None:
    assert _main(repo, "bump", part, "--date", day, contracts=contracts) == 0
    repo.commit(message=f"chore(release): {release.read_version(repo.path)}")
    repo.git("tag", "-a", release.tag_for(release.read_version(repo.path)), "-m", "release")


def _add_entry(repo, text: str = "- Another thing.") -> None:
    changelog = (repo.path / "CHANGELOG.md").read_text()
    repo.write(
        "CHANGELOG.md", changelog.replace("## [Unreleased]\n", f"## [Unreleased]\n\n{text}\n", 1)
    )


def test_unreleased_project_passes_check_but_not_for_a_tag(project) -> None:
    assert _errors(project) == ""
    assert "no section" in _errors(project, tag="v1.0.0-beta.1")


def test_full_release_cycle(project, capsys) -> None:
    _cut(project, "current")
    assert _errors(project) == ""
    assert _errors(project, tag="v1.0.0-beta.1") == ""

    _add_entry(project)
    project.commit(message="fix: a bug")
    assert _main(project, "next") == 0
    assert capsys.readouterr().out.split("\n")[-2].startswith("1.0.0b2  # v1.0.0-beta.2")

    _cut(project, "beta", "2026-04-01")
    assert _errors(project, tag="v1.0.0-beta.2") == ""
    assert 'version__ = "1.0.0b2"' in (project.path / "caliper/_version.py").read_text()
    assert "Current version: `1.0.0b2`" in (project.path / "README.md").read_text()
    capsys.readouterr()
    assert _main(project, "notes") == 0
    assert "Another thing" in capsys.readouterr().out


def test_dry_run_writes_nothing_and_never_tags(project, capsys) -> None:
    before = (project.path / "CHANGELOG.md").read_text()
    assert _main(project, "bump", "rc", "--dry-run", contracts=_changed(
        lambda data, schema: [r.update(enforced=False) for r in data["rules"].values()]
    )) == 0  # fmt: skip
    out = capsys.readouterr().out
    assert '+__version__ = "1.0.0rc1"' in out
    assert "git push origin v1.0.0-rc.1" in out
    assert (project.path / "CHANGELOG.md").read_text() == before
    assert project.git("tag") == ""
    assert project.git("status", "--porcelain") == ""


def test_rc_needs_a_calibration_report_while_block_rules_are_enforced(project, capsys) -> None:
    _cut(project, "current")
    _add_entry(project)
    assert _main(project, "bump", "rc") == 2
    assert "calibration report" in capsys.readouterr().err
    project.write("docs/calibration/1.0.0.md", "# Calibration\n")
    assert _main(project, "bump", "rc") == 0


def test_tag_must_match_and_is_immutable(project) -> None:
    _cut(project, "current")
    assert "does not match" in _errors(project, tag="v1.0.0-beta.2")
    project.commit({"other.txt": "x"}, "docs: later")
    assert "points at another commit" in _errors(project, tag="v1.0.0-beta.1")


def test_version_must_not_go_backwards(project) -> None:
    _cut(project, "current")
    project.write("caliper/_version.py", '__version__ = "1.0.0a1"\n')
    assert "goes backwards" in _errors(project)


def test_every_copy_of_the_version_must_agree(project) -> None:
    project.write("README.md", "Current version: `0.9.0`\n")
    project.write("caliper/other.py", '__version__ = "2"\n')
    errors = _errors(project)
    assert "README.md" in errors
    assert "second __version__" in errors


def test_schema_change_needs_a_version_bump_and_changelog_entry(project) -> None:
    _cut(project, "current")
    changed = _changed(lambda data, schema: schema["properties"].update(extra={"type": "string"}))
    assert "report schema changed" in _errors(project, changed)
    # Recording the snapshot alone does not get past the released contract.
    release.write_snapshot(project.path, changed)
    assert "without a schema version bump" in _errors(project, changed)
    bumped = _changed(
        lambda data, schema: (
            data.update(schema_version="1.2"),
            schema["properties"].update(extra={"type": "string"}),
        )
    )
    release.write_snapshot(project.path, bumped)
    assert "no `## 1.2` entry" in _errors(project, bumped)
    project.write("docs/SCHEMA_CHANGELOG.md", "## 1.2\n\nAdds extra.\n\n## 1.1\n")
    assert _errors(project, bumped) == ""


def test_incompatible_schema_change_needs_a_schema_major(project) -> None:
    _cut(project, "current")
    removed = _changed(
        lambda data, schema: (
            data.update(schema_version="1.2"),
            schema["properties"].pop("notes"),
        )
    )
    release.write_snapshot(project.path, removed)
    project.write("docs/SCHEMA_CHANGELOG.md", "## 1.2\n\n## 1.1\n")
    assert "new schema MAJOR" in _errors(project, removed)


def test_rules_cannot_vanish_be_renamed_or_reused(project) -> None:
    without = _changed(lambda data, schema: data["rules"].pop("PHR-006"))
    renamed = _changed(_set("PHR-006", code="OTHER"))
    assert "PHR-006 disappeared" in _errors(project, without)
    assert "PHR-006 was renamed" in _errors(project, renamed)
    with pytest.raises(release.ReleaseError, match="--retire PHR-006"):
        release.write_snapshot(project.path, without)
    release.write_snapshot(project.path, without, retire=["PHR-006"])
    assert _errors(project, without) == ""
    assert "retired rule id PHR-006 was reused" in _errors(project)
    with pytest.raises(release.ReleaseError, match="cannot be reused"):
        release.write_snapshot(project.path, CONTRACTS)


CONTRACTS_FILE = "build_tools/snapshots/contracts.json"


def _forget(repo, *keys: str) -> None:
    data = json.loads((repo.path / CONTRACTS_FILE).read_text())
    for key in keys:
        data["retired_rules"].pop(key)
    repo.write(CONTRACTS_FILE, json.dumps(data))


def test_a_released_retirement_cannot_be_forgotten(project) -> None:
    without = _changed(lambda data, schema: data["rules"].pop("PHR-006"))
    release.write_snapshot(project.path, without, retire=["PHR-006"])
    _cut(project, "current", contracts=without)
    _forget(project, "PHR-006")
    assert "PHR-006, retired before v1.0.0-beta.1, left" in _errors(project, without)
    reused = _changed(_set("PHR-006", code="SOMETHING_ELSE"))
    with pytest.raises(release.ReleaseError, match="cannot be reused: PHR-006"):
        release.write_snapshot(project.path, reused)
    project.write(CONTRACTS_FILE, json.dumps(reused.data))
    assert "PHR-006 was retired before v1.0.0-beta.1 and is reused" in _errors(project, reused)


def test_deleting_the_snapshot_does_not_drop_a_released_rule(project) -> None:
    _cut(project, "current")
    without = _changed(lambda data, schema: data["rules"].pop("PHR-006"))
    (project.path / CONTRACTS_FILE).unlink()
    with pytest.raises(release.ReleaseError, match="--retire PHR-006"):
        release.write_snapshot(project.path, without)
    project.write(CONTRACTS_FILE, json.dumps(without.data))
    assert "PHR-006 of v1.0.0-beta.1 is neither present nor retired" in _errors(project, without)


@pytest.fixture
def released(project):
    """The project after 1.0.0-rc.1 and 1.0.0."""
    project.write("docs/calibration/1.0.0.md", "# Calibration\n")
    _cut(project, "rc")
    _cut(project, "final", "2026-04-01")
    return project


def _pretend(repo, version: str) -> None:
    """Set the version by hand, past the checks of `bump`."""
    repo.write("caliper/_version.py", f'__version__ = "{version}"\n')
    repo.write("README.md", f"Current version: `{version}`\n")


def test_a_major_change_after_a_final_release_needs_a_major(released, capsys) -> None:
    tightened = _changed(_set("COC-001", thresholds={"max_cognitive": 20}))
    release.write_snapshot(released.path, tightened)
    _add_entry(released)
    # Not yet bumped: a warning about the next number, and no minor release is possible.
    assert _errors(released, tightened) == ""
    assert "require a MAJOR release" in str(release.check(released.path, tightened).warnings)
    assert _main(released, "bump", "minor", contracts=tightened) == 2
    _pretend(released, "1.1.0")
    assert "require a MAJOR release" in _errors(released, tightened)
    _pretend(released, "1.0.0")
    assert _main(released, "bump", "major", "--pre", "beta", contracts=tightened) == 0
    assert _errors(released, tightened) == ""


def test_a_minor_change_cannot_ship_as_a_patch(released, capsys) -> None:
    loosened = _changed(_set("ARCH-001", enforced=False))
    release.write_snapshot(released.path, loosened)
    _add_entry(released)
    assert _errors(released, loosened) == ""
    assert _main(released, "bump", "patch", contracts=loosened) == 2
    assert "at least a MINOR release: rule ARCH-001" in capsys.readouterr().err
    _pretend(released, "1.0.1")
    assert "at least a MINOR release" in _errors(released, loosened)
    _pretend(released, "1.0.0")
    assert _main(released, "bump", "minor", contracts=loosened) == 0


def test_an_unclassified_default_fails_check_until_the_changelog_declares_it(
    released, capsys
) -> None:
    changed = _changed(_put("policy.registry.ttl_days", 1))
    release.write_snapshot(released.path, changed)
    _add_entry(released)
    text = "`policy.registry.ttl_days` 7 -> 1"
    assert "classify this: changed defaults" in _errors(released, changed)
    assert f"- [LEVEL] {text}: WHY" in _errors(released, changed)
    assert _main(released, "bump", "minor", contracts=changed) == 2
    _add_entry(released, f"- [major] {text}: offline runs go INCOMPLETE after a day.")
    assert _errors(released, changed) == ""
    assert _main(released, "bump", "minor", contracts=changed) == 2
    assert f"MAJOR release: {text}" in capsys.readouterr().err
    # The declaration still counts once it has moved from Unreleased into a pre-release.
    assert _main(released, "bump", "major", "--pre", "beta", contracts=changed) == 0
    assert _errors(released, changed) == ""


def test_an_incompatible_file_format_needs_a_new_version_number(released) -> None:
    def rename(data, schema) -> None:
        keys = data["formats"]["policy"]["schema"]["properties"]["metrics"]["properties"]
        keys["sc"]["properties"]["semantic_factor"] = keys["sc"]["properties"].pop(
            "semantic_weight"
        )

    changed = _changed(rename)
    release.write_snapshot(released.path, changed)
    assert "the policy file format changed: raise its `version`" in _errors(released, changed)
    raised = _changed(lambda data, schema: (rename(data, schema),
                                            data["formats"]["policy"].update(version=2)))  # fmt: skip
    release.write_snapshot(released.path, raised)
    assert _errors(released, raised) == ""
    assert "semantic_weight removed" in str(release.check(released.path, raised).warnings)


def test_a_final_that_newly_blocks_needs_a_release_candidate(project, capsys) -> None:
    project.write("docs/calibration/1.0.0.md", "# Calibration\n")
    _cut(project, "current")
    assert _main(project, "bump", "final") == 2
    assert "had no release candidate" in capsys.readouterr().err
    _add_entry(project)
    _cut(project, "rc", "2026-04-01")
    assert _main(project, "bump", "final") == 0
    assert "Promoted from 1.0.0-rc.1" in (project.path / "CHANGELOG.md").read_text()
    # The published notes of the final carry what its pre-releases changed.
    capsys.readouterr()
    assert _main(project, "notes") == 0
    notes = capsys.readouterr().out
    assert "## 1.0.0-rc.1 (2026-04-01)" in notes
    assert "Another thing" in notes
    assert "The first thing" in notes


def test_hotfix_from_a_release_branch_while_main_has_moved_on(released, capsys) -> None:
    _add_entry(released, "- A big thing.")
    released.commit(message="feat: big thing")
    _add_entry(released, "- A critical fix.")
    released.commit(message="fix: critical")

    released.git("checkout", "-q", "-b", "release/1.0", "v1.0.0")
    _add_entry(released, "- A critical fix.")
    released.commit(message="fix: critical")
    _cut(released, "patch", "2026-05-01")
    assert _errors(released, tag="v1.0.1") == ""
    changelog = (released.path / "CHANGELOG.md").read_text()
    hotfix = changelog[changelog.index("## [1.0.1]") : changelog.index("## [1.0.0] ")]

    released.checkout("main")
    result = release.check(released.path, CONTRACTS)
    assert result.errors == []
    assert "copy the section of v1.0.1" in str(result.warnings)
    capsys.readouterr()
    assert _main(released, "bump", "minor") == 2
    assert "copy these sections into CHANGELOG.md first: v1.0.1" in capsys.readouterr().err

    changelog = (released.path / "CHANGELOG.md").read_text()
    released.write("CHANGELOG.md", changelog.replace("## [1.0.0] ", hotfix + "## [1.0.0] "))
    released.commit(message="docs: changelog of 1.0.1")
    assert release.check(released.path, CONTRACTS) == release.CheckResult()

    # The 1.0 series now lives on its branch; main goes on with a minor.
    assert _main(released, "bump", "patch") == 2
    assert "1.0 is maintained on release/1.0" in capsys.readouterr().err
    assert _main(released, "next") == 0
    assert capsys.readouterr().out.startswith("1.1.0  # v1.1.0")
    _cut(released, "minor", "2026-06-01")
    assert _errors(released, tag="v1.1.0") == ""
    assert "compare/v1.0.1...v1.1.0" in (released.path / "CHANGELOG.md").read_text()


def test_an_untagged_newer_section_is_still_an_error(released) -> None:
    changelog = (released.path / "CHANGELOG.md").read_text()
    released.write(
        "CHANGELOG.md",
        changelog.replace("## [1.0.0] ", "## [1.0.1] - 2026-05-01\n\n- x\n\n## [1.0.0] "),
    )
    assert "1.0.0 is older than 1.0.1" in _errors(released)


def test_an_unreadable_changelog_heading_is_named(released) -> None:
    changelog = (released.path / "CHANGELOG.md").read_text()
    released.write(
        "CHANGELOG.md", changelog.replace("- 2026-04-01", "- 2026-04-01 [YANKED]: false BLOCK")
    )
    assert "the reason goes below" in _errors(released)
    released.write("CHANGELOG.md", changelog.replace("- 2026-04-01", "- 2026-04-01 [YANKED]"))
    assert _errors(released) == ""


def test_release_commands_allow_a_direct_push_and_ask_for_ci_before_the_tag() -> None:
    commands = release.release_commands(_v("1.2.0"))
    text = "\n".join(commands)
    assert "push it, or merge a pull request" in text
    assert text.index("when CI has passed") < text.index("check --tag") < text.index("git tag -a")


def test_repository_version_is_stated_consistently() -> None:
    result = release.CheckResult()
    release._check_single_source(ROOT, release.read_version(ROOT), result)
    release._check_changelog(ROOT, {}, {}, release.read_version(ROOT), None, result)
    assert result.errors == []
