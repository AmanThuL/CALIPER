from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.config.globs import compile_glob, match_glob
from caliper.config.loader import (
    data_path,
    deep_merge,
    load_contract,
    load_default_policy,
    load_languages,
    load_policy,
    parse_contract,
    parse_policy,
)
from caliper.config.models import RULE_CATALOG, Applicability, RuleBand
from caliper.errors import ConfigError
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import METRIC_ABBRS, Severity


def test_default_policy() -> None:
    policy = load_default_policy()
    assert set(policy.rules) == set(RULE_CATALOG)
    assert policy.rule("PHR-001").band is RuleBand.BLOCK
    assert policy.threshold("COC-001", "max_cognitive") == 25
    assert policy.threshold("SC-001", "new_duplicated_lines") == 60
    assert policy.threshold("GM-001", "growth_loc") == 150
    assert policy.threshold("GCR-001", "added_unreachable_lines") == 20
    assert policy.threshold("TSI-001", "new_escapes") == 3
    assert policy.threshold("PHR-005", "min_age_days") == 30
    assert policy.engine("semgrep").criticality.value == "security"
    assert policy.engine("unlisted").required
    assert policy.registry.ttl_days == 7


@pytest.mark.parametrize(
    ("rule_id", "code", "band"),
    [
        ("PHR-001", "SLOPSQUAT_RISK", "BLOCK"),
        ("SVD-001", "SECURITY_CRITICAL", "BLOCK"),
        ("SVD-005", "VERIFIED_SECRET", "BLOCK"),
        ("TIR-001", "REWARD_HACK_DETECTED", "BLOCK"),
        ("ARCH-001", "FORBIDDEN_ARCHITECTURE", "BLOCK"),
        ("ENG-001", "ENGINE_FAILURE", "INCOMPLETE"),
        ("PHR-002", "REGISTRY_UNAVAILABLE", "INCOMPLETE"),
        ("AEI-001", "LAYER_VIOLATION", "REVIEW"),
        ("MCD-001", "NEW_CYCLE", "REVIEW"),
        ("COC-001", "COMPLEX_FUNCTION", "REVIEW"),
        ("SC-001", "NEW_DUPLICATION", "REVIEW"),
        ("GM-001", "GOD_MODULE", "REVIEW"),
        ("GCR-001", "UNREACHABLE_CODE", "REVIEW"),
        ("PHR-003", "UNKNOWN_API", "REVIEW"),
        ("SVD-002", "SECURITY_HIGH", "REVIEW"),
        ("TIR-002", "ASSERTION_REMOVED", "REVIEW"),
        ("TIR-003", "TEST_SKIPPED", "REVIEW"),
        ("TIR-004", "ORACLE_SUSPECT", "REVIEW"),
        ("TSI-001", "TYPE_ESCAPE", "REVIEW"),
        ("CFG-001", "GOVERNANCE_CHANGE", "REVIEW"),
        ("CFG-002", "EXCLUDED_SOURCE", "REVIEW"),
        ("CFG-003", "OBSCURED_SOURCE", "REVIEW"),
        ("CFG-004", "UNREVIEWED_LINK", "REVIEW"),
    ],
)
def test_design_rule_table(rule_id: str, code: str, band: str) -> None:
    assert RULE_CATALOG[rule_id].code == code
    assert load_default_policy().rule(rule_id).band.value == band


def test_only_the_rules_that_missed_their_targets_ship_unenforced() -> None:
    rules = load_default_policy().rules
    assert [rule_id for rule_id, rule in rules.items() if not rule.enforced] == [
        "SVD-001",
        "TIR-001",
    ]


def test_finding_takes_identity_from_the_rule() -> None:
    made = load_default_policy().finding("COC-001", "m", path="a.py", value=30, threshold=25)
    assert (made.code, made.metric, made.severity) == ("COMPLEX_FUNCTION", "CoC", Severity.REVIEW)


def test_repository_policy_is_deep_merged() -> None:
    policy = parse_policy(
        b"""
rules:
  COC-001: {thresholds: {max_cognitive: 30}}
  PHR-001: {enforced: false}
engines: {semgrep: {timeout_s: 10}}
extend_exclude: ["generated/**"]
languages: {python: {gm_max_loc: 900}}
""",
        "caliper.policy.yaml",
    )
    assert policy.threshold("COC-001", "max_cognitive") == 30
    assert policy.rule("COC-001").band is RuleBand.REVIEW
    assert not policy.rule("PHR-001").enforced
    assert policy.engine("semgrep").timeout_s == 10
    assert policy.engine("semgrep").criticality.value == "security"
    assert policy.is_excluded("generated/x.py")
    assert policy.is_excluded("a/node_modules/x.js")
    assert load_languages(policy).thresholds("python").gm_max_loc == 900
    assert load_languages(policy).thresholds("python").floc_max == 60


@pytest.mark.parametrize(
    "document",
    [
        "rules: {COC-999: {band: REVIEW}}",
        "rules: {COC-001: {thresholds: {max_cognitve: 3}}}",
        "rules: {COC-001: {band: CRITICAL}}",
        "rules: {COC-001: {band: INCOMPLETE}}",
        "rules: {ENG-001: {band: info}}",
        "engines: {semgrp: {required: false}}",
        "include_tests: {XYZ: true}",
        "exclude: ['/abs/**']",
        "exclude: ['a/[']",
        "metrics: {prv: {title_pattern: '('}}",
        "metrics: {tir: {assertion_patterns: ['[']}}",
        "advisory_weights: {p1_struct: 0.9}",
        "unknown_section: 1",
        "version: 2",
        "- just\n- a list",
        "a: [",
    ],
)
def test_invalid_policy_is_rejected(document: str) -> None:
    with pytest.raises(ConfigError, match=r"p\.yaml"):
        parse_policy(document, "p.yaml")


def test_policy_loads_from_snapshot() -> None:
    body = "enforcement: {mode: shadow}"
    for name in ("caliper.policy.yaml", ".caliper/policy.yaml"):
        loaded = load_policy(MemorySnapshot({name: body}))
        assert loaded.path == name
        assert loaded.policy.enforcement.mode.value == "shadow"
    assert load_policy(MemorySnapshot({})).path is None
    with pytest.raises(ConfigError, match="ambiguous"):
        load_policy(MemorySnapshot({"caliper.policy.yaml": "", ".caliper/policy.yaml": ""}))


def test_languages_matrix() -> None:
    languages = load_languages()
    assert languages.detect("a/b.pyi") == "python"
    assert languages.detect("x.TSX") == "typescript"
    assert languages.detect("x.cjs") == "javascript"
    assert languages.detect("Dockerfile.prod") == "dockerfile"
    assert languages.detect("main.go") == "go"
    assert languages.detect("app.rb") == "other"
    assert languages.detect("gui.pyw") == "python"
    assert languages.detect("nb.ipynb") == languages.detect("fast.pyx") == "other"
    assert languages.detect("README.md") is None
    assert languages.detect(".py") is None
    assert languages.is_active("python")
    assert not languages.is_active("rust")
    assert not languages.is_active("other")
    assert languages.applicability("bash", "CoC") is Applicability.OPTIONAL
    assert languages.applicability("terraform", "DEP") is Applicability.OPTIONAL
    assert languages.applicability("go", "TSI") is Applicability.OPTIONAL
    assert languages.applicability("cpp", "PHR") is Applicability.OPTIONAL
    assert languages.applicability("sql", "TIR") is Applicability.NOT_APPLICABLE
    assert all(set(c.matrix) == set(METRIC_ABBRS) for c in languages.languages.values())
    assert languages.thresholds("java").floc_max == 80


def test_example_contract() -> None:
    contract = parse_contract(data_path("caliper.arch.yaml").read_bytes(), "example")
    domain = contract.layer_of("src/app/domain/user.py")
    api = contract.layer_of("src/app/api/routes.py")
    assert domain is not None and api is not None
    assert contract.may_import(api, domain)
    assert contract.may_import(domain, domain)
    assert not contract.may_import(domain, api)
    assert contract.layer_of("scripts/x.py") is None


@pytest.mark.parametrize(
    "document",
    [
        "layers: [{name: a, paths: ['x/**'], may_import: [b]}]",
        "layers: [{name: a, paths: ['x/**']}, {name: a, paths: ['y/**']}]",
        "forbidden: [{name: f, from: ['x/**']}]",
        "forbidden: [{name: f, from: ['x/**'], to: ['../y']}]",
        "cycles: {severity: warn}",
        "layer: []",
    ],
)
def test_invalid_contract_is_rejected(document: str) -> None:
    with pytest.raises(ConfigError):
        parse_contract(document, "c.yaml")


def test_absent_contract() -> None:
    assert load_contract(MemorySnapshot({"config/caliper.arch.yaml": "layers: []"})) is None


@pytest.mark.parametrize(
    ("pattern", "path", "matches"),
    [
        ("src/*.py", "src/a.py", True),
        ("src/*.py", "src/x/a.py", False),
        ("src/**/*.py", "src/a.py", True),
        ("src/**/*.py", "src/x/y/a.py", True),
        ("src/**", "src/x/y", True),
        ("src/**", "srcx/y", False),
        ("**/tests/**", "tests/a.py", True),
        ("**/tests/**", "pkg/tests/a.py", True),
        ("*.min.js", "a/b/c.min.js", True),
        ("test_*.py", "pkg/test_a.py", True),
        ("a/{b,c}/*", "a/c/d", True),
        ("a/[!b]", "a/c", True),
        ("a/[!b]", "a/b", False),
        ("docs/", "docs/a/b.md", True),
        ("a?c", "abc", True),
    ],
)
def test_globs(pattern: str, path: str, matches: bool) -> None:
    assert match_glob(path, pattern) is matches


@pytest.mark.parametrize("pattern", ["", "/a", "a/**b", "a{b", "a}b", "a/../b", "a\\b"])
def test_bad_globs(pattern: str) -> None:
    with pytest.raises(ValueError):
        compile_glob(pattern)


@given(st.dictionaries(st.text(max_size=5), st.integers() | st.text(max_size=5), max_size=5))
def test_deep_merge_identity_and_override(document: dict) -> None:
    assert deep_merge(document, {}) == document
    assert deep_merge({}, document) == document
    assert deep_merge(document, document) == document
