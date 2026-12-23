"""PHR end to end over throwaway repositories: engine, decision table and findings."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from caliper.core.metrics.phr import METRIC
from caliper.ingest.context import build_pr_context
from caliper.registry.bloom import BloomFilter
from caliper.schema.v1_1 import MetricResult, MetricStatus
from test.registry.conftest import configure, hub_for

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
OPTIONAL_REGISTRY = "engines:\n  registry: {required: false}\n"


def found(result: MetricResult, rule_id: str) -> dict:
    return {f.symbol: f for f in result.findings if f.rule_id == rule_id}


def notes(result: MetricResult) -> dict[str, str]:
    return {n.code: n.message for n in result.notes}


def pyproject(*dependencies: str) -> str:
    listed = ", ".join(f'"{d}"' for d in dependencies)
    return f'[project]\nname = "app"\nversion = "1"\ndependencies = [{listed}]\n'


def test_invented_dependencies_block_in_both_ecosystems(analyse, registry) -> None:
    registry.add_pypi("requests")
    registry.add_npm("react")
    result = analyse(
        {},
        {
            "pyproject.toml": pyproject("requests>=2", "reqeusts-toolkit-pro"),
            "package.json": '{"dependencies": {"react": "^19", "react-fake-hooks-zz": "1.0.0"}}',
        },
    )
    assert result.status is MetricStatus.OK
    assert result.score == 0.0
    assert result.values["n_halluc_pkg"] == 2
    findings = found(result, "PHR-001")
    assert set(findings) == {"reqeusts-toolkit-pro", "react-fake-hooks-zz"}
    assert findings["reqeusts-toolkit-pro"].path == "pyproject.toml"
    assert findings["reqeusts-toolkit-pro"].start_line == 4
    assert "does not exist on PyPI" in findings["reqeusts-toolkit-pro"].message


def test_existing_dependencies_score_full(analyse, registry) -> None:
    registry.add_pypi("requests", "httpx")
    result = analyse({}, {"requirements.txt": "requests==2.32\nhttpx\n"})
    assert (result.status, result.score) == (MetricStatus.OK, 5.0)
    assert result.findings == []


def test_only_what_the_change_introduces_is_judged(analyse, registry) -> None:
    result = analyse(
        {"requirements.txt": "already-missing-zz\n"},
        {"requirements.txt": "already-missing-zz\nnewly-missing-zz\n"},
    )
    assert set(found(result, "PHR-001")) == {"newly-missing-zz"}
    assert not any("already-missing" in url for url in registry.requested)


@pytest.mark.parametrize(
    "requirement",
    [
        "private-thing @ git+https://example.com/org/private-thing.git",
        "private-thing @ https://example.com/private-thing-1.0.tar.gz",
        "-e ./libs/private-thing",
    ],
)
def test_sources_outside_the_registry_are_not_looked_up(analyse, registry, requirement) -> None:
    result = analyse({}, {"requirements.txt": requirement + "\n"})
    assert (result.score, result.findings) == (5.0, [])
    assert not any("private-thing" in url for url in registry.requested)


def test_policy_exemptions_are_not_looked_up(analyse, registry) -> None:
    result = analyse(
        {},
        {"requirements.txt": "acme-billing\nacme-auth\n"},
        private_packages={"pypi": ["acme-*"], "npm": []},
    )
    assert (result.score, result.findings) == (5.0, [])
    assert "NOT_VERIFIED_SOURCES" in notes(result)


def test_private_index_of_the_base_replaces_blocking_by_a_warning(analyse, registry) -> None:
    conf = "[global]\nextra-index-url = https://pypi.internal.example/simple\n"
    result = analyse({"pip.conf": conf}, {"requirements.txt": "internal-only-lib\n"})
    assert set(found(result, "PHR-006")) == {"internal-only-lib"}
    assert not found(result, "PHR-001")
    assert result.score == 5.0


def test_packages_of_jsr_are_not_looked_up(analyse, registry) -> None:
    head = {
        "package.json": '{"dependencies": {"@std/zz": "jsr:^1", "x": "npm:@jsr/std__yy@1"}}',
        "a.ts": 'import a from "@std/zz";\nimport b from "@jsr/std__xx";\nimport "jsr:@std/ww";\n',
    }
    result = analyse({"package.json": "{}"}, head)
    assert result.findings == [] and result.status is MetricStatus.OK
    assert registry.requested == []
    assert "@jsr/std__yy, @std/zz" in notes(result)["NOT_VERIFIED_SOURCES"]
    assert "@jsr/std__xx, jsr:@std/ww" in notes(result)["JSR_IMPORT_NOT_CHECKED"]


def test_unavailable_registry_is_incomplete_never_a_pass(analyse, registry) -> None:
    registry.status = 503
    result = analyse({}, {"requirements.txt": "anything-zz\n"})
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None
    assert [c.code for c in result.incomplete] == ["REGISTRY_UNAVAILABLE"]
    assert "anything-zz" in result.incomplete[0].detail


def test_an_optional_registry_still_says_what_it_did_not_verify(make_repo, registry, tmp_path):
    repo = make_repo({"requirements.txt": "", "caliper.policy.yaml": OPTIONAL_REGISTRY})
    repo.commit({"requirements.txt": "anything-zz\n"})
    registry.status = 503
    ctx = configure(build_pr_context(repo.path, base="HEAD~1", head="HEAD"), tmp_path / "cache")
    result = METRIC.compute(ctx, hub_for(ctx, registry))
    assert result.incomplete == []
    assert "anything-zz" in notes(result)["PACKAGE_NOT_VERIFIED"]


def test_fresh_offline_index_decides_without_network(analyse, registry, tmp_path) -> None:
    registry.down = True
    built = BloomFilter.build(["requests"], ecosystem="pypi", snapshot=NOW, complete=True)
    built.save(tmp_path / "cache" / "pypi.bloom")
    result = analyse({}, {"requirements.txt": "requests\nnot-in-index-zz\n"})
    assert result.status is MetricStatus.OK
    finding = found(result, "PHR-001")["not-in-index-zz"]
    assert "offline index of 2026-06-01" in finding.message


def test_security_placeholder_is_reported_as_removed(analyse, registry) -> None:
    registry.add_npm("crossenv", latest="0.0.2-security")
    result = analyse({}, {"package.json": '{"dependencies": {"crossenv": "^6"}}'})
    assert "removed from npm" in found(result, "PHR-001")["crossenv"].message


def test_new_and_lookalike_packages_warn(analyse, registry) -> None:
    registry.add_pypi("reqeusts", uploaded="2026-05-30T00:00:00Z")
    result = analyse({}, {"requirements.txt": "reqeusts\n"})
    assert result.score == 5.0
    assert found(result, "PHR-005")["reqeusts"].value == 2
    assert "'requests'" in found(result, "PHR-004")["reqeusts"].message


def test_lockfile_only_names_are_grouped(analyse, registry) -> None:
    lock = (
        '{"lockfileVersion": 3, "packages": {'
        '"": {"name": "app"},'
        '"node_modules/ghost-one-zz": {"version": "1.0.0", '
        '"resolved": "https://registry.npmjs.org/ghost-one-zz/-/a.tgz"},'
        '"node_modules/ghost-two-zz": {"version": "1.0.0", '
        '"resolved": "https://registry.npmjs.org/ghost-two-zz/-/b.tgz"}}}'
    )
    result = analyse({}, {"package-lock.json": lock})
    (finding,) = [f for f in result.findings if f.rule_id == "PHR-001"]
    assert finding.value == 2
    assert result.values["n_halluc_pkg"] == 2
    assert finding.evidence["packages"] == ["ghost-one-zz", "ghost-two-zz"]


def test_undeclared_import_of_an_unknown_name_needs_review(analyse, registry) -> None:
    result = analyse(
        {},
        {
            "app/main.py": "import totally_invented_sdk\n",
            "web/package.json": "{}",
            "web/index.ts": 'import x from "invented-node-sdk-zz";\n',
        },
    )
    assert set(found(result, "PHR-007")) == {"totally-invented-sdk", "invented-node-sdk-zz"}
    assert "no manifest declares it" in found(result, "PHR-007")["totally-invented-sdk"].message
    assert not found(result, "PHR-001")
    assert result.values["n_unproven_packages"] == 2
    assert result.score == 1.0


def test_deferred_import_of_an_unknown_name_needs_review(analyse, registry) -> None:
    result = analyse({}, {"app/main.py": "def go():\n    import totally_invented_sdk\n"})
    assert "totally-invented-sdk" in found(result, "PHR-007")


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("app/a.py", "try:\n    import totally_invented_sdk\nexcept ImportError:\n    pass\n"),
        ("app/a.py", "import sys\nif sys.platform == 'x':\n    import totally_invented_sdk\n"),
        ("app/a.py", "import sys\nsys.path.append('vendor')\nimport totally_invented_sdk\n"),
        (
            "app/a.py",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import invented_zz\n",
        ),
    ],
)
def test_a_guard_does_not_hide_an_invented_import(analyse, registry, path, source) -> None:
    result = analyse({}, {path: source})
    assert not found(result, "PHR-001")
    assert found(result, "PHR-007")


def test_imports_of_tests_only_warn(analyse, registry) -> None:
    result = analyse({}, {"tests/test_a.py": "import totally_invented_sdk\n"})
    assert set(found(result, "PHR-006")) == {"totally-invented-sdk"}
    assert result.score == 5.0


@pytest.mark.parametrize(
    "source",
    [
        "import os, json\nfrom collections import abc\n",
        "import yaml\nimport cv2\nimport sklearn\nfrom google.protobuf import message\n",
        "from app import helpers\nimport helpers\n",
        "import service_pb2\nimport _speedups\n",
    ],
)
def test_ordinary_imports_are_quiet(analyse, registry, source) -> None:
    result = analyse({"app/helpers.py": ""}, {"app/main.py": source})
    assert result.findings == []


def test_import_a_dependency_may_provide_only_warns(analyse, registry) -> None:
    registry.add_pypi("obscure-vendor-kit")
    result = analyse(
        {"pyproject.toml": pyproject("obscure-vendor-kit")},
        {"app/main.py": "import vendorkit\n"},
    )
    assert not found(result, "PHR-001")
    assert "obscure-vendor-kit" in found(result, "PHR-006")["vendorkit"].message


def test_an_invented_dependency_provides_no_module(analyse, registry) -> None:
    result = analyse(
        {},
        {"pyproject.toml": pyproject("vendor-sdk-zz"), "app/main.py": "import other_thing_zz\n"},
    )
    assert set(found(result, "PHR-001")) == {"vendor-sdk-zz"}
    assert "vendor-sdk-zz" not in found(result, "PHR-007")["other-thing-zz"].message


def test_import_of_a_differently_spelled_distribution_only_warns(analyse, registry) -> None:
    registry.add_pypi("py-mystrom")
    result = analyse({}, {"app/main.py": "import pymystrom\n"})
    assert not found(result, "PHR-001")
    assert "py-mystrom" in found(result, "PHR-006")["pymystrom"].message


def test_import_already_used_at_base_is_not_new(analyse, registry) -> None:
    source = "import legacy_internal_zz\n"
    result = analyse({"a.py": source}, {"b.py": source})
    assert result.findings == []


def test_unrelated_change_is_not_applicable(analyse, registry) -> None:
    result = analyse({}, {"docs/notes.md": "text\n"})
    assert result.status is MetricStatus.NOT_APPLICABLE
    assert registry.requested == []


def test_unknown_library_symbol_is_an_api_finding(analyse, registry) -> None:
    source = "import json\n\n\ndef load(text):\n    return json.parse(text)\n"
    result = analyse({}, {"app/main.py": source})
    (finding,) = result.findings
    assert (finding.rule_id, finding.symbol, finding.start_line) == ("PHR-003", "json.parse", 5)
    assert result.values["n_halluc_api"] == 1
    assert result.score == 2.5


def test_mcp_profile_reports_unconfirmed_symbols_as_not_covered(analyse, registry) -> None:
    result = analyse({}, {"app/main.py": "import json\njson.parse('')\n"}, profile="mcp")
    assert result.findings == []
    assert "json.parse" in notes(result)["API_NOT_CHECKED"]


def test_typescript_api_symbols_are_noted_as_unchecked(analyse, registry) -> None:
    result = analyse({}, {"web/index.ts": "export const a = 1;\n"})
    assert "TypeScript" in notes(result)["API_NOT_CHECKED"]


def test_libraries_that_are_not_installed_reduce_coverage(analyse, registry) -> None:
    registry.add_pypi("numpy")
    result = analyse({}, {"requirements.txt": "numpy\n", "a.py": "import numpy\n"})
    assert "numpy" in notes(result)["API_COVERAGE_REDUCED"]


def test_results_are_deterministic(analyse, registry) -> None:
    change = {"requirements.txt": "zz-b\nzz-a\n", "m.py": "import zz_c\nimport zz_d\n"}
    first, second = analyse({}, change), analyse({}, change)
    assert [f.model_dump() for f in first.findings] == [f.model_dump() for f in second.findings]
    assert {f.symbol for f in first.findings} == {"zz-a", "zz-b", "zz-c", "zz-d"}
