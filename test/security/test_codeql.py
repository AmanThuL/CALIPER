"""The optional CodeQL adapter. No real CodeQL is available here.

The SARIF documents have the shape CodeQL writes (rules in a tool extension,
``security-severity`` and ``precision`` properties, ``codeFlows``); the binary is a
script standing in for ``codeql``, so the real command line is not verified.
"""

from __future__ import annotations

import json
import sys

import pytest

from caliper.engines.codeql import SARIF_ENV, CodeqlEngine
from caliper.engines.secrets import Level, SecretsEngine
from caliper.engines.semgrep import SemgrepEngine

SOURCE = "def view(request):\n    q = request.GET['q']\n    run(q)\n"


def data_of(result):
    assert result.data is not None, result.detail
    return result.data


def _location(uri: str, line: int) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": line, "startColumn": 5},
        }
    }


def sarif(uri: str = "app.py", *, severity: str = "9.8", flow: bool = True, **run_extra) -> str:
    result = {
        "ruleId": "py/sql-injection",
        "message": {"text": "This SQL query depends on a user-provided value."},
        "locations": [_location(uri, 3)],
        "suppressions": [{"kind": "inSource"}],
    }
    if flow:
        steps = [{"location": _location(uri, n)} for n in (2, 3)]
        result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
    rule = {
        "id": "py/sql-injection",
        "shortDescription": {"text": "SQL query built from user-controlled sources"},
        "properties": {
            "security-severity": severity,
            "precision": "high",
            "tags": ["security", "external/cwe/cwe-089", "external/cwe/cwe-074"],
        },
    }
    quality = {"ruleId": "py/unused-import", "locations": [_location(uri, 1)]}
    run = {
        "tool": {"driver": {"name": "CodeQL"}, "extensions": [{"rules": [rule]}]},
        "results": [result, quality],
        **run_extra,
    }
    return json.dumps({"version": "2.1.0", "runs": [run]})


@pytest.fixture
def report(tmp_path, monkeypatch):
    def write(text: str):
        path = tmp_path / "codeql.sarif"
        path.write_text(text)
        monkeypatch.setenv(SARIF_ENV, str(path))
        return path

    return write


def test_security_results_are_mapped(tree, report):
    report(sarif())
    result = CodeqlEngine().run(tree({"app.py": SOURCE}))
    assert result.status.value == "ok", result.detail
    (issue,) = data_of(result).issues
    assert (issue.cwe, issue.level, issue.proof, issue.line) == (89, Level.CRITICAL, "taint", 3)
    assert [s.line for s in issue.trace] == [2, 3]
    assert data_of(result).baseline is None


@pytest.mark.parametrize(
    ("severity", "level"),
    [("9.0", Level.CRITICAL), ("7.5", Level.HIGH), ("4.0", Level.MEDIUM), ("2.0", Level.LOW)],
)
def test_security_severity(tree, report, severity, level):
    report(sarif(severity=severity, flow=False))
    (issue,) = data_of(CodeqlEngine().run(tree({"app.py": SOURCE}))).issues
    assert (issue.level, issue.proof) == (level, "pattern")


def test_results_in_excluded_files_are_dropped_and_counted(tree, report):
    report(sarif("vendor/app.py"))
    ctx = tree({"vendor/app.py": SOURCE, "app.py": SOURCE})
    assert data_of(CodeqlEngine().run(ctx)).issues == []
    assert [(n.code, n.path) for n in ctx.notes] == [("CODEQL_EXCLUDED_RESULT", "vendor/app.py")]


@pytest.mark.parametrize(
    ("cwe", "rule_id"),
    [("089", "SVD-001"), ("078", "SVD-001"), ("079", "SVD-002"), ("918", "SVD-002")],
)
def test_only_measured_classes_can_block(tree, svd, report, cwe, rule_id):
    text = sarif().replace("cwe-089", f"cwe-{cwe}").replace(', "external/cwe/cwe-074"', "")
    report(text)
    result = svd(tree({"app.py": SOURCE}), CodeqlEngine(), SemgrepEngine(), SecretsEngine())
    assert [f.rule_id for f in result.findings if "codeql" in f.evidence["engines"]] == [rule_id]


@pytest.mark.parametrize(
    "uri", ["../outside.py", "/etc/passwd", "https://x.invalid/a.py", "gone.py"]
)
def test_locations_outside_the_analysed_tree_are_noted_not_used(tree, report, uri):
    report(sarif(uri))
    ctx = tree({"app.py": SOURCE})
    assert data_of(CodeqlEngine().run(ctx)).issues == []
    assert [n.code for n in ctx.notes] == ["CODEQL_UNMAPPED_RESULT"]


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '{"version": "2.1.0", "runs": []}',
        '{"version": "1.0.0", "runs": [{}]}',
        sarif(invocations=[{"executionSuccessful": False}]),
        sarif(versionControlProvenance=[{"revisionId": "0" * 40}]),
    ],
)
def test_reports_that_cannot_be_trusted_fail(tree, report, text):
    report(text)
    result = CodeqlEngine().run(tree({"app.py": SOURCE}))
    assert (result.status.value, result.data) == ("crashed", None)


def test_a_missing_report_is_unavailable(tree, monkeypatch, tmp_path):
    monkeypatch.setenv(SARIF_ENV, str(tmp_path / "absent.sarif"))
    assert CodeqlEngine().run(tree({"app.py": SOURCE})).status.value == "unavailable"


def test_a_report_committed_by_the_author_is_refused(pull_request, monkeypatch):
    ctx = pull_request({"app.py": SOURCE}, {"app.py": SOURCE + "\n", "results.sarif": sarif()})
    monkeypatch.setenv(SARIF_ENV, str(ctx.repo / "results.sarif"))
    result = CodeqlEngine().run(ctx)
    assert result.status.value == "crashed"
    assert "tracked in the analysed repository" in result.detail


def test_not_configured_is_skipped(tree):
    assert CodeqlEngine().run(tree({"app.py": SOURCE})).status.value == "skipped"


def _require_codeql(ctx, monkeypatch):
    settings = ctx.policy.engine("codeql").model_copy(update={"required": True})
    original = type(ctx.policy).engine
    monkeypatch.setattr(
        type(ctx.policy),
        "engine",
        lambda self, name: settings if name == "codeql" else original(self, name),
    )


def test_required_but_absent_is_missing(tree, monkeypatch, tmp_path):
    ctx = tree({"app.py": SOURCE})
    _require_codeql(ctx, monkeypatch)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path))
    assert CodeqlEngine().run(ctx).status.value == "missing"


FAKE = """
import json, pathlib, sys
args = sys.argv[1:]
if args[0] == "version":
    print("2.99.0")
elif args[1] == "create":
    root = next(a.split("=", 1)[1] for a in args if a.startswith("--source-root="))
    pathlib.Path(args[2]).mkdir()
    (pathlib.Path(args[2]) / "names").write_text(sorted(p.name for p in pathlib.Path(root).iterdir())[0])
else:
    name = (pathlib.Path(args[2]) / "names").read_text()
    out = next(a.split("=", 1)[1] for a in args if a.startswith("--output="))
    pathlib.Path(out).write_text(TEMPLATE.replace("app.py", name))
"""


def test_required_binary_is_run_on_staged_copies(tree, monkeypatch, tmp_path):
    binary = tmp_path / "engine" / "bin" / "codeql"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\nTEMPLATE = {sarif()!r}\n{FAKE}")
    binary.chmod(0o755)
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engine"))
    ctx = tree({"pkg/app.py": SOURCE})
    _require_codeql(ctx, monkeypatch)
    result = CodeqlEngine().run(ctx)
    assert (result.status.value, result.version) == ("ok", "2.99.0"), result.detail
    assert [(i.path, i.line) for i in data_of(result).issues] == [("pkg/app.py", 3)]
