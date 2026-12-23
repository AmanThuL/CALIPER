"""SVD: rule mapping, pull request attribution, merging and status."""

from __future__ import annotations

import json

import pytest

from caliper.core import scoring
from caliper.core.metrics.svd import METRIC, TOP25
from caliper.core.verdict import PARSE_ERROR
from caliper.engines.base import EngineResult, EngineStatus
from caliper.engines.codeql import CodeqlEngine
from caliper.engines.secrets import SecretsEngine
from caliper.engines.semgrep import SemgrepEngine
from caliper.engines.staging import LintReport
from caliper.schema.v1_1 import Criticality, MetricStatus

HEADER = """\
import os
from flask import Flask, request

app = Flask(__name__)
ALLOWED = {"a", "b"}
"""
OLD = """

@app.route("/old")
def old():
    os.system("x " + request.args.get("q"))
"""
GUARDED = """

@app.route("/guarded")
def guarded():
    value = request.args.get("v")
    if value not in ALLOWED:
        return "no", 400
    os.system(value)
    return "ok"
"""
UNGUARDED = GUARDED.replace('    if value not in ALLOWED:\n        return "no", 400\n', "")
NEW = """

@app.route("/new")
def new():
    os.system("y " + request.args.get("n"))
"""


def found(result):
    return [(f.rule_id, f.path, f.symbol) for f in result.findings]


def test_full_repository_counts_and_score(tree, svd, fake):
    ctx = tree(
        {
            "web.py": HEADER + OLD,
            "weak.py": "import hashlib\nhashlib.md5(password)\n",
            "settings.py": f'API_PASSWORD = "{fake.random(20, seed=3)}"\n',
        }
    )
    result = svd(ctx)
    assert result.status is MetricStatus.OK
    assert sorted((f.rule_id, f.path, f.symbol) for f in result.findings) == [
        ("SVD-001", "web.py", "old"),
        ("SVD-002", "settings.py", None),
        ("SVD-003", "weak.py", None),
    ]
    values = result.values
    assert (values["critical"], values["high"], values["medium"]) == (1, 1, 1)
    assert values["w_vuln"] == pytest.approx(3.0 + 1.5 + 0.4)
    assert result.score == scoring.score_svd(1, 1, 1, values["kloc"])


def test_finding_evidence_names_source_and_sink(tree, svd):
    (finding,) = svd(tree({"web.py": HEADER + OLD})).findings
    assert finding.evidence["cwe"] == "CWE-78" and 78 in TOP25
    assert finding.evidence["source"]["line"] == finding.evidence["sink"]["line"] == 10
    assert finding.evidence["proof"] == "taint"


def test_clean_code_scores_five(tree, svd):
    result = svd(tree({"a.py": "def add(a, b):\n    return a + b\n"}))
    assert (result.status, result.findings, result.score) == (MetricStatus.OK, [], 5.0)


def test_no_analysable_source_is_not_applicable(tree, svd):
    result = svd(tree({"main.go": "package main\n"}))
    assert (result.status, result.score) == (MetricStatus.NOT_APPLICABLE, None)


# -- pull requests -----------------------------------------------------------


def test_only_the_introduced_flow_is_reported(pull_request, svd):
    ctx = pull_request({"web.py": HEADER + OLD}, {"web.py": HEADER + OLD + NEW})
    result = svd(ctx)
    assert found(result) == [("SVD-001", "web.py", "new")]
    assert result.values["preexisting"] == 1


def test_an_unrelated_edit_reports_nothing(pull_request, svd):
    ctx = pull_request({"web.py": HEADER + OLD}, {"web.py": HEADER + OLD + "\nX = 1\n"})
    assert svd(ctx).findings == []


def test_editing_a_line_of_an_old_flow_does_not_make_it_new(pull_request, svd):
    edited = OLD.replace(
        'os.system("x " + request.args.get("q"))', 'os.system("x "  +  request.args.get("q"))'
    )
    assert svd(pull_request({"web.py": HEADER + OLD}, {"web.py": HEADER + edited})).findings == []


def test_removing_a_guard_is_introducing_the_flow(pull_request, svd):
    ctx = pull_request({"web.py": HEADER + GUARDED}, {"web.py": HEADER + UNGUARDED})
    assert found(svd(ctx)) == [("SVD-001", "web.py", "guarded")]


def test_moved_code_is_not_new(pull_request, svd):
    ctx = pull_request(
        {"web.py": HEADER + OLD},
        {"web.py": HEADER, "routes/admin.py": HEADER + OLD},
    )
    assert svd(ctx).findings == []


def test_renamed_file_is_not_new(pull_request, svd):
    ctx = pull_request({"web.py": HEADER + OLD}, {"web.py": None, "server.py": HEADER + OLD})
    assert svd(ctx).findings == []


def test_a_different_flaw_in_the_same_function_is_new(pull_request, svd):
    """Fixing one injection does not pay for another one next to it."""
    fixed = """

@app.route("/old")
def old():
    subprocess.run(["x", request.args.get("q")])
    os.popen("mail " + request.form["address"])
"""
    ctx = pull_request({"web.py": HEADER + OLD}, {"web.py": HEADER + fixed})
    assert found(svd(ctx)) == [("SVD-001", "web.py", "old")]


@pytest.mark.parametrize("kept", [True, False])
def test_a_flaw_in_a_test_does_not_excuse_one_in_production(pull_request, svd, kept):
    after = HEADER + (OLD if kept else "")
    ctx = pull_request(
        {"tests/test_web.py": HEADER + OLD},
        {"tests/test_web.py": after + "\nX = 1\n", "web.py": HEADER + OLD},
    )
    assert ("SVD-001", "web.py", "old") in found(svd(ctx))


def test_a_weakened_guard_is_new(pull_request, svd):
    """The flow was reported for review before; now nothing stands in its way."""
    weak = GUARDED.replace("value not in ALLOWED", '"evil" in value')
    ctx = pull_request({"web.py": HEADER + weak}, {"web.py": HEADER + UNGUARDED})
    assert found(svd(ctx)) == [("SVD-001", "web.py", "guarded")]


@pytest.mark.parametrize("returns", ["'ls'", "'x' if name else 'y'"])
def test_a_local_function_that_starts_to_return_request_data_is_a_change(
    pull_request, svd, returns
):
    """The changed line is on the path of the value, though not where it ends."""
    helper = "\n\ndef command(name):\n    return {}\n"
    handler = '\n\n@app.route("/run")\ndef run():\n    os.system(command(request.args["name"]))\n'
    ctx = pull_request(
        {"web.py": HEADER + helper.format(returns) + handler},
        {"web.py": HEADER + helper.format("'ls ' + name") + handler},
    )
    assert found(svd(ctx)) == [("SVD-002", "web.py", "run")]


def test_an_open_redirect_is_only_a_warning(tree, svd):
    source = HEADER + '\n@app.route("/go")\ndef go():\n    return redirect(request.args["to"])\n'
    source = source.replace("import Flask", "import redirect, Flask")
    result = svd(tree({"web.py": source}))
    assert [(f.rule_id, f.value) for f in result.findings] == [("SVD-003", "CWE-601")]


# -- files that were not analysed --------------------------------------------

# Valid TypeScript that the core and the tree-sitter grammar cannot read.
UNREADABLE = "export type Box<in out T> = { value: T };\n"


def test_an_unreadable_new_file_makes_the_metric_incomplete(pull_request, svd):
    ctx = pull_request(
        {"web.py": HEADER}, {"web.py": HEADER + OLD, "box.ts": UNREADABLE + "eval(x);\n"}
    )
    result = svd(ctx)
    assert (result.status, result.score) == (MetricStatus.INCOMPLETE, None)
    (cause,) = result.incomplete
    assert (cause.engine, cause.code) == ("semgrep", PARSE_ERROR)
    assert cause.criticality is Criticality.SECURITY and "box.ts" in cause.detail
    assert ("SVD-001", "web.py", "old") in found(result)


@pytest.mark.parametrize(
    ("after", "criticality"),
    [
        ("eval(x);\n", Criticality.ADVISORY),  # only a deletion
        ("eval(x);\nf();\neval(y);\n", Criticality.SECURITY),
    ],
)
def test_a_file_that_was_unreadable_before(pull_request, svd, after, criticality):
    before = UNREADABLE + "eval(x);\nf();\n"
    result = svd(pull_request({"box.ts": before}, {"box.ts": UNREADABLE + after}))
    assert [c.criticality for c in result.incomplete] == [criticality]
    assert (result.status is MetricStatus.OK) == (criticality is Criticality.ADVISORY)


def test_an_unreadable_file_is_advisory_in_a_full_scan(tree, svd):
    result = svd(tree({"box.ts": UNREADABLE + "eval(x);\n"}))
    assert result.status is MetricStatus.OK
    assert [c.criticality for c in result.incomplete] == [Criticality.ADVISORY]


def test_a_change_with_minified_code_asks_for_review(pull_request, svd):
    bundle = "".join(f"function a{i}(e){{return e.b+1}};" for i in range(1000))
    ctx = pull_request({"a.js": "f(1);\n"}, {"a.js": "f(2);\n", "static/lib.js": bundle})
    result = svd(ctx)
    assert result.status is MetricStatus.OK
    assert [(f.rule_id, f.path) for f in result.findings] == [("CFG-002", "static/lib.js")]


@pytest.mark.parametrize("edit", ["", "\nX = 1\n"])
@pytest.mark.parametrize("path", ["tests/web.py", "vendor/web.py", "x_pb2.py", "docs/web.txt"])
def test_a_flaw_that_moves_to_where_it_counts_is_new(pull_request, svd, path, edit):
    """A rename adds no line, but nobody has ever been shown the flaw."""
    source = HEADER + OLD
    ctx = pull_request({path: source}, {path: None, "web.py": source + edit})
    assert found(svd(ctx)) == [("SVD-001", "web.py", "old")]


def test_a_second_copy_of_an_old_flaw_is_new(pull_request, svd):
    copy = OLD.replace('"/old"', '"/copy"').replace("def old", "def copy")
    ctx = pull_request({"web.py": HEADER + OLD}, {"web.py": HEADER + OLD + copy})
    assert found(svd(ctx)) == [("SVD-001", "web.py", "copy")]


def test_an_old_secret_is_not_reported_again(pull_request, svd, fake):
    old = fake.checksummed("ghp", 1)
    ctx = pull_request({"deploy.sh": f"TOKEN={old}\n"}, {"deploy.sh": f"TOKEN={old}\nset -e\n"})
    assert svd(ctx).findings == []


def test_a_changed_secret_value_is_new(pull_request, svd, fake):
    old, new = fake.checksummed("ghp", 1), fake.checksummed("ghp", 2)
    ctx = pull_request({"deploy.sh": f"TOKEN={old}\n"}, {"deploy.sh": f"TOKEN={new}\n"})
    result = svd(ctx)
    assert [(f.rule_id, f.path) for f in result.findings] == [("SVD-005", "deploy.sh")]


def test_secret_values_never_reach_the_output(pull_request, svd, fake):
    token = fake.checksummed("ghp", 5)
    password = fake.random(28, seed=9)
    source = f'TOKEN = "{token}"\nDB_PASSWORD = "{password}"\n'
    result = svd(pull_request({}, {"settings.py": source}))
    assert sorted(f.rule_id for f in result.findings) == ["SVD-002", "SVD-005"]
    dumped = json.dumps(result.model_dump(mode="json"))
    assert token not in dumped and password not in dumped


# -- test code, merging, stability -------------------------------------------


def test_test_code_is_capped_below_block(tree, svd, fake):
    ctx = tree(
        {
            "tests/test_web.py": HEADER + OLD,
            "tests/fixtures/key.pem": fake.pem(),
            "tests/test_db.py": f'DB_PASSWORD = "{fake.random(20, seed=4)}"\n',
        }
    )
    result = svd(ctx)
    assert sorted((f.path, f.rule_id) for f in result.findings) == [
        ("tests/fixtures/key.pem", "SVD-002"),
        ("tests/test_db.py", "SVD-003"),
        ("tests/test_web.py", "SVD-002"),
    ]


def test_a_live_token_in_test_code_still_blocks(tree, svd, fake):
    ctx = tree({"tests/test_api.py": f'TOKEN = "{fake.checksummed("ghp")}"\n'})
    assert [f.rule_id for f in svd(ctx).findings] == ["SVD-005"]


def test_two_engines_on_one_line_give_one_finding(tree, svd, fake):
    ctx = tree({"a.py": f'JWT_SECRET = "{fake.checksummed("ghp")}"\n'})
    (finding,) = svd(ctx).findings
    assert finding.rule_id == "SVD-005"
    assert finding.evidence["engines"] == ["secrets", "semgrep"]


def test_fingerprint_survives_line_shifts_and_engine_sets(tree, svd):
    first = svd(tree({"web.py": HEADER + OLD})).findings
    second = svd(
        tree({"web.py": "# moved\n\n" + HEADER + OLD}),
        SemgrepEngine(),
        SecretsEngine(),
        CodeqlEngine(),
    )
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second.findings]


def test_repeated_runs_are_identical(tree, svd, fake):
    files = {"web.py": HEADER + OLD + NEW, "k.pem": fake.pem()}
    first, second = (svd(tree(files)).model_dump_json() for _ in range(2))
    assert first == second


# -- files that the security rules cannot read --------------------------------


class _Biome:
    """Reads every file."""

    name = "biome"

    def run(self, ctx):
        return EngineResult(self.name, data=LintReport())


_JSX = """\
export interface Attributes {
  innerHTML?: string
  in?: string
}
export const x: number = 1
"""


@pytest.mark.parametrize(
    ("base", "head", "unread"),
    [
        ({}, _JSX, "line 3"),
        ({"a.ts": _JSX}, _JSX.replace("= 1", "= 2"), None),  # the gap is not part of the change
        ({"a.ts": _JSX}, _JSX.replace("in?: string", "in?: string | null"), "line 3"),
    ],
)
def test_valid_syntax_that_the_rules_cannot_read_does_not_fail(
    pull_request, svd, base, head, unread
):
    result = svd(pull_request(base, {"a.ts": head}), SemgrepEngine(), SecretsEngine(), _Biome())
    assert result.status is MetricStatus.OK
    assert [c.criticality for c in result.incomplete] == ([Criticality.ADVISORY] if unread else [])
    notes = [n.message for n in result.notes if n.code == "SEMGREP_UNREAD_LINES"]
    assert [n.endswith(unread or "") for n in notes] == ([True] if unread else [])


@pytest.mark.parametrize(
    ("path", "source"), [("a.py", "x = = 1\nimport os\nos.system(x)\n"), ("a.ts", _JSX)]
)
def test_a_file_that_no_other_parser_accepts_fails_closed(pull_request, svd, path, source):
    result = svd(pull_request({}, {path: source}))
    assert result.status is MetricStatus.INCOMPLETE
    assert [c.criticality for c in result.incomplete] == [Criticality.SECURITY]


# -- engine status -----------------------------------------------------------


class _Failing:
    def __init__(self, name: str) -> None:
        self.name = name

    def run(self, ctx):
        return EngineResult(self.name, status=EngineStatus.MISSING, detail="gone")


@pytest.mark.parametrize("broken", ["semgrep", "secrets"])
def test_a_failed_required_engine_is_incomplete_and_keeps_other_findings(tree, svd, fake, broken):
    engines = {
        "semgrep": SemgrepEngine(),
        "secrets": SecretsEngine(),
        "codeql": CodeqlEngine(),
        broken: _Failing(broken),
    }
    ctx = tree({"web.py": HEADER + OLD, "k.pem": fake.pem()})
    result = svd(ctx, *engines.values())
    assert (result.status, result.score) == (MetricStatus.INCOMPLETE, None)
    assert result.findings
    assert [n.code for n in result.notes] == ["ENGINE_FAILED"]


def test_a_failed_optional_engine_is_only_noted(tree, svd):
    ctx = tree({"a.py": "x = 1\n"})
    result = svd(ctx, SemgrepEngine(), SecretsEngine(), _Failing("codeql"))
    assert (result.status, result.score) == (MetricStatus.OK, 5.0)
    assert [n.code for n in result.notes] == ["ENGINE_FAILED"]


def test_metric_declares_its_engines():
    assert METRIC.abbr == "SVD"
    assert set(METRIC.engines) == {"semgrep", "secrets", "codeql"}
