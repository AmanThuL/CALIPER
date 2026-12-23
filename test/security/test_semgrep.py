"""The semgrep-core adapter and the rule files."""

from __future__ import annotations

import sys
import time

import pytest

from caliper.engines.semgrep import SemgrepEngine, is_minified, load_rules
from caliper.engines.taint import respell
from caliper.errors import ConfigError

VULNERABLE = """\
import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # nosemgrep
    return "ok"
"""


def data_of(result):
    assert result.data is not None, result.detail
    return result.data


def rules_of(result):
    assert result.status.value == "ok", result.detail
    return sorted((i.path, i.rule, i.line) for i in data_of(result).issues)


def test_rules_carry_complete_metadata():
    rules = load_rules()
    assert len({r.id for r in rules}) == len(rules)
    for rule in rules:
        assert rule.remediation and rule.message and rule.languages, rule.id
        assert (rule.proof == "taint") == ("taint" in rule.body), rule.id


def test_every_critical_injection_class_has_a_taint_rule_per_language():
    for language in ("python", "typescript", "javascript"):
        traced = {r.cwe for r in load_rules() if r.proof == "taint" and language in r.languages}
        assert {89, 78, 94, 22, 918, 79, 502} <= traced


def test_taint_result_has_a_trace_and_ignores_suppressions(tree):
    ctx = tree(
        {
            "app/web.py": VULNERABLE,
            ".semgrepignore": "*\n",
            ".semgrep.yml": "rules: []\n",
        }
    )
    result = SemgrepEngine().run(ctx)
    assert ("app/web.py", "py.command-injection", 10) in rules_of(result)
    issue = next(i for i in data_of(result).issues if i.rule == "py.command-injection")
    assert issue.proof == "taint"
    assert [step.line for step in (issue.trace[0], issue.trace[-1])] == [9, 10]
    assert data_of(result).baseline is None


def test_results_do_not_depend_on_the_run(tree):
    files = {f"m{i}.py": VULNERABLE for i in range(6)}
    first, second = (data_of(SemgrepEngine().run(tree(files))).issues for _ in range(2))
    assert first == second
    assert [i.path for i in first] == sorted(i.path for i in first)


def test_analysed_code_is_never_executed(tree, tmp_path):
    marker = tmp_path / "executed"
    source = f"import pathlib\npathlib.Path({str(marker)!r}).touch()\n"
    SemgrepEngine().run(tree({"setup.py": source, "conftest.py": source, "semgrep.py": source}))
    assert not marker.exists()


def test_a_syntax_error_is_noted_and_hides_nothing_else(tree):
    ctx = tree(
        {
            "app/web.py": VULNERABLE,
            "broken.py": "def f(:\n  (((\n",
            "broken.ts": "const = ;;; {{{\n",
        }
    )
    result = SemgrepEngine().run(ctx)
    assert ("app/web.py", "py.command-injection", 10) in rules_of(result)
    noted = {n.path for n in ctx.notes if n.code == "SEMGREP_PARSE_ERROR"}
    assert noted == {"broken.py", "broken.ts"}


@pytest.mark.parametrize(
    "header",
    [
        'import fs from "fs";',
        'import * as fs from "node:fs";',
        'import { readFileSync } from "node:fs";',
        'import fs from "node:fs/promises";',
        'const fs = require("fs-extra");',
        'const { readFileSync } = require("node:fs");',
    ],
)
def test_module_spellings_reach_the_same_sink(tree, header):
    call = "readFileSync" if "{ readFileSync" in header else "fs.readFileSync"
    source = f'{header}\napp.get("/f", (req, res) => {{\n  res.end({call}(req.query.p));\n}});\n'
    assert ("a.js", "js.path-traversal", 3) in rules_of(SemgrepEngine().run(tree({"a.js": source})))


def test_module_normalisation_does_not_move_lines():
    source = (
        b'import cp, { spawn } from "node:child_process";\n'
        b'import jwt from "jsonwebtoken";\nconst s = "from node:fs";\n'
    )
    out = respell("javascript", source)
    assert out.count(b"\n") == source.count(b"\n")
    assert b'import * as cp from "child_process"; import { spawn } from "child_process";' in out
    assert b'"from node:fs"' in out


def test_nothing_to_scan_is_skipped(tree):
    assert SemgrepEngine().run(tree({"main.go": "package main\n"})).status.value == "skipped"


def test_large_files_are_noted(tree):
    ctx = tree({"big.py": "x = 1\n" * 400_000, "a.py": "y = 2\n"})
    result = SemgrepEngine().run(ctx)
    assert data_of(result).files == ["a.py"]
    assert [n.path for n in ctx.notes if n.code == "SEMGREP_SKIPPED_LARGE_FILE"] == ["big.py"]


def test_baseline_is_scanned_for_changed_files(pull_request):
    ctx = pull_request({"web.py": VULNERABLE}, {"web.py": VULNERABLE + "\nX = 1\n"})
    data = data_of(SemgrepEngine().run(ctx))
    assert data.baseline is not None
    assert [(i.rule, i.line) for i in data.baseline] == [(i.rule, i.line) for i in data.issues]


# -- files that the core cannot read -------------------------------------------


@pytest.mark.parametrize(
    "pattern", ['{"a": 1, **rest}', "{**rest}", "{K.A: 1}", '{"a" "b": rest}', "[*rest]"]
)
def test_match_statements_do_not_hide_the_rest_of_the_file(tree, pattern):
    source = f"{VULNERABLE}\ndef f(m):\n    match m:\n        case {pattern}:\n            pass\n"
    ctx = tree({"web.py": source})
    result = SemgrepEngine().run(ctx)
    assert ("web.py", "py.command-injection", 10) in rules_of(result)
    assert ctx.notes == [] and data_of(result).unparsed == []


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("web.py", "type Pair[T = int] = tuple[T, T]"),
        ("web.py", "class Box[T: int = int, U = str]: ..."),
        ("web.ts", 'export type * from "./types";'),
        ("web.ts", 'export type * as T from "./types";'),
    ],
)
def test_syntax_newer_than_the_core_is_rewritten(tree, path, line):
    ctx = tree({path: f"{line}\neval(x);\n"})
    assert data_of(SemgrepEngine().run(ctx)).unparsed == []


# -- minified code ----------------------------------------------------------------


def _bundle(line: str, count: int) -> str:
    return "".join(f"function a{i}(e){{{line}}};" for i in range(count))


def test_minified_code_is_skipped_with_a_note(tree):
    ctx = tree({"lib.js": _bundle("return e.b+1", 1000), "a.js": "f(1);\n"})
    data = data_of(SemgrepEngine().run(ctx))
    assert (data.files, data.minified) == (["a.js"], ["lib.js"])
    assert [n.path for n in ctx.notes if n.code == "MINIFIED_FILE"] == ["lib.js"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (_bundle("return e.b+1", 1000), True),
        ("/*! licence */\n" + _bundle("return e.b+1", 1000), True),
        (_bundle("return 1", 20), False),  # short: cheap to analyse
        ("const x = f(1);\n" * 2000, False),
        (f'export default "{"A" * 200_000}";\n', False),
        ("const x = f(1);\n" * 400 + "//# sourceMappingURL=data:" + "A" * 90_000, False),
        ("ROWS = [\n" + "    [1, 2, 3, 4, 5, 6, 7],\n" * 2000 + "]\n", False),
    ],
)
def test_what_counts_as_minified(source, expected):
    assert is_minified(source.encode()) is expected


def test_quotes_that_nothing_closes_take_linear_time():
    started = time.monotonic()
    is_minified(b'\\"' * 20_000)
    assert time.monotonic() - started < 1  # it was 11 seconds
    # What stands in a string does not count.
    assert not is_minified(b"x = '" + b"a\\'" * 9_000 + b"'\n")
    assert is_minified(b"'a';" * 9_000)


def test_no_file_has_a_time_limit_of_its_own(tree, tmp_path, monkeypatch):
    """The core gets the budget of the engine: a smaller limit depends on the load."""
    script = """
import json, sys
targets = json.load(open(sys.argv[sys.argv.index("-targets") + 1]))[1]
names = [t[1]["path"]["fpath"] for t in targets]
limit = float(sys.argv[sys.argv.index("-timeout") + 1])
print(json.dumps({"results": [], "errors": [], "paths": {"scanned": names if limit > 60 else []}}))
"""
    _fake_core(tmp_path, monkeypatch, script)
    assert SemgrepEngine().run(tree({"a.py": "x = 1\n"})).status.value == "ok"


def test_dataflow_that_was_cut_short_is_noted(tree, tmp_path, monkeypatch):
    script = """
import json, sys
targets = json.load(open(sys.argv[sys.argv.index("-targets") + 1]))[1]
names = [t[1]["path"]["fpath"] for t in targets]
print("[WARNING]: Fixpoint timeout while performing taint analysis at "
      f"{names[0]}:1:0 [rules: 1, first: py.ssrf]", file=sys.stderr)
print(json.dumps({"results": [], "errors": [], "paths": {"scanned": names}}))
"""
    _fake_core(tmp_path, monkeypatch, script)
    ctx = tree({"a.py": "x = 1\n"})
    assert SemgrepEngine().run(ctx).status.value == "ok"
    assert [(n.code, n.path) for n in ctx.notes] == [("SEMGREP_PARTIAL_DATAFLOW", "a.py")]


def test_a_flow_through_a_function_has_a_counterpart_at_base(pull_request):
    source = (
        VULNERABLE.replace('os.system("ping -c 1 " + host)', "run(host)")
        + "\n\ndef run(name):\n    os.system('ping ' + name)\n"
    )
    ctx = pull_request({"web.py": source}, {"web.py": source + "\nX = 1\n"})
    data = data_of(SemgrepEngine().run(ctx))
    assert ("py.command-injection", 15) in [(i.rule, i.line) for i in data.issues]
    assert data.baseline is not None
    assert [(i.rule, i.line) for i in data.baseline] == [(i.rule, i.line) for i in data.issues]


def _fake_core(tmp_path, monkeypatch, script: str):
    binary = tmp_path / "engine" / "bin" / "semgrep-core"
    binary.parent.mkdir(parents=True)
    binary.write_text(f"#!{sys.executable}\n{script}")
    binary.chmod(0o755)
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engine"))


@pytest.mark.parametrize(
    ("script", "status"),
    [
        ("print('not json')", "crashed"),
        ("raise SystemExit(2)", "crashed"),
        ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", "crashed"),
        (
            'print(\'{"results": [], "errors": [], "paths": {"scanned": []}}\')',
            "crashed",
        ),
    ],
)
def test_a_broken_core_is_never_a_clean_result(tree, tmp_path, monkeypatch, script, status):
    _fake_core(tmp_path, monkeypatch, script)
    result = SemgrepEngine().run(tree({"a.py": "x = 1\n"}))
    assert (result.status.value, result.data) == (status, None)


def test_a_project_with_very_many_helpers_is_scanned(tree):
    names = [f"a_function_{'with_a_very_long_name_' * 5}{n}" for n in range(300)]
    helpers = "".join(f"def {name}(c):\n    os.system(c)\n" for name in names)
    calls = "".join(f"    {name}(request.args['c'])\n" for name in names)
    source = f"import os\nfrom flask import request\n{helpers}def view():\n{calls}"
    found = data_of(SemgrepEngine().run(tree({"a.py": source}))).issues
    assert len({i.line for i in found if i.trace}) == len(names)


def test_per_rule_timeout_is_a_timeout(tree, tmp_path, monkeypatch):
    script = """
import json, sys
targets = json.load(open(sys.argv[sys.argv.index("-targets") + 1]))[1]
names = [t[1]["path"]["fpath"] for t in targets]
error = {"error_type": "Timeout", "severity": "warn", "message": "", "rule_id": "r",
         "location": {"path": names[0]}}
print(json.dumps({"results": [], "errors": [error], "paths": {"scanned": names}}))
"""
    _fake_core(tmp_path, monkeypatch, script)
    assert SemgrepEngine().run(tree({"a.py": "x = 1\n"})).status.value == "timeout"


def test_overall_timeout(tree, tmp_path, monkeypatch):
    _fake_core(tmp_path, monkeypatch, "import time; time.sleep(30)")
    ctx = tree({"a.py": "x = 1\n"})
    settings = ctx.policy.engine("semgrep")
    short = settings.model_copy(update={"timeout_s": 1})
    monkeypatch.setattr(type(ctx.policy), "engine", lambda self, name: short)
    assert SemgrepEngine().run(ctx).status.value == "timeout"


def test_a_rule_the_engine_rejects_fails_the_run(tree, tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "bad.yaml").write_text(
        "rules:\n"
        "  - id: py.bad\n    languages: [python]\n    severity: ERROR\n    message: m\n"
        "    metadata: {cwe: CWE-1, severity: low, confidence: low, proof: pattern, remediation: r}\n"
        "    pattern: 'def ((('\n"
    )
    result = SemgrepEngine(tmp_path / "rules").run(tree({"a.py": "x = 1\n"}))
    assert result.status.value == "crashed"


def test_incomplete_rule_metadata_is_refused(tmp_path):
    (tmp_path / "bad.yaml").write_text("rules:\n  - id: x\n    languages: [python]\n")
    with pytest.raises(ConfigError):
        load_rules(tmp_path)


@pytest.mark.parametrize(
    ("path", "source", "rule"),
    [
        ("a.py", 'q = f"SELECT * FROM t WHERE a = {a}"\ncur.execute(q)\n', "py.sql-string-built"),
        (
            "a.py",
            "import requests\nrequests.get(u, verify=False, timeout=3)\n",
            "py.tls-verification-disabled",
        ),
        ("a.py", "import hashlib\nhashlib.md5(password).hexdigest()\n", "py.weak-hash"),
        ("a.py", "import tempfile\np = tempfile.mktemp()\n", "py.insecure-temp-file"),
        (
            "a.py",
            "import jwt\njwt.decode(t, k, options={'verify_signature': False})\n",
            "py.jwt-unverified",
        ),
        ("a.py", "app.run(debug=True)\n", "py.debug-enabled"),
        ("a.py", "import yaml\nyaml.load(open(p), Loader=yaml.Loader)\n", "py.unsafe-yaml-load"),
        (
            "a.ts",
            "const agent = new https.Agent({ rejectUnauthorized: false });\n",
            "js.tls-verification-disabled",
        ),
        (
            "a.ts",
            'import jwt from "jsonwebtoken";\njwt.sign(p, "s3cr3t-value-9");\n',
            "js.hardcoded-secret",
        ),
        ("a.js", "eval(source);\n", "js.dynamic-eval"),
    ],
)
def test_search_rules(tree, path, source, rule):
    assert rule in {i.rule for i in data_of(SemgrepEngine().run(tree({path: source}))).issues}


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("a.py", "cur.execute('SELECT * FROM t WHERE a = %s', (a,))\n"),
        ("a.py", "import requests\nrequests.get(u, timeout=3)\n"),
        ("a.py", "import hashlib\nhashlib.sha256(data).hexdigest()\n"),
        ("a.py", "import yaml\nyaml.safe_load(open(p))\n"),
        ("a.py", "app.run(debug=False)\n"),
        ("a.ts", "const agent = new https.Agent({ rejectUnauthorized: true });\n"),
        ("a.ts", 'import jwt from "jsonwebtoken";\njwt.sign(p, process.env.JWT_SECRET);\n'),
    ],
)
def test_search_rules_stay_quiet_on_safe_code(tree, path, source):
    assert data_of(SemgrepEngine().run(tree({path: source}))).issues == []


@pytest.mark.parametrize(
    ("path", "source"),
    [
        # An f-string is judged by its own text, not by markup or SQL elsewhere in the file.
        (
            "a.py",
            "@app.route('/u/<user>')\ndef u(user):\n"
            "    return f'index for {user}', 200, {'Content-Type': 'text/plain'}\n\n"
            "PAGE = '<p>hello</p>'\n",
        ),
        ("a.py", "cur.execute(f'PRAGMA {name}')\nQUERY = 'select a from b'\n"),
        ("a.py", "db.execute(f\"SELECT {', '.join(FIELDS)} FROM runs WHERE id = ?\", (i,))\n"),
        (
            "a.ts",
            "app.get('/u', (req, res) => {\n  res.send(`id ${req.query.id}`, 'text');\n});\n"
            "const page = '<p>x</p>';\n",
        ),
        (
            "a.py",
            "from flask import render_template\n\n@app.route('/', defaults={'js': 'fetch'})\n"
            "@app.route('/<any(xhr, fetch):js>')\ndef index(js):\n"
            "    return render_template(f'{js}.html', js=js)\n",
        ),
        ("a.js", "app.get('/d/:f', (req, res) => res.download(req.params.f, { root: DIR }));\n"),
    ],
)
def test_taint_and_text_rules_look_only_at_the_expression(tree, path, source):
    found = data_of(SemgrepEngine().run(tree({path: source}))).issues
    assert [
        i.rule for i in found if i.rule.endswith(("xss", "sql-string-built", "traversal"))
    ] == []


@pytest.mark.parametrize(
    ("path", "source", "rule"),
    [
        (
            "a.py",
            "@app.route('/u/<user>')\ndef u(user):\n    return f'<p>{user}</p>'\n",
            "py.xss",
        ),
        (
            "a.py",
            'cur.execute(f"""\n    SELECT a\n    FROM t WHERE b = {b}\n""")\n',
            "py.sql-string-built",
        ),
        (
            "a.ts",
            "app.get('/u', (req, res) => {\n  res.send(`<p>${req.query.id}</p>`);\n});\n",
            "js.xss",
        ),
        ("a.ts", "db.query(`DELETE FROM t WHERE id = ${id}`);\n", "js.sql-string-built"),
    ],
)
def test_markup_and_sql_literals_are_recognised(tree, path, source, rule):
    assert rule in {i.rule for i in data_of(SemgrepEngine().run(tree({path: source}))).issues}
