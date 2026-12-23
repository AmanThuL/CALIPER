"""How flows are judged: guards, SQL text, hosts, markup, sources and local functions.

Every group names the review finding it guards against. All cases are scanned together.
"""

from __future__ import annotations

import pytest

from caliper.core.metrics.svd import METRIC
from caliper.engines.codeql import SARIF_ENV
from caliper.engines.hub import EngineHub
from caliper.engines.secrets import SecretsEngine
from caliper.engines.semgrep import SemgrepEngine, load_rules
from caliper.engines.taint import respell, tree
from caliper.ingest.context import AnalysisContext
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import MetricStatus, Scope

FLASK = "import os\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n"
FASTAPI = "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n"
EXEC = 'const { exec } = require("child_process");\n'


def flask(body: str, *, before: str = "") -> str:
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    return f'{FLASK}{before}\n@app.route("/x")\ndef x():\n{lines}'


def express(body: str, *, before: str = "") -> str:
    lines = "".join(f"  {line}\n" for line in body.split("\n"))
    return f'{EXEC}{before}app.post("/x", async (req, res) => {{\n{lines}}});\n'


BLOCK, REVIEW, QUIET = "block", "review", "none"
CASES: dict[str, tuple[str, str, str]] = {}


def case(name: str, extension: str, expected: str, source: str) -> None:
    assert name not in CASES
    CASES[name] = (extension, expected, source)


# -- R2-05: a check only counts if the program obeys it ------------------------

_SINK = "os.system('run ' + v)"
_VALUE = "v = request.args['v']"
_ALLOWED = "ALLOWED = {'a', 'b'}\n"
for number, (check, tier) in enumerate(
    [
        ("v in ALLOWED", BLOCK),
        ("if v in ALLOWED:\n    print(v)", BLOCK),
        ("if v not in ALLOWED:\n    print('odd')", BLOCK),
        ("if v not in ():\n    abort(400)", BLOCK),
        ("if not v:\n    abort(400)", BLOCK),
        ("if len(v) > 20:\n    abort(400)", BLOCK),
        ("v.startswith('www.')", BLOCK),
        ("if 'evil' in v:\n    abort(400)", REVIEW),
        ("if not v.startswith('x'):\n    abort(400)", REVIEW),
        ("if v not in ALLOWED:\n    abort(400)", QUIET),
        ("if v not in ALLOWED:\n    return 'no', 400", QUIET),
        ("if not v.isalnum():\n    raise ValueError(v)", QUIET),
        ("assert v in ALLOWED", QUIET),
        ("if v not in ALLOWED:\n    v = 'a'", QUIET),
    ]
):
    case(f"r05-py-{number}", "py", tier, flask(f"{_VALUE}\n{check}\n{_SINK}", before=_ALLOWED))

for number, (check, tier) in enumerate(
    [
        ("[].includes(v);", BLOCK),
        ("if (!OK.includes(v)) console.log(v);", BLOCK),
        ("if (v.includes('.png')) console.log(v);", BLOCK),
        ("if (!OK.includes(v)) return res.sendStatus(400);", QUIET),
        ("if (!/^[a-z]+$/.test(v)) { throw new Error(v); }", QUIET),
        ("if (!/[a-z]+/.test(v)) { throw new Error(v); }", REVIEW),
        ("if (!OK[v]) return res.sendStatus(400);", QUIET),
    ]
):
    source = express(
        f"const v = req.body.v;\n{check}\nexec('run ' + v);", before="const OK = ['a'];\n"
    )
    case(f"r05-js-{number}", "js", tier, source)

for number, (check, tier) in enumerate(
    [
        ("if not v.startswith('http'):\n    abort(400)", REVIEW),
        ("if not v.startswith('https://'):\n    abort(400)", REVIEW),
        ("if not v.startswith('https://api.example.com/'):\n    abort(400)", QUIET),
        ("if urlparse(v).hostname not in HOSTS:\n    abort(400)", QUIET),
    ]
):
    before = "import requests\nfrom urllib.parse import urlparse\nHOSTS = {'a.example'}\n"
    body = f"{_VALUE}\n{check}\nrequests.get(v, timeout=3)"
    case(f"r05-url-{number}", "py", tier, flask(body, before=before))

case(
    "r05-second-source-behind-a-guarded-one",
    "py",
    BLOCK,
    flask(
        "a = request.args['a']\nb = request.args['b']\nif a not in ALLOWED:\n    abort(400)\n"
        "os.system(f'run {a} {b}')",
        before=_ALLOWED,
    ),
)

# -- R2-02: ordinary code ------------------------------------------------------

_SAFE_PY = {
    "lookup": "c = COLUMNS.get(request.args.get('s'), 'id')\n"
    "db.execute(f'SELECT id FROM t ORDER BY {c}')",
    "engine": "workflow_engine.execute(request.get_json())",
    "pool": "worker_pool.execute(request.get_json()['job'])",
    "json-response": "return make_response(json.dumps({'a': request.args['a']}), 201)",
    "dict-response": "return make_response({'a': request.args['a']}, 201)",
    "host": "return requests.get(f'http://{HOST}:8080/i/{request.args[\"i\"]}', timeout=3).json()",
    "base": "return requests.get(f'{base}/users/{request.args[\"i\"]}', timeout=3).json()",
    "parents": "p = (ROOT / request.args['f']).resolve()\nif ROOT not in p.parents:\n    abort(404)\n"
    "return p.read_text()",
    "commonpath": "p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
    "if os.path.commonpath([BASE, p]) != BASE:\n    abort(404)\nopen(p)",
}
for name, body in _SAFE_PY.items():
    before = (
        "import json\nimport requests\nfrom pathlib import Path\nfrom flask import make_response\n"
        "ROOT = Path('/srv').resolve()\nBASE = '/srv'\nCOLUMNS = {'a': 't.a'}\n"
    )
    case(f"r02-{name}", "py", QUIET, flask(body, before=before))

_SAFE_JS = {
    "event-stream": "res.set('Content-Type', 'text/event-stream');\n"
    "res.write(`data: ${JSON.stringify(req.body)}\\n\\n`);",
    "plain": "res.type('text/plain').send('no ' + req.query.a);",
    "marks": "const m = req.body.ids.map(() => '?').join(',');\n"
    "await db.query(`SELECT a FROM t WHERE id IN (${m})`, req.body.ids);",
    "numbered": "const m = req.body.ids.map((_, i) => `$${i + 1}`).join(',');\n"
    "await db.query(`SELECT a FROM t WHERE id IN (${m})`, req.body.ids);",
    "numbers": "const m = req.body.ids.map(Number).join(',');\n"
    "await db.query(`SELECT a FROM t WHERE id IN (${m})`);",
    "lookup": "const c = new Map([['a', 't.a']]).get(req.body.c.trim());\n"
    "await db.query(`SELECT a FROM t ORDER BY ${c}`);",
    "manager": "await taskManager.execute(req.body);",
    "unary": "const o = +req.query.o || 0;\nawait db.query(`SELECT a FROM t OFFSET ${o}`);",
    "arithmetic": "const o = (req.query.p - 1) * 20;\nawait db.query(`SELECT a FROM t OFFSET ${o}`);",
    "service": "res.json(await fetch(`${userServiceUrl}/users/${req.params.id}`));",
    "relative": "const f = path.join(ROOT, req.query.f);\n"
    "if (path.relative(ROOT, f).startsWith('..')) return res.sendStatus(404);\nfs.readFileSync(f);",
}
for name, body in _SAFE_JS.items():
    before = 'const fs = require("fs");\nconst path = require("path");\n'
    case(f"r02-js-{name}", "js", QUIET, express(body, before=before))

case("r02-list-reply", "py", REVIEW, flask("return f\"<li>{request.args['a']}</li>\""))
case("r02-js-list-reply", "js", REVIEW, express("res.send(`<li>${req.query.a}</li>`);"))
case(
    "r02-list-elements-stay-tainted",
    "js",
    BLOCK,
    express(
        "const m = req.body.ids.map((i) => `'${i}'`).join(',');\n"
        "await db.query(`SELECT a FROM t WHERE id IN (${m})`);"
    ),
)

case("r02-lost-in-a-call", "js", QUIET, express("exec('nice ' + req.body.ids.indexOf('a'));"))
case("r02-whole-form", "py", BLOCK, flask("f = request.form.to_dict()\nos.system('run ' + f['a'])"))

FASTAPI = "import os\nfrom fastapi import FastAPI, Query\nfrom pydantic import BaseModel, Field\n"
for _name, _tier, _pattern in (
    ("closed", QUIET, 'pattern="^[a-z]+$"'),
    ("open", REVIEW, 'pattern="[a-z]+"'),
    ("length", BLOCK, "max_length=9"),
):
    case(
        f"r02-declared-query-{_name}",
        "py",
        _tier,
        f'{FASTAPI}@app.get("/x")\ndef x(v: str = Query(..., {_pattern})):\n    {_SINK}\n',
    )
    case(
        f"r02-declared-field-{_name}",
        "py",
        _tier,
        f"{FASTAPI}class M(BaseModel):\n    v: str = Field({_pattern})\n"
        '@app.post("/x")\ndef x(m: M):\n    os.system("run " + m.v)\n',
    )
case(
    "r02-field-validator",
    "py",
    REVIEW,
    f"{FASTAPI}class M(BaseModel):\n    v: str\n    @field_validator('v')\n"
    "    def check(cls, value):\n        return known(value)\n"
    '@app.post("/x")\ndef x(m: M):\n    os.system("run " + m.v)\n',
)
case("r02-shlex-join", "py", QUIET, flask("import shlex\nos.system(shlex.join(request.json['a']))"))
case("r02-type-int", "py", QUIET, flask("v = request.args.get('v', type=int)\nos.system(f'x {v}')"))
case("r02-type-str", "py", BLOCK, flask("v = request.args.get('v', type=str)\nos.system(f'x {v}')"))
for _name, _tier, _replace in (
    ("all", QUIET, "replace(/[^a-z]/g, '')"),
    ("first", BLOCK, "replace(/[^a-z]/, '')"),
    ("spaces", BLOCK, "replace(/\\s/g, '')"),
    ("filled", BLOCK, "replace(/[^a-z]/g, fill)"),
):
    case(f"r02-js-strip-{_name}", "js", _tier, express(f"exec('x ' + req.body.v.{_replace});"))
case(
    "r02-js-length",
    "js",
    QUIET,
    express(
        "const vs = [];\nvs.push(req.body.v);\n"
        "await db.query(`SELECT a FROM t WHERE b = $${vs.length}`, vs);"
    ),
)
for _name, _tier, _predicate in (
    ("closed", QUIET, "re.fullmatch('[a-z]+', s) is not None"),
    ("open", REVIEW, "'..' not in s"),
):
    case(
        f"r05-local-predicate-{_name}",
        "py",
        _tier,
        flask(
            f"{_VALUE}\nif not ok(v):\n    return 'bad', 400\n{_SINK}",
            before=f"import re\ndef ok(s):\n    return {_predicate}\n",
        ),
    )
case(
    "r05-parameter-form",
    "py",
    QUIET,
    f'{FLASK}@app.route("/<v>")\ndef x(v):\n    if not v.isdigit():\n        return "", 400\n    {_SINK}\n',
)
case(
    "r10-item-in-f-string",
    "py",
    BLOCK,
    flask("a = ' '.join(f'-f {n}' for n in request.json['a'])\nos.system('ls ' + a)"),
)

case(
    "r02-js-stored-upload",
    "js",
    QUIET,
    "const fs = require('fs');\nconst drop = (file) => { fs.unlink(file.path, () => {}); };\n"
    "app.post('/x', (req, res) => { drop(req.file); res.end(); });\n",
)
case(
    "r02-js-upload-name",
    "js",
    REVIEW,
    "const fs = require('fs');\nconst drop = (file) => { fs.unlink('/a/' + file.originalname, () => {}); };\n"
    "app.post('/x', (req, res) => { drop(req.file); res.end(); });\n",
)
case(
    "r12-js-mapped-escape",
    "js",
    QUIET,
    "function f(db, names) {\n  const cols = names.map(db.driver.escape).join(', ');\n"
    "  return db.query(`SELECT ${cols} FROM t WHERE a = 1`);\n}\n",
)

# -- R2-10: sources and sinks ----------------------------------------------------

case(
    "r10-asyncpg",
    "py",
    BLOCK,
    f'{FASTAPI}@app.get("/x")\nasync def x(q: str):\n    return await conn.fetchrow(f"SELECT a FROM t WHERE b = \'{{q}}\'")\n',
)
case(
    "r10-annotated-query",
    "py",
    BLOCK,
    f'{FASTAPI}from typing import Annotated\nfrom fastapi import Query\n@app.get("/x")\ndef x(q: Annotated[str, Query()]):\n    os.system(q)\n',
)
case(
    "r10-annotated-dependency",
    "py",
    QUIET,
    f'{FASTAPI}from typing import Annotated\nfrom fastapi import Depends\n@app.get("/x")\ndef x(q: Annotated[str, Depends(name)]):\n    os.system(q)\n',
)
case(
    "r10-upload-name",
    "py",
    REVIEW,
    f'{FASTAPI}from fastapi import UploadFile\n@app.post("/x")\nasync def x(file: UploadFile):\n    open(os.path.join("up", file.filename), "wb").write(await file.read())\n',
)
case(
    "r10-html-response-class",
    "py",
    REVIEW,
    f'{FASTAPI}from fastapi.responses import HTMLResponse\n@app.get("/x", response_class=HTMLResponse)\ndef x(q: str):\n    return f"<p>{{q}}</p>"\n',
)
case(
    "r10-model-of-this-file",
    "py",
    BLOCK,
    f'{FASTAPI}from pydantic import BaseModel\nclass Job(BaseModel):\n    name: str\n    size: int\n@app.post("/x")\ndef x(job: Job):\n    os.system("run " + job.name)\n',
)
case(
    "r10-number-field",
    "py",
    QUIET,
    f'{FASTAPI}from pydantic import BaseModel\nclass Job(BaseModel):\n    name: str\n    size: int\n@app.post("/x")\ndef x(job: Job):\n    os.system(f"run {{job.size}}")\n',
)
case(
    "r10-model-of-another-file",
    "py",
    REVIEW,
    f'{FASTAPI}from .models import Job\n@app.post("/x")\ndef x(job: Job):\n    os.system("run " + job.name)\n',
)
for route, parameter, tier in (
    ("/<int:a>/<path:b>", "b", BLOCK),
    ("/<int:a>/<path:b>", "a", QUIET),
    ("/<uuid:a>/<b>", "b", BLOCK),
    ("/<any(on, off):a>/<b>", "a", QUIET),
):
    source = f'{FLASK}@app.route("{route}")\ndef x(a, b):\n    os.system(f"run {{{parameter}}}")\n'
    case(f"r10-converter-{route}-{parameter}".replace("/", "_"), "py", tier, source)
case(
    "r10-drf-data",
    "py",
    BLOCK,
    "from django.db import connection\nfrom rest_framework.views import APIView\nclass V(APIView):\n"
    "    def post(self, request):\n        c = connection.cursor()\n"
    "        c.execute(\"SELECT a FROM t WHERE b = '\" + request.data['b'] + \"'\")\n",
)
case(
    "r10-lambda-event",
    "py",
    BLOCK,
    "import json, os\ndef handler(event, context):\n    os.system(json.loads(event['body'])['c'])\n",
)
case(
    "r10-other-event",
    "py",
    QUIET,
    "import os\ndef on_message(event):\n    os.system(event['command'])\n",
)
case(
    "r10-url-search-params",
    "ts",
    BLOCK,
    'import { exec } from "child_process";\nexport async function GET(req: Request) {\n'
    '  const { searchParams } = new URL(req.url);\n  exec("id " + searchParams.get("u"));\n}\n',
)
case(
    "r10-hono",
    "ts",
    BLOCK,
    'import { exec } from "child_process";\napp.get("/x", (c) => {\n  exec("id " + c.req.query("u"));\n});\n',
)
case(
    "r10-sqlite-get",
    "js",
    BLOCK,
    express("res.json(await db.get(`SELECT a FROM t WHERE id = ${req.params.id}`));"),
)
case(
    "r10-query-object",
    "js",
    BLOCK,
    express("await pool.query({ text: `SELECT a FROM t WHERE b = '${req.body.b}'` });"),
)

# -- R2-13: decorators that are not routes -----------------------------------------

for number, decorator in enumerate(
    ("@mock.patch('mod.fn')", "@patch('mod.fn')", "@mocker.patch('mod.fn')", "@responses.get('x')")
):
    source = f"import os\nfrom unittest import mock\n{decorator}\ndef check(fn, folder):\n    os.system(folder)\n"
    case(f"r13-{number}", "py", QUIET, source)
case("r13-control", "py", BLOCK, f"{FLASK}@app.patch('/x/<c>')\ndef x(c):\n    os.system(c)\n")

# -- R2-11: a function of the same file ----------------------------------------------

case(
    "r11-function",
    "py",
    REVIEW,
    flask("run(request.args['c'])", before="def run(c):\n    os.system(c)\n"),
)
case(
    "r11-keyword",
    "py",
    REVIEW,
    flask("run(1, cmd=request.args['c'])", before="def run(a, cmd='x'):\n    os.system(cmd)\n"),
)
case(
    "r11-other-argument",
    "py",
    QUIET,
    flask("run(request.args['c'], 'ls')", before="def run(label, cmd):\n    os.system(cmd)\n"),
)
case(
    "r11-checked-inside",
    "py",
    QUIET,
    flask(
        "run(request.args['c'])",
        before=f"{_ALLOWED}def run(c):\n    if c not in ALLOWED:\n        raise ValueError(c)\n    os.system(c)\n",
    ),
)
case(
    "r11-method",
    "py",
    REVIEW,
    "import os\nclass V:\n    def get(self, request):\n        self.run(request.GET['c'])\n"
    "    def run(self, c):\n        os.system(c)\n",
)
case(
    "r11-js",
    "js",
    REVIEW,
    express("run(req.body.c);", before="const run = (c) => { exec('id ' + c); };\n"),
)

_LOCAL = {
    # The value goes on into a second function.
    "two-levels": (
        "def run(c):\n    os.system(c)\ndef job(n):\n    run('job ' + n)\n",
        "job({})",
        REVIEW,
    ),
    "checked-between": (
        "def run(c):\n    os.system(c)\ndef job(n):\n    if n.isalnum():\n        run('job ' + n)\n",
        "job({})",
        QUIET,
    ),
    "recursive": (
        "def run(c, n=3):\n    if n:\n        run(c, n - 1)\n    os.system(c)\n",
        "run({})",
        REVIEW,
    ),
    # The value comes back.
    "returned": (
        "def cmd(n):\n    line = f'job {n}'\n    return line\n",
        "os.system(cmd({}))",
        REVIEW,
    ),
    "returned-other": ("def cmd(n, m):\n    return 'job ' + m\n", "os.system(cmd({}, 'a'))", QUIET),
    "returned-number": (
        "def size(n):\n    return len(n)\n",
        "os.system(f'job {{size({})}}')",
        QUIET,
    ),
    "returned-checked": (
        "def ok(n):\n    if n not in ('a', 'b'):\n        raise ValueError(n)\n    return n\n",
        "os.system('job ' + ok({}))",
        QUIET,
    ),
    "tuple-value": (
        "def both(n):\n    return 'ls', n\n",
        "a, b = both({})\n    os.system(b)",
        REVIEW,
    ),
    "tuple-other": (
        "def both(n):\n    return 'ls', n\n",
        "a, b = both({})\n    os.system(a)",
        QUIET,
    ),
    # One entry of an object.
    "entry": ("def run(o):\n    os.system(o['cmd'])\n", "run({{'cmd': {}}})", REVIEW),
    "other-entry": (
        "def run(o):\n    os.system(o['cmd'])\n",
        "run({{'cmd': 'ls', 'label': {}}})",
        QUIET,
    ),
    # Which class the method belongs to decides.
    "object": (
        "class Shell:\n    def go(self, c):\n        os.system(c)\nshell = Shell()\n",
        "shell.go({})",
        REVIEW,
    ),
    "unknown-object": (
        "class Shell:\n    def go(self, c):\n        os.system(c)\n",
        "queue.go({})",
        QUIET,
    ),
    # The second function fixes the host.
    "url": (
        "import requests\ndef get(u):\n    requests.get(u, timeout=1)\ndef item(n):\n    get(f'https://a.example/{n}')\n",
        "item({})",
        QUIET,
    ),
}
for name, (before, call, tier) in _LOCAL.items():
    body = call.format("request.args['c']")
    case(f"local-{name}", "py", tier, flask(body, before=before))
_READ = "def read(n):\n    return open('/srv/' + n).read()\n"
for name, route, tier in (
    # Flask and FastAPI match a parameter up to the next slash, unless it is declared as a path.
    ("segment", "<name>", QUIET),
    ("segment-string", "<string:name>", QUIET),
    ("path", "<path:name>", REVIEW),
):
    source = f"{FLASK}{_READ}@app.get('/f/{route}')\ndef f(name):\n    return read(name)\n"
    case(f"local-route-{name}", "py", tier, source)
for name, route, tier in (
    ("segment", "/f/{name}", QUIET),
    ("path", "/f/{name:path}", REVIEW),
    ("query", "/f", REVIEW),
):
    source = (
        f"from fastapi import FastAPI\napp = FastAPI()\n{_READ}@app.get('{route}')\n"
        "def f(name: str):\n    return read(name)\n"
    )
    case(f"local-fastapi-{name}", "py", tier, source)
case(
    "local-handler-named-like-a-function",
    "js",
    REVIEW,
    "const get = (k) => cache.query(k);\nconst run = (c) => { child_process.exec('id ' + c); };\n"
    "app.get('/x', (req, res) => { run(req.body.c); res.end(); });\n",
)

# -- R2-12: SQL that is put together from constants --------------------------------------

_CONSTANT = {
    "index": "conn.execute(f'SELECT {_FIELDS[0]} FROM runs WHERE a = ?', (a,))",
    "attribute": "conn.execute(f'SELECT a FROM {self.TABLE} WHERE a = ?', (a,))",
    "loop": "for t in ('runs', 'jobs'):\n    conn.execute(f'DELETE FROM {t} WHERE a = ?', (a,))",
    "clause": "where = ' WHERE a = ?' if a else ''\nconn.execute(f'SELECT a FROM t{where}', (a,))",
    "int": "conn.execute(f'SELECT a FROM t LIMIT {int(a)}')",
    "marks": "m = ','.join('?' for _ in a)\nconn.execute(f'SELECT a FROM t WHERE a IN ({m})', a)",
    "list": "m = ', '.join(['%s'] * len(a))\nconn.execute(f'SELECT a FROM t WHERE a IN ({m})', a)",
    "direction": "d = 'ASC' if a else 'DESC'\nconn.execute(f'SELECT a FROM t ORDER BY a {d}')",
    # A name cannot be bound: a warning, not a review.
    "table": "conn.execute(f'SELECT count(*) FROM {a}')",
}
for name, body in _CONSTANT.items():
    lines = "".join(f"        {line}\n" for line in body.split("\n"))
    source = (
        f"_FIELDS = ('a', 'b')\nclass Store:\n    TABLE = 't'\n    def f(self, conn, a):\n{lines}"
    )
    case(f"r12-{name}", "py", QUIET, source)
for name, body in {
    "value": "conn.execute(f\"SELECT a FROM t WHERE a = '{a}'\")",
    "mixed": "w = 'a = ' + a\nconn.execute(f'SELECT a FROM t WHERE {w}')",
}.items():
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    case(f"r12-{name}", "py", REVIEW, f"def f(conn, a):\n{lines}")
for name, body in {
    "fill": "db.query(`SELECT a FROM t WHERE a IN (${Array(a.length).fill('?').join(',')})`, a);",
    "number": "db.query(`SELECT a FROM t LIMIT ${Number(a)}`);",
    "map": "const o = ORDER[a] ?? 'a';\n  db.query(`SELECT a FROM t ORDER BY ${o}`);",
}.items():
    source = f"const ORDER = {{ a: 'a ASC' }};\nfunction f(db, a) {{\n  {body}\n}}\n"
    case(f"r12-js-{name}", "js", QUIET, source)

# -- R2-26 and R2-06: other spellings of the same program ------------------------------------

case(
    "r26-keyword-dictionary",
    "py",
    BLOCK,
    flask("subprocess.run(request.args['c'], **{'shell': True})", before="import subprocess\n"),
)
case(
    "r26-space-before-parenthesis",
    "py",
    BLOCK,
    'import os\nfrom .web import app\n@app.route ("/x/<c>")\ndef x(c):\n    os.system(c)\n',
)
case("r06-fullwidth", "py", BLOCK, flask("os.ｓｙｓｔｅｍ(request.args['c'])"))
case("r06-getattr", "py", BLOCK, flask("getattr(os, 'system')(request.args['c'])"))
case("r06-escape", "js", BLOCK, express(r"\u0065val(req.body.c);"))
case(
    "r06-computed-method",
    "js",
    BLOCK,
    'const cp = require("child_process");\napp.post("/x", (req) => cp["exec"](req.body.c));\n',
)
case(
    "r06-utf7",
    "py",
    BLOCK,
    "# coding: utf-7\n" + flask("os+AC4-system(request.args['c'])"),
)

# -- R7-01: a check proves what it was evaluated to prove --------------------------------------

_STOP = "    abort(400)"
_LOCAL_CHECKS = """
from contextlib import suppress
from .limits import RULES, allowed_names, check_quota, is_known, imported, raise_error
SEEN, KINDS = set(), {'a': 1}
def log(x):
    print(x)
def in_list(x):
    x = x
    if not x:
        return False
    return x in ALLOWED
def nearly(x):
    if len(x) < 3:
        return True
    return x in ALLOWED
def refuse():
    abort(400)
def enforce(x):
    if x not in ALLOWED:
        refuse()
def validate_it(x):
    print(x)
    return True
def problem(x):
    return None if x in ALLOWED else 'bad'
def limited(x):
    if x not in ALLOWED:
        raise ValueError(x)
    return x
"""
_EVALUATED = {
    # Known by its name alone.
    "name": (f"if not is_known(v):\n{_STOP}", REVIEW),
    "name-call": ("check_quota(v)", REVIEW),
    "name-local": ("validate_it(v)", REVIEW),
    "name-unrelated": ("check_quota(request.path)", BLOCK),
    # Functions of the file.
    "local": (f"if not in_list(v):\n{_STOP}", QUIET),
    "local-exit": (f"if not nearly(v):\n{_STOP}", REVIEW),
    "local-raises": ("enforce(v)", QUIET),
    "local-returns": ("v = limited(v)", QUIET),
    "local-problem": (f"error = problem(v)\nif error:\n{_STOP}", QUIET),
    "local-problem-ignored": ("print(problem(v))", BLOCK),
    "local-log": ("log(v)", BLOCK),
    # Whether the program leaves.
    "leaves-not": ("if v not in ALLOWED:\n    redirect('/')", BLOCK),
    "leaves-local": ("if v not in ALLOWED:\n    refuse()", QUIET),
    "leaves-name": ("if v not in ALLOWED:\n    raise_error()", REVIEW),
    "leaves-suppressed": ("with suppress(ValueError):\n    int(v)", BLOCK),
    "leaves-caught": (f"try:\n    int(v)\nexcept ValueError:\n{_STOP}", QUIET),
    "leaves-loop": ("for x in v.split():\n    if x not in ALLOWED:\n        break", BLOCK),
    "leaves-empty-loop": (
        f"for x in request.args:\n    if v not in ALLOWED:\n    {_STOP}",
        BLOCK,
    ),
    "leaves-else": (
        f"if v == 'a':\n    n = 1\nelif v == 'b':\n    n = 2\nelse:\n{_STOP}",
        QUIET,
    ),
    "leaves-else-open": (
        f"if v == 'a':\n    n = 1\nelif request.args.get('n'):\n    n = 2\nelse:\n{_STOP}",
        BLOCK,
    ),
    "leaves-lambda": ("late = lambda: int(v)", BLOCK),
    # Who chose the list.
    "list-of-client": (f"if v not in request.args.getlist('ok'):\n{_STOP}", BLOCK),
    "list-of-client-named": (f"ok = request.get_json()['ok']\nif v not in ok:\n{_STOP}", BLOCK),
    "list-filled": (f"if v not in SEEN:\n{_STOP}", REVIEW),
    "list-computed": (f"if v not in allowed_names():\n{_STOP}", REVIEW),
    "list-imported": (f"if v not in imported:\n{_STOP}", QUIET),
    "list-keys": (f"if v not in KINDS.keys():\n{_STOP}", QUIET),
    "list-lookup": (f"if KINDS.get(v) is None:\n{_STOP}", QUIET),
    "list-derived": (f"if v not in [x.lower() for x in ALLOWED]:\n{_STOP}", QUIET),
    # What a pattern accepts.
    "pattern-lines": (f"if not re.match(r'^[a-z]+$', v, re.M):\n{_STOP}", REVIEW),
    "pattern-case": (f"if not re.match(r'^[a-z]+$', v, re.I):\n{_STOP}", QUIET),
    "pattern-newline": (f"if not re.fullmatch(r'[\\w\\s-]+', v):\n{_STOP}", REVIEW),
    "pattern-range": (f"if not re.fullmatch(r'[ -~]+', v):\n{_STOP}", REVIEW),
    "pattern-group": (f"if not re.fullmatch(r'(.)+', v):\n{_STOP}", REVIEW),
    "pattern-groups": (f"if not re.fullmatch(r'(\\w+-)*(v|r)\\d{{1,3}}', v):\n{_STOP}", QUIET),
    "pattern-named": (f"m = re.fullmatch(r'\\w+', v)\nif m is None:\n{_STOP}", QUIET),
    # The value or a part of it.
    "part": (f"if v[:3] not in ALLOWED:\n{_STOP}", REVIEW),
    "part-number": ("int(v[:1])", REVIEW),
    "part-removed": (f"if not v.replace(';', '').isalnum():\n{_STOP}", REVIEW),
    "whole-dashes": (f"if not v.replace('-', '').isalnum():\n{_STOP}", QUIET),
    "whole-split": (f"if not all(x in ALLOWED for x in v.split(',')):\n{_STOP}", QUIET),
    "part-split": (f"if not all(x in ALLOWED for x in v.split(',')[1:]):\n{_STOP}", REVIEW),
}
for name, (check, tier) in _EVALUATED.items():
    source = flask(f"{_VALUE}\n{check}\n{_SINK}", before=f"import re\n{_ALLOWED}{_LOCAL_CHECKS}")
    case(f"r01-{name}", "py", tier, source.replace("import Flask", "import redirect, Flask"))

for name, (check, tier) in {
    "dots": (f"if '..' in v:\n{_STOP}\np = os.path.join(ROOT, v)", REVIEW),
    "dots-behind-text": (f"if '..' in v:\n{_STOP}\np = f'{{ROOT}}/{{v}}'", QUIET),
    "dots-and-root": (
        f"if '..' in v or v.startswith('/'):\n{_STOP}\np = os.path.join(ROOT, v)",
        QUIET,
    ),
    "backslash": (f"if '\\\\' in v:\n{_STOP}\np = os.path.join(ROOT, v)", REVIEW),
    "slash": (f"if '/' in v:\n{_STOP}\np = os.path.join(ROOT, v)", QUIET),
    "prefix": (f"p = os.path.join(ROOT, v)\nif not p.startswith(ROOT):\n{_STOP}", REVIEW),
    "relative": (f"p = Path(ROOT) / v\nif not p.is_relative_to(ROOT):\n{_STOP}", REVIEW),
    "common": (
        f"p = os.path.join(ROOT, v)\nif os.path.commonpath([ROOT, p]) != ROOT:\n{_STOP}",
        REVIEW,
    ),
    "name": (f"p = v\nif not is_sub_path_of(p, ROOT):\n{_STOP}", REVIEW),
    "resolved": (f"p = (Path(ROOT) / v).resolve()\nif not p.is_relative_to(ROOT):\n{_STOP}", QUIET),
    "resolved-parents": (
        f"p = Path(ROOT) / v\nif Path(ROOT) not in p.resolve().parents:\n{_STOP}",
        QUIET,
    ),
    "resolved-base": (
        "base = Path(ROOT).resolve()\np = (base / v).resolve()\n"
        f"if base not in p.parents and p != base:\n{_STOP}",
        QUIET,
    ),
    "resolved-prefix": (
        f"p = os.path.realpath(os.path.join(ROOT, v))\nif not p.startswith(ROOT):\n{_STOP}",
        QUIET,
    ),
}.items():
    before = "from pathlib import Path\nROOT = '/srv/data'\n"
    case(f"r01-path-{name}", "py", tier, flask(f"{_VALUE}\n{check}\nopen(p)", before=before))

for name, (check, tier) in {
    "leaves-not": ("if (!OK.includes(v)) res.redirect('/');", BLOCK),
    "leaves-switch": (
        "switch (v) { case 'a': case 'b': break; default: return res.end(); }",
        QUIET,
    ),
    "leaves-switch-open": ("switch (v) { case 'a': break; default: break; }", BLOCK),
    "list-of-client": ("const { ok } = req.body;\nif (!ok.includes(v)) return;", BLOCK),
    "list-find": ("if (!OK.find((o) => o === v)) return;", QUIET),
    "list-own": ("if (!Object.prototype.hasOwnProperty.call(MAP, v)) return;", QUIET),
    "list-lookup": ("const known = MAP[v];\nif (!known) return;", QUIET),
    "list-filled": ("if (!seen.has(v)) return;", REVIEW),
    "pattern-lines": ("if (!/^[a-z]+$/m.test(v)) return;", REVIEW),
    "pattern-part": ("if (/[^a-z]/.test(v.slice(0, 1))) return;", REVIEW),
    "pattern-dash": ("if (!/^[\\w-.]+$/.test(v)) return;", QUIET),
    "number": ("if (isNaN(parseInt(v))) return;", REVIEW),
    "number-whole": ("if (Number.isNaN(Number(v))) return;", QUIET),
    "schema": ("if (!schema.safeParse(v).success) return;", REVIEW),
    "assert": ("assert(OK.includes(v));", QUIET),
    "assert-not": ("console.assert(OK.includes(v));", BLOCK),
    "async": ("late(v);", BLOCK),
    "async-awaited": ("await late(v);", QUIET),
}.items():
    before = (
        "const OK = ['a', 'b'], MAP = { a: 1 }, seen = new Set();\nconst schema = require('./s');\n"
        "async function late(x) { if (!OK.includes(x)) throw new Error(x); }\n"
    )
    source = express(f"const v = req.query.v;\n{check}\nexec('run ' + v);", before=before)
    case(f"r01-js-{name}", "js", tier, source)

for name, (value, tier) in {
    "stored": ("copy.tempFilePath", QUIET),
    "named": ("copy.originalname", REVIEW),
}.items():
    body = f"const copy = {{ ...req.file }};\nconst p = {value};\nfs.rmSync(p);"
    case(f"r01-upload-{name}", "js", tier, "const fs = require('fs');\n" + express(body))

# -- R7-10: values that hide behind values that were checked ------------------------------------


def _many(checked: int, last: str) -> str:
    names = [f"a{number}" for number in range(checked)]
    lines = [f"{n} = request.args['{n}']\nif {n} not in ALLOWED:\n{_STOP}" for n in names]
    values = " + ".join([*(f"' ' + {n}" for n in names), last])
    return flask("\n".join([*lines, f"os.system('run' + {values})"]), before=_ALLOWED)


case("r10-few", "py", QUIET, _many(4, "' x'"))
case("r10-behind-a-few", "py", BLOCK, _many(6, "request.args['z']"))
case("r10-behind-many", "py", REVIEW, _many(9, "request.args['z']"))

# -- R7-11: request bodies of FastAPI -----------------------------------------------------------

_BODY = """
from enum import Enum
from typing import Annotated, Literal
from fastapi import Body, Depends
from pydantic import Field
from .models import Command, CurrentUser, DbSession, JobConfig, NewUser, get
Cmd = str
Word = Annotated[str, Field(pattern='^[a-z]+$')]
class Kind(str, Enum):
    A = 'a'
class Inner(BaseModel):
    command: str
class Job(BaseModel):
    alias: Cmd
    word: Word
    kind: Kind
    choice: Literal['a', 'b']
    foreign: Command
    inner: Inner
    count: int
"""
for number, (type_, value, tier) in enumerate(
    [
        ("dict", "j['c']", BLOCK),
        ("Annotated[dict, Body()]", "j.get('c')", BLOCK),
        ("dict = Depends(get)", "j['c']", QUIET),
        ("list[int]", "j[0]", QUIET),
        ("Job", "j.alias", BLOCK),
        ("Job", "j.word", QUIET),
        ("Job", "j.kind.value", QUIET),
        ("Job", "j.choice", QUIET),
        ("Job", "j.foreign", REVIEW),
        ("Job", "j.inner.command", BLOCK),
        ("Annotated[Job, Body()]", "j.inner.command", BLOCK),
        ("Job", "j.model_dump()['alias']", BLOCK),
        ("Job", "j.model_dump()['count']", QUIET),
        ("JobConfig", "j.command", REVIEW),
        ("NewUser", "j.name", REVIEW),
        ("CurrentUser", "j.name", QUIET),
        ("Annotated[NewUser, Depends(get)]", "j.name", QUIET),
        ("DbSession", "j.execute('SELECT 1').scalar()", QUIET),
    ]
):
    body = f"@app.post('/x')\ndef x(j: {type_}):\n    os.system('run ' + {value})\n"
    case(f"r11-{number}", "py", tier, FASTAPI + "app = FastAPI()\n" + _BODY + body)


@pytest.fixture(scope="module")
def tiers(tmp_path_factory) -> dict[str, str]:
    files = {f"{name}.{extension}": source for name, (extension, _, source) in CASES.items()}
    ctx = AnalysisContext(
        mode=Scope.FULL_REPO, repo=tmp_path_factory.mktemp("taint"), head=MemorySnapshot(files)
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv(SARIF_ENV, raising=False)
        result = METRIC.compute(ctx, EngineHub(ctx, (SemgrepEngine(), SecretsEngine())))
    assert result.status is MetricStatus.OK, result.notes
    assert not ctx.notes, ctx.notes
    found: dict[str, str] = {}
    for finding in result.findings:
        name = str(finding.path).rsplit(".", 1)[0]
        if finding.rule_id == "SVD-001":
            found[name] = BLOCK
        elif finding.rule_id == "SVD-002":
            found.setdefault(name, REVIEW)
    return found


@pytest.mark.parametrize("name", CASES)
def test_flow_is_reported_in_its_tier(tiers, name):
    _, expected, source = CASES[name]
    assert tiers.get(name, QUIET) == expected, source


def test_the_judge_knows_every_method_that_the_rules_let_through():
    for rule in load_rules():
        for item in rule.body.get("taint", {}).get("propagators", ()):
            for choice in item.get("any", ()):
                for condition in choice.get("where", ()) if isinstance(choice, dict) else ():
                    if condition["metavariable"] == "$METHOD":
                        names = condition["regex"].removeprefix("^(").removesuffix(")$").split("|")
                        assert set(names) <= tree.KEEPING, rule.id


# -- the staged copy -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("grammar", "source", "expected"),
    [
        ("python", 'match m:\n  case {"a": 1, **rest}: pass\n', '"**": rest'),
        ("python", "match m:\n  case {K.A: 1}: pass\n", '{"key": 1}'),
        ("python", 'match m:\n  case {"a"\n   "b": x}: pass\n', '{"key"\n: x}'),
        ("python", 'f(c, **{\n  "shell": True,\n})\n', "f(c, shell=True\n\n)"),
        ("python", 'f(c, **{"class": 1})\n', '**{"class": 1}'),
        ("python", "f(c, **{k: 1})\n", "**{k: 1}"),
        ("python", 'getattr(os, "system", None)(c)\n', 'getattr(os, "system", None)(c)'),
        ("javascript", 'cp\n["exec"](x);\n', "cp\n.exec(x)"),
        ("javascript", 'rows["a b"](x);\n', 'rows["a b"](x)'),
    ],
)
def test_respelling_keeps_the_meaning_and_the_lines(grammar, source, expected):
    out = respell(grammar, source.encode())
    assert expected in out.decode()
    assert out.count(b"\n") == source.count("\n")


@pytest.mark.parametrize("codec", ["mac_arabic", "mac_farsi"])
def test_the_copy_is_decoded_like_python_decodes_it(codec):
    source = f"# coding: {codec}\ns = ".encode() + b'"\xa2; run(); t = \xa2"\n'
    assert respell("python", source).endswith(b's = ""; run(); t = ""\n')


def test_a_codec_that_moves_lines_is_left_alone():
    source = b"# coding: utf-7\nx = 1 +AAo-y = 2\n"
    assert respell("python", source) == source
