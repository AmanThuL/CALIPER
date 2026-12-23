"""The MCP server through a real client session, with fake metrics behind it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from queue import Queue

import anyio
import jsonschema
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.memory import create_connected_server_and_client_session

from caliper.core.metrics import METRIC_PILLARS, get_metric
from caliper.core.pipeline import engine_factory
from caliper.engines.pyright import PyrightEngine
from caliper.mcp.server import (
    MAX_FINDINGS,
    MAX_RESPONSE_CHARS,
    CaliperService,
    build_server,
    trim_report,
)
from caliper.registry.bloom import BloomFilter
from caliper.schema.v1_1 import MetricResult, Note, Report, Scope, report_json_schema

TOOLS = [
    "caliper_gate_diff",
    "caliper_check_packages",
    "caliper_explain_rule",
    "caliper_get_remediation",
    "caliper_schema",
]


class MarkerMetric:
    """One blocking finding per line containing BAD in a changed file."""

    abbr = "PHR"
    pillar = METRIC_PILLARS["PHR"]
    scopes = frozenset({Scope.PR_DIFF})
    engines: tuple[str, ...] = ()

    def __init__(self) -> None:
        self.calls = 0

    def compute(self, ctx, hub):
        self.calls += 1
        findings = []
        for path in ctx.analysed_files():
            lines = (ctx.head.read(path) or b"").decode().splitlines()
            findings += [
                ctx.finding(
                    "PHR-001",
                    f"bad line in {path} " + "x" * 2000,
                    path=path,
                    start_line=n,
                    evidence={"snippet": line, "n": n},
                )
                for n, line in enumerate(lines, 1)
                if "BAD" in line
            ]
        return MetricResult(
            abbr="PHR",
            pillar=self.pillar,
            scope=ctx.mode,
            score=0.0 if findings else 5.0,
            findings=findings,
        )


@pytest.fixture
def repo(make_repo):
    return make_repo({"app.py": "x = 1\n"})


@pytest.fixture
def metric():
    return MarkerMetric()


@pytest.fixture
def service(repo, metric):
    return CaliperService(repo.path, metrics=[metric], engines={})


@asynccontextmanager
async def client(service):
    server = build_server(service)
    async with create_connected_server_and_client_session(server) as session:
        yield session


def session_run(service, scenario):
    async def main():
        with anyio.fail_after(60):
            async with client(service) as session:
                return await scenario(session)

    return anyio.run(main)


def call(service, name, arguments=None):
    return session_run(service, lambda s: s.call_tool(name, arguments or {}))


def text_of(result):
    return result.content[0].text


def test_lists_tools_with_closed_input_schemas(service):
    tools = session_run(service, lambda s: s.list_tools()).tools
    assert [t.name for t in tools] == TOOLS
    for tool in tools:
        jsonschema.Draft202012Validator.check_schema(tool.inputSchema)
        assert tool.inputSchema["additionalProperties"] is False
        assert not {"policy", "approved", "shadow", "contract"} & set(
            tool.inputSchema["properties"]
        )


def test_gate_diff_and_remediation(service, repo, metric):
    async def scenario(session):
        clean = await session.call_tool("caliper_gate_diff", {})
        repo.write("app.py", "x = 1\nBAD = 2\n")
        dirty = await session.call_tool("caliper_gate_diff", {})
        again = await session.call_tool("caliper_gate_diff", {})
        fixes = await session.call_tool("caliper_get_remediation", {})
        unknown = await session.call_tool("caliper_get_remediation", {"fingerprints": ["nope"]})
        return clean, dirty, again, fixes, unknown

    clean, dirty, again, fixes, unknown = session_run(service, scenario)
    assert not clean.isError and clean.structuredContent["verdict"] == "PASS"
    assert dirty.structuredContent["verdict"] == "BLOCK"
    assert text_of(dirty).startswith("BLOCK")
    jsonschema.validate(dirty.structuredContent, report_json_schema())
    Report.model_validate(dirty.structuredContent)
    first, second = dirty.structuredContent, again.structuredContent
    assert {**second, "generated_at": ""} == {**first, "generated_at": ""}
    assert metric.calls == 3
    assert fixes.structuredContent["items"][0]["rule_id"] == "PHR-001"
    assert unknown.isError and "not in the last run" in text_of(unknown)


class InstalledMetric(MarkerMetric):
    """Judges by the installed environment, which git does not track."""

    def compute(self, ctx, hub):
        self.calls += 1
        installed = (ctx.repo / ".venv" / "vendorkit").exists()
        finding = ctx.finding("PHR-001", "vendorkit is not installed", path="app.py", start_line=1)
        return MetricResult(
            abbr="PHR",
            pillar=self.pillar,
            scope=ctx.mode,
            score=5.0 if installed else 0.0,
            findings=[] if installed else [finding],
        )


def test_an_answer_is_never_older_than_the_environment(repo):
    repo.write(".gitignore", ".venv/\n")
    repo.write("app.py", "import vendorkit\n")
    service = CaliperService(repo.path, metrics=[InstalledMetric()], engines={})
    assert call(service, "caliper_gate_diff").structuredContent["verdict"] == "BLOCK"
    repo.write(".venv/vendorkit", "")
    assert call(service, "caliper_gate_diff").structuredContent["verdict"] == "PASS"
    (repo.path / ".venv" / "vendorkit").unlink()
    assert call(service, "caliper_gate_diff").structuredContent["verdict"] == "BLOCK"


STATIC = ("import_graph", "integrity", "clones", "reachability")


def _static_service(repo):
    engines = {name: engine_factory(name) for name in STATIC}
    metrics = [get_metric(abbr) for abbr in ("SC", "MCD", "GCR", "TIR")]
    return CaliperService(repo.path, metrics=metrics, engines=engines)


def _answer(service):
    result = call(service, "caliper_gate_diff").structuredContent
    del result["generated_at"]
    for engine in result["engines"]:
        del engine["duration_ms"]
    return result


def test_a_warm_server_answers_like_a_new_one_after_every_edit(repo):
    sample = Path(__file__).resolve().parents[2] / "sample/py-clone/head/shop"
    original, copy = ((sample / name).read_text() for name in ("customers.py", "suppliers.py"))
    test = "from shop.a import x\n\ndef test_x():\n    assert x == 1\n    assert x < 2\n"
    original += "\nx = 1\n"
    repo.commit({"shop/__init__.py": "", "shop/a.py": original, "shop/b.py": "", "test_a.py": test})
    warm = _static_service(repo)
    edits = [
        ({"shop/b.py": "from shop.a import x\n"}, set()),
        ({"shop/a.py": "from shop import b\n" + original}, {"MCD-001"}),
        ({"shop/a.py": original, "shop/b.py": copy}, {"SC-001", "SC-002"}),
        ({"shop/b.py": "", "test_a.py": test.replace("    assert x == 1\n", "")}, {"TIR-002"}),
        ({"test_a.py": test, "shop/a.py": original + "y = 1\n"}, set()),
    ]
    for edit, rules in edits:
        repo.write_all(edit)
        answer = _answer(warm)
        assert answer == _answer(_static_service(repo))
        assert {f["rule_id"] for f in answer["findings"]} == rules
    repo.commit(message="feat: done")
    assert _answer(warm) == _answer(_static_service(repo))


def test_reading_ahead_changes_no_answer_and_gives_way_to_a_call(repo):
    repo.commit({f"m{n}.py": f"import m{n + 1}\n" for n in range(5)})
    repo.write("m4.py", "import m0\n")
    ahead, fresh = _static_service(repo), _static_service(repo)
    ahead.read_ahead()
    read = len(ahead._cache)
    assert read >= 6
    answer = _answer(ahead)
    assert answer == _answer(fresh)
    assert "MCD-001" in {f["rule_id"] for f in answer["findings"]}
    late = _static_service(repo)
    late._called.set()
    late.read_ahead()
    assert len(late._cache) < read


def test_reading_ahead_of_a_repository_without_commits(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    CaliperService(tmp_path).read_ahead()


class ApiMetric(MarkerMetric):
    engines: tuple[str, ...] = ("pyright",)


@pytest.mark.parametrize("invented", [True, False])
def test_unconfirmed_api_suspects_are_not_reported_as_clean(repo, invented):
    pytest.importorskip("pyright")
    package = repo.path / ".venv/lib/python3.13/site-packages/vendorkit"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("def connect(): ...\n")
    (package / "py.typed").write_text("")
    repo.write(".gitignore", ".venv/\n")
    name = "teleport" if invented else "connect"
    repo.write("app.py", f"import vendorkit\n\nvendorkit.{name}()\n")
    service = CaliperService(repo.path, metrics=[ApiMetric()], engines={"pyright": PyrightEngine})
    result = call(service, "caliper_gate_diff")
    data, text = result.structuredContent, text_of(result)
    assert data["verdict"] == "PASS", "an open suspicion is not a failure"
    phr = data["metrics"]["PHR"]
    open_suspects = [n for n in data["notes"] if n["code"] == "SUSPECTS_UNCONFIRMED"]
    if invented:
        assert (phr["status"], phr.get("score")) == ("incomplete", None)
        assert "vendorkit.teleport" in open_suspects[0]["message"]
        assert "vendorkit.teleport" in text and "normal merge process" not in text
    else:
        assert (phr["status"], phr["score"]) == ("ok", 5.0)
        assert open_suspects == [] and "teleport" not in text


def test_what_limits_the_verdict_survives_many_excluded_files(service, repo):
    notes = [Note(code="EXCLUDED_CHANGE", message="m", path=f"build/{n}.js") for n in range(300)]
    limit = Note(code="PARSE_ERROR_APPROVED", message="m")
    call(service, "caliper_gate_diff")
    trimmed = trim_report(service._last.model_copy(update={"notes": [*notes, limit]}))
    codes = [n.code for n in trimmed.notes]
    assert "PARSE_ERROR_APPROVED" in codes and "TRUNCATED" in codes and len(codes) < 300


def test_large_results_are_capped(service, repo):
    repo.write("app.py", "".join(f"BAD_{n} = {n}\n" for n in range(500)))
    result = call(service, "caliper_gate_diff")
    data = result.structuredContent
    assert data["verdict"] == "BLOCK"
    assert 0 < len(data["findings"]) <= MAX_FINDINGS
    assert len(json.dumps(data)) <= MAX_RESPONSE_CHARS * 1.1
    assert any(n["code"] == "TRUNCATED" for n in data["notes"])
    assert data["triggers"][0]["count"] == 500
    assert len(text_of(result)) <= 8_000
    fixes = call(service, "caliper_get_remediation").structuredContent
    assert fixes["truncated"] and fixes["total"] == 500


def test_trim_does_not_touch_the_original(service, repo):
    repo.write("app.py", "BAD = 1\n")
    call(service, "caliper_gate_diff")
    original = service._last
    before = original.to_json()
    trim_report(original)
    assert original.to_json() == before


def test_explain_rule_and_schema(service):
    explained = call(service, "caliper_explain_rule", {"rule_id": "coc-001"})
    assert explained.structuredContent["thresholds"] == {"max_cognitive": 25}
    assert "COMPLEX_FUNCTION" in text_of(explained)
    assert call(service, "caliper_explain_rule", {"rule_id": "XXX-999"}).isError
    schema = call(service, "caliper_schema").structuredContent
    assert schema["schema_version"] == "1.1"


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("caliper_gate_diff", {"base": "--upload-pack=x"}),
        ("caliper_gate_diff", {"base": "nope"}),
        ("caliper_gate_diff", {"repo": "../.."}),
        ("caliper_gate_diff", {"repo": "/etc"}),
        ("caliper_gate_diff", {"policy": "lax.yaml"}),
        ("caliper_gate_diff", {"metrics": ["nope"]}),
        ("caliper_get_remediation", {}),
        ("caliper_check_packages", {"ecosystem": "cargo", "names": ["x"]}),
        ("caliper_explain_rule", {}),
        ("no_such_tool", {}),
    ],
)
def test_bad_input_is_an_error_result_and_the_server_survives(service, name, arguments):
    async def scenario(session):
        bad = await session.call_tool(name, arguments)
        good = await session.call_tool("caliper_gate_diff", {})
        return bad, good

    bad, good = session_run(service, scenario)
    assert bad.isError, text_of(bad)
    assert not good.isError


def test_symlink_cannot_lead_outside_the_root(service, repo, make_repo):
    other = make_repo({"secret.py": "BAD = 1\n"}, name="other")
    (repo.path / "link").symlink_to(other.path)
    result = call(service, "caliper_gate_diff", {"repo": "link"})
    assert result.isError and "inside the server root" in text_of(result)


def test_root_holding_several_repositories(make_repo, metric, tmp_path):
    make_repo({"a.py": "x = 1\n"}, name="one")
    service = CaliperService(tmp_path, metrics=[metric], engines={})
    assert not call(service, "caliper_gate_diff", {"repo": "one"}).isError
    assert call(service, "caliper_gate_diff").isError


def test_stdio_server_process(repo):
    """A real child process speaking the protocol."""
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "caliper.cli", "-C", str(repo.path), "mcp", "--offline"],
        env=dict(os.environ),
    )

    async def main():
        with anyio.fail_after(60):
            async with (
                stdio_client(parameters) as (read, write),
                ClientSession(read, write) as session,
            ):
                info = await session.initialize()
                tools = await session.list_tools()
                rule = await session.call_tool("caliper_explain_rule", {"rule_id": "PHR-001"})
                return info, tools, rule

    info, tools, rule = anyio.run(main)
    assert rule.structuredContent is not None
    assert info.serverInfo.name == "caliper"
    assert [t.name for t in tools.tools] == TOOLS
    assert rule.structuredContent["band"] == "BLOCK"


def test_garbage_on_stdin_does_not_crash(repo):
    initialize = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    }
    requests = [
        "this is not json",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "nope"}),
        json.dumps(initialize),
    ]
    process = subprocess.Popen(
        [sys.executable, "-m", "caliper.cli", "mcp"],
        cwd=repo.path,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert process.stdin and process.stdout
    replies: Queue[bytes] = Queue()
    output = process.stdout
    reader = threading.Thread(
        target=lambda: [replies.put(line) for line in iter(output.readline, b"")],
        daemon=True,
    )
    reader.start()
    try:
        process.stdin.write(("\n".join(requests) + "\n").encode())
        process.stdin.flush()
        seen = {}
        while 2 not in seen:
            message = json.loads(replies.get(timeout=30))  # every stdout line is protocol
            seen[message.get("id")] = message
        assert seen[2]["result"]["serverInfo"]["name"] == "caliper"
    finally:
        process.kill()
        process.wait()


def test_check_packages_offline(repo, monkeypatch, tmp_path):
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engines"))
    listed = ["requests", "flask", "reqests", *(f"filler-{n}" for n in range(2000))]
    now = datetime.now(UTC)
    build = BloomFilter.build(listed, ecosystem="pypi", snapshot=now, complete=True)
    (tmp_path / "engines" / "cache").mkdir(parents=True)
    build.save(tmp_path / "engines" / "cache" / "pypi.bloom")
    service = CaliperService(repo.path, metrics=[], engines={}, offline=True)
    result = call(
        service,
        "caliper_check_packages",
        {"ecosystem": "pypi", "names": ["Requests", "zz-invented-pkg", "reqests", "../x"]},
    )
    assert not result.isError, text_of(result)
    by_name = {r["name"]: r for r in result.structuredContent["results"]}
    assert by_name["Requests"]["status"] == "exists" and by_name["Requests"]["safe_to_use"]
    assert by_name["zz-invented-pkg"]["status"] == "absent"
    assert not by_name["zz-invented-pkg"]["safe_to_use"]
    assert by_name["reqests"]["similar_to"] == "requests" and not by_name["reqests"]["safe_to_use"]
    assert by_name["../x"]["status"] == "invalid"


def test_check_packages_without_any_index_is_unknown_not_safe(repo, monkeypatch, tmp_path):
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "empty"))
    service = CaliperService(repo.path, metrics=[], engines={}, offline=True)
    result = call(service, "caliper_check_packages", {"ecosystem": "npm", "names": ["left-pad"]})
    [package] = result.structuredContent["results"]
    assert package["status"] == "unknown" and not package["safe_to_use"]


def test_no_result_names_the_machine(service, repo):
    repo.write("app.py", "BAD = 1\n")
    (repo.path / "sub").mkdir()
    results = [
        call(service, "caliper_gate_diff", {}),
        call(service, "caliper_gate_diff", {"repo": "../elsewhere"}),
        call(service, "caliper_gate_diff", {"base": "no-such-ref"}),
        call(service, "caliper_gate_diff", {"repo": "missing"}),
    ]
    for result in results:
        sent = result.model_dump_json()
        assert str(repo.path.parent) not in sent, text_of(result)
    assert results[0].structuredContent["repo"] == repo.path.name
