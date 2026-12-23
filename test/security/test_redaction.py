"""No metric, output format or store shows a secret of the analysed code."""

from __future__ import annotations

import json

import pytest

from caliper import cli
from caliper.core.redact import redact_report
from caliper.engines.secrets import quoted, redact, redact_tokens
from caliper.mcp.server import CaliperService
from caliper.schema.v1_1 import METRIC_ABBRS, Finding, Report

# Assembled at run time: this file must not trip a secret scanner itself.
PASSWORD = "#".join(("Zx9", "kLm2$pQr7"))


@pytest.fixture
def values(fake) -> dict[str, str]:
    return {
        "github": fake.checksummed("ghp"),
        "npm": fake.checksummed("npm", seed=2),
        "aws": "AKIA" + fake.random(16, alphabet="BCDFGHJKLMNPQRSTUVWXYZ234567"),
        "password": PASSWORD,
        "key": fake.pem().splitlines()[1],
        "last key line": fake.pem().splitlines()[-2],
    }


def leaked(text: str, values: dict[str, str]) -> list[str]:
    """Names of the values in ``text``, also where JSON or HTML escapes them."""
    text = text.replace("\\u0026", "&")
    return sorted(name for name, value in values.items() if value in text)


def _clone(name: str, token: str, key: str) -> str:
    steps = "".join(
        f"    if host.get({i}):\n        port = send(host, port, {i}, token)\n    port += {i}\n"
        for i in range(25)
    )
    key = key.replace("\n", "\\n")
    return (
        f'def {name}(host, port):\n    token = "{token}"\n    key = "{key}"\n{steps}'
        "    return port\n"
    )


@pytest.fixture
def leaky_repo(make_repo, fake, values):
    """A change whose every finding is about a line, name or title that holds a secret."""
    token, npm, aws = values["github"], values["npm"], values["aws"]
    checks = (
        f'    assert login("{token}") == "{npm}"\n    assert login("x", password="{PASSWORD}")\n'
    )
    repo = make_repo(
        {
            "app/auth.py": "def login(token, password=None):\n    return token\n",
            "tests/test_auth.py": "from app.auth import login\n\n\ndef test_login():\n"
            f"{checks}    assert login('y')\n",
        }
    )
    repo.branch("pr")
    nested = "".join(f"{'    ' * (i + 1)}if a > {i} and b:\n" for i in range(9))
    dead = "".join(f"    a{i} = fetch(host, {i}) + port\n" for i in range(30))
    many = "host, port, user, db, timeout, retries, ttl"
    repo.commit(
        {
            "app/deep.py": f'def deep(a, b, token="{token}"):\n{nested}{"    " * 10}return a\n',
            "app/typed.py": "from typing import Any\n\n\n"
            f'A: Any = "{token}"\nB: Any = "{aws}"\npassword: Any = "{PASSWORD}"\n',
            "app/smell.py": f'def connect({many}, token="{token}", password="{PASSWORD}"):\n'
            "    return host\n",
            "app/smell.js": f'console.log("{npm}");\nconst x = {{ password: "{PASSWORD}" }}; '
            "debugger;\n",
            "app/dead.py": f'def f(host, port):\n    return 1\n    token = "{token}"\n{dead}'
            f'    "{token}"\n',
            "app/one.py": _clone("one", token, fake.pem()),
            "app/two.py": _clone("two", token, fake.pem()),
            "app/key.py": f'KEY = """{fake.pem()}"""\n',
            "tests/test_auth.py": "from app.auth import login\n\n\ndef test_login():\n"
            "    assert login('y')\n",
            f"app/{token}.py": "import json\n",
            f"config/{npm}.min.js": "x\n",
        }
    )
    return repo


def test_no_output_or_store_of_a_full_run_shows_a_secret(leaky_repo, values, tmp_path, capsys):
    title = f"fix stuff {values['github']}"
    root = ["-C", str(leaky_repo.path)]
    gate = [*root, "gate", "--base", "main", "--offline", "--title", title]
    outputs = {name: tmp_path / name for name in cli.FORMATS}
    flags = [f"--output={name}={path}" for name, path in outputs.items()]
    assert cli.main([*gate, "--shadow", "--pr", "3", *flags]) == 0
    cli.main([*gate, "--format", "text"])  # recorded in the history
    texts = {name: path.read_text() for name, path in outputs.items()}

    # The premise: these metrics did quote or name the lines.
    report = Report.model_validate_json(texts["json"])
    quoting = {f.metric for f in report.findings if "REDACTED" in f.model_dump_json()}
    assert quoting >= {"SVD", "SSD", "TSI", "SC", "GCR", "TIR", "CoC", "PRV"}
    assert set(report.metrics) == set(METRIC_ABBRS)

    state = leaky_repo.path / ".git" / "caliper"
    assert cli.main([*root, "dashboard"]) == 0
    stored = {p.name: p.read_bytes().decode("latin-1") for p in state.iterdir() if p.is_file()}
    assert any(n.endswith(".db") for n in stored) and "shadow.jsonl" in stored
    captured = capsys.readouterr()
    texts |= stored | {"stdout": captured.out, "stderr": captured.err}

    service = CaliperService(leaky_repo.path, offline=True)
    texts["mcp gate"] = service.call(
        "caliper_gate_diff", {"base": "main", "title": title}
    ).model_dump_json()
    texts["mcp remediation"] = service.call("caliper_get_remediation", {}).model_dump_json()
    bad_ref = {"base": values["github"]}
    texts["mcp error"] = service.call("caliper_gate_diff", bad_ref).model_dump_json()
    assert {name: leaked(text, values) for name, text in texts.items()} == {
        name: [] for name in texts
    }


def test_every_text_field_of_a_report_is_redacted(leaky_repo, values):
    """The central filter does not rely on what the metrics do to their evidence."""
    from caliper.config.loader import load_default_policy
    from caliper.core.pipeline import analyze
    from caliper.ingest.context import build_pr_context

    policy = load_default_policy()
    everything = " ".join(values.values())
    report = analyze(build_pr_context(leaky_repo.path, "main", "HEAD"), [], engines={})
    quoted_line = f'password = "{PASSWORD}"; t = "{values["github"]}"'
    finding: Finding = policy.finding(
        "SSD-001",
        quoted_line,
        path=f"app/{values['github']}.py",
        symbol=quoted_line,
        value=values["aws"],
        evidence={
            "snippet": f"{quoted_line}\n{values['key']}\n{values['last key line']}\n-----END",
            "nested": [{"code": quoted_line, "files": {values["npm"]: 1}}],
        },
        remediation=values["npm"],
    )
    metric = next(iter(report.metrics.values())).model_copy(update={"findings": [finding]})
    data = report.model_copy(
        update={
            "findings": [finding],
            "metrics": {**report.metrics, metric.abbr: metric},
            "repo": values["github"],
            "head": values["github"],
        }
    )
    assert leaked(data.to_json(), values) and everything
    clean = redact_report(data, leaky_repo.path)
    assert leaked(clean.to_json(), values) == []
    assert clean.findings[0].fingerprint == finding.fingerprint


def test_redaction_reaches_values_that_are_cut_or_joined(fake):
    token, block = fake.checksummed("ghp"), fake.pem()
    first, last = block.splitlines()[1], block.splitlines()[-2]
    for text in (
        f'x = "a\\n{token}"',
        f'x = "{token[:12]}" + "{token[12:]}"',
        f"assert login({token[:20]}...",
        "x" * 180 + f" {token[:24]}",
        f'k = """-----BEGIN PRIVATE KEY-----\n{first}',
        f"{first}\n{last}\n-----END PRIVATE KEY-----",
        f"# {first}\n# {last}\n# -----END PRIVATE KEY-----",
    ):
        for part in (token[:12], token[12:30], first[:30], last):
            assert part not in redact(text), text
    assert token[4:12] not in quoted(b"x" * 190 + b" " + token.encode())


@pytest.mark.parametrize(
    "text",
    [
        "src/components/Dashboard/WidgetContainer/WidgetContainerHeader/index2",
        "npm_install_package2",
        "def npm_config_registry_for_workspace(): ...",
        "sha256:" + "9f86d081884c7d659a2feaa0c55ad015" * 2,
        "shouldRenderTheFallbackComponentWhenTheServerReturnsAnErrorFor404Responses",
        "secrets: timeout",
        "forbidden import of app.db in app/ui.py:3",
    ],
)
def test_ordinary_report_text_is_left_alone(text):
    assert redact_tokens(text) == text
    assert json.loads(json.dumps(redact(text))) == text
