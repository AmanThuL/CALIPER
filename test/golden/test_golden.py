"""End to end: every repository in sample/ must produce exactly its expected gating rules.

``sample/<case>/base`` is committed, ``head`` becomes the worktree, and the whole pipeline
runs with the real engines. Only the package registries are replaced, by a transport that
knows the names listed in ``expected.yaml`` (or is ``unreachable``), so the run needs no
network.
"""

from __future__ import annotations

import json
import zlib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
import yaml

from caliper.config.loader import load_default_policy
from caliper.config.models import RuleBand
from caliper.core.pipeline import ENGINE_NAMES, analyze, engine_factory
from caliper.engines.registry import RegistryEngine
from caliper.ingest.context import build_pr_context
from caliper.ingest.prmeta import build_metadata
from caliper.registry.clients import HttpResponse, TransportError
from caliper.schema.v1_1 import ExitCode, Report, Verdict

SAMPLES = Path(__file__).resolve().parents[2] / "sample"
CASES = sorted(path.parent.name for path in SAMPLES.glob("*/expected.yaml"))
# Registries are sanity-checked against these names before a 404 is believed.
CANARIES = {"pypi": {"six"}, "npm": {"ms"}}
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def _expected(case: str) -> dict[str, Any]:
    return yaml.safe_load((SAMPLES / case / "expected.yaml").read_text())


def _tree(directory: Path) -> dict[str, bytes]:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


def _unreachable(
    url: str, headers: Mapping[str, str], timeout: float, max_bytes: int
) -> HttpResponse:
    raise TransportError("no route to host")


class FakeRegistries:
    """PyPI and npm that hold exactly ``packages``."""

    def __init__(self, packages: Mapping[str, list[str]]) -> None:
        self.packages = {eco: {*packages.get(eco, []), *CANARIES[eco]} for eco in CANARIES}

    def __call__(
        self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int
    ) -> HttpResponse:
        ecosystem = "pypi" if "pypi.org" in url else "npm"
        name = unquote(url.rstrip("/").rsplit("/", 1)[-1])
        if name not in self.packages[ecosystem]:
            return HttpResponse(404)
        old = "2020-01-01T00:00:00Z"
        if ecosystem == "pypi":
            document = {"name": name, "files": [{"filename": name, "upload-time": old}]}
        else:
            document = {
                "name": name,
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": {}},
                "modified": old,
                "time": {"created": old},
            }
        return HttpResponse(200, json.dumps(document).encode())


def _token() -> bytes:
    """A made-up GitHub token with a correct checksum, assembled here so no file holds one."""
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    body = "".join(digits[(17 * n + 5) % 62] for n in range(30))
    checksum, rest = "", zlib.crc32(body.encode())
    for _ in range(6):
        rest, digit = divmod(rest, 62)
        checksum = digits[digit] + checksum
    return f"{'g' + 'hp'}_{body}{checksum}".encode()


def _analyse(case: str, make_repo: Any, cache: Path) -> Report:
    expected = _expected(case)
    base, head = _tree(SAMPLES / case / "base"), _tree(SAMPLES / case / "head")
    head = {path: data.replace(b"@VERIFIED_TOKEN@", _token()) for path, data in head.items()}
    repo = make_repo(base, name=case)
    for path in sorted(set(base) - set(head)):
        repo.remove(path)
    repo.write_all(head)

    ctx = build_pr_context(repo.path, "HEAD", None, pr=build_metadata(title=expected["title"]))
    registry = ctx.policy.registry.model_copy(update={"cache_dir": str(cache)})
    ctx.policy = ctx.policy.model_copy(update={"registry": registry})
    packages = expected.get("packages", {})
    transport = _unreachable if packages == "unreachable" else FakeRegistries(packages)
    engines = {name: engine_factory(name) for name in ENGINE_NAMES}
    engines["registry"] = lambda: RegistryEngine(transport, clock=lambda: NOW, environ={})
    return analyze(ctx, engines=engines)


def _explain(report: Report) -> str:
    lines = [f"{f.rule_id} {f.path}:{f.start_line} {f.message}" for f in report.findings]
    lines += [f"incomplete {c.engine}: {c.detail}" for c in report.incomplete]
    return "\n".join(lines)


def _gating(report: Report) -> list[str]:
    return sorted({t.rule_id for t in report.triggers if t.band is not Verdict.PASS})


@pytest.mark.parametrize("case", CASES)
def test_golden_repository(case: str, make_repo: Any, tmp_path: Path) -> None:
    expected = _expected(case)
    report = _analyse(case, make_repo, tmp_path / "registry-cache")
    assert _gating(report) == sorted(expected["rules"]), _explain(report)
    assert report.verdict.value == expected["verdict"], _explain(report)
    assert report.enforcement.exit_code == expected["exit_code"], _explain(report)


def test_every_failure_mode_has_a_golden_repository() -> None:
    expected = [_expected(case) for case in CASES]
    covered = {rule for case in expected for rule in case["rules"]}
    blocking = {
        rule_id
        for rule_id, rule in load_default_policy().rules.items()
        if rule.band is RuleBand.BLOCK
    }
    review = {"AEI-001", "CFG-001", "COC-001", "MCD-001", "SC-001", "TIR-002"}
    assert blocking | review | {"PHR-002"} <= covered
    assert {case["verdict"] for case in expected} == {verdict.value for verdict in Verdict}
    assert {case["exit_code"] for case in expected} == set(ExitCode) - {ExitCode.ERROR}


def _stable(report: Report, root: Path) -> dict[str, Any]:
    document = json.loads(report.to_json().replace(str(root), "<root>"))
    del document["generated_at"]
    for engine in document["engines"]:
        engine["duration_ms"] = 0
    return document


def test_same_change_gives_the_same_report(make_repo: Any, tmp_path: Path) -> None:
    first = _analyse("py-layer-violation", make_repo, tmp_path / "one")
    second = _analyse(
        "py-layer-violation",
        lambda files, name: make_repo(files, name=f"{name}-again"),
        tmp_path / "two",
    )
    assert _stable(first, Path(first.repo)) == _stable(second, Path(second.repo))
