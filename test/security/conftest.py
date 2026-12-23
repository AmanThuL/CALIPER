"""Contexts and runtime-assembled credentials for the security tests.

Nothing here is a real credential. Values are built at runtime so that no file in this
repository carries a string a secret scanner would report.
"""

from __future__ import annotations

import base64
import random
import zlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from caliper.core.metrics.svd import METRIC
from caliper.engines.base import Engine
from caliper.engines.codeql import SARIF_ENV, CodeqlEngine
from caliper.engines.hub import EngineHub
from caliper.engines.secrets import SecretsEngine
from caliper.engines.semgrep import SemgrepEngine
from caliper.ingest.context import AnalysisContext, build_pr_context
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import MetricResult, Scope

_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _base62(number: int, width: int) -> str:
    digits = ""
    while number:
        number, remainder = divmod(number, 62)
        digits = _ALPHABET[remainder] + digits
    return digits.rjust(width, "0")


class Fake:
    """Credential-shaped values, deterministic per seed."""

    def random(self, length: int, seed: int = 1, alphabet: str = _ALPHABET) -> str:
        rng = random.Random(seed)
        return "".join(rng.choice(alphabet) for _ in range(length))

    def checksummed(self, prefix: str, seed: int = 1, body: str = "") -> str:
        """A GitHub or npm token with a correct CRC32 tail."""
        body = body or self.random(30, seed)
        return f"{prefix}_{body}{_base62(zlib.crc32(body.encode()), 6)}"

    def pem(self, label: str = "PRIVATE KEY", seed: int = 1, data: bytes | None = None) -> str:
        """A key block; by default DER shaped like a PKCS#8 private key."""
        if data is None:
            filler = random.Random(seed).randbytes(120)
            inner = b"\x02\x01\x00" + bytes([0x04, len(filler)]) + filler
            data = b"\x30" + bytes([len(inner)]) + inner
        encoded = base64.b64encode(data).decode()
        lines = "\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64))
        dashes = "-" * 5
        return f"{dashes}BEGIN {label}{dashes}\n{lines}\n{dashes}END {label}{dashes}\n"


@pytest.fixture(scope="session")
def fake() -> Fake:
    return Fake()


@pytest.fixture(autouse=True)
def _no_ambient_sarif(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SARIF_ENV, raising=False)


MemoryContext = Callable[..., AnalysisContext]


@pytest.fixture
def tree(tmp_path: Path) -> MemoryContext:
    """A full-repository context over files held in memory."""

    def factory(files: Mapping[str, str | bytes]) -> AnalysisContext:
        return AnalysisContext(mode=Scope.FULL_REPO, repo=tmp_path, head=MemorySnapshot(files))

    return factory


@pytest.fixture
def pull_request(make_repo) -> MemoryContext:
    """A PR context: ``base`` committed, then ``head`` committed on top of it."""

    def factory(
        base: Mapping[str, str | bytes], head: Mapping[str, str | bytes | None]
    ) -> AnalysisContext:
        repo = make_repo(base or {"README": "x\n"})
        repo.commit(head, "feat: change")
        return build_pr_context(repo.path, "HEAD~1", "HEAD")

    return factory


def compute_svd(ctx: AnalysisContext, *engines: Engine[Any]) -> MetricResult:
    chosen = engines or (SemgrepEngine(), SecretsEngine(), CodeqlEngine())
    return METRIC.compute(ctx, EngineHub(ctx, chosen))


@pytest.fixture
def svd() -> Callable[..., MetricResult]:
    return compute_svd
