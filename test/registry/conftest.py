"""A fake PyPI and npm behind the transport seam, and a PR analysed against it."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

import pytest

from caliper.core.metrics.phr import METRIC
from caliper.engines.hub import EngineHub
from caliper.engines.pyright import PyrightEngine
from caliper.engines.registry import RegistryEngine
from caliper.ingest.context import AnalysisContext, LatencyProfile, build_pr_context
from caliper.registry.clients import NPM_REGISTRY, PYPI_SIMPLE, HttpResponse, TransportError
from caliper.schema.v1_1 import MetricResult

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
OLD = "2019-03-04T05:06:07Z"


class FakeRegistry:
    """Answers like the two registries. Every name is absent unless declared."""

    def __init__(self) -> None:
        self.pypi: dict[str, dict] = {}
        self.npm: dict[str, dict] = {}
        self.status: int | None = None
        """When set, every request is answered with this HTTP status."""
        self.down = False
        self.requested: list[str] = []
        self.headers: list[Mapping[str, str]] = []
        self.add_pypi("six")
        self.add_npm("ms")

    def add_pypi(self, *names: str, uploaded: str = OLD, **extra: object) -> None:
        for name in names:
            self.pypi[name] = {"name": name, "files": [{"upload-time": uploaded}], **extra}

    def add_npm(self, *names: str, created: str = OLD, latest: str = "1.0.0") -> None:
        for name in names:
            self.npm[name] = {
                "name": name,
                "dist-tags": {"latest": latest},
                "versions": {latest: {}},
                "modified": created,
                "time": {"created": created},
            }

    def __call__(
        self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int
    ) -> HttpResponse:
        self.requested.append(url)
        self.headers.append(headers)
        if self.down:
            raise TransportError("connection refused")
        if self.status is not None:
            return HttpResponse(self.status)
        if url.startswith(PYPI_SIMPLE):
            found = self.pypi.get(url[len(PYPI_SIMPLE) :].strip("/"))
        else:
            found = self.npm.get(unquote(url[len(NPM_REGISTRY) :]))
        if found is None:
            return HttpResponse(404, b'{"error":"Not found"}')
        body = json.dumps(found).encode()
        return HttpResponse(200, body[:max_bytes], truncated=len(body) > max_bytes)


@pytest.fixture
def registry() -> FakeRegistry:
    return FakeRegistry()


def configure(
    ctx: AnalysisContext, cache_dir: Path | str, **registry_policy: object
) -> AnalysisContext:
    current = ctx.policy.registry
    settings = type(current).model_validate(
        {**current.model_dump(), "cache_dir": str(cache_dir), **registry_policy}
    )
    ctx.policy = ctx.policy.model_copy(update={"registry": settings})
    return ctx


def hub_for(ctx: AnalysisContext, registry: FakeRegistry) -> EngineHub:
    engine = RegistryEngine(registry, clock=lambda: NOW, environ={}, sleep=lambda _: None)
    return EngineHub(ctx, [engine, PyrightEngine()])


Analyse = Callable[..., MetricResult]


@pytest.fixture
def analyse(make_repo, registry: FakeRegistry, tmp_path: Path) -> Analyse:
    """``analyse(base_files, head_files, **registry_policy)``: PHR of that change."""

    number = itertools.count()

    def run(
        base: Mapping[str, str],
        head: Mapping[str, str | None],
        *,
        profile: LatencyProfile = "gate",
        **registry_policy: object,
    ) -> MetricResult:
        repo = make_repo({"README.md": "base\n", **base}, name=f"repo{next(number)}")
        repo.commit(head, "feat: change")
        ctx = build_pr_context(repo.path, base="HEAD~1", head="HEAD", profile=profile)
        configure(ctx, **{"cache_dir": tmp_path / "cache", **registry_policy})
        return METRIC.compute(ctx, hub_for(ctx, registry))

    return run
