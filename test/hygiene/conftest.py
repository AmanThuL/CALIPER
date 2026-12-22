"""In-memory PR and full-repository contexts for the code-hygiene engines and metrics."""

from __future__ import annotations

import difflib
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from caliper.config.loader import load_default_policy, parse_policy
from caliper.engines.base import find_tool
from caliper.engines.biome import BiomeEngine
from caliper.engines.clones import CloneEngine
from caliper.engines.hub import EngineHub
from caliper.engines.pmd import PmdEngine
from caliper.engines.reachability import ReachabilityEngine
from caliper.engines.ruff import RuffEngine
from caliper.engines.tsc import TscEngine
from caliper.engines.vulture import VultureEngine
from caliper.ingest.context import AnalysisContext, LatencyProfile
from caliper.ingest.diff import FileChange
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import MetricResult, Scope


def _changes(base: Mapping[str, str], head: Mapping[str, str]) -> dict[str, FileChange]:
    changes = {}
    for path in sorted({*base, *head}):
        old, new = base.get(path), head.get(path)
        if old == new:
            continue
        a, b = (old or "").splitlines(), (new or "").splitlines()
        added: set[int] = set()
        deleted: set[int] = set()
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
            None, a, b, autojunk=False
        ).get_opcodes():
            if tag != "equal":
                deleted.update(range(i1 + 1, i2 + 1))
                added.update(range(j1 + 1, j2 + 1))
        status = "added" if old is None else "deleted" if new is None else "modified"
        changes[path] = FileChange(path, None, status, frozenset(added), frozenset(deleted))
    return changes


@pytest.fixture
def make_ctx(tmp_path: Path) -> Callable[..., AnalysisContext]:
    """``make_ctx(head, base=None, profile="gate", policy="")``: PR context with a base."""

    def factory(
        head: Mapping[str, str],
        base: Mapping[str, str] | None = None,
        *,
        profile: LatencyProfile = "gate",
        policy: str = "",
    ) -> AnalysisContext:
        return AnalysisContext(
            mode=Scope.FULL_REPO if base is None else Scope.PR_DIFF,
            repo=tmp_path,
            head=MemorySnapshot(head),
            base=None if base is None else MemorySnapshot(base),
            changes={} if base is None else _changes(base, head),
            policy=parse_policy(policy, "test") if policy else load_default_policy(),
            profile=profile,
        )

    return factory


@pytest.fixture
def make_hub() -> Callable[[AnalysisContext], EngineHub]:
    def factory(ctx: AnalysisContext) -> EngineHub:
        return EngineHub(
            ctx,
            [
                BiomeEngine(),
                CloneEngine(),
                PmdEngine(),
                ReachabilityEngine(),
                RuffEngine(),
                TscEngine(),
                VultureEngine(),
            ],
        )

    return factory


@pytest.fixture
def compute(make_hub) -> Callable[..., MetricResult]:
    def run(metric, ctx: AnalysisContext) -> MetricResult:
        return metric.compute(ctx, make_hub(ctx))

    return run


@pytest.fixture
def need_tool() -> Callable[[str], None]:
    """Skip a test that needs an optional external engine which is not installed."""

    def check(name: str) -> None:
        if find_tool(name) is None:
            pytest.skip(f"{name} is not installed (uv run install-engines)")

    return check
