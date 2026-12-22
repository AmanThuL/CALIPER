from __future__ import annotations

import textwrap
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

from caliper.core.metrics import get_metric
from caliper.engines.hub import EngineHub
from caliper.engines.import_graph import ImportGraphEngine
from caliper.ingest.context import AnalysisContext, build_full_context, build_pr_context
from caliper.ingest.prmeta import PRMetadata
from caliper.schema.v1_1 import Finding, MetricResult

Files = Mapping[str, str | None]


def dedented(files: Files) -> dict[str, str | None]:
    return {p: None if c is None else textwrap.dedent(c) for p, c in files.items()}


def run(ctx: AnalysisContext, abbr: str) -> MetricResult:
    return get_metric(abbr).compute(ctx, EngineHub(ctx, [ImportGraphEngine()]))


def of(result: MetricResult, rule_id: str) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == rule_id]


@dataclass
class Change:
    """A base commit and an uncommitted change on top of it, in a real repository."""

    make_repo: Callable[..., object]
    count: int = 0

    def __call__(
        self,
        base: Files,
        head: Files,
        *,
        declared: tuple[str, ...] = (),
    ) -> AnalysisContext:
        self.count += 1
        repo = self.make_repo(dedented(base), name=f"repo{self.count}")
        repo.write_all(dedented(head))  # type: ignore[attr-defined]
        path: Path = repo.path  # type: ignore[attr-defined]
        return build_pr_context(path, "HEAD", pr=PRMetadata(declared_paths=declared))


@pytest.fixture
def change(make_repo: Callable[..., object]) -> Change:
    return Change(make_repo)


@pytest.fixture
def full(make_repo: Callable[..., object]) -> Callable[[Files], AnalysisContext]:
    def build(files: Files) -> AnalysisContext:
        repo = make_repo(dedented(files), name="full")
        return build_full_context(repo.path)  # type: ignore[attr-defined]

    return build
