"""Build a two-commit repository and run the integrity engine and metrics on it."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from textwrap import dedent

import pytest

from caliper.core.metrics import get_metric
from caliper.engines.hub import EngineHub
from caliper.engines.integrity import IntegrityEngine
from caliper.ingest.context import AnalysisContext, build_pr_context
from caliper.ingest.prmeta import PRMetadata
from caliper.schema.v1_1 import Finding, MetricResult


@dataclass
class Outcome:
    ctx: AnalysisContext
    result: MetricResult

    @property
    def findings(self) -> list[Finding]:
        return self.result.findings

    @property
    def rules(self) -> set[str]:
        return {f.rule_id for f in self.findings}

    @property
    def note_codes(self) -> set[str]:
        return {n.code for n in self.result.notes}

    def count(self, key: str) -> int:
        return self.result.values[key]

    def describe(self) -> str:
        lines = [f"{f.rule_id} {f.path}:{f.start_line} {f.message}" for f in self.findings]
        lines += [f"note {n.code} {n.message}" for n in self.result.notes]
        return "\n".join(lines) or "(nothing)"


Files = Mapping[str, str | None]
Change = Callable[..., Outcome]


def _text(files: Files) -> dict[str, str | None]:
    return {
        path: None if body is None else dedent(body).lstrip("\n") for path, body in files.items()
    }


@pytest.fixture
def change(make_repo) -> Change:
    """``change(base, head, metric="TIR", pr=None)``; ``head`` overlays ``base``."""
    count = 0

    def run(base: Files, head: Files, metric: str = "TIR", pr: PRMetadata | None = None) -> Outcome:
        nonlocal count
        count += 1
        repo = make_repo({"README.md": "x\n", **_text(base)}, name=f"repo{count}")
        first = repo.git("rev-parse", "HEAD")
        second = repo.commit(_text(head), "feat: change")
        ctx = build_pr_context(repo.path, first, second, pr=pr)
        hub = EngineHub(ctx, [IntegrityEngine()])
        return Outcome(ctx, get_metric(metric).compute(ctx, hub))

    return run
