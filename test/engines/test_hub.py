from __future__ import annotations

import threading
import time

import pytest

from caliper.config.loader import parse_policy
from caliper.engines import hub as hub_module
from caliper.engines.base import EngineResult, EngineStatus
from caliper.engines.hub import EngineHub
from caliper.ingest.context import AnalysisContext
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import Criticality, Scope


def context(tmp_path, policy: str = "{}") -> AnalysisContext:
    return AnalysisContext(
        mode=Scope.FULL_REPO,
        repo=tmp_path,
        head=MemorySnapshot({}),
        policy=parse_policy(policy, "test"),
    )


class Fake:
    def __init__(self, name: str, action=None) -> None:
        self.name = name
        self.calls = 0
        self.action = action

    def run(self, ctx) -> EngineResult:
        self.calls += 1
        if self.action:
            return self.action()
        return EngineResult(self.name, "1.0", data=[self.name])


def test_engines_run_concurrently_and_once(tmp_path) -> None:
    barrier = threading.Barrier(2, timeout=10)

    def meet(name):
        def action():
            barrier.wait()
            return EngineResult(name, data=name)

        return action

    first, second = Fake("ruff", meet("ruff")), Fake("semgrep", meet("semgrep"))
    hub = EngineHub(context(tmp_path), [first, second])
    results = hub.run_many(["semgrep", "ruff", "ruff"])
    assert {n: r.data for n, r in results.items()} == {"ruff": "ruff", "semgrep": "semgrep"}
    assert hub.run("ruff") is results["ruff"]
    assert first.calls == second.calls == 1
    assert hub.incomplete_causes() == []
    assert [i.name for i in hub.infos()] == ["ruff", "semgrep"]
    assert hub.infos()[1].criticality is Criticality.SECURITY


def test_failures_become_incomplete_causes_and_never_raise(tmp_path) -> None:
    def crash():
        raise RecursionError("deep")

    def exit_():
        raise SystemExit(0)

    hub = EngineHub(
        context(tmp_path, "engines: {pyright: {required: false}}"),
        [
            Fake("semgrep", crash),
            Fake("ruff", exit_),
            Fake("vulture", lambda: None),
            Fake("registry", lambda: EngineResult("registry", status=EngineStatus.UNAVAILABLE)),
            Fake("pyright", crash),
            Fake("biome", lambda: EngineResult("biome", status=EngineStatus.SKIPPED)),
        ],
    )
    names = [*hub.names(), "clones"]
    results = hub.run_many(names)
    assert results["semgrep"].status is EngineStatus.CRASHED
    assert "RecursionError" in results["semgrep"].detail
    assert results["ruff"].status is EngineStatus.CRASHED
    assert results["vulture"].status is EngineStatus.CRASHED
    assert results["clones"].status is EngineStatus.MISSING
    causes = {c.engine: c for c in hub.incomplete_causes()}
    assert set(causes) == {"semgrep", "ruff", "vulture", "registry", "clones"}
    assert causes["registry"].code == "REGISTRY_UNAVAILABLE"
    assert causes["semgrep"].code == "ENGINE_FAILURE"
    assert causes["semgrep"].criticality is Criticality.SECURITY
    assert causes["ruff"].criticality is Criticality.ADVISORY


def test_engine_exceeding_its_budget_times_out(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(hub_module, "_GRACE_S", 0.0)
    release = threading.Event()

    def stuck():
        release.wait(30)
        return EngineResult("ruff", data="late")

    hub = EngineHub(context(tmp_path, "engines: {ruff: {timeout_s: 0.2}}"), [Fake("ruff", stuck)])
    result = hub.run("ruff")
    release.set()
    assert result.status is EngineStatus.TIMEOUT and result.data is None
    assert hub.run("ruff") is result


def test_only_an_engine_that_must_not_fail_outlasts_the_others(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(hub_module, "_GRACE_S", 0.0)
    policy = "engines: {clones: {timeout_s: 0.2}, integrity: {timeout_s: 0.2}}"

    def slow(name):
        def action():
            time.sleep(0.35)
            return EngineResult(name)

        return Fake(name, action)

    hub = EngineHub(context(tmp_path, policy), [slow("clones"), slow("integrity")])
    results = hub.run_many(["clones", "integrity"])
    assert results["clones"].status is EngineStatus.TIMEOUT
    assert results["integrity"].status is EngineStatus.OK


def test_an_engine_that_timed_out_stops_at_the_next_file(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(hub_module, "_GRACE_S", 0.0)
    ctx, stopped = context(tmp_path, "engines: {clones: {timeout_s: 0.1}}"), threading.Event()

    def parse_for_ever():
        try:
            while True:
                ctx.head_module("a.py")
        finally:
            stopped.set()

    hub = EngineHub(ctx, [Fake("clones", parse_for_ever)])
    assert hub.run("clones").status is EngineStatus.TIMEOUT
    assert stopped.wait(10)
    assert ctx.head_module("a.py") is None  # others go on


def test_duplicate_registration(tmp_path) -> None:
    hub = EngineHub(context(tmp_path), [Fake("ruff")])
    with pytest.raises(ValueError):
        hub.register(Fake("ruff"))
