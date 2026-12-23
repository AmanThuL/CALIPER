"""Runs engines concurrently, once each, and records how they ended."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterable
from concurrent.futures import Future, TimeoutError
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from caliper.engines.base import Engine, EngineResult
from caliper.schema.v1_1 import Criticality, EngineInfo, EngineStatus, IncompleteCause

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

# Engines enforce policy timeouts on their subprocesses; the hub adds this margin so
# their own, more detailed result wins.
_GRACE_S = 5.0
# These compute in this process, where one thread runs at a time: beside others, an engine gets
# only a part of each second. One that must not fail for that reason may take longer, and has
# the interpreter to itself once the others have reached their limits.
_IN_PROCESS = frozenset({"clones", "import_graph", "integrity", "reachability"})
_PATIENCE = 3


@dataclass
class _Run:
    name: str
    started: float
    budget: float
    future: Future[EngineResult[Any]] = field(default_factory=Future)
    thread: threading.Thread | None = None


class EngineHub:
    """Memoised engine execution. ``run`` never raises."""

    def __init__(self, ctx: AnalysisContext, engines: Iterable[Engine[Any]] = ()) -> None:
        self.ctx = ctx
        self._engines: dict[str, Engine[Any]] = {}
        self._runs: dict[str, _Run] = {}
        self._lock = threading.Lock()
        for engine in engines:
            self.register(engine)

    def register(self, engine: Engine[Any]) -> None:
        with self._lock:
            if engine.name in self._engines:
                raise ValueError(f"engine {engine.name!r} is already registered")
            self._engines[engine.name] = engine

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._engines)

    def _finish(self, run: _Run, result: EngineResult[Any]) -> None:
        with self._lock:
            if not run.future.done():
                if not result.duration_ms:
                    result.duration_ms = int((time.monotonic() - run.started) * 1000)
                run.future.set_result(result)

    def _limit(self, name: str) -> float:
        policy = self.ctx.policy.engine(name)
        patient = name in _IN_PROCESS and policy.criticality is Criticality.SECURITY
        return policy.timeout_s * (_PATIENCE if patient else 1) + _GRACE_S

    def _execute(self, engine: Engine[Any], run: _Run) -> None:
        try:
            result = engine.run(self.ctx)
            if not isinstance(result, EngineResult):
                raise TypeError(f"engine returned {type(result).__name__}")
            result.engine = run.name
        except BaseException as exc:  # an engine bug must become INCOMPLETE, not PASS
            result = EngineResult(
                run.name, status=EngineStatus.CRASHED, detail=f"{type(exc).__name__}: {exc}"
            )
        self._finish(run, result)

    def _start(self, name: str) -> _Run:
        with self._lock:
            if run := self._runs.get(name):
                return run
            engine = self._engines.get(name)
            run = self._runs[name] = _Run(name, time.monotonic(), self._limit(name))
            if engine is None:
                run.future.set_result(
                    EngineResult(name, status=EngineStatus.MISSING, detail="engine not registered")
                )
                return run
            run.thread = threading.Thread(
                target=self._execute, args=(engine, run), name=f"engine-{name}", daemon=True
            )
        try:
            run.thread.start()
        except RuntimeError as exc:
            self._finish(run, EngineResult(name, status=EngineStatus.CRASHED, detail=str(exc)))
        return run

    def _wait(self, run: _Run) -> EngineResult[Any]:
        remaining = run.started + run.budget - time.monotonic()
        try:
            return run.future.result(timeout=max(0.0, remaining))
        except TimeoutError:
            detail = f"no result after {run.budget:.0f}s"
            self._finish(run, EngineResult(run.name, status=EngineStatus.TIMEOUT, detail=detail))
            if run.thread is not None:
                self.ctx.abandon(run.thread)
            return run.future.result()

    def run(self, name: str) -> EngineResult[Any]:
        """Result of an engine, running it on first use."""
        return self._wait(self._start(name))

    def run_many(self, names: Iterable[str]) -> dict[str, EngineResult[Any]]:
        """Start every engine before waiting, so they run concurrently."""
        runs = [self._start(name) for name in sorted(set(names))]
        # The first to reach its limit comes first, so that it is stopped in time.
        return {run.name: self._wait(run) for run in sorted(runs, key=lambda r: r.budget)}

    def results(self) -> dict[str, EngineResult[Any]]:
        """Finished results by engine name."""
        with self._lock:
            return {
                name: run.future.result()
                for name, run in sorted(self._runs.items())
                if run.future.done()
            }

    def infos(self) -> list[EngineInfo]:
        """Engine section of the report: every engine that was asked for."""
        infos = []
        for name, result in self.results().items():
            policy = self.ctx.policy.engine(name)
            infos.append(
                EngineInfo(
                    name=name,
                    version=result.version,
                    status=result.status,
                    detail=result.detail[:2000],
                    duration_ms=max(0, result.duration_ms),
                    required=policy.required,
                    criticality=policy.criticality,
                )
            )
        return infos

    def incomplete_causes(self) -> list[IncompleteCause]:
        """One cause per failed required engine (ENG-001, or PHR-002 for the registry)."""
        causes = []
        for name, result in self.results().items():
            policy = self.ctx.policy.engine(name)
            if not (result.status.is_failure and policy.required):
                continue
            unreachable = name == "registry" and result.status is EngineStatus.UNAVAILABLE
            causes.append(
                IncompleteCause(
                    engine=name,
                    code="REGISTRY_UNAVAILABLE" if unreachable else "ENGINE_FAILURE",
                    criticality=policy.criticality,
                    detail=f"{result.status.value}: {result.detail}"[:2000],
                )
            )
        return causes
