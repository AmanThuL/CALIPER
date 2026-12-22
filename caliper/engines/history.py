"""Git history engine: 14-day churn for longitudinal runs, file hotspots for PR runs.

A PR run only ever produces the informational hotspot signal, so there a history
problem is reported as data (``unavailable``) instead of failing the engine, which
would turn the whole verdict into INCOMPLETE.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from caliper.engines.base import EngineResult
from caliper.errors import CaliperError
from caliper.history.churn import (
    ChurnResult,
    HistoryTimeout,
    Hotspot,
    HotspotResult,
    ShallowHistory,
    compute_churn,
    compute_hotspots,
)
from caliper.ingest.context import AnalysisContext
from caliper.ingest.gitio import GitRepo
from caliper.ingest.snapshot import WORKTREE_LABEL
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = ["HistoryData", "HistoryEngine", "TouchedHotspot"]

# The hotspot note must never eat the PR latency budget.
_HOTSPOT_TIMEOUT_S = 10.0
_CACHE_SIZE = 32


@dataclass(frozen=True)
class TouchedHotspot:
    path: str
    """Path at head (at base for a deleted file)."""
    hotspot: Hotspot


@dataclass(frozen=True)
class HistoryData:
    churn: ChurnResult | None = None
    hotspots: HotspotResult | None = None
    touched: tuple[TouchedHotspot, ...] = ()
    unavailable: str = ""
    """Why the PR hotspot signal could not be computed."""


def _extensions(ctx: AnalysisContext) -> list[str]:
    """Extensions of the analysed languages; they narrow what git has to diff."""
    return [
        ext
        for key, language in ctx.languages.languages.items()
        if ctx.languages.is_active(key)
        for ext in language.extensions
    ]


class HistoryEngine:
    name = "history"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # A long-running server asks about the same base commit on every call.
        self._cache: dict[tuple[object, ...], HotspotResult] = {}

    def run(self, ctx: AnalysisContext) -> EngineResult[HistoryData]:
        started = time.monotonic()
        if ctx.mode is Scope.PR_DIFF:
            result = self._pr(ctx, started)
        elif ctx.mode is Scope.LONGITUDINAL:
            result = self._churn(ctx, started)
        else:
            result = self._result(EngineStatus.SKIPPED, "churn is measured longitudinally")
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _result(
        self, status: EngineStatus, detail: str = "", data: HistoryData | None = None
    ) -> EngineResult[HistoryData]:
        return EngineResult(self.name, status=status, detail=detail, data=data)

    def _churn(self, ctx: AnalysisContext, started: float) -> EngineResult[HistoryData]:
        settings = ctx.policy.metrics.chr
        tests = ctx.policy.includes_tests("CHR")
        head = "HEAD" if ctx.head.label == WORKTREE_LABEL else ctx.head.label
        try:
            churn = compute_churn(
                GitRepo(ctx.repo),
                head,
                window_days=ctx.window_days or settings.window_days,
                horizon_days=settings.window_days,
                include=lambda p: ctx.is_supported(p) and (tests or not ctx.is_test(p)),
                extensions=_extensions(ctx),
                deadline=started + ctx.policy.engine(self.name).timeout_s,
            )
        except ShallowHistory as exc:
            return self._result(EngineStatus.SKIPPED, str(exc))
        except HistoryTimeout as exc:
            return self._result(EngineStatus.TIMEOUT, str(exc))
        except (CaliperError, OSError, ValueError) as exc:
            return self._result(EngineStatus.CRASHED, f"{type(exc).__name__}: {exc}")
        return self._result(EngineStatus.OK, data=HistoryData(churn=churn))

    def _pr(self, ctx: AnalysisContext, started: float) -> EngineResult[HistoryData]:
        # Base paths of edited files; an added file has no history.
        edited = {
            change.old_path or change.path: change.path
            for change in ctx.changes.values()
            if change.status != "added"
        }
        if ctx.base is None or not edited:
            return self._result(EngineStatus.OK, data=HistoryData())
        files = ctx.base_source_files(tests=ctx.policy.includes_tests("CHR"))
        if not set(files) & set(edited):
            return self._result(EngineStatus.OK, data=HistoryData())
        try:
            hotspots = self._hotspots(ctx, ctx.base.label, files, started)
        except (ShallowHistory, HistoryTimeout, CaliperError, OSError, ValueError) as exc:
            return self._result(EngineStatus.OK, data=HistoryData(unavailable=str(exc)))
        touched = sorted(
            (TouchedHotspot(edited[h.path], h) for h in hotspots.hotspots if h.path in edited),
            key=lambda t: t.path,
        )
        return self._result(
            EngineStatus.OK, data=HistoryData(hotspots=hotspots, touched=tuple(touched))
        )

    def _hotspots(
        self, ctx: AnalysisContext, base: str, files: list[str], started: float
    ) -> HotspotResult:
        settings = ctx.policy.metrics.chr
        repo = GitRepo(ctx.repo)
        key = (
            repo.root,
            repo.resolve_commit(base),
            settings.hotspot_window_days,
            settings.hotspot_top_percent,
            tuple(files),
        )
        with self._lock:
            if cached := self._cache.get(key):
                return cached
        limit = min(_HOTSPOT_TIMEOUT_S, ctx.policy.engine(self.name).timeout_s)
        result = compute_hotspots(
            repo,
            base,
            window_days=settings.hotspot_window_days,
            top_percent=settings.hotspot_top_percent,
            files=files,
            extensions=_extensions(ctx),
            deadline=started + limit,
        )
        with self._lock:
            if len(self._cache) >= _CACHE_SIZE:
                self._cache.clear()
            self._cache[key] = result
        return result
