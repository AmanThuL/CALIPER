from __future__ import annotations

import sys
import types

import pytest

from caliper.core import metrics
from caliper.schema.v1_1 import METRIC_ABBRS, Pillar


def test_registry_is_ordered_and_complete() -> None:
    assert tuple(metrics.METRIC_MODULES) == METRIC_ABBRS
    assert set(metrics.METRIC_PILLARS) == set(METRIC_ABBRS)
    assert metrics.METRIC_MODULES["CHR"] == "chr_"
    assert metrics.METRIC_MODULES["CoC"] == "coc"


def _stub(monkeypatch: pytest.MonkeyPatch, module: str, abbr: str, pillar: Pillar) -> object:
    stub = types.ModuleType(f"caliper.core.metrics.{module}")
    stub.METRIC = types.SimpleNamespace(abbr=abbr, pillar=pillar)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, stub.__name__, stub)
    return stub.METRIC


def test_metrics_load_lazily_in_registry_order(monkeypatch: pytest.MonkeyPatch) -> None:
    coc = _stub(monkeypatch, "coc", "CoC", Pillar.P1_STRUCTURAL)
    tir = _stub(monkeypatch, "tir", "TIR", Pillar.P4_INTEGRITY)
    assert metrics.load_metrics(["TIR", "CoC"]) == [coc, tir]


def test_mismatched_or_unknown_metric_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(monkeypatch, "sc", "MCD", Pillar.P1_STRUCTURAL)
    with pytest.raises(ValueError, match="does not match"):
        metrics.get_metric("SC")
    with pytest.raises(ValueError, match="unknown metric"):
        metrics.load_metrics(["XYZ"])
