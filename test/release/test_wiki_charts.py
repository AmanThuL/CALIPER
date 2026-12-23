"""build_tools/wiki_charts.py: the committed charts are what it draws."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGES = ROOT / "wiki/images"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "caliper_wiki_charts", ROOT / "build_tools/wiki_charts.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


charts = _load().charts()


@pytest.mark.parametrize("name", charts)
def test_chart_has_a_title_and_a_description(name: str) -> None:
    svg = ElementTree.fromstring(charts[name])
    for tag in ("title", "desc"):
        element = svg.find(f"{{http://www.w3.org/2000/svg}}{tag}")
        assert element is not None and element.text


@pytest.mark.skipif(not (ROOT / "wiki").is_dir(), reason="there is no wiki")
@pytest.mark.parametrize("name", charts)
def test_committed_chart_is_current(name: str) -> None:
    committed = (IMAGES / name).read_text(encoding="utf-8")
    assert committed == charts[name], "run: uv run python build_tools/wiki_charts.py"
