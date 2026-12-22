from __future__ import annotations

import textwrap
from collections.abc import Callable

import pytest

from caliper.graph import ModuleIR, language_of, parse_module

Parse = Callable[..., ModuleIR]


def _parse(source: str, path: str = "mod.py") -> ModuleIR:
    lang = language_of(path)
    assert lang is not None
    return parse_module(path, textwrap.dedent(source).encode(), lang)


@pytest.fixture(scope="session")
def parse() -> Parse:
    return _parse


@pytest.fixture(scope="session")
def repo() -> Callable[[dict[str, str]], dict[str, ModuleIR]]:
    """Parse an in-memory tree of files."""
    return lambda files: {
        path: _parse(source, path) for path, source in files.items() if language_of(path)
    }
