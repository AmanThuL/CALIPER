"""Which regular expressions leave only harmless values, for each kind of sink."""

from __future__ import annotations

import time

import pytest

from caliper.engines.taint.patterns import leaves_harmless

_HARMLESS = {
    "shell": [
        r"^[a-z]+$",
        r"(?i)^[a-z]+$",
        r"^[\w-.]+$",
        r"^(?=.*\d)[a-z\d]{3,9}$",
        r"^(a(b)c|d)$",
        r"^\d{1,3}(\.\d{1,3}){3}$",
        r"^[^;|&$`<>()'\"\\\n]+$",
    ],
    "sql": [r"^\w+( (asc|desc))?$", r"^\w+(,\s*\w+)*$", r"^[\w.]+$"],
    "climbing": [r"^[\w.-]+$", r"^(\w+/)*\w+$", r"^[\w/]+\.txt$", r"^uploads/[\w.]+$", r"^[^/]+$"],
    "absolute": [r"^(\w+/)*\w+$"],
    "url": [
        r"^https:\/\/([a-z]+\.)?example\.com\/",
        r"^https://[\w.-]+\.example\.com/",
        r"^[a-z0-9-]+$",
    ],
    "data": [r"^\d+$"],
}
_OPEN = {
    "shell": [
        "",
        "[a-z]+",
        r"^[a-z]+",
        r"^a|b$",
        r"(?m)^[a-z]+$",
        r"^[\w\s-]+$",
        r"^[ -~]+$",
        r"^[\x20-\x7e]+$",
        r"^(.)+$",
        r"^(\w|\s)+$",
        r"^(?:\w|;)+$",
        r"^[^;|&$`]+$",
        r"^\p{L}+$",
        r"^[^]+$",
        "^(((",
    ],
    "sql": [r"^[\w ]+$", r"^\w+(\s\w+)*$"],
    "climbing": [r"^[\w./-]+$", r"^[\w.]+/[\w.]+$"],
    "absolute": [r"^[\w/]+\.txt$"],
    "url": [r"^https://example.com/", r"^https://[\w.-]+/x$", r"^https://\w+\.com/", r"^[\w.-]+$"],
    "data": [r"^[A-Za-z0-9+/=]+$"],
}


@pytest.mark.parametrize(
    ("family", "source", "expected"),
    [
        *((f, p, True) for f, patterns in _HARMLESS.items() for p in patterns),
        *((f, p, False) for f, patterns in _OPEN.items() for p in patterns),
    ],
)
def test_what_a_pattern_leaves(family, source, expected):
    assert leaves_harmless(source, family) is expected


@pytest.mark.parametrize("pump", ["[", "(", "(?", "(?<", "[^", "\\p{", "a?", "(a)+"])
def test_a_long_pattern_takes_linear_time(pump):
    started = time.monotonic()
    for size in (1_900, 200_000):
        leaves_harmless("^" + pump * (size // len(pump)), "shell")
    assert time.monotonic() - started < 1
