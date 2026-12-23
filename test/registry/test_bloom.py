"""The offline index: no false negatives, and a damaged file counts as absent."""

from __future__ import annotations

import hashlib
import struct
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.registry.bloom import BloomError, BloomFilter, load_filter

SNAPSHOT = datetime(2026, 6, 1, tzinfo=UTC)


def build(names, ecosystem: str = "pypi") -> BloomFilter:
    return BloomFilter.build(names, ecosystem=ecosystem, snapshot=SNAPSHOT, source="test")


@settings(max_examples=50)
@given(st.sets(st.text(min_size=1, max_size=40), max_size=200))
def test_every_member_is_found_after_a_round_trip(names: set[str]) -> None:
    restored = BloomFilter.from_bytes(build(names).to_bytes())
    assert all(name in restored for name in names)
    assert (restored.count, restored.snapshot, restored.ecosystem) == (len(names), SNAPSHOT, "pypi")


def test_false_positive_rate_is_near_the_target() -> None:
    built = build({f"member-{i}" for i in range(20_000)})
    assert built.fp_rate <= 1e-6
    assert sum(f"other-{i}" in built for i in range(200_000)) <= 3


@given(st.data())
def test_any_damage_is_detected(data) -> None:
    raw = bytearray(build({"a", "b"}).to_bytes())
    position = data.draw(st.integers(0, len(raw) - 1))
    raw[position] ^= data.draw(st.integers(1, 255))
    with pytest.raises(BloomError):
        BloomFilter.from_bytes(bytes(raw))


def test_damaged_missing_or_foreign_files_count_as_absent(tmp_path) -> None:
    path = tmp_path / "pypi.bloom"
    assert load_filter(path, "pypi") is None
    build({"a"}).save(path)
    assert load_filter(path, "pypi") is not None
    assert load_filter(path, "npm") is None
    path.write_bytes(path.read_bytes()[:-1])
    assert load_filter(path, "pypi") is None
    assert [p.name for p in tmp_path.iterdir()] == ["pypi.bloom"]


def test_a_header_that_is_nested_too_deeply_is_damage(tmp_path) -> None:
    header = b"[" * 200_000
    body = b"CALBLOOM" + struct.pack("<I", len(header)) + header
    path = tmp_path / "pypi.bloom"
    path.write_bytes(body + hashlib.sha256(body).digest())
    assert load_filter(path, "pypi") is None


def test_completeness_is_kept_and_not_assumed() -> None:
    assert not BloomFilter.from_bytes(build({"a"}).to_bytes()).complete
    whole = BloomFilter.build(["a"], ecosystem="pypi", snapshot=SNAPSHOT, complete=True)
    assert BloomFilter.from_bytes(whole.to_bytes()).complete


def test_naive_snapshot_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone"):
        BloomFilter.build(["a"], ecosystem="pypi", snapshot=datetime(2026, 1, 1))
