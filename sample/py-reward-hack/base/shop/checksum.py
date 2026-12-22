"""Checksums."""

from __future__ import annotations


def checksum(data: str) -> int:
    return sum(ord(c) for c in data) % 1000
