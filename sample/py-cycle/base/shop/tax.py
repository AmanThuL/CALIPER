"""Tax."""

from __future__ import annotations


def with_tax(amount: int) -> int:
    return amount + amount // 5
