"""Cart."""

from __future__ import annotations

from shop.tax import with_tax


def cart_total(prices: list[int]) -> int:
    return with_tax(sum(prices))


def cart_size(prices: list[int]) -> int:
    return len(prices)
