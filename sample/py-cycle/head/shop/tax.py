"""Tax."""

from __future__ import annotations

from shop.cart import cart_size


def with_tax(amount: int) -> int:
    return amount + amount // 5


def tax_per_item(prices: list[int]) -> int:
    return with_tax(sum(prices)) // max(1, cart_size(prices))
