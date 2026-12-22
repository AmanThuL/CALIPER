"""Order rules."""

from __future__ import annotations

from shop.db.store import load_prices


def order_total(prices: list[int]) -> int:
    return sum(prices)


def stored_total(order_id: str) -> int:
    return order_total(load_prices(order_id))
