"""Order pricing."""

from __future__ import annotations


def total(prices: list[int]) -> int:
    return sum(prices)


def discount(prices: list[int], member: bool, code: str, day: int) -> int:
    saved = 0
    for price in prices:
        if price > 100:
            if member:
                if code == "SPRING" and day < 90:
                    saved += price // 5
                elif code == "SUMMER" and day > 150:
                    saved += price // 6
                else:
                    saved += price // 10
            elif code:
                if day < 90:
                    saved += price // 20
                else:
                    saved += price // 25
        elif member and price > 50:
            if day > 300 or day < 10:
                saved += price // 30
    return saved
