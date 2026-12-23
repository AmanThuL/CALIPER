"""Names that are a small edit away from a popular package.

A warning aid: the lists under ``config/registry`` say which names are popular.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from functools import cache, reduce

from caliper.config.loader import data_path

__all__ = ["Suspect", "distance", "find_suspect", "popular_names"]

_TRAILING_DIGITS = re.compile(r"[-_.]?\d+$")


@dataclass(frozen=True)
class Suspect:
    popular: str
    distance: int
    rank: int
    """1 is the most downloaded package."""


def distance(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein distance (adjacent transpositions), ``limit + 1`` if above."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before: list[int] = []
    previous = list(range(len(b) + 1))
    for i, left in enumerate(a, 1):
        current = [i] + [0] * len(b)
        for j, right in enumerate(b, 1):
            cost = min(
                previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (0 if left == right else 1)
            )
            if i > 1 and j > 1 and left == b[j - 2] and a[i - 2] == right:
                cost = min(cost, before[j - 2] + 1)
            current[j] = cost
        if min(current) > limit and min(previous) >= limit:
            return limit + 1
        before, previous = previous, current
    return min(previous[-1], limit + 1)


@cache
def popular_names(ecosystem: str) -> dict[str, int]:
    """Name to rank, from the shipped list."""
    text = data_path(f"registry/top_{ecosystem}.txt").read_text(encoding="utf-8")
    names = [line for line in text.splitlines() if line and not line.startswith("#")]
    return {name: rank for rank, name in enumerate(names, 1)}


def _letters(name: str) -> int:
    """The set of characters in ``name`` as a bit mask."""
    return reduce(lambda mask, c: mask | 1 << (ord(c) & 127), name, 0)


@cache
def _by_length(ecosystem: str, top_n: int) -> dict[int, list[tuple[int, str, int]]]:
    """(rank, name, letters) of the ``top_n`` popular names, grouped by length."""
    found: dict[int, list[tuple[int, str, int]]] = defaultdict(list)
    for name, rank in popular_names(ecosystem).items():
        if rank <= top_n:
            found[len(name)].append((rank, name, _letters(name)))
    return found


def _scope(name: str) -> str:
    return name.split("/")[0] if name.startswith("@") else ""


def _same_family(name: str, popular: str) -> bool:
    """Pairs that are neighbours by design rather than by imitation."""
    # Only the owner of an npm scope can publish in it.
    if _scope(name) and _scope(name) == _scope(popular):
        return True
    # A successor or predecessor that differs only by a version number: psycopg/psycopg2.
    short, long = sorted((name, popular), key=len)
    return _TRAILING_DIGITS.sub("", long) == short


def _allowed_distance(name: str, max_distance: int) -> int:
    """Short names are within one or two edits of many unrelated ones."""
    bare = name.rsplit("/", 1)[-1]
    if len(bare) <= 3:
        return 0
    return min(max_distance, 1) if len(bare) < 10 else max_distance


def find_suspect(
    name: str, ecosystem: str, *, max_distance: int = 2, top_n: int = 5000
) -> Suspect | None:
    """The closest popular package ``name`` could be imitating."""
    popular = popular_names(ecosystem)
    lowered = name.lower()
    if lowered in popular:
        return None
    limit = _allowed_distance(lowered, max_distance)
    if limit == 0:
        return None
    letters = _letters(lowered)
    grouped = _by_length(ecosystem, top_n)
    best: tuple[int, int, str] | None = None
    for size in range(len(lowered) - limit, len(lowered) + limit + 1):
        for rank, candidate, others in grouped.get(size, ()):
            # One edit brings in at most one new character and removes at most one.
            if (letters & ~others).bit_count() > limit or (others & ~letters).bit_count() > limit:
                continue
            found = (distance(lowered, candidate, limit), rank, candidate)
            if (
                found[0] <= limit
                and (best is None or found < best)
                and not _same_family(lowered, candidate)
            ):
                best = found
    return Suspect(best[2], best[0], best[1]) if best else None
