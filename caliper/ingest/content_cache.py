"""Results that depend only on the content of a file, kept in memory between runs.

Most of a repository is the same at base and head, and the same from one run of the MCP
server to the next. Everything kept here is a pure function of its key: a git blob of its
object id, a parsed file of its path, language and bytes. Nothing that depends on the
installed environment, a registry, the policy, the clock or another file may enter, and no
finding or verdict does. An edited file has another key, so an answer cannot be stale.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable, Hashable
from typing import Any

__all__ = ["ContentCache"]

# Counts what the entries are estimated to occupy: a repository of about 200,000 lines.
MAX_BYTES = 384 * 1024 * 1024
# What an entry costs at least, however small the file is.
_OVERHEAD = 4000


class ContentCache:
    """A bounded, thread-safe map from content to what was worked out from it.

    When it is full, entries that the current run has not used make room, the longest
    unused first. If every entry was used, the new one is not kept: a run over a tree larger
    than the bound would otherwise evict each file just before it is needed again.
    """

    def __init__(self, max_bytes: int = MAX_BYTES) -> None:
        self.max_bytes = max_bytes
        self.used_bytes = 0
        self.is_full = False
        """The current run needs more than fits."""
        self._lock = threading.Lock()
        self._run = 0
        self._entries: OrderedDict[Hashable, tuple[Any, int, int]] = OrderedDict()
        """key -> (value, bytes, the last run that used it), least recently used first."""

    def __len__(self) -> int:
        return len(self._entries)

    def start_run(self) -> None:
        """Let everything older make room for what the coming run needs."""
        with self._lock:
            self._run += 1
            self.is_full = False

    def find(self, key: Hashable) -> Any:
        """What is known for ``key``, else None."""
        with self._lock:
            found = self._entries.get(key)
            if found is None:
                return None
            self._entries[key] = (found[0], found[1], self._run)
            self._entries.move_to_end(key)
            return found[0]

    def keep(self, key: Hashable, value: object, size: int) -> None:
        """Remember a value. ``size`` estimates the memory it takes, the key included."""
        size += _OVERHEAD
        with self._lock:
            if key in self._entries or size > self.max_bytes:
                return
            while self.used_bytes + size > self.max_bytes:
                oldest = next(iter(self._entries))
                _, freed, last_run = self._entries[oldest]
                if last_run == self._run:
                    self.is_full = True
                    return
                del self._entries[oldest]
                self.used_bytes -= freed
            self._entries[key] = (value, size, self._run)
            self.used_bytes += size

    def get[T](self, key: Hashable, size: int, make: Callable[[], T]) -> T:
        """The value for ``key``, from ``make`` if it is not known.

        ``key`` must hold everything the value depends on. What ``make`` raises is passed on
        and not remembered.
        """
        value = self.find(key)
        if value is None:
            value = make()
            self.keep(key, value, size)
        return value
