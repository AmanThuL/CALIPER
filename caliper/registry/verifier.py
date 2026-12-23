"""The decision table of DESIGN section 7 for one set of package names.

Order of evidence: a cached answer, the live registry, the offline Bloom filter.
A fresh filter decides when the registry cannot be asked, but a name missing from an
incomplete one is only ``unlisted``. A stale or missing filter leaves the name unknown.
Unknown is never treated as existing.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from caliper.config.models import Policy
from caliper.engines.base import engine_home
from caliper.ingest.manifests import Ecosystem, valid_name
from caliper.registry.bloom import BloomFilter, load_filter, write_atomic
from caliper.registry.clients import Lookup, RegistryClient, Status, Transport, recent_cutoff
from caliper.registry.typosquat import find_suspect

__all__ = [
    "NEGATIVE_TTL",
    "LookupCache",
    "Verifier",
    "check_names",
    "data_directory",
    "matches_patterns",
    "open_verifier",
]

Key = tuple[str, str]
NEGATIVE_TTL = timedelta(minutes=10)
_CACHE_VERSION = 1
_MAX_CACHE_BYTES = 32 * 1024 * 1024
# Long-standing packages: a registry that does not know them is not the real one.
_CANARIES = {"pypi": "six", "npm": "ms"}
_BREAKER_LIMIT = 4


class LookupCache:
    """Registry answers kept on disk. Absences expire quickly, existence slowly."""

    def __init__(self, path: Path, *, now: datetime, ttl: timedelta) -> None:
        self.path = path
        self.now = now
        self.ttl = ttl
        self._lock = threading.Lock()
        self._entries = self._read()
        self._new: dict[str, dict[str, str]] = {}

    def _read(self) -> dict[str, dict[str, str]]:
        try:
            if self.path.stat().st_size > _MAX_CACHE_BYTES:
                return {}
            document = json.loads(self.path.read_bytes())
            if document["version"] != _CACHE_VERSION:
                return {}
            return {k: v for k, v in document["entries"].items() if isinstance(v, dict)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return {}

    def get(self, key: Key) -> Lookup | None:
        with self._lock:
            entry = self._entries.get(":".join(key))
        if entry is None:
            return None
        try:
            status = Status(entry["status"])
            age = self.now - datetime.fromisoformat(entry["checked"])
            published = entry.get("published")
            found = datetime.fromisoformat(published) if published else None
            if found is not None and found.tzinfo is None:
                return None
        except (KeyError, ValueError, TypeError):
            return None
        limit = self.ttl if status is Status.EXISTS else NEGATIVE_TTL
        if not timedelta(0) <= age <= limit or status is Status.UNKNOWN:
            return None
        return Lookup(status, found, entry.get("detail", ""), "cache")

    def put(self, key: Key, lookup: Lookup) -> None:
        if lookup.status is Status.UNKNOWN:
            return
        entry = {"status": lookup.status.value, "checked": self.now.isoformat()}
        if lookup.published:
            entry["published"] = lookup.published.isoformat()
        if lookup.detail:
            entry["detail"] = lookup.detail
        with self._lock:
            self._entries[":".join(key)] = self._new[":".join(key)] = entry

    def save(self) -> None:
        """Merge the new answers into the file. A read-only directory is not an error."""
        with self._lock:
            if not self._new:
                return
            entries = {**self._read(), **self._new}
            document = {"version": _CACHE_VERSION, "entries": entries}
            try:
                write_atomic(self.path, json.dumps(document, sort_keys=True).encode())
            except OSError:
                return
            self._new = {}


class Verifier:
    def __init__(
        self,
        *,
        client: RegistryClient | None,
        filters: Mapping[str, BloomFilter],
        now: datetime,
        ttl_days: int = 7,
        min_age_days: float = 30,
        cache: LookupCache | None = None,
        max_workers: int = 8,
        budget_s: float | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """``client`` is None when live lookup is disabled."""
        self.client = client
        self.filters = filters
        self.now = now
        self.ttl = timedelta(days=ttl_days)
        self.recent = recent_cutoff(now, min_age_days)
        self.cache = cache
        self.max_workers = max_workers
        self._budget = budget_s
        self._monotonic = monotonic
        self._deadline: float | None = None
        self._lock = threading.Lock()
        self._canaries: dict[str, str | None] = {}
        self._failures: dict[str, int] = {}

    def verify(
        self,
        keys: Iterable[Key],
        *,
        offline_first: Iterable[Key] = (),
        offline_only: Iterable[Key] = (),
    ) -> dict[Key, Lookup]:
        """Look up every ``(ecosystem, name)``.

        Names in ``offline_first`` are accepted on a fresh filter hit without asking
        the registry; meant for the thousands of transitive entries of a lockfile. Names
        in ``offline_only`` may be private and are never sent.
        """
        ordered = sorted(set(keys))
        quick, private = set(offline_first), set(offline_only)
        if self._budget is not None and self._deadline is None:
            self._deadline = self._monotonic() + self._budget
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            results = list(pool.map(lambda k: self._decide(k, k in quick, k in private), ordered))
        if self.cache is not None:
            self.cache.save()
        return dict(zip(ordered, results, strict=True))

    def missing_npm_scopes(self, scopes: Iterable[str]) -> set[str]:
        """The ``scopes`` that npm says do not exist."""
        wanted = sorted(set(scopes))
        if self.client is None or not wanted:
            return set()
        client = self.client
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            answers = pool.map(lambda s: client.missing_npm_scope(s, self._deadline), wanted)
            return {scope for scope, missing in zip(wanted, answers, strict=True) if missing}

    def _fresh(self, ecosystem: str) -> BloomFilter | None:
        found = self.filters.get(ecosystem)
        # A snapshot from the future means a wrong clock or a forged file.
        if found is None or not -timedelta(days=1) <= self.now - found.snapshot <= self.ttl:
            return None
        return found

    def _decide(self, key: Key, quick: bool, private: bool) -> Lookup:
        ecosystem, name = key
        if self.cache is not None and (cached := self.cache.get(key)):
            return cached
        fresh = self._fresh(ecosystem)
        if quick and fresh is not None and name in fresh:
            return Lookup(Status.EXISTS, detail="offline index", source="bloom")
        reason = "live lookup is disabled"
        if private:
            reason = "it is not sent, because another index replaces the public one"
        elif self.client is not None:
            answer = self._live(ecosystem, name)
            if answer.status is not Status.UNKNOWN:
                if self.cache is not None:
                    self.cache.put(key, answer)
                return answer
            reason = answer.detail
        if fresh is not None:
            missing = Status.ABSENT if fresh.complete else Status.UNLISTED
            status = Status.EXISTS if name in fresh else missing
            detail = f"offline index of {fresh.snapshot.date().isoformat()}"
            return Lookup(status, detail=detail, source="bloom")
        stale = self.filters.get(ecosystem)
        offline = (
            f"the offline index of {stale.snapshot.date().isoformat()} is out of date"
            if stale
            else "there is no offline index"
        )
        return Lookup(Status.UNKNOWN, detail=f"{reason}; {offline}")

    def _ask(self, ecosystem: str, name: str) -> Lookup:
        assert self.client is not None
        return self.client.lookup(ecosystem, name, recent=self.recent, deadline=self._deadline)

    def _live(self, ecosystem: str, name: str) -> Lookup:
        with self._lock:
            if self._failures.get(ecosystem, 0) >= _BREAKER_LIMIT:
                return Lookup(Status.UNKNOWN, detail="registry is not answering")
        answer = self._ask(ecosystem, name)
        with self._lock:
            self._failures[ecosystem] = (
                self._failures.get(ecosystem, 0) + 1 if answer.status is Status.UNKNOWN else 0
            )
        if answer.status is Status.ABSENT and (problem := self._distrust(ecosystem)):
            return Lookup(Status.UNKNOWN, detail=problem)
        return answer

    def _distrust(self, ecosystem: str) -> str | None:
        """Why an absence cannot be believed: a proxy or mirror that answers 404 to all."""
        with self._lock:
            if ecosystem not in self._canaries:
                found = self._ask(ecosystem, _CANARIES[ecosystem])
                self._canaries[ecosystem] = (
                    None
                    if found.status is Status.EXISTS
                    else f"the registry did not confirm a known package ({found.status.value})"
                )
            return self._canaries[ecosystem]


def data_directory(configured: str | None, root: Path | None = None) -> Path:
    """Where the offline filters and the lookup cache live.

    A relative ``cache_dir`` needs a repository ``root`` to be relative to.
    """
    if configured:
        path = Path(configured).expanduser()
        if path.is_absolute() or root is not None:
            return (path if path.is_absolute() else root / path).resolve()  # type: ignore[operator]
    return engine_home().resolve() / "cache"


def open_verifier(
    policy: Policy,
    *,
    directory: Path | None,
    now: datetime,
    transport: Transport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    budget_s: float | None = None,
) -> Verifier:
    """A verifier configured by the policy, reading offline data from ``directory``."""
    settings = policy.registry
    client = None
    if settings.live_lookup:
        client = RegistryClient(transport, timeout_s=settings.request_timeout_s, sleep=sleep)
    filters: dict[str, BloomFilter] = {}
    cache = None
    if directory is not None:
        for ecosystem in _CANARIES:
            if found := load_filter(directory / f"{ecosystem}.bloom", ecosystem):
                filters[ecosystem] = found
        ttl = timedelta(days=settings.ttl_days)
        cache = LookupCache(directory / "lookups.json", now=now, ttl=ttl)
    return Verifier(
        client=client,
        filters=filters,
        now=now,
        ttl_days=settings.ttl_days,
        min_age_days=policy.threshold("PHR-005", "min_age_days"),
        cache=cache,
        max_workers=settings.max_workers,
        budget_s=budget_s,
    )


def matches_patterns(name: str, patterns: Iterable[str], ecosystem: str) -> bool:
    """Whether a normalised name matches one of the policy's name globs."""
    if ecosystem == "pypi":
        patterns = [canonicalize_name(p) for p in patterns]
    return any(fnmatchcase(name, pattern) for pattern in patterns)


_DETAILS = {
    Status.EXISTS: "registered",
    Status.ABSENT: "no such package; do not use this name",
    Status.REMOVED: "removed by npm for security; only a placeholder is left",
    Status.QUARANTINED: "quarantined by PyPI; nothing can be installed",
    Status.EMPTY: "registered but has no release",
    Status.UNLISTED: "not in the offline index, which is incomplete; check that it exists",
}


def check_names(
    ecosystem: Ecosystem,
    names: Iterable[str],
    policy: Policy,
    *,
    transport: Transport | None = None,
    now: datetime | None = None,
    budget_s: float = 10.0,
) -> list[dict[str, Any]]:
    """Existence, age and typosquat facts about names someone is about to depend on.

    ``status`` is a :class:`Status` value, ``private`` for names the policy exempts,
    or ``invalid``.
    """
    now = now or datetime.now(UTC)
    settings = policy.registry
    exempt = (
        *getattr(settings.allowlist, ecosystem),
        *getattr(settings.private_packages, ecosystem),
    )
    results: dict[str, dict[str, Any]] = {}
    wanted: dict[str, str] = {}
    for given in names:
        if not valid_name(given, ecosystem):
            results[given] = {"status": "invalid", "detail": "not a valid package name"}
            continue
        name = canonicalize_name(given) if ecosystem == "pypi" else given
        if matches_patterns(name, exempt, ecosystem):
            results[given] = {"status": "private", "detail": "exempt by policy; not looked up"}
        else:
            wanted[given] = name
    directory = data_directory(settings.cache_dir)
    verifier = open_verifier(
        policy, directory=directory, now=now, transport=transport, budget_s=budget_s
    )
    lookups = verifier.verify((ecosystem, name) for name in wanted.values())
    young = timedelta(days=policy.threshold("PHR-005", "min_age_days"))
    for given, name in wanted.items():
        lookup = lookups[ecosystem, name]
        entry: dict[str, Any] = {
            "status": lookup.status.value,
            "detail": _DETAILS.get(lookup.status, lookup.detail),
        }
        if lookup.published and now - lookup.published < young:
            entry["detail"] += f"; first published {lookup.published.date().isoformat()}"
            entry["new"] = True
        suspect = find_suspect(
            name,
            ecosystem,
            max_distance=int(policy.threshold("PHR-004", "max_distance")),
            top_n=int(policy.threshold("PHR-004", "top_n")),
        )
        if suspect:
            entry["typosquat_of"] = suspect.popular
            entry["detail"] += f"; looks like the popular package {suspect.popular}"
        results[given] = entry
    return [{"name": given, "ecosystem": ecosystem, **results[given]} for given in sorted(results)]
