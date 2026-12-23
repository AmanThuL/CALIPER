"""Build the offline Bloom filters from the registries; meant for a nightly job.

A truncated listing would turn thousands of real packages into "nonexistent", so a
listing that is implausibly small or lacks well-known names is rejected and the
previous filter stays in place.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import tarfile
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from caliper.engines.base import engine_home
from caliper.registry.bloom import DEFAULT_FP_RATE, BloomFilter
from caliper.registry.clients import (
    NPM_REGISTRY,
    PYPI_ACCEPT,
    PYPI_SIMPLE,
    RegistryClient,
    Transport,
    TransportError,
)
from caliper.registry.typosquat import popular_names

__all__ = ["NPM_NAME_LISTS", "RefreshError", "refresh"]

NPM_NAME_LISTS: Mapping[str, str] = {
    "all-the-package-names": "package/names.json",
    "all-package-names": "package/data/names.json",
}
"""npm packages, republished daily, and the file in each that lists the package names.

npm serves no listing of its own. Each of these lacks tens of thousands of real packages
that the other one has, so a name that is in neither may still exist.
"""
_Listing = tuple[set[str], datetime, str, bool]
"""Names, when they were listed, by whom, and whether that is every name there is."""
_MIN_NAMES: Mapping[str, int] = {"pypi": 500_000, "npm": 2_500_000}
_CANARIES: Mapping[str, tuple[str, ...]] = {
    "pypi": ("pip", "requests", "numpy", "six"),
    "npm": ("npm", "react", "lodash", "@types/node"),
}
# Popular packages a listing may lack: some were removed since the shipped list was made.
_MAX_MISSING_POPULAR = 0.01
_MAX_LISTING_BYTES = 300 * 1024 * 1024
_TIMEOUT_S = 120.0


class RefreshError(Exception):
    """A registry listing could not be fetched or is not trustworthy."""


def _get(client: RegistryClient, url: str, accept: str, limit: int = _MAX_LISTING_BYTES) -> bytes:
    try:
        response = client.fetch(url, accept, max_bytes=limit, timeout_s=_TIMEOUT_S)
    except TransportError as exc:
        raise RefreshError(f"{url}: {exc}") from exc
    if response.status != 200 or response.truncated:
        reason = "too large" if response.truncated else f"HTTP {response.status}"
        raise RefreshError(f"{url}: {reason}")
    return response.body


def _pypi_names(client: RegistryClient, now: datetime) -> _Listing:
    document = json.loads(_get(client, PYPI_SIMPLE, PYPI_ACCEPT))
    names = {str(canonicalize_name(p["name"])) for p in document["projects"]}
    return names, now, PYPI_SIMPLE, True


def _npm_list(client: RegistryClient, package: str, member: str) -> tuple[list[str], datetime, str]:
    """Names in the newest release of an npm package, and when that was published."""
    try:
        document = json.loads(_get(client, NPM_REGISTRY + package, "application/json"))
        version = document["dist-tags"]["latest"]
        published = datetime.fromisoformat(document["time"][version])
        dist = document["versions"][version]["dist"]
        archive = _get(client, dist["tarball"], "application/octet-stream")
        algorithm, _, expected = dist["integrity"].partition("-")
        if algorithm != "sha512" or hashlib.sha512(archive).digest() != base64.b64decode(expected):
            raise RefreshError(f"{package}@{version}: integrity check failed")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            found = tar.getmember(member)
            stream = tar.extractfile(found) if found.size <= _MAX_LISTING_BYTES else None
            if stream is None:
                raise RefreshError(f"{package}@{version}: {member} is not usable")
            names = json.load(stream)
    except (ValueError, KeyError, TypeError, tarfile.TarError, binascii.Error, OSError) as exc:
        raise RefreshError(f"{package}: unusable listing ({type(exc).__name__})") from exc
    if not isinstance(names, list):
        raise RefreshError(f"{package}@{version}: {member} is not a list")
    return names, published, f"npm:{package}@{version}"


def _npm_names(client: RegistryClient, _now: datetime) -> _Listing:
    """The union of the lists; one that cannot be used does not spoil the other."""
    names: set[str] = set()
    dates, sources, failures = [], [], []
    for package, member in NPM_NAME_LISTS.items():
        try:
            listed, published, source = _npm_list(client, package, member)
        except RefreshError as exc:
            failures.append(str(exc))
            continue
        names.update(map(str, listed))
        del listed
        dates.append(published)
        sources.append(source)
    if not names:
        raise RefreshError("; ".join(failures))
    return names, max(dates), " ".join(sources), False


_LISTINGS: Mapping[str, Callable[[RegistryClient, datetime], _Listing]] = {
    "pypi": _pypi_names,
    "npm": _npm_names,
}


def refresh(
    ecosystems: Iterable[str] = ("pypi", "npm"),
    dest: Path | str | None = None,
    *,
    transport: Transport | None = None,
    now: datetime | None = None,
    fp_rate: float = DEFAULT_FP_RATE,
) -> dict[str, dict[str, Any]]:
    """Write ``<dest>/<ecosystem>.bloom`` for each ecosystem.

    ``dest`` defaults to the engine cache directory. Returns per ecosystem the path,
    name count and snapshot time. Raises RefreshError, leaving that filter and the
    remaining ones untouched.
    """
    wanted = tuple(dict.fromkeys(ecosystems))
    if unknown := sorted(set(wanted) - set(_LISTINGS)):
        raise ValueError(f"unknown ecosystem(s): {', '.join(unknown)}")
    directory = Path(dest) if dest is not None else engine_home() / "cache"
    client = RegistryClient(transport, timeout_s=_TIMEOUT_S)
    now = now or datetime.now(UTC)
    written: dict[str, dict[str, Any]] = {}
    for ecosystem in wanted:
        try:
            names, snapshot, source, complete = _LISTINGS[ecosystem](client, now)
        except (ValueError, KeyError, TypeError, tarfile.TarError, binascii.Error, OSError) as exc:
            raise RefreshError(f"{ecosystem}: unusable listing ({type(exc).__name__})") from exc
        if len(names) < _MIN_NAMES[ecosystem]:
            raise RefreshError(f"{ecosystem}: listing has only {len(names)} names")
        if missing := [n for n in _CANARIES[ecosystem] if n not in names]:
            raise RefreshError(f"{ecosystem}: listing lacks {', '.join(missing)}")
        popular = popular_names(ecosystem)
        absent = [n for n in popular if n not in names]
        if len(absent) > len(popular) * _MAX_MISSING_POPULAR:
            raise RefreshError(f"{ecosystem}: listing lacks {len(absent)} popular packages")
        if not complete:
            names.update(absent)
        built = BloomFilter.build(
            names,
            ecosystem=ecosystem,
            snapshot=snapshot,
            fp_rate=fp_rate,
            source=source,
            complete=complete,
        )
        path = directory / f"{ecosystem}.bloom"
        built.save(path)
        written[ecosystem] = {"path": str(path), "count": built.count, "snapshot": snapshot}
    return written
