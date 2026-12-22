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

__all__ = ["NPM_NAME_LIST", "RefreshError", "refresh"]

NPM_NAME_LIST = "all-the-package-names"
"""An npm package, republished daily, whose ``names.json`` lists every package."""
_MIN_NAMES: Mapping[str, int] = {"pypi": 500_000, "npm": 2_500_000}
_CANARIES: Mapping[str, tuple[str, ...]] = {
    "pypi": ("pip", "requests", "numpy", "six"),
    "npm": ("npm", "react", "lodash", "@types/node"),
}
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


def _pypi_names(client: RegistryClient, now: datetime) -> tuple[list[str], datetime, str]:
    document = json.loads(_get(client, PYPI_SIMPLE, PYPI_ACCEPT))
    names = [str(canonicalize_name(p["name"])) for p in document["projects"]]
    return names, now, PYPI_SIMPLE


def _npm_names(client: RegistryClient, _now: datetime) -> tuple[list[str], datetime, str]:
    """The snapshot date is the publication of the list, not the time of this download."""
    package = json.loads(_get(client, NPM_REGISTRY + NPM_NAME_LIST, "application/json"))
    version = package["dist-tags"]["latest"]
    published = datetime.fromisoformat(package["time"][version])
    dist = package["versions"][version]["dist"]
    archive = _get(client, dist["tarball"], "application/octet-stream")
    algorithm, _, expected = dist["integrity"].partition("-")
    if algorithm != "sha512" or hashlib.sha512(archive).digest() != base64.b64decode(expected):
        raise RefreshError(f"{NPM_NAME_LIST}@{version}: integrity check failed")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.getmember("package/names.json")
        stream = tar.extractfile(member) if member.size <= _MAX_LISTING_BYTES else None
        if stream is None:
            raise RefreshError(f"{NPM_NAME_LIST}@{version}: names.json is not usable")
        names = json.load(stream)
    return [str(n) for n in names], published, f"npm:{NPM_NAME_LIST}@{version}"


_LISTINGS: Mapping[str, Callable[[RegistryClient, datetime], tuple[list[str], datetime, str]]] = {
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
            names, snapshot, source = _LISTINGS[ecosystem](client, now)
        except (ValueError, KeyError, TypeError, tarfile.TarError, binascii.Error, OSError) as exc:
            raise RefreshError(f"{ecosystem}: unusable listing ({type(exc).__name__})") from exc
        if len(names) < _MIN_NAMES[ecosystem]:
            raise RefreshError(f"{ecosystem}: listing has only {len(names)} names")
        unique = set(names)
        if missing := [n for n in _CANARIES[ecosystem] if n not in unique]:
            raise RefreshError(f"{ecosystem}: listing lacks {', '.join(missing)}")
        built = BloomFilter.build(
            unique,
            ecosystem=ecosystem,
            snapshot=snapshot,
            fp_rate=fp_rate,
            source=source,
        )
        path = directory / f"{ecosystem}.bloom"
        built.save(path)
        written[ecosystem] = {"path": str(path), "count": built.count, "snapshot": snapshot}
    return written
