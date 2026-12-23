"""PyPI and npm lookups.

Only a definite answer of the registry says a name is absent. Refusals, rate
limits, server errors, network failures and unintelligible bodies are all
``unknown``. Requests carry nothing but the package name and a generic agent.
"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

from caliper.registry.typosquat import popular_names

__all__ = [
    "NPM_REGISTRY",
    "PYPI_SIMPLE",
    "HttpResponse",
    "Lookup",
    "RegistryClient",
    "Status",
    "Transport",
    "TransportError",
    "UrllibTransport",
]

PYPI_SIMPLE = "https://pypi.org/simple/"
NPM_REGISTRY = "https://registry.npmjs.org/"
USER_AGENT = "caliper"
PYPI_ACCEPT = "application/vnd.pypi.simple.v1+json"
NPM_ABBREVIATED = "application/vnd.npm.install-v1+json"
MAX_METADATA_BYTES = 64 * 1024 * 1024
# npm documents of busy packages reach 30 MB. What decides comes early or in a header, and
# only a document with a long history is ever this large.
_MAX_ABBREVIATED_BYTES = 512 * 1024
_MAX_FULL_BYTES = 8 * 1024 * 1024
_CA_VARIABLES = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS")
# The version npm gives the placeholder that replaces a package removed for security.
_SECURITY_PLACEHOLDER = re.compile(r"^0\.0\.\d+-security(?:\.\d+)?$")
_ATTEMPTS = 3
_MAX_BACKOFF_S = 5.0


class TransportError(Exception):
    """No HTTP response was received."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    """Lower-case header names."""
    truncated: bool = False
    """The body exceeded the size limit and was cut off."""


class Transport(Protocol):
    def __call__(
        self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int
    ) -> HttpResponse: ...


def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()  # honours SSL_CERT_FILE and SSL_CERT_DIR
    for variable in _CA_VARIABLES:
        path = os.environ.get(variable)
        if path and Path(path).is_file():
            try:
                context.load_verify_locations(cafile=path)
            except (ssl.SSLError, OSError):
                continue
    return context


class UrllibTransport:
    """HTTPS through the standard library; proxy variables of the environment apply."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(), urllib.request.HTTPSHandler(context=_ssl_context())
        )

    def __call__(
        self, url: str, headers: Mapping[str, str], timeout: float, max_bytes: int
    ) -> HttpResponse:
        if not url.startswith("https://"):
            raise TransportError("only https is supported")
        request = urllib.request.Request(url, headers=dict(headers))
        # The socket timeout bounds one read; this bounds a body that only trickles.
        deadline = time.monotonic() + max(timeout * 4, timeout)
        try:
            try:
                response = self._opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body, truncated = _read(response, max_bytes, deadline)
                received = {k.lower(): v for k, v in response.headers.items()}
                return HttpResponse(response.status or 0, body, received, truncated)
        except (OSError, http.client.HTTPException, zlib.error, ValueError) as exc:
            raise TransportError(f"{type(exc).__name__}: {exc}") from exc


def _read(response: Any, max_bytes: int, deadline: float) -> tuple[bytes, bool]:
    encoded = response.headers.get("Content-Encoding", "").lower() == "gzip"
    stream = gzip.GzipFile(fileobj=response) if encoded else response
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = stream.read1(1 << 16)
        if not chunk:
            return b"".join(chunks), False
        size += len(chunk)
        if size > max_bytes:
            return b"".join(chunks), True
        chunks.append(chunk)
        if time.monotonic() > deadline:
            raise TransportError("response body timed out")


class Status(StrEnum):
    EXISTS = "exists"
    ABSENT = "absent"
    REMOVED = "removed"
    """npm replaced the package with its security placeholder."""
    QUARANTINED = "quarantined"
    """PyPI withholds every file of the project."""
    EMPTY = "empty"
    """The name is registered but has nothing to install."""
    UNLISTED = "unlisted"
    """Missing from an offline index that is known to be incomplete."""
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Lookup:
    status: Status
    published: datetime | None = None
    """The package existed no later than this: its first release, when that matters."""
    detail: str = ""
    source: str = "live"
    """``live``, ``cache`` or ``bloom``."""


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


class RegistryClient:
    def __init__(
        self,
        transport: Transport | None = None,
        *,
        timeout_s: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.transport: Transport = transport or UrllibTransport()
        self.timeout_s = timeout_s
        self._sleep = sleep
        self._monotonic = monotonic

    def fetch(
        self,
        url: str,
        accept: str,
        *,
        deadline: float | None = None,
        max_bytes: int = MAX_METADATA_BYTES,
        timeout_s: float | None = None,
    ) -> HttpResponse:
        """GET with retries on network errors, 429 and 5xx. Raises TransportError."""
        headers = {"User-Agent": USER_AGENT, "Accept": accept, "Accept-Encoding": "gzip"}
        failure = "no attempt made"
        for attempt in range(_ATTEMPTS):
            timeout = timeout_s or self.timeout_s
            if deadline is not None:
                timeout = min(timeout, deadline - self._monotonic())
                if timeout <= 0:
                    raise TransportError("time budget exhausted")
            delay = 0.25 * 2**attempt
            try:
                response = self.transport(url, headers, timeout, max_bytes)
            except TransportError as exc:
                failure = str(exc)
            else:
                if response.status != 429 and response.status < 500:
                    return response
                failure = f"HTTP {response.status}"
                retry_after = response.headers.get("retry-after", "")
                if retry_after.isdigit():
                    delay = float(retry_after)
                if attempt == _ATTEMPTS - 1:
                    return response
            if attempt < _ATTEMPTS - 1:
                if deadline is not None and self._monotonic() + delay >= deadline:
                    break
                self._sleep(min(delay, _MAX_BACKOFF_S))
        raise TransportError(failure)

    def lookup(
        self,
        ecosystem: str,
        name: str,
        *,
        recent: datetime,
        deadline: float | None = None,
    ) -> Lookup:
        """State of ``name``. ``published`` is exact when the package is newer than ``recent``."""
        try:
            if ecosystem == "pypi":
                return self._pypi(name, deadline)
            return self._npm(name, recent, deadline)
        except TransportError as exc:
            return Lookup(Status.UNKNOWN, detail=str(exc)[:200])

    def missing_npm_scope(self, scope: str, deadline: float | None = None) -> bool:
        """Whether npm says outright that nobody owns ``scope`` (written with its ``@``)."""
        url = f"{NPM_REGISTRY}-/org/{quote(scope.lstrip('@'), safe='')}/package"
        try:
            response = self.fetch(url, "application/json", deadline=deadline, max_bytes=1 << 20)
        except TransportError:
            return False
        # A proxy that answers 404 to everything does not say this.
        document = self._document(response) if response.status == 404 else None
        return document is not None and document.get("error") == "Scope not found"

    def _document(self, response: HttpResponse) -> dict[str, Any] | None:
        try:
            value = json.loads(response.body)
        except (ValueError, RecursionError):
            return None
        return value if isinstance(value, dict) else None

    def _pypi(self, name: str, deadline: float | None) -> Lookup:
        url = f"{PYPI_SIMPLE}{quote(name, safe='')}/"
        response = self.fetch(url, PYPI_ACCEPT, deadline=deadline)
        if response.status == 404:
            return Lookup(Status.ABSENT)
        if response.status != 200:
            return Lookup(Status.UNKNOWN, detail=f"HTTP {response.status}")
        if response.truncated:
            return Lookup(Status.EXISTS, detail="metadata too large to read")
        document = self._document(response)
        if (
            document is None
            or "name" not in document
            or not isinstance(document.get("files"), list)
        ):
            return Lookup(Status.UNKNOWN, detail="not a simple index response")
        marker = document.get("project-status")
        if isinstance(marker, dict) and marker.get("status") == "quarantined":
            return Lookup(Status.QUARANTINED)
        files = [f for f in document["files"] if isinstance(f, dict)]
        if not files:
            return Lookup(Status.EMPTY)
        uploads = [t for f in files if (t := _timestamp(f.get("upload-time")))]
        return Lookup(Status.EXISTS, published=min(uploads, default=None))

    def _npm(self, name: str, recent: datetime, deadline: float | None) -> Lookup:
        url = NPM_REGISTRY + quote(name, safe="@")
        response = self.fetch(
            url, NPM_ABBREVIATED, deadline=deadline, max_bytes=_MAX_ABBREVIATED_BYTES
        )
        if response.status == 404:
            return Lookup(Status.ABSENT)
        if response.status != 200:
            return Lookup(Status.UNKNOWN, detail=f"HTTP {response.status}")
        if response.truncated:
            return Lookup(Status.EXISTS, detail="a package with a long history")
        document = self._document(response)
        if document is None or "name" not in document:
            return Lookup(Status.UNKNOWN, detail="not a package document")
        tags = document.get("dist-tags")
        latest = tags.get("latest") if isinstance(tags, dict) else None
        if isinstance(latest, str) and _SECURITY_PLACEHOLDER.match(latest):
            return Lookup(Status.REMOVED)
        if not document.get("versions"):
            return Lookup(Status.ABSENT, detail="unpublished")
        modified = _timestamp(document.get("modified"))
        if modified is not None and modified < recent:
            return Lookup(Status.EXISTS, published=modified)
        if name in popular_names("npm"):  # busy, not new
            return Lookup(Status.EXISTS)
        # Only the full document records when the package was created.
        full = self.fetch(url, "application/json", deadline=deadline, max_bytes=_MAX_FULL_BYTES)
        document = self._document(full) if full.status == 200 and not full.truncated else None
        times = document.get("time") if document else None
        created = _timestamp(times.get("created")) if isinstance(times, dict) else None
        return Lookup(Status.EXISTS, published=created)


def recent_cutoff(now: datetime, min_age_days: float) -> datetime:
    return now - timedelta(days=min_age_days)
