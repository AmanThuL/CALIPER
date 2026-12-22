"""Building the offline indexes, and refusing listings that cannot be trusted."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tarfile
from datetime import UTC, datetime

import pytest

from caliper.registry import RefreshError, refresh
from caliper.registry.bloom import load_filter
from caliper.registry.clients import NPM_REGISTRY, PYPI_SIMPLE, HttpResponse

NOW = datetime(2026, 6, 1, tzinfo=UTC)
PUBLISHED = "2026-05-31T08:00:00.000Z"


def tarball(names: list[str]) -> bytes:
    data = json.dumps(names).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("package/names.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def listings(pypi: list[str], npm: list[str], *, digest: bytes | None = None):
    archive = tarball(npm)
    integrity = base64.b64encode(digest or hashlib.sha512(archive).digest()).decode()
    url = NPM_REGISTRY + "all-the-package-names/-/names.tgz"
    package = {
        "dist-tags": {"latest": "2.0.0"},
        "time": {"2.0.0": PUBLISHED},
        "versions": {"2.0.0": {"dist": {"tarball": url, "integrity": f"sha512-{integrity}"}}},
    }
    bodies = {
        PYPI_SIMPLE: json.dumps({"projects": [{"name": n} for n in pypi]}).encode(),
        NPM_REGISTRY + "all-the-package-names": json.dumps(package).encode(),
        url: archive,
    }

    def transport(url, headers, timeout, max_bytes):
        return HttpResponse(200, bodies[url]) if url in bodies else HttpResponse(404)

    return transport


@pytest.fixture(autouse=True)
def small_registries(monkeypatch: pytest.MonkeyPatch) -> None:
    module = sys.modules[refresh.__module__]
    monkeypatch.setattr(module, "_MIN_NAMES", {"pypi": 3, "npm": 3})


PYPI = ["pip", "requests", "numpy", "six", "Flask_SQLAlchemy"]
NPM = ["npm", "react", "lodash", "@types/node"]


def test_both_indexes_are_built(tmp_path) -> None:
    written = refresh(dest=tmp_path, transport=listings(PYPI, NPM), now=NOW)
    assert written["pypi"]["count"] == 5
    pypi = load_filter(tmp_path / "pypi.bloom", "pypi")
    npm = load_filter(tmp_path / "npm.bloom", "npm")
    assert pypi is not None
    assert npm is not None
    assert "flask-sqlalchemy" in pypi
    assert "@types/node" in npm
    assert pypi.snapshot == NOW
    assert npm.snapshot == datetime(2026, 5, 31, 8, tzinfo=UTC)


@pytest.mark.parametrize(
    ("ecosystem", "transport", "reason"),
    [
        ("pypi", listings(["pip"], NPM), "only 1 names"),
        ("pypi", listings(["a", "b", "c"], NPM), "lacks"),
        ("npm", listings(PYPI, NPM, digest=b"0" * 64), "integrity"),
        ("npm", lambda *_: HttpResponse(403), "HTTP 403"),
        ("pypi", lambda *_: HttpResponse(200, b"<html>"), "unusable"),
    ],
)
def test_a_doubtful_listing_keeps_the_previous_index(
    tmp_path, ecosystem: str, transport, reason: str
) -> None:
    refresh(dest=tmp_path, transport=listings(PYPI, NPM), now=NOW)
    before = (tmp_path / f"{ecosystem}.bloom").read_bytes()
    with pytest.raises(RefreshError, match=reason):
        refresh([ecosystem], tmp_path, transport=transport, now=NOW)
    assert (tmp_path / f"{ecosystem}.bloom").read_bytes() == before


def test_unknown_ecosystem_is_an_error(tmp_path) -> None:
    with pytest.raises(ValueError, match="crates"):
        refresh(["crates"], tmp_path, transport=listings(PYPI, NPM))
