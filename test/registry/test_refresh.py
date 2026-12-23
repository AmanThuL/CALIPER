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
POPULAR: dict[str, int] = {}


def tarball(names: list[str], member: str = "package/names.json") -> bytes:
    data = json.dumps(names).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def published(name: str, archive: bytes, digest: bytes | None = None) -> dict[str, bytes]:
    """The registry's answers for an npm package with one release."""
    integrity = base64.b64encode(digest or hashlib.sha512(archive).digest()).decode()
    url = f"{NPM_REGISTRY}{name}/-/names.tgz"
    package = {
        "dist-tags": {"latest": "2.0.0"},
        "time": {"2.0.0": PUBLISHED},
        "versions": {"2.0.0": {"dist": {"tarball": url, "integrity": f"sha512-{integrity}"}}},
    }
    return {NPM_REGISTRY + name: json.dumps(package).encode(), url: archive}


def listings(
    pypi: list[str],
    npm: list[str],
    *,
    digest: bytes | None = None,
    second: list[str] | None = None,
):
    bodies = {PYPI_SIMPLE: json.dumps({"projects": [{"name": n} for n in pypi]}).encode()}
    bodies |= published("all-the-package-names", tarball(npm), digest)
    if second is not None:
        archive = tarball(second, "package/data/names.json")
        bodies |= published("all-package-names", archive)

    def transport(url, headers, timeout, max_bytes):
        return HttpResponse(200, bodies[url]) if url in bodies else HttpResponse(404)

    return transport


@pytest.fixture(autouse=True)
def small_registries(monkeypatch: pytest.MonkeyPatch) -> None:
    module = sys.modules[refresh.__module__]
    monkeypatch.setattr(module, "_MIN_NAMES", {"pypi": 3, "npm": 3})
    monkeypatch.setattr(module, "popular_names", lambda _: POPULAR)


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


def test_npm_names_come_from_every_list_that_can_be_used(tmp_path) -> None:
    both = listings(PYPI, NPM, second=["libphonenumber-js", "react"])
    assert refresh(["npm"], tmp_path, transport=both, now=NOW)["npm"]["count"] == 5
    npm = load_filter(tmp_path / "npm.bloom", "npm")
    assert npm is not None
    assert "libphonenumber-js" in npm
    assert not npm.complete
    one = listings(PYPI, NPM, digest=b"0" * 64, second=NPM)
    assert refresh(["npm"], tmp_path, transport=one, now=NOW)["npm"]["count"] == 4


def test_only_the_listing_of_the_registry_itself_is_complete(tmp_path) -> None:
    refresh(["pypi"], tmp_path, transport=listings(PYPI, NPM), now=NOW)
    pypi = load_filter(tmp_path / "pypi.bloom", "pypi")
    assert pypi is not None
    assert pypi.complete


def test_a_listing_must_know_the_popular_packages(tmp_path, monkeypatch) -> None:
    popular = {f"popular-{n}": n for n in range(200)}
    monkeypatch.setattr(sys.modules[refresh.__module__], "popular_names", lambda _: popular)
    with pytest.raises(RefreshError, match="lacks 200 popular"):
        refresh(["npm"], tmp_path, transport=listings(PYPI, NPM), now=NOW)
    names = [*NPM, *list(popular)[1:]]
    refresh(["npm"], tmp_path, transport=listings(PYPI, names), now=NOW)
    npm = load_filter(tmp_path / "npm.bloom", "npm")
    assert npm is not None
    assert "popular-0" in npm


def test_unknown_ecosystem_is_an_error(tmp_path) -> None:
    with pytest.raises(ValueError, match="crates"):
        refresh(["crates"], tmp_path, transport=listings(PYPI, NPM))
