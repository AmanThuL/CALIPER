"""build_tools/refresh_registry_data.py against registries that exist only here."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from caliper.registry.clients import HttpResponse, TransportError

ROOT = Path(__file__).resolve().parents[2]


def _load() -> Any:
    path = ROOT / "build_tools/refresh_registry_data.py"
    spec = importlib.util.spec_from_file_location("caliper_refresh_registry_data", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


refresh = _load()


@pytest.fixture(autouse=True)
def _small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(refresh, "TOP", 3)
    monkeypatch.setattr(refresh, "_BLOCK", 64)
    monkeypatch.setattr(refresh.time, "sleep", lambda seconds: None)


class Web:
    """Serves ``pages`` with byte ranges, and counts the bytes sent."""

    def __init__(self, pages: dict[str, bytes], *, ranges: bool = True) -> None:
        self.pages, self.ranges, self.sent = pages, ranges, 0

    def __call__(self, url, headers, timeout, max_bytes) -> HttpResponse:
        if url not in self.pages:
            return HttpResponse(404)
        body = self.pages[url]
        if self.ranges and "Range" in headers:
            first, last = headers["Range"].removeprefix("bytes=").split("-")
            body = body[int(first) : int(last) + 1]
            self.sent += len(body)
            return HttpResponse(206, body)
        self.sent += len(body)
        return HttpResponse(200, body)


def _wheel(*files: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("big.bin", b"x" * 5000)
        for name in files:
            archive.writestr(name, b"")
    return buffer.getvalue()


def _project(web: dict[str, bytes], name: str, wheels: dict[str, tuple[str, bytes]]) -> None:
    files = []
    for filename, (uploaded, body) in wheels.items():
        url = f"https://files.example.invalid/{filename}"
        web[url] = body
        files.append({"filename": filename, "url": url, "size": len(body), "upload-time": uploaded})
    web[f"https://pypi.org/simple/{name}/"] = json.dumps({"files": files}).encode()


def _pages() -> dict[str, bytes]:
    pages: dict[str, bytes] = {}
    rows = [{"project": name} for name in ("Plain_Name", "bundle", "sdist-only", "fourth")]
    pages[refresh.TOP_PYPI] = json.dumps({"last_update": "2026-12-01 06:58", "rows": rows}).encode()
    _project(pages, "plain-name", {
        "plain_name-1.0-py3-none-any.whl": ("2026-01-01", _wheel("old/__init__.py")),
        "plain_name-2.0-py3-none-any.whl": ("2026-02-01", _wheel(
            "plain_name/__init__.py", "plain_name-2.0.dist-info/METADATA", "__pycache__/a.pyc")),
    })  # fmt: skip
    _project(pages, "bundle", {
        "bundle-1.0-cp312-cp312-win_amd64.whl": ("2026-02-01", _wheel("windows.pyd")),
        "bundle-1.0-cp312-cp312-manylinux_2_17_x86_64.whl": ("2026-02-01", _wheel(
            "_native.cpython-312-x86_64-linux-gnu.so", "one/a.py", "README.txt", "x.libs/l.so",
            "bundle-1.0.data/purelib/two/b.py", "bundle-1.0.data/scripts/run.py")),
    })  # fmt: skip
    _project(pages, "sdist-only", {"sdist-only-1.0.tar.gz": ("2026-02-01", b"")})
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        source = b"export const topDownload = [\n  'semver',\n  '@types/node',\n  'ms',\n  'x'\n]\n"
        info = tarfile.TarInfo(refresh.NPM_FILE)
        info.size = len(source)
        tar.addfile(info, io.BytesIO(source))
    pages["https://registry.npmjs.org/list.tgz"] = archive.getvalue()
    pages["https://registry.npmjs.org/npm-high-impact"] = json.dumps({
        "dist-tags": {"latest": "1.2.0"},
        "versions": {"1.2.0": {"dist": {"tarball": "https://registry.npmjs.org/list.tgz"}}},
        "time": {"1.2.0": "2026-12-07T10:00:00Z"},
    }).encode()  # fmt: skip
    return pages


def _entries(path: Path) -> list[str]:
    return [line for line in path.read_text().splitlines() if not line.startswith("#")]


@pytest.mark.parametrize("ranges", [True, False])
def test_the_three_lists(tmp_path: Path, ranges: bool) -> None:
    assert refresh.main(["--dest", str(tmp_path)], transport=Web(_pages(), ranges=ranges)) == 0
    assert _entries(tmp_path / "top_pypi.txt") == ["plain-name", "bundle", "sdist-only"]
    assert "# Data date: 2026-12-01" in (tmp_path / "top_pypi.txt").read_text()
    assert _entries(tmp_path / "top_npm.txt") == ["semver", "@types/node", "ms"]
    assert "npm-high-impact 1.2.0" in (tmp_path / "top_npm.txt").read_text()
    # The newest version, its Linux wheel, and no line for a project without wheels.
    assert _entries(tmp_path / "top_modules_pypi.txt") == ["plain-name", "bundle _native one two"]


def test_only_the_directory_of_a_wheel_is_downloaded() -> None:
    pages = _pages()
    web = Web(pages)
    assert refresh.modules_line(web, "plain-name") == "plain-name"
    assert web.sent < 2500 + len(pages["https://pypi.org/simple/plain-name/"])


def test_an_incomplete_source_leaves_the_old_file(tmp_path: Path, capsys) -> None:
    pages = _pages()
    pages[refresh.TOP_PYPI] = json.dumps({"last_update": "2026-12-01", "rows": []}).encode()
    (tmp_path / "top_pypi.txt").write_text("old\n")
    arguments = ["--dest", str(tmp_path), "--only", "top_pypi.txt"]
    assert refresh.main(arguments, transport=Web(pages)) == 1
    assert "lists only 0 names" in capsys.readouterr().err
    assert (tmp_path / "top_pypi.txt").read_text() == "old\n"


def test_unreadable_projects_are_not_recorded_as_unknown(tmp_path: Path, capsys) -> None:
    web = Web(_pages())

    def flaky(url, headers, timeout, max_bytes) -> HttpResponse:
        if url.endswith("/simple/bundle/"):
            raise TransportError("reset")
        return web(url, headers, timeout, max_bytes)

    assert refresh.main(["--dest", str(tmp_path)], transport=flaky) == 1
    assert "1 of 3 projects could not be read" in capsys.readouterr().err
    assert not (tmp_path / "top_modules_pypi.txt").exists()
