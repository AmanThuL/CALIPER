"""Regenerate the dated name lists in config/registry/ from public data.

    uv run python build_tools/refresh_registry_data.py [--dest DIR] [--only top_npm.txt ...]

- top_pypi.txt: the most downloaded PyPI projects, published by hugovk/top-pypi-packages.
- top_npm.txt: the most downloaded npm packages, published in the package npm-high-impact.
- top_modules_pypi.txt: what each project of top_pypi.txt installs. Reads the file list of its
  newest wheel, by range requests; about 10,000 requests. Nothing is installed or run.

The lists decide typosquat suspects (PHR-004) and what an import is attributed to. Review the
diff like code, and record it in CHANGELOG.md. import_aliases.yaml is maintained by hand.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import time
import zipfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from packaging.utils import (
    InvalidWheelFilename,
    canonicalize_name,
    parse_wheel_filename,
)

from caliper.registry.clients import (
    NPM_REGISTRY,
    PYPI_ACCEPT,
    PYPI_SIMPLE,
    HttpResponse,
    TransportError,
    UrllibTransport,
)

DATA = Path(__file__).resolve().parent.parent / "config" / "registry"
TOP = 5000
TOP_PYPI = (
    "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
)
NPM_LIST = "npm-high-impact"
NPM_FILE = "package/lib/top-download.js"
MAX_BYTES = 64 * 1024 * 1024
# Bundles such as boto3-stubs-full install hundreds of modules that belong to others.
MAX_MODULES = 100
MAX_FAILURES = 0.01
_ATTEMPTS = 4
_BLOCK = 1 << 16
_JS_STRING = re.compile(r"^\s*'([^'\s]+)',?$", re.MULTILINE)

Transport = Callable[[str, Mapping[str, str], float, int], HttpResponse]


class RefreshFailed(Exception):
    """The source did not give a complete list; the old file is better."""


def fetch(
    transport: Transport, url: str, headers: Mapping[str, str] | None = None
) -> HttpResponse | None:
    """A complete answer, None for 404."""
    problem = ""
    for attempt in range(_ATTEMPTS):
        try:
            response = transport(url, {"User-Agent": "caliper", **(headers or {})}, 30, MAX_BYTES)
        except TransportError as exc:
            problem = str(exc)
        else:
            if response.status == 404:
                return None
            if response.status in (200, 206) and not response.truncated:
                return response
            problem = f"HTTP {response.status}"
        time.sleep(attempt)
    raise RefreshFailed(f"{url}: {problem}")


def _required(transport: Transport, url: str) -> bytes:
    response = fetch(transport, url)
    if response is None:
        raise RefreshFailed(f"{url}: not found")
    return response.body


def _top(names: Iterable[str], source: str) -> list[str]:
    top = list(dict.fromkeys(names))[:TOP]
    if len(top) < TOP:
        raise RefreshFailed(f"{source} lists only {len(top)} names")
    return top


def _render(header: Iterable[str], lines: Iterable[str]) -> str:
    return "\n".join([*(f"# {line}" for line in header), *lines]) + "\n"


def top_pypi(transport: Transport) -> str:
    document = json.loads(_required(transport, TOP_PYPI))
    names = _top((str(canonicalize_name(r["project"])) for r in document["rows"]), TOP_PYPI)
    header = (
        f"Top {TOP} PyPI projects by 30-day downloads, most downloaded first.",
        f"Source: {TOP_PYPI}",
        f"Data date: {document['last_update'][:10]}",
    )
    return _render(header, names)


def top_npm(transport: Transport) -> str:
    document = json.loads(_required(transport, NPM_REGISTRY + NPM_LIST))
    version = document["dist-tags"]["latest"]
    archive = _required(transport, document["versions"][version]["dist"]["tarball"])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.extractfile(NPM_FILE)
        if member is None:
            raise RefreshFailed(f"{NPM_LIST} {version} has no {NPM_FILE}")
        source = member.read().decode("utf-8")
    header = (
        f"Top {TOP} npm packages by downloads, most downloaded first.",
        f"Source: npm package {NPM_LIST} {version} ({NPM_FILE.removeprefix('package/')}) "
        "from registry.npmjs.org",
        f"Data date: {document['time'][version][:10]}",
    )
    return _render(header, _top(_JS_STRING.findall(source), NPM_LIST))


class RemoteFile(io.RawIOBase):
    """A file on a server, read in blocks as zipfile asks for them."""

    def __init__(self, transport: Transport, url: str, size: int) -> None:
        self._transport, self._url, self._size = transport, url, size
        self._position = 0
        self._start, self._data = size, b""

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET, /) -> int:
        origin = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        self._position = max(0, origin + offset)
        return self._position

    def read(self, size: int = -1, /) -> bytes:
        end = self._size if size < 0 else min(self._size, self._position + size)
        if self._position >= end:
            return b""
        if not (self._start <= self._position and end <= self._start + len(self._data)):
            # The directory is at the end: load it together with what precedes it.
            start = min(self._position, max(0, end - _BLOCK))
            span = {"Range": f"bytes={start}-{end - 1}"}
            response = fetch(self._transport, self._url, span)
            if response is None:
                raise RefreshFailed(f"{self._url}: not found")
            self._start = start if response.status == 206 else 0
            self._data = response.body
        begin = self._position - self._start
        self._position = end
        return self._data[begin : end - self._start]


def modules_of(files: Iterable[str]) -> set[str]:
    """Importable top-level names among the files of a wheel."""
    found: set[str] = set()
    for name in files:
        first, *rest = name.split("/")
        if first.endswith(".data"):
            if len(rest) < 2 or rest[0] not in ("purelib", "platlib"):
                continue
            first, *rest = rest[1:]
        if not rest:
            if not first.endswith((".py", ".so", ".pyd")):
                continue
            first = first.split(".")[0]
        if first != "__pycache__" and first.isidentifier():
            found.add(first)
    return found


def _newest_wheel(files: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Of the version uploaded last, the wheel most users get: pure, else Linux on x86-64."""
    wheels = []
    for file in files:
        try:
            _, version, _, _ = parse_wheel_filename(file["filename"])
        except InvalidWheelFilename:
            continue
        if not file.get("yanked"):
            wheels.append((file.get("upload-time", ""), version, file))
    if not wheels:
        return None
    newest = max(wheels, key=lambda wheel: wheel[0])[1]

    def preference(file: dict[str, Any]) -> tuple[int, int, str]:
        name = file["filename"]
        linux = "manylinux" in name and "x86_64" in name
        rank = 0 if name.endswith("none-any.whl") else 1 if linux else 2
        return rank, file.get("size", 0), name

    return min((file for _, version, file in wheels if version == newest), key=preference)


def modules_line(transport: Transport, project: str) -> str | None:
    """Line of top_modules_pypi.txt, None when the project tells nothing about its modules."""
    response = fetch(transport, f"{PYPI_SIMPLE}{project}/", {"Accept": PYPI_ACCEPT})
    wheel = _newest_wheel(json.loads(response.body)["files"]) if response else None
    if wheel is None:
        return None
    try:
        with zipfile.ZipFile(RemoteFile(transport, wheel["url"], wheel["size"])) as archive:
            modules = sorted(modules_of(archive.namelist()))
    except zipfile.BadZipFile as exc:
        raise RefreshFailed(f"{wheel['url']}: {exc}") from exc
    if not modules or len(modules) > MAX_MODULES:
        return None
    return project if modules == [project.replace("-", "_")] else " ".join([project, *modules])


def top_modules(transport: Transport, projects: Sequence[str], day: date) -> str:
    def attempt(project: str) -> str | RefreshFailed | None:
        try:
            return modules_line(transport, project)
        except RefreshFailed as exc:
            return exc

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, projects))
    failures = [r for r in results if isinstance(r, RefreshFailed)]
    for failure in failures:
        print(f"warning: {failure}", file=sys.stderr)
    if len(failures) > MAX_FAILURES * len(projects):
        raise RefreshFailed(f"{len(failures)} of {len(projects)} projects could not be read")
    header = (
        "Import names of the projects in top_pypi.txt: the top-level entries of the newest",
        "wheel of each (PyPI Simple API). `name` alone: the module is the name with '-' as '_'.",
        "`name a b`: it provides exactly a and b. A project absent here has unknown modules.",
        f"Data date: {day.isoformat()}",
    )
    return _render(header, (line for line in results if isinstance(line, str)))


def main(argv: Sequence[str] | None = None, *, transport: Transport | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    names = ("top_pypi.txt", "top_npm.txt", "top_modules_pypi.txt")
    parser.add_argument("--dest", type=Path, default=DATA, help="output directory")
    parser.add_argument("--only", action="append", choices=names, help="may be repeated")
    args = parser.parse_args(argv)
    transport = transport or UrllibTransport()
    wanted = args.only or names
    try:
        args.dest.mkdir(parents=True, exist_ok=True)
        for name, build in (("top_pypi.txt", top_pypi), ("top_npm.txt", top_npm)):
            if name in wanted:
                (args.dest / name).write_text(build(transport), encoding="utf-8")
                print(f"wrote {args.dest / name}")
        if names[2] in wanted:
            source = args.dest / names[0]
            listed = (source if source.is_file() else DATA / names[0]).read_text(encoding="utf-8")
            projects = [line for line in listed.splitlines() if line and not line.startswith("#")]
            text = top_modules(transport, projects, datetime.now(UTC).date())
            (args.dest / names[2]).write_text(text, encoding="utf-8")
            print(f"wrote {args.dest / names[2]}")
    except (RefreshFailed, KeyError, ValueError, tarfile.TarError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
