"""Installs the pinned external engines listed in ``engine/engines.lock.json``.

Downloads go through the proxy and CA settings of the environment, the SHA-256 is
verified before anything is unpacked, and only expected regular files are extracted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import ssl
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any

from caliper.engines.base import engine_home
from caliper.errors import CaliperError

__all__ = ["EngineSpec", "InstallError", "check", "install", "load_lock", "main", "platform_key"]

_MAX_BYTES = 1 << 30
_TIMEOUT_S = 60
_CA_VARIABLES = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")


class InstallError(CaliperError):
    """An engine could not be installed."""


@dataclass(frozen=True)
class EngineSpec:
    name: str
    version: str
    format: str
    """``tar``: one executable ``member``; ``zip``: a tree under ``root`` with a launcher."""
    url: str
    sha256: str
    member: str = ""
    root: str = ""
    requires: str = ""


def _lock_path() -> Path:
    package = Path(__file__).resolve().parents[1]
    checkout = package.parent / "engine" / "engines.lock.json"
    return checkout if checkout.is_file() else package / "_data" / "engines.lock.json"


def platform_key() -> str:
    system = {"linux": "linux", "darwin": "darwin"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}
    key = f"{system}-{arch.get(machine, machine)}"
    if (
        system == "linux"
        and platform.libc_ver()[0] != "glibc"
        and any(Path("/lib").glob("ld-musl*"))
    ):
        key += "-musl"
    return key


def load_lock(path: Path | None = None, *, key: str | None = None) -> dict[str, EngineSpec | None]:
    """Engines by name; None when there is no pinned build for this platform."""
    source = path or _lock_path()
    key = key or platform_key()
    try:
        data = json.loads(source.read_text("utf-8"))
        specs: dict[str, EngineSpec | None] = {}
        for name, entry in sorted(data["engines"].items()):
            download = entry["platforms"].get(key) or entry["platforms"].get("any")
            specs[name] = download and EngineSpec(
                name,
                entry["version"],
                entry["format"],
                download["url"],
                download["sha256"],
                entry.get("member", ""),
                entry.get("root", ""),
                entry.get("requires", ""),
            )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise InstallError(f"cannot read {source}: {exc}") from exc
    return specs


def _open(url: str) -> IO[bytes]:
    if not url.startswith("https://"):
        raise InstallError(f"refusing a non-https download: {url}")
    context = ssl.create_default_context()
    for variable in _CA_VARIABLES:
        if (path := os.environ.get(variable)) and Path(path).is_file():
            context.load_verify_locations(cafile=path)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(), urllib.request.HTTPSHandler(context=context)
    )
    response = opener.open(url, timeout=_TIMEOUT_S)
    if not response.geturl().startswith("https://"):
        response.close()
        raise InstallError(f"download was redirected away from https: {url}")
    return response


def _digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _download(spec: EngineSpec, target: Path) -> None:
    digest = hashlib.sha256()
    size = 0
    try:
        with _open(spec.url) as response, target.open("wb") as out:
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > _MAX_BYTES:
                    raise InstallError(f"{spec.name}: download exceeds {_MAX_BYTES} bytes")
                digest.update(chunk)
                out.write(chunk)
    except OSError as exc:
        raise InstallError(f"{spec.name}: download failed: {exc}") from exc
    if digest.hexdigest() != spec.sha256:
        raise InstallError(
            f"{spec.name}: checksum mismatch: expected {spec.sha256}, got {digest.hexdigest()}"
        )


def _write(source: IO[bytes], target: Path, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as out:
        shutil.copyfileobj(source, out)
    target.chmod(mode)


def _extract_member(spec: EngineSpec, archive: Path, scratch: Path) -> list[str]:
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember(spec.member)
        source = tar.extractfile(member) if member.isfile() else None
        if source is None or member.size > _MAX_BYTES:
            raise InstallError(f"{spec.name}: {spec.member!r} is not a regular file of sane size")
        with source:
            _write(source, scratch / "bin" / spec.name, 0o755)
    return [f"bin/{spec.name}"]


def _extract_tree(spec: EngineSpec, archive: Path, scratch: Path) -> list[str]:
    files = []
    with zipfile.ZipFile(archive) as bundle:
        entries = bundle.infolist()
        if sum(e.file_size for e in entries) > _MAX_BYTES:
            raise InstallError(f"{spec.name}: archive expands beyond {_MAX_BYTES} bytes")
        for entry in entries:
            name = PurePosixPath(entry.filename)
            mode = entry.external_attr >> 16
            if (
                name.is_absolute()
                or ".." in name.parts
                or "\\" in entry.filename
                or name.parts[:1] != (spec.root,)
                or stat.S_ISLNK(mode)
            ):
                raise InstallError(f"{spec.name}: unsafe archive entry {entry.filename!r}")
            if entry.is_dir():
                continue
            with bundle.open(entry) as source:
                _write(source, scratch / name, 0o755 if mode & 0o111 else 0o644)
            files.append(str(name))
    launcher = f"{spec.root}/bin/{spec.name}"
    if launcher not in files:
        raise InstallError(f"{spec.name}: archive has no {launcher}")
    # A symlink would break the launcher, which locates its files from its own path.
    wrapper = scratch / "bin" / spec.name
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    wrapper.write_text(f'#!/bin/sh\nexec "$(dirname "$0")/../{launcher}" "$@"\n', "utf-8")
    wrapper.chmod(0o755)
    return [*files, f"bin/{spec.name}"]


def _marker(spec: EngineSpec, home: Path) -> Path:
    return home / "installed" / f"{spec.name}.json"


def check(spec: EngineSpec, home: Path) -> str | None:
    """Why the pinned engine is not installed intact, None when it is."""
    try:
        record: dict[str, Any] = json.loads(_marker(spec, home).read_text("utf-8"))
        files: dict[str, str] = record["files"]
        if record["version"] != spec.version or record["sha256"] != spec.sha256:
            return f"{record['version']} is installed, {spec.version} is pinned"
        for name, expected in files.items():
            if _digest(home / name) != expected:
                return f"{name} was modified"
    except FileNotFoundError:
        return "not installed"
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return f"installation record is unreadable: {exc}"
    return None


def install(spec: EngineSpec, home: Path) -> bool:
    """Install one engine; False if it already was."""
    if check(spec, home) is None:
        return False
    home.mkdir(parents=True, exist_ok=True)
    extract = {"tar": _extract_member, "zip": _extract_tree}.get(spec.format)
    if extract is None:
        raise InstallError(f"{spec.name}: unknown archive format {spec.format!r}")
    with tempfile.TemporaryDirectory(prefix=".install-", dir=home) as scratch:
        work = Path(scratch)
        archive = work / "archive"
        _download(spec, archive)
        tree = work / "tree"
        try:
            files = extract(spec, archive, tree)
        except (tarfile.TarError, zipfile.BadZipFile, KeyError, OSError) as exc:
            raise InstallError(f"{spec.name}: cannot unpack: {exc}") from exc
        record = {
            "version": spec.version,
            "sha256": spec.sha256,
            "files": {name: _digest(tree / name) for name in sorted(files)},
        }
        _marker(spec, home).unlink(missing_ok=True)
        (home / "bin").mkdir(exist_ok=True)
        if spec.root:
            shutil.rmtree(home / spec.root, ignore_errors=True)
            (tree / spec.root).replace(home / spec.root)
        (tree / "bin" / spec.name).replace(home / "bin" / spec.name)
        _marker(spec, home).parent.mkdir(exist_ok=True)
        _marker(spec, home).write_text(json.dumps(record, indent=2) + "\n", "utf-8")
    return True


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="install-engines",
        description="Install the pinned external engines into the engine directory "
        "($CALIPER_ENGINE_DIR, or engine/ of a source checkout).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify, install nothing")
    mode.add_argument("--list", action="store_true", help="show the pinned engines")
    parser.add_argument("--only", metavar="NAMES", help="comma separated engine names")
    args = parser.parse_args(argv)
    try:
        specs = load_lock()
        names = sorted(specs)
        if args.only is not None:
            names = sorted({n.strip() for n in args.only.split(",") if n.strip()})
            if unknown := sorted(set(names) - set(specs)):
                parser.error(f"unknown engine(s): {', '.join(unknown)}")
        home = engine_home()
    except InstallError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    status = 0
    for name in names:
        spec = specs[name]
        if spec is None:
            print(f"{name}: no pinned build for {platform_key()}", file=sys.stderr)
            status = 1
        elif args.list:
            state = check(spec, home) or "installed"
            print(f"{name} {spec.version} ({platform_key()}): {state}\n  {spec.url}")
        elif args.check:
            problem = check(spec, home)
            print(f"{name} {spec.version}: {problem or 'ok'}")
            status = status or int(problem is not None)
        else:
            try:
                done = install(spec, home)
            except InstallError as exc:
                print(f"error: {exc}", file=sys.stderr)
                status = 1
                continue
            print(
                f"{name} {spec.version}: {'installed' if done else 'already installed'} in {home}"
            )
            if spec.requires and shutil.which(spec.requires) is None:
                print(f"warning: {name} needs {spec.requires} on PATH", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
