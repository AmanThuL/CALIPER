from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from caliper.engines import install

TOOL = b"#!/bin/sh\necho tool $@\n"


def tarball(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def zipped(entries: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, (data, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            bundle.writestr(info, data)
    return buffer.getvalue()


BIOME = tarball({"package/biome": TOOL, "package/README.md": b"ignored"})
PMD = zipped(
    {
        "pmd-1/bin/pmd": (b'#!/bin/sh\ncat "$(dirname "$0")/../lib/name"\n', 0o100755),
        "pmd-1/lib/name": (b"the real pmd\n", 0o100644),
    }
)


class Server:
    def __init__(self) -> None:
        self.files = {"https://host/biome.tgz": BIOME, "https://host/pmd.zip": PMD}
        self.requests: list[str] = []

    def __call__(self, url: str) -> io.BytesIO:
        self.requests.append(url)
        return io.BytesIO(self.files[url])


def spec(name: str, data: bytes) -> install.EngineSpec:
    zip_format = name == "pmd"
    return install.EngineSpec(
        name,
        "1",
        "zip" if zip_format else "tar",
        f"https://host/{name}.{'zip' if zip_format else 'tgz'}",
        hashlib.sha256(data).hexdigest(),
        member="" if zip_format else "package/biome",
        root="pmd-1" if zip_format else "",
    )


@pytest.fixture
def server(monkeypatch) -> Server:
    fake = Server()
    monkeypatch.setattr(install, "_open", fake)
    return fake


def files(home: Path) -> list[str]:
    return sorted(p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file())


def test_installs_only_the_binary_and_is_idempotent(tmp_path, server) -> None:
    pinned = spec("biome", BIOME)
    assert install.check(pinned, tmp_path) == "not installed"
    assert install.install(pinned, tmp_path) is True
    assert files(tmp_path) == ["bin/biome", "installed/biome.json"]
    assert (tmp_path / "bin" / "biome").stat().st_mode & stat.S_IXUSR
    assert install.check(pinned, tmp_path) is None
    assert install.install(pinned, tmp_path) is False
    assert len(server.requests) == 1


def test_zip_keeps_the_tree_and_the_launcher_wrapper_works(tmp_path, server) -> None:
    assert install.install(spec("pmd", PMD), tmp_path)
    done = subprocess.run(
        [tmp_path / "bin" / "pmd"], capture_output=True, text=True, timeout=10, check=True
    )
    assert done.stdout == "the real pmd\n"


def test_a_modified_or_outdated_install_is_replaced(tmp_path, server) -> None:
    pinned = spec("biome", BIOME)
    install.install(pinned, tmp_path)
    (tmp_path / "bin" / "biome").write_bytes(b"tampered")
    assert install.check(pinned, tmp_path) == "bin/biome was modified"
    assert install.install(pinned, tmp_path)
    assert (tmp_path / "bin" / "biome").read_bytes() == TOOL

    newer = tarball({"package/biome": TOOL + b"# 2\n"})
    server.files[pinned.url] = newer
    upgraded = install.EngineSpec(
        "biome", "2", "tar", pinned.url, hashlib.sha256(newer).hexdigest(), member="package/biome"
    )
    assert install.check(upgraded, tmp_path) == "1 is installed, 2 is pinned"
    assert install.install(upgraded, tmp_path)
    assert install.check(upgraded, tmp_path) is None


def test_checksum_mismatch_unpacks_nothing(tmp_path, server) -> None:
    server.files["https://host/biome.tgz"] = tarball({"package/biome": b"evil"})
    with pytest.raises(install.InstallError, match="checksum mismatch"):
        install.install(spec("biome", BIOME), tmp_path)
    assert files(tmp_path) == []


@pytest.mark.parametrize(
    "entries",
    [
        {"pmd-1/../../escape": (b"x", 0o100644)},
        {"/etc/escape": (b"x", 0o100644)},
        {"elsewhere/file": (b"x", 0o100644)},
        {"pmd-1/link": (b"/etc/passwd", stat.S_IFLNK | 0o777)},
        {"pmd-1\\..\\escape": (b"x", 0o100644)},
        {"pmd-1/lib/only": (b"x", 0o100644)},
    ],
    ids=["traversal", "absolute", "outside-root", "symlink", "backslash", "no-launcher"],
)
def test_unsafe_or_unexpected_archives_are_rejected(tmp_path, server, entries) -> None:
    data = zipped(entries)
    server.files["https://host/pmd.zip"] = data
    home = tmp_path / "home"
    with pytest.raises(install.InstallError):
        install.install(spec("pmd", data), home)
    assert files(tmp_path) == []


@pytest.mark.parametrize(
    "data",
    [tarball({"package/other": b"x"}), b"not an archive"],
    ids=["no-member", "corrupt"],
)
def test_bad_tarballs_are_rejected(tmp_path, server, data: bytes) -> None:
    server.files["https://host/biome.tgz"] = data
    with pytest.raises(install.InstallError, match="cannot unpack"):
        install.install(spec("biome", data), tmp_path)


def test_only_https(tmp_path) -> None:
    with pytest.raises(install.InstallError, match="non-https"):
        install._open("http://host/file")


def test_the_shipped_lock_pins_every_platform() -> None:
    for key in ("linux-x64", "linux-arm64", "linux-x64-musl", "darwin-x64", "darwin-arm64"):
        specs = install.load_lock(key=key)
        assert set(specs) == {"biome", "pmd"}
        for pinned in specs.values():
            assert pinned is not None
            assert pinned.url.startswith("https://") and pinned.version in pinned.url
            assert len(pinned.sha256) == 64
    assert install.load_lock(key="plan9-mips")["biome"] is None


def test_unreadable_lock(tmp_path) -> None:
    bad = tmp_path / "lock.json"
    bad.write_text('{"engines": {"x": {}}}')
    with pytest.raises(install.InstallError, match="cannot read"):
        install.load_lock(bad)


def test_command_line(tmp_path, server, monkeypatch, capsys) -> None:
    lock = {
        "engines": {
            name: {
                "version": "1",
                "format": s.format,
                "member": s.member,
                "root": s.root,
                "platforms": {"any": {"url": s.url, "sha256": s.sha256}},
            }
            for name, s in (("biome", spec("biome", BIOME)), ("pmd", spec("pmd", PMD)))
        }
    }
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock))
    monkeypatch.setattr(install, "_lock_path", lambda: path)
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "home"))

    assert install.main(["--check"]) == 1
    assert install.main(["--only", "biome"]) == 0
    assert install.main(["--check", "--only", "biome"]) == 0
    assert install.main(["--check"]) == 1
    assert server.requests == ["https://host/biome.tgz"]
    assert install.main([]) == 0
    assert install.main(["--list"]) == 0
    assert "pmd 1" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        install.main(["--only", "nothing"])


def test_download_failure_is_reported_and_the_rest_continues(tmp_path, monkeypatch, capsys) -> None:
    def refuse(url: str) -> io.BytesIO:
        raise OSError("Tunnel connection failed: 403 Forbidden")

    monkeypatch.setattr(install, "_open", refuse)
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path))
    assert install.main([]) == 1
    assert capsys.readouterr().err.count("download failed") == 2


def test_every_image_of_the_dockerfile_is_pinned_by_digest() -> None:
    text = (Path(__file__).parents[2] / "build_tools/Dockerfile").read_text()
    defaults = dict(re.findall(r"^ARG (\w+)=(\S+)$", text, re.MULTILINE))
    images = [
        re.sub(r"\$\{(\w+)\}", lambda m: defaults[m[1]], image)
        for image in re.findall(r"^FROM (\S+)", text, re.MULTILINE)
    ]
    # A frontend named by "syntax" is an image as well.
    images += re.findall(r"^# *syntax *= *(\S+)", text, re.MULTILINE)
    assert len(images) >= 2
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", image) for image in images)
