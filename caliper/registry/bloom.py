"""Bloom filters over the names of a package registry.

A filter answers "is this name registered" offline. A false positive hides a
hallucinated package, so the target rate is 1e-6. The structure has no false negatives,
but the list it was built from can: only a miss in a ``complete`` filter means that the
name did not exist at the snapshot time.

File layout: magic, header length, JSON header, bit array, SHA-256 of everything
before it. A file that fails any check is unusable and counts as absent.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import tempfile
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

__all__ = ["DEFAULT_FP_RATE", "BloomError", "BloomFilter", "load_filter", "write_atomic"]

DEFAULT_FP_RATE = 1e-6
FORMAT_VERSION = 1
_MAGIC = b"CALBLOOM"
_LENGTH = struct.Struct("<I")
_DIGEST_BYTES = hashlib.sha256().digest_size
_MAX_FILE_BYTES = 256 * 1024 * 1024
_MAX_HASHES = 64
_LOW = (1 << 64) - 1


class BloomError(Exception):
    """The file is not a usable filter."""


def write_atomic(path: Path, data: bytes) -> None:
    """Replace ``path`` so that readers see the old file or the new one, never a part."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        staged = Path(temporary)
        staged.chmod(0o644)
        staged.replace(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _positions(name: str, m: int) -> tuple[int, int]:
    digest = hashlib.blake2b(name.encode("utf-8", "surrogatepass"), digest_size=16).digest()
    value = int.from_bytes(digest, "little")
    return (value & _LOW) % m, (value >> 64) % m


@dataclass(frozen=True)
class BloomFilter:
    ecosystem: str
    count: int
    fp_rate: float
    snapshot: datetime
    """When the registry listing the filter was built from was taken."""
    m: int
    k: int
    bits: bytes
    source: str = ""
    complete: bool = False
    """The registry itself listed the names, so a missing one did not exist."""

    @classmethod
    def build(
        cls,
        names: Collection[str],
        *,
        ecosystem: str,
        snapshot: datetime,
        fp_rate: float = DEFAULT_FP_RATE,
        source: str = "",
        complete: bool = False,
    ) -> BloomFilter:
        """Build a filter; ``names`` must already be normalised for the ecosystem."""
        if not 0 < fp_rate < 1:
            raise ValueError("fp_rate must be between 0 and 1")
        if snapshot.tzinfo is None:
            raise ValueError("snapshot must be timezone aware")
        count = len(names)
        m = max(64, math.ceil(-max(count, 1) * math.log(fp_rate) / math.log(2) ** 2))
        m = (m + 7) // 8 * 8
        k = min(_MAX_HASHES, max(1, round(m / max(count, 1) * math.log(2))))
        # One byte per bit while filling: several times faster than shifting in Python.
        cells = bytearray(m)
        rounds = range(k)
        for name in names:
            x, y = _positions(name, m)
            for i in rounds:
                cells[x] = 1
                x += y
                if x >= m:
                    x -= m
                y += i
                if y >= m:
                    y %= m
        digits = cells.translate(bytes.maketrans(b"\x00\x01", b"01"))
        del cells
        digits.reverse()
        bits = int(digits, 2).to_bytes(m // 8, "little")  # linear for base 2
        return cls(
            ecosystem, count, fp_rate, snapshot.astimezone(UTC), m, k, bits, source, complete
        )

    def __contains__(self, name: str) -> bool:
        m, bits = self.m, self.bits
        x, y = _positions(name, m)
        for i in range(self.k):
            if not bits[x >> 3] & (1 << (x & 7)):
                return False
            x = (x + y) % m
            y = (y + i) % m
        return True

    def to_bytes(self) -> bytes:
        header = json.dumps(
            {
                "format": FORMAT_VERSION,
                "ecosystem": self.ecosystem,
                "count": self.count,
                "fp_rate": self.fp_rate,
                "snapshot": self.snapshot.isoformat(),
                "m": self.m,
                "k": self.k,
                "source": self.source,
                "complete": self.complete,
            },
            sort_keys=True,
        ).encode()
        body = b"".join((_MAGIC, _LENGTH.pack(len(header)), header, self.bits))
        return body + hashlib.sha256(body).digest()

    @classmethod
    def from_bytes(cls, data: bytes) -> BloomFilter:
        start = len(_MAGIC) + _LENGTH.size
        if len(data) < start + _DIGEST_BYTES or not data.startswith(_MAGIC):
            raise BloomError("not a filter file")
        view = memoryview(data)
        if hashlib.sha256(view[:-_DIGEST_BYTES]).digest() != data[-_DIGEST_BYTES:]:
            raise BloomError("checksum mismatch")
        (length,) = _LENGTH.unpack_from(data, len(_MAGIC))
        try:
            header = json.loads(data[start : start + length])
            if header["format"] != FORMAT_VERSION:
                raise BloomError(f"unsupported format version {header['format']}")
            m, k = int(header["m"]), int(header["k"])
            snapshot = datetime.fromisoformat(header["snapshot"])
            bits = bytes(view[start + length : -_DIGEST_BYTES])
            if m <= 0 or m % 8 or len(bits) != m // 8 or not 0 < k <= _MAX_HASHES:
                raise BloomError("inconsistent header")
            if snapshot.tzinfo is None:
                raise BloomError("snapshot has no timezone")
            return cls(
                ecosystem=str(header["ecosystem"]),
                count=int(header["count"]),
                fp_rate=float(header["fp_rate"]),
                snapshot=snapshot,
                m=m,
                k=k,
                bits=bits,
                source=str(header.get("source", "")),
                complete=header.get("complete") is True,
            )
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise BloomError(f"bad header: {exc}") from exc

    def save(self, path: Path) -> None:
        write_atomic(path, self.to_bytes())

    @classmethod
    def load(cls, path: Path) -> BloomFilter:
        try:
            with path.open("rb") as handle:
                data = handle.read(_MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise BloomError(f"cannot read: {exc.strerror}") from exc
        if len(data) > _MAX_FILE_BYTES:
            raise BloomError("file too large")
        return cls.from_bytes(data)


def load_filter(path: Path, ecosystem: str) -> BloomFilter | None:
    """The filter at ``path``, or None when it is missing, damaged or for another registry."""
    try:
        found = BloomFilter.load(path)
    except BloomError:
        return None
    return found if found.ecosystem == ecosystem else None
