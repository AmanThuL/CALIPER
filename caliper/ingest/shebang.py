"""The interpreter a script without a file extension asks for."""

from __future__ import annotations

import posixpath
import re

_MAX_LINE = 1024
_VERSION = re.compile(r"[\d.]+$")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")


def interpreter_of(data: bytes) -> str | None:
    """Program named by the ``#!`` line, without directory and version, else None.

    ``#!/usr/bin/env -S uv run --script`` gives ``uv``.
    """
    if not data.startswith(b"#!"):
        return None
    line = data[2:_MAX_LINE].split(b"\n", 1)[0].decode("utf-8", "replace")
    words = line.split()
    if words and posixpath.basename(words[0]) == "env":
        words = [w for w in words[1:] if not (w.startswith("-") or _ASSIGNMENT.match(w))]
    if not words:
        return None
    name = posixpath.basename(words[0]).lower()
    return _VERSION.sub("", name) or None
