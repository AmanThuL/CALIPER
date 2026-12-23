"""The interpreter a script without a file extension asks for."""

from __future__ import annotations

import posixpath
import re

_MAX_LINE = 1024
_VERSION = re.compile(r"[\d.]+$")
# What `env` takes before the program: options, some with a value of their own, and variables.
_ENV_WORDS = re.compile(
    r"(?:\s*(?:--(?:unset|chdir|argv0)[=\s]\s*\S+|--split-string[=\s]|--\S*|-[i0v]*[uCaP]\s*\S+"
    r"|-[i0v]*S|-[i0v]*(?!\S)|[A-Za-z_]\w*=\S*))*"
)


def interpreter_of(data: bytes) -> str | None:
    """Program named by the ``#!`` line, without directory and version, else None.

    ``#!/usr/bin/env -S uv run --script`` gives ``uv``.
    """
    if not data.startswith(b"#!"):
        return None
    line = data[2:_MAX_LINE].split(b"\n", 1)[0].decode("utf-8", "replace")
    words = line.split(None, 1)
    if words and posixpath.basename(words[0]) == "env":
        words = _ENV_WORDS.sub("", "".join(words[1:]), count=1).split()
    if not words:
        return None
    name = posixpath.basename(words[0]).lower()
    return _VERSION.sub("", name) or None
