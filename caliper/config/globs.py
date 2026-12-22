"""Path globs used by policy, language profiles and architecture contracts.

Syntax, matched against repository-relative POSIX paths:

* ``*`` any characters except ``/``; ``?`` one character except ``/``.
* ``**`` as a whole segment matches any number of directories (including none).
* ``[abc]``, ``[!abc]`` character classes; ``{a,b}`` alternatives.
* A pattern without ``/`` matches the file name at any depth; a pattern with ``/``
  is anchored at the repository root.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache


def _translate(pattern: str) -> str:
    out: list[str] = []
    i, n, braces = 0, len(pattern), 0
    while i < n:
        char = pattern[i]
        if char == "*":
            if pattern.startswith("**", i):
                whole_segment = (i == 0 or pattern[i - 1] == "/") and (
                    i + 2 == n or pattern[i + 2] == "/"
                )
                if not whole_segment:
                    raise ValueError(f"'**' must be a whole path segment in glob {pattern!r}")
                if i + 2 == n:
                    if out and out[-1] == "/":
                        out[-1] = "(?:/.*)?"
                    else:
                        out.append(".*")
                    i += 2
                else:
                    out.append("(?:.*/)?")
                    i += 3
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            end = pattern.find("]", i + 2)
            if end < 0:
                raise ValueError(f"unterminated '[' in glob {pattern!r}")
            body = pattern[i + 1 : end]
            negate = body[:1] in ("!", "^")
            body = body[1:] if negate else body
            body = body.replace("\\", "\\\\").replace("[", "\\[")
            out.append(f"[^/{body}]" if negate else f"[{body}]")
            i = end
        elif char == "{":
            braces += 1
            out.append("(?:")
        elif char == "}":
            if not braces:
                raise ValueError(f"unbalanced '}}' in glob {pattern!r}")
            braces -= 1
            out.append(")")
        elif char == "," and braces:
            out.append("|")
        elif char == "/":
            out.append("/")
        else:
            out.append(re.escape(char))
        i += 1
    if braces:
        raise ValueError(f"unterminated '{{' in glob {pattern!r}")
    return "".join(out)


@lru_cache(maxsize=4096)
def compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a glob, raising ValueError for empty, absolute or malformed patterns."""
    if not pattern or not pattern.strip():
        raise ValueError("empty glob")
    if pattern.startswith("/") or "\\" in pattern or "\0" in pattern:
        raise ValueError(f"glob {pattern!r} must be a relative POSIX pattern")
    if ".." in pattern.split("/"):
        raise ValueError(f"glob {pattern!r} must not contain '..'")
    body = pattern.removeprefix("./")
    if body.endswith("/"):
        body += "**"
    prefix = "" if "/" in body else "(?:.*/)?"
    try:
        return re.compile(prefix + _translate(body), re.DOTALL)
    except re.error as exc:
        raise ValueError(f"invalid glob {pattern!r}: {exc}") from exc


def match_glob(path: str, pattern: str) -> bool:
    return compile_glob(pattern).fullmatch(path) is not None


def match_any(path: str, patterns: Iterable[str]) -> bool:
    return any(match_glob(path, pattern) for pattern in patterns)
