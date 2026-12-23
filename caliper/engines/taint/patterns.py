"""What a value that matches a regular expression can contain.

Nothing is matched: the expressions come from the analysed code, and some of them would run
forever. Each part of an expression is asked which characters it accepts. What cannot be
read counts as accepting everything.
"""

from __future__ import annotations

import re
import string
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from functools import cache

# Characters that give a value another meaning than that of a name or number.
_MARKS = {
    "shell": ";|&$`<>'\"\\\n",
    "code": ";'\"`\\{[\n",
    "sql": ";'\"`\\(",
    "url": "/\\:@?#%.",
    "host": "/\\:@?#%",
    "markup": "<>\"'&`",
    "data": string.ascii_letters,
}
_DEFAULT_MARKS = ";|&$`<>'\"\\\n"
# One of these between two harmless words makes two commands of them.
_SHELL_OPERATORS = frozenset(";|&$`<>\n")

_PUNCTUATION = frozenset(string.punctuation)

_MAX_LENGTH = 2000
_PROBES = string.digits + string.ascii_letters + string.punctuation + " \n"
_TOKEN = re.compile(
    r"""(?sx)
      \\(?: [pPu]\{[^}]{0,40}\} | x[0-9a-fA-F]{2} | u[0-9a-fA-F]{4} | k<\w{1,80}> | . )
    | (?P<set> \[ (?:\\.|[^\]\\])*+ \]? )
    | (?P<around> \(\?<?[=!] )
    | (?P<flags> \(\?[a-zA-Z]+\) )
    | (?P<open> \( (?: \?(?::|P?<\w{1,80}>) )?+ (?!\?) )
    | (?P<repeat> (?: [*+?] | \{\d*,?\d*\} ) [?+]? )
    | .
    """
)
_ANCHORS = frozenset({"^", "$", "\\A", "\\Z", "\\z", "\\b", "\\B"})
_STARTS, _ENDS = frozenset({"^", "\\A"}), frozenset({"$", "\\Z", "\\z"})
_SCHEME = re.compile(r"^(?:\^|\\A)(?:https\??|\((?:\?:)?https\??\)):(?:\\?/){2}")
_HOST = re.compile(r"(?:\\[^/]|\[(?:\\.|[^\]\\])*+\]|[^/\\\[])*+(?=\\?/)")
# `example\.com` with whatever in front of it. A single label could be anybody's.
_FIXED_DOMAIN = re.compile(r"(?:^|\\\.|\)\??)[\w-]+(?:\\\.[\w-]+)+$")


def is_harmless(text: AbstractSet[str] | str, family: str) -> bool:
    """Whether a value made of these characters, in any order, does no harm to a sink."""
    found = frozenset(text)
    if family == "climbing":  # a path with `..` in it
        return not {"/", "."} <= found
    if family == "absolute":
        return "/" not in found
    letters = not found.isdisjoint(string.ascii_letters)
    if letters and ((family == "sql" and " " in found) or (family == "code" and "(" in found)):
        return False  # `1 or 1`, `exit()`
    return found.isdisjoint(_MARKS.get(family, _DEFAULT_MARKS))


@cache
def _members(part: str) -> frozenset[str] | None:
    """The characters that a set, an escape or a dot accepts; None if it cannot be read."""
    if part.startswith("["):
        # `[\w-.]` is fine in JavaScript, and Python warns of marks it may use one day.
        part = re.sub(r"(\\[wdsWDS])-(?!\])", r"\1\\-", part)
        body = re.sub(
            r"\\.|[\[&|~]", lambda m: m[0] if len(m[0]) > 1 else f"\\{m[0]}", part[1:], flags=re.S
        )
        part = f"[{body}"
    try:
        accepts = re.compile(part).fullmatch
    except (re.error, OverflowError):
        return None
    return frozenset(c for c in _PROBES if accepts(c))


@dataclass
class _Group:
    accepted: set[str] = field(default_factory=set)
    fixed: str = ""
    is_choice: bool = False

    def add(self, accepted: AbstractSet[str], fixed: str = "") -> None:
        self.accepted |= accepted
        self.fixed += fixed


def _behind_group(tokens: list[re.Match[str]], index: int) -> int:
    depth = 1
    while index < len(tokens) and depth:
        token = tokens[index]
        depth += token["open"] is not None or token["around"] is not None or token[0] == "("
        depth -= token[0] == ")"
        index += 1
    return index


def leaves_harmless(source: str, family: str, *, whole: bool = False, lines: bool = False) -> bool:
    """Whether every value that matches an expression is harmless in a kind of sink.

    ``whole``: the match covers the value even without anchors. ``lines``: ``^`` and ``$``
    also match inside of the value.
    """
    if len(source) > _MAX_LENGTH:
        return False
    if whole and not source.startswith(("^", "\\A")):
        source = "^" + source
    if family == "url" and not lines and (scheme := _SCHEME.match(source)):
        host = _HOST.match(source, scheme.end())
        if host is not None:  # what follows the host does not matter
            known = _FIXED_DOMAIN.search(host[0]) is not None
            return known and leaves_harmless(host[0], "host", whole=True)
    tokens = list(_TOKEN.finditer(source))
    lines |= any(t["flags"] and not {"m", "x"}.isdisjoint(t["flags"]) for t in tokens)
    tokens = [t for t in tokens if not t["flags"]]
    if not tokens:
        return False
    ends = tokens[0][0] in _STARTS and tokens[-1][0] in _ENDS
    if not whole and (lines or not ends):
        return False
    variable: list[frozenset[str]] = []
    fixed: set[str] = set()
    climbs = False
    groups = [_Group()]
    index = 0
    while index < len(tokens):
        token = tokens[index]
        text = token[0]
        index += 1
        if text in _ANCHORS or token["repeat"]:
            continue
        if token["around"]:  # it consumes nothing, so it can only restrict
            index = _behind_group(tokens, index)
        elif token["open"]:
            groups.append(_Group())
        elif text == "|":
            if len(groups) == 1 and not whole:
                return False
            groups[-1].is_choice = True
        elif text == ")" and len(groups) > 1:
            closed = groups.pop()
            groups[-1].add(closed.accepted, closed.fixed)
            follows = tokens[index]["repeat"] if index < len(tokens) else None
            # `(\s|\w)+` and `(\s\w+)*` are any words, `(,\s*\w+)*` is a list.
            separated = not closed.is_choice and not _PUNCTUATION.isdisjoint(closed.fixed)
            if follows and follows[0] != "?" and not separated:
                variable.append(frozenset(closed.accepted))
        else:
            members = _members(text) if text[0] in "[\\." else frozenset(text)
            if members is None or text in ("(", ")"):
                return False
            if len(members) == 1 and not token["set"]:
                climbs |= members == {"/"} and any("." in v for v in variable)
                fixed |= members
                groups[-1].add(members, "".join(members))
            else:
                variable.append(members)
                groups[-1].add(members)
    if len(groups) > 1:
        return False
    if family == "climbing":
        return not climbs and is_harmless(frozenset().union(*variable), family)
    if family == "shell" and variable and not _SHELL_OPERATORS.isdisjoint(fixed):
        return False
    return all(is_harmless(accepted, family) for accepted in variable)


__all__ = ["is_harmless", "leaves_harmless"]
