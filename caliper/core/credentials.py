"""Secrets that only the text around them gives away: `API_KEY=... pytest`, `login("bob", ...)`.

`engines.secrets` knows the formats of providers and assignments of quoted values. Reports
also quote commands, comparisons and calls, where nothing but a name says that a word is a
secret. Such a word is hidden if the name is one of a secret and the word can be a value:
not a variable, a flag, a number, a path or a plain word where one may stand.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator

from caliper.engines.secrets import (
    _KEYWORDS,
    _NOT_A_SECRET_NAME,
    _URL_PASSWORD,
    _looks_random,
)

__all__ = ["find", "hide", "hider"]

_NAME = rf"(?P<name>{_KEYWORDS})(?P<suffix>[A-Za-z0-9_\-]{{0,40}})"
_STRING = r"[bfru]{0,2}\\?(?P<quote>[\"'`]{1,3})(?P<value>[^\"'`\s]{4,512}?)\\?(?P=quote)"
_IS = r"(?P<by>[=!]==?|:=|=>|[:=,]|\bis\b(?: not\b)?)"
_LOGIN = r"(?:log_?in|sign_?in|auth(?:enticate|orize)?(?=[_(])|(?:create|register|add)_?user)"

_WORD = (
    r"(?P<quote>[\"']?)(?P<value>(?<=[\"'])[^\"'\n]{1,512}?|[^\s\"'`(){}<>|;&\\]{1,512})"
    r"\\?(?P=quote)"
)

# Shell: a word is a literal there, so an environment variable with the right name is enough.
_ENVIRONMENT = re.compile(
    rf"(?<![\w$.({{\[-])(?P<all>[A-Z][A-Z0-9_]{{1,60}})=\\?{_WORD}(?=[\s;&|\"'`\\]|\Z)"
)
_OPTION = re.compile(
    rf"(?i)(?<![\w-])--?(?P<no>no-)?[a-z0-9\-]{{0,40}}?{_NAME}(?P<by>=|[ \t]{{1,4}})\\?"
    rf"{_WORD}(?=[\s;&|\"'`,\])\\]|\Z)"
)
_USER_OPTION = re.compile(
    r"\bcurl\b[^\n|;&]{0,300}?[ \t](?:-u|--user|--proxy-user)[ =]?[\"']?[^\s:\"'$]{1,100}:"
    r"(?P<value>[^\s\"'`$|;&]{1,512})"
)
_BEARER = re.compile(r"(?i)\bbearer[ \t]{1,4}(?P<value>[\w.~+/=\-]{8,2000})")
# Code: `password == "..."`, `p["token"] === '...'`, `fill("password", "...")`.
_NAMED = re.compile(rf"(?i){_NAME}\\?[\"'`]?[)\]]{{0,2}}[ \t]{{0,4}}{_IS}[ \t]{{0,4}}\(?{_STRING}")
_NAMED_AFTER = re.compile(rf"(?i){_STRING}[ \t]{{0,4}}[=!]==?[ \t]{{0,4}}[\w.]{{0,60}}?{_NAME}")
# A call that logs in: its literals, and what the result is compared with.
_CALL = re.compile(
    rf"(?i)(?:{_LOGIN}|pass(?:word|wd)|credential|secret)\w{{0,40}}\([^()\n]{{1,400}}\)"
    rf"(?:\)?[ \t]{{0,4}}(?:[=!]==?|\.\w{{2,20}}\()[ \t]{{0,4}}{_STRING})?"
)
_LITERAL = re.compile(r"(?P<quote>[\"'`])(?P<value>(?:(?!(?P=quote)).)*?)\\?(?P=quote)")

# A word at the end of a text, or in front of the mark that something was left out.
_CUT = re.compile(r"(?<![^\s\"'`=:(])[^\s\"'`=:(\u2026]{8,512}?(?=\.\.\.|\u2026|\Z)")

_FLAG = re.compile(r"(?i)(?:true|false|yes|no|on|off|none|null|undefined|inherit|auto|\d{1,3})\Z")
_REFERENCE = re.compile(r"[$%{<\[]|(?:id|env|type|src)=|[.~]{0,2}(?:/[a-z0-9_.\-]+)+/?\Z")
_PASSWORD = re.compile(r"(?i)pass|pwd|secret|credential")


def _is_value(name: str, value: str) -> bool:
    """Whether a word that stands for a literal can be the value of a secret."""
    if _FLAG.match(value) or _REFERENCE.match(value):
        return False
    return bool(_PASSWORD.search(name)) or not value.isdigit()  # not MAX_TOKENS=100000


def _environment(found: re.Match[str]) -> bool:
    named = re.search(_NAME, found["all"], re.IGNORECASE)
    return (
        named is not None
        and not _NOT_A_SECRET_NAME.search(named["suffix"])
        and _is_value(named["name"], found["value"])
        # That is a keyword argument of a call.
        and not re.fullmatch(r"[A-Za-z_][\w.]*,", found["value"])
    )


def _option(found: re.Match[str]) -> bool:
    name, value = found["name"], found["value"]
    if _NOT_A_SECRET_NAME.search(found["suffix"]) or not _is_value(name, value):
        return False
    if found["by"] == "=" or found["quote"]:
        return True
    # After a blank the word may be another option or the next word of a sentence.
    mixed = re.search(r"\d", value) and re.search(r"[A-Za-z]", value)
    return not (found["no"] or found["suffix"] or value.startswith("-")) and bool(mixed)


def _named(found: re.Match[str]) -> bool:
    name, value = found["name"], found["value"]
    if _NOT_A_SECRET_NAME.search(found["suffix"]) or not _is_value(name, value):
        return False
    # Tokens may belong to a language, and lists name fields: a mere word is no secret.
    if _PASSWORD.search(name) and found.groupdict().get("by") != ",":
        return re.search(r"[^A-Za-z_\-]", value) is not None
    return _looks_random(value)


def _random(found: re.Match[str]) -> bool:
    return _looks_random(found["value"])


_RULES: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], bool]], ...] = (
    (_ENVIRONMENT, _environment),
    (_OPTION, _option),
    (_USER_OPTION, lambda found: not found["value"].isdigit()),
    (_BEARER, _random),
    (_NAMED, _named),
    (_NAMED_AFTER, _named),
    (_URL_PASSWORD, _random),
)


def _spans(text: str) -> Iterator[tuple[int, int]]:
    for pattern, holds in _RULES:
        for found in pattern.finditer(text):
            if holds(found):
                yield found.span("value")
    for call in _CALL.finditer(text):
        for found in _LITERAL.finditer(text, *call.span()):
            if _random(found) and " " not in found["value"]:
                yield found.span("value")


def find(text: str) -> set[str]:
    """Secrets in quoted source that are unmistakable wherever else they stand."""
    return {value for a, b in _spans(text) if _looks_random(value := text[a:b])}


def hide(text: str) -> str:
    """Quoted source without the secrets that its names give away."""
    pieces, last = [], 0
    for start, end in sorted(_spans(text)):
        if start >= last:
            pieces += [text[last:start], "[REDACTED]"]
            last = end
    return "".join([*pieces, text[last:]])


def hider(values: Iterable[str]) -> Callable[[str], str]:
    """A filter for values found elsewhere, also where a text was cut off inside one."""
    known = sorted(set(values), key=lambda v: (-len(v), v))
    whole = re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(map(re.escape, known))})(?![A-Za-z0-9])")

    def cut(found: re.Match[str]) -> str:
        return "[REDACTED]" if any(v.startswith(found[0]) for v in known) else found[0]

    return lambda text: _CUT.sub(cut, whole.sub("[REDACTED]", text))
