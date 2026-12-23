"""Native secret scanner, plus the finding model shared by the security engines.

Every text file in scope is scanned, not only source. A match is *verified* when the value
carries structure that can be checked offline (a checksum, a key block that parses, a
serialised token that decodes). Those formats are looked for in the bytes of every file,
whatever its encoding, size or exclusion, in file names, and in versions that only the
commits of a pull request hold: a live credential is one wherever it is.

No in-repo allowlist or suppression comment is honoured, and a secret value never leaves
this module: findings carry a truncated salted digest and a redacted snippet.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import hashlib
import json
import math
import re
import time
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from enum import StrEnum
from itertools import chain, islice, pairwise
from typing import TYPE_CHECKING, Literal

from caliper.engines.base import EngineResult, EngineStatus
from caliper.ingest.snapshot import GitSnapshot, Snapshot
from caliper.schema.v1_1 import Confidence, Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = [
    "Level",
    "Location",
    "SecretsEngine",
    "SecurityData",
    "SecurityIssue",
    "quoted",
    "redact",
    "redact_tokens",
    "scan_bytes",
    "scan_text",
]

VERSION = "2"
MAX_SCAN_BYTES = 10_000_000
_SNIPPET_CHARS = 200
_MAX_LINE = 2_000
"""A match on a longer line, as in minified or binary files, is reported without the line."""
_DIGEST_SALT = b"caliper-secret\0"
_MAX_MATCHES = 1_000
"""Per file, the most severe first. The rest changes no verdict."""
_HEURISTIC_KINDS = frozenset({"credential-assignment", "url-password"})
"""Kinds recognised by the shape of the surrounding code, not by the value's own format."""


class Level(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Lower is more severe."""
        return list(Level).index(self)


Proof = Literal["taint", "verified-secret", "pattern"]


@dataclass(frozen=True)
class Location:
    path: str
    line: int
    end_line: int
    code: str
    """The source line, redacted."""


@dataclass(frozen=True)
class SecurityIssue:
    """One result of a security engine, before baseline filtering and deduplication."""

    engine: str
    rule: str
    cwe: int | None
    level: Level
    confidence: Confidence
    proof: Proof
    path: str
    line: int
    end_line: int
    message: str
    remediation: str
    snippet: str
    trace: tuple[Location, ...] = ()
    """Taint path, source first and sink last."""
    digest: str = ""
    """Identifies a secret value without revealing it."""
    introduced: bool = False
    """New by construction, although no added line shows it: a file name, or a version of a
    file that only an earlier commit of the change holds."""


@dataclass
class SecurityData:
    issues: list[SecurityIssue] = field(default_factory=list)
    baseline: list[SecurityIssue] | None = None
    """Results of the base versions of the changed files; None when the engine has none."""
    files: list[str] = field(default_factory=list)
    """Head files that were actually analysed."""


# -- verification ------------------------------------------------------------

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _base62(number: int, width: int) -> str:
    digits = ""
    while number:
        number, remainder = divmod(number, 62)
        digits = _BASE62[remainder] + digits
    return digits.rjust(width, _BASE62[0])


def _crc_checked(token: str) -> bool:
    """GitHub and npm tokens: the last six characters are the CRC32 of the random part."""
    body = token.split("_", 1)[1]
    return _base62(zlib.crc32(body[:-6].encode()), 6) == body[-6:]


def _varint(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[at]
        value |= (byte & 0x7F) << shift
        at += 1
        if byte < 0x80:
            return value, at
        shift += 7
        if shift > 28:
            raise ValueError("oversized varint")


def _pypi_macaroon(token: str) -> bool:
    """A version 2 macaroon located at PyPI whose packets end exactly in a signature."""
    encoded = token.removeprefix("pypi-")
    try:
        data = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if data[0] != 2:
            return False
        at, fields = 1, []
        while at < len(data):
            kind, at = _varint(data, at)
            if kind == 0:
                continue
            size, at = _varint(data, at)
            if at + size > len(data):
                return False
            fields.append((kind, data[at : at + size]))
            at += size
    except (ValueError, IndexError, binascii.Error):
        return False
    return (
        len(fields) >= 3
        and fields[0] in ((1, b"pypi.org"), (1, b"test.pypi.org"))
        and fields[-1][0] == 6
        and len(fields[-1][1]) == 32
    )


def _der_element(data: bytes, at: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of a definite-length DER element."""
    tag, length = data[at], data[at + 1]
    at += 2
    if length & 0x80:
        count = length & 0x7F
        if not 0 < count <= 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[at : at + count], "big")
        at += count
    if at + length > len(data):
        raise ValueError("truncated DER element")
    return tag, at, at + length


def _private_key_der(data: bytes) -> bool:
    """PKCS#1, PKCS#8, SEC1 or DSA: a SEQUENCE opening with a version INTEGER."""
    try:
        tag, start, end = _der_element(data, 0)
        if tag != 0x30 or end != len(data):
            return False
        tag, value, after = _der_element(data, start)
        if tag != 0x02 or data[value:after] not in (b"\x00", b"\x01"):
            return False
        _, _, last = _der_element(data, after)
    except (ValueError, IndexError):
        return False
    return last <= end


def _openssh_unencrypted(data: bytes) -> bool:
    return data.startswith(b"openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none")


_PEM_BEGIN = re.compile(r"-----BEGIN ((?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?)-----")
_PEM_MAX = 20_000
_PEM_HEADER = re.compile(r"^[A-Za-z][A-Za-z-]{0,30}:.*$", re.MULTILINE)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
# What continues a string in the next literal: adjacency, `+`, a comma or a backslash. The
# quotes themselves may be escaped, as in a notebook.
_JOIN = r"\\?[\"'`]\s*(?:[+,.\\]\s*)?\\?[\"'`]"
# Comment, quote and diff markers. `/` and `+` are base64 digits as well, so these two are
# only removed where the first line of the block shows that they are markers.
_LINE_MARK = re.compile(r"[\"'`\\]|^[ \t]*[*|>#;%-]*[ \t]*", re.MULTILINE)
_BLOCK_MARK = re.compile(r"[ \t]*(//+|\+)[ \t]*")


@dataclass(frozen=True)
class _KeyBlock:
    start: int
    end: int
    label: str
    content: str
    mark: str
    """Comment or diff marker in front of every line."""


def _key_blocks(text: str) -> Iterator[_KeyBlock]:
    """BEGIN lines with their END line. Linear: a block ends where the next one begins."""
    if "PRIVATE KEY" not in text:
        return
    for begin, following in pairwise(chain(_PEM_BEGIN.finditer(text), [None])):
        assert begin is not None
        first, marker = begin.end(), f"-----END {begin[1]}-----"
        limit = first + _PEM_MAX
        if following is not None:
            limit = min(limit, following.start())
        end = text.find(marker, first, limit + len(marker))
        if end < 0:
            continue
        lead = text[max(0, begin.start() - 40) : begin.start()].rpartition("\n")[2]
        mark = _BLOCK_MARK.fullmatch(lead)
        yield _KeyBlock(
            begin.start(), end + len(marker), begin[1], text[first:end], mark[1] if mark else ""
        )


def _pem_body(block: _KeyBlock) -> str:
    """The base64 payload of a key block that may sit in a comment or in string literals."""
    body = block.content.replace("\\r", "").replace("\\n", "\n")
    if block.mark:
        body = "\n".join(line.lstrip().removeprefix(block.mark) for line in body.split("\n"))
    body = re.sub(_JOIN, "\n", body)
    body = _LINE_MARK.sub("", body)
    return "".join(_PEM_HEADER.sub("", body).split())


def _pem_level(block: _KeyBlock) -> tuple[Level, bool, str] | None:
    """(level, verified, value) of a key block; None for placeholders and code."""
    body = _pem_body(block)
    if "BLOCK" in block.label:
        body = re.sub(r"=[A-Za-z0-9+/]{4}$", "", body)
    if len(body) < 64 or not _BASE64.fullmatch(body):
        return None
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (ValueError, binascii.Error):
        return Level.HIGH, False, body
    encrypted = "ENCRYPTED" in block.content or block.label.startswith("ENCRYPTED")
    verified = not encrypted and (_private_key_der(data) or _openssh_unencrypted(data))
    return (Level.CRITICAL if verified else Level.HIGH), verified, body


def _jwt(token: str) -> bool:
    header = token.split(".", 1)[0]
    try:
        decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    except (ValueError, binascii.Error):
        return False
    return isinstance(decoded, dict) and "alg" in decoded


# -- detectors ---------------------------------------------------------------


@dataclass(frozen=True)
class _Detector:
    kind: str
    hint: str
    """Substring every match contains; files without it skip the pattern."""
    pattern: re.Pattern[str]
    level: Level = Level.HIGH


def _bounded(pattern: str) -> re.Pattern[str]:
    # The letter of an escape such as `\n` is not part of the word before the value.
    return re.compile(rf"(?:(?<![A-Za-z0-9_\-])|(?<=\\[abfnrtv0]))(?:{pattern})(?![A-Za-z0-9_\-])")


def _detector(kind: str, hint: str, pattern: str, level: Level = Level.HIGH) -> _Detector:
    return _Detector(kind, hint, _bounded(pattern), level)


@dataclass(frozen=True)
class _Checksummed:
    """A format with offline verification. A value that passes is critical and verified."""

    kind: str
    prefix: str
    bounded: re.Pattern[str]
    """The value as a word of its own, for the unverified report."""
    anywhere: re.Pattern[str]
    """The value next to anything and split over string literals: the checksum decides."""
    verify: Callable[[str], bool]


def _checksummed(
    kind: str, prefix: str, digits: str, count: str, verify: Callable[[str], bool]
) -> _Checksummed:
    return _Checksummed(
        kind,
        prefix,
        _bounded(f"{prefix}[{digits}]{{{count}}}"),
        re.compile(f"{prefix}(?:(?:{_JOIN})?[{digits}]){{{count}}}"),
        verify,
    )


_CHECKSUMMED = (
    *(_checksummed("github-token", f"gh{c}_", "A-Za-z0-9", "36", _crc_checked) for c in "pousr"),
    _checksummed("npm-token", "npm_", "A-Za-z0-9", "36", _crc_checked),
    _checksummed("pypi-token", "pypi-AgE", r"A-Za-z0-9_\-", "50,1000", _pypi_macaroon),
)
_MAX_JOINS = 20
_DETECTORS = (
    *(_Detector(c.kind, c.prefix, c.bounded) for c in _CHECKSUMMED),
    _detector("github-fine-grained-token", "github_pat_", r"github_pat_[A-Za-z0-9_]{82}"),
    _detector("aws-access-key-id", "AKIA", r"AKIA[0-9A-Z]{16}"),
    _detector("aws-temporary-key-id", "ASIA", r"ASIA[0-9A-Z]{16}"),
    _detector("google-api-key", "AIza", r"AIza[0-9A-Za-z_\-]{35}"),
    _detector("google-oauth-secret", "GOCSPX-", r"GOCSPX-[0-9A-Za-z_\-]{28}"),
    *(
        _detector("slack-token", f"xox{c}-", rf"xox{c}-[0-9]{{6,}}-[0-9A-Za-z\-]{{10,200}}")
        for c in "abprs"
    ),
    _detector(
        "slack-webhook",
        "hooks.slack.com",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}",
    ),
    _detector("stripe-live-key", "_live_", r"(?:sk|rk)_live_[A-Za-z0-9]{24,200}"),
    _detector("stripe-test-key", "_test_", r"(?:sk|rk)_test_[A-Za-z0-9]{24,200}", Level.MEDIUM),
    _detector("gitlab-token", "glpat-", r"glpat-[0-9A-Za-z_\-]{20,64}"),
    _detector("sendgrid-key", "SG.", r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    _detector("twilio-api-key", "SK", r"SK[0-9a-f]{32}"),
    _detector("shopify-token", "shp", r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"),
    _detector("digitalocean-token", "dop_v1_", r"dop_v1_[a-f0-9]{64}"),
    _detector("huggingface-token", "hf_", r"hf_[A-Za-z]{34}"),
    _detector("anthropic-api-key", "sk-ant-", r"sk-ant-[a-z]{3,8}[0-9]{2}-[A-Za-z0-9_\-]{80,200}"),
    _detector(
        "openai-api-key",
        "T3BlbkFJ",
        r"sk-[A-Za-z0-9_\-]{10,200}T3BlbkFJ[A-Za-z0-9_\-]{10,200}",
    ),
    _detector("azure-storage-key", "AccountKey=", r"AccountKey=[A-Za-z0-9+/]{86}=="),
    _detector(
        "json-web-token",
        "eyJ",
        r"eyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{4,4000}\.[A-Za-z0-9_\-]{16,1000}",
        Level.MEDIUM,
    ),
)

_KEYWORDS = (
    r"(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key"
    r"|private[_\-]?key|auth[_\-]?key|credential)"
)
_QUOTED = re.compile(
    rf"(?i){_KEYWORDS}(?P<suffix>[A-Za-z0-9_\-]{{0,40}})\\?[\"'`]?\]?[ \t]{{0,8}}"
    # The type annotation of a variable or parameter may stand before the value.
    r"(?::[ \t]{0,4}[A-Za-z][\w.\[\]| ]{0,40}=|:=|=>|[:=])"
    # Quotes are escaped where the code sits in a string itself, as in a notebook.
    r"[ \t]{0,8}[bur]{0,2}\\?(?P<quote>[\"'`])(?P<value>[^\"'`\s]{8,512})(?P=quote)"
)
_UNQUOTED = re.compile(
    rf"(?im)^[ \t]{{0,40}}(?:export[ \t]+|ENV[ \t]+|ARG[ \t]+|-[ \t]+)?[A-Za-z0-9_.\-]{{0,60}}?"
    rf"{_KEYWORDS}(?P<suffix>[A-Za-z0-9_\-]{{0,40}})[ \t]{{0,8}}[:=][ \t]{{0,8}}"
    r"(?P<value>[^\s\"'`]{8,512})(?:[ \t]+#.*|[ \t]*)\r?$"
)
_URL_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.\-]{1,20}://[^/\s:@\"'`]{1,100}:(?P<value>[^/\s@\"'`]{6,200})"
    r"@(?P<host>[A-Za-z0-9._\-{}$<>\[\]]{1,200})"
)
# Names that hold a reference to a secret or facts about one, not the secret.
_NOT_A_SECRET_NAME = re.compile(
    r"(?i)[_\-]?(url|uri|endpoint|path|file|dir|name|field|header|param|type|regex|pattern"
    r"|prefix|suffix|label|message|error|expiry|expires?(_in)?|ttl|timeout|length|len|size"
    r"|count|hash|algorithm|env|var|id|ids|selector|placeholder|hint|title|class|iz(er|ed?)"
    r"|ref|reference|sha\d*|rev|revision|commit|digest|checksum|fingerprint|version|policy"
    r"|scope|rule|route)s?$"
)
_CONFIG_FILE = re.compile(
    r"(?i)(^|/)(\.env[^/]*|[^/]*\.(env|ini|cfg|conf|properties|ya?ml|toml|sh|tfvars)"
    r"|dockerfile[^/]*|\.npmrc|\.pypirc|\.netrc)$"
)
_DOC_FILE = re.compile(r"(?i)\.(md|mdx|rst|txt|adoc)$|(^|/)docs?/")
# Key files and fixtures have no language, so no language profile marks them as tests.
_SAMPLE_PATH = re.compile(
    r"(?i)(^|[/_.\-])(test(s|ing|data|utils?|keys?|server)?|e2e|specs?|fixtures?|examples?"
    r"|samples?|demos?|mocks?|vectors?|devenv|snakeoil|fake|dummy\w*)(?=[/_.\-]|$)"
)
# Body of a JSDoc comment: usage examples.
_DOC_COMMENT = re.compile(r"[ \t]*\*[ \t]")
# Full of digests and package names; only provider formats and key blocks are looked for.
_LOCK_FILE = re.compile(
    r"(?i)(^|/)([^/]*\.lock|[^/]*lock\.(json|ya?ml)|go\.sum|npm-shrinkwrap\.json)$"
)

# Interface texts: "password" is a label there, and its value a sentence.
_TRANSLATION = re.compile(r"(?i)(^|/)(i18n|l10n|locales?|translations?)/")

_PLACEHOLDER = re.compile(
    r"(?i)example|placeholder|change[_\-]?me|replace[_\-]?me|dummy|fake|sample|redacted"
    r"|your[_\-]|insert|xxxx|\*\*\*|\.\.\.|\$\{|\{\{|<[^>]*>|%[sd({]"
    r"|0123456789|1234567890|abcdefgh|(.)\1{7}"
)
# A body nobody issued, although its checksum may have been computed to match.
_FILLER = re.compile(r"(?i)0123456789|1234567890|abcdefgh|(.)\1{7}")
_DOC_EXAMPLES = frozenset(
    hashlib.sha256(value.encode()).hexdigest()
    for value in (
        # Published in vendor documentation.
        "AKIA" + "IOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
        "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a",
        "SflKxwRJSMeKKF2QT4fwpMeJf36P" + "Ok6yJV_adQssw5c",
    )
)
_PUBLIC_KEYS = frozenset(
    {
        # The insecure key pairs that Vagrant publishes for base boxes (RSA, Ed25519).
        "3ad8f14b04b634983ece3710397663e9213b3403fd2234868f7ae95e254fe906",
        "b8456d4446be077c2158e8a9317763295aae1ebde983013dc7be1a7e65946573",
    }
)
_LOCAL_HOSTS = re.compile(
    r"(?i)^(localhost|127\.|0\.0\.0\.0|\[::1\]|[^.]*$|.*\.(local|test|invalid|localdomain)$"
    r"|(.*\.)?example(\.(com|org|net))?$|.*[{}$<>])"
)


def _entropy(value: str) -> float:
    counts = (value.count(c) for c in set(value))
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts)


# Values of these shapes name or describe something; they are not the secret itself.
_NOT_SECRET_VALUE = re.compile(
    r"""(?x)
      ^[\[\](){}<>*&!|$%.#/\^,~-]                        # markup, references, paths, regexes
    | ^[a-z][a-z0-9+.\-]{1,20}://                          # URL; a password in one has its own rule
    | ^(?:env|arn|urn|file|data|vault|op|ssm):
    | \(\)|\)$                                             # a call
    | (?i:^(?:md5|sha1|sha224|sha256|sha384|sha512|blake2b?|pbkdf2\w*|bcrypt\w*|argon2\w*|scrypt|h1)[-:$=_])
    | ^v?\d+(?:\.[\dx*]+)+                                   # version
    | ^@?[\w./\-]+@[\^~<>=v]*\d                              # package@version, user@1host
    | ^[A-Z0-9_]+$                                          # constant name
    | ^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$                      # dotted module or attribute path
    | ^[\w./+*\-]+;\s?(?:q|v|version|charset|boundary|profile)=  # header value
    | [^\x00-\x7f]                                          # text in a language, not a key
    """
)
_WORD = re.compile(r"[^\W\d_]*\d{0,4}[^\W\d_]*|\d+")


def _is_name(value: str) -> bool:
    """Words and numbers joined by separators: a package, path, resource or identifier."""
    parts = [p for p in re.split(r"[\-_./:@*]+", value) if p]
    return len(parts) > 1 and all(_WORD.fullmatch(p) and _name_cased(p) for p in parts)


def _name_cased(part: str) -> bool:
    """Lower, upper, title or camel case with word-sized humps, not random mixing."""
    letters = re.sub(r"\d", "", part)
    humps = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", letters)
    return len(humps) < 2 or len(letters) / len(humps) >= 3


def _looks_random(value: str, *, min_length: int = 10, min_entropy: float = 3.0) -> bool:
    """A literal that reads like a credential rather than a word, name or reference."""
    if len(value) < min_length or _entropy(value) < min_entropy or _PLACEHOLDER.search(value):
        return False
    if _NOT_SECRET_VALUE.search(value) or _is_name(value):
        return False
    if "/" in value and _is_name(re.sub(r"[?*{}\[\]]", "", value)):  # route with parameters
        return False
    classes = (r"[^\W\d_]", r"\d", r"[^\w\-./:]")
    return sum(bool(re.search(c, value)) for c in classes) >= 2


@dataclass(frozen=True)
class _Match:
    kind: str
    level: Level
    verified: bool
    start: int
    end: int
    value: str


def _is_example(value: str) -> bool:
    candidates = (value, value.rsplit(".", 1)[-1])
    return any(hashlib.sha256(c.encode()).hexdigest() in _DOC_EXAMPLES for c in candidates)


def _verified_value(raw: str, verify: Callable[[str], bool]) -> tuple[str, int] | None:
    """The verified value at the start of ``raw`` and its length there.

    A format without a fixed length may run on into the next literal of a list.
    """
    ends = [m.start() for m in islice(re.finditer(_JOIN, raw), _MAX_JOINS)]
    for end in (*ends, len(raw)):
        value = re.sub(_JOIN, "", raw[:end])
        if verify(value):
            return value, end
    return None


def _verified_matches(text: str) -> Iterator[_Match]:
    """Checksummed tokens, wherever they start or end."""
    for format_ in _CHECKSUMMED:
        at = text.find(format_.prefix)
        while at >= 0:
            found = format_.anywhere.match(text, at)
            outcome = _verified_value(found.group(), format_.verify) if found else None
            size = len(format_.prefix)
            if outcome is not None:
                value, size = outcome
                if not _is_example(value) and not _FILLER.search(value):
                    yield _Match(format_.kind, Level.CRITICAL, True, at, at + size, value)
            at = text.find(format_.prefix, at + size)


def _provider_matches(text: str) -> Iterator[_Match]:
    for detector in _DETECTORS:
        if detector.hint not in text:
            continue
        for found in detector.pattern.finditer(text):
            value = found.group()
            if _is_example(value) or _PLACEHOLDER.search(value):
                continue
            if detector.kind == "json-web-token" and not _jwt(value):
                continue
            yield _Match(detector.kind, detector.level, False, *found.span(), value)


def _pem_matches(text: str) -> Iterator[_Match]:
    for block in _key_blocks(text):
        if (outcome := _pem_level(block)) is None:
            continue
        level, verified, value = outcome
        if hashlib.sha256(value.encode()).hexdigest() not in _PUBLIC_KEYS:
            yield _Match("private-key", level, verified, block.start, block.end, value)


def _heuristic_matches(text: str, path: str) -> Iterator[_Match]:
    if _LOCK_FILE.search(path) or _TRANSLATION.search(path):
        return
    patterns = [_QUOTED]
    if _CONFIG_FILE.search(path):
        patterns.append(_UNQUOTED)
    for pattern in patterns:
        for found in pattern.finditer(text):
            value = found["value"]
            # What the pattern cannot tell from the value: separators, an escaped quote.
            value = value.rstrip(",;") if pattern is _UNQUOTED else value.removesuffix("\\")
            if _NOT_A_SECRET_NAME.search(found["suffix"]) or _is_example(value):
                continue
            if _looks_random(value):
                span = (found.start("value"), found.start("value") + len(value))
                yield _Match("credential-assignment", Level.HIGH, False, *span, value)
    if "://" in text:
        for found in _URL_PASSWORD.finditer(text):
            value = found["value"]
            if _LOCAL_HOSTS.search(found["host"]) or _is_example(value):
                continue
            if re.match(r"\d{1,5},", value):  # a list of hosts and ports
                continue
            if _looks_random(value, min_length=6, min_entropy=2.0):
                span = found.span("value")
                yield _Match("url-password", Level.HIGH, False, *span, value)


def _matches(text: str, path: str, *, verified_only: bool = False) -> list[_Match]:
    """Non-overlapping matches: key blocks and provider formats win over heuristics."""
    sources = [_pem_matches(text), _verified_matches(text)]
    if not verified_only:
        sources += [_provider_matches(text), _heuristic_matches(text, path)]
    out: list[_Match] = []
    for match in chain.from_iterable(sources):
        if verified_only and not match.verified:
            continue
        at = bisect.bisect(out, match.start, key=lambda m: m.start)
        if (at == 0 or out[at - 1].end <= match.start) and (
            at == len(out) or out[at].start >= match.end
        ):
            out.insert(at, match)
    if len(out) > _MAX_MATCHES:
        out = sorted(out, key=lambda m: (m.level.rank, m.start))[:_MAX_MATCHES]
        out.sort(key=lambda m: m.start)
    return out


# -- redaction ---------------------------------------------------------------

_PEM_LINE = re.compile(r"(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----)[^\n]+")
# Lines of a key whose BEGIN line is outside the quoted text. The last one is short, and is
# recognised by its padding or by the END line.
_KEY_GAP = r"(?:\\[rn]|[^A-Za-z0-9+/=\n]{0,8}\n?[^A-Za-z0-9+/=\n]{0,8}){1,2}"
_KEY_LINES = re.compile(
    rf"[A-Za-z0-9+/]{{60,}}={{0,2}}(?:{_KEY_GAP}(?:[A-Za-z0-9+/]{{60,}}={{0,2}}"
    rf"|[A-Za-z0-9+/]{{2,}}={{1,2}}|[A-Za-z0-9+/]{{2,}}(?={_KEY_GAP}-----END)))*"
)
# Quoted text may be cut inside a value, which then no longer has the length of its format.
_CUT_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_|npm_|pypi-AgE|AKIA|ASIA|AIza|GOCSPX-|xox[abprs]-"
    r"|(?:sk|rk)_(?:live|test)_|glpat-|SG\.|shp(?:at|ca|pa|ss)_|dop_v1_|hf_|sk-|eyJ)"
    r"(?=[a-z]*[A-Z0-9])[A-Za-z0-9_\-]{4,}(?:\.[A-Za-z0-9_\-]+)*(?=\.\.\.|\u2026|(?P<end>\Z))"
)
_CUT_FROM = 200
"""A string this long may end where it was cut off without a mark."""


def _hide_key_lines(found: re.Match[str]) -> str:
    text = found.group()
    mixed = re.search("[a-z]", text) and re.search("[A-Z]", text) and re.search("[0-9]", text)
    return "[REDACTED]" if mixed and _entropy(text) > 4.5 else text


def redact_tokens(text: str) -> str:
    """``text`` without any value of a known format, verified or not, whole or cut off.

    Safe for any string of a report: it leaves words, paths, names and hex digests alone.
    """
    pieces, last = [], 0
    for block in _key_blocks(text):
        pieces += [text[last : block.start], "[REDACTED private key]"]
        last = block.end
    text = _PEM_LINE.sub(r"\1[REDACTED]", "".join([*pieces, text[last:]]))
    text = _KEY_LINES.sub(_hide_key_lines, text)
    for format_ in _CHECKSUMMED:
        if format_.prefix in text:
            text = format_.anywhere.sub("[REDACTED]", text)
    for detector in _DETECTORS:
        if detector.hint in text:
            text = detector.pattern.sub("[REDACTED]", text)
    long = len(text) >= _CUT_FROM
    return _CUT_TOKEN.sub(
        lambda m: "[REDACTED]" if long or m["end"] is None else m.group(),
        text,
    )


def redact(text: str) -> str:
    """Quoted source without anything that looks like a secret.

    Deliberately greedier than detection: placeholders and unverified shapes go too.
    """
    text = redact_tokens(text)
    for pattern in (_QUOTED, _UNQUOTED, _URL_PASSWORD):
        pieces, last = [], 0
        for found in pattern.finditer(text):
            start, end = found.span("value")
            pieces += [text[last:start], "[REDACTED]"]
            last = end
        text = "".join([*pieces, text[last:]])
    return text


def quoted(line: bytes) -> str:
    """One source line as evidence. Shortened only after redaction: half a secret that is
    cut off is no longer recognised as one."""
    return redact(line[:_MAX_LINE].decode("utf-8", "replace")).strip()[:_SNIPPET_CHARS]


# -- scanning ----------------------------------------------------------------


def _digest(value: str) -> str:
    return hashlib.sha256(_DIGEST_SALT + value.encode("utf-8", "replace")).hexdigest()[:16]


_REMEDIATION = (
    "Revoke and rotate the credential, remove it from the file and from history, and load it "
    "from the environment or a secret manager."
)


def scan_text(
    path: str, text: str, *, test: bool = False, verified_only: bool = False
) -> list[SecurityIssue]:
    """Every secret in one file, in file order.

    Heuristic results in tests, examples and documents are medium. A key block there is
    high rather than critical, since key pairs made for them are routinely committed. A
    provider token is live wherever it is.
    """
    matches = _matches(text, path, verified_only=verified_only)
    if not matches:
        return []
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    soft = test or bool(_SAMPLE_PATH.search(path) or _DOC_FILE.search(path))
    issues = []
    for match in matches:
        line = bisect.bisect_right(starts, match.start)
        end_line = bisect.bisect_right(starts, max(match.start, match.end - 1))
        level = match.level
        first = starts[line - 1]
        stop = starts[line] - 1 if line < len(starts) else len(text)
        if match.kind in _HEURISTIC_KINDS and (soft or _DOC_COMMENT.match(text, first)):
            level = Level.MEDIUM
        elif match.kind == "private-key" and soft and level is Level.CRITICAL:
            level = Level.HIGH
        what = match.kind.replace("-", " ")
        if match.kind == "private-key" or stop - first > _MAX_LINE:
            snippet = f"[REDACTED {what}]"
        else:
            source = text[first:stop].replace(match.value, "[REDACTED]")
            snippet = redact(source).strip()[:_SNIPPET_CHARS]
        issues.append(
            SecurityIssue(
                engine="secrets",
                rule=match.kind,
                cwe=798,
                level=level,
                confidence=Confidence.HIGH if match.verified else Confidence.MEDIUM,
                proof="verified-secret" if match.verified else "pattern",
                path=path,
                line=line,
                end_line=end_line,
                message=f"{'Verified' if match.verified else 'Possible'} {what} committed to the repository.",
                remediation=_REMEDIATION,
                snippet=snippet,
                digest=_digest(match.value),
            )
        )
    return issues


_BOMS = (
    # The UTF-32 mark starts with the UTF-16 one.
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)
_CONTROL = re.compile(rb"[\x01-\x08\x0e-\x1a\x1c-\x1f\x7f]")
_SNIFF = 8_000


def _decode(data: bytes) -> tuple[str | None, bool]:
    """Text of a file, None for binaries, and whether other bytes than UTF-8 are in it."""
    for mark, encoding in _BOMS:
        if data.startswith(mark):
            return data.decode(encoding, "replace"), True
    if b"\0" not in data:
        return data.decode("utf-8-sig", "replace"), False
    # A stray NUL, or UTF-16 or UTF-32 without a mark: ASCII is readable without the NULs.
    data = data.replace(b"\0", b"")
    if _CONTROL.search(data, 0, _SNIFF):
        return None, True
    return data.decode("utf-8", "replace"), True


def scan_bytes(
    path: str, data: bytes, *, test: bool = False, verified_only: bool = False
) -> list[SecurityIssue]:
    """Every secret in the bytes of one file.

    With ``verified_only``, and in files that are binary or huge, only what a checksum or
    the structure of a key proves.
    """
    if verified_only or len(data) > MAX_SCAN_BYTES:
        text, unusual = None, True
    else:
        text, unusual = _decode(data)
    issues = scan_text(path, text, test=test) if text is not None else []
    if unusual:
        # Also after decoding: a wrong byte order mark hides ASCII from the decoder.
        raw = data.replace(b"\0", b"").decode("latin-1")
        known = {i.digest for i in issues}
        found = scan_text(path, raw, test=test, verified_only=True)
        issues += [i for i in found if i.digest not in known]
    return issues


def _history(
    ctx: AnalysisContext, known: set[str], out_of_time: Callable[[], bool]
) -> list[SecurityIssue]:
    """Verified secrets that a commit of the change adds and a later one removes.

    The merged tree is clean, yet everyone who can fetch the branch can read the value. What
    is left to do, revoking it, only a person can confirm: high, not critical.
    """
    base, head = ctx.base, ctx.head
    if not isinstance(base, GitSnapshot):
        return []
    repo = base.repo
    tip = head.label if isinstance(head, GitSnapshot) else repo.resolve_commit("HEAD")
    commits = f"{base.label}..{tip}"
    listed = repo.output("rev-list", "--objects", commits).decode("utf-8", "surrogateescape")
    names: dict[str, str] = {}
    for record in listed.split("\n"):
        oid, _, name = record.partition(" ")
        if name:  # commits and root trees have none
            names[oid] = name
    if isinstance(head, GitSnapshot):
        for entry in head.entries().values():
            names.pop(entry.oid, None)
    kinds = repo.output(
        "cat-file",
        "--batch-check=%(objecttype)",
        input_data="".join(f"{o}\n" for o in names).encode(),
    ).split()
    found: dict[str, tuple[str, SecurityIssue]] = {}
    for (oid, path), kind in zip(names.items(), kinds, strict=True):
        if out_of_time():
            raise TimeoutError
        if kind != b"blob":
            continue
        if (data := repo.read_blob(oid)) is None:
            raise repo.missing_object(oid, path)
        for issue in scan_bytes(path, data, test=ctx.is_test(path), verified_only=True):
            if issue.digest not in known:
                found.setdefault(issue.digest, (oid, issue))
    if found:
        for path in base.files():  # moved around inside the change, but not new
            data = base.read(path) or b""
            for issue in scan_bytes(path, data, verified_only=True):
                found.pop(issue.digest, None)
    issues = []
    for oid, issue in found.values():
        log = repo.output("log", "--format=%H", f"--find-object={oid}", commits).split()
        commit = f"commit {log[-1].decode()[:12]}" if log else "an earlier commit"
        issues.append(
            replace(
                issue,
                level=Level.HIGH,
                line=1,
                end_line=1,
                introduced=True,
                message=f"Verified {issue.rule.replace('-', ' ')} in {commit} of this change, "
                "removed later: it can still be read in the history.",
                remediation="Revoke and rotate the credential. Then remove the commit from the "
                "branch, or have a person confirm that the value is no longer valid.",
            )
        )
    return issues


class SecretsEngine:
    name = "secrets"

    def run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        try:
            return self._run(ctx)
        except Exception as exc:  # A failure is a status, never "no findings".
            detail = f"{type(exc).__name__}: {exc}"[:500]
            return EngineResult(self.name, VERSION, EngineStatus.CRASHED, detail)

    def _run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        paths = ctx.scoped_files()
        if not paths and not ctx.links:
            return EngineResult(self.name, VERSION, EngineStatus.SKIPPED, "no file to scan")
        tests = ctx.policy.includes_tests("SVD")
        deadline = time.monotonic() + ctx.policy.engine(self.name).timeout_s
        data = SecurityData(baseline=[] if ctx.base is not None else None)

        def out_of_time() -> bool:
            return time.monotonic() > deadline

        def scan(snapshot: Snapshot, path: str) -> list[SecurityIssue]:
            if out_of_time():
                raise TimeoutError
            content = snapshot.read(path)
            if content is None:
                raise ValueError(f"cannot read {path!r}")
            test = ctx.is_test(path)
            skipped = ctx.is_excluded(path) or (test and not tests)
            if snapshot is ctx.head and not skipped:
                if len(content) > MAX_SCAN_BYTES:
                    ctx.add_note(
                        "SECRETS_LARGE_FILE",
                        f"larger than {MAX_SCAN_BYTES} bytes: searched only for secrets of a "
                        "verifiable format",
                        metric="SVD",
                        path=path,
                    )
                else:
                    data.files.append(path)
            # Vendored packages bring the key pairs of their own tests, so a key block in an
            # excluded path is judged like one in a test.
            issues = scan_bytes(path, content, test=test or skipped, verified_only=skipped)
            for issue in scan_text(path, path, verified_only=True):
                message = f"Verified {issue.rule.replace('-', ' ')} in a file name."
                issues.append(replace(issue, introduced=True, message=message))
            return issues

        try:
            for path in paths:
                data.issues += scan(ctx.head, path)
            for link in ctx.links:
                for issue in scan_text(link.path, link.target, verified_only=True):
                    message = f"Verified {issue.rule.replace('-', ' ')} in the target of a link."
                    data.issues.append(replace(issue, introduced=True, message=message))
            if ctx.base is not None and data.baseline is not None:
                for change in sorted(ctx.changes.values(), key=lambda c: c.path):
                    if change.status != "added":
                        data.baseline += scan(ctx.base, change.old_path or change.path)
            if ctx.mode is Scope.PR_DIFF:
                known = {i.digest for i in (*data.issues, *(data.baseline or ()))}
                data.issues += _history(ctx, known, out_of_time)
        except TimeoutError:
            detail = "secret scan ran out of time"
            return EngineResult(self.name, VERSION, EngineStatus.TIMEOUT, detail)
        return EngineResult(self.name, VERSION, data=data)
