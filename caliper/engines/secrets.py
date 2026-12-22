"""Native secret scanner, plus the finding model shared by the security engines.

Every text file in scope is scanned, not only source. A match is *verified* when the value
carries structure that can be checked offline (a checksum, a key block that parses, a
serialised token that decodes). No in-repo allowlist or suppression comment is honoured,
and a secret value never leaves this module: findings carry a truncated salted digest and
a redacted snippet.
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
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Literal

from caliper.engines.base import EngineResult, EngineStatus
from caliper.schema.v1_1 import Confidence, Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = [
    "Level",
    "Location",
    "SecretsEngine",
    "SecurityData",
    "SecurityIssue",
    "redact",
    "scan_text",
]

VERSION = "1"
MAX_SCAN_BYTES = 10_000_000
_SNIPPET_CHARS = 200
_DIGEST_SALT = b"caliper-secret\0"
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


_PEM = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?)-----(.{0,20000}?)-----END \1-----",
    re.DOTALL,
)
_PEM_HEADER = re.compile(r"^[A-Za-z][A-Za-z-]{0,30}:.*$", re.MULTILINE)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _pem_body(raw: str) -> str:
    """The base64 payload of a key block that may be embedded in a string literal."""
    body = raw.replace("\\r", "").replace("\\n", "\n")
    # Adjacent literals and `"..." + "..."` concatenation.
    body = re.sub(r"[\"'`][ \t]*[+,.\\]?\s*[\"'`]", "\n", body)
    body = re.sub(r"[\"'`\\]|^[ \t]*[+|>]?[ \t]*", "", body, flags=re.MULTILINE)
    return "".join(_PEM_HEADER.sub("", body).split())


def _pem_level(label: str, raw: str) -> tuple[Level, bool, str] | None:
    """(level, verified, value) of a key block; None for placeholders and code."""
    body = _pem_body(raw)
    if "BLOCK" in label:
        body = re.sub(r"=[A-Za-z0-9+/]{4}$", "", body)
    if len(body) < 64 or not _BASE64.fullmatch(body):
        return None
    try:
        data = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (ValueError, binascii.Error):
        return Level.HIGH, False, body
    encrypted = "ENCRYPTED" in raw or label.startswith("ENCRYPTED")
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
    checksum: Callable[[str], bool] | None = None
    """Offline verification. A value that passes it is critical and verified."""


def _detector(
    kind: str,
    hint: str,
    pattern: str,
    level: Level = Level.HIGH,
    checksum: Callable[[str], bool] | None = None,
) -> _Detector:
    compiled = re.compile(rf"(?<![A-Za-z0-9_\-])(?:{pattern})(?![A-Za-z0-9_\-])")
    return _Detector(kind, hint, compiled, level, checksum)


_DETECTORS = (
    *(
        _detector("github-token", f"gh{c}_", rf"gh{c}_[A-Za-z0-9]{{36}}", checksum=_crc_checked)
        for c in "pousr"
    ),
    _detector("github-fine-grained-token", "github_pat_", r"github_pat_[A-Za-z0-9_]{82}"),
    _detector("npm-token", "npm_", r"npm_[A-Za-z0-9]{36}", checksum=_crc_checked),
    _detector(
        "pypi-token",
        "pypi-AgE",
        r"pypi-AgE[A-Za-z0-9_\-]{50,1000}",
        checksum=_pypi_macaroon,
    ),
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
    rf"(?i){_KEYWORDS}(?P<suffix>[A-Za-z0-9_\-]{{0,40}})[\"'`]?\]?[ \t]{{0,8}}(?::=|=>|[:=])"
    r"[ \t]{0,8}[bur]{0,2}(?P<quote>[\"'`])(?P<value>[^\"'`\s]{8,512})(?P=quote)"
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
    r"|count|hash|algorithm|env|var|id|ids|selector|placeholder|hint|title|class|iz(er|ed?))s?$"
)
_CONFIG_FILE = re.compile(
    r"(?i)(^|/)(\.env[^/]*|[^/]*\.(env|ini|cfg|conf|properties|ya?ml|toml|sh|tfvars)"
    r"|dockerfile[^/]*|\.npmrc|\.pypirc|\.netrc)$"
)
_DOC_FILE = re.compile(r"(?i)\.(md|mdx|rst|txt|adoc)$|(^|/)docs?/")
# Key files and fixtures have no language, so no language profile marks them as tests.
_TEST_DIR = re.compile(r"(^|/)(tests?|testdata|__tests__)/")
# Full of digests and package names; only provider formats and key blocks are looked for.
_LOCK_FILE = re.compile(
    r"(?i)(^|/)([^/]*\.lock|[^/]*lock\.(json|ya?ml)|go\.sum|npm-shrinkwrap\.json)$"
)

_PLACEHOLDER = re.compile(
    r"(?i)example|placeholder|change[_\-]?me|replace[_\-]?me|dummy|fake|sample|redacted"
    r"|your[_\-]|insert|xxxx|\*\*\*|\.\.\.|\$\{|\{\{|<[^>]*>|%[sd({]"
    r"|0123456789|1234567890|abcdefgh|(.)\1{7}"
)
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
    """
)
_WORD = re.compile(r"[^\W\d_]*\d{0,4}[^\W\d_]*|\d+")


def _is_name(value: str) -> bool:
    """Words and numbers joined by separators: a package, path, resource or identifier."""
    parts = [p for p in re.split(r"[\-_./:@]+", value) if p]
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


def _provider_matches(text: str) -> Iterator[_Match]:
    for detector in _DETECTORS:
        if detector.hint not in text:
            continue
        for found in detector.pattern.finditer(text):
            value = found.group()
            verified = detector.checksum is not None and detector.checksum(value)
            if _is_example(value) or (not verified and _PLACEHOLDER.search(value)):
                continue
            if detector.kind == "json-web-token" and not _jwt(value):
                continue
            level = Level.CRITICAL if verified else detector.level
            yield _Match(detector.kind, level, verified, found.start(), found.end(), value)


def _pem_matches(text: str) -> Iterator[_Match]:
    if "PRIVATE KEY" not in text:
        return
    for found in _PEM.finditer(text):
        if outcome := _pem_level(found.group(1), found.group(2)):
            level, verified, value = outcome
            yield _Match("private-key", level, verified, found.start(), found.end(), value)


def _heuristic_matches(text: str, path: str) -> Iterator[_Match]:
    if _LOCK_FILE.search(path):
        return
    patterns = [_QUOTED]
    if _CONFIG_FILE.search(path):
        patterns.append(_UNQUOTED)
    for pattern in patterns:
        for found in pattern.finditer(text):
            value = found["value"]
            if pattern is _UNQUOTED:
                value = value.rstrip(",;")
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


def _matches(text: str, path: str) -> list[_Match]:
    """Non-overlapping matches: key blocks and provider formats win over heuristics."""
    taken: list[tuple[int, int]] = []
    out = []
    for source in (_pem_matches(text), _provider_matches(text), _heuristic_matches(text, path)):
        for match in source:
            if all(match.end <= start or match.start >= end for start, end in taken):
                taken.append((match.start, match.end))
                out.append(match)
    return sorted(out, key=lambda m: m.start)


def redact(text: str) -> str:
    """``text`` with everything that looks like a secret removed.

    Deliberately greedier than detection: placeholders and unverified shapes go too.
    """
    text = _PEM.sub("[REDACTED private key]", text)
    text = re.sub(
        r"(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----).+", r"\1[REDACTED]", text
    )
    for detector in _DETECTORS:
        if detector.hint in text:
            text = detector.pattern.sub("[REDACTED]", text)
    for pattern in (_QUOTED, _UNQUOTED, _URL_PASSWORD):
        pieces, last = [], 0
        for found in pattern.finditer(text):
            start, end = found.span("value")
            pieces += [text[last:start], "[REDACTED]"]
            last = end
        text = "".join([*pieces, text[last:]])
    return text


def _digest(value: str) -> str:
    return hashlib.sha256(_DIGEST_SALT + value.encode("utf-8", "replace")).hexdigest()[:16]


_REMEDIATION = (
    "Revoke and rotate the credential, remove it from the file and from history, and load it "
    "from the environment or a secret manager."
)


def scan_text(path: str, text: str, *, test: bool = False) -> list[SecurityIssue]:
    """Every secret in one file, in file order.

    Heuristic results in tests and documents are medium, and a key block in test code is
    high rather than critical (test certificates are routinely committed). A provider
    token is live wherever it is.
    """
    matches = _matches(text, path)
    if not matches:
        return []
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    test = test or bool(_TEST_DIR.search(path))
    soft = test or bool(_DOC_FILE.search(path))
    issues = []
    for match in matches:
        line = bisect.bisect_right(starts, match.start)
        end_line = bisect.bisect_right(starts, max(match.start, match.end - 1))
        level = match.level
        if match.kind in _HEURISTIC_KINDS and soft:
            level = Level.MEDIUM
        elif match.kind == "private-key" and test and level is Level.CRITICAL:
            level = Level.HIGH
        if match.kind == "private-key":
            snippet = "[REDACTED private key block]"
        else:
            stop = starts[line] - 1 if line < len(starts) else len(text)
            source = text[starts[line - 1] : stop]
            snippet = redact(source.replace(match.value, "[REDACTED]")).strip()[:_SNIPPET_CHARS]
        what = match.kind.replace("-", " ")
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


def _decode(data: bytes) -> str | None:
    """Text of a file, None for binaries."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")
    if b"\0" in data[:8000]:
        return None
    return data.decode("utf-8-sig", "replace")


class SecretsEngine:
    name = "secrets"

    def run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        try:
            return self._run(ctx)
        except Exception as exc:  # A failure is a status, never "no findings".
            detail = f"{type(exc).__name__}: {exc}"[:500]
            return EngineResult(self.name, VERSION, EngineStatus.CRASHED, detail)

    def _run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        tests = ctx.policy.includes_tests("SVD")
        wanted = [
            p
            for p in ctx.scoped_files()
            if not ctx.is_excluded(p) and (tests or not ctx.is_test(p))
        ]
        before: list[str] = []
        if ctx.mode is Scope.PR_DIFF:
            before = sorted(
                c.old_path or c.path
                for c in ctx.changes.values()
                if c.status != "added" and not ctx.is_excluded(c.path)
            )
        if not wanted:
            return EngineResult(self.name, VERSION, EngineStatus.SKIPPED, "no file to scan")

        deadline = time.monotonic() + ctx.policy.engine(self.name).timeout_s
        data = SecurityData(baseline=[] if ctx.base is not None else None)

        sides = [(ctx.head, wanted, data.issues)]
        if ctx.base is not None and data.baseline is not None:
            sides.append((ctx.base, before, data.baseline))
        for snapshot, paths, found in sides:
            for path in paths:
                if time.monotonic() > deadline:
                    return EngineResult(
                        self.name, VERSION, EngineStatus.TIMEOUT, "secret scan ran out of time"
                    )
                content = snapshot.read(path)
                if content is None:
                    raise ValueError(f"cannot read {path!r}")
                if len(content) > MAX_SCAN_BYTES:
                    ctx.add_note(
                        "SECRETS_SKIPPED_LARGE_FILE",
                        f"not scanned for secrets: larger than {MAX_SCAN_BYTES} bytes",
                        metric="SVD",
                        path=path,
                    )
                    continue
                text = _decode(content)
                if text is None:
                    continue
                found += scan_text(path, text, test=ctx.is_test(path))
                if snapshot is ctx.head:
                    data.files.append(path)
        return EngineResult(self.name, VERSION, data=data)
