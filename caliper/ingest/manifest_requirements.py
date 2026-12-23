"""Requirements files, read the way pip reads them.

One line that cannot be read does not hide the others. Included files are followed inside
the repository only, whatever they are called; nothing is ever fetched.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Callable, Iterator

from caliper.ingest.manifest_model import (
    Builder,
    Declaration,
    OpenInclude,
    Source,
    decode,
    location_kind,
    name_in_archive,
    redact_url,
    url_host,
)

Read = Callable[[str], bytes | None]

MAX_MANIFEST_BYTES = 5_000_000
_MAX_INCLUDED_FILES = 200

# Options of a requirements file that take a value; pip accepts any unique abbreviation.
_VALUED = {
    "--index-url": "index",
    "--pypi-url": "index",
    "--extra-index-url": "extra",
    "--find-links": "extra",
    "--requirement": "include",
    "--constraint": "constraint",
    "--editable": "editable",
    "--no-binary": "",
    "--only-binary": "",
    "--trusted-host": "",
    "--use-feature": "",
    "--hash": "",
    "--global-option": "",
    "--install-option": "",
    "--config-settings": "",
    "--config-setting": "",
}
_FLAGS = ("--no-index", "--pre", "--prefer-binary", "--require-hashes", "--always-unzip")
_SHORT = {
    "-i": "index",
    "-f": "extra",
    "-r": "include",
    "-c": "constraint",
    "-e": "editable",
    "-C": "",
}
_URL_PREFIX = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|[A-Za-z][A-Za-z0-9+.-]*://|file:)")
_DIRECT = re.compile(r"^[A-Za-z0-9][\w.-]*\s*+(?:\[[^\]]*\]\s*+)?@")
_DIGEST = re.compile(r"^[0-9a-fA-F]{32,}$")
_NOT_PROSE = re.compile(r"[=<>~@;\[]")
_ARCHIVE = (".whl", ".tar.gz", ".zip", ".tar.bz2", ".tgz")
# Generated and unrelated files often end in "requirements.txt"; these names are pip's own.
_STRICT_NAME = re.compile(r"^(?:requirements|constraints)[^/]*$")


def _logical_lines(source: Source) -> Iterator[tuple[int, str]]:
    start, pending = 0, ""
    for number, raw in enumerate(source.lines, 1):
        line = re.sub(r"(^|\s)#.*$", "", raw)
        start = start or number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        text = (pending + line).strip()
        if text:
            yield start, text
        start, pending = 0, ""
    if pending.strip():
        yield start, pending.strip()


def _is_prose(text: str) -> bool:
    """At least two words and nothing that a requirement would have."""
    words = [word for word in text.split() if re.search(r"\w", word)]
    return len(words) > 1 and _NOT_PROSE.search(text) is None


def _split_options(text: str) -> tuple[str, list[str]]:
    """The requirement and the option words of one line."""
    words = text.split()
    first = next((i for i, word in enumerate(words) if word.startswith("-")), len(words))
    options = " ".join(words[first:])
    try:
        return " ".join(words[:first]).strip(), shlex.split(options)
    except ValueError:
        return " ".join(words[:first]).strip(), options.split()


def _long_option(word: str) -> tuple[str, bool] | None:
    """(meaning, takes a value) of a long option; None when pip would reject it."""
    if word in _VALUED:
        return _VALUED[word], True
    matches = [name for name in (*_VALUED, *_FLAGS) if name.startswith(word)]
    if not matches or len({_VALUED.get(m, m) for m in matches}) > 1:
        return None
    return _VALUED.get(matches[0], ""), matches[0] in _VALUED


def _options(words: list[str]) -> Iterator[tuple[str, str]]:
    """(meaning, value) of each option; meaning ``error`` for one that pip does not know."""
    pending = list(words)
    while pending:
        word = pending.pop(0)
        if word.startswith("--"):
            name, equals, value = word.partition("=")
            known = _long_option(name)
        else:
            name, value = word[:2], word[2:]
            equals = value
            known = (_SHORT[name], True) if name in _SHORT else None
        if known is None:
            yield "error", word
            continue
        meaning, valued = known
        if valued and not equals:
            value = pending.pop(0) if pending else ""
        if meaning:
            yield meaning, value.strip()


class Reader:
    """Reads files of one tree and follows the includes of requirements files."""

    def __init__(self, builder: Builder, read: Read) -> None:
        self.builder = builder
        self.read = read
        self._seen: dict[tuple[str, bool], bool] = {}
        """Requirements files read so far, and whether as a real one beyond doubt."""
        self._pending: list[tuple[str, bool]] = []
        self._included = 0

    def exists(self, path: str) -> bool:
        return self.read(path) is not None

    def load(self, path: str, limit: int, *, lenient: bool = False) -> Source | None:
        data = self.read(path)
        if data is None:
            return None
        nowhere = Source(path, "")
        if len(data) > limit:
            self.builder.problem(nowhere, f"larger than {limit} bytes")
            return None
        try:
            return Source(path, decode(data, lenient=lenient))
        except (UnicodeDecodeError, LookupError):
            self.builder.problem(nowhere, "not text")
            return None

    def requirements(self, path: str, *, constraint: bool) -> None:
        """Read one requirements file and everything it includes."""
        strict = _STRICT_NAME.match(posixpath.basename(path)) is not None
        self._requirements(path, constraint, strict)
        self.follow()

    def follow(self) -> None:
        """Read the files that were included so far."""
        while self._pending:
            self._requirements(*self._pending.pop(), strict=True)

    def _requirements(self, path: str, constraint: bool, strict: bool) -> None:
        known = self._seen.get((path, constraint))
        if known or known == strict:
            return
        self._seen[path, constraint] = strict
        source = self.load(path, MAX_MANIFEST_BYTES, lenient=True)
        if source is None:
            return
        result = self.builder.result
        first = len(result.declarations)
        bad: list[int] = []
        total = prose = 0
        for line, text in _logical_lines(source):
            requirement, words = _split_options(text)
            if requirement:
                total += 1
                if _DIGEST.match(requirement) or not self._requirement(
                    source, line, requirement, constraint
                ):
                    bad.append(line)
                    prose += _is_prose(requirement)
            if not self._line_options(source, line, words, constraint):
                bad.append(line)
        if not bad:
            return
        # Text about requirements is not a list of them, but a real list with some odd
        # lines still is: there every other line counts.
        listed: list[Declaration] = result.declarations[first:]
        text_only = "/" in path and prose * 2 > total and not any(d.spec for d in listed)
        if len(bad) * 2 > total and (not strict or text_only):
            del result.declarations[first:]
            result.note("NOT_A_REQUIREMENTS_FILE", "most lines are not requirements; ignored", path)
            return
        for line in bad:
            self.builder.problem(source, "not a requirement", line)

    def _line_options(self, source: Source, line: int, words: list[str], constraint: bool) -> bool:
        good = True
        for meaning, value in _options(words):
            if meaning in ("include", "constraint"):
                self.include(source.path, line, value, constraint or meaning == "constraint")
            elif meaning in ("index", "extra"):
                self.builder.index("pypi", value, source.path, replaces=meaning == "index")
            elif meaning == "editable":
                self._location(source, line, value, "requirements")
            elif meaning == "error":
                good = False
        return good

    def _requirement(self, source: Source, line: int, text: str, constraint: bool) -> bool:
        group = "constraints" if constraint else "requirements"
        if self._location(source, line, text, group):
            return True
        return self.builder.requirement(text, source, line, group=group, constraint=constraint)

    def _location(self, source: Source, line: int, text: str, group: str) -> bool:
        """URL, VCS and path requirements. True when ``text`` was one of them."""
        head = text.split(";")[0].strip()
        bare = head.split("[")[0]
        is_url = bool(_URL_PREFIX.match(head))
        is_path = not _DIRECT.match(head) and (
            bare.startswith((".", "/", "~"))
            or bare.endswith(_ARCHIVE)
            or ("/" in bare and " " not in bare and "@" not in bare)
        )
        if not (is_url or is_path):
            return False
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", head)
        name = egg.group(1) if egg else name_in_archive(head) if is_url else ""
        if name:
            self.builder.add(
                "pypi",
                name,
                source,
                line,
                kind=location_kind(head),
                group=group,
                spec=redact_url(head),
            )
        elif is_url:
            message = f"line {line} installs from {url_host(head)}, without a package name"
            self.builder.result.note("UNNAMED_SOURCE", message, source.path)
        return True

    def include(self, origin: str, line: int, target: str, constraint: bool = False) -> None:
        """Read a requirements file that ``origin`` names."""
        result = self.builder.result

        def leave_open(reason: str) -> None:
            result.open_includes.add(OpenInclude(origin, line, reason))

        if "://" in target:
            leave_open(f"a file on {url_host(target)}")
            return
        path = posixpath.normpath(posixpath.join(posixpath.dirname(origin) or ".", target))
        if not target or path.startswith(("..", "/")):
            leave_open("a file outside of the repository")
            return
        if not self.exists(path):
            leave_open("a file that is not in the repository")
            return
        result.includes.setdefault(path, set()).add(origin)
        if self._seen.get((path, constraint)):
            return
        self._included += 1
        if self._included > _MAX_INCLUDED_FILES:
            leave_open(f"more than {_MAX_INCLUDED_FILES} files")
            return
        self._pending.append((path, constraint))
