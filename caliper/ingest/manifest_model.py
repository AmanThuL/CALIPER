"""What the manifest parsers produce, and the helpers they share."""

from __future__ import annotations

import codecs
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import unquote, urlsplit, urlunsplit

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

Ecosystem = Literal["pypi", "npm"]

_PUBLIC_HOSTS: Mapping[str, frozenset[str]] = {
    "pypi": frozenset({"pypi.org", "pypi.python.org", "files.pythonhosted.org"}),
    "npm": frozenset(
        {
            "registry.npmjs.org",
            "registry.npmjs.com",
            "registry.yarnpkg.com",
            "registry.npmmirror.com",
        }
    ),
}
_NPM_NAME = re.compile(
    r"^(?:@[A-Za-z0-9\-*~!'()][\w\-.*~!'()]*/)?[A-Za-z0-9\-~!'()][\w\-.*~!'()]*$"
)
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
# How jsr.io names its packages for npm clients.
JSR_SCOPE = "@jsr/"
_PLACEHOLDER = re.compile(r"[{}$<>%]")
# The name of a requirement whose version part is computed or misspelt.
_LEADING_NAME = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*+(?:\[[^\]]*\]\s*+)?(?:[=<>!~]=?|;|@|$)"
)
_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_BOMS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


class SourceKind(StrEnum):
    REGISTRY = "registry"
    PRIVATE = "private"
    LOCAL = "local"
    VCS = "vcs"
    URL = "url"
    JSR = "jsr"
    """The registry of Deno, which nobody asks."""


@dataclass(frozen=True)
class Declaration:
    ecosystem: Ecosystem
    name: str
    """PEP 503 normalised for PyPI; verbatim (scope included) for npm."""
    path: str
    line: int
    kind: SourceKind = SourceKind.REGISTRY
    group: str = ""
    spec: str = ""
    """Version range or location, without credentials."""
    locked: bool = False
    """A lockfile entry rather than a hand-written declaration."""
    constraint: bool = False
    """Only pins a version; installs nothing by itself."""
    index: str = ""
    """Name or URL of the index the dependency is pinned to."""
    redirected: bool = False
    """``kind`` comes from a separate table (``tool.uv.sources``), not from the entry."""
    workspace: bool = False
    """Refers to a member of the same workspace."""

    @property
    def key(self) -> tuple[Ecosystem, str]:
        return (self.ecosystem, self.name)


@dataclass(frozen=True)
class IndexConfig:
    """A package index other than, or in addition to, the public default."""

    ecosystem: Ecosystem
    url: str
    path: str
    name: str = ""
    scope: str = ""
    """npm scope (``@acme``) served by this registry, empty for every package."""
    explicit: bool = False
    """Only packages pinned to it are taken from it."""
    replaces: bool = False
    """Used instead of the public index, not next to it."""

    @property
    def public(self) -> bool:
        return is_public_index(self.url, self.ecosystem)

    @property
    def host(self) -> str:
        """The only part of the URL that is safe to print: a path can hold a token."""
        return url_host(self.url)


@dataclass(frozen=True)
class LocalPackage:
    """A package that a manifest of the repository defines."""

    ecosystem: Ecosystem
    name: str
    path: str


@dataclass(frozen=True)
class Workspace:
    """Directories installed together with ``directory``."""

    ecosystem: Ecosystem
    directory: str
    members: tuple[str, ...]
    """Globs relative to ``directory``; one that starts with ``!`` excludes."""


@dataclass(frozen=True)
class ManifestNote:
    code: str
    message: str
    path: str


@dataclass(frozen=True)
class Problem:
    """Something in a manifest that may hide a dependency."""

    path: str
    reason: str
    line: int = 0


@dataclass(frozen=True)
class OpenInclude:
    """An included requirements file whose content is not known."""

    path: str
    line: int
    reason: str


@dataclass
class Manifests:
    declarations: list[Declaration] = field(default_factory=list)
    packages: set[LocalPackage] = field(default_factory=set)
    """Packages the repository itself defines."""
    workspaces: list[Workspace] = field(default_factory=list)
    indexes: list[IndexConfig] = field(default_factory=list)
    modules: set[str] = field(default_factory=set)
    """Import names that packaging metadata says this repository provides."""
    foreign: dict[str, set[str]] = field(default_factory=dict)
    """Names declared for conda or ROS, by manifest; not verified, but they may be imported."""
    aliases: set[str] = field(default_factory=set)
    """npm names under which another package is installed; importable, never looked up."""
    catalogs: dict[str, dict[tuple[str, str], str]] = field(default_factory=dict)
    """By directory: (catalog, package name) to its version specifier."""
    includes: dict[str, set[str]] = field(default_factory=dict)
    """Requirements file to the files that include it."""
    open_includes: set[OpenInclude] = field(default_factory=set)
    notes: list[ManifestNote] = field(default_factory=list)
    problems: set[Problem] = field(default_factory=set)

    @property
    def unparsed(self) -> set[str]:
        """Files of which nothing could be read."""
        return {p.path for p in self.problems if not p.line}

    @property
    def local_names(self) -> set[tuple[Ecosystem, str]]:
        return {(p.ecosystem, p.name) for p in self.packages}

    @property
    def foreign_names(self) -> set[str]:
        return set().union(*self.foreign.values())

    def names(self, ecosystem: Ecosystem) -> set[str]:
        return {d.name for d in self.declarations if d.ecosystem == ecosystem}

    def note(self, code: str, message: str, path: str) -> None:
        note = ManifestNote(code, message, path)
        if note not in self.notes:
            self.notes.append(note)


# -- helpers -----------------------------------------------------------------


def redact_url(url: str) -> str:
    """The URL without user, password, query values or fragment secrets."""
    url = url.strip()
    if "://" not in url:
        return re.sub(r"^[^/@:\s]*:[^/@\s]+@", "", url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparsable url>"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    fragment = parts.fragment if parts.fragment.startswith("egg=") else ""
    return urlunsplit((parts.scheme, netloc, parts.path, "", fragment))


def url_host(url: str) -> str:
    try:
        return urlsplit(url.strip()).hostname or "a local directory"
    except ValueError:
        return "an unparsable URL"


def is_public_index(url: str, ecosystem: Ecosystem) -> bool:
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return False
    return host in _PUBLIC_HOSTS[ecosystem]


def valid_name(name: str, ecosystem: Ecosystem) -> bool:
    if not name or len(name) > 214:
        return False
    return bool((_PYPI_NAME if ecosystem == "pypi" else _NPM_NAME).match(name))


def location_kind(location: str, ecosystem: Ecosystem = "pypi") -> SourceKind:
    lowered = location.strip().lower()
    if lowered.startswith(("git+", "git:", "git@", "hg+", "svn+", "bzr+", "ssh:")):
        return SourceKind.VCS
    if lowered.startswith("file:") or "://" not in lowered:
        return SourceKind.LOCAL
    # A download from the public registry is a registry package, however it is written.
    if is_public_index(lowered, ecosystem):
        return SourceKind.REGISTRY
    try:
        path = urlsplit(lowered).path
    except ValueError:
        return SourceKind.URL
    return SourceKind.VCS if path.endswith(".git") else SourceKind.URL


def name_in_archive(url: str) -> str:
    """The project a wheel or source archive URL names, empty when it names none."""
    try:
        filename = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    except ValueError:
        return ""
    if filename.endswith(".whl"):
        return filename.split("-")[0]
    suffix = re.search(r"\.(?:tar\.\w+|zip|tgz)$", filename)
    match = re.match(r"(.+?)-v?\d", filename[: suffix.start()]) if suffix else None
    return match.group(1) if match else ""


def decode(data: bytes, *, lenient: bool = False) -> str:
    """Text of a manifest, read the way pip reads a requirements file when ``lenient``."""
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data[len(bom) :].decode(encoding if encoding == "utf-8" else _of_bom(bom))
    if not lenient:
        return data.decode("utf-8")
    for line in data.split(b"\n", 2)[:2]:
        if match := _CODING.match(line):
            try:
                return data.decode(match.group(1).decode("ascii"))
            except (LookupError, UnicodeDecodeError):
                break
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # names are ASCII, so any superset of it will do


def _of_bom(bom: bytes) -> str:
    return {
        codecs.BOM_UTF32_LE: "utf-32-le",
        codecs.BOM_UTF32_BE: "utf-32-be",
        codecs.BOM_UTF16_LE: "utf-16-le",
        codecs.BOM_UTF16_BE: "utf-16-be",
    }[bom]


def table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


# The C loader and the Python one are both "safe": no object construction.
YAML_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load_yaml(text: str) -> dict[str, Any]:
    return table(yaml.load(text, Loader=YAML_LOADER))


class Source:
    """Text of one file with line lookup."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self._tokens: dict[str, int] | None = None

    def line_of(self, needle: str, start: int = 1) -> int:
        for number in range(max(start, 1), len(self.lines) + 1):
            if needle in self.lines[number - 1]:
                return number
        return 1 if start <= 1 else self.line_of(needle)

    def key_line(self, name: str, start: int = 1) -> int:
        """First line from ``start`` on that has ``name`` as a JSON or YAML key."""
        quoted, plain = f'"{name}"', (f"{name}:", f"'{name}':")
        for number in range(max(start, 1), len(self.lines) + 1):
            line = self.lines[number - 1]
            if quoted in line or line.lstrip().startswith(plain):
                return number
        return 1 if start <= 1 else self.key_line(name)

    def quoted_line(self, name: str) -> int:
        """First line holding ``name`` as a quoted string or the start of one."""
        if self._tokens is None:
            self._tokens = {}
            pattern = re.compile(r"""["']([^"'\n=<>!~;\[\s]+)""")
            for number, line in enumerate(self.lines, 1):
                for token in pattern.findall(line):
                    self._tokens.setdefault(token.lower(), number)
                key = re.match(r"\s*([A-Za-z0-9._@/-]+)\s*=", line)
                if key:
                    self._tokens.setdefault(key.group(1).lower(), number)
        return self._tokens.get(name.lower()) or self.line_of(name)


class Builder:
    def __init__(self, result: Manifests) -> None:
        self.result = result

    def add(
        self,
        ecosystem: Ecosystem,
        name: str,
        source: Source,
        line: int,
        **fields: Any,
    ) -> None:
        name = name.strip()
        if not name:
            return
        if _PLACEHOLDER.search(name):
            self.problem(source, "a dependency name is computed or a template", line)
            return
        if not valid_name(name, ecosystem):
            self.result.note("INVALID_PACKAGE_NAME", f"not a valid {ecosystem} name", source.path)
            return
        if ecosystem == "pypi":
            name = canonicalize_name(name)
        elif name.startswith(JSR_SCOPE):
            fields["kind"] = SourceKind.JSR
        self.result.declarations.append(Declaration(ecosystem, name, source.path, line, **fields))

    def problem(self, source: Source, reason: str, line: int = 0) -> None:
        self.result.problems.add(Problem(source.path, reason, line))

    def local(self, ecosystem: Ecosystem, name: Any, path: str) -> None:
        if isinstance(name, str) and valid_name(name, ecosystem):
            name = canonicalize_name(name) if ecosystem == "pypi" else name
            self.result.packages.add(LocalPackage(ecosystem, name, path))

    def workspace(self, ecosystem: Ecosystem, directory: str, members: Any) -> None:
        globs = tuple(m for m in items(members) if isinstance(m, str) and m)
        if globs:
            self.result.workspaces.append(Workspace(ecosystem, directory, globs))

    def foreign(self, name: str, path: str) -> None:
        if name:
            self.result.foreign.setdefault(path, set()).add(str(canonicalize_name(name)))

    def index(self, ecosystem: Ecosystem, url: Any, path: str, **fields: Any) -> None:
        if not isinstance(url, str) or not url.strip():
            return
        location = redact_url(url)
        # A directory of files is not an index: it serves what the repository holds.
        if "://" not in location or location.lower().startswith("file:"):
            return
        found = IndexConfig(ecosystem, location, path, **fields)
        if found not in self.result.indexes:
            self.result.indexes.append(found)

    def requirement(
        self,
        text: str,
        source: Source,
        line: int | None = None,
        **fields: Any,
    ) -> bool:
        """Add one PEP 508 string; False when it is not a requirement."""
        text = text.strip()
        if not text:
            return True
        try:
            parsed = Requirement(text)
        except (InvalidRequirement, RecursionError):
            # The name still says what will be installed when only the version is odd.
            match = _LEADING_NAME.match(text)
            if match is None or "://" in text:
                return False
            at = line if line is not None else source.quoted_line(match.group(1))
            self.add("pypi", match.group(1), source, at, **fields)
            return True
        name = parsed.name
        if parsed.url:
            fields["kind"] = location_kind(parsed.url)
            fields["spec"] = redact_url(parsed.url)
            if fields["kind"] is SourceKind.REGISTRY:
                name = name_in_archive(parsed.url) or name
        else:
            fields.setdefault("spec", str(parsed.specifier))
        at = line if line is not None else source.quoted_line(parsed.name)
        self.add("pypi", name, source, at, **fields)
        return True

    def requirements(self, values: Any, source: Source, group: str) -> None:
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list | tuple):
            return
        for value in values:
            if isinstance(value, str) and not self.requirement(value, source, group=group):
                line = next((n for n, x in enumerate(source.lines, 1) if value in x), 1)
                self.problem(source, "not a requirement", line)
