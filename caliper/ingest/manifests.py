"""Dependency declarations read from manifests and lockfiles.

Nothing is executed: ``setup.py`` is read as a syntax tree, every other format is
data. A file that cannot be parsed yields a note, never an exception.
"""

from __future__ import annotations

import ast
import configparser
import json
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

__all__ = [
    "Declaration",
    "Ecosystem",
    "IndexConfig",
    "ManifestNote",
    "Manifests",
    "SourceKind",
    "inline_script_declarations",
    "is_public_index",
    "manifest_kind",
    "parse_manifests",
    "redact_url",
    "valid_name",
]

Ecosystem = Literal["pypi", "npm"]
Read = Callable[[str], bytes | None]

MAX_MANIFEST_BYTES = 5_000_000
MAX_LOCKFILE_BYTES = 60_000_000
_MAX_INCLUDE_DEPTH = 8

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
_PLACEHOLDER = re.compile(r"[{}$<>%]")


class SourceKind(StrEnum):
    REGISTRY = "registry"
    PRIVATE = "private"
    LOCAL = "local"
    VCS = "vcs"
    URL = "url"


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

    @property
    def public(self) -> bool:
        return is_public_index(self.url, self.ecosystem)


@dataclass(frozen=True)
class ManifestNote:
    code: str
    message: str
    path: str


@dataclass
class Manifests:
    declarations: list[Declaration] = field(default_factory=list)
    local_names: set[tuple[Ecosystem, str]] = field(default_factory=set)
    """Packages the repository itself defines."""
    indexes: list[IndexConfig] = field(default_factory=list)
    modules: set[str] = field(default_factory=set)
    """Import names that packaging metadata says this repository provides."""
    unverified_names: set[str] = field(default_factory=set)
    """Dependencies of ecosystems that are not verified (conda); they may provide imports."""
    aliases: set[str] = field(default_factory=set)
    """npm names under which another package is installed; importable, never looked up."""
    notes: list[ManifestNote] = field(default_factory=list)
    unparsed: set[str] = field(default_factory=set)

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
        return re.sub(r"^[^/@\s]+:[^/@\s]+@", "", url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparsable url>"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    fragment = parts.fragment if parts.fragment.startswith("egg=") else ""
    return urlunsplit((parts.scheme, netloc, parts.path, "", fragment))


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


class _Source:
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


class _Builder:
    def __init__(self, result: Manifests) -> None:
        self.result = result

    def add(
        self,
        ecosystem: Ecosystem,
        name: str,
        source: _Source,
        line: int,
        **fields: Any,
    ) -> None:
        name = name.strip()
        if not name or _PLACEHOLDER.search(name):
            return
        if not valid_name(name, ecosystem):
            self.result.note("INVALID_PACKAGE_NAME", f"not a valid {ecosystem} name", source.path)
            return
        if ecosystem == "pypi":
            name = canonicalize_name(name)
        self.result.declarations.append(Declaration(ecosystem, name, source.path, line, **fields))

    def local(self, ecosystem: Ecosystem, name: Any) -> None:
        if isinstance(name, str) and valid_name(name, ecosystem):
            self.result.local_names.add(
                (ecosystem, canonicalize_name(name) if ecosystem == "pypi" else name)
            )

    def index(self, ecosystem: Ecosystem, url: Any, path: str, **fields: Any) -> None:
        if isinstance(url, str) and url.strip():
            found = IndexConfig(ecosystem, redact_url(url), path, **fields)
            if found not in self.result.indexes:
                self.result.indexes.append(found)

    def requirement(
        self,
        text: str,
        source: _Source,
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
            return False
        if parsed.url:
            fields["kind"] = _location_kind(parsed.url)
            fields["spec"] = redact_url(parsed.url)
        else:
            fields.setdefault("spec", str(parsed.specifier))
        at = line if line is not None else source.quoted_line(parsed.name)
        self.add("pypi", parsed.name, source, at, **fields)
        return True

    def requirements(self, values: Any, source: _Source, group: str) -> None:
        if not isinstance(values, list | tuple):
            return
        for value in values:
            if isinstance(value, str) and not self.requirement(value, source, group=group):
                self.result.note("UNPARSED_REQUIREMENT", f"ignored: {value[:80]!r}", source.path)


def _location_kind(location: str) -> SourceKind:
    lowered = location.strip().lower()
    if lowered.startswith(("git+", "git:", "git@", "hg+", "svn+", "bzr+", "ssh:")):
        return SourceKind.VCS
    if lowered.startswith("file:") or "://" not in lowered:
        return SourceKind.LOCAL
    if urlsplit(lowered).path.endswith(".git"):
        return SourceKind.VCS
    return SourceKind.URL


def _table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


# -- Python manifests --------------------------------------------------------


def _pyproject(builder: _Builder, source: _Source) -> None:
    document = tomllib.loads(source.text)
    project = _table(document.get("project"))
    builder.local("pypi", project.get("name"))
    builder.requirements(project.get("dependencies"), source, "project.dependencies")
    for extra, values in _table(project.get("optional-dependencies")).items():
        builder.requirements(values, source, f"optional:{extra}")
    for group, values in _table(document.get("dependency-groups")).items():
        builder.requirements(values, source, f"group:{group}")
    requires = _table(document.get("build-system")).get("requires")
    builder.requirements(requires, source, "build")

    tool = _table(document.get("tool"))
    _uv(builder, source, _table(tool.get("uv")))
    _poetry(builder, source, _table(tool.get("poetry")))

    pdm = _table(tool.get("pdm"))
    for group, values in _table(pdm.get("dev-dependencies")).items():
        cleaned = [v for v in _items(values) if isinstance(v, str) and not v.startswith("-e")]
        builder.requirements(cleaned, source, f"pdm:{group}")
    for item in _items(pdm.get("source")):
        entry = _table(item)
        builder.index("pypi", entry.get("url"), source.path, name=str(entry.get("name", "")))
    for name, env in _table(_table(tool.get("hatch")).get("envs")).items():
        for key in ("dependencies", "extra-dependencies"):
            builder.requirements(_table(env).get(key), source, f"hatch:{name}")
    module = _table(tool.get("maturin")).get("module-name")
    if isinstance(module, str):
        builder.result.modules.add(module.split(".")[0])


def _uv(builder: _Builder, source: _Source, uv: dict[str, Any]) -> None:
    builder.requirements(uv.get("dev-dependencies"), source, "uv:dev")
    for item in _items(uv.get("index")):
        entry = _table(item)
        builder.index(
            "pypi",
            entry.get("url"),
            source.path,
            name=str(entry.get("name", "")),
            explicit=bool(entry.get("explicit")),
        )
    _pip_style_indexes(builder, source.path, uv)


def _pip_style_indexes(builder: _Builder, path: str, table: Mapping[str, Any]) -> None:
    for key in ("index-url", "extra-index-url", "find-links"):
        value = table.get(key)
        for url in value if isinstance(value, list) else [value]:
            builder.index("pypi", url, path)


def _uv_overrides(document: Mapping[str, Any]) -> Iterator[tuple[str, SourceKind, str]]:
    sources = _table(_table(_table(document.get("tool")).get("uv")).get("sources"))
    for name, value in sources.items():
        for item in value if isinstance(value, list) else [value]:
            entry = _table(item)
            if entry.get("workspace") or "path" in entry:
                yield name, SourceKind.LOCAL, ""
            elif "git" in entry:
                yield name, SourceKind.VCS, ""
            elif "url" in entry:
                yield name, SourceKind.URL, ""
            elif isinstance(entry.get("index"), str):
                yield name, SourceKind.REGISTRY, entry["index"]


def _poetry(builder: _Builder, source: _Source, poetry: dict[str, Any]) -> None:
    builder.local("pypi", poetry.get("name"))
    for item in _items(poetry.get("source")):
        entry = _table(item)
        explicit = entry.get("priority") == "explicit"
        builder.index(
            "pypi",
            entry.get("url"),
            source.path,
            name=str(entry.get("name", "")),
            explicit=explicit,
        )
    groups = {
        "poetry": poetry.get("dependencies"),
        "poetry:dev": poetry.get("dev-dependencies"),
    }
    for name, group in _table(poetry.get("group")).items():
        groups[f"poetry:{name}"] = _table(group).get("dependencies")
    for group, table in groups.items():
        for name, value in _table(table).items():
            if name.lower() == "python":
                continue
            line = source.quoted_line(name)
            for item in value if isinstance(value, list) else [value]:
                builder.add("pypi", name, source, line, group=group, **_poetry_entry(item))


def _poetry_entry(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {"spec": value}
    entry = _table(value)
    for key, kind in (
        ("git", SourceKind.VCS),
        ("path", SourceKind.LOCAL),
        ("directory", SourceKind.LOCAL),
        ("file", SourceKind.LOCAL),
        ("url", SourceKind.URL),
    ):
        if key in entry:
            return {"kind": kind, "spec": redact_url(str(entry[key]))}
    return {"spec": str(entry.get("version", "")), "index": str(entry.get("source", ""))}


def _pipfile(builder: _Builder, source: _Source) -> None:
    document = tomllib.loads(source.text)
    for item in _items(document.get("source")):
        entry = _table(item)
        builder.index("pypi", entry.get("url"), source.path, name=str(entry.get("name", "")))
    for section, table in document.items():
        if section in ("source", "requires", "scripts", "pipenv"):
            continue
        for name, value in _table(table).items():
            fields = _poetry_entry(value)
            if index := _table(value).get("index"):
                fields["index"] = str(index)
            builder.add("pypi", name, source, source.quoted_line(name), group=section, **fields)


def _setup_cfg(builder: _Builder, source: _Source) -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(source.text)
    builder.local("pypi", parser.get("metadata", "name", fallback=None))
    values = [
        (key, parser.get("options", key, fallback=""))
        for key in ("install_requires", "setup_requires", "tests_require")
    ]
    if parser.has_section("options.extras_require"):
        values += [(f"optional:{k}", v) for k, v in parser.items("options.extras_require")]
    for group, block in values:
        if block.strip().startswith(("file:", "attr:")):
            continue
        for raw in re.split(r"\n|;(?=\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:[<>=!~\[,;]|$))", block):
            text = raw.split(" #")[0].strip()
            if (
                text
                and not text.startswith("#")
                and not builder.requirement(text, source, source.line_of(text), group=group)
            ):
                builder.result.note("UNPARSED_REQUIREMENT", f"ignored: {text[:80]!r}", source.path)


class _SetupVisitor:
    """Literal dependency lists of ``setup()``, following module-level assignments."""

    def __init__(self, tree: ast.Module) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}
        self.dynamic = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.assigned.setdefault(target.id, []).append(node.value)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self.assigned.setdefault(node.target.id, []).append(node.value)

    def strings(self, node: ast.expr, seen: frozenset[str] = frozenset()) -> Iterator[ast.Constant]:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                yield node
        elif isinstance(node, ast.List | ast.Tuple | ast.Set):
            for element in node.elts:
                yield from self.strings(element, seen)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            yield from self.strings(node.left, seen)
            yield from self.strings(node.right, seen)
        elif isinstance(node, ast.Dict):
            for value in node.values:
                yield from self.strings(value, seen)
        elif isinstance(node, ast.Name) and node.id in self.assigned and node.id not in seen:
            for value in self.assigned[node.id]:
                yield from self.strings(value, seen | {node.id})
        elif isinstance(node, ast.Starred):
            yield from self.strings(node.value, seen)
        else:
            self.dynamic = True


def _setup_py(builder: _Builder, source: _Source) -> None:
    tree = ast.parse(source.text)
    visitor = _SetupVisitor(tree)
    keys = ("install_requires", "setup_requires", "tests_require", "extras_require")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        name = function.attr if isinstance(function, ast.Attribute) else getattr(function, "id", "")
        if name != "setup":
            continue
        for keyword in node.keywords:
            if keyword.arg is None:
                visitor.dynamic = True
            elif keyword.arg == "name" and isinstance(keyword.value, ast.Constant):
                builder.local("pypi", keyword.value.value)
            elif keyword.arg in ("py_modules", "packages"):
                for item in visitor.strings(keyword.value):
                    builder.result.modules.add(str(item.value).split(".")[0])
            elif keyword.arg in keys:
                for item in visitor.strings(keyword.value):
                    text = str(item.value).split("#")[0].strip()
                    if text and not text.startswith((":", "-")):
                        builder.requirement(text, source, item.lineno, group=keyword.arg)
    if visitor.dynamic:
        builder.result.note(
            "DYNAMIC_SETUP_PY", "some setup() arguments are computed and were not read", source.path
        )


# -- requirements files ------------------------------------------------------

_REQ_OPTION = re.compile(r"^(--?[A-Za-z][A-Za-z-]*)(?:\s*=\s*|\s+)?(.*)$")
_PER_REQUIREMENT_OPTION = re.compile(
    r"\s--(?:hash|install-option|global-option|config-settings)\b.*"
)
_URL_PREFIX = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|[A-Za-z][A-Za-z0-9+.-]*://|file:)")
_DIGEST = re.compile(r"^[0-9a-fA-F]{32,}$")
_ARCHIVE = (".whl", ".tar.gz", ".zip", ".tar.bz2", ".tgz")


def _logical_lines(source: _Source) -> Iterator[tuple[int, str]]:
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


def _local_path_line(builder: _Builder, source: _Source, line: int, text: str, group: str) -> bool:
    """URL, VCS and path requirements. True when ``text`` was one of them."""
    head = text.split(";")[0].strip()
    bare = head.split("[")[0]
    is_url = bool(_URL_PREFIX.match(head))
    is_path = (
        bare.startswith((".", "/", "~"))
        or bare.endswith(_ARCHIVE)
        or ("/" in bare and " " not in bare and "@" not in bare)
    )
    if not (is_url or is_path):
        return False
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", head)
    if egg:
        kind = _location_kind(head)
        builder.add(
            "pypi", egg.group(1), source, line, kind=kind, group=group, spec=redact_url(head)
        )
    return True


def _requirements(
    builder: _Builder,
    source: _Source,
    read: Read,
    files: frozenset[str],
    seen: set[tuple[str, bool]],
    constraint: bool,
    depth: int = 0,
) -> None:
    group = "constraints" if constraint else "requirements"
    total = failed = 0
    first = len(builder.result.declarations)
    for line, text in _logical_lines(source):
        editable = False
        if text.startswith("-"):
            match = _REQ_OPTION.match(text)
            if not match:
                continue
            option, value = match.group(1), match.group(2).strip()
            if option in ("-r", "--requirement", "-c", "--constraint"):
                _include(
                    builder,
                    source.path,
                    value,
                    read,
                    files,
                    seen,
                    constraint or option in ("-c", "--constraint"),
                    depth,
                )
                continue
            if option in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
                builder.index("pypi", value, source.path)
                continue
            if option not in ("-e", "--editable"):
                continue
            editable, text = True, value
        text = _PER_REQUIREMENT_OPTION.sub("", text).strip()
        total += 1
        if _DIGEST.match(text):  # generated files named like requirements hold checksums
            failed += 1
            continue
        if _local_path_line(builder, source, line, text, group):
            continue
        if editable or not builder.requirement(
            text, source, line, group=group, constraint=constraint
        ):
            failed += 0 if editable else 1
    if failed and failed * 3 > total:
        del builder.result.declarations[first:]
        builder.result.note(
            "NOT_A_REQUIREMENTS_FILE", "most lines are not requirements; ignored", source.path
        )
    elif failed:
        builder.result.note(
            "UNPARSED_REQUIREMENT", f"{failed} line(s) could not be parsed", source.path
        )


def _include(
    builder: _Builder,
    origin: str,
    target: str,
    read: Read,
    files: frozenset[str],
    seen: set[tuple[str, bool]],
    constraint: bool,
    depth: int,
) -> None:
    target = target.split()[0] if target.split() else ""
    if not target or "://" in target:
        return
    path = posixpath.normpath(posixpath.join(posixpath.dirname(origin) or ".", target))
    if path.startswith(("..", "/")) or path not in files:
        builder.result.note("MISSING_INCLUDE", f"{target} is not a file of the repository", origin)
        return
    if (path, constraint) in seen or depth >= _MAX_INCLUDE_DEPTH:
        return
    seen.add((path, constraint))
    source = _load(builder.result, path, read, MAX_MANIFEST_BYTES)
    if source is not None:
        _requirements(builder, source, read, files, seen, constraint, depth + 1)


_SCRIPT_BLOCK = re.compile(
    r"(?m)^# /// script[ \t]*$\n(?P<content>(?:^#(?:| .*)$\n)+?)^# ///[ \t]*$"
)


def inline_script_declarations(path: str, data: bytes) -> list[Declaration]:
    """Dependencies declared in a PEP 723 ``# /// script`` block."""
    if b"# /// script" not in data:
        return []
    text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    match = _SCRIPT_BLOCK.search(text)
    if not match:
        return []
    content = "".join(
        line[2:] if line.startswith("# ") else line[1:]
        for line in match.group("content").splitlines(keepends=True)
    )
    try:
        document = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, RecursionError):
        return []
    result = Manifests()
    _Builder(result).requirements(document.get("dependencies"), _Source(path, text), "script")
    local = {str(canonicalize_name(n)): kind for n, kind, _ in _uv_overrides(document)}
    return [replace(d, kind=local.get(d.name, d.kind)) for d in result.declarations]


# -- Python lockfiles --------------------------------------------------------


def _locked_lines(source: _Source) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for number, line in enumerate(source.lines, 1):
        if match := re.match(r'name = "([^"]+)"', line):
            found.setdefault(match.group(1), []).append(number)
    return found


def _registry_fields(url: Any, ecosystem: Ecosystem) -> dict[str, Any]:
    if not isinstance(url, str) or not url or is_public_index(url, ecosystem):
        return {}
    return {"kind": SourceKind.PRIVATE, "index": redact_url(url)}


def _uv_or_poetry_lock(builder: _Builder, source: _Source) -> None:
    document = tomllib.loads(source.text)
    lines = _locked_lines(source)
    for item in _items(document.get("package")):
        entry = _table(item)
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        origin = _table(entry.get("source"))
        fields: dict[str, Any] = {}
        if "registry" in origin:  # uv
            fields = _registry_fields(origin["registry"], "pypi")
            if "://" not in str(origin["registry"]):
                fields = {"kind": SourceKind.LOCAL}
        elif origin.get("type") == "legacy":  # poetry
            fields = _registry_fields(origin.get("url"), "pypi")
        elif "git" in origin or origin.get("type") == "git":
            fields = {"kind": SourceKind.VCS}
        elif "url" in origin and origin.get("type") in (None, "url"):
            fields = {"kind": SourceKind.URL}
        elif origin:
            fields = {"kind": SourceKind.LOCAL}
            if origin.get("virtual") or origin.get("editable"):
                builder.local("pypi", name)
        seen = lines.get(name)
        line = seen.pop(0) if seen else 1
        builder.add("pypi", name, source, line, locked=True, group="lock", **fields)


def _pipfile_lock(builder: _Builder, source: _Source) -> None:
    document = _table(json.loads(source.text))
    urls = {}
    for item in _items(_table(document.get("_meta")).get("sources")):
        entry = _table(item)
        urls[str(entry.get("name", ""))] = str(entry.get("url", ""))
        builder.index("pypi", entry.get("url"), source.path, name=str(entry.get("name", "")))
    for section, table in document.items():
        if section == "_meta":
            continue
        for name, value in _table(table).items():
            entry = _table(value)
            fields = _poetry_entry(entry)
            if "kind" not in fields and isinstance(entry.get("index"), str):
                fields.update(_registry_fields(urls.get(entry["index"]), "pypi"))
            fields.pop("index", None)
            line = source.quoted_line(name)
            builder.add("pypi", name, source, line, locked=True, group=section, **fields)


# -- npm manifests -----------------------------------------------------------

_NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _split_at_version(text: str) -> tuple[str, str]:
    """``@scope/name@range`` to (name, range)."""
    at = text.find("@", 1)
    return (text, "") if at < 0 else (text[:at], text[at + 1 :])


def _npm_spec(name: str, spec: str) -> tuple[str, dict[str, Any]]:
    """The registry name a dependency really refers to, and its source."""
    value = spec.strip()
    if value.startswith("npm:"):
        target, version = _split_at_version(value[4:])
        # Berry writes "npm:^1.0.0" for a plain range.
        if re.match(r"^[\^~>=<*\d]|^(?:latest|next)$", target):
            return name, {"spec": value[4:]}
        return target, {"spec": version}
    lowered = value.lower()
    fields: dict[str, Any] = {"spec": redact_url(value)}
    if lowered.startswith(("workspace:", "file:", "link:", "portal:")):
        fields["kind"] = SourceKind.LOCAL
    elif lowered.startswith(
        ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "ssh:")
    ):
        fields["kind"] = SourceKind.VCS
    elif lowered.startswith(("http:", "https:")):
        fields["kind"] = _location_kind(value)
    elif lowered.startswith(("catalog:", "patch:")):
        pass
    elif value.startswith((".", "/", "~/")):
        fields["kind"] = SourceKind.LOCAL
    elif re.match(r"^[\w.-]+/[\w./-]+(?:#.*)?$", value):
        fields["kind"] = SourceKind.VCS
    return name, fields


def _npm_dependency(
    builder: _Builder, source: _Source, name: str, spec: Any, group: str, line: int
) -> None:
    if isinstance(spec, str):
        target, fields = _npm_spec(name, spec)
        if target != name:
            builder.result.aliases.add(name)
        builder.add("npm", target, source, line, group=group, **fields)


def _package_json(builder: _Builder, source: _Source) -> None:
    document = json.loads(source.text)
    if not isinstance(document, dict):
        raise ValueError("top level is not an object")
    builder.local("npm", document.get("name"))
    for section in _NPM_SECTIONS:
        table = _table(document.get(section))
        if not table:
            continue
        start = source.line_of(f'"{section}"')
        for name, spec in table.items():
            _npm_dependency(
                builder, source, name, spec, section, source.line_of(f'"{name}"', start)
            )
    # Overrides only retarget existing dependencies, unless they alias another package.
    aliases = [
        document.get("overrides"),
        document.get("resolutions"),
        _table(document.get("pnpm")).get("overrides"),
    ]
    pending = [a for a in aliases if isinstance(a, dict)]
    while pending:
        for name, spec in pending.pop().items():
            if isinstance(spec, dict):
                pending.append(spec)
            elif isinstance(spec, str) and spec.startswith("npm:"):
                _npm_dependency(
                    builder, source, name, spec, "overrides", source.line_of(f'"{name}"')
                )


def _resolved_fields(resolved: Any) -> dict[str, Any]:
    if not isinstance(resolved, str) or not resolved:
        return {}
    lowered = resolved.lower()
    if lowered.startswith(("git+", "git:", "github:", "ssh:")):
        return {"kind": SourceKind.VCS}
    if not lowered.startswith(("http:", "https:")):
        return {"kind": SourceKind.LOCAL}
    if is_public_index(resolved, "npm"):
        return {}
    # A registry tarball lives under "<name>/-/"; anything else is a plain download.
    kind = SourceKind.PRIVATE if "/-/" in resolved else SourceKind.URL
    return {"kind": kind, "index": redact_url(resolved.split("/-/")[0])}


def _package_lock(builder: _Builder, source: _Source) -> None:
    document = json.loads(source.text)
    if not isinstance(document, dict):
        raise ValueError("top level is not an object")
    key_lines: dict[str, list[int]] = {}
    for number, line in enumerate(source.lines, 1):
        if match := re.match(r'\s*"([^"]+)"\s*:\s*\{', line):
            key_lines.setdefault(match.group(1), []).append(number)

    def line_for(key: str) -> int:
        numbers = key_lines.get(key)
        return numbers[0] if numbers else 1

    packages = _table(document.get("packages"))
    for key, value in packages.items():
        entry = _table(value)
        if "node_modules/" not in key:
            builder.local("npm", entry.get("name"))
            continue
        folder = key.rsplit("node_modules/", 1)[1]
        name = entry.get("name") if isinstance(entry.get("name"), str) else folder
        if entry.get("inBundle"):
            continue
        if entry.get("link"):
            builder.local("npm", folder)
            continue
        if name != folder:
            builder.result.aliases.add(folder)
        fields = _resolved_fields(entry.get("resolved"))
        builder.add("npm", str(name), source, line_for(key), locked=True, group="lock", **fields)
    if packages:
        return
    pending = [_table(document.get("dependencies"))]
    while pending:
        for folder, value in pending.pop().items():
            entry = _table(value)
            if entry.get("bundled"):
                continue
            name, fields = _npm_spec(folder, str(entry.get("version", "")))
            fields = {**fields, **_resolved_fields(entry.get("resolved"))}
            builder.add("npm", name, source, line_for(folder), locked=True, group="lock", **fields)
            pending.append(_table(entry.get("dependencies")))


_YAML_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _yaml(text: str) -> dict[str, Any]:
    # The C loader and the Python one are both "safe": no object construction.
    return _table(yaml.load(text, Loader=_YAML_LOADER))


def _pnpm_key(key: str) -> tuple[str, str]:
    """Package name and version of a lockfile key in any of the v5 to v9 layouts."""
    key = key.lstrip("/").split("(")[0]
    scoped = key.startswith("@")
    at = key.find("@", 1)
    slashes = key.split("/")
    name_parts = 2 if scoped else 1
    name = "/".join(slashes[:name_parts])
    if at > 0 and (len(name) > at or len(slashes) == name_parts):
        return key[:at], key[at + 1 :]
    return name, "/".join(slashes[name_parts:]).split("_")[0]


def _pnpm_lock(builder: _Builder, source: _Source) -> None:
    # pnpm writes a second YAML document for the dependencies of its own binary.
    documents = [_table(d) for d in yaml.load_all(source.text, Loader=_YAML_LOADER)]
    packages: dict[str, Any] = {}
    importers: list[dict[str, Any]] = []
    for document in documents:
        packages.update(_table(document.get("packages")))
        importers += [
            _table(v) for v in (_table(document.get("importers")) or {".": document}).values()
        ]
    key_lines: dict[str, int] = {}
    for number, line in enumerate(source.lines, 1):
        if match := re.match(r"""^\s+['"]?(/?@?[^\s'"][^'"]*?)['"]?:(?:\s*\{.*\})?\s*$""", line):
            key_lines.setdefault(match.group(1), number)
    for key, value in packages.items():
        entry = _table(value)
        name, version = _pnpm_key(str(key))
        if isinstance(entry.get("name"), str):
            name = entry["name"]
        resolution = _table(entry.get("resolution"))
        _, fields = _npm_spec(name, version)
        fields.pop("spec", None)
        if resolution.get("type") == "git" or "repo" in resolution:
            fields = {"kind": SourceKind.VCS}
        elif "directory" in resolution:
            fields = {"kind": SourceKind.LOCAL}
        elif "tarball" in resolution:
            fields = _resolved_fields(resolution["tarball"])
        line = key_lines.get(str(key), 1)
        builder.add("npm", name, source, line, locked=True, group="lock", **fields)
    for importer in importers:
        for section in _NPM_SECTIONS:
            for name, value in _table(importer.get(section)).items():
                version = str(_table(value).get("version", value))
                if version.startswith(("link:", "workspace:", "file:")):
                    builder.add(
                        "npm",
                        name,
                        source,
                        source.line_of(name),
                        locked=True,
                        kind=SourceKind.LOCAL,
                        group="lock",
                    )


def _yarn_fields(pattern_range: str) -> tuple[str | None, dict[str, Any]]:
    """(real name when aliased, source fields) from the range part of a yarn pattern."""
    if pattern_range.startswith("npm:"):
        target, _ = _split_at_version(pattern_range[4:])
        aliased = not re.match(r"^[\^~>=<*\d]|^(?:latest|next)$", target)
        return (target if aliased else None), {}
    _, fields = _npm_spec("", pattern_range)
    fields.pop("spec", None)
    return None, fields


def _yarn_lock(builder: _Builder, source: _Source) -> None:
    if re.search(r"(?m)^__metadata:", source.text):
        _yarn_berry(builder, source)
        return
    entries: list[tuple[int, list[str], str]] = []
    recognised = False
    for number, line in enumerate(source.lines, 1):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            patterns = [p.strip().strip('"') for p in line.rstrip()[:-1].split(",")]
            entries.append((number, patterns, ""))
            recognised = True
        elif entries and (match := re.match(r'^  resolved:? "?([^"\s]+)', line)):
            number_, patterns, _ = entries[-1]
            entries[-1] = (number_, patterns, match.group(1))
    if not recognised and source.text.strip() and not source.text.lstrip().startswith("#"):
        raise ValueError("no lockfile entries found")
    for number, patterns, resolved in entries:
        for pattern in patterns:
            name, pattern_range = _split_at_version(pattern)
            target, fields = _yarn_fields(pattern_range)
            if not fields:
                fields = _resolved_fields(resolved.split("#")[0])
            builder.add("npm", target or name, source, number, locked=True, group="lock", **fields)


def _yarn_berry(builder: _Builder, source: _Source) -> None:
    key_lines: dict[str, int] = {}
    for number, line in enumerate(source.lines, 1):
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            key_lines.setdefault(line.rstrip()[:-1].strip('"'), number)
    for key, value in _yaml(source.text).items():
        if key == "__metadata":
            continue
        resolution = str(_table(value).get("resolution", ""))
        name, reference = _split_at_version(resolution)
        if not name:
            continue
        fields: dict[str, Any] = {}
        if reference.startswith(("workspace:", "portal:", "link:", "file:")):
            fields = {"kind": SourceKind.LOCAL}
            if reference.startswith("workspace:"):
                builder.local("npm", name)
        elif reference.startswith(("git", "ssh:")) or "#commit=" in reference:
            fields = {"kind": SourceKind.VCS}
        elif reference.startswith(("http:", "https:")):
            fields = _resolved_fields(reference.split("#")[0])
        line = key_lines.get(str(key), 1)
        builder.add("npm", name, source, line, locked=True, group="lock", **fields)


# -- index configuration -----------------------------------------------------


def _npmrc(builder: _Builder, source: _Source) -> None:
    for line in source.lines:
        match = re.match(r"^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)", line)
        if match:
            builder.index(
                "npm", match.group(2).strip("\"'"), source.path, scope=match.group(1) or ""
            )


def _yarnrc(builder: _Builder, source: _Source) -> None:
    for line in source.lines:
        match = re.match(r"""^\s*"?(?:(@[\w.-]+):)?registry"?\s+"?([^"\s]+)""", line)
        if match:
            builder.index("npm", match.group(2), source.path, scope=match.group(1) or "")


def _yarnrc_yml(builder: _Builder, source: _Source) -> None:
    document = _yaml(source.text)
    builder.index("npm", document.get("npmRegistryServer"), source.path)
    for scope, value in _table(document.get("npmScopes")).items():
        url = _table(value).get("npmRegistryServer")
        builder.index("npm", url, source.path, scope=f"@{str(scope).lstrip('@')}")


def _pnpm_workspace(builder: _Builder, source: _Source) -> None:
    document = _yaml(source.text)
    for scope, url in _table(document.get("registries")).items():
        builder.index("npm", url, source.path, scope="" if scope == "default" else str(scope))
    builder.index("npm", document.get("registry"), source.path)
    catalogs = [document.get("catalog"), *_table(document.get("catalogs")).values()]
    for catalog in catalogs:
        for name, spec in _table(catalog).items():
            _npm_dependency(builder, source, str(name), spec, "catalog", source.line_of(str(name)))


def _pip_conf(builder: _Builder, source: _Source) -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(source.text)
    for section in parser.sections():
        for key in ("index-url", "extra-index-url", "find-links"):
            for url in parser.get(section, key, fallback="").split():
                builder.index("pypi", url, source.path)


def _uv_toml(builder: _Builder, source: _Source) -> None:
    _uv(builder, source, tomllib.loads(source.text))


def _conda_environment(builder: _Builder, source: _Source) -> None:
    for item in _items(_yaml(source.text).get("dependencies")):
        if isinstance(item, str):
            name = re.split(r"[=<>!~\s\[]", item.split("::")[-1])[0]
            builder.result.unverified_names.add(canonicalize_name(name))
        for value in _items(_table(item).get("pip")):
            text = str(value)
            if not text.startswith("-") and "://" not in text and "/" not in text:
                builder.requirement(text, source, source.line_of(text), group="conda:pip")


# -- dispatch ----------------------------------------------------------------

_PARSERS: Mapping[str, Callable[[_Builder, _Source], None]] = {
    "pyproject.toml": _pyproject,
    "setup.py": _setup_py,
    "setup.cfg": _setup_cfg,
    "Pipfile": _pipfile,
    "uv.lock": _uv_or_poetry_lock,
    "poetry.lock": _uv_or_poetry_lock,
    "Pipfile.lock": _pipfile_lock,
    "package.json": _package_json,
    "package-lock.json": _package_lock,
    "npm-shrinkwrap.json": _package_lock,
    "pnpm-lock.yaml": _pnpm_lock,
    "yarn.lock": _yarn_lock,
    ".npmrc": _npmrc,
    ".yarnrc": _yarnrc,
    ".yarnrc.yml": _yarnrc_yml,
    "pnpm-workspace.yaml": _pnpm_workspace,
    "pip.conf": _pip_conf,
    "pip.ini": _pip_conf,
    "uv.toml": _uv_toml,
    "environment.yml": _conda_environment,
    "environment.yaml": _conda_environment,
}
_LOCKFILES = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    }
)
_REQUIREMENTS = re.compile(r"^(?:.*[-_.])?(?:requirements|constraints)(?:[-_.].*)?\.(?:txt|in)$")


def manifest_kind(path: str) -> str | None:
    """Parser key for a manifest path, None for other files."""
    directory, name = posixpath.split(path)
    if name in _PARSERS:
        return name
    if _REQUIREMENTS.match(name.lower()):
        lowered = name.lower()
        pins = "constraints" in lowered and "requirements" not in lowered
        return "constraints" if pins else "requirements"
    if posixpath.basename(directory) == "requirements" and name.endswith((".txt", ".in")):
        return "requirements"
    return None


def _load(result: Manifests, path: str, read: Read, limit: int) -> _Source | None:
    data = read(path)
    if data is None:
        return None
    if len(data) > limit:
        result.note("MANIFEST_TOO_LARGE", f"larger than {limit} bytes; not read", path)
        result.unparsed.add(path)
        return None
    try:
        encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        return _Source(path, data.decode(encoding))
    except UnicodeDecodeError:
        result.note("MANIFEST_PARSE_FAILED", "not text", path)
        result.unparsed.add(path)
        return None


def _parse_one(builder: _Builder, source: _Source, kind: str) -> None:
    result = builder.result
    before = len(result.declarations)
    try:
        _PARSERS[kind](builder, source)
    except (
        ValueError,  # includes TOML and JSON decode errors
        SyntaxError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        MemoryError,
        configparser.Error,
        yaml.YAMLError,
    ) as exc:
        del result.declarations[before:]
        result.unparsed.add(source.path)
        result.note("MANIFEST_PARSE_FAILED", f"{type(exc).__name__}", source.path)


def _apply_sources(
    result: Manifests, overrides: Mapping[str, tuple[SourceKind, str]]
) -> list[Declaration]:
    """Resolve pinned indexes and ``tool.uv.sources`` into source kinds."""
    named = {(i.ecosystem, i.name): i for i in result.indexes if i.name}
    scopes = {i.scope: i for i in result.indexes if i.scope and not i.public}
    resolved = []
    for item in result.declarations:
        kind, index = item.kind, item.index
        if item.ecosystem == "pypi" and item.name in overrides:
            override, pinned = overrides[item.name]
            if override is not SourceKind.REGISTRY:
                kind = override
            index = pinned or index
        if kind is SourceKind.REGISTRY and index:
            found = named.get((item.ecosystem, index))
            url = found.url if found else index
            if not is_public_index(url, item.ecosystem):
                kind, index = SourceKind.PRIVATE, url
        scoped = scopes.get(item.name.split("/")[0]) if item.ecosystem == "npm" else None
        if kind is SourceKind.REGISTRY and scoped:
            kind, index = SourceKind.PRIVATE, scoped.url
        resolved.append(replace(item, kind=kind, index=index))
    return resolved


def parse_manifests(paths: Iterable[str], read: Read) -> Manifests:
    """Every manifest, lockfile and index configuration among ``paths``."""
    files = frozenset(paths)
    result = Manifests()
    builder = _Builder(result)
    seen: set[tuple[str, bool]] = set()
    overrides: dict[str, tuple[SourceKind, str]] = {}
    for path in sorted(files):
        kind = manifest_kind(path)
        if kind is None:
            continue
        limit = MAX_LOCKFILE_BYTES if kind in _LOCKFILES else MAX_MANIFEST_BYTES
        if kind in ("requirements", "constraints"):
            constraint = kind == "constraints"
            if (path, constraint) in seen:
                continue
            seen.add((path, constraint))
            if source := _load(result, path, read, limit):
                _requirements(builder, source, read, files, seen, constraint)
            continue
        source = _load(result, path, read, limit)
        if source is None:
            continue
        _parse_one(builder, source, kind)
        if kind == "pyproject.toml" and path not in result.unparsed:
            for name, source_kind, index in _uv_overrides(tomllib.loads(source.text)):
                overrides.setdefault(canonicalize_name(name), (source_kind, index))
    result.declarations = _apply_sources(result, overrides)
    result.declarations = sorted(
        set(result.declarations),
        key=lambda d: (d.ecosystem, d.name, d.path, d.line, d.group, d.spec, d.kind),
    )
    result.notes.sort(key=lambda n: (n.path, n.code, n.message))
    return result
