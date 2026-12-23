"""Build the internal import graph of a repository.

Module ids
    Python: the dotted name relative to the deepest of the given ``roots``,
    ``src`` or the repository root (``pkg/__init__.py`` is ``pkg``; a second file
    claiming the same name keeps its path). TypeScript/JavaScript: the path.

Which module an import points at
    An edge goes only to the module the statement actually takes something from.
    ``from pkg import sub`` points at ``pkg/sub.py``; ``from pkg import NAME``
    (not a submodule) points at ``pkg/__init__.py``; ``import a.b.c`` points at
    ``a.b.c``. The implicit initialisation of parent packages never creates an
    edge: it would report ``pkg <-> pkg.sub`` cycles whenever ``pkg/__init__``
    re-exports a submodule that imports a sibling, which Python handles and no
    reader would call circular.

Where a Python name is looked up
    In the directories from the importer's own upwards that are in no package, then in
    ``roots``, ``src`` and the repository root, then in the other projects of the
    repository. A directory that is only guessed to be on ``sys.path`` gives way to the
    standard library, to a declared dependency (``third_party``) and to names it does not
    hold. What a repository keeps under its tests, fixtures, stubs or examples is never
    offered to the code outside of them.

Edges
    ``edges`` holds runtime imports (function-level ones included, and listed in
    ``deferred_edges``); ``type_edges`` holds pairs linked only for the type
    checker (``TYPE_CHECKING``, ``import type``, ``.pyi``, ``.d.ts``). ``uses`` holds the
    statements behind each edge, with only the names that reach that module.

Externals
    Every import that resolves to nothing local, keyed by top-level package name.
    Python standard-library names are included (callers filter with
    ``sys.stdlib_module_names``); Node builtins, ``node:`` and other URL-like
    specifiers and unresolved path aliases (``@/``, ``~/``, ``#``) are not. A name
    that only a stub (``.pyi``) or another workspace package provides is listed here
    and has an edge as well.

Unresolved
    Imports of the repository's own code that reach no analysed file, or that may reach
    one on a guess. ``Unresolved.targets`` says where they probably lead.

``roots`` are repository-relative source directories. ``read`` returns the bytes of any
repository file and is how ``tsconfig.json``, ``jsconfig.json``, ``package.json`` and
Python project files are found; without it, only plain paths are resolved.
"""

from __future__ import annotations

import json
import posixpath
import re
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from functools import cached_property

from tree_sitter import Tree

from caliper.graph.frontend import language_of
from caliper.graph.ir import ImportGraph, ImportIR, ModuleIR, Unresolved
from caliper.graph.python_frontend import module_symbols

_EXTENSIONS = (".ts", ".tsx", ".d.ts", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
_EMITTED = {
    ".js": (".ts", ".tsx", ".d.ts"),
    ".jsx": (".tsx",),
    ".mjs": (".mts", ".d.mts"),
    ".cjs": (".cts", ".d.cts"),
}
# Code a specifier names with its extension; the last three are not analysed.
_CODE = frozenset({*_EXTENSIONS, *_EMITTED, ".vue", ".svelte", ".astro"})
# Files an import may name that hold no code.
_ASSETS = frozenset(
    {
        ".css", ".scss", ".sass", ".less", ".styl", ".json", ".svg", ".png", ".jpg", ".jpeg",
        ".gif", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3",
        ".mp4", ".webm", ".wasm", ".html", ".md", ".mdx", ".txt", ".yaml", ".yml", ".graphql",
        ".gql", ".glsl", ".pdf", ".csv", ".node",
    }
)  # fmt: skip
NODE_BUILTINS = frozenset(
    {
        "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
        "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
        "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
        "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
        "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
        "worker_threads", "zlib",
    }
)  # fmt: skip
# Standard-library packages: a dotted name below one of them is not a local module either.
_STDLIB_PACKAGES = frozenset(
    {
        "asyncio", "collections", "compression", "concurrent", "ctypes", "curses", "dbm",
        "distutils", "email", "encodings", "ensurepip", "html", "http", "idlelib", "importlib",
        "json", "lib2to3", "logging", "multiprocessing", "os", "pathlib", "pydoc_data", "re",
        "sqlite3", "string", "sysconfig", "tkinter", "tomllib", "unittest", "urllib", "venv",
        "wsgiref", "xml", "xmlrpc", "zipfile", "zoneinfo",
    }
)  # fmt: skip
# Directories whose content is no installed or importable code for anything outside of them.
_SECLUDED = re.compile(
    r"^(_*tests?_*|_*specs?_*|_*mocks?_*|testing|testdata|test[_-].*|.*[_-]tests?|e2e|fixtures?"
    r"|fakes?|stubs?|typings|examples?|samples?|demos?|docs?|templates?|vendor|third_party)$",
    re.IGNORECASE,
)
_PROJECT_FILES = ("pyproject.toml", "setup.py", "setup.cfg")
_WORKSPACE_FILES = ("pnpm-workspace.yaml", "lerna.json", "rush.json", "nx.json")
_DEPENDENCIES = ("dependencies", "devDependencies", "peerDependencies")
_LINKED = ("workspace:", "file:", "link:", "portal:")
_BUILD_OUTPUT = re.compile(r"^(?:dist|lib|build|out|esm|cjs|es)/")

# Length of an `extends` or `references` chain. Honest ones have a handful of links; the
# limit bounds the recursion.
_MAX_CONFIG_CHAIN = 64
# Directories of either kind that hold the same top-level name and are looked into.
_MAX_PLACES = 64
# Patterns in one alias table, and targets of one alias: every import is held against them.
_MAX_WILDCARDS = 2_000
_MAX_TARGETS = 100

# Both patterns also match what is not terminated, so that no input is scanned twice.
_JSON_STRING = r'"(?:\\.|[^"\\\n])*+"?'
_JSON_COMMENT = re.compile(rf"({_JSON_STRING})|//[^\n]*|/\*.*?(?:\*/|\Z)", re.DOTALL)
_JSON_TRAILING_COMMA = re.compile(rf"({_JSON_STRING})|,(?=\s*[}}\]])", re.DOTALL)

Read = Callable[[str], bytes | None]
Load = Callable[[str], ModuleIR | None]


def _parse_jsonc(data: bytes) -> dict | None:
    try:
        content = data.decode("utf-8-sig", "replace")
        content = _JSON_COMMENT.sub(lambda m: m.group(1) or " ", content)
        content = _JSON_TRAILING_COMMA.sub(lambda m: m.group(1) or "", content)
        value = json.loads(content)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def load_jsonc(data: bytes) -> dict:
    """Parse JSON that may carry comments and trailing commas; ``{}`` if it cannot be read."""
    return _parse_jsonc(data) or {}


def _join(directory: str, relative: str) -> str:
    joined = posixpath.normpath(posixpath.join(directory or ".", relative))
    return "" if joined == "." else joined


def _ancestors(directory: str) -> Iterable[str]:
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
    yield ""


def _within(path: str, directory: str) -> bool:
    return not directory or path == directory or path.startswith(directory + "/")


def _relative_to(path: str, root: str) -> str | None:
    if not root:
        return path
    return path[len(root) + 1 :] if path.startswith(root + "/") else None


def _is_secluded(directory: str, importer: str) -> bool:
    """Whether a directory belongs to tests, fixtures or examples the importer is not in."""
    prefix = ""
    for segment in directory.split("/") if directory else ():
        prefix = f"{prefix}/{segment}" if prefix else segment
        if _SECLUDED.match(segment) and not _within(importer, prefix):
            return True
    return False


@dataclass
class _Resolution:
    """What one import statement points at."""

    targets: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    """Files, each with the imported names that come from it."""
    external: str | None = None
    unresolved: tuple[str, ...] | None = None
    """Where an import of local code that was not found, or not for certain, may lead."""


@dataclass(frozen=True)
class _Place:
    """A directory a dotted name may start from."""

    root: str
    certain: bool
    """Known to be on ``sys.path``, as opposed to guessed from the layout."""
    remote: bool = False
    """Not above the importer."""


class _PythonResolver:
    def __init__(
        self,
        files: list[str],
        roots: list[str],
        load: Load,
        read: Read | None,
        third_party: Callable[[str], bool],
    ) -> None:
        self.files = set(files)
        self.load = load
        self.read = read
        self.third_party = third_party
        self.directories = {d for path in files for d in _ancestors(posixpath.dirname(path))}
        self.packages = {
            posixpath.dirname(f) for f in files if posixpath.basename(f).startswith("__init__.")
        }
        self.holders: dict[str, set[str]] = {}
        """Directories that hold a module, package or folder, by its name."""
        for path in (*files, *self.directories):
            parent, base = posixpath.split(path)
            if path:
                self.holders.setdefault(base.rsplit(".", 1)[0], set()).add(parent)
        self.inside: dict[str, bool] = {"": False}
        self.known_places: dict[tuple[str, str], list[_Place]] = {}
        self.conventional = {"", "src", *roots}
        self.id_roots = sorted(self.conventional, key=len, reverse=True)

    # -- places ---------------------------------------------------------------

    def in_package(self, directory: str) -> bool:
        # A directory inside a regular package is a namespace portion, not a source root,
        # unless a name on the way, such as `.templates`, cannot be imported.
        above = []
        while directory not in self.inside:
            above.append(directory)
            directory = posixpath.dirname(directory)
        for path in reversed(above):
            parent, name = posixpath.split(path)
            self.inside[path] = path in self.packages or (
                self.inside[parent] and name.isidentifier()
            )
        return self.inside[above[0] if above else directory]

    @cached_property
    def projects(self) -> set[str]:
        """Source roots of the Python projects in the repository."""
        found = set()
        for directory in self.directories if self.read else ():
            if self.read and any(self.read(_join(directory, f)) for f in _PROJECT_FILES):
                found.add(directory)
                found.update(_join(directory, inner) for inner in ("src", "lib", "python"))
        return {root for root in found if root in self.directories and not self.in_package(root)}

    def elsewhere(self, top: str) -> list[str]:
        """Source roots other than the conventional ones that hold a top-level name."""
        return sorted(
            parent
            for parent in self.holders.get(top, set()) - self.conventional
            if parent in self.projects
            or (_join(parent, top) in self.packages and not self.in_package(parent))
        )

    def places(self, top: str, importer: str) -> list[_Place]:
        """Where a top-level name is found, in the order to look."""
        here = posixpath.dirname(importer)
        if (top, here) not in self.known_places:
            self.known_places[top, here] = list(self.find_places(top, here))
        return self.known_places[top, here]

    def find_places(self, top: str, here: str) -> Iterator[_Place]:
        holders = self.holders.get(top, set())
        above = sorted((d for d in holders if _within(here, d)), key=len, reverse=True)
        for directory in above[:_MAX_PLACES]:
            if directory in self.conventional:
                yield _Place(directory, certain=True)
            elif not self.in_package(directory):
                yield _Place(directory, certain=directory in self.projects)
        for root in sorted((self.conventional & holders) - set(above[:_MAX_PLACES])):
            yield _Place(root, certain=True)
        remote = [
            root
            for root in self.elsewhere(top)
            if not _within(here, root) and not _is_secluded(root, here)
        ]
        for root in remote[:_MAX_PLACES]:
            yield _Place(root, certain=root in self.projects, remote=True)

    # -- files ----------------------------------------------------------------

    @staticmethod
    def dotted(path: str, root: str) -> str | None:
        relative = _relative_to(path, root)
        if relative is None:
            return None
        parts = relative.rsplit(".", 1)[0].split("/")
        if len(parts) > 1 and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts) if all(part.isidentifier() for part in parts) else None

    def module_ids(self) -> dict[str, str]:
        def priority(path: str) -> tuple[bool, int, str]:
            return (
                path.endswith(".pyi"),
                0 if posixpath.basename(path).startswith("__init__.") else 1,
                path,
            )

        ids: dict[str, str] = {}
        for path in sorted(self.files, key=priority):
            name = next((n for root in self.id_roots if (n := self.dotted(path, root))), path)
            ids[path if name in ids else name] = path
        return ids

    def at(self, stem: str) -> str | None:
        """The file a module path (without extension) stands for: package before module."""
        prefix = f"{stem}/" if stem else ""
        for candidate in (
            f"{prefix}__init__.py",
            f"{stem}.py",
            f"{prefix}__init__.pyi",
            f"{stem}.pyi",
        ):
            if candidate in self.files:
                return candidate
        return None

    def locate(self, stem: str) -> tuple[str | None, str | None]:
        """(file, directory of its submodules); a namespace package has only a directory."""
        found = self.at(stem)
        if found is None:
            return None, stem if stem in self.directories else None
        is_package = posixpath.basename(found).startswith("__init__.")
        return found, posixpath.dirname(found) if is_package else None

    def has_submodule(self, directory: str | None, names: Iterable[str]) -> bool:
        stems = [f"{directory}/{name}" for name in names] if directory is not None else []
        return any(self.at(stem) is not None or stem in self.directories for stem in stems)

    def defines(self, path: str, names: Iterable[str], top: str) -> bool:
        """Whether a module binds one of ``names`` itself, not through a package ``top``."""
        module = self.load(path)
        if module is None:
            return False
        tree: Tree = module.tree  # type: ignore[assignment]
        bound = set(module_symbols(tree.root_node)[0])
        for item in module.imports:
            if item.level or item.module.split(".")[0] != top:
                bound.update(item.names)
        return any(name in bound for name in names)

    # -- resolution -----------------------------------------------------------

    def resolve(self, item: ImportIR, importer: str) -> _Resolution:
        if item.level:
            return self.relative(item, importer)
        parts = item.module.split(".")
        top = parts[0]
        missing: str | None = None
        exists = parts[-1] in self.holders
        remote: list[tuple[_Resolution, bool]] = []
        for place in self.places(top, importer):
            if not exists and (missing or place.remote):
                continue
            stem = _join(place.root, "/".join(parts))
            found, directory = self.locate(stem)
            if found is None and directory is None:
                base = _join(place.root, top)
                # An example of using a library often sits in a folder named after it.
                own = base in self.packages or (
                    _within(importer, base)
                    and (place.certain or _join(base, parts[1]) in self.directories)
                )
                if missing is None and own and not place.remote:
                    missing = f"{stem}.py"
                continue
            local = self.is_local(place, item, importer, found, directory)
            if local is False:
                continue
            resolution = self.taken(item, found, directory)
            if local is None:
                guesses = tuple(path for path, _ in resolution.targets)
                return _Resolution(external=top, unresolved=guesses or None)
            if found is not None and found.endswith(".pyi"):
                resolution.external = top
            if not place.remote:
                return resolution
            remote.append((resolution, place.certain))
        if len(remote) == 1 and remote[0][1]:
            return remote[0][0]
        if remote:
            guesses = [path for resolution, _ in remote for path, _ in resolution.targets]
            return _Resolution(unresolved=tuple(guesses))
        if missing and top not in sys.stdlib_module_names and not self.third_party(top):
            return _Resolution(unresolved=(missing,))
        return _Resolution(external=top)

    def is_local(
        self,
        place: _Place,
        item: ImportIR,
        importer: str,
        found: str | None,
        directory: str | None,
    ) -> bool | None:
        """Whether an import means the local module of that name rather than a library.

        ``None``: the module fits, but so does a declared dependency.
        """
        top, _, rest = item.module.partition(".")
        base = _join(place.root, top)
        submodule = bool(rest) or self.has_submodule(directory, item.names)
        if top in sys.stdlib_module_names and (top in _STDLIB_PACKAGES or not submodule):
            return False
        if found is None and not submodule:
            # A folder without `__init__` yields nothing but submodules, so this fails unless
            # the name is that of a library. Below a source root it is taken for a mistake.
            return (
                place.certain
                and not self.third_party(top)
                and any(_within(p, base) for p in self.packages if p)
            )
        if place.certain:
            return True
        if found is not None and found.endswith(".pyi"):
            return False
        if self.third_party(top):
            return None if submodule and not place.remote else False
        if submodule or (found is not None and self.defines(found, item.names, top)):
            return True
        # `import redis` inside `clients/redis/` means the library, not its own package. The
        # directory of a script is on sys.path, so its modules need no further evidence.
        return not place.remote and not _within(importer, base)

    def relative(self, item: ImportIR, importer: str) -> _Resolution:
        directory = posixpath.dirname(importer)
        for _ in range(item.level - 1):
            if not directory:
                return _Resolution()
            directory = posixpath.dirname(directory)
        stem = "/".join(filter(None, [directory, *item.module.split(".")]))
        found, inner = self.locate(stem)
        if found is None and inner is None:
            return _Resolution(unresolved=(f"{stem}.py",))
        return self.taken(item, found, inner)

    def taken(self, item: ImportIR, found: str | None, directory: str | None) -> _Resolution:
        """The file each imported name comes from: a submodule, else the module itself."""
        if not item.names:
            return _Resolution([(found, ())] if found else [])
        targets: dict[str, list[str]] = {}
        missing = []
        for name in item.names:
            target = found
            if directory is not None and name != "*":
                stem = f"{directory}/{name}" if directory else name
                target = self.at(stem)
                if target is None and stem in self.directories:
                    continue
                target = target or found
                if target is None:
                    missing.append(f"{stem}.py")
            if target is not None:
                targets.setdefault(target, []).append(name)
        return _Resolution(
            [(path, tuple(names)) for path, names in targets.items()],
            unresolved=tuple(missing) or None,
        )


# -- TypeScript / JavaScript --------------------------------------------------


@dataclass
class _TsConfig:
    base_url: str | None = None
    exact: dict[str, list[str]] = field(default_factory=dict)
    wildcards: list[tuple[str, str, list[str]]] = field(default_factory=list)
    """(prefix, suffix, targets) of each pattern with a ``*``, most specific first."""
    paths_dir: str = ""

    @property
    def has_paths(self) -> bool:
        return bool(self.exact or self.wildcards)

    def borrow(self, other: _TsConfig) -> None:
        self.exact, self.wildcards = other.exact, other.wildcards
        self.paths_dir = other.paths_dir

    def match(self, specifier: str) -> tuple[list[str], str, bool] | None:
        """(targets, what ``*`` stands for, whether the pattern is only ``*``)."""
        if specifier in self.exact:
            return self.exact[specifier], "", False
        for head, tail, targets in self.wildcards:
            if (
                len(specifier) >= len(head) + len(tail)
                and specifier.startswith(head)
                and specifier.endswith(tail)
            ):
                middle = specifier[len(head) : len(specifier) - len(tail)]
                return targets, middle, not (head or tail)
        return None


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _leaves(value: object) -> list[str]:
    """The paths of a package.json target, whatever conditions they depend on."""
    found: list[str] = []
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            found.append(current)
        elif isinstance(current, dict):
            pending.extend(reversed(current.values()))
        elif isinstance(current, list):
            pending.extend(reversed(current))
    return found


def _select(table: object, key: str) -> list[str]:
    """Targets of ``key`` in an ``imports`` or ``exports`` table, ``*`` filled in."""
    if not isinstance(table, dict):
        return _leaves(table) if key == "." else []
    if table and not any(str(k).startswith((".", "#")) for k in table):
        return _leaves(table) if key == "." else []  # conditions for the package root
    if key in table:
        return _leaves(table[key])
    best = ""
    middle = ""
    for pattern in table:
        head, star, tail = pattern.partition("*")
        if (
            star
            and key.startswith(head)
            and key.endswith(tail)
            and len(key) >= len(head) + len(tail)
            # The longest prefix wins, then the longest pattern, as in Node.
            and (len(head), len(pattern)) > (len(best.partition("*")[0]), len(best))
        ):
            best, middle = pattern, key[len(head) : len(key) - len(tail)]
    return [target.replace("*", middle) for target in _leaves(table[best])] if best else []


def _package_name(specifier: str) -> str | None:
    """The npm package a bare specifier names, if it can name one."""
    if not specifier or specifier.startswith(("#", "~", "@/")) or ":" in specifier:
        return None
    parts = specifier.split("/")
    name = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
    return None if name in NODE_BUILTINS else name


class _ScriptResolver:
    def __init__(self, files: list[str], read: Read | None, max_bytes: int) -> None:
        self.files = set(files)
        self.read = read
        self.max_bytes = max_bytes
        self.raw: dict[str, dict | None] = {}
        self.configs: dict[str, _TsConfig | None] = {}
        self.nearest: dict[str, _TsConfig | None] = {}
        self.surroundings: dict[str, tuple[tuple[str, dict] | None, bool, list[dict]]] = {}
        self.malformed: set[str] = set()
        self.unread: set[str] = set()
        """Files whose aliases are unknown: too large, too deep or malformed."""

    # -- configuration --------------------------------------------------------

    def json(self, path: str) -> dict | None:
        """A configuration file, ``None`` if there is none."""
        if path not in self.raw:
            data = self.read(path) if self.read else None
            if data is not None and len(data) > self.max_bytes:
                self.unread.add(path)
                data = b"{}"
            parsed = None if data is None else _parse_jsonc(data)
            if data is not None and parsed is None:
                self.malformed.add(path)
                parsed = {}
            self.raw[path] = parsed
        return self.raw[path]

    def is_bounded(self, path: str, table: dict) -> bool:
        """Whether an alias table is small enough to hold every import against it."""
        fits = (
            sum(1 for key in table if "*" in key) <= _MAX_WILDCARDS
            and max((len(_leaves(value)) for value in table.values()), default=0) <= _MAX_TARGETS
        )
        if not fits:
            self.unread.add(path)
        return fits

    def config(self, path: str, seen: set[str], depth: int = 0) -> _TsConfig | None:
        raw = self.json(path) if path not in seen else None
        if raw is None:
            return None
        if depth > _MAX_CONFIG_CHAIN:
            self.unread.add(path)
            return None
        if path in self.malformed:
            self.unread.add(path)
        seen.add(path)
        directory = posixpath.dirname(path)
        config = _TsConfig()
        self.inherit(config, raw.get("extends"), directory, seen, depth + 1)
        self.apply(config, raw.get("compilerOptions"), path)
        if not config.has_paths:
            self.follow_references(config, raw.get("references"), directory, seen, depth + 1)
        return config

    def apply(self, config: _TsConfig, options: object, path: str) -> None:
        if not isinstance(options, dict):
            return
        directory = posixpath.dirname(path)
        if isinstance(options.get("baseUrl"), str):
            config.base_url = _join(directory, options["baseUrl"])
        paths = options.get("paths")
        if not isinstance(paths, dict) or not self.is_bounded(path, paths):
            return
        config.paths_dir = directory
        config.exact = {k: _strings(v) for k, v in paths.items() if "*" not in k}
        wildcards = [(*k.partition("*")[::2], _strings(v)) for k, v in paths.items() if "*" in k]
        config.wildcards = sorted(wildcards, key=lambda w: -len(w[0]))

    def inherit(
        self, config: _TsConfig, extends: object, directory: str, seen: set[str], depth: int
    ) -> None:
        for parent in [extends] if isinstance(extends, str) else _strings(extends):
            if not parent.startswith("."):
                continue  # configs shipped in packages are not read
            target = _join(directory, parent)
            inherited = self.config(target, seen, depth) or self.config(
                f"{target}.json", seen, depth
            )
            if inherited is None:
                continue
            if inherited.base_url is not None:
                config.base_url = inherited.base_url
            if inherited.has_paths:
                config.borrow(inherited)

    def follow_references(
        self, config: _TsConfig, references: object, directory: str, seen: set[str], depth: int
    ) -> None:
        """Solution-style configs keep the aliases in the projects they reference."""
        for reference in references if isinstance(references, list) else []:
            if not (isinstance(reference, dict) and isinstance(reference.get("path"), str)):
                continue
            target = _join(directory, reference["path"])
            child = self.config(target, seen, depth) or self.config(
                _join(target, "tsconfig.json"), seen, depth
            )
            if child and child.has_paths:
                config.borrow(child)
                config.base_url = child.base_url
                return

    def config_for(self, directory: str) -> _TsConfig | None:
        """The configuration of the closest directory above that has one."""
        if directory not in self.nearest:
            self.nearest[directory] = next(
                (c for a in _ancestors(directory) if (c := self.config_in(a)) is not None), None
            )
        return self.nearest[directory]

    def config_in(self, directory: str) -> _TsConfig | None:
        if directory not in self.configs:
            self.configs[directory] = self.config(
                _join(directory, "tsconfig.json"), set()
            ) or self.config(_join(directory, "jsconfig.json"), set())
        return self.configs[directory]

    # -- packages -------------------------------------------------------------

    def manifest(self, directory: str) -> dict | None:
        path = _join(directory, "package.json")
        if path not in self.raw and (found := self.json(path)):
            for key in ("imports", "exports"):
                if isinstance(found.get(key), dict) and not self.is_bounded(path, found[key]):
                    del found[key]
        return self.json(path)

    def around(self, directory: str) -> tuple[tuple[str, dict] | None, bool, list[dict]]:
        """(package a directory belongs to, whether it is in a workspace, the dependency
        tables that apply to it)."""
        if directory not in self.surroundings:
            above = [(a, m) for a in _ancestors(directory) if (m := self.manifest(a)) is not None]
            workspace = any(m.get("workspaces") for _, m in above) or any(
                self.read and self.read(_join(a, f))
                for a in _ancestors(directory)
                for f in _WORKSPACE_FILES
            )
            tables = [t for _, m in above for k in _DEPENDENCIES if isinstance(t := m.get(k), dict)]
            self.surroundings[directory] = above[0] if above else None, workspace, tables
        return self.surroundings[directory]

    def enclosing(self, directory: str) -> tuple[str, dict] | None:
        """The package a directory belongs to."""
        return self.around(directory)[0]

    @cached_property
    def packages(self) -> dict[str, list[str]]:
        """Directories of the repository's own packages by package name."""
        named: dict[str, list[str]] = {}
        for directory in sorted({d for f in self.files for d in _ancestors(posixpath.dirname(f))}):
            name = (self.manifest(directory) or {}).get("name")
            if isinstance(name, str) and name:
                named.setdefault(name, []).append(directory)
        return named

    def own_package(self, name: str, importer: str) -> str | None:
        """Directory of the repository's package a bare specifier means."""
        if name not in self.packages:
            return None
        directory = posixpath.dirname(importer)
        enclosing = self.enclosing(directory)
        if enclosing and enclosing[1].get("name") == name:
            # A package may import itself only through `exports`; otherwise the name is a
            # library that happens to be called the same.
            return enclosing[0] if enclosing[1].get("exports") else None
        _, workspace, tables = self.around(directory)
        linked = any(str(t.get(name, "")).startswith(_LINKED) for t in tables)
        if not linked and not workspace:
            return None
        # An example is no workspace member just because it carries the name of a library.
        viewer = importer if linked else ""
        found = [d for d in self.packages[name] if not _is_secluded(d, viewer)]
        return found[0] if len(found) == 1 else None

    # -- resolution -----------------------------------------------------------

    def at(self, stem: str, from_typescript: bool) -> str | None:
        """Apply extension and index resolution to a path taken from a specifier."""
        base, extension = posixpath.splitext(stem)
        emitted = [base + e for e in _EMITTED.get(extension, ())]
        exact = [stem] if stem else []
        ordered = emitted + exact if from_typescript else exact + emitted
        index = f"{stem}/index" if stem else "index"
        ordered += [stem + e for e in _EXTENSIONS] + [index + e for e in _EXTENSIONS]
        return next((c for c in ordered if c in self.files), None)

    def target_of(self, directory: str, targets: list[str]) -> str | None:
        """The source file of a package.json target, which often names the build output."""
        for target in targets:
            relative = target.removeprefix("./")
            sources = [relative]
            if _BUILD_OUTPUT.match(relative):
                source = _BUILD_OUTPUT.sub("", relative)
                sources += [f"src/{source}", source]
            for candidate in sources:
                stem = candidate.removesuffix(".d.ts") if candidate != relative else candidate
                if found := self.at(_join(directory, stem), True):
                    return found
        return None

    def in_package(self, directory: str, manifest: dict, subpath: str) -> str | None:
        """The source file of ``subpath`` (``.`` for the package itself)."""
        if manifest.get("exports") is not None:
            return self.target_of(directory, _select(manifest["exports"], subpath))
        if subpath != ".":
            return self.target_of(directory, [subpath, f"src/{subpath[2:]}"])
        entries = [manifest.get(k) for k in ("source", "types", "typings", "module", "main")]
        named = [e for e in entries if isinstance(e, str)]
        return self.target_of(directory, [*named, "index", "src/index"])

    def resolve(self, item: ImportIR, importer: str) -> _Resolution:
        specifier = item.module.split("?")[0]
        typescript = language_of(importer) == "typescript"
        directory = posixpath.dirname(importer)
        if specifier.startswith("/"):
            # Bundlers serve the package directory as the root; Node would read the disk.
            enclosing = self.enclosing(directory)
            found = self.at(_join(enclosing[0] if enclosing else "", specifier[1:]), typescript)
            return _Resolution(unresolved=(found,) if found else None)
        if specifier in (".", "..") or specifier.startswith(("./", "../")):
            stem = _join(directory, specifier)
            return self.result(item, self.at(stem, typescript), stem)
        if specifier.startswith("#"):
            aliased = self.aliased(item, specifier, directory, typescript)
            return aliased or self.subpath(item, specifier, directory)
        return self.aliased(item, specifier, directory, typescript) or self.bare(
            item, specifier, importer
        )

    @staticmethod
    def result(item: ImportIR, found: str | None, stem: str) -> _Resolution:
        if found is not None:
            return _Resolution([(found, item.names)])
        extension = posixpath.splitext(stem)[1].lower()
        if extension in _ASSETS or stem.startswith("../"):
            return _Resolution()
        return _Resolution(unresolved=(stem if extension in _CODE else f"{stem}.ts",))

    def aliased(
        self, item: ImportIR, specifier: str, directory: str, typescript: bool
    ) -> _Resolution | None:
        """What ``paths`` and ``baseUrl`` make of a specifier, None if they do not apply."""
        config = self.config_for(directory)
        if config is None:
            return None
        match = config.match(specifier)
        if match is not None:
            targets, middle, catch_all = match
            base = config.base_url if config.base_url is not None else config.paths_dir
            stems = [_join(base, target.replace("*", middle)) for target in targets]
            for stem in stems:
                if found := self.at(stem, typescript):
                    return self.result(item, found, stem)
            if not catch_all:
                # An alias that points nowhere is still not a package.
                return self.result(item, None, stems[0]) if stems else _Resolution()
        if config.base_url is None:
            return None
        found = self.at(_join(config.base_url, specifier), typescript)
        return _Resolution([(found, item.names)]) if found else None

    def subpath(self, item: ImportIR, specifier: str, directory: str) -> _Resolution:
        """``#name`` through the ``imports`` of the enclosing package."""
        enclosing = self.enclosing(directory)
        targets = _select(enclosing[1].get("imports"), specifier) if enclosing else []
        if not enclosing or not targets:
            return _Resolution(unresolved=())
        local = [t for t in targets if t.startswith("./")]
        if not local:
            return _Resolution(external=_package_name(targets[0]))
        found = self.target_of(enclosing[0], local)
        return self.result(item, found, _join(enclosing[0], local[0]))

    def bare(self, item: ImportIR, specifier: str, importer: str) -> _Resolution:
        name = _package_name(specifier)
        if name is None:
            alias = specifier.startswith(("@/", "~"))
            return _Resolution(unresolved=() if alias else None)
        directory = self.own_package(name, importer)
        if directory is None:
            return _Resolution(external=name)
        subpath = "." + specifier[len(name) :]
        found = self.in_package(directory, self.manifest(directory) or {}, subpath)
        wanted = "index" if subpath == "." else subpath
        resolution = self.result(item, found, _join(directory, wanted))
        resolution.external = name
        return resolution


# -- graph --------------------------------------------------------------------

Pair = tuple[str, str]
Uses = dict[Pair, list[ImportIR]]


class _Collector:
    """Resolves every import into edges, external uses and unresolved imports."""

    def __init__(self, ids: dict[str, str]) -> None:
        self.ids = ids
        self.external: dict[str, list[tuple[str, ImportIR]]] = {}
        self.unresolved: list[Unresolved] = []
        self.runtime: Uses = {}
        self.typed: Uses = {}

    def add(
        self, path: str, module: ModuleIR, resolve: Callable[[ImportIR, str], _Resolution]
    ) -> None:
        stub = path.endswith((".pyi", ".d.ts", ".d.mts", ".d.cts"))
        for item in module.imports:
            resolution = resolve(item, path)
            if resolution.external:
                self.external.setdefault(resolution.external, []).append((path, item))
            if resolution.unresolved is not None:
                self.unresolved.append(Unresolved(path, item, resolution.unresolved))
            uses = self.typed if item.type_only or stub else self.runtime
            for target, names in resolution.targets:
                if target != path:
                    pair = (self.ids[path], self.ids[target])
                    uses.setdefault(pair, []).append(
                        item if names == item.names else replace(item, names=names)
                    )

    def graph(self, modules: dict[str, str]) -> ImportGraph:
        edges: dict[str, set[str]] = {module_id: set() for module_id in sorted(modules)}
        graph = ImportGraph(dict(sorted(modules.items())), edges, {}, {})
        for (source, target), items in sorted(self.typed.items()):
            graph.uses[source, target] = items
            if (source, target) not in self.runtime:
                graph.type_edges.setdefault(source, set()).add(target)
                graph.edge_lines[source, target] = min(i.line for i in items)
        for (source, target), items in sorted(self.runtime.items()):
            graph.uses[source, target] = [*items, *self.typed.get((source, target), ())]
            edges[source].add(target)
            top_level = [i.line for i in items if not i.in_function]
            graph.edge_lines[source, target] = min(top_level or [i.line for i in items])
            if not top_level:
                graph.deferred_edges.add((source, target))
        for name, found in sorted(self.external.items()):
            graph.external[name] = sorted(found, key=lambda u: (u[0], u[1].line, u[1].module))
        graph.unresolved = sorted(
            self.unresolved, key=lambda u: (u.source, u.item.line, u.item.module, u.targets)
        )
        return graph


def _never(_name: str) -> bool:
    return False


def build_import_graph(
    files: Iterable[str],
    load: Load,
    roots: Iterable[str] = ("",),
    *,
    read: Read | None = None,
    third_party: Callable[[str], bool] = _never,
    max_config_bytes: int = 2_000_000,
) -> ImportGraph:
    """See the module docstring. ``third_party`` tells whether a top-level Python name is a
    declared dependency; configuration files over ``max_config_bytes`` are not read."""
    known = {f: language_of(f) for f in files}
    # A file without a known extension is code if ``load`` says so, by its `#!` line. No
    # Python import can name one, but Node takes any file by its exact path.
    commands = {f: m.lang for f in known if known[f] is None and (m := load(f)) is not None}
    sources = sorted({*(f for f, lang in known.items() if lang is not None), *commands})
    python_files = [f for f in sources if known[f] == "python"]
    script_files = [f for f in sources if (known[f] or commands[f]) != "python"]
    normalized = ["" if r in (".", "./") else posixpath.normpath(r) for r in map(str, roots) if r]
    python = _PythonResolver(python_files, normalized, load, read, third_party)
    script = _ScriptResolver(script_files, read, max_config_bytes)

    modules = python.module_ids() | {path: path for path in (*script_files, *commands)}
    collector = _Collector({path: module_id for module_id, path in modules.items()})
    for path in sources:
        module = load(path)
        if module is not None:
            collector.add(path, module, (python if module.lang == "python" else script).resolve)
    # Whether a configuration can be read must not depend on what the files import.
    for directory in sorted({posixpath.dirname(path) for path in script_files}):
        script.config_for(directory)
        script.enclosing(directory)
    graph = collector.graph(modules)
    graph.unread_configs = script.unread
    return graph
