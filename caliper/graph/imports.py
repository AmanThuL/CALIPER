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

Edges
    ``edges`` holds runtime imports (function-level ones included, and listed in
    ``deferred_edges``); ``type_edges`` holds pairs linked only for the type
    checker (``TYPE_CHECKING``, ``import type``, ``.pyi``, ``.d.ts``).

Externals
    Every import that resolves to nothing local, keyed by top-level package name.
    Python standard-library names are included (callers filter with
    ``sys.stdlib_module_names``); Node builtins, ``node:`` and other URL-like
    specifiers and unresolved path aliases (``@/``, ``~/``, ``#``) are not.

``roots`` are repository-relative source directories. ``read`` returns the bytes
of any repository file and is how ``tsconfig.json``/``jsconfig.json`` are found;
without it, path aliases are not resolved.
"""

from __future__ import annotations

import json
import posixpath
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from caliper.graph.frontend import language_of
from caliper.graph.ir import ImportGraph, ImportIR, ModuleIR

_EXTENSIONS = (".ts", ".tsx", ".d.ts", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
_EMITTED = {
    ".js": (".ts", ".tsx", ".d.ts"),
    ".jsx": (".tsx",),
    ".mjs": (".mts", ".d.mts"),
    ".cjs": (".cts", ".d.cts"),
}
_NODE_BUILTINS = frozenset(
    {
        "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
        "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
        "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
        "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
        "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
        "worker_threads", "zlib",
    }
)  # fmt: skip
_JSON_STRING = r'"(?:\\.|[^"\\\n])*"'
_JSON_COMMENT = re.compile(rf"({_JSON_STRING})|//[^\n]*|/\*.*?\*/", re.DOTALL)
_JSON_TRAILING_COMMA = re.compile(rf"({_JSON_STRING})|,(?=\s*[}}\]])")


def load_jsonc(data: bytes) -> dict:
    """Parse JSON that may carry comments and trailing commas; ``{}`` if it cannot be read."""
    try:
        content = data.decode("utf-8-sig", "replace")
        content = _JSON_COMMENT.sub(lambda m: m.group(1) or " ", content)
        content = _JSON_TRAILING_COMMA.sub(lambda m: m.group(1) or "", content)
        value = json.loads(content)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _join(directory: str, relative: str) -> str:
    joined = posixpath.normpath(posixpath.join(directory or ".", relative))
    return "" if joined == "." else joined


def _ancestors(directory: str) -> Iterable[str]:
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
    yield ""


def _relative_to(path: str, root: str) -> str | None:
    if not root:
        return path
    return path[len(root) + 1 :] if path.startswith(root + "/") else None


def _shared_depth(one: str, other: str) -> int:
    depth = 0
    for left, right in zip(one.split("/")[:-1], other.split("/")[:-1], strict=False):
        if left != right:
            break
        depth += 1
    return depth


class _PythonResolver:
    def __init__(self, files: list[str], roots: list[str]) -> None:
        self.files = set(files)
        self.directories = {d for path in files for d in _ancestors(posixpath.dirname(path))}
        self.packages = {
            posixpath.dirname(f) for f in files if posixpath.basename(f).startswith("__init__.")
        }
        conventional = {"", "src", *roots}
        self.id_roots = sorted(conventional, key=len, reverse=True)
        detected = set()
        for package in self.packages:
            if not package:
                continue
            top = package
            while posixpath.dirname(top) and posixpath.dirname(top) in self.packages:
                top = posixpath.dirname(top)
            parent = posixpath.dirname(top)
            # A directory inside a regular package is a namespace portion, not a source root.
            if not any(a in self.packages for a in _ancestors(parent) if a):
                detected.add(parent)
        self.roots = sorted(conventional | detected)
        self.index: dict[str, list[str]] = {}
        self.namespaces: set[str] = set()
        for path in files:
            for root in self.roots:
                name = self.dotted(path, root)
                if name is None:
                    continue
                self.index.setdefault(name, []).append(path)
                parts = name.split(".")
                for size in range(1, len(parts)):
                    self.namespaces.add(".".join(parts[:size]))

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

    def absolute(self, name: str, importer: str) -> tuple[str | None, str | None]:
        """(file, directory) for a dotted name; a namespace package has only a directory."""
        parts = name.split(".")
        here = posixpath.dirname(importer)
        if here not in self.packages and parts[0] not in sys.stdlib_module_names:
            # A script's own directory is first on sys.path. Standard-library names are
            # left alone: a folder imported as a namespace is not on sys.path itself.
            stem = "/".join([here, *parts]) if here else "/".join(parts)
            found = self.at(stem)
            if found is not None:
                return found, self.directory_of(found)
        candidates = self.index.get(name)
        if candidates:
            best = min(
                candidates,
                key=lambda p: (
                    -_shared_depth(p, importer),
                    p.endswith(".pyi"),
                    "__init__." not in p,
                    len(p),
                    p,
                ),
            )
            return best, self.directory_of(best)
        if name in self.namespaces:
            for root in self.roots:
                directory = "/".join([root, *parts]) if root else "/".join(parts)
                if directory in self.directories:
                    return None, directory
        return None, None

    def is_loose_folder(self, directory: str, item: ImportIR) -> bool:
        """A directory of scripts sharing its name with an installed distribution.

        A distribution beats a namespace package, so such a folder is only the
        target when a submodule is taken from it or it contains real packages.
        """
        for name in item.names:
            stem = f"{directory}/{name}"
            if self.at(stem) is not None or stem in self.directories:
                return False
        return not any(p == directory or p.startswith(f"{directory}/") for p in self.packages)

    @staticmethod
    def directory_of(path: str) -> str | None:
        """The directory a package's submodules live in; ``None`` for a plain module."""
        return posixpath.dirname(path) if posixpath.basename(path).startswith("__init__.") else None

    def relative(self, item: ImportIR, importer: str) -> tuple[str | None, str | None]:
        directory = posixpath.dirname(importer)
        for _ in range(item.level - 1):
            if not directory:
                return None, None
            directory = posixpath.dirname(directory)
        if item.module:
            directory = "/".join(filter(None, [directory, *item.module.split(".")]))
        found = self.at(directory)
        if found is not None:
            return found, self.directory_of(found)
        return None, directory if directory in self.directories else None

    def resolve(self, item: ImportIR, importer: str) -> tuple[list[str], str | None]:
        """Target files and, when the import is not local, its top-level external name."""
        if item.level:
            found, directory = self.relative(item, importer)
        else:
            found, directory = self.absolute(item.module, importer)
            if found is None:
                top = item.module.split(".")[0]
                if directory is None:
                    # Unresolved inside a local package is not a third-party name.
                    return [], None if self.absolute(top, importer)[0] else top
                if item.module in sys.stdlib_module_names or self.is_loose_folder(directory, item):
                    return [], top
        if not item.names:
            return [found] if found else [], None
        targets: list[str] = []
        for name in item.names:
            submodule = None
            if directory is not None and name != "*":
                stem = f"{directory}/{name}" if directory else name
                submodule = self.at(stem)
                if submodule is None and stem in self.directories:
                    continue
            target = submodule or found
            if target is not None:
                targets.append(target)
        return targets, None


@dataclass
class _TsConfig:
    base_url: str | None = None
    paths: dict[str, list[str]] = field(default_factory=dict)
    paths_dir: str = ""


class _ScriptResolver:
    def __init__(self, files: list[str], read: Callable[[str], bytes | None] | None) -> None:
        self.files = set(files)
        self.read = read
        self.configs: dict[str, _TsConfig | None] = {}

    def load(self, path: str, seen: set[str]) -> _TsConfig | None:
        data = self.read(path) if self.read and path not in seen else None
        if data is None:
            return None
        seen.add(path)
        raw = load_jsonc(data)
        directory = posixpath.dirname(path)
        config = _TsConfig()
        extends = raw.get("extends")
        for parent in [extends] if isinstance(extends, str) else extends or []:
            if isinstance(parent, str) and parent.startswith("."):
                target = _join(directory, parent)
                inherited = self.load(target, seen) or self.load(f"{target}.json", seen)
                if inherited:
                    config.base_url = (
                        inherited.base_url if inherited.base_url is not None else config.base_url
                    )
                    if inherited.paths:
                        config.paths, config.paths_dir = inherited.paths, inherited.paths_dir
        options = raw.get("compilerOptions")
        options = options if isinstance(options, dict) else {}
        if isinstance(options.get("baseUrl"), str):
            config.base_url = _join(directory, options["baseUrl"])
        if isinstance(options.get("paths"), dict):
            config.paths = {
                key: [t for t in value if isinstance(t, str)]
                for key, value in options["paths"].items()
                if isinstance(value, list)
            }
            config.paths_dir = directory
        # Solution-style configs keep the aliases in the projects they reference.
        references = raw.get("references")
        if not config.paths and isinstance(references, list):
            for reference in references:
                if isinstance(reference, dict) and isinstance(reference.get("path"), str):
                    target = _join(directory, reference["path"])
                    child = self.load(target, seen) or self.load(
                        _join(target, "tsconfig.json"), seen
                    )
                    if child and child.paths:
                        config.paths, config.paths_dir = child.paths, child.paths_dir
                        config.base_url = child.base_url
                        break
        return config

    def config_for(self, directory: str) -> _TsConfig | None:
        for ancestor in _ancestors(directory):
            if ancestor not in self.configs:
                self.configs[ancestor] = self.load(
                    _join(ancestor, "tsconfig.json"), set()
                ) or self.load(_join(ancestor, "jsconfig.json"), set())
            if self.configs[ancestor] is not None:
                return self.configs[ancestor]
        return None

    def at(self, stem: str, from_typescript: bool) -> str | None:
        """Apply extension and index resolution to a path taken from a specifier."""
        base, extension = posixpath.splitext(stem)
        emitted = [base + e for e in _EMITTED.get(extension, ())]
        exact = [stem] if stem else []
        ordered = emitted + exact if from_typescript else exact + emitted
        index = f"{stem}/index" if stem else "index"
        ordered += [stem + e for e in _EXTENSIONS] + [index + e for e in _EXTENSIONS]
        return next((c for c in ordered if c in self.files), None)

    def resolve(self, item: ImportIR, importer: str) -> tuple[list[str], str | None]:
        specifier = item.module.split("?")[0]
        typescript = language_of(importer) == "typescript"
        directory = posixpath.dirname(importer)
        if specifier in (".", "..") or specifier.startswith(("./", "../", "/")):
            if specifier.startswith("/"):
                return [], None
            found = self.at(_join(directory, specifier), typescript)
            return [found] if found else [], None

        config = self.config_for(directory)
        if config is not None:
            base = config.base_url if config.base_url is not None else config.paths_dir

            def specificity(pattern: str) -> tuple[bool, int]:
                return "*" not in pattern, len(pattern.split("*")[0])

            for pattern in sorted(config.paths, key=specificity, reverse=True):
                head, star, tail = pattern.partition("*")
                if star:
                    fits = len(specifier) >= len(head) + len(tail)
                    if not (fits and specifier.startswith(head) and specifier.endswith(tail)):
                        continue
                    middle = specifier[len(head) : len(specifier) - len(tail)]
                elif specifier != pattern:
                    continue
                else:
                    middle = ""
                for target in config.paths[pattern]:
                    found = self.at(_join(base, target.replace("*", middle)), typescript)
                    if found:
                        return [found], None
                if pattern != "*":
                    return [], None  # an alias that points nowhere is still not a package
                break
            if config.base_url is not None:
                found = self.at(_join(config.base_url, specifier), typescript)
                if found:
                    return [found], None

        if not specifier or specifier.startswith(("#", "~", "@/")) or ":" in specifier:
            return [], None
        parts = specifier.split("/")
        name = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
        return [], None if name in _NODE_BUILTINS else name


def build_import_graph(
    files: Iterable[str],
    load: Callable[[str], ModuleIR | None],
    roots: Iterable[str] = ("",),
    *,
    read: Callable[[str], bytes | None] | None = None,
) -> ImportGraph:
    sources = sorted({f for f in files if language_of(f) is not None})
    python_files = [f for f in sources if language_of(f) == "python"]
    script_files = [f for f in sources if language_of(f) != "python"]
    normalized = ["" if r in (".", "./") else posixpath.normpath(r) for r in map(str, roots) if r]
    python = _PythonResolver(python_files, normalized)
    script = _ScriptResolver(script_files, read)

    modules = python.module_ids() | {path: path for path in script_files}
    ids = {path: module_id for module_id, path in modules.items()}
    external: dict[str, list[tuple[str, ImportIR]]] = {}
    runtime: dict[tuple[str, str], list[ImportIR]] = {}
    typed: dict[tuple[str, str], list[ImportIR]] = {}
    for path in sources:
        module = load(path)
        if module is None:
            continue
        resolver = python if module.lang == "python" else script
        stub = path.endswith((".pyi", ".d.ts", ".d.mts", ".d.cts"))
        for item in module.imports:
            targets, outside = resolver.resolve(item, path)
            if outside:
                external.setdefault(outside, []).append((path, item))
            for target in targets:
                if target != path:
                    pair = (ids[path], ids[target])
                    (typed if item.type_only or stub else runtime).setdefault(pair, []).append(item)

    edges: dict[str, set[str]] = {module_id: set() for module_id in sorted(modules)}
    type_edges: dict[str, set[str]] = {}
    edge_lines: dict[tuple[str, str], int] = {}
    deferred: set[tuple[str, str]] = set()
    for (source, target), items in sorted(typed.items()):
        if (source, target) not in runtime:
            type_edges.setdefault(source, set()).add(target)
            edge_lines[source, target] = min(i.line for i in items)
    for (source, target), items in sorted(runtime.items()):
        edges[source].add(target)
        top_level = [i.line for i in items if not i.in_function]
        edge_lines[source, target] = min(top_level or [i.line for i in items])
        if not top_level:
            deferred.add((source, target))
    for found in external.values():
        found.sort(key=lambda pair: (pair[0], pair[1].line, pair[1].module))
    return ImportGraph(
        dict(sorted(modules.items())),
        edges,
        edge_lines,
        dict(sorted(external.items())),
        type_edges,
        deferred,
    )
