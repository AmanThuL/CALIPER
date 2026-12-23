"""Dependency declarations read from manifests and lockfiles.

Nothing is executed: ``setup.py`` is read as a syntax tree, every other format is
data. What cannot be parsed is recorded as a problem, never an exception.
"""

from __future__ import annotations

import configparser
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any

import yaml

from caliper.ingest import manifest_npm as npm
from caliper.ingest import manifest_python as python
from caliper.ingest.manifest_model import (
    Builder,
    Declaration,
    Ecosystem,
    IndexConfig,
    LocalPackage,
    ManifestNote,
    Manifests,
    OpenInclude,
    Problem,
    Source,
    SourceKind,
    is_public_index,
    redact_url,
    url_host,
    valid_name,
)
from caliper.ingest.manifest_requirements import MAX_MANIFEST_BYTES, Read, Reader
from caliper.ingest.projects import Layout

__all__ = [
    "Declaration",
    "Ecosystem",
    "IndexConfig",
    "LocalPackage",
    "LockCache",
    "ManifestNote",
    "Manifests",
    "OpenInclude",
    "Problem",
    "SourceKind",
    "inline_script_manifest",
    "is_public_index",
    "is_unread_dependency_file",
    "manifest_kind",
    "may_declare_dependencies",
    "npm_specifier_declaration",
    "parse_manifests",
    "redact_url",
    "url_host",
    "valid_name",
]

MAX_LOCKFILE_BYTES = 60_000_000

inline_script_manifest = python.inline_script

npm_specifier_declaration = npm.specifier_declaration

Parser = Callable[[Builder, Source, Reader], None]

_LOCKFILES: Mapping[str, Parser] = {
    "uv.lock": python.toml_lock,
    "poetry.lock": python.toml_lock,
    "pdm.lock": python.toml_lock,
    "pylock.toml": python.toml_lock,
    "Pipfile.lock": python.pipfile_lock,
    "package-lock.json": npm.package_lock,
    "npm-shrinkwrap.json": npm.package_lock,
    "pnpm-lock.yaml": npm.pnpm_lock,
    "yarn.lock": npm.yarn_lock,
    "bun.lock": npm.bun_lock,
}
_PARSERS: Mapping[str, Parser] = {
    **_LOCKFILES,
    "pyproject.toml": python.pyproject,
    "setup.py": python.setup_py,
    "setup.cfg": python.setup_cfg,
    "Pipfile": python.pipfile,
    "pixi.toml": python.pixi_toml,
    "package.json": npm.package_json,
    "package.yaml": npm.package_yaml,
    "deno.json": npm.deno_json,
    "deno.jsonc": npm.deno_json,
    ".npmrc": npm.npmrc,
    ".yarnrc": npm.yarnrc,
    ".yarnrc.yml": npm.yarnrc_yml,
    "pnpm-workspace.yaml": npm.pnpm_workspace,
    "pip.conf": python.pip_conf,
    "pip.ini": python.pip_conf,
    "uv.toml": python.uv_toml,
    "environment.yml": python.conda_environment,
    "environment.yaml": python.conda_environment,
}
# Read for the names they define. They hold no dependency that is verified.
_CONTEXT: Mapping[str, Parser] = {
    "package.xml": python.ros_package,
    "Cargo.toml": python.cargo,
    "lerna.json": npm.lerna_json,
    "rush.json": npm.rush_json,
}
LockCache = dict[tuple[str, str], Manifests]
"""Results by path and text."""
_REQUIREMENTS = re.compile(
    r"^(?:.*[-_.])?(?:requirements|reqs|constraints)(?:[-_.].*)?\.(?:txt|in)$"
)
_CONDA = re.compile(r"^(?:conda|environment|env)[-_.\w]*\.ya?ml$")
_UNREAD = frozenset(
    {
        "Cargo.toml", "Cargo.lock", "go.mod", "Gemfile", "Gemfile.lock", "composer.json",
        "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "Package.swift",
        "Podfile", "pubspec.yaml", "mix.exs", "bun.lockb", "conda-lock.yml", "pixi.lock",
        "deno.lock", "meta.yaml", "conanfile.txt", "vcpkg.json", "bower.json", "hatch.toml",
    }
)  # fmt: skip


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
    if re.match(r"^pylock\.[\w-]+\.toml$", name):
        return "pylock.toml"
    return None


def may_declare_dependencies(path: str) -> bool:
    """A manifest by its name, or a file whose content decides whether it is one."""
    return manifest_kind(path) is not None or _CONDA.match(posixpath.basename(path)) is not None


def is_unread_dependency_file(path: str) -> bool:
    """A file that declares dependencies Caliper does not verify."""
    name = posixpath.basename(path)
    return name in _UNREAD or name.endswith((".csproj", ".gemspec"))


def _parse_one(builder: Builder, source: Source, parser: Parser, reader: Reader) -> bool:
    result = builder.result
    before = len(result.declarations)
    try:
        parser(builder, source, reader)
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
        builder.problem(source, f"not valid ({type(exc).__name__})")
        return False
    return True


def _resolve_indexes(result: Manifests, layout: Layout) -> list[Declaration]:
    """Turn pinned indexes and npm scope registries into source kinds.

    An index name that nothing defines is an error for the installer and no excuse here.
    """
    named: dict[tuple[str, str], list[IndexConfig]] = {}
    scopes: dict[str, list[IndexConfig]] = {}
    for index in result.indexes:
        if index.name:
            named.setdefault((index.ecosystem, index.name), []).append(index)
        if index.scope and not index.public:
            scopes.setdefault(index.scope, []).append(index)
    resolved = []
    for item in result.declarations:
        kind, index = item.kind, item.index
        if kind is SourceKind.REGISTRY and index:
            found = named.get((item.ecosystem, index), [])
            url = next((i.url for i in found if layout.governs(i, item.path)), "")
            if not url and "://" in index:
                url = index
            private = bool(url) and not is_public_index(url, item.ecosystem)
            kind, index = (SourceKind.PRIVATE, url) if private else (kind, "")
        scoped = scopes.get(item.name.split("/")[0], []) if item.ecosystem == "npm" else []
        governing = next((i for i in scoped if layout.governs(i, item.path)), None)
        if kind is SourceKind.REGISTRY and governing:
            kind, index = SourceKind.PRIVATE, governing.url
        resolved.append(replace(item, kind=kind, index=index))
    return resolved


def _sort_key(item: Declaration) -> tuple[Any, ...]:
    return (
        item.ecosystem, item.name, item.path, item.line, item.group, item.spec, item.kind,
        item.index,
    )  # fmt: skip


def _parse_lock(
    builder: Builder, source: Source, parser: Parser, reader: Reader, seen: LockCache
) -> None:
    """Parse a lockfile, or take the result of the same text in another tree."""
    key = source.path, source.text
    if key not in seen:
        scratch = Builder(Manifests())
        _parse_one(scratch, source, parser, reader)
        seen[key] = scratch.result
    found, result = seen[key], builder.result
    result.declarations += found.declarations
    result.indexes += found.indexes
    result.aliases |= found.aliases
    result.problems |= found.problems
    for note in found.notes:
        result.note(note.code, note.message, note.path)


def parse_manifests(
    paths: Iterable[str], read: Read, *, locks: LockCache | None = None
) -> Manifests:
    """Every manifest, lockfile and index configuration among ``paths``.

    ``read`` returns the content of any file of the tree, which is how included
    requirements files are found. Two trees that share most of their lockfiles, which
    take the longest to parse, can share ``locks``.
    """
    locks = {} if locks is None else locks
    result = Manifests()
    builder = Builder(result)
    reader = Reader(builder, read)
    sources: dict[str, dict[str, dict[str, Any]]] = {}
    for path in sorted(set(paths)):
        name = posixpath.basename(path)
        kind = manifest_kind(path)
        if kind is not None and not reader.exists(path):
            builder.problem(Source(path, ""), "a link to something that cannot be read here")
            continue
        if kind in ("requirements", "constraints"):
            reader.requirements(path, constraint=kind == "constraints")
            continue
        parser = _PARSERS.get(kind or "") or _CONTEXT.get(name)
        conda = parser is None and _CONDA.match(name) is not None
        if parser is None and not conda:
            continue
        limit = MAX_LOCKFILE_BYTES if kind in _LOCKFILES else MAX_MANIFEST_BYTES
        # Node reads package.json with replacement characters for invalid bytes.
        lenient = kind == "package.json"
        if kind is None:
            _context(result, path, read, parser or python.conda_environment)
            continue
        source = reader.load(path, limit, lenient=lenient)
        if source is None or parser is None:
            continue
        if kind in _LOCKFILES:
            _parse_lock(builder, source, parser, reader, locks)
            continue
        if _parse_one(builder, source, parser, reader) and kind == "pyproject.toml":
            sources[path] = dict(python.uv_sources(tomllib.loads(source.text)))
    reader.follow()
    npm.resolve_catalogs(builder)
    layout = Layout(result)
    python.apply_sources(result, _inherited(sources, layout, result))
    result.declarations = sorted(set(_resolve_indexes(result, layout)), key=_sort_key)
    result.notes.sort(key=lambda n: (n.path, n.code, n.message))
    return result


def _context(result: Manifests, path: str, read: Read, parser: Parser) -> None:
    """Read a file that is not a manifest itself; whatever is odd about it does not matter."""
    scratch = Builder(Manifests())
    reader = Reader(scratch, read)
    source = reader.load(path, MAX_MANIFEST_BYTES)
    if source is None or not _parse_one(scratch, source, parser, reader):
        return
    found = scratch.result
    result.declarations += found.declarations
    result.modules |= found.modules
    result.workspaces += found.workspaces
    for name, names in found.foreign.items():
        result.foreign.setdefault(name, set()).update(names)


def _inherited(
    sources: Mapping[str, Mapping[str, dict[str, Any]]], layout: Layout, result: Manifests
) -> dict[str, dict[str, dict[str, Any]]]:
    """``tool.uv.sources`` per file: its own, then those of its workspace root."""
    roots = {posixpath.dirname(p): s for p, s in sources.items()}
    found = {}
    for path in {d.path for d in result.declarations if d.ecosystem == "pypi" and not d.locked}:
        if posixpath.basename(path) != "pyproject.toml":
            continue
        merged: dict[str, dict[str, Any]] = {}
        for scope in sorted(layout.scopes(path, "pypi")):
            merged.update(roots.get(scope, {}))
        merged.update(sources.get(path, {}))
        if merged:
            found[path] = merged
    return found
