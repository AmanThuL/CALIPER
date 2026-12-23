"""npm, pnpm, Yarn, Bun and Deno manifests, lockfiles and registry configuration."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterator
from dataclasses import replace
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from caliper.ingest.manifest_model import (
    YAML_LOADER,
    Builder,
    Declaration,
    Source,
    SourceKind,
    is_public_index,
    items,
    load_yaml,
    location_kind,
    redact_url,
    table,
    valid_name,
)
from caliper.ingest.manifest_requirements import Reader

_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_RANGE = re.compile(r"^[\^~>=<*]|^\d+(?:\.|$)|^(?:latest|next)$")


_OVERRIDDEN = re.compile(r"((?:@[^/@>]+/)?[^/@>]+)(?:@[^>]*)?$")
_ELSEWHERE = (SourceKind.VCS, SourceKind.URL, SourceKind.JSR)


def _split_at_version(text: str) -> tuple[str, str]:
    """``@scope/name@range`` to (name, range)."""
    at = text.find("@", 1)
    return (text, "") if at < 0 else (text[:at], text[at + 1 :])


def _name_in_tarball(url: str) -> str:
    """Package of a registry tarball, which lives under ``<name>/-/``."""
    try:
        path = unquote(urlsplit(url).path)
    except ValueError:
        return ""
    return path.strip("/").split("/-/")[0] if "/-/" in path else ""


def _npm_spec(name: str, spec: str) -> tuple[str, dict[str, Any]]:
    """The registry name a dependency really refers to, and its source."""
    value = spec.strip()
    if value.startswith("npm:"):
        target, version = _split_at_version(value[4:])
        # Berry writes "npm:^1.0.0" for a plain range.
        if _RANGE.match(target):
            return name, {"spec": value[4:]}
        return target, {"spec": version}
    lowered = value.lower()
    if lowered.startswith("jsr:"):
        target, version = _split_at_version(value[4:])
        named = target.startswith("@")
        spec = version if named else value[4:]
        return target if named else name, {"kind": SourceKind.JSR, "spec": spec}
    fields: dict[str, Any] = {"spec": redact_url(value)}
    if lowered.startswith("workspace:"):
        # "workspace:alias@*" names the member that is really meant.
        target = re.match(r"^((?:@[\w.-]+/)?[A-Za-z][\w.-]*)@", value[len("workspace:") :])
        fields |= {"kind": SourceKind.LOCAL, "workspace": True}
        return (target.group(1) if target else name), fields
    if lowered.startswith(("file:", "link:", "portal:")):
        fields["kind"] = SourceKind.LOCAL
        fields["spec"] = value.split(":", 1)[1]
    elif lowered.startswith(
        ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "ssh:")
    ):
        fields["kind"] = SourceKind.VCS
    elif lowered.startswith(("http:", "https:")):
        fields["kind"] = location_kind(value, "npm")
        if fields["kind"] is SourceKind.REGISTRY:
            return _name_in_tarball(value) or name, fields
    elif lowered.startswith(("catalog:", "patch:")):
        pass
    elif value.startswith((".", "/", "~/")):
        fields["kind"] = SourceKind.LOCAL
    elif re.match(r"^[\w.-]+/[\w./-]+(?:#.*)?$", value):
        fields["kind"] = SourceKind.VCS
    return name, fields


def _dependency(
    builder: Builder, source: Source, name: str, spec: Any, group: str, line: int
) -> None:
    if isinstance(spec, dict):  # package.yaml and Yarn allow a table
        spec = spec.get("version") or spec.get("specifier") or ""
    if isinstance(spec, int | float):
        spec = str(spec)
    if isinstance(spec, str):
        target, fields = _npm_spec(name, spec)
        if target != name:
            builder.result.aliases.add(name)
        builder.add("npm", target, source, line, group=group, **fields)


def _package_document(builder: Builder, source: Source, document: Any) -> None:
    if not isinstance(document, dict):
        raise ValueError("top level is not an object")
    builder.local("npm", document.get("name"), source.path)
    workspaces = document.get("workspaces")
    here = posixpath.dirname(source.path)
    builder.workspace("npm", here, table(workspaces).get("packages", workspaces))
    _catalogs(builder, source, table(workspaces))
    for section in _SECTIONS:
        entries = table(document.get(section))
        if not entries:
            continue
        start = source.key_line(section)
        for name, spec in entries.items():
            _dependency(builder, source, name, spec, section, source.key_line(name, start))
    pnpm = table(document.get("pnpm"))
    overrides = [document.get("overrides"), document.get("resolutions"), pnpm.get("overrides")]
    _overrides(builder, source, overrides)
    _extensions(builder, source, table(pnpm.get("packageExtensions")))


def _overrides(builder: Builder, source: Source, tables: list[Any]) -> None:
    """Overrides only retarget existing dependencies: what counts is another package or source."""
    pending = [t for t in tables if isinstance(t, dict)]
    while pending:
        for name, spec in pending.pop().items():
            if isinstance(spec, dict):
                pending.append(spec)
            elif isinstance(spec, str):
                # The package comes last in "parent>name@1" and "**/parent/name".
                package = match.group(1) if (match := _OVERRIDDEN.search(name)) else name
                target, fields = _npm_spec(package, spec)
                if target != package:
                    builder.result.aliases.add(package)
                if spec.startswith("npm:") or fields.get("kind") in _ELSEWHERE:
                    line = source.key_line(name)
                    builder.add("npm", target, source, line, group="overrides", **fields)


def _extensions(builder: Builder, source: Source, extensions: dict[str, Any]) -> None:
    for extension in extensions.values():
        for section in _SECTIONS:
            for name, spec in table(table(extension).get(section)).items():
                line = source.key_line(name)
                _dependency(builder, source, name, spec, "packageExtensions", line)


def package_json(builder: Builder, source: Source, _reader: Reader) -> None:
    _package_document(builder, source, json.loads(source.text))


def package_yaml(builder: Builder, source: Source, _reader: Reader) -> None:
    _package_document(builder, source, load_yaml(source.text))


# -- lockfiles ---------------------------------------------------------------


def _resolved_fields(resolved: Any) -> dict[str, Any]:
    if not isinstance(resolved, str) or not resolved:
        return {}
    lowered = resolved.lower()
    if lowered.startswith(("git+", "git:", "github:", "ssh:")):
        return {"kind": SourceKind.VCS}
    if not lowered.startswith(("http:", "https:")):
        return {"kind": SourceKind.LOCAL, "spec": resolved}
    if is_public_index(resolved, "npm"):
        return {}
    # A registry tarball lives under "<name>/-/"; anything else is a plain download.
    kind = SourceKind.PRIVATE if "/-/" in resolved else SourceKind.URL
    return {"kind": kind, "index": redact_url(resolved.split("/-/")[0])}


def package_lock(builder: Builder, source: Source, _reader: Reader) -> None:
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

    packages = table(document.get("packages"))
    for key, value in packages.items():
        entry = table(value)
        if "node_modules/" not in key or entry.get("inBundle"):
            continue
        folder = key.rsplit("node_modules/", 1)[1]
        name = entry.get("name") if isinstance(entry.get("name"), str) else folder
        fields = _resolved_fields(entry.get("resolved"))
        if name != folder:
            builder.result.aliases.add(folder)
        builder.add("npm", str(name), source, line_for(key), locked=True, group="lock", **fields)
    if packages:
        return
    pending = [table(document.get("dependencies"))]
    while pending:
        for folder, value in pending.pop().items():
            entry = table(value)
            if entry.get("bundled"):
                continue
            name, fields = _npm_spec(folder, str(entry.get("version", "")))
            fields = {**fields, **_resolved_fields(entry.get("resolved"))}
            builder.add("npm", name, source, line_for(folder), locked=True, group="lock", **fields)
            pending.append(table(entry.get("dependencies")))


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


def pnpm_lock(builder: Builder, source: Source, _reader: Reader) -> None:
    # pnpm writes a second YAML document for the dependencies of its own binary.
    documents = [table(d) for d in yaml.load_all(source.text, Loader=YAML_LOADER)]
    packages: dict[str, Any] = {}
    importers: list[tuple[str, dict[str, Any]]] = []
    for document in documents:
        packages.update(table(document.get("packages")))
        listed = table(document.get("importers")) or {".": document}
        importers += [(str(k), table(v)) for k, v in listed.items()]
    key_lines: dict[str, int] = {}
    for number, line in enumerate(source.lines, 1):
        key = line.strip()
        if key.endswith("}"):
            key = key.partition(": {")[0] + ":"
        if key.endswith(":"):
            key_lines.setdefault(key[:-1].strip("'\""), number)
    for key, value in packages.items():
        entry = table(value)
        name, version = _pnpm_key(str(key))
        if isinstance(entry.get("name"), str):
            name = entry["name"]
        resolution = table(entry.get("resolution"))
        _, fields = _npm_spec(name, version)
        fields.pop("spec", None)
        if resolution.get("type") == "git" or "repo" in resolution:
            fields = {"kind": SourceKind.VCS}
        elif "directory" in resolution:
            fields = {"kind": SourceKind.LOCAL, "spec": str(resolution["directory"])}
        elif "tarball" in resolution:
            fields = _resolved_fields(resolution["tarball"])
        line = key_lines.get(str(key), 1)
        builder.add("npm", name, source, line, locked=True, group="lock", **fields)
    for directory, importer in importers:
        for section in _SECTIONS:
            for name, value in table(importer.get(section)).items():
                version = str(table(value).get("version", value))
                if version.startswith(("link:", "workspace:", "file:")):
                    target = version.split(":", 1)[1]
                    builder.add(
                        "npm",
                        name,
                        source,
                        source.line_of(name),
                        locked=True,
                        kind=SourceKind.LOCAL,
                        spec=posixpath.join(directory, target),
                        group="lock",
                    )


def _yarn_fields(pattern_range: str) -> tuple[str | None, dict[str, Any]]:
    """(real name when aliased, source fields) from the range part of a yarn pattern."""
    if pattern_range.startswith("npm:"):
        target, _ = _split_at_version(pattern_range[4:])
        return (None if _RANGE.match(target) else target), {}
    _, fields = _npm_spec("", pattern_range)
    if fields.get("kind") is not SourceKind.LOCAL:
        fields.pop("spec", None)
    return None, fields


def yarn_lock(builder: Builder, source: Source, _reader: Reader) -> None:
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


def _yarn_berry(builder: Builder, source: Source) -> None:
    key_lines: dict[str, int] = {}
    for number, line in enumerate(source.lines, 1):
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            key_lines.setdefault(line.rstrip()[:-1].strip('"'), number)
    for key, value in load_yaml(source.text).items():
        if key == "__metadata":
            continue
        resolution = str(table(value).get("resolution", ""))
        name, reference = _split_at_version(resolution)
        if not name:
            continue
        fields: dict[str, Any] = {}
        if reference.startswith(("workspace:", "portal:", "link:", "file:")):
            target = reference.split(":", 1)[1].split("::")[0]
            fields = {"kind": SourceKind.LOCAL, "spec": target}
        elif reference.startswith("jsr:"):
            _, fields = _npm_spec(name, reference)
        elif reference.startswith(("git", "ssh:")) or "#commit=" in reference:
            fields = {"kind": SourceKind.VCS}
        elif reference.startswith(("http:", "https:")):
            fields = _resolved_fields(reference.split("#")[0])
        line = key_lines.get(str(key), 1)
        builder.add("npm", name, source, line, locked=True, group="lock", **fields)


# A string or comment without an end lasts to the end of the text, which is not valid JSON.
_JSONC_TOKEN = re.compile(r'"(?:\\.|[^"\\])*+"?|//[^\n]*|/\*.*?(?:\*/|\Z)|,(?=\s*[}\]])', re.DOTALL)


def _jsonc(text: str) -> Any:
    """JSON with comments and trailing commas, as Bun and Deno write it."""

    def keep(match: re.Match[str]) -> str:
        return match.group() if match.group().startswith('"') else ""

    # Removing a comment can uncover a trailing comma.
    return json.loads(_JSONC_TOKEN.sub(keep, _JSONC_TOKEN.sub(keep, text)))


def bun_lock(builder: Builder, source: Source, _reader: Reader) -> None:
    for key, entry in table(table(_jsonc(source.text)).get("packages")).items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        name, reference = _split_at_version(entry[0])
        fields: dict[str, Any] = {}
        if reference.startswith("workspace:"):
            fields = {"kind": SourceKind.LOCAL, "spec": reference.split(":", 1)[1]}
        elif not _RANGE.match(reference):
            _, fields = _npm_spec(name, reference)
        elif len(entry) > 1 and isinstance(entry[1], str) and entry[1]:
            fields = _resolved_fields(entry[1])
        line = source.line_of(f'"{key}"')
        builder.add("npm", name, source, line, locked=True, group="lock", **fields)


def deno_json(builder: Builder, source: Source, _reader: Reader) -> None:
    """Import maps name packages as ``npm:name@range`` and ``jsr:name@range``."""
    document = table(_jsonc(source.text))
    maps = [document.get("imports"), *table(document.get("scopes")).values()]
    for entries in maps:
        for alias, target in table(entries).items():
            builder.result.aliases.add(alias.rstrip("/"))
            if isinstance(target, str) and target.startswith(("npm:", "jsr:")):
                name, fields = package_of_specifier(target)
                line = source.line_of(target)
                builder.add("npm", name, source, line, group="imports", **fields)
    builder.workspace(
        "npm", posixpath.dirname(source.path), document.get("workspace", document.get("workspaces"))
    )


def package_of_specifier(specifier: str) -> tuple[str, dict[str, Any]]:
    """``@scope/name`` of ``npm:/@scope/name@1/path`` or ``jsr:...``, and its source."""
    registry, _, rest = specifier.partition(":")
    parts = rest.lstrip("/").split("/")
    size = 2 if parts[0].startswith("@") else 1
    name = _split_at_version("/".join(parts[:size]))[0]
    return name, {"kind": SourceKind.JSR} if registry == "jsr" else {}


def specifier_declaration(specifier: str, path: str, line: int) -> Declaration | None:
    """An import of ``npm:name`` or ``jsr:name``, which installs the package it names."""
    name, fields = package_of_specifier(specifier)
    if not valid_name(name, "npm"):
        return None
    return Declaration("npm", name, path, line, group="import", **fields)


# -- registry configuration and catalogs -------------------------------------


def npmrc(builder: Builder, source: Source, _reader: Reader) -> None:
    for line in source.lines:
        match = re.match(r"^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)", line)
        if match:
            scope = match.group(1) or ""
            url = match.group(2).strip("\"'")
            builder.index("npm", url, source.path, scope=scope, replaces=not scope)


def yarnrc(builder: Builder, source: Source, _reader: Reader) -> None:
    for line in source.lines:
        match = re.match(r"""^\s*"?(?:(@[\w.-]+):)?registry"?\s+"?([^"\s]+)""", line)
        if match:
            scope = match.group(1) or ""
            builder.index("npm", match.group(2), source.path, scope=scope, replaces=not scope)


def yarnrc_yml(builder: Builder, source: Source, _reader: Reader) -> None:
    document = load_yaml(source.text)
    builder.index("npm", document.get("npmRegistryServer"), source.path, replaces=True)
    for scope, value in table(document.get("npmScopes")).items():
        url = table(value).get("npmRegistryServer")
        builder.index("npm", url, source.path, scope=f"@{str(scope).lstrip('@')}")
    _catalogs(builder, source, document)


def pnpm_workspace(builder: Builder, source: Source, _reader: Reader) -> None:
    document = load_yaml(source.text)
    builder.workspace("npm", posixpath.dirname(source.path), document.get("packages"))
    for scope, url in table(document.get("registries")).items():
        default = scope == "default"
        builder.index(
            "npm", url, source.path, scope="" if default else str(scope), replaces=default
        )
    builder.index("npm", document.get("registry"), source.path, replaces=True)
    _catalogs(builder, source, document)
    _overrides(builder, source, [document.get("overrides")])
    _extensions(builder, source, table(document.get("packageExtensions")))


def _catalogs(builder: Builder, source: Source, document: dict[str, Any]) -> None:
    named = {str(k): table(v) for k, v in table(document.get("catalogs")).items()}
    named.setdefault("default", {}).update(table(document.get("catalog")))
    directory = posixpath.dirname(source.path)
    for catalog, entries in named.items():
        for name, spec in entries.items():
            line = source.key_line(str(name))
            _dependency(builder, source, str(name), spec, "catalog", line)
            if isinstance(spec, str):
                found = builder.result.catalogs.setdefault(directory, {})
                found[catalog, str(name)] = spec


def resolve_catalogs(builder: Builder) -> None:
    """Replace ``catalog:`` references by what the nearest catalog above them says."""
    catalogs = builder.result.catalogs
    resolved = []
    for item in builder.result.declarations:
        if item.ecosystem != "npm" or not item.spec.startswith("catalog:"):
            resolved.append(item)
            continue
        key = (item.spec.removeprefix("catalog:").strip() or "default", item.name)
        spec = next(
            (catalogs[d][key] for d in _parents(item.path) if key in catalogs.get(d, {})), ""
        )
        name, fields = _npm_spec(item.name, spec)
        if name != item.name:
            builder.result.aliases.add(item.name)
        resolved.append(replace(item, name=name, **fields))
    builder.result.declarations = resolved


def _parents(path: str) -> Iterator[str]:
    directory = posixpath.dirname(path)
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
    yield ""


def lerna_json(builder: Builder, source: Source, _reader: Reader) -> None:
    packages = table(_jsonc(source.text)).get("packages")
    builder.workspace("npm", posixpath.dirname(source.path), packages)


def rush_json(builder: Builder, source: Source, _reader: Reader) -> None:
    projects = items(table(_jsonc(source.text)).get("projects"))
    folders = [table(p).get("projectFolder") for p in projects]
    builder.workspace("npm", posixpath.dirname(source.path), folders)
