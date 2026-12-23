"""Python manifests and lockfiles. ``setup.py`` is read as a syntax tree, never run."""

from __future__ import annotations

import ast
import configparser
import json
import posixpath
import re
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from caliper.ingest.manifest_model import (
    Builder,
    Ecosystem,
    Manifests,
    Source,
    SourceKind,
    is_public_index,
    items,
    load_yaml,
    location_kind,
    redact_url,
    table,
)
from caliper.ingest.manifest_requirements import Reader

_EXTENSION_SOURCES = (".c", ".cc", ".cpp", ".cxx", ".pyx", ".rs", ".f", ".f90", ".i", ".m")


# -- pyproject.toml ----------------------------------------------------------


def pyproject(builder: Builder, source: Source, reader: Reader) -> None:
    document = tomllib.loads(source.text)
    project = table(document.get("project"))
    builder.local("pypi", project.get("name"), source.path)
    builder.requirements(project.get("dependencies"), source, "project.dependencies")
    for extra, values in table(project.get("optional-dependencies")).items():
        builder.requirements(values, source, f"optional:{extra}")
    for group, values in table(document.get("dependency-groups")).items():
        builder.requirements(values, source, f"group:{group}")
    requires = table(document.get("build-system")).get("requires")
    builder.requirements(requires, source, "build")

    tool = table(document.get("tool"))
    uv(builder, source, table(tool.get("uv")))
    _poetry(builder, source, table(tool.get("poetry")))
    _dynamic(source, reader, table(table(tool.get("setuptools")).get("dynamic")))

    pdm = table(tool.get("pdm"))
    for group, values in table(pdm.get("dev-dependencies")).items():
        cleaned = [v for v in items(values) if isinstance(v, str) and not v.startswith("-e")]
        builder.requirements(cleaned, source, f"pdm:{group}")
    for item in items(pdm.get("source")):
        _named_index(builder, source, table(item))
    for name, env in table(table(tool.get("hatch")).get("envs")).items():
        for key in ("dependencies", "extra-dependencies"):
            builder.requirements(table(env).get(key), source, f"hatch:{name}")
    build = table(table(tool.get("hatch")).get("build"))
    for target in map(table, [build, *table(build.get("targets")).values()]):
        for part in map(table, [target, *table(target.get("hooks")).values()]):
            builder.requirements(part.get("dependencies"), source, "hatch:build")
    builder.requirements(table(tool.get("rye")).get("dev-dependencies"), source, "rye:dev")
    pixi(builder, source, table(tool.get("pixi")))
    module = table(tool.get("maturin")).get("module-name")
    cargo = posixpath.join(posixpath.dirname(source.path), "Cargo.toml")
    if isinstance(module, str) and reader.exists(cargo):
        builder.result.modules.add(module.split(".")[0])


def _dynamic(source: Source, reader: Reader, dynamic: dict[str, Any]) -> None:
    """``[tool.setuptools.dynamic]``: dependencies kept in requirements files."""
    tables = [dynamic.get("dependencies")]
    tables += table(dynamic.get("optional-dependencies")).values()
    for entry in tables:
        files = table(entry).get("file")
        for name in [files] if isinstance(files, str) else items(files):
            if isinstance(name, str):
                reader.include(source.path, source.quoted_line(name), name)


def _named_index(builder: Builder, source: Source, entry: dict[str, Any], **fields: Any) -> None:
    builder.index("pypi", entry.get("url"), source.path, name=str(entry.get("name", "")), **fields)


def uv(builder: Builder, source: Source, settings: dict[str, Any]) -> None:
    builder.requirements(settings.get("dev-dependencies"), source, "uv:dev")
    for values in table(settings.get("extra-build-dependencies")).values():
        listed = [table(v).get("requirement", v) for v in items(values)]
        builder.requirements(listed, source, "uv:build")
    # An override installs nothing by itself, but it can take a package from elsewhere.
    overrides = items(settings.get("override-dependencies"))
    located = [v for v in overrides if isinstance(v, str) and "@" in v]
    builder.requirements(located, source, "uv:override")
    for item in items(settings.get("index")):
        entry = table(item)
        _named_index(
            builder,
            source,
            entry,
            explicit=bool(entry.get("explicit")),
            replaces=bool(entry.get("default")),
        )
    for key in ("index-url", "extra-index-url", "find-links"):
        value = settings.get(key)
        for url in value if isinstance(value, list) else [value]:
            builder.index("pypi", url, source.path, replaces=key == "index-url")
    workspace = table(settings.get("workspace"))
    members = [m for m in items(workspace.get("members")) if isinstance(m, str)]
    members += [f"!{m}" for m in items(workspace.get("exclude")) if isinstance(m, str)]
    builder.workspace("pypi", posixpath.dirname(source.path), members)


def uv_toml(builder: Builder, source: Source, _reader: Reader) -> None:
    uv(builder, source, tomllib.loads(source.text))


def uv_sources(document: Mapping[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Package name and the fields its ``tool.uv.sources`` entry sets."""
    sources = table(table(table(document.get("tool")).get("uv")).get("sources"))
    for name, value in sources.items():
        for item in value if isinstance(value, list) else [value]:
            entry = table(item)
            fields: dict[str, Any] = {"redirected": True}
            if entry.get("workspace"):
                fields |= {"kind": SourceKind.LOCAL, "workspace": True}
            elif "path" in entry:
                fields |= {"kind": SourceKind.LOCAL, "spec": str(entry["path"])}
            elif "git" in entry:
                fields["kind"] = SourceKind.VCS
            elif "url" in entry:
                fields["kind"] = location_kind(str(entry["url"]))
            elif isinstance(entry.get("index"), str):
                fields = {"index": entry["index"]}
            else:
                continue
            yield str(canonicalize_name(name)), fields


def _poetry(builder: Builder, source: Source, poetry: dict[str, Any]) -> None:
    builder.local("pypi", poetry.get("name"), source.path)
    for item in items(poetry.get("source")):
        entry = table(item)
        priority = entry.get("priority")
        _named_index(
            builder,
            source,
            entry,
            explicit=priority == "explicit",
            replaces=priority == "default" or bool(entry.get("default")),
        )
    groups = {
        "poetry": poetry.get("dependencies"),
        "poetry:dev": poetry.get("dev-dependencies"),
    }
    for name, group in table(poetry.get("group")).items():
        groups[f"poetry:{name}"] = table(group).get("dependencies")
    for group, entries in groups.items():
        for name, value in table(entries).items():
            if name.lower() == "python":
                continue
            line = source.quoted_line(name)
            for item in value if isinstance(value, list) else [value]:
                builder.add("pypi", name, source, line, group=group, **_table_entry(item))


def _table_entry(value: Any) -> dict[str, Any]:
    """Fields of a dependency written as a TOML table (Poetry, Pipenv, Pixi)."""
    if isinstance(value, str):
        return {"spec": value}
    entry = table(value)
    for key, kind in (
        ("git", SourceKind.VCS),
        ("path", SourceKind.LOCAL),
        ("directory", SourceKind.LOCAL),
        ("file", SourceKind.LOCAL),
    ):
        if key in entry:
            return {"kind": kind, "spec": redact_url(str(entry[key]))}
    if "url" in entry:
        url = str(entry["url"])
        return {"kind": location_kind(url), "spec": redact_url(url)}
    return {"spec": str(entry.get("version", "")), "index": str(entry.get("source", ""))}


def pipfile(builder: Builder, source: Source, _reader: Reader) -> None:
    document = tomllib.loads(source.text)
    for position, item in enumerate(items(document.get("source"))):
        _named_index(builder, source, table(item), replaces=position == 0)
    for section, entries in document.items():
        if section in ("source", "requires", "scripts", "pipenv"):
            continue
        for name, value in table(entries).items():
            fields = _table_entry(value)
            if index := table(value).get("index"):
                fields["index"] = str(index)
            builder.add("pypi", name, source, source.quoted_line(name), group=section, **fields)


def pixi(builder: Builder, source: Source, settings: dict[str, Any]) -> None:
    sections = [settings, *table(settings.get("feature")).values()]
    sections += [t for s in sections for t in table(table(s).get("target")).values()]
    for section in map(table, sections):
        for name, value in table(section.get("pypi-dependencies")).items():
            line = source.quoted_line(name)
            builder.add("pypi", name, source, line, group="pixi", **_table_entry(value))
        for key in ("dependencies", "host-dependencies", "build-dependencies"):
            for name in table(section.get(key)):
                builder.foreign(name, source.path)


def pixi_toml(builder: Builder, source: Source, _reader: Reader) -> None:
    pixi(builder, source, tomllib.loads(source.text))


# -- setup.cfg and setup.py --------------------------------------------------


def _requirement_block(builder: Builder, source: Source, block: str, group: str) -> None:
    """A list of setup.cfg: one entry per line, or a single line split at ``;``."""
    entries = block.splitlines()
    if len(entries) == 1 and "[" not in block:
        try:
            Requirement(block)
        except InvalidRequirement:
            entries = block.split(";")
    for raw in entries:
        text = raw.split(" #")[0].strip()
        if not text or text.startswith("#"):
            continue
        line = source.line_of(text)
        if not builder.requirement(text, source, line, group=group):
            builder.problem(source, "not a requirement", line)


def setup_cfg(builder: Builder, source: Source, reader: Reader) -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(source.text)
    builder.local("pypi", parser.get("metadata", "name", fallback=None), source.path)
    values = [
        (key, parser.get("options", key, fallback=""))
        for key in ("install_requires", "setup_requires", "tests_require")
    ]
    if parser.has_section("options.extras_require"):
        values += [(f"optional:{k}", v) for k, v in parser.items("options.extras_require")]
    for group, block in values:
        kind, _, names = block.strip().partition(":")
        if kind == "file":
            for name in names.replace("\n", ",").split(","):
                if name.strip():
                    reader.include(source.path, source.line_of(name.strip()), name.strip())
        elif kind == "attr" and names:
            builder.result.note("DYNAMIC_SETUP", f"{group} is computed; not read", source.path)
        else:
            _requirement_block(builder, source, block, group)


_LISTS = ("install_requires", "setup_requires", "tests_require", "extras_require")


class _SetupVisitor:
    """Literal dependency lists of ``setup()``, following assignments and list calls."""

    def __init__(self, tree: ast.Module) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}
        self.setup = {"setup"}
        self.dynamic = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._assign(target, node.value)
            elif isinstance(node, ast.AnnAssign | ast.AugAssign):
                if node.value is not None:
                    self._assign(node.target, node.value)
            elif isinstance(node, ast.ImportFrom):
                self.setup |= {a.asname for a in node.names if a.name == "setup" and a.asname}
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("append", "extend", "insert", "update")
                and node.args
            ):
                self._assign(node.func.value, node.args[-1])

    def _assign(self, target: ast.expr, value: ast.expr) -> None:
        while isinstance(target, ast.Subscript):  # extras["dev"] = [...]
            target = target.value
        if isinstance(target, ast.Name):
            self.assigned.setdefault(target.id, []).append(value)

    def strings(
        self, node: ast.expr, seen: frozenset[str] = frozenset()
    ) -> Iterator[tuple[str, int]]:
        """Text and line of each literal; of a computed string, only a complete name."""
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                yield node.value, node.lineno
        elif isinstance(node, ast.List | ast.Tuple | ast.Set):
            for element in node.elts:
                yield from self.strings(element, seen)
        elif isinstance(node, ast.Dict):
            for value in node.values:
                yield from self.strings(value, seen)
        elif isinstance(node, ast.Name) and node.id in self.assigned:
            if node.id not in seen:
                for value in self.assigned[node.id]:
                    yield from self.strings(value, seen | {node.id})
        elif isinstance(node, ast.Starred):
            yield from self.strings(node.value, seen)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if text := self._computed(node):
                yield text, node.lineno
            elif not _is_text(node.left) and not _is_text(node.right):
                yield from self.strings(node.left, seen)
                yield from self.strings(node.right, seen)
            else:
                self.dynamic = True
        elif text := self._computed(node):
            yield text, node.lineno
        else:
            self.dynamic = True

    def _computed(self, node: ast.expr) -> str:
        """``name==`` from a string whose version part is computed, empty otherwise."""
        first: ast.expr | None = None
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
        elif isinstance(node, ast.BinOp):
            first = node.left
            while isinstance(first, ast.BinOp):
                first = first.left
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
        ):
            first = node.func.value
        if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
            return ""
        match = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*+(?:\[[^\]]*\]\s*+)?[=<>!~]", first.value)
        return match.group(1) if match else ""

    def keywords(self, call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
        for keyword in call.keywords:
            if keyword.arg is not None:
                yield keyword.arg, keyword.value
                continue
            found = [keyword.value]
            if isinstance(keyword.value, ast.Name):
                found = self.assigned.get(keyword.value.id, [])
            if not found:
                self.dynamic = True
            for value in found:
                if isinstance(value, ast.Dict):
                    for key, item in zip(value.keys, value.values, strict=True):
                        if isinstance(key, ast.Constant) and isinstance(key.value, str):
                            yield key.value, item
                elif isinstance(value, ast.Call) and getattr(value.func, "id", "") == "dict":
                    yield from ((k.arg, k.value) for k in value.keywords if k.arg)
                else:
                    self.dynamic = True

    def calls(self, tree: ast.Module) -> Iterator[ast.Call]:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                function = node.func
                name = getattr(function, "attr", None) or getattr(function, "id", "")
                if name in self.setup:
                    yield node


def _is_text(node: ast.expr) -> bool:
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.Constant) and isinstance(node.value, str)
    )


def setup_py(builder: Builder, source: Source, reader: Reader) -> None:
    tree = ast.parse(source.text)
    visitor = _SetupVisitor(tree)
    here = posixpath.dirname(source.path)
    for call in visitor.calls(tree):
        for name, value in visitor.keywords(call):
            if name == "name" and isinstance(value, ast.Constant):
                builder.local("pypi", value.value, source.path)
            elif name == "ext_modules":
                builder.result.modules |= _extensions(value, visitor, reader, here)
            elif name in _LISTS:
                for text, line in visitor.strings(value):
                    for raw in text.splitlines():
                        entry = raw.split("#")[0].strip()
                        if (
                            entry
                            and not entry.startswith((":", "-", "["))
                            and not builder.requirement(entry, source, line, group=name)
                        ):
                            builder.problem(source, "not a requirement", line)
    if visitor.dynamic:
        builder.result.note(
            "DYNAMIC_SETUP", "some dependencies are computed and were not read", source.path
        )


def _extensions(value: ast.expr, visitor: _SetupVisitor, reader: Reader, here: str) -> set[str]:
    """Names of compiled modules whose sources are in the repository."""
    calls = [n for n in ast.walk(value) if isinstance(n, ast.Call)]
    for name in {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}:
        for assigned in visitor.assigned.get(name, []):
            calls += [n for n in ast.walk(assigned) if isinstance(n, ast.Call)]
    found = set()
    for call in calls:
        literals = [n.value for n in ast.walk(call) if isinstance(n, ast.Constant)]
        texts = [v for v in literals if isinstance(v, str)]
        sources = [t for t in texts if t.endswith(_EXTENSION_SOURCES)]
        if texts and any(
            reader.exists(posixpath.normpath(posixpath.join(here, s))) for s in sources
        ):
            found.add(texts[0].split(".")[0])
    return found


# -- other ecosystems whose packages Python imports --------------------------


def conda_environment(builder: Builder, source: Source, reader: Reader) -> None:
    document = load_yaml(source.text)
    for item in items(document.get("dependencies")):
        if isinstance(item, str):
            builder.foreign(re.split(r"[=<>!~\s\[]", item.split("::")[-1])[0], source.path)
        for value in items(table(item).get("pip")):
            text = str(value)
            if match := re.match(r"(?:-r|--requirement)[ =]*(\S+)", text):
                reader.include(source.path, source.line_of(text), match.group(1))
            if not text.startswith("-") and "://" not in text and "/" not in text:
                line = source.line_of(text)
                if not builder.requirement(text, source, line, group="conda:pip"):
                    builder.problem(source, "not a requirement", line)


_ROS_NAME = re.compile(r"<(name|[a-z_]*depend)\b[^<>]*>\s*([\w-]+)\s*</")


def ros_package(builder: Builder, source: Source, _reader: Reader) -> None:
    """``package.xml``. Read with a pattern: an XML parser would expand entities."""
    if "<package" not in source.text:
        return
    for _, name in _ROS_NAME.findall(source.text):
        builder.foreign(name, source.path)


def cargo(builder: Builder, source: Source, reader: Reader) -> None:
    """Only the library name: a PyO3 crate is imported under it."""
    document = tomllib.loads(source.text)
    here = posixpath.dirname(source.path)
    name = table(document.get("lib")).get("name") or table(document.get("package")).get("name")
    path = str(table(document.get("lib")).get("path", "src/lib.rs"))
    if isinstance(name, str) and reader.exists(posixpath.normpath(posixpath.join(here, path))):
        builder.result.modules.add(name.replace("-", "_"))


# -- lockfiles ---------------------------------------------------------------


def _locked_lines(source: Source) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for number, line in enumerate(source.lines, 1):
        if match := re.match(r"""\s*name = ["']([^"']+)["']""", line):
            found.setdefault(match.group(1), []).append(number)
    return found


def registry_fields(url: Any, ecosystem: Ecosystem) -> dict[str, Any]:
    if not isinstance(url, str) or not url or is_public_index(url, ecosystem):
        return {}
    return {"kind": SourceKind.PRIVATE, "index": redact_url(url)}


def _lock_source(origin: dict[str, Any]) -> dict[str, Any]:
    """Where a uv, Poetry or PDM lock entry comes from."""
    if "registry" in origin:  # uv
        if "://" not in str(origin["registry"]):
            return {"kind": SourceKind.LOCAL, "spec": str(origin["registry"])}
        return registry_fields(origin["registry"], "pypi")
    if origin.get("type") == "legacy":  # poetry
        return registry_fields(origin.get("url"), "pypi")
    if "git" in origin or origin.get("type") == "git":
        return {"kind": SourceKind.VCS}
    if "url" in origin and origin.get("type") in (None, "url"):
        return {"kind": location_kind(str(origin["url"]))}
    if origin:
        keys = ("editable", "virtual", "directory", "path", "url")
        path = next((str(origin[k]) for k in keys if k in origin), "")
        return {"kind": SourceKind.LOCAL, "spec": path}
    return {}


def toml_lock(builder: Builder, source: Source, _reader: Reader) -> None:
    """``uv.lock``, ``poetry.lock``, ``pdm.lock`` and ``pylock.toml``."""
    document = tomllib.loads(source.text)
    lines = _locked_lines(source)
    standard = "lock-version" in document  # PEP 751
    for item in items(document.get("packages" if standard else "package")):
        entry = table(item)
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        if standard:
            origin = {k: entry[k] for k in ("vcs", "directory", "archive", "index") if k in entry}
            fields = _standard_lock_source(origin)
        elif "git" in entry or "path" in entry:  # PDM
            fields = {"kind": SourceKind.VCS if "git" in entry else SourceKind.LOCAL}
        else:
            fields = _lock_source(table(entry.get("source")))
        seen = lines.get(name)
        line = seen.pop(0) if seen else 1
        builder.add("pypi", name, source, line, locked=True, group="lock", **fields)


def _standard_lock_source(origin: dict[str, Any]) -> dict[str, Any]:
    if "vcs" in origin:
        return {"kind": SourceKind.VCS}
    if "directory" in origin:
        path = str(table(origin["directory"]).get("path", ""))
        return {"kind": SourceKind.LOCAL, "spec": path}
    if "archive" in origin:
        return {"kind": location_kind(str(table(origin["archive"]).get("url", "")))}
    return registry_fields(origin.get("index"), "pypi")


def pipfile_lock(builder: Builder, source: Source, _reader: Reader) -> None:
    document = table(json.loads(source.text))
    urls = {}
    for position, item in enumerate(items(table(document.get("_meta")).get("sources"))):
        entry = table(item)
        urls[str(entry.get("name", ""))] = str(entry.get("url", ""))
        _named_index(builder, source, entry, replaces=position == 0)
    for section, entries in document.items():
        if section == "_meta":
            continue
        for name, value in table(entries).items():
            entry = table(value)
            fields = _table_entry(entry)
            if "kind" not in fields and isinstance(entry.get("index"), str):
                fields.update(registry_fields(urls.get(entry["index"]), "pypi"))
            if fields.get("kind") is not SourceKind.PRIVATE:
                fields.pop("index", None)
            line = source.quoted_line(name)
            builder.add("pypi", name, source, line, locked=True, group=section, **fields)


# -- index configuration -----------------------------------------------------


def pip_conf(builder: Builder, source: Source, _reader: Reader) -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read_string(source.text)
    for section in parser.sections():
        for key in ("index-url", "extra-index-url", "find-links"):
            for url in parser.get(section, key, fallback="").split():
                builder.index("pypi", url, source.path, replaces=key == "index-url")


# -- inline script metadata --------------------------------------------------

# Without an end, the block lasts as long as the comment: every line is looked at once.
_SCRIPT_BLOCK = re.compile(
    r"(?m)^# /// script[ \t]*$\n(?P<content>(?:^#(?:| .*)$\n)*?)"
    r"(?:(?P<end>^# ///[ \t]*$)|(?!^#(?:| .*)$\n))"
)


def inline_script(path: str, data: bytes) -> Manifests:
    """Dependencies declared in a PEP 723 ``# /// script`` block."""
    result = Manifests()
    if b"# /// script" not in data:
        return result
    text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    match = next((m for m in _SCRIPT_BLOCK.finditer(text) if m["end"]), None)
    if match is None:
        return result
    content = "".join(
        line[2:] if line.startswith("# ") else line[1:]
        for line in match.group("content").splitlines(keepends=True)
    )
    builder, source = Builder(result), Source(path, text)
    try:
        document = tomllib.loads(content)
    except (tomllib.TOMLDecodeError, RecursionError):
        builder.problem(source, "the inline script metadata is not valid TOML", 1)
        return result
    builder.requirements(document.get("dependencies"), source, "script")
    uv(builder, source, table(table(document.get("tool")).get("uv")))
    apply_sources(result, {path: dict(uv_sources(document))})
    return result


def apply_sources(result: Manifests, sources: Mapping[str, Mapping[str, dict[str, Any]]]) -> None:
    """Apply the ``tool.uv.sources`` of each file to the declarations of that file."""

    result.declarations = [
        replace(d, **sources[d.path][d.name])
        if d.path in sources and d.ecosystem == "pypi" and d.name in sources[d.path]
        else d
        for d in result.declarations
    ]
