"""Files a test run loads by itself: conftest, setup files and named plugins."""

from __future__ import annotations

import configparser
import json
import posixpath
import re
import shlex
import tomllib
from collections.abc import Iterator, Mapping
from typing import Any

from caliper.integrity.expand import Workspace
from caliper.integrity.model import Imported

# Larger files are generated data, not configuration. Every scan of raw text stops here.
MAX_TEXT = 500_000
# No command is this long, and splitting one like a shell takes quadratic time.
_MAX_COMMAND = 20_000

PYTEST_FILES = {"pytest.ini": "pytest", ".pytest.ini": "pytest", "tox.ini": "pytest",
                "setup.cfg": "tool:pytest", "pyproject.toml": ""}  # fmt: skip
JS_CONFIG = re.compile(r"(^|/)(jest|vitest|vite|playwright)(\.[\w-]+)?\.config\.[cm]?[jt]s$")
SETUP_FILE = re.compile(
    r"(^|/)((jest|vitest|test|mocha)[.-]?setup[\w.-]*|setup[._-]?tests?[\w.-]*)\.[cm]?[tj]sx?$",
    re.IGNORECASE,
)
_SETUP_KEYS = re.compile(
    rb"\b(?:setupFiles(?:AfterEnv)?|setupTestFrameworkScriptFile|globalSetup|globalTeardown|"
    rb"require)[\"']?\s*+:\s*+(\[[^\]]{0,2000}+\]|[^,(\n]{0,200}+\([^)\n]{0,300}+\)|[^,\n]{0,300}+)"
)
_STRING = re.compile(rb"[\"']([^\"']++)[\"']")
_SETUP_PY_PLUGIN = re.compile(rb"[\"']pytest11[\"']\s*+:\s*+\[([^\]]{0,2000}+)\]")
_MODULE = re.compile(r"=\s*+([\w.]++)")


def scannable(data: bytes | None) -> bytes:
    """The text of a configuration file, nothing if it is missing or too large to be one."""
    return data if data is not None and len(data) <= MAX_TEXT else b""


def spellings(callee: str, imports: Mapping[str, Imported]) -> tuple[str, str]:
    """A dotted name with its import resolved, with the module and without it.

    ``expect.extend`` is one and the same function as a global and imported from anywhere.
    """
    head, _, rest = callee.partition(".")
    imported = imports.get(head)
    if imported is None or imported.level:
        return callee, callee
    module = imported.module.removeprefix("node:")
    name = "" if imported.name == "default" else imported.name
    return ".".join(filter(None, (module, name, rest))), ".".join(filter(None, (name, rest)))


def tokens(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if len(str(value)) > _MAX_COMMAND:
        return str(value).split()
    try:
        return shlex.split(str(value), comments=True)
    except ValueError:
        return str(value).split()


def option_values(words: list[str], *options: str) -> Iterator[tuple[str, str]]:
    for index, token in enumerate(words):
        for option in options:
            if token == option and index + 1 < len(words):
                yield option, words[index + 1]
            elif token.startswith(option + "="):
                yield option, token.partition("=")[2]
            elif len(option) == 2 < len(token) and token.startswith(option):
                yield option, token[2:].lstrip("=")


def pytest_settings(name: str, data: bytes) -> Mapping[str, Any] | None:
    """The pytest section of a configuration file; None if it cannot be parsed."""
    text = data.decode("utf-8", "replace")
    try:
        if name == "pyproject.toml":
            table = tomllib.loads(text).get("tool", {}).get("pytest", {})
            return table.get("ini_options", table) if isinstance(table, dict) else {}
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(text)
        section = PYTEST_FILES[name]
        return dict(parser[section]) if parser.has_section(section) else {}
    except (tomllib.TOMLDecodeError, configparser.Error, AttributeError, RecursionError):
        return None


def is_setup(path: str) -> bool:
    return posixpath.basename(path) == "conftest.py" or bool(SETUP_FILE.search(path))


def loaded(workspace: Workspace) -> frozenset[str]:
    """Files that a test run executes because its configuration names them, or a setup file
    imports them. Of the imported ones only changed test code is listed."""
    found: set[str | None] = set()
    for path in sorted(workspace.files):
        name = posixpath.basename(path)
        if name == "conftest.py":
            module = workspace.module(path)
            value = module.constants.get("pytest_plugins") if module is not None else None
            for part in value.walk() if value is not None else ():
                if part.kind == "str":
                    found.add(workspace.module_path(path, part.value, 0))
        elif name in PYTEST_FILES:
            settings = pytest_settings(name, scannable(workspace.read(path)))
            words = tokens((settings or {}).get("addopts", ""))
            for _option, plugin in option_values(words, "-p"):
                found.add(workspace.module_path(path, plugin, 0))
        elif JS_CONFIG.search(path) or name in ("package.json", "jest.config.json"):
            directory = posixpath.dirname(path)
            for match in _SETUP_KEYS.finditer(_runner_settings(name, workspace.read(path))):
                for text in _STRING.findall(match.group(1)):
                    target = text.decode("utf-8", "replace").replace("<rootDir>", ".")
                    if "node_modules" not in target:
                        joined = "./" + target.removeprefix("./")
                        found.add(workspace.module_path(path, joined, 0))
                        found.add(posixpath.normpath(posixpath.join(directory, target)))
    named = {p for p in found if p is not None and p in workspace.files}
    return frozenset(named | _imported_by_setup(workspace, named))


def _runner_settings(name: str, data: bytes | None) -> bytes:
    """``exports`` of a package names shipped code under ``require``, as mocha does setup files."""
    text = scannable(data)
    if name != "package.json" or b"exports" not in text:
        return text
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        return text
    if isinstance(package, dict):
        package.pop("exports", None)
    return json.dumps(package, ensure_ascii=False).encode("utf-8", "replace")


def _imported_by_setup(workspace: Workspace, named: set[str]) -> set[str]:
    ctx = workspace.ctx
    changed = {p for c in ctx.changes.values() for p in (c.path, c.old_path) if p}
    wanted = {p for p in changed & workspace.files if ctx.is_test(p) and ctx.is_supported(p)}
    wanted -= named
    if not wanted:
        return set()
    found: set[str] = set()
    pending = sorted(named | {p for p in workspace.files if is_setup(p) and ctx.is_supported(p)})
    while pending:
        path = pending.pop()
        fresh = {t for t in _import_targets(workspace, path) if t in wanted and t not in found}
        found |= fresh
        pending.extend(sorted(fresh))
    return found


def _import_targets(workspace: Workspace, path: str) -> Iterator[str | None]:
    ir = workspace.ir(path)
    for item in ir.imports if ir is not None else ():
        yield workspace.module_path(path, item.module, item.level)
        for name in item.names if path.endswith((".py", ".pyi")) else ():
            joined = f"{item.module}.{name}" if item.module else name
            yield workspace.module_path(path, joined, item.level)


def entry_points(workspace: Workspace) -> frozenset[str]:
    """Modules that an installed package of the repository registers as pytest plugins."""
    found: set[str | None] = set()
    for path in sorted(workspace.files):
        name = posixpath.basename(path)
        if name not in ("pyproject.toml", "setup.cfg", "setup.py"):
            continue
        data = scannable(workspace.read(path))
        if b"pytest11" not in data:
            continue
        for module in _plugin_modules(name, data):
            found.add(workspace.module_path(path, module, 0))
    return frozenset(p for p in found if p is not None)


def _plugin_modules(name: str, data: bytes) -> list[str]:
    if name == "setup.py":
        return _MODULE.findall(b"".join(_SETUP_PY_PLUGIN.findall(data)).decode("utf-8", "replace"))
    text = data.decode("utf-8", "replace")
    try:
        if name == "setup.cfg":
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.read_string(text)
            return _MODULE.findall(parser.get("options.entry_points", "pytest11", fallback=""))
        document = tomllib.loads(text)
        project, poetry = document.get("project"), document.get("tool", {}).get("poetry")
    except (tomllib.TOMLDecodeError, configparser.Error, AttributeError, RecursionError):
        return []
    tables = (
        project.get("entry-points") if isinstance(project, dict) else None,
        poetry.get("plugins") if isinstance(poetry, dict) else None,
    )
    plugins = [t.get("pytest11") for t in tables if isinstance(t, dict)]
    return [str(v).partition(":")[0] for p in plugins if isinstance(p, dict) for v in p.values()]
