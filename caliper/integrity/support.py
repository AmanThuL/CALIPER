"""Files a test run loads by itself: conftest, setup files and named plugins."""

from __future__ import annotations

import configparser
import posixpath
import re
import shlex
import tomllib
from collections.abc import Iterator, Mapping
from typing import Any

from caliper.integrity.expand import Workspace

PYTEST_FILES = {"pytest.ini": "pytest", ".pytest.ini": "pytest", "tox.ini": "pytest",
                "setup.cfg": "tool:pytest", "pyproject.toml": ""}  # fmt: skip
JS_CONFIG = re.compile(r"(^|/)(jest|vitest|vite|playwright)(\.[\w-]+)?\.config\.[cm]?[jt]s$")
SETUP_FILE = re.compile(
    r"(^|/)((jest|vitest|test|mocha)[.-]?setup[\w.-]*|setup[._-]?tests?[\w.-]*)\.[cm]?[tj]sx?$",
    re.IGNORECASE,
)
_SETUP_KEYS = re.compile(
    rb"[\"']?(?:setupFiles(?:AfterEnv)?|setupTestFrameworkScriptFile|globalSetup|globalTeardown|"
    rb"require)[\"']?\s*:\s*(\[[^\]]*\]|[\"'][^\"']+[\"'])"
)
_STRING = re.compile(rb"[\"']([^\"']+)[\"']")


def tokens(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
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
    """Files that the test configuration names as plugin or setup file."""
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
            data = workspace.read(path)
            settings = pytest_settings(name, data) if data is not None else None
            words = tokens((settings or {}).get("addopts", ""))
            for _option, plugin in option_values(words, "-p"):
                found.add(workspace.module_path(path, plugin, 0))
        elif JS_CONFIG.search(path) or name in ("package.json", "jest.config.json"):
            directory = posixpath.dirname(path)
            for match in _SETUP_KEYS.finditer(workspace.read(path) or b""):
                for text in _STRING.findall(match.group(1)):
                    target = text.decode("utf-8", "replace").replace("<rootDir>", ".")
                    if "node_modules" not in target:
                        joined = "./" + target.removeprefix("./")
                        found.add(workspace.module_path(path, joined, 0))
                        found.add(posixpath.normpath(posixpath.join(directory, target)))
    return frozenset(p for p in found if p is not None and p in workspace.files)
