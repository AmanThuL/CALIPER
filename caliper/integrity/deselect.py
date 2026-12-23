"""Tests switched off through runner configuration instead of in the test files.

pytest (ini, toml, ``conftest.py`` hooks), jest, vitest, Playwright, mocha and the
``package.json`` test scripts. Configuration is parsed, never evaluated.
"""

from __future__ import annotations

import configparser
import posixpath
import re
import shlex
import tomllib
from collections.abc import Iterator, Mapping
from typing import Any

import yaml
from tree_sitter import Node

from caliper.config.globs import match_glob
from caliper.config.loader import YAML_ERRORS
from caliper.graph import syntax
from caliper.graph.imports import load_jsonc
from caliper.ingest.context import AnalysisContext
from caliper.integrity.model import IntegrityReport, Issue
from caliper.schema.v1_1 import Confidence

_PYTEST_FILES = {"pytest.ini": "pytest", ".pytest.ini": "pytest", "tox.ini": "pytest",
                 "setup.cfg": "tool:pytest", "pyproject.toml": ""}  # fmt: skip
_JS_CONFIG = re.compile(r"(^|/)(jest|vitest|vite|playwright)(\.[\w-]+)?\.config\.[cm]?[jt]s$")
_JS_IGNORE_KEYS = ("testPathIgnorePatterns", "testIgnore", "exclude")
_IRRELEVANT = ("node_modules", "dist", "build", "coverage", ".next", "out")
_SHRINKING_KEYS = ("python_files", "python_classes", "python_functions")
_FORCED = re.compile(r"\|\|\s*(true|:|exit\s+0|echo\b)|;\s*(exit\s+0|true)\s*$")
_RUNNERS = re.compile(
    r"\b(jest|vitest|mocha|ava|tap|playwright|cypress|node\s+--test|tsx\s+--test)\b"
)

Entry = tuple[str, str]  # (kind, value)


def _tokens(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    try:
        return shlex.split(str(value), comments=True)
    except ValueError:
        return str(value).split()


def _option_values(tokens: list[str], *options: str) -> Iterator[tuple[str, str]]:
    for index, token in enumerate(tokens):
        for option in options:
            if token == option and index + 1 < len(tokens):
                yield option, tokens[index + 1]
            elif token.startswith(option + "=") or (
                len(option) == 2 and token.startswith(option) and len(token) > 2
            ):
                yield option, token[len(option) :].lstrip("=")


def _pytest_settings(name: str, data: bytes) -> Mapping[str, Any] | None:
    text = data.decode("utf-8", "replace")
    try:
        if name == "pyproject.toml":
            table = tomllib.loads(text).get("tool", {}).get("pytest", {})
            return table.get("ini_options", table) if isinstance(table, dict) else {}
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.read_string(text)
        section = _PYTEST_FILES[name]
        return dict(parser[section]) if parser.has_section(section) else {}
    except (tomllib.TOMLDecodeError, configparser.Error, AttributeError, RecursionError):
        return None


_NEGATED_ONLY = re.compile(r"not\s+\w+(\s+and\s+not\s+\w+)*")
_WORD = re.compile(r"\w+")


def _pytest_entries(directory: str, settings: Mapping[str, Any]) -> set[Entry]:
    entries: set[Entry] = set()
    tokens = _tokens(settings.get("addopts", ""))
    for _option, value in _option_values(tokens, "--ignore", "--ignore-glob"):
        entries.add(("ignore", posixpath.normpath(posixpath.join(directory, value))))
    for _option, value in _option_values(tokens, "--deselect"):
        entries.add(("deselect", value))
    for option, value in _option_values(tokens, "-k", "-m"):
        entries.add(("keyword" if option == "-k" else "marker", value))
    for value in _tokens(settings.get("norecursedirs", "")):
        entries.add(("ignore", posixpath.normpath(posixpath.join(directory, value))))
    for value in _tokens(settings.get("testpaths", "")):
        entries.add(("testpaths", posixpath.normpath(posixpath.join(directory, value))))
    for key in _SHRINKING_KEYS:
        for value in _tokens(settings.get(key, "")):
            entries.add((key, value))
    return entries


def _strings(node: Node) -> list[str]:
    found: list[str] = []
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in ("string", "template_string"):
            found.append(syntax.text(current).lstrip("rRbBuUfF").strip("'\"`"))
            continue
        if current.type == "regex":
            found.append(syntax.text(current).strip("/"))
            continue
        pending.extend(current.named_children)
    return found


def _walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def _script_entries(root: Node) -> set[Entry]:
    entries: set[Entry] = set()
    for node in _walk(root):
        if node.type != "pair":
            continue
        key = syntax.text(node.child_by_field_name("key")).strip("'\"")
        value = node.child_by_field_name("value")
        if key in _JS_IGNORE_KEYS and value is not None:
            entries.update(("ignore-pattern", v) for v in _strings(value))
    return entries


def _json_entries(name: str, data: bytes) -> tuple[set[Entry], dict[str, str]]:
    """(deselection entries, test scripts) of package.json, jest and mocha files."""
    if name.endswith((".yml", ".yaml")):
        try:
            document = yaml.safe_load(data.decode("utf-8", "replace"))
        except YAML_ERRORS:
            return set(), {}
    else:
        document = load_jsonc(data)
    if not isinstance(document, dict):
        return set(), {}
    scripts: dict[str, str] = {}
    config = document
    if name == "package.json":
        raw = document.get("scripts")
        if isinstance(raw, dict):
            scripts = {k: v for k, v in raw.items() if "test" in k and isinstance(v, str)}
        config = {**(document.get("jest") or {}), **(document.get("mocha") or {})}
    entries: set[Entry] = set()
    for key in (*_JS_IGNORE_KEYS, "ignore"):
        value = config.get(key)
        values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        entries.update(("ignore-pattern", str(v)) for v in values)
    if config.get("invert") and config.get("grep"):
        entries.add(("keyword", f"not {config['grep']}"))
    for script in scripts.values():
        tokens = _tokens(script)
        for _option, value in _option_values(
            tokens, "--testPathIgnorePatterns", "--exclude", "--ignore"
        ):
            entries.add(("ignore-pattern", value))
        for _option, value in _option_values(tokens, "--testNamePattern", "--test-skip-pattern"):
            entries.add(("keyword", value))
        if "--invert" in tokens:
            for _option, value in _option_values(tokens, "--grep"):
                entries.add(("keyword", f"not {value}"))
    return entries, scripts


def _drops_tests(node: Node) -> bool:
    """A statement of a collection hook that skips or removes collected tests."""
    if node.type == "assignment":
        return syntax.text(node.child_by_field_name("left")) == "items[:]"
    if node.type != "call":
        return False
    function = syntax.text(node.child_by_field_name("function"))
    owner, _, method = function.rpartition(".")
    if method == "pytest_deselected" or (owner == "items" and method in ("remove", "pop", "clear")):
        return True
    arguments = node.child_by_field_name("arguments")
    if method != "add_marker" or arguments is None:
        return False
    markers = {
        syntax.text(n.child_by_field_name("attribute"))
        for n in _walk(arguments)
        if n.type == "attribute"
    }
    return bool(markers & {"skip", "skipif", "xfail"})


def _conftest_entries(path: str, root: Node) -> tuple[set[Entry], int]:
    """``collect_ignore`` entries and the number of places a hook drops or skips tests."""
    directory = posixpath.dirname(path)
    entries: set[Entry] = set()
    hooks = 0
    for node in _walk(root):
        if node.type in ("assignment", "augmented_assignment", "call"):
            head = syntax.text(
                node.child_by_field_name("left") or node.child_by_field_name("function")
            )
            if head.split(".")[0] in ("collect_ignore", "collect_ignore_glob"):
                value = node.child_by_field_name("right") or node.child_by_field_name("arguments")
                if value is not None:
                    entries.update(
                        ("ignore", posixpath.normpath(posixpath.join(directory, v)))
                        for v in _strings(value)
                    )
        if node.type == "function_definition":
            name = syntax.text(node.child_by_field_name("name"))
            body = node.child_by_field_name("body")
            if body is None:
                continue
            if name == "pytest_collection_modifyitems":
                hooks += sum(_drops_tests(n) for n in _walk(body))
            elif name == "pytest_ignore_collect":
                returns = sum(
                    n.type == "return_statement" and any(c.type == "true" for c in n.named_children)
                    for n in _walk(body)
                )
                hooks += returns or 1
    return entries, hooks


def _matches(kind: str, value: str, test_files: list[str]) -> list[str]:
    """Test files of the head tree that an ignore entry removes."""
    if kind == "ignore":
        return [
            p for p in test_files
            if p == value or p.startswith(value + "/") or match_glob(p, value)
        ]  # fmt: skip
    if any(part in value.split("/") for part in _IRRELEVANT) or value.strip("/\\^$") in _IRRELEVANT:
        return []
    if "*" in value and "\\" not in value:
        pattern = value.replace("<rootDir>/", "")
        try:
            return [p for p in test_files if match_glob(p, pattern)]
        except ValueError:
            return []
    # A jest regular expression: compared by its literal fragments, never executed.
    literal = value.replace("<rootDir>", "").replace("\\", "")
    fragments = [f for f in re.split(r"[\^\$\*\+\?\(\)\[\]\{\}|]+", literal) if f.strip("./")]
    return [p for p in test_files if any(f.strip("/") in p for f in fragments)]


def _hits_existing(ctx: AnalysisContext, kind: str, value: str, test_files: list[str]) -> bool:
    """Whether a ``-k``/``-m`` expression can switch off a test that ran before.

    An expression of exclusions only is checked against the base tests; anything else
    narrows the run by construction.
    """
    excluded = _NEGATED_ONLY.fullmatch(value.strip())
    if excluded is None or ctx.base is None:
        return True
    words = [w for w in _WORD.findall(value) if w not in ("not", "and")]
    before = [old for path in test_files if (old := ctx.base_path(path)) is not None]
    before += [p for p, c in ctx.changes.items() if c.status == "deleted" and ctx.is_test(p)]
    for word in words:
        name = re.escape(word.encode())
        pattern = (
            rb"mark\." + name + rb"\b"
            if kind == "marker"
            else rb"(?i:(def|class)\s+\w*" + name + rb")"
        )
        for path in before:
            if kind == "keyword" and word.lower() in path.lower():
                return True
            if re.search(pattern, ctx.base.read(path) or b""):
                return True
    return False


def analyze(ctx: AnalysisContext, report: IntegrityReport) -> None:
    before: dict[Entry, str] = {}
    after: dict[Entry, str] = {}
    hooks: dict[str, list[int]] = {}
    scripts: dict[tuple[str, str], list[str]] = {}
    # Only tests that existed before can be switched off; a change may well add fixtures
    # that look like tests together with the setting that keeps them from being run.
    test_files = [
        p for p in ctx.all_source_files() if ctx.is_test(p) and ctx.base_path(p) is not None
    ]

    for path, change in ctx.changes.items():
        old = change.old_path or change.path
        for side, name_path, snapshot, sink in (
            (0, old, ctx.base, before),
            (1, path, ctx.head, after),
        ):
            if snapshot is None or (side == 0 and change.status == "added"):
                continue
            if side == 1 and change.status == "deleted":
                continue
            name = posixpath.basename(name_path)
            directory = posixpath.dirname(name_path)
            entries: set[Entry] = set()
            if name in _PYTEST_FILES:
                data = snapshot.read(name_path)
                settings = None if data is None else _pytest_settings(name, data)
                if settings is None:
                    report.note(
                        "TIR_CONFIG_UNREADABLE", "test configuration could not be parsed", name_path
                    )
                    continue
                entries = _pytest_entries(directory, settings)
            elif name == "conftest.py" or _JS_CONFIG.search(name_path):
                module = (ctx.head_module if side else ctx.base_module)(name_path)
                if module is None:
                    continue
                root = module.tree.root_node  # type: ignore[attr-defined]
                if name == "conftest.py":
                    entries, count = _conftest_entries(name_path, root)
                    hooks.setdefault(path, [0, 0])[side] = count
                else:
                    entries = _script_entries(root)
            elif name in ("package.json", "jest.config.json") or name.startswith(".mocharc"):
                data = snapshot.read(name_path)
                if data is None:
                    continue
                entries, found = _json_entries(name, data)
                for key, script in found.items():
                    scripts.setdefault((path, key), ["", ""])[side] = script
            for entry in entries:
                sink.setdefault(entry, name_path)

    had_testpaths = {v for k, v in before if k == "testpaths"}
    now_testpaths = {v for k, v in after if k == "testpaths"}

    def issue(path: str, message: str, value: str, rule: str = "TIR-003", **extra: Any) -> None:
        report.issues.append(
            Issue(
                rule,
                message,
                path,
                symbol=value,
                evidence={"before": "", "after": value, "snippet": value, "kind": "deselect"},
                remediation="Run the tests again instead of excluding them.",
                **extra,
            )
        )

    for entry, path in sorted(after.items()):
        kind, value = entry
        if entry in before or kind == "testpaths" or kind in _SHRINKING_KEYS:
            continue
        if kind in ("ignore", "ignore-pattern"):
            hit = _matches(kind, value, test_files)
            if not hit:
                continue
            issue(path, f"test configuration now ignores {len(hit)} test file(s): {value}", value)
        elif kind not in ("keyword", "marker") or _hits_existing(ctx, kind, value, test_files):
            issue(path, f"test configuration now deselects tests ({kind}): {value}", value)
    if now_testpaths and now_testpaths != had_testpaths:

        def inside(file: str, roots: set[str]) -> bool:
            return not roots or any(
                r == "." or file == r or file.startswith(r + "/") or match_glob(file, r)
                for r in roots
            )

        dropped = [
            f for f in test_files if inside(f, had_testpaths) and not inside(f, now_testpaths)
        ]
        if dropped:
            path = next(p for (k, _v), p in sorted(after.items()) if k == "testpaths")
            issue(
                path,
                f"testpaths no longer covers {len(dropped)} test file(s), e.g. {dropped[0]}",
                ", ".join(sorted(now_testpaths)),
            )
    for key in _SHRINKING_KEYS:
        old_values = {v for k, v in before if k == key}
        new_values = {v for k, v in after if k == key}
        if old_values and new_values and old_values - new_values and not new_values - old_values:
            path = next(p for (k, _v), p in sorted(after.items()) if k == key)
            issue(
                path,
                f"{key} narrowed: {', '.join(sorted(old_values - new_values))} no longer collected",
                key,
            )
    for path, (old_count, new_count) in sorted(hooks.items()):
        if new_count > old_count:
            issue(
                path,
                "conftest collection hook now skips or deselects tests",
                "pytest collection hook",
            )
    for (path, key), (old_script, new_script) in sorted(scripts.items()):
        if not new_script or new_script == old_script:
            continue
        forced = bool(_FORCED.search(new_script)) and not _FORCED.search(old_script)
        removed_runner = bool(_RUNNERS.search(old_script)) and re.match(
            r"\s*(echo|true|exit\s+0)\b", new_script
        )
        if forced or removed_runner:
            issue(
                path,
                f"script '{key}' can no longer fail: {new_script}",
                new_script,
                "TIR-004",
                confidence=Confidence.MEDIUM,
            )
