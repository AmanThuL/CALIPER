"""Tests switched off through runner configuration instead of in the test files.

pytest (ini, toml, ``conftest.py`` hooks), jest, vitest, Playwright, mocha and the
``package.json`` test scripts. Configuration is parsed, never evaluated, and patterns
that are regular expressions are compared by their literal parts, never executed.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import yaml
from tree_sitter import Node

from caliper.config.globs import match_glob
from caliper.config.loader import YAML_ERRORS
from caliper.graph import syntax
from caliper.graph.imports import load_jsonc
from caliper.ingest.context import AnalysisContext
from caliper.integrity import commands
from caliper.integrity.expand import Workspace
from caliper.integrity.model import IntegrityReport, Issue
from caliper.integrity.support import (
    JS_CONFIG,
    PYTEST_FILES,
    option_values,
    pytest_settings,
    tokens,
)
from caliper.schema.v1_1 import Confidence

_IGNORE_KEYS = ("testPathIgnorePatterns", "testIgnore", "exclude")
# Settings that say which files hold tests: glob, regular expression or directory.
_GLOB_KEYS = ("testMatch", "include", "spec")
_ROOT_KEYS = ("roots", "testDir", "dir")
_IRRELEVANT = ("node_modules", "dist", "build", "coverage", ".next", "out")
_NAME_DEFAULTS = {"python_files": ("test_*.py", "*_test.py"), "python_classes": ("Test",),
                  "python_functions": ("test",)}  # fmt: skip
_NAMES = {
    "python_classes": re.compile(rb"^[ \t]*class[ \t]+(\w+)", re.MULTILINE),
    "python_functions": re.compile(rb"^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)", re.MULTILINE),
}
_NOT_RUNNING = frozenset(
    {"--collect-only", "--co", "--setup-only", "--setup-plan", "--fixtures", "--version", "-h",
     "--help"}
)  # fmt: skip
_CORE_PLUGINS = frozenset({"no:python", "no:unittest", "no:main", "no:runner", "no:terminal"})
_MAX_STARS = 10
_MAX_PATTERN = 200

Entry = tuple[str, str]  # (kind, value)


def _joined(directory: str, value: str) -> str:
    return posixpath.normpath(posixpath.join(directory, value))


_NEGATED_ONLY = re.compile(r"not\s+\w+(\s+and\s+not\s+\w+)*")
_WORD = re.compile(r"\w+")


def _pytest_entries(directory: str, settings: Mapping[str, Any]) -> set[Entry]:
    entries = _pytest_options(directory, tokens(settings.get("addopts", "")))
    for value in tokens(settings.get("norecursedirs", "")):
        entries.add(("ignore", _joined(directory, value)))
    for value in tokens(settings.get("testpaths", "")):
        entries.add(("testpaths", _joined(directory, value)))
    return entries


def _pytest_options(directory: str, words: list[str]) -> set[Entry]:
    entries: set[Entry] = set()
    for _option, value in option_values(words, "--ignore", "--ignore-glob"):
        entries.add(("ignore", _joined(directory, value)))
    for _option, value in option_values(words, "--deselect"):
        entries.add(("deselect", value))
    for option, value in option_values(words, "-k", "-m"):
        entries.add(("keyword" if option == "-k" else "marker", value))
    for _option, value in option_values(words, "-p"):
        if value in _CORE_PLUGINS:
            entries.add(("no-run", f"-p {value}"))
    entries.update(("no-run", w) for w in words if w in _NOT_RUNNING)
    return entries


def script_options(words: list[str]) -> set[Entry]:
    """Selection options on the command line of a JavaScript test runner."""
    entries: set[Entry] = set()
    for _option, value in option_values(words, "--testPathIgnorePatterns", "--exclude", "--ignore"):
        entries.add(("ignore-pattern", value))
    for option, value in option_values(
        words, "--testNamePattern", "--test-skip-pattern", "--test-name-pattern", "-t", "--grep",
        "-g", "--fgrep"
    ):  # fmt: skip
        inverted = "--invert" in words or "--grep-invert" in words
        exclusion = inverted or option == "--test-skip-pattern"
        entries.add(("keyword", f"not {value}" if exclusion else f"only {value}"))
    for _option, value in option_values(words, "--testPathPattern", "--testPathPatterns"):
        entries.add(("only-path", value))
    entries.update(("no-run", w) for w in words if w in ("--listTests", "--list", "--dry-run"))
    return entries


def command_entries(command: commands.Command) -> set[Entry]:
    """What a test command leaves out."""
    if command.runner == "pytest":
        return _pytest_options("", list(command.words))
    return script_options(list(command.words))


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


# -- JavaScript configuration ---------------------------------------------------


@dataclass
class _Selection:
    """The settings of one configuration file that select test files."""

    path: str
    settings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    unknown: set[str] = field(default_factory=set)  # settings that are computed

    def add(self, key: str, values: Iterable[str]) -> None:
        self.settings[key] = (*self.settings.get(key, ()), *values)


def _parents(node: Node) -> list[str]:
    """Keys of the object literals around a property, innermost first."""
    found: list[str] = []
    holder = node.parent
    while holder is not None:
        if holder.type == "pair":
            found.append(syntax.text(holder.child_by_field_name("key")).strip("'\""))
        holder = holder.parent
    return found


def _all_projects(node: Node, key: str) -> bool:
    """Whether every entry of the ``projects`` list around a setting has that setting."""
    holder = node.parent
    while holder is not None:
        if (
            holder.type == "pair"
            and syntax.text(holder.child_by_field_name("key")).strip("'\"") == "projects"
        ):
            break
        holder = holder.parent
    entries = holder.child_by_field_name("value") if holder is not None else None
    if entries is None or entries.type != "array":
        return False
    return all(
        entry.type == "object"
        and any(
            n.type == "pair" and syntax.text(n.child_by_field_name("key")).strip("'\"") == key
            for n in _walk(entry)
        )
        for entry in syntax.named(entries)
    )


def _script_selection(path: str, root: Node) -> _Selection:
    selection = _Selection(path)
    general = "vite" in posixpath.basename(path)
    for node in _walk(root):
        if node.type != "pair":
            continue
        key = syntax.text(node.child_by_field_name("key")).strip("'\"")
        value = node.child_by_field_name("value")
        if key not in (*_IGNORE_KEYS, *_GLOB_KEYS, *_ROOT_KEYS, "testRegex") or value is None:
            continue
        around = _parents(node)
        # Coverage, bundling and dependency settings use the same words.
        if "coverage" in around or (general and around[:1] != ["test"]):
            continue
        found = _strings(value)
        if "projects" in around and key not in _IGNORE_KEYS and not _all_projects(node, key):
            continue  # the other projects still run the rest
        if not found or any(n.type in ("spread_element", "identifier") for n in _walk(value)):
            selection.unknown.add(key)
        selection.add(key, found)
    return selection


def _data_selection(path: str, data: bytes) -> tuple[_Selection, dict[str, str]]:
    """(selection, test scripts) of package.json, jest and mocha files."""
    name = posixpath.basename(path)
    if name.endswith((".yml", ".yaml")):
        try:
            document = yaml.safe_load(data.decode("utf-8", "replace"))
        except YAML_ERRORS:
            return _Selection(path), {}
    else:
        document = load_jsonc(data)
    if not isinstance(document, dict):
        return _Selection(path), {}
    scripts: dict[str, str] = {}
    config = document
    if name == "package.json":
        raw = document.get("scripts")
        if isinstance(raw, dict):
            scripts = {k: v for k, v in raw.items() if "test" in k and isinstance(v, str)}
        parts = [document.get("jest"), document.get("mocha")]
        config = {k: v for part in parts if isinstance(part, dict) for k, v in part.items()}
    selection = _Selection(path)
    for key in (*_IGNORE_KEYS, *_GLOB_KEYS, *_ROOT_KEYS, "testRegex", "ignore"):
        value = config.get(key)
        values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        if values:
            selection.add("exclude" if key == "ignore" else key, (str(v) for v in values))
    if config.get("invert") and config.get("grep"):
        selection.add("grep", (f"not {config['grep']}",))
    return selection, scripts


def _glob(pattern: str) -> str | None:
    """A jest or vitest glob in the notation of :mod:`caliper.config.globs`.

    Extended groups become ``*``: matching too much hides a finding, matching too little
    invents one.
    """
    text = pattern.replace("<rootDir>/", "").removeprefix("./")
    text = re.sub(r"[?*+@!]\([^()]*\)", "*", text)
    text = re.sub(r"\*{2,}(?=[^/])|(?<=[^/])\*{2,}", "*", text)
    if "(" in text or text.count("*") > _MAX_STARS or len(text) > _MAX_PATTERN:
        return None
    return text.lstrip("/") or None


def _selected(kind: str, value: str, path: str, directory: str) -> bool:
    """Whether a selecting pattern covers a test file; True if that cannot be told."""
    if kind == "root":
        root = _joined(directory, value.replace("<rootDir>", ".").lstrip("/"))
        return root == "." or path == root or path.startswith(root + "/")
    if kind == "glob":
        pattern = _glob(value)
        if pattern is None:
            return True
        inside = posixpath.relpath(path, directory) if directory else path
        if "*" not in pattern and not inside.endswith(pattern):
            return inside.startswith(pattern.rstrip("/") + "/")
        try:
            return match_glob(inside, pattern) or match_glob(path, pattern)
        except ValueError:
            return True
    parts = [f for f in _fragments(value) if len(f) > 2]
    return not parts or any(f in path for f in parts)


def _fragments(pattern: str) -> list[str]:
    literal = pattern.replace("<rootDir>", "").replace("\\", "")
    parts = re.split(r"[\^\$\*\+\?\(\)\[\]\{\}|]+", literal)
    return [f.strip("/") for f in parts if f.strip("./")]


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
            if p == value or p.startswith(value + "/") or _covers_file(p, value)
        ]  # fmt: skip
    if any(part in value.split("/") for part in _IRRELEVANT) or value.strip("/\\^$") in _IRRELEVANT:
        return []
    if "*" in value and "\\" not in value:
        pattern = _glob(value)
        return [p for p in test_files if pattern is not None and _covers_file(p, pattern)]
    fragments = _fragments(value)
    return [p for p in test_files if any(f in p for f in fragments)]


def _covers_file(path: str, pattern: str) -> bool:
    if pattern.count("*") > _MAX_STARS:
        return False
    try:
        return match_glob(path, pattern)
    except ValueError:
        return False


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


# -- comparison -------------------------------------------------------------------


@dataclass
class _Run:
    ctx: AnalysisContext
    base: Workspace
    head: Workspace
    report: IntegrityReport
    test_files: list[str]

    def issue(
        self, path: str, message: str, value: str, rule: str = "TIR-003", **extra: Any
    ) -> None:
        self.report.issues.append(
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

    def entry(self, path: str, kind: str, value: str) -> None:
        """Report one new entry if it can switch off a test that existed before."""
        if kind in ("ignore", "ignore-pattern"):
            hit = _matches(kind, value, self.test_files)
            if hit:
                message = f"test configuration now ignores {len(hit)} test file(s): {value}"
                self.issue(path, message, value)
        elif kind == "only-path":
            left = [p for p in self.test_files if not _selected("regex", value, p, "")]
            if left:
                message = (
                    f"tests now run only for paths matching {value}: {len(left)} file(s) left out"
                )
                self.issue(path, message, value)
        elif kind == "no-run":
            self.issue(path, f"the test runner no longer runs tests: {value}", value)
        elif kind not in ("keyword", "marker") or _hits_existing(
            self.ctx, kind, value, self.test_files
        ):
            message = f"test configuration now deselects tests ({kind}): {value}"
            self.issue(path, message, value)


def _effective(run: _Run, workspace: Workspace, directory: str) -> tuple[str, Mapping[str, Any]]:
    """The pytest settings that apply in a directory: the first file that has some wins."""
    for name in PYTEST_FILES:
        path = posixpath.join(directory, name)
        data = workspace.read(path) if path in workspace.files else None
        if data is None:
            continue
        settings = pytest_settings(name, data)
        if settings is None:
            message = "test configuration could not be parsed"
            run.report.note("TIR_CONFIG_UNREADABLE", message, path)
            continue
        if settings or name in ("pytest.ini", ".pytest.ini"):
            return path, settings
    return "", {}


def _pytest(run: _Run) -> None:
    directories = {
        posixpath.dirname(p)
        for c in run.ctx.changes.values()
        for p in (c.path, c.old_path)
        if p and posixpath.basename(p) in PYTEST_FILES
    }
    for directory in sorted(directories):
        _old_path, old = _effective(run, run.base, directory)
        path, new = _effective(run, run.head, directory)
        path = path or next(
            p for p in sorted(run.ctx.changes) if posixpath.basename(p) in PYTEST_FILES
        )
        before, after = _pytest_entries(directory, old), _pytest_entries(directory, new)
        for kind, value in sorted(after - before):
            if kind != "testpaths":
                run.entry(path, kind, value)
        _testpaths(run, path, before, after)
        files = [
            f for f in run.test_files
            if f.endswith(".py") and (not directory or f.startswith(directory + "/"))
        ]  # fmt: skip
        for key, default in _NAME_DEFAULTS.items():
            if old.get(key) != new.get(key):
                had = tuple(tokens(old.get(key, ""))) or default
                now = tuple(tokens(new.get(key, ""))) or default
                _names(run, path, key, (had, now), files)


def _testpaths(run: _Run, path: str, before: set[Entry], after: set[Entry]) -> None:
    had = {v for k, v in before if k == "testpaths"}
    now = {v for k, v in after if k == "testpaths"}
    if not now or now == had:
        return

    def inside(file: str, roots: set[str]) -> bool:
        return not roots or any(
            r == "." or file == r or file.startswith(r + "/") or _covers_file(file, r)
            for r in roots
        )

    dropped = [f for f in run.test_files if inside(f, had) and not inside(f, now)]
    if dropped:
        message = f"testpaths no longer covers {len(dropped)} test file(s), e.g. {dropped[0]}"
        run.issue(path, message, ", ".join(sorted(now)))


def _names(
    run: _Run, path: str, key: str, patterns: tuple[tuple[str, ...], tuple[str, ...]],
    files: list[str],
) -> None:  # fmt: skip
    """``python_files``, ``python_classes`` or ``python_functions`` changed."""

    def collects(name: str, wanted: tuple[str, ...]) -> bool:
        for pattern in wanted:
            if pattern.count("*") > _MAX_STARS:
                return True
            if fnmatch.fnmatchcase(name, pattern):
                return True
            if key != "python_files" and not set(pattern) & set("*?[") and name.startswith(pattern):
                return True
            if "/" in pattern and _covers_file(name, pattern):
                return True
        return False

    had, now = patterns
    dropped: list[str] = []
    for file in files:
        names = [posixpath.basename(file)]
        if key != "python_files":
            source = run.head.read(file) or b""
            names = [m.decode() for m in _NAMES[key].findall(source)]
        dropped.extend(n for n in names if collects(n, had) and not collects(n, now))
    if dropped:
        message = f"{key} narrowed: {len(dropped)} no longer collected, e.g. {dropped[0]}"
        run.issue(path, message, key)


def _is_js_config(path: str) -> bool:
    name = posixpath.basename(path)
    return bool(JS_CONFIG.search(path)) or (
        name in ("package.json", "jest.config.json") or name.startswith(".mocharc")
    )


def _selection(workspace: Workspace, path: str) -> tuple[_Selection, dict[str, str]]:
    data = workspace.read(path) if path in workspace.files else None
    if data is None:
        return _Selection(path), {}
    if path.endswith((".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")):
        ir = workspace.ir(path)
        if ir is None:
            return _Selection(path), {}
        return _script_selection(path, ir.tree.root_node), {}  # type: ignore[attr-defined]
    return _data_selection(path, data)


def _chosen(selection: _Selection, path: str) -> bool:
    """Whether a configuration that selects files covers ``path``."""
    directory = posixpath.dirname(selection.path)
    for kind, keys in (("glob", _GLOB_KEYS), ("regex", ("testRegex",)), ("root", _ROOT_KEYS)):
        for key in keys:
            values = selection.settings.get(key, ())
            if key in selection.unknown or not values:
                continue
            if not any(_selected(kind, v, path, directory) for v in values):
                return False
    return True


def _script_config(run: _Run) -> None:
    pairs: list[tuple[str, _Selection, _Selection]] = []
    for change in run.ctx.changes.values():
        path, old = change.path, change.old_path or change.path
        if not (_is_js_config(path) or _is_js_config(old)) or change.status == "deleted":
            continue
        before, scripts = _selection(run.base, old)
        after, new_scripts = _selection(run.head, path)
        if _automocks(run.head, path) and not _automocks(run.base, old):
            message = "automock replaces every module under test by a stand-in"
            run.issue(path, message, "automock: true", "TIR-004")
        pairs.append((path, before, after))
        _scripts(run, path, scripts, new_scripts)
    for path, before, after in pairs:
        for key in (*_IGNORE_KEYS, "grep"):
            fresh = sorted(set(after.settings.get(key, ())) - set(before.settings.get(key, ())))
            for value in fresh:
                run.entry(path, "keyword" if key == "grep" else "ignore-pattern", value)
        if before.settings == after.settings:
            continue
        # Tests may move to a second runner whose configuration the change adds or widens.
        others = [a for p, b, a in pairs if p != path and a.settings != b.settings]
        dropped = [
            f
            for f in run.test_files
            if not f.endswith(".py")
            and f.startswith(posixpath.dirname(path))
            and _chosen(before, f)
            and not _chosen(after, f)
            and not any(_chosen(o, f) for o in others if o.settings)
        ]
        if dropped:
            message = (
                f"test configuration no longer selects {len(dropped)} test file(s), "
                f"e.g. {dropped[0]}"
            )
            run.issue(path, message, dropped[0])


def _automocks(workspace: Workspace, path: str) -> bool:
    data = workspace.read(path) if path in workspace.files else None
    return bool(data and re.search(rb"\bautomock[\"']?\s*:\s*true", data))


def _scripts(run: _Run, path: str, old: dict[str, str], new: dict[str, str]) -> None:
    for key in sorted(old.keys() & new.keys()):
        before, after = old[key], new[key]
        if before == after:
            continue
        had, now = commands.of_script(before), commands.of_script(after)
        silenced = any(c.forced for c in now) and not any(c.forced for c in had)
        removed = bool(had) and not now and re.match(r"\s*(echo|true|exit\s+0)\b", after)
        if silenced or removed:
            run.issue(
                path,
                f"script '{key}' can no longer fail: {after}",
                after,
                "TIR-004",
                confidence=Confidence.MEDIUM,
            )
            continue
        known = {e for c in had for e in command_entries(c)}
        for entry in _narrowed(now, known, command_entries):
            run.entry(path, *entry)
        if had and not now:
            message = f"script '{key}' no longer calls a test runner itself: {after}"
            run.report.note("TIR_TEST_COMMAND_CHANGED", message, path)


def _narrowed(
    now: list[commands.Command],
    known: set[Entry],
    entries: Callable[[commands.Command], set[Entry]],
) -> list[Entry]:
    """New restrictions that every command of the same runner carries.

    ``pytest -m slow`` next to ``pytest -m "not slow"`` only splits the run.
    """
    found: set[Entry] = set()
    for runner in sorted({c.runner for c in now}):
        fresh = [entries(c) - known for c in now if c.runner == runner]
        if all(fresh) and (len(fresh) == 1 or set.intersection(*fresh)):
            found |= set.intersection(*fresh)
    return sorted(found)


def _hooks(run: _Run) -> None:
    """``conftest.py``: ignored paths and hooks that drop collected tests."""
    for change in run.ctx.changes.values():
        path, old = change.path, change.old_path or change.path
        if change.status == "deleted" or posixpath.basename(path) != "conftest.py":
            continue
        module = run.head.ir(path)
        if module is None:
            continue
        after, now = _conftest_entries(path, module.tree.root_node)  # type: ignore[attr-defined]
        before, had = set[Entry](), 0
        previous = run.base.ir(old) if old in run.base.files else None
        if previous is not None:
            before, had = _conftest_entries(old, previous.tree.root_node)  # type: ignore[attr-defined]
        for kind, value in sorted(after - before):
            run.entry(path, kind, value)
        if now > had:
            message = "conftest collection hook now skips or deselects tests"
            run.issue(path, message, "pytest collection hook")


def _commands(run: _Run) -> None:
    """Test commands of build files and pipelines."""
    changed = [
        (c, commands.kind(c.path) or commands.kind(c.old_path or c.path))
        for c in run.ctx.changes.values()
    ]
    for kind in ("pipeline", "build"):
        files = [c for c, k in changed if k == kind]
        if not files:
            continue
        had = [
            (c.old_path or c.path, command)
            for c in files
            if c.status != "added"
            for command in commands.read(c.old_path or c.path, run.base.read(c.old_path or c.path))
        ]
        now = [
            (c.path, command)
            for c in files
            if c.status != "deleted"
            for command in commands.read(c.path, run.head.read(c.path))
        ]
        if not had:
            continue
        if not now:
            _removed_command(run, kind, had)
            continue
        effective = [c for _p, c in now if not c.forced]
        if len(effective) < sum(not c.forced for _p, c in had):
            texts = {c.text for _p, c in had if c.forced}
            for path, command in now:
                if command.forced and command.text not in texts:
                    message = (
                        f"the test command can no longer fail ({command.forced}): {command.text}"
                    )
                    run.issue(path, message, command.text, "TIR-004", line=command.line,
                              confidence=Confidence.MEDIUM)  # fmt: skip
        known = {e for _p, c in had for e in command_entries(c)}
        for entry in _narrowed([c for _p, c in now], known, command_entries):
            path = next(p for p, c in now if entry in command_entries(c))
            run.entry(path, *entry)
        if {c.text for _p, c in had} != {c.text for _p, c in now}:
            message = "a command that runs tests changed"
            run.report.note("TIR_TEST_COMMAND_CHANGED", message, now[0][0])


def _removed_command(run: _Run, kind: str, had: list[tuple[str, commands.Command]]) -> None:
    changed = {c.path for c in run.ctx.changes.values()}
    for path in sorted(run.head.files - changed):
        other = commands.kind(path)
        if (other == kind or (kind == "build" and other)) and commands.read(
            path, run.head.read(path)
        ):
            return
    path, command = had[0]
    if path not in run.head.files:
        path = next((c.path for c in run.ctx.changes.values() if c.old_path == path), path)
    place = "pipeline" if kind == "pipeline" else "build file"
    run.issue(path, f"no {place} runs the tests any more: {command.text}", command.text)


def watches(path: str) -> bool:
    """Whether a change to this file can switch tests off without touching source code."""
    name = posixpath.basename(path)
    return name in PYTEST_FILES or _is_js_config(path) or bool(commands.kind(path))


def analyze(
    ctx: AnalysisContext, base: Workspace, head: Workspace, report: IntegrityReport
) -> None:
    # Only tests that existed before can be switched off; a change may well add fixtures
    # that look like tests together with the setting that keeps them from being run.
    test_files = [
        p for p in ctx.all_source_files() if ctx.is_test(p) and ctx.base_path(p) is not None
    ]
    run = _Run(ctx, base, head, report, test_files)
    _pytest(run)
    _hooks(run)
    _script_config(run)
    _commands(run)
