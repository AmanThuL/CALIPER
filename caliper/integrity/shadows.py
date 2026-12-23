"""A second module of the same name that the tests import instead of the code they are about.

``sys.path`` decides which ``shop.tax`` a test gets. A new entry, or a new file below a
directory that pytest puts there by itself, can put a stand-in before the real module
without a word about it in any test.
"""

from __future__ import annotations

import posixpath
import re
import sys
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, replace

from tree_sitter import Node

from caliper.graph import syntax
from caliper.ingest.context import AnalysisContext
from caliper.integrity import commands
from caliper.integrity.expand import Workspace
from caliper.integrity.expr import Expr
from caliper.integrity.functions import descendants
from caliper.integrity.model import IntegrityReport
from caliper.integrity.oracles import Oracles
from caliper.integrity.python_tests import py_expr
from caliper.integrity.replaced import Harness, Reader, Subject, Subjects, issue
from caliper.integrity.runner import fold
from caliper.integrity.support import PYTEST_FILES, pytest_settings, scannable, spellings, tokens

_PATH_CALL = re.compile(r"(sys\.path\.insert|site\.addsitedir|(\w+\.)?syspath_prepend)$")
_PYTHONPATH = re.compile(r"\bPYTHONPATH[\"']?\s*+[=:]\s*+[\"']?([^\s\"';]{1,1000}+)")
_COLLECTED = re.compile(r"(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$")


# What a readable path is made of besides strings; any other name is a value known at run time.
_PATH_WORDS = frozenset(
    {"os", "path", "fspath", "join", "dirname", "abspath", "realpath", "normpath", "getcwd",
     "Path", "pathlib", "PurePath", "resolve", "absolute", "joinpath", "parent", "parents", "cwd",
     "__file__", "str", "sys"}
)  # fmt: skip
_TEMPORARY = re.compile(r"\b(tmp_?path|tmp_?dir|temp_?dir|tempfile|mkdtemp|TemporaryDirectory)")
_RESTORED = re.compile(
    r"sys\.path\.(remove|pop)\(|del sys\.path|sys\.path(\[:\])? = |"
    r"setattr\(\s*+(sys, [\"']path|[\"']sys\.path)[\"']"
)
_BORROWED = re.compile(r"path|patch", re.IGNORECASE)
_PROJECT_FILES = ("pyproject.toml", "setup.py", "setup.cfg")
_SOURCE_FOLDERS = frozenset({"src", "lib", "python"})


@dataclass(frozen=True)
class _Root:
    """A new entry of the import path, as far as its text says where it leads."""

    path: str  # where it is written
    line: int
    tail: str  # the directories that it names, "" if it only depends on ``path``
    readable: bool = True  # False: a part of it is only known at run time
    test: str = ""  # the test that it is limited to
    fixture: str = ""  # the fixture that installs it for the tests that ask

    def reach(self, folders: frozenset[str]) -> frozenset[str] | None:
        """The directories it can be, None if nobody can tell."""
        above = frozenset(_parents(self.path))
        if not self.tail:
            return above if self.readable else None
        near = {posixpath.join(f, self.tail) for f in above} & folders
        found = near or {f for f in folders if f"/{f}".endswith(f"/{self.tail}")}
        return frozenset(found) if found or self.readable else None

    def acts_on(self, subject: Subject, test_path: str | None) -> bool:
        if self.test:
            return subject.test == self.test and test_path == self.path
        return not self.fixture or self.fixture in subject.fixtures


def _tail(text: str) -> str:
    return "/".join(p for p in text.split("/") if p not in ("", ".", "..") and "$" not in p and "{" not in p)  # fmt: skip


def _added_paths(node: Node, workspace: Workspace, path: str) -> list[Expr]:
    """What a statement puts on ``sys.path``."""
    if node.type == "call":
        call = py_expr(node)
        callee, _bare = spellings(call.callee(), workspace.imports(path) or {})
        return [*call.args[-1:]] if _PATH_CALL.match(callee) else []
    if node.type != "assignment":
        return []
    left = py_expr(node.child_by_field_name("left"))
    target = left.args[0] if left.kind == "index" else left
    if spellings(target.render(), workspace.imports(path) or {})[0] != "sys.path":
        return []
    return [py_expr(node.child_by_field_name("right"))]


def _entries(value: Expr) -> Iterator[Expr]:
    """The single directories in ``[a, b] + sys.path``."""
    if value.kind in ("list", "tuple"):
        for item in value.args:
            yield from _entries(item)
    elif value.kind == "op" and value.value == "+" and any(p.kind == "list" for p in value.walk()):
        for side in value.args:
            yield from _entries(side)
    elif not value.render().startswith("sys.path"):
        yield value


def _is_readable(value: Expr) -> bool:
    return value.names() <= _PATH_WORDS and all(
        p.value == "fstring" for p in value.walk() if p.kind == "other"
    )


def _limits(node: Node, reader: Reader) -> tuple[str, str]:
    """(test, fixture) that a change of ``sys.path`` is limited to because it is undone there."""
    if reader.module is None:
        return "", ""
    tests = {t.line: t for t in reader.module.tests}
    outer: list[Node] = []
    while node.parent is not None:
        outer.append(node)
        node = node.parent
    scope, fixture, undone = "", "", "syspath_prepend" in syntax.text(outer[0])
    for parent in reversed(outer):
        if parent.type in ("function_definition", "decorated_definition"):
            before = scope, fixture
            scope, fixture = reader.entered(parent, tests, scope, fixture)
            if (scope, fixture) != before:
                undone |= bool(_RESTORED.search(syntax.text(parent)))
        elif parent.type == "with_statement":
            undone |= any(
                _BORROWED.search(syntax.text(c)) for c in parent.children if c.type == "with_clause"
            )
    return (scope, fixture) if undone else ("", "")


def _entries_of(
    workspace: Workspace, oracles: Oracles, path: str, lines: frozenset[int] | None = None
) -> Iterator[_Root]:
    """What the code of one file, or some lines of it, puts on the import path."""
    ir, module = workspace.ir(path), workspace.module(path)
    if ir is None or module is None:
        return
    reader = Reader(workspace, oracles, path)
    for node in descendants(ir.tree.root_node):  # type: ignore[attr-defined]
        if lines is not None and syntax.start_line(node) not in lines:
            continue
        for value in _added_paths(node, workspace, path):
            limits = _limits(node, reader)
            for entry in _entries(fold(value.substitute(module.constants))):
                if _TEMPORARY.search(entry.render()):
                    continue  # not in the repository
                tail = _tail("/".join(p.value for p in entry.walk() if p.kind == "str"))
                yield _Root(path, syntax.start_line(node), tail, _is_readable(entry), *limits)


def _code_roots(ctx: AnalysisContext, oracles: Oracles, harness: Harness) -> Iterator[_Root]:
    for path, change in ctx.changes.items():
        if change.status == "deleted" or not path.endswith(".py") or not harness.holds(path):
            continue
        old = ctx.base_path(path)
        new = [*_entries_of(oracles.head, oracles, path, ctx.changed_lines(path))]
        known = _entries_of(oracles.base, oracles, old) if new and old is not None else ()
        before = {replace(r, path=path, line=0) for r in known}
        yield from (r for r in new if replace(r, line=0) not in before)


def _setting_roots(ctx: AnalysisContext, base: Workspace, head: Workspace) -> Iterator[_Root]:
    """``pythonpath`` of pytest and ``PYTHONPATH`` of a command."""

    def values(workspace: Workspace, path: str) -> set[str]:
        name = posixpath.basename(path)
        data = scannable(workspace.read(path) if path in workspace.files else None)
        text = data.decode("utf-8", "replace")
        found = {p for v in _PYTHONPATH.findall(text) for p in v.split(":")}
        if name in PYTEST_FILES:
            settings = pytest_settings(name, data) or {}
            folder = posixpath.dirname(path)
            found |= {posixpath.join(folder, v) for v in tokens(settings.get("pythonpath", ""))}
        return found

    for path, change in ctx.changes.items():
        name = posixpath.basename(path)
        if change.status == "deleted" or not (
            name in PYTEST_FILES or name in ("package.json", ".env") or commands.kind(path)
        ):
            continue
        for value in sorted(values(head, path) - values(base, change.old_path or path)):
            if tail := _tail(value):
                yield _Root(path, 1, tail)


def _pytest_roots(ctx: AnalysisContext, head: Workspace) -> frozenset[str]:
    """The directories that pytest itself puts first: those of the test files, or of the
    package that they belong to."""
    found: set[str] = set()
    for path in ctx.all_source_files():
        if _COLLECTED.search(path):
            folder = posixpath.dirname(path)
            while folder and posixpath.join(folder, "__init__.py") in head.files:
                folder = posixpath.dirname(folder)
            found.add(folder)
    return frozenset(found)


def _import_name(path: str, root: str) -> str:
    inside = path[len(root) + 1 :] if root else path
    return inside.removesuffix(".py").removesuffix("/__init__").replace("/", ".")


def _parents(path: str) -> Iterator[str]:
    while path:
        path = posixpath.dirname(path)
        yield path


class _Modules:
    """The production modules of the base that still exist, by the end of their path."""

    def __init__(self, ctx: AnalysisContext, head: Workspace) -> None:
        self.head = head
        self.named: dict[str, list[str]] = defaultdict(list)
        for path in sorted(head.files):
            if path.endswith(".py") and not ctx.is_test(path) and ctx.base_path(path) is not None:
                self.named[posixpath.basename(path)].append(path)

    def hidden_by(self, file: str, folder: str) -> list[str]:
        """The modules that go by the same name as ``file`` if ``folder`` comes first."""
        inside = file[len(folder) + 1 :] if folder else file
        package = "" if "/" not in inside else inside.partition("/")[0] + "/__init__.py"
        found = []
        for path in self.named.get(posixpath.basename(file), ()):
            if path == file or not f"/{path}".endswith(f"/{inside}"):
                continue
            start = path[: len(path) - len(inside)]
            if not self.is_root(start.rstrip("/"), package):
                continue
            # A directory without ``__init__.py`` never comes before a real package.
            if start + package not in self.head.files or posixpath.join(folder, package) in (
                self.head.files
            ):
                found.append(path)
        return found

    def is_root(self, folder: str, package: str) -> bool:
        """Whether imports of the repository start in ``folder``. ``import json`` is not about
        ``shop/json.py``: that one is ``shop.json``."""
        files = self.head.files
        if not folder:
            return True
        if posixpath.join(folder, "__init__.py") in files:
            return False
        return (
            (package != "" and posixpath.join(folder, package) in files)
            or posixpath.basename(folder) in _SOURCE_FOLDERS
            or any(posixpath.join(folder, name) in files for name in _PROJECT_FILES)
        )


def _candidates(
    ctx: AnalysisContext, oracles: Oracles, harness: Harness
) -> dict[tuple[str, str], list[tuple[_Root, str]]]:
    """(module, name it is imported by) -> (cause, stand-in)"""
    base, head = oracles.base, oracles.head
    causes: list[tuple[str, str, _Root]] = []
    roots = [*_code_roots(ctx, oracles, harness), *_setting_roots(ctx, base, head)]
    files = sorted(p for p in head.files if p.endswith(".py")) if roots else []
    folders = frozenset(f for p in files for f in _parents(p))
    reached = [(root, root.reach(folders)) for root in roots]
    for file in files:
        for folder in _parents(file):
            causes += [
                (file, folder, r) for r, found in reached if found is None or folder in found
            ]
    fresh = [
        p for p, c in ctx.changes.items()
        if p.endswith(".py") and c.status != "deleted" and ctx.base_path(p) is None
    ]  # fmt: skip
    if fresh and not any(b"import-mode" in scannable(head.read(p)) for p in PYTEST_FILES):
        implicit = _pytest_roots(ctx, head)
        for file in fresh:
            causes.extend((file, f, _Root(file, 1, f)) for f in _parents(file) if f in implicit)
    found: dict[tuple[str, str], list[tuple[_Root, str]]] = defaultdict(list)
    if not causes:
        return found
    modules = _Modules(ctx, head)
    unclear = {root for root, where in reached if where is None}
    for file, folder, root in causes:
        name = _import_name(file, folder)
        if name.split(".")[0] in sys.stdlib_module_names:
            continue
        for real in modules.hidden_by(file, folder):
            # Where the entry leads is a guess, so only what looks like a stand-in counts.
            if root in unclear and ctx.base_path(file) is not None and not head.is_support(file):
                continue
            # The base may take the import for the stand-in, if that was there already.
            for target in (real, file):
                found[target, name].append((root, file))
    return found


def analyze(ctx: AnalysisContext, oracles: Oracles, report: IntegrityReport) -> None:
    base, head = oracles.base, oracles.head
    fakes = _candidates(ctx, oracles, Harness(ctx, head))
    words = {name.rpartition(".")[2].encode() for _real, name in fakes}
    subjects = Subjects(ctx, oracles)
    heads = {ctx.base_path(p): p for p in ctx.all_source_files()} if fakes else {}
    for old_path in sorted(base.files) if fakes else ():
        if not old_path.endswith(".py") or not ctx.is_test(old_path):
            continue
        if not any(w in (base.read(old_path) or b"") for w in words):
            continue
        for subject in subjects.of(old_path):
            real = oracles.replaced.get(subject.source, subject.source)
            name = subject.symbol[1]
            for root, file in fakes.get((real, subject.module), ()):
                if root.acts_on(subject, heads.get(old_path)) and _mentions(head, file, name):
                    del fakes[real, subject.module]
                    what = f"{subject.module} imported from {file}"
                    issues = report.issues
                    issues.append(issue("TIR-004", root.path, root.line, what, name, subject))
                    break


def _mentions(head: Workspace, file: str, name: str) -> bool:
    return name.split(".")[0].encode() in (head.read(file) or b"")
