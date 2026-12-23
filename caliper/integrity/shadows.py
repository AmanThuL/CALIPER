"""A second module of the same name that the tests import instead of the code they are about.

``sys.path`` decides which ``shop.tax`` a test gets. A new entry, or a new file below a
directory that pytest puts there by itself, can put a stand-in before the real module
without a word about it in any test.
"""

from __future__ import annotations

import posixpath
import re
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
from caliper.integrity.replaced import Harness, Subjects, issue
from caliper.integrity.runner import fold
from caliper.integrity.support import PYTEST_FILES, pytest_settings, scannable, spellings, tokens

_PATH_CALL = re.compile(r"(sys\.path\.insert|site\.addsitedir|(\w+\.)?syspath_prepend)$")
_PYTHONPATH = re.compile(r"\bPYTHONPATH[\"']?\s*+[=:]\s*+[\"']?([^\s\"';]{1,1000}+)")
_COLLECTED = re.compile(r"(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$")


@dataclass(frozen=True)
class _Root:
    """A new entry of the import path, as far as its text says where it leads."""

    path: str  # where it is written
    line: int
    tail: str  # the directories that it names, "" if it only depends on ``path``
    unclear: bool = False

    def leads_to(self, directory: str) -> bool:
        if self.tail:
            return f"/{directory}".endswith(f"/{self.tail}")
        return not directory or f"{self.path}/".startswith(f"{directory}/")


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


def _code_roots(ctx: AnalysisContext, head: Workspace, harness: Harness) -> Iterator[_Root]:
    for path, change in ctx.changes.items():
        if change.status == "deleted" or not path.endswith(".py") or not harness.holds(path):
            continue
        ir, lines = head.ir(path), ctx.changed_lines(path)
        if ir is None:
            continue
        for node in descendants(ir.tree.root_node):  # type: ignore[attr-defined]
            if syntax.start_line(node) not in lines:
                continue
            for value in _added_paths(node, head, path):
                module = head.module(path)
                known = module.constants if module is not None else {}
                parts = fold(value.substitute(known)).walk()
                tail = _tail("/".join(p.value for p in parts if p.kind == "str"))
                yield _Root(path, syntax.start_line(node), tail)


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
            # A directory without ``__init__.py`` never comes before a real package.
            start = path[: len(path) - len(inside)]
            if start + package not in self.head.files or posixpath.join(folder, package) in (
                self.head.files
            ):
                found.append(path)
        return found


def _candidates(
    ctx: AnalysisContext, base: Workspace, head: Workspace, harness: Harness
) -> dict[tuple[str, str], tuple[_Root, str]]:
    """(real module, name it is imported by) -> (cause, stand-in)"""
    causes: list[tuple[str, str, _Root]] = []
    roots = [*_code_roots(ctx, head, harness), *_setting_roots(ctx, base, head)]
    files = sorted(p for p in head.files if p.endswith(".py")) if roots else []
    folders = {f for p in files for f in _parents(p)}
    # An entry that leads to no directory was computed in a way that nobody can read here.
    roots = [r if any(map(r.leads_to, folders)) else replace(r, unclear=True) for r in roots]
    for file in files:
        for folder in _parents(file):
            root = next((r for r in roots if r.unclear or r.leads_to(folder)), None)
            if root is not None:
                causes.append((file, folder, root))
    fresh = [
        p for p, c in ctx.changes.items()
        if p.endswith(".py") and c.status != "deleted" and ctx.base_path(p) is None
    ]  # fmt: skip
    if fresh and not any(b"import-mode" in scannable(head.read(p)) for p in PYTEST_FILES):
        implicit = _pytest_roots(ctx, head)
        for file in fresh:
            causes.extend((file, f, _Root(file, 1, f)) for f in _parents(file) if f in implicit)
    found: dict[tuple[str, str], tuple[_Root, str]] = {}
    if not causes:
        return found
    modules = _Modules(ctx, head)
    for file, folder, root in causes:
        for real in modules.hidden_by(file, folder):
            found.setdefault((real, _import_name(file, folder)), (root, file))
    return found


def analyze(ctx: AnalysisContext, oracles: Oracles, report: IntegrityReport) -> None:
    base, head = oracles.base, oracles.head
    fakes = _candidates(ctx, base, head, Harness(ctx, head))
    words = {name.rpartition(".")[2].encode() for _real, name in fakes}
    subjects = Subjects(ctx, oracles)
    for old_path in sorted(base.files) if fakes else ():
        if not old_path.endswith(".py") or not ctx.is_test(old_path):
            continue
        if not any(w in (base.read(old_path) or b"") for w in words):
            continue
        for subject in subjects.of(old_path):
            real = oracles.replaced.get(subject.source, subject.source)
            root, file = fakes.get((real, subject.module), (None, ""))
            name = subject.symbol[1]
            if root is None or name.split(".")[0].encode() not in (head.read(file) or b""):
                continue
            del fakes[real, subject.module]
            what = f"{subject.module} imported from {file}"
            report.issues.append(issue("TIR-004", root.path, root.line, what, name, subject))
