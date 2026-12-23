"""Production code the change deletes: a test of it may go with it."""

from __future__ import annotations

from dataclasses import dataclass, field

from tree_sitter import Node

from caliper.graph import syntax
from caliper.ingest.context import AnalysisContext
from caliper.integrity.expand import Workspace, is_support_path
from caliper.integrity.model import TestModule

# Shorter strings are too common to identify a piece of behaviour.
_MIN_NAMED = 3
_MIN_EXCERPT = 8


def definitions(workspace: Workspace, path: str) -> tuple[set[str], set[str]]:
    """(top-level names, member names) a production file defines."""
    ir = workspace.ir(path) if path in workspace.files else None
    if ir is None:
        return set(), set()
    top: set[str] = set(ir.public_symbols)
    members: set[str] = set()
    for entry in (*ir.functions, *ir.classes):
        if "." in entry.qualname:
            members.add(entry.name)
        else:
            top.add(entry.name)
    return top, members


def literals(workspace: Workspace, path: str) -> set[str]:
    """String constants of a production file, docstrings excluded."""
    ir = workspace.ir(path) if path in workspace.files else None
    if ir is None:
        return set()
    found: set[str] = set()
    pending: list[Node] = [ir.tree.root_node]  # type: ignore[attr-defined]
    while pending:
        node = pending.pop()
        if node.type == "expression_statement" and all(
            c.type in ("string", "concatenated_string") for c in node.named_children
        ):
            continue
        if node.type in ("string", "template_string"):
            text = syntax.text(node).lstrip("rRbBuUfF").strip("\"'`")
            if len(text) >= _MIN_NAMED:
                found.add(text)
            continue
        pending.extend(node.named_children)
    return found


@dataclass
class Removed:
    base: Workspace
    head: Workspace
    paths: dict[str, set[str]] = field(default_factory=dict)  # base path -> names it lost
    members: set[str] = field(default_factory=set)
    gone: set[str] = field(default_factory=set)  # base paths of deleted production files
    strings: set[str] = field(default_factory=set)  # constants no changed file has any more

    @classmethod
    def of(cls, ctx: AnalysisContext, base: Workspace, head: Workspace) -> Removed:
        removed = cls(base, head)
        defined_now: set[str] = set()
        members_now: set[str] = set()
        strings_now: set[str] = set()
        for path, change in ctx.changes.items():
            if change.status != "deleted" and ctx.is_supported(path):
                top, members = definitions(head, path)
                defined_now |= top
                members_now |= members
                strings_now |= literals(head, path)
        for path, change in ctx.changes.items():
            old = change.old_path or change.path
            if change.status == "added" or not ctx.is_supported(old) or is_support_path(ctx, old):
                continue
            top, members = definitions(base, old)
            now_top, now_members = (
                definitions(head, path) if change.status != "deleted" else (set(), set())
            )
            lost = (top - now_top) - defined_now
            if change.status == "deleted":
                removed.gone.add(old)
            removed.paths[old] = lost
            removed.members |= (members - now_members) - members_now
            if not ctx.is_test(old):
                removed.strings |= literals(base, old) - strings_now
        return removed

    def behaviour(self, named: tuple[str, ...], excerpts: tuple[str, ...]) -> str | None:
        """Removed production behaviour a test names.

        ``named`` are values of a parametrised case, which must equal a removed symbol or
        constant; ``excerpts`` are expected messages, which may be part of one.
        """
        symbols = self.members.union(*self.paths.values())
        for value in named:
            if len(value) >= _MIN_NAMED and (value in self.strings or value in symbols):
                return value
        for value in excerpts:
            if len(value) >= _MIN_EXCERPT and any(value in s for s in self.strings):
                return value
        return None

    def referenced(self, module: TestModule, refs: frozenset[str]) -> str | None:
        """A deleted production symbol among ``refs`` of a test in ``module`` (base side)."""
        imported_paths: set[str] = set()
        for local, imported in module.imports.items():
            path, symbol = self.base.target(module.path, imported)
            if path is None:
                continue
            imported_paths.add(path)
            if local not in refs and local.split(".")[0] not in refs:
                continue
            if path in self.gone and (
                not symbol or symbol in self.paths.get(path, ()) or symbol == "default"
            ):
                return symbol or local
            if symbol and symbol in self.paths.get(path, ()):
                return symbol
            if symbol and path not in self.paths:
                # Re-exported through an unchanged package module.
                for changed, names in self.paths.items():
                    if symbol in names and _reexports(self.base, path, changed):
                        return symbol
        for path in sorted(imported_paths):
            lost = self.paths.get(path, set())
            for changed, names in self.paths.items():
                if changed != path and _reexports(self.base, path, changed):
                    lost = lost | names
            if found := sorted(refs & lost):
                return found[0]
        direct = imported_paths & set(self.paths)
        for name in sorted(refs & self.members):
            distinctive = "_" in name.strip("_") and len(name) >= _MIN_EXCERPT
            if direct or (imported_paths and distinctive):
                return name
        return None


def _reexports(workspace: Workspace, path: str, other: str) -> bool:
    ir = workspace.ir(path) if path in workspace.files else None
    if ir is None:
        return False
    for item in ir.imports:
        if workspace.module_path(path, item.module, item.level) == other:
            return True
        for name in item.names:
            joined = f"{item.module}.{name}" if item.module else name
            if path.endswith(".py") and workspace.module_path(path, joined, item.level) == other:
                return True
    return False
