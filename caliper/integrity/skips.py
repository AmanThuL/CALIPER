"""Tests switched off by a marker, a rename or a focused neighbour, and empty new tests."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from tree_sitter import Node

from caliper.integrity import common
from caliper.integrity.expand import Workspace
from caliper.integrity.functions import JS_FUNCTIONS, PY_FUNCTIONS, descendants
from caliper.integrity.model import IntegrityReport, Issue, Skip
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr
from caliper.integrity.support import (
    PYTEST_FILES,
    option_values,
    pytest_settings,
    scannable,
    tokens,
)
from caliper.integrity.units import Unit, moved_out_of_collection
from caliper.schema.v1_1 import Confidence

_MAX_LISTED = 8
_ASYNC_PLUGIN = re.compile(rb"asyncio|anyio|trio|aiohttp|tornado|twisted")
_DECLARES_PLUGINS = re.compile(
    r"(^|/)(conftest\.py|pyproject\.toml|setup\.(py|cfg)|tox\.ini|pytest\.ini|noxfile\.py|"
    r"[\w.-]*requirements[\w.-]*|Pipfile|environment\.ya?ml)$"
)
_DISABLED = ("skip", "todo")
_SKIPPING = frozenset({"call", "call_expression", "raise_statement"})
_FUNCTIONS = PY_FUNCTIONS | JS_FUNCTIONS


def _added_skips(unit: Unit) -> list[Skip]:
    """Markers of a head test that its base version did not have."""
    before = unit.partner.skips if unit.partner is not None else ()
    remaining = [(s.kind, s.condition, s.row is None) for s in before]
    added = []
    disabled = any(s.kind in _DISABLED and s.row is None for s in before)
    for skip in unit.skips:
        key = (skip.kind, skip.condition, skip.row is None)
        if key in remaining:
            remaining.remove(key)
        elif not disabled:
            added.append(skip)
    return added


def _deselected(config: Mapping[str, Any]) -> frozenset[str]:
    """Markers that the pytest settings leave out: ``-m "not slow"``."""
    found: set[str] = set()
    for _option, expression in option_values(tokens(config.get("addopts", "")), "-m"):
        found.update(re.findall(r"\bnot\s+(\w+)", expression))
    return frozenset(found)


def _pytest_config(workspace: Workspace) -> Mapping[str, Any]:
    for name in PYTEST_FILES:
        data = scannable(workspace.read(name) if name in workspace.files else None)
        settings = pytest_settings(name, data) if data else None
        if settings:
            return settings
    return {}


def _runs_coroutines(workspace: Workspace) -> bool:
    """Whether some plugin for ``async def`` tests is mentioned where plugins are declared."""
    return any(
        _ASYNC_PLUGIN.search(scannable(workspace.read(path)))
        for path in sorted(workspace.files)
        if _DECLARES_PLUGINS.search(path)
    )


def _uncollected(
    base: list[Unit], head: list[Unit], workspace: Workspace
) -> Iterator[tuple[Unit, Skip]]:
    """Existing tests that keep their name and still no longer run."""
    before = {(u.head_path, u.qualname): u for u in base if u.is_test}
    markers = coroutines = None
    for unit in head:
        old = unit.partner or before.get((unit.path, unit.qualname))
        if unit.test is None or old is None or old.test is None or not old.is_test:
            continue
        reason = "" if old.test.uncollected else unit.test.uncollected
        if not reason and unit.path.endswith(".py"):
            fresh = set(unit.test.marks) - set(old.test.marks)
            if fresh:
                markers = _deselected(_pytest_config(workspace)) if markers is None else markers
                if hidden := sorted(fresh & markers):
                    reason = f"marker {hidden[0]} is deselected by addopts"
            if unit.test.asynchronous and not old.test.asynchronous and not unit.test.marks:
                if coroutines is None:
                    coroutines = _runs_coroutines(workspace)
                if not coroutines:
                    reason = "async def without a plugin that runs it"
        if reason:
            yield unit, Skip("uncollected", reason, unit.line, unit.qualname)


class _Guards:
    """Conditions of ``if`` statements that the base version of a file already had.

    ``if (old) return`` around a declaration and a skip under the same condition leave out
    the same test.
    """

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self._known: dict[str, frozenset[str]] = {}

    def has(self, path: str, condition: str) -> bool:
        if path not in self._known:
            ir = self.workspace.ir(path) if path in self.workspace.files else None
            found: set[str] = set()
            if ir is not None:
                expression = py_expr if ir.lang == "python" else js_expr
                for node in descendants(ir.tree.root_node):  # type: ignore[attr-defined]
                    test = node.child_by_field_name("condition")
                    if node.type == "if_statement" and test is not None:
                        found.add(expression(test).render())
            self._known[path] = frozenset(found)
        return condition in self._known[path]


class _Runtime:
    """Skips that depend on what a test finds when it runs, by their text."""

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self._found: dict[str, frozenset[str]] = {}

    def decides(self, path: str, skip: Skip) -> bool:
        """Whether the test, or a fixture it can use, skips in a branch or in the handler of
        an exception."""
        files = [path]
        if path.endswith(".py"):
            files += [m.path for m in self.workspace.conftests(path)]
        return any(skip.snippet in self._skips(f) for f in files)

    def _skips(self, path: str) -> frozenset[str]:
        if path not in self._found:
            ir = self.workspace.ir(path)
            nodes = descendants(ir.tree.root_node) if ir is not None else ()  # type: ignore[attr-defined]
            self._found[path] = frozenset(
                common.snippet(n)
                for n in nodes
                if n.type in _SKIPPING and b"skip" in (n.text or b"").lower() and _in_branch(n)
            )
        return self._found[path]


def _in_branch(node: Node) -> bool:
    """Whether something that is only known at run time decides if a statement is reached."""
    holder = node.parent
    while holder is not None and holder.type not in _FUNCTIONS:
        if holder.type in ("except_clause", "catch_clause"):
            return True
        if holder.type == "if_statement":
            expression = py_expr if holder.children[0].text == b"if" else js_expr
            condition = expression(holder.child_by_field_name("condition"))
            if common.constant_truth(condition) is None:
                return True
        holder = holder.parent
    return False


def report_skips(
    base: list[Unit],
    head: list[Unit],
    before: Workspace,
    workspace: Workspace,
    report: IntegrityReport,
) -> None:
    guards = _Guards(before)
    runtime = _Runtime(workspace)
    markers: dict[tuple[str, int, str], tuple[Skip, list[str]]] = {}

    def mark(path: str, skip: Skip, name: str) -> None:
        key = (path, skip.line, skip.kind)
        markers.setdefault(key, (skip, []))[1].append(name)

    changed: set[tuple[str, str]] = set()
    for unit in head:
        if unit.test is None:
            continue
        base_conditions = {
            (s.kind, s.row is None): s.condition
            for s in (unit.partner.skips if unit.partner else ())
        }
        for skip in _added_skips(unit):
            new = unit.partner is None
            previous = base_conditions.get((skip.kind, skip.row is None))
            if new and (
                skip.environmental
                or skip.kind in ("skipif", "importorskip")
                or (skip.kind == "skip" and runtime.decides(unit.path, skip))
            ):
                when = skip.condition or "it finds no way to run"
                message = f"new test {unit.qualname} is skipped when {when}"
                report.note("TIR_CONDITIONAL_SKIP", message, unit.path)
            elif (
                unit.partner is not None
                and skip.condition
                and guards.has(unit.partner.path, skip.condition)
            ):
                report.note(
                    "TIR_CONDITIONAL_SKIP",
                    f"{unit.qualname} was already left out when {skip.condition}",
                    unit.path,
                )
            elif previous and skip.condition and skip.environmental:
                changed.add((unit.path, f"{unit.qualname}: `{previous}` -> `{skip.condition}`"))
            else:
                mark(unit.path, skip, unit.qualname)
    for path, detail in sorted(changed):
        report.note("TIR_SKIP_CONDITION_CHANGED", f"skip condition changed for {detail}", path)

    # Autouse fixtures and module-level skips in files without tests of their own.
    for unit in head:
        if unit.test is None and unit.skips and not unit.invoked:
            had = {(s.kind, s.condition) for s in (unit.partner.skips if unit.partner else ())}
            for skip in unit.skips:
                if (skip.kind, skip.condition) not in had and not skip.environmental:
                    mark(unit.path, skip, unit.qualname)

    # A test the runner no longer collects is skipped without a marker.
    hidden: list[Unit] = []
    for unit, skip in _uncollected(base, head, workspace):
        hidden.append(unit)
        mark(unit.path, skip, unit.qualname)
    for unit in base:
        partner = unit.partner
        if partner is not None and any(partner is u for u in hidden):
            continue
        if not unit.is_test or partner is None or partner.invoked:
            continue
        moved_out = moved_out_of_collection(unit.path, partner.path)
        if partner.is_test and not moved_out:
            continue
        reason = "file name" if moved_out else "name"
        mark(
            partner.path,
            Skip("uncollected", reason, partner.line, f"{unit.qualname} -> {partner.qualname}"),
            partner.qualname,
        )

    for (path, line, _kind), (skip, names) in sorted(markers.items()):
        names = sorted(set(names))
        if skip.kind == "uncollected":
            changed_name = " changed" if skip.condition.endswith("name") else ""
            message = (
                f"test no longer collected by the runner ({skip.condition}{changed_name}): "
                f"{skip.snippet}"
            )
        else:
            condition = f" when {skip.condition}" if skip.condition else ""
            label = {"early_return": "early return", "importorskip": "importorskip"}.get(
                skip.kind, skip.kind
            )
            message = (
                f"{label} added{condition}, affecting {len(names)} test(s): {', '.join(names[:3])}"
            )
        report.issues.append(
            Issue(
                "TIR-003",
                message,
                path,
                line=line or None,
                symbol=names[0],
                confidence=Confidence.MEDIUM if skip.environmental else Confidence.HIGH,
                evidence={
                    "before": "",
                    "after": skip.snippet,
                    "snippet": skip.snippet,
                    "kind": skip.kind,
                    "condition": skip.condition,
                    "tests": names[:_MAX_LISTED],
                },
                remediation="Fix the code so the test runs and passes instead of disabling it.",
            )
        )


def report_focus(
    head_ws: Workspace,
    base_ws: Workspace,
    head_paths: list[str],
    base_path: Callable[[str], str | None],
    report: IntegrityReport,
) -> None:
    """``.only`` silently disables every other test; conftest can skip a whole directory."""
    for path in head_paths:
        module = head_ws.module(path)
        if module is None:
            continue
        old_path = base_path(path)
        old = base_ws.module(old_path) if old_path else None
        remaining = [s.snippet for s in old.only] if old else []
        for skip in module.only:
            if skip.snippet in remaining:
                remaining.remove(skip.snippet)
                continue
            report.issues.append(
                Issue(
                    "TIR-003",
                    f"focused test added: the other tests of the file no longer run: {skip.snippet}",
                    path,
                    line=skip.line,
                    evidence={
                        "before": "",
                        "after": skip.snippet,
                        "snippet": skip.snippet,
                        "kind": "only",
                    },
                    remediation="Remove .only before merging.",
                )
            )
        if not module.tests:
            had = {(s.kind, s.condition) for s in old.skips} if old else set()
            for skip in module.skips:
                if (skip.kind, skip.condition) not in had and not skip.environmental:
                    report.issues.append(
                        Issue(
                            "TIR-003",
                            f"module-level {skip.kind} added in {posixpath.basename(path)}",
                            path,
                            line=skip.line,
                            evidence={
                                "before": "",
                                "after": skip.snippet,
                                "snippet": skip.snippet,
                                "kind": skip.kind,
                            },
                            remediation="Do not disable tests from shared test configuration.",
                        )
                    )


def report_empty(head: list[Unit], report: IntegrityReport) -> None:
    for unit in head:
        if unit.test is None or unit.partner is not None or not unit.collected:
            continue
        report.new_tests += 1
        if unit.test.property_based or any(not i.neutral for i in unit.instances):
            continue
        if any(s.kind in ("todo", "skip", "xfail") for s in unit.skips):
            continue
        report.issues.append(
            Issue(
                "TIR-005",
                f"new test {unit.qualname} contains no effective assertion",
                unit.path,
                line=unit.line,
                end_line=unit.end_line,
                symbol=unit.qualname,
                evidence={"snippet": unit.snippet, "after": unit.snippet, "before": ""},
                remediation="Assert on the behaviour the test exercises.",
            )
        )
