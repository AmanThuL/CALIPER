"""The tests, helpers and fixtures of both sides of a change, expanded for comparison.

Whatever is identical on both sides, helpers included, matches itself assertion for
assertion. It is left out: most of a large test file is like that.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace

from caliper.ingest.context import AnalysisContext
from caliper.integrity.budget import Budget
from caliper.integrity.expand import (
    Expander,
    Instance,
    Workspace,
    function_references,
    step_references,
)
from caliper.integrity.expr import Expr
from caliper.integrity.model import (
    Function,
    Imported,
    IntegrityReport,
    Skip,
    Step,
    TestCase,
    TestModule,
)

_COLLECTED_PY = re.compile(r"(^|/)(test_[^/]*|[^/]*_test|tests?)\.py$")
_COLLECTED_JS = re.compile(r"\.(test|spec|cy)\.[cm]?[tj]sx?$|(^|/)(__tests__|tests?|e2e)/")
_NAMED_JS = re.compile(r"\.(test|spec|cy)\.[cm]?[tj]sx?$")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_MAX_ALIKE = 12
_POSITION = frozenset({"line", "end_line", "path"})


@dataclass
class Unit:
    """A test, or a helper or fixture holding assertions that no test expands."""

    side: str
    path: str
    head_path: str
    module: TestModule
    name: str
    qualname: str
    owner: str
    line: int
    end_line: int
    snippet: str
    body: str
    test: TestCase | None
    collected: bool
    instances: list[Instance] = field(default_factory=list)
    used: set[int] = field(default_factory=set)
    kept: set[int] = field(default_factory=set)  # those of ``used`` that are identical at base
    skips: tuple[Skip, ...] = ()
    refs: frozenset[str] = frozenset()
    invoked: bool = False
    truncated: bool = False  # the expansion left cases out
    partner: Unit | None = None

    @property
    def is_test(self) -> bool:
        return self.test is not None and self.collected

    def free(self) -> list[int]:
        return [i for i in range(len(self.instances)) if i not in self.used]

    def words(self) -> frozenset[str]:
        return frozenset(self.body.split())


def collected_path(path: str) -> bool:
    """Whether a runner picks the file up by its name with default settings."""
    if path.endswith((".py", ".pyi")):
        return bool(_COLLECTED_PY.search(path))
    return bool(_COLLECTED_JS.search(path))


def moved_out_of_collection(old: str, new: str) -> bool:
    if collected_path(old) and not collected_path(new):
        return True
    return bool(_NAMED_JS.search(old)) and not _NAMED_JS.search(new) and old != new


# -- identical tests ------------------------------------------------------------


class _Shapes:
    """Parsed values without their position in the file. Shared parts are done once."""

    def __init__(self) -> None:
        self._done: dict[int, tuple[object, object]] = {}

    def of(self, value: object) -> object:
        if isinstance(value, str | int | float | Expr) or value is None:
            return value
        known = self._done.get(id(value))
        if known is not None:
            return known[1]
        if isinstance(value, tuple | list):
            shape: object = tuple(self.of(v) for v in value)
        elif isinstance(value, dict):
            shape = tuple((k, self.of(v)) for k, v in value.items())
        elif is_dataclass(value) and not isinstance(value, type):
            shape = tuple(
                self.of(getattr(value, f.name)) for f in fields(value) if f.name not in _POSITION
            )
        else:
            shape = value
        self._done[id(value)] = (value, shape)  # keeps ``value`` alive, so ids stay unique
        return shape


class Sameness:
    """Whether a test means the same at base and head, through everything it calls."""

    def __init__(self, ctx: AnalysisContext, base: Workspace, head: Workspace) -> None:
        self.ctx, self.base, self.head = ctx, base, head
        self.shapes = _Shapes()
        self._names: dict[tuple[str, str, str, str], bool] = {}
        self._conftest = any(
            p.endswith("conftest.py") or (c.old_path or "").endswith("conftest.py")
            for p, c in ctx.changes.items()
        )

    def test(
        self, before: TestModule, old: TestCase, after: TestModule, new: TestCase
    ) -> frozenset[str] | None:
        """The names that mean something else now, None if the test itself differs."""
        if self.shapes.of(old) != self.shapes.of(new):
            return None
        names = {*step_references(new), *new.params, *new.fixtures}
        return frozenset(n for n in names if not self.name(before, after, new.owner, n))

    def function(
        self, before: TestModule, old: Function, after: TestModule, new: Function, owner: str = ""
    ) -> bool:
        if self.shapes.of(old) != self.shapes.of(new):
            return False
        names = {*function_references(new), *new.params}
        return all(self.name(before, after, owner, n) for n in names)

    def name(self, before: TestModule, after: TestModule, owner: str, name: str) -> bool:
        key = (before.path, after.path, owner, name)
        if key not in self._names:
            self._names[key] = True  # a cycle adds nothing of its own
            self._names[key] = self._name(before, after, owner, name)
        return self._names[key]

    def _name(self, before: TestModule, after: TestModule, owner: str, name: str) -> bool:
        old_value, new_value = before.constants.get(name), after.constants.get(name)
        if old_value != new_value:
            return False
        if new_value is not None and not all(
            self.name(before, after, owner, n) for n in new_value.roots()
        ):
            return False
        for table in ("functions", "fixtures"):
            for label in (f"{owner}.{name}", name):
                old = getattr(before, table).get(label)
                new = getattr(after, table).get(label)
                if (old is None) != (new is None):
                    return False
                if old is not None and not self.function(before, old, after, new, owner):
                    return False
        old_import, new_import = before.imports.get(name), after.imports.get(name)
        if old_import != new_import:
            return False
        if new_import is not None:
            return self._imported(before, after, new_import)
        return not self._conftest or self._shared(before, after, name)

    def _shared(self, before: TestModule, after: TestModule, name: str) -> bool:
        """A fixture or helper that comes from a conftest."""
        old, new = self.base.fixture(before, name), self.head.fixture(after, name)
        if old is None and new is None:
            old = self.base.conftest_function(before, name)
            new = self.head.conftest_function(after, name)
        if old is None or new is None:
            return old is new
        return self.function(old[0], old[1], new[0], new[1])

    def _imported(self, before: TestModule, after: TestModule, imported: Imported) -> bool:
        old_path, old_symbol = self.base.target(before.path, imported)
        new_path, new_symbol = self.head.target(after.path, imported)
        if old_path is None or new_path is None:
            return old_path == new_path
        old_module = self.base.helper_module(old_path, old_symbol)
        new_module = self.head.helper_module(new_path, new_symbol)
        if old_module is None or new_module is None:
            return old_module is new_module
        if old_path == new_path and self.base.read(old_path) == self.head.read(new_path):
            return True  # what it imports in turn is one more file away: see DESIGN 7
        if not old_symbol:
            return self.shapes.of(old_module) == self.shapes.of(new_module)
        return self.name(old_module, new_module, "", old_symbol)


# -- expansion ----------------------------------------------------------------


@dataclass
class Side:
    """The changed units of one side; ``unchanged`` are the tests left out."""

    workspace: Workspace
    units: list[Unit] = field(default_factory=list)
    modules: list[TestModule] = field(default_factory=list)
    unchanged: dict[str, frozenset[str]] = field(default_factory=dict)  # path -> qualnames
    # Tests of which enough others show the same difference.
    alike: dict[str, frozenset[str]] = field(default_factory=dict)


def _load(side: Side, paths: Iterable[str], report: IntegrityReport, *, head: bool) -> None:
    for path in paths:
        module = side.workspace.module(path)
        if module is None:
            report.unanalysed.append(path)
            continue
        if module.syntax_error and head:
            report.note("TIR_PARSE_ERRORS", "syntax errors: tests may be incomplete", path)
        side.modules.append(module)


def _functions(module: TestModule) -> Iterator[tuple[str, Function]]:
    seen: set[int] = set()
    for key, function in (*module.functions.items(), *module.fixtures.items()):
        if id(function) not in seen:
            seen.add(id(function))
            yield key, function


def _expand(
    side: Side,
    label: str,
    head_path: Callable[[str], str],
    same_functions: Mapping[str, frozenset[str]],
    custom: tuple[re.Pattern[str], ...],
    budget: Budget,
) -> None:
    invoked: set[tuple[str, str]] = set()
    idle: dict[str, Counter[str]] = {}
    for module in side.modules:
        expander = Expander(side.workspace, module, custom, budget)
        left_out = side.unchanged.get(module.path, frozenset()) | side.alike.get(
            module.path, frozenset()
        )
        for test in module.tests:
            if test.qualname in left_out:
                continue
            instances = expander.test(test)
            side.units.append(
                Unit(
                    label, module.path, head_path(module.path), module, test.name, test.qualname,
                    test.owner, test.line, test.end_line, test.snippet, test.body, test,
                    test.collected, instances, skips=(*test.skips, *expander.skips),
                    refs=frozenset(expander.refs) | step_references(test),
                    truncated=expander.truncated,
                )
            )  # fmt: skip
        invoked |= expander.invoked
    for module in side.modules:
        expander = Expander(side.workspace, module, custom, budget)
        same = same_functions.get(module.path, frozenset())
        for key, function in _functions(module):
            if key in same:
                continue
            instances = expander.function(function)
            if instances and (module.path, function.name) not in invoked and module.tests:
                if module.path not in idle:
                    source = side.workspace.read(module.path) or b""
                    idle[module.path] = Counter(
                        _IDENTIFIER.findall(source.decode("utf-8", "replace"))
                    )
                if idle[module.path][function.name] == 1 and not function.decorators:
                    never = "in a function that is never called"
                    instances = [
                        replace(i, check=replace(i.check, neutral=never)) for i in instances
                    ]
            side.units.append(
                Unit(
                    label, module.path, head_path(module.path), module, function.name, key, "",
                    function.line, function.end_line, key, function.body, None, False, instances,
                    skips=function.skips, refs=frozenset(expander.refs),
                    invoked=(module.path, function.name) in invoked,
                    truncated=expander.truncated,
                )
            )  # fmt: skip
    side.units.sort(key=lambda u: (u.path, u.line, u.qualname))


def build(
    ctx: AnalysisContext,
    base_ws: Workspace,
    head_ws: Workspace,
    base_paths: list[str],
    head_paths: list[str],
    renames: Mapping[str, str],
    custom: tuple[re.Pattern[str], ...],
    report: IntegrityReport,
    budget: Budget,
) -> tuple[Side, Side]:
    """(base, head) sides of the changed test files, expanded where they differ."""
    base, head = Side(base_ws), Side(head_ws)
    _load(head, head_paths, report, head=True)
    _load(base, base_paths, report, head=False)
    sameness = Sameness(ctx, base_ws, head_ws)
    same_before: dict[str, frozenset[str]] = {}
    same_after: dict[str, frozenset[str]] = {}
    loaded = {m.path: m for m in head.modules}
    for before in base.modules:
        new_path = renames.get(before.path, before.path)
        after = loaded.get(new_path)
        if after is None or before.syntax_error or after.syntax_error:
            continue
        if moved_out_of_collection(before.path, new_path) or before.skips != after.skips:
            continue
        budget.spend(len(before.tests) + len(after.tests))
        counts = Counter(t.qualname for t in (*before.tests, *after.tests))
        old = {t.qualname: t for t in before.tests}
        unchanged: set[str] = set()
        alike: dict[frozenset[str], list[str]] = defaultdict(list)
        for test in after.tests:
            if counts[test.qualname] != 2 or test.qualname not in old:
                continue
            differing = sameness.test(before, old[test.qualname], after, test)
            if differing is None:
                continue
            if not differing:
                unchanged.add(test.qualname)
            elif all(before.constants.get(n) == after.constants.get(n) for n in differing):
                alike[differing].append(test.qualname)
        base.unchanged[before.path] = head.unchanged[new_path] = frozenset(unchanged)
        # Each caller of a changed helper shows the same change of its assertions.
        base.alike[before.path] = head.alike[new_path] = frozenset(
            name for names in alike.values() for name in names[_MAX_ALIKE:]
        )
        functions = dict(_functions(before))
        same_before[before.path] = same_after[new_path] = frozenset(
            key
            for key, function in _functions(after)
            if key in functions and sameness.function(before, functions[key], after, function)
        )
    _expand(head, "head", lambda p: p, same_after, custom, budget)
    _expand(base, "base", lambda p: renames.get(p, p), same_before, custom, budget)
    return base, head


def step_lists(module: TestModule) -> Iterator[tuple[Step, ...]]:
    for test in module.tests:
        yield test.setup
        yield test.steps
    for _key, function in _functions(module):
        yield function.steps
