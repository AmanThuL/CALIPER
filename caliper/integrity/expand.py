"""Expand a test into the concrete assertions it executes.

Helpers, fixtures and setup hooks are followed, parametrisation tables and loops over
literals are unrolled, and local variables are replaced by their values, so that a
refactoring that keeps the assertions yields the same instances.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace

from caliper.graph.ir import ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.integrity import python_tests, script_tests
from caliper.integrity.expr import Expr, dotted
from caliper.integrity.model import (
    Bind,
    Check,
    Function,
    Imported,
    Invoke,
    Loop,
    Step,
    TestCase,
    TestModule,
    Verify,
    iter_steps,
    make_check,
)

_MAX_DEPTH = 4
_MAX_LOOP = 60
# Per test, and per assertion of one case so that a big loop cannot crowd out what follows it.
_MAX_INSTANCES = 2000
_MAX_PER_ASSERTION = 60

_SUPPORT_PATH = re.compile(
    r"(^|/)(testing|testutils?|test_utils?|_testing|test_helpers?|helpers|fixtures|support|"
    r"test-utils|__mocks__)(/|\.py$|\.[cm]?[tj]sx?$)"
)
_ASSERT_NAME = re.compile(r"assert", re.IGNORECASE)
_CHECK_NAME = re.compile(r"^_*(check|verify|expect|ensure|should)(_|[A-Z]|$)")
_OWN_RECEIVERS = ("", "self", "cls", "this")
_APPROX_HELPERS = frozenset(
    {"assert_allclose", "assert_almost_equal", "assert_array_almost_equal", "assert_approx_equal"}
)
_EQUAL_HELPERS = frozenset(
    {"assert_equal", "assert_array_equal", "assert_frame_equal", "assert_series_equal",
     "assert_index_equal"}
)  # fmt: skip
_SCRIPT_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")


def is_support_path(ctx: AnalysisContext, path: str) -> bool:
    """A test file or a test-helper module."""
    return ctx.is_test(path) or bool(_SUPPORT_PATH.search(path))


class Workspace:
    """One side (base or head) of the change: parsed test modules and import resolution."""

    def __init__(self, ctx: AnalysisContext, *, head: bool) -> None:
        self.ctx = ctx
        self.head = head
        snapshot = ctx.head if head else ctx.base
        self.snapshot = snapshot
        self.files = frozenset(snapshot.files()) if snapshot is not None else frozenset()
        self._modules: dict[str, TestModule | None] = {}
        self._index: dict[str, list[str]] | None = None

    def ir(self, path: str) -> ModuleIR | None:
        return self.ctx.head_module(path) if self.head else self.ctx.base_module(path)

    def module(self, path: str) -> TestModule | None:
        if path not in self._modules:
            ir = self.ir(path) if path in self.files else None
            if ir is None:
                self._modules[path] = None
            else:
                extractor = python_tests if ir.lang == "python" else script_tests
                self._modules[path] = extractor.extract(ir)
        return self._modules[path]

    def _python_index(self) -> dict[str, list[str]]:
        if self._index is None:
            index: dict[str, list[str]] = {}
            for path in sorted(self.files):
                if not path.endswith((".py", ".pyi")):
                    continue
                parts = path.rsplit(".", 1)[0].split("/")
                if parts[-1] == "__init__":
                    parts.pop()
                for start in range(len(parts)):
                    index.setdefault(".".join(parts[start:]), []).append(path)
            self._index = index
        return self._index

    def _nearest(self, candidates: list[str], importer: str) -> str:
        def key(path: str) -> tuple[int, bool, int, str]:
            shared = len(posixpath.commonprefix([path, importer]).split("/")) - 1
            return -shared, path.endswith(".pyi"), len(path), path

        return min(candidates, key=key)

    def module_path(self, importer: str, module: str, level: int) -> str | None:
        """The repository file an import statement's module names, None if external."""
        if importer.endswith(_SCRIPT_SUFFIXES):
            return self._script_path(importer, module)
        if level:
            directory = posixpath.dirname(importer)
            for _ in range(level - 1):
                directory = posixpath.dirname(directory)
            stem = posixpath.join(directory, *module.split(".")) if module else directory
            for candidate in (f"{stem}.py", posixpath.join(stem, "__init__.py")):
                if candidate in self.files:
                    return candidate
            return None
        candidates = self._python_index().get(module)
        return self._nearest(candidates, importer) if candidates else None

    def _script_path(self, importer: str, specifier: str) -> str | None:
        if specifier.startswith("."):
            stem = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
        elif specifier.startswith(("@/", "~/")):
            stem = specifier[2:]
        else:
            return None
        base, suffix = posixpath.splitext(stem)
        names = [stem]
        if suffix in (".js", ".jsx", ".mjs", ".cjs"):
            names += [base + ".ts", base + ".tsx"]
        names += [stem + s for s in _SCRIPT_SUFFIXES]
        names += [f"{stem}/index{s}" for s in _SCRIPT_SUFFIXES]
        for name in names:
            if name in self.files:
                return name
        if specifier.startswith(("@/", "~/")):
            found = sorted(f for f in self.files if f.endswith(tuple("/" + n for n in names)))
            return found[0] if found else None
        return None

    def target(self, importer: str, imported: Imported) -> tuple[str | None, str]:
        """(repository file, symbol) an imported name stands for."""
        if imported.name and not importer.endswith(_SCRIPT_SUFFIXES):
            joined = f"{imported.module}.{imported.name}" if imported.module else imported.name
            submodule = self.module_path(importer, joined, imported.level)
            if submodule is not None:
                return submodule, ""
        return self.module_path(importer, imported.module, imported.level), imported.name

    def conftests(self, path: str) -> Iterator[TestModule]:
        directory = posixpath.dirname(path)
        while True:
            candidate = posixpath.join(directory, "conftest.py")
            if candidate != path and (module := self.module(candidate)) is not None:
                yield module
            if not directory:
                return
            directory = posixpath.dirname(directory)

    def fixture(self, module: TestModule, name: str) -> tuple[TestModule, Function] | None:
        if name in module.fixtures:
            return module, module.fixtures[name]
        for conftest in self.conftests(module.path):
            if name in conftest.fixtures:
                return conftest, conftest.fixtures[name]
        imported = module.imports.get(name)
        if imported is not None:
            path, symbol = self.target(module.path, imported)
            other = self.module(path) if path else None
            if other is not None and symbol in other.fixtures:
                return other, other.fixtures[symbol]
        return None

    def helper(
        self, module: TestModule, owner: str, call: Expr
    ) -> tuple[TestModule, Function] | None:
        """The function a call in a test refers to, if it is test or helper code."""
        path = call.callee()
        receiver, _, name = path.rpartition(".")
        if not name or name == "()":
            return None
        if receiver in _OWN_RECEIVERS:
            for key in (f"{owner}.{name}", name):
                if key in module.functions:
                    return module, module.functions[key]
        imported = module.imports.get(receiver or name)
        if imported is None and receiver:
            return None
        if imported is None:
            for conftest in self.conftests(module.path):
                if name in conftest.functions:
                    return conftest, conftest.functions[name]
            return None
        target, symbol = self.target(module.path, imported)
        if target is None:
            return None
        if receiver:
            if symbol:  # receiver is an imported object, not a module
                return None
            symbol = name
        other = self.module(target)
        if other is None or symbol not in other.functions:
            return None
        if not is_support_path(self.ctx, target) and not _ASSERT_NAME.search(symbol):
            return None  # production code called by a test is what is being tested
        return other, other.functions[symbol]


@dataclass(frozen=True)
class Instance:
    check: Check  # variables replaced by their values
    raw: tuple[str, ...]  # signature with only parameters substituted
    signature: tuple[str, ...]
    refs: frozenset[str]
    origin: tuple[str, int]  # file and line of the assertion statement
    row: int = 0

    @property
    def neutral(self) -> str:
        return self.check.neutral

    @property
    def conditional(self) -> str:
        return self.check.conditional


class Expander:
    def __init__(
        self, workspace: Workspace, module: TestModule, custom: tuple[re.Pattern[str], ...]
    ) -> None:
        self.workspace = workspace
        self.module = module
        self.custom = custom
        self.instances: list[Instance] = []
        self.refs: set[str] = set()
        self.invoked: set[tuple[str, str]] = set()  # (path, function) reached from tests
        self.skips: list = []
        self._row = 0
        self._fanout = 1  # product of the loops currently unrolled
        self.truncated = False  # some cases were left out: their absence proves nothing
        self._emitted: Counter[tuple[str, int, int]] = Counter()

    def test(self, test: TestCase) -> list[Instance]:
        rows = test.rows if test.rows is not None else ({},)
        self.instances, self.refs, self.skips = [], set(), []
        self.truncated, self._emitted = False, Counter()
        for index, row in enumerate(rows):
            self._row = index
            env: dict[str, Expr] = {
                k: v for k, v in self.module.constants.items() if v.is_literal() and v.kind != "str"
            }
            raw: dict[str, Expr] = {}
            for key, value in row.items():
                env[key] = raw[key] = value
                if value.kind == "dict":
                    for item in value.args:
                        if item.kind == "pair" and item.args[0].kind == "str":
                            field = item.args[0].value
                            env[f"{key}.{field}"] = raw[f"{key}.{field}"] = item.args[1]
                            env[f"{key}[{field!r}]"] = raw[f"{key}[{field!r}]"] = item.args[1]
            self._walk(test.setup, env, raw, test.owner, self.module, 0, "", "")
            for name in (*test.fixtures, *test.params):
                if name not in row:
                    self._fixture(name, env, self.module, test.owner, set())
            self._walk(test.steps, env, raw, test.owner, self.module, 0, "", "")
        return self.instances

    def function(self, function: Function) -> list[Instance]:
        """The assertions a helper or fixture holds, with its parameters left symbolic."""
        self.instances, self.refs, self.skips, self._row = [], set(), [], 0
        self.truncated, self._emitted = False, Counter()
        self._walk(function.steps, {}, {}, "", self.module, 0, "", "")
        return self.instances

    def _fixture(
        self, name: str, env: dict[str, Expr], module: TestModule, owner: str, seen: set[str]
    ) -> None:
        found = self.workspace.fixture(module, name)
        if found is None or name in seen or len(seen) > 8:
            return
        seen.add(name)
        home, fixture = found
        self.invoked.add((home.path, fixture.name))
        self.skips.extend(fixture.skips)
        inner: dict[str, Expr] = {}
        for parameter in fixture.params:
            if parameter not in ("self", "cls", "request"):
                self._fixture(parameter, inner, home, owner, seen)
        returned = self._walk(fixture.steps, inner, {}, owner, home, 1, "", "")
        if returned is not None and returned.render() != name:
            env[name] = returned

    def _emit(
        self,
        check: Check,
        env: dict[str, Expr],
        raw: dict[str, Expr],
        path: str,
        neutral: str,
        conditional: str,
    ) -> None:
        origin = (path, check.line)
        self._emitted[(*origin, self._row)] += 1
        full = len(self.instances) >= _MAX_INSTANCES
        if full or self._emitted[(*origin, self._row)] > _MAX_PER_ASSERTION:
            self.truncated = True
            return
        plain = check.with_exprs(
            check.subject.substitute(raw),
            None if check.expected is None else check.expected.substitute(raw),
        )
        resolved = check.with_exprs(
            check.subject.substitute(env),
            None if check.expected is None else check.expected.substitute(env),
        )
        resolved = replace(
            resolved,
            neutral=check.neutral or neutral,
            conditional=check.conditional or conditional,
        )
        refs = set(resolved.subject.names()) | set(plain.subject.names())
        if resolved.expected is not None:
            refs |= resolved.expected.names()
        self.refs |= refs
        self.instances.append(
            Instance(
                resolved,
                plain.signature(),
                resolved.signature(),
                frozenset(refs),
                origin,
                self._row,
            )
        )

    def _walk(
        self,
        steps: tuple[Step, ...],
        env: dict[str, Expr],
        raw: dict[str, Expr],
        owner: str,
        module: TestModule,
        depth: int,
        neutral: str,
        conditional: str,
    ) -> Expr | None:
        returned: Expr | None = None
        for step in steps:
            if isinstance(step, Verify):
                self._emit(step.check, env, raw, module.path, neutral, conditional)
            elif isinstance(step, Bind):
                for name in step.names:
                    if step.value is None:
                        env.pop(name, None)
                        continue
                    value = step.value.substitute(env)
                    self.refs |= value.names()
                    if value.render() != name:
                        env[name] = value
            elif isinstance(step, Invoke):
                self._invoke(
                    step, env, raw, owner, module, depth,
                    neutral or step.neutral, conditional or step.conditional,
                )  # fmt: skip
            elif isinstance(step, Loop):
                self._loop(step, env, raw, owner, module, depth, neutral, conditional)
            else:
                returned = step.value.substitute(env)
                self.refs |= returned.names()
        return returned

    def _loop(
        self,
        loop: Loop,
        env: dict[str, Expr],
        raw: dict[str, Expr],
        owner: str,
        module: TestModule,
        depth: int,
        neutral: str,
        conditional: str,
    ) -> None:
        table = loop.table.substitute(env)
        if table.kind == "name" and table.value in module.constants:
            table = module.constants[table.value]
        if table.kind in ("list", "tuple") and table.args:
            # A prefix of an oversized table, never a different (symbolic) form of the loop.
            kept = max(1, _MAX_LOOP // self._fanout)
            self.truncated |= kept < len(table.args)
            outer, self._fanout = self._fanout, self._fanout * min(kept, len(table.args))
            for element in table.args[:kept]:
                bound = (
                    dict(zip(loop.targets, element.args, strict=False))
                    if len(loop.targets) > 1
                    else dict.fromkeys(loop.targets, element)
                )
                for key, value in list(bound.items()):
                    if value.kind == "dict":
                        for item in value.args:
                            if item.kind == "pair" and item.args[0].kind == "str":
                                field = item.args[0].value
                                bound[f"{key}.{field}"] = bound[f"{key}[{field!r}]"] = item.args[1]
                inner_env, inner_raw = {**env, **bound}, {**raw, **bound}
                self._walk(
                    loop.body, inner_env, inner_raw, owner, module, depth, neutral, conditional
                )
            self._fanout = outer
            return
        for target in loop.targets:
            env.pop(target, None)
        self.refs |= table.names()
        self._walk(loop.body, env, raw, owner, module, depth, neutral, conditional)

    def _invoke(
        self,
        step: Invoke,
        env: dict[str, Expr],
        raw: dict[str, Expr],
        owner: str,
        module: TestModule,
        depth: int,
        neutral: str,
        conditional: str,
    ) -> None:
        call = step.call
        self.refs |= call.substitute(env).names()
        path = call.callee()
        receiver, _, name = path.rpartition(".")
        custom = any(p.search(path) for p in self.custom)
        found = self.workspace.helper(module, owner, call) if depth < _MAX_DEPTH else None
        if found is not None:
            home, function = found
            self.invoked.add((home.path, function.name))
            before = len(self.instances)
            parameters = [p for p in function.params if p not in ("self", "cls")]
            bound: dict[str, Expr] = {}
            raw_bound: dict[str, Expr] = {}
            positional = 0
            for argument in call.args[1:]:
                if argument.kind == "kw":
                    bound[argument.value] = argument.args[0].substitute(env)
                    raw_bound[argument.value] = argument.args[0].substitute(raw)
                elif positional < len(parameters):
                    bound[parameters[positional]] = argument.substitute(env)
                    raw_bound[parameters[positional]] = argument.substitute(raw)
                    positional += 1
            inner = {**{k: v for k, v in env.items() if k.startswith("self.")}, **bound}
            self._walk(
                function.steps, inner, raw_bound, owner, home, depth + 1, neutral, conditional
            )
            if len(self.instances) > before or not custom:
                return
        elif not custom:
            if _ASSERT_NAME.search(name):
                pass
            elif not (_CHECK_NAME.search(name) and receiver in _OWN_RECEIVERS):
                return
            elif (imported := module.imports.get(name)) is not None:
                target, _symbol = self.workspace.target(module.path, imported)
                if target is not None and not is_support_path(self.workspace.ctx, target):
                    return
        check = _opaque(call, step.line, step.snippet, name)
        self._emit(check, env, raw, module.path, neutral, conditional)


def _opaque(call: Expr, line: int, text: str, name: str) -> Check:
    """An assertion helper whose body is not in the repository."""
    args = [a for a in call.args[1:] if a.kind != "kw"]
    keywords = {a.value: a.args[0] for a in call.args[1:] if a.kind == "kw"}
    if len(args) >= 2 and name in _APPROX_HELPERS | _EQUAL_HELPERS:
        tolerances = [
            n for k in ("rtol", "atol") if k in keywords and (n := keywords[k].number()) is not None
        ]
        if name in _APPROX_HELPERS or tolerances:
            return make_check(
                "approx", args[0], args[1], line, text, tolerance=max(tolerances, default=None)
            )
        return make_check("eq", args[0], args[1], line, text)
    return make_check(
        "opaque", call, None, line, text, extra=dotted(call.args[0]).rsplit(".", 1)[-1]
    )


def step_references(test: TestCase) -> frozenset[str]:
    """Every identifier a test body mentions."""
    names: set[str] = set()
    for step in iter_steps((*test.setup, *test.steps)):
        if isinstance(step, Verify):
            names |= step.check.subject.names()
            if step.check.expected is not None:
                names |= step.check.expected.names()
        elif isinstance(step, Bind) and step.value is not None:
            names |= step.value.names()
        elif isinstance(step, Invoke):
            names |= step.call.names()
        elif isinstance(step, Loop):
            names |= step.table.names()
    return frozenset(names)
