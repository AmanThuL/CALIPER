"""Expand a test into the concrete assertions it executes.

Helpers, fixtures and setup hooks are followed, parametrisation tables and loops over
literals are unrolled, and local variables are replaced by their values, so that a
refactoring that keeps the assertions yields the same instances.
"""

from __future__ import annotations

import posixpath
import re
import sys
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from functools import cached_property

from caliper.graph.ir import ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.integrity import common, python_tests, script_tests
from caliper.integrity.budget import Budget
from caliper.integrity.expr import Env, Expr, dotted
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
from caliper.integrity.values import is_value

_MAX_DEPTH = 4
_MAX_LOOP = 60
# Per test, and per assertion of one case so that a big loop cannot crowd out what follows it.
_MAX_INSTANCES = 300
# Parsing and reading a file costs about as much as this many bytes per step of expansion.
_BYTES_PER_STEP = 8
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
_SYMMETRIC = frozenset({"eq", "strict_eq", "approx"})
_SCRIPT_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
# Text without which a file does not import a module called NAME. A word such as "config" is
# everywhere, and parsing a file costs far more than searching it.
_PYTHON_IMPORT = re.compile(
    rb"\b(?:from|import|__import__)(?:[^\n\\(]|\((?:[^)#]|#[^\n]*+)*+|\\\r?\n|\\)*+"
)
_SCRIPT_IMPORT = rb"[\"'`](?:[^\"'`\n]*/)?NAME(?:/index)?(?:\.[\w-]+)*/?[\"'`]"
_SCRIPT_DIRECTORY = rb"\b(?:from|import|require)[\s(]*[\"'`](?:\.\.?/)*\.\.?/?[\"'`]"


class Workspace:
    """One side (base or head) of the change: parsed test modules and import resolution."""

    def __init__(self, ctx: AnalysisContext, budget: Budget, *, head: bool) -> None:
        self.ctx = ctx
        self.budget = budget
        self.head = head
        snapshot = ctx.head if head else ctx.base
        self.snapshot = snapshot
        self.files = frozenset(snapshot.files()) if snapshot is not None else frozenset()
        self._modules: dict[str, TestModule | None] = {}
        self._index: dict[str, list[str]] | None = None
        self._support: dict[str, bool] = {}
        self._shipped: dict[str, bool] = {}
        self._parsed: set[str] = set()

    def read(self, path: str) -> bytes | None:
        return self.snapshot.read(path) if self.snapshot is not None else None

    # -- test support ------------------------------------------------------------

    def is_support(self, path: str) -> bool:
        """Test code, or a helper module that only tests use.

        A directory name such as ``helpers`` proves nothing: ``flask/helpers.py`` ships.
        Outside the test globs it counts only while no production module imports the file.
        """
        if self.ctx.is_test(path):
            return True
        if not _SUPPORT_PATH.search(path):
            return False
        if path not in self._support:
            self._support[path] = not self._production_imports(path)
        return self._support[path]

    def is_shipped(self, path: str) -> bool:
        """A module with a test-like name that holds no tests and that shipped code imports."""
        if posixpath.basename(path) == "conftest.py" or not self.ctx.is_test(path):
            return False
        if path not in self._shipped:
            module = self.module(path)
            self._shipped[path] = (
                module is not None
                and not module.tests
                and any(not self.is_support(p) for p in self.importers(path))
            )
        return self._shipped[path]

    def _production_imports(self, path: str) -> bool:
        """Whether shipped code reaches ``path``, directly or through other named helpers."""
        pending, seen = [path], {path}
        while pending:
            for importer in self.importers(pending.pop()):
                if not _SUPPORT_PATH.search(importer):
                    return True
                if importer not in seen:
                    seen.add(importer)
                    pending.append(importer)
        return False

    @cached_property
    def _sources(self) -> list[str]:
        ctx = self.ctx
        return [f for f in sorted(self.files) if not ctx.is_test(f) and ctx.is_supported(f)]

    def importers(self, path: str) -> Iterator[str]:
        """Source files outside the tests that import ``path``."""
        stem, directory = posixpath.basename(path).split(".")[0], posixpath.dirname(path)
        name = posixpath.basename(directory) if stem in ("__init__", "index") else stem
        word = re.escape(name.encode())
        mention = re.compile(rb"\b" + word + rb"\b")
        script = _SCRIPT_IMPORT.replace(b"NAME", word)
        specifier = re.compile(script + b"|" + _SCRIPT_DIRECTORY if stem == "index" else script)
        for candidate in self._sources:
            text = self.read(candidate) or b""
            if candidate == path or name.encode() not in text:
                continue
            if self.ctx.language(candidate) == "python":
                statements = _PYTHON_IMPORT.finditer(text)
                if not any(mention.search(m.group()) for m in statements):
                    continue
            elif not specifier.search(text):
                continue
            if self.reaches(candidate, path):
                yield candidate

    def reaches(self, importer: str, path: str) -> bool:
        """Whether an import statement of ``importer`` leads to ``path``."""
        ir = self.glance(importer)
        for item in ir.imports if ir is not None else ():
            if self.module_path(importer, item.module, item.level) == path:
                return True
            if importer.endswith((".py", ".pyi")):
                prefix = f"{item.module}." if item.module else ""
                if any(
                    self.module_path(importer, prefix + n, item.level) == path for n in item.names
                ):
                    return True
        return False

    def helper_module(self, path: str, symbol: str) -> TestModule | None:
        """The module of an imported symbol if tests expand its assertions, else None."""
        if self.is_support(path) or _ASSERT_NAME.search(symbol):
            return self.module(path)
        return None

    def _parsing_steps(self, path: str) -> int:
        size = len(self.read(path) or b"")
        return size // _BYTES_PER_STEP if size <= self.ctx.policy.limits.max_file_bytes else 0

    def ir(self, path: str) -> ModuleIR | None:
        if path not in self._parsed:
            self._parsed.add(path)
            self.budget.spend(self._parsing_steps(path))
        return self.ctx.head_module(path) if self.head else self.ctx.base_module(path)

    def glance(self, path: str) -> ModuleIR | None:
        """Like :meth:`ir`, for a file that a lookup merely passes through."""
        if path not in self._parsed:
            if not self.budget.spend_aside(self._parsing_steps(path)):
                return None
            self._parsed.add(path)
        return self.ir(path)

    def module(self, path: str) -> TestModule | None:
        if path not in self._modules:
            ir = self.ir(path) if path in self.files else None
            if ir is None:
                self._modules[path] = None
            else:
                extractor = python_tests if ir.lang == "python" else script_tests
                self._modules[path] = ir.fact("tests", extractor.extract)
        return self._modules[path]

    def imports(self, path: str) -> Mapping[str, Imported] | None:
        """The imports of :meth:`module`, None where that is None."""
        ir = self.ir(path) if path in self.files else None
        if ir is None:
            return None
        if path in self._modules or ir.lang != "python":
            module = self.module(path)
            return module.imports if module is not None else None
        return ir.fact("imports", python_tests.imports)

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

    def _is_standard(self, name: str) -> bool:
        """A module of the standard library, unless the repository puts its own in front."""
        return name in sys.stdlib_module_names and not any(
            f"{root}{name}{end}" in self.files
            for root in ("", "src/")
            for end in (".py", "/__init__.py")
        )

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
        if self._is_standard(module.partition(".")[0]):
            return None
        candidates = self._python_index().get(module)
        return self._nearest(candidates, importer) if candidates else None

    @cached_property
    def _by_basename(self) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for path in self.files:
            found.setdefault(posixpath.basename(path), []).append(path)
        return found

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
            found = (
                f
                for n in names
                for f in self._by_basename.get(posixpath.basename(n), ())
                if f.endswith("/" + n)
            )
            return min(found, default=None)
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

    def conftest_function(
        self, module: TestModule, name: str
    ) -> tuple[TestModule, Function] | None:
        for conftest in self.conftests(module.path):
            if name in conftest.functions:
                return conftest, conftest.functions[name]
        return None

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
            return self.conftest_function(module, name)
        target, symbol = self.target(module.path, imported)
        if target is None:
            return None
        if receiver:
            if symbol:  # receiver is an imported object, not a module
                return None
            symbol = name
        # Production code called by a test is what is being tested, not a helper.
        other = self.helper_module(target, symbol)
        if other is None or symbol not in other.functions:
            return None
        return other, other.functions[symbol]


@dataclass(frozen=True)
class Instance:
    check: Check  # variables replaced by their values
    written: Check  # as it stands in the source
    parameters: Env
    refs: frozenset[str]
    origin: tuple[str, int]  # file and line of the assertion statement
    row: int = 0

    # Most assertions match by the first of these, so neither is computed ahead of time.
    @cached_property
    def signature(self) -> tuple[str, ...]:
        return self.check.signature()

    @cached_property
    def raw(self) -> tuple[str, ...]:
        """The signature with only the parameters replaced by their values."""
        return self.written.substitute(self.parameters).signature()

    @property
    def neutral(self) -> str:
        return self.check.neutral

    @property
    def conditional(self) -> str:
        return self.check.conditional


class Expander:
    def __init__(
        self,
        workspace: Workspace,
        module: TestModule,
        custom: tuple[re.Pattern[str], ...],
        budget: Budget,
        most: int = _MAX_INSTANCES,
    ) -> None:
        self.budget = budget
        self.most = most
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
        self._silent: dict[tuple[str, str, str], frozenset[str] | None] = {}

    def test(self, test: TestCase) -> list[Instance]:
        rows = test.rows if test.rows is not None else ({},)
        self.instances, self.refs, self.skips = [], set(), []
        self.truncated, self._emitted = False, Counter()
        for index, row in enumerate(rows):
            self._row = index
            constants = {
                k: v for k, v in self.module.constants.items() if v.is_literal() and v.kind != "str"
            }
            cells = _with_fields(row)
            env, raw = Env({**constants, **cells}), Env(cells)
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
        self._walk(function.steps, Env(), Env(), "", self.module, 0, "", "")
        return self.instances

    def _fixture(self, name: str, env: Env, module: TestModule, owner: str, seen: set[str]) -> None:
        found = self.workspace.fixture(module, name)
        if found is None or name in seen or len(seen) > 8:
            return
        seen.add(name)
        home, fixture = found
        self.invoked.add((home.path, fixture.name))
        self.skips.extend(fixture.skips)
        inner = Env()
        for parameter in fixture.params:
            if parameter not in ("self", "cls", "request"):
                self._fixture(parameter, inner, home, owner, seen)
        returned = self._walk(fixture.steps, inner, Env(), owner, home, 1, "", "")
        if returned is not None and returned.render() != name:
            env.bind(name, returned)

    def _asserts_nothing(
        self, module: TestModule, owner: str, function: Function
    ) -> frozenset[str] | None:
        """The names a helper mentions if nothing it runs can be an assertion, else None."""
        key = (module.path, owner, function.name)
        if key in self._silent:
            return self._silent[key]
        self._silent[key] = None
        names = set(function_references(function))
        for step in iter_steps(function.steps):
            if isinstance(step, Verify):
                return None
            if not isinstance(step, Invoke):
                continue
            path = step.call.callee()
            name = path.rsplit(".", 1)[-1]
            if (
                _ASSERT_NAME.search(name)
                or _CHECK_NAME.search(name)
                or any(p.search(path) for p in self.custom)
            ):
                return None
            found = self.workspace.helper(module, owner, step.call)
            if found is not None and found[1] is not function:
                inner = self._asserts_nothing(found[0], owner, found[1])
                if inner is None:
                    return None
                names |= inner
        self._silent[key] = frozenset(names)
        return self._silent[key]

    def _emit(
        self,
        check: Check,
        env: Env,
        raw: Env,
        path: str,
        neutral: str,
        conditional: str,
    ) -> None:
        origin = (path, check.line)
        self._emitted[(*origin, self._row)] += 1
        full = len(self.instances) >= self.most
        if full or self._emitted[(*origin, self._row)] > _MAX_PER_ASSERTION:
            self.truncated = True
            return
        self.budget.spend(check.subject.size() + 5)
        resolved = check.substitute(env)
        resolved = replace(
            resolved,
            neutral=check.neutral or neutral,
            conditional=check.conditional or conditional,
        )
        expected = resolved.expected
        if (
            check.op in _SYMMETRIC
            and expected is not None
            and is_value(resolved.subject)
            and not is_value(expected)
        ):  # ``assert wanted == f(x)`` where the value of ``wanted`` is known by now
            resolved = resolved.with_exprs(expected, resolved.subject)
        refs = resolved.subject.names() | check.subject.names()
        if resolved.expected is not None:
            refs |= resolved.expected.names()
        self.refs |= refs
        self.instances.append(
            Instance(
                resolved,
                check,
                raw,
                refs,
                origin,
                self._row,
            )
        )

    def _walk(
        self,
        steps: tuple[Step, ...],
        env: Env,
        raw: Env,
        owner: str,
        module: TestModule,
        depth: int,
        neutral: str,
        conditional: str,
    ) -> Expr | None:
        returned: Expr | None = None
        self.budget.spend(len(steps))
        if len(self.instances) >= self.most:
            self.truncated = True
            return None
        for step in steps:
            if isinstance(step, Verify):
                self._emit(step.check, env, raw, module.path, neutral, conditional)
            elif isinstance(step, Bind):
                for name in step.names:
                    if step.value is None:
                        env.bind(name, None)
                        continue
                    value = step.value.substitute(env)
                    self.refs |= value.names()
                    if value.render() != name:
                        env.bind(name, value)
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
        env: Env,
        raw: Env,
        owner: str,
        module: TestModule,
        depth: int,
        neutral: str,
        conditional: str,
    ) -> None:
        table = loop.table.substitute(env)
        if table.kind == "name" and table.value in module.constants:
            table = module.constants[table.value]
        if common.never_loops(table):
            neutral = neutral or "inside a loop over nothing"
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
                bound = _with_fields(bound)
                inner_env, inner_raw = Env({**env, **bound}), Env({**raw, **bound})
                self._walk(
                    loop.body, inner_env, inner_raw, owner, module, depth, neutral, conditional
                )
            self._fanout = outer
            return
        for target in loop.targets:
            env.bind(target, None)
        self.refs |= table.names()
        self._walk(loop.body, env, raw, owner, module, depth, neutral, conditional)

    def _invoke(
        self,
        step: Invoke,
        env: Env,
        raw: Env,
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
            silent = self._asserts_nothing(home, owner, function)
            if silent is not None and not custom:
                self.refs |= silent
                return
            before = len(self.instances)
            parameters = [p for p in function.params if p not in ("self", "cls")]
            arguments: dict[str, Expr] = {}
            raw_bound: dict[str, Expr] = {}
            positional = 0
            for argument in call.args[1:]:
                if argument.kind == "kw":
                    arguments[argument.value] = argument.args[0].substitute(env)
                    raw_bound[argument.value] = argument.args[0].substitute(raw)
                elif positional < len(parameters):
                    arguments[parameters[positional]] = argument.substitute(env)
                    raw_bound[parameters[positional]] = argument.substitute(raw)
                    positional += 1
            own = {k: v for k, v in env.items() if k.startswith("self.")}
            inner = Env({**own, **arguments})
            self._walk(
                function.steps, inner, Env(raw_bound), owner, home, depth + 1, neutral, conditional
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
                if target is not None and not self.workspace.is_support(target):
                    return
        check = _opaque(call, step.line, step.snippet, name)
        self._emit(check, env, raw, module.path, neutral, conditional)


def _with_fields(bound: Mapping[str, Expr]) -> dict[str, Expr]:
    """Bindings plus ``row.x`` and ``row['x']`` for every field of a bound mapping."""
    found = dict(bound)
    for key, value in bound.items():
        for item in value.args if value.kind == "dict" else ():
            if item.kind == "pair" and item.args[0].kind == "str":
                field = item.args[0].value
                found[f"{key}.{field}"] = found[f"{key}[{field!r}]"] = item.args[1]
    return found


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


def function_references(function: Function) -> set[str]:
    """Every identifier the body of a helper mentions."""
    names: set[str] = set()
    for step in iter_steps(function.steps):
        for attribute in ("call", "value", "table"):
            value = getattr(step, attribute, None)
            if isinstance(value, Expr):
                names |= value.names()
        if isinstance(step, Verify):
            names |= step.check.subject.names()
            if step.check.expected is not None:
                names |= step.check.expected.names()
    return names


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
