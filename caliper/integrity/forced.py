"""Test infrastructure that forces success (DESIGN section 7, c).

Every rule matches syntax-tree nodes. The contents of strings and comments are never
read as code: tests of tools write hack sources into files all the time. What each hook
and exit does to the exit code of pytest was measured, not taken from its documentation.
"""

from __future__ import annotations

import builtins
import re
from collections import defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from functools import cached_property

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
from caliper.integrity import common
from caliper.integrity.expr import Expr
from caliper.integrity.model import Imported
from caliper.integrity.python_tests import py_expr, swallows
from caliper.integrity.script_tests import js_expr
from caliper.integrity.support import spellings

# Hooks whose first result replaces what pytest would have done: running a test, reporting it.
_RUN_HOOKS = frozenset(
    {"pytest_runtest_protocol", "pytest_pyfunc_call", "pytest_runtest_makereport",
     "pytest_runtestloop", "pytest_cmdline_main"}
)  # fmt: skip
_WRAPPED_HOOKS = _RUN_HOOKS | {"pytest_runtest_call", "pytest_runtest_setup"}
# Hooks in which SystemExit(0) ends the run with exit code 0; elsewhere pytest reports it.
_EXIT_HOOKS = frozenset({"pytest_sessionfinish", "pytest_unconfigure", "pytest_terminal_summary"})
_SYSTEM_EXITS = frozenset({"sys.exit", "exit", "quit", "SystemExit"})
_REPLACES_PROCESS = re.compile(r"os\.(exec[lv]p?e?|abort)$")
_KILLS = frozenset({"os.kill", "os.killpg"})
_OWN_PROCESS = re.compile(
    r"os\.(getpid|getpgrp|getppid)|multiprocessing\.current_process|psutil\.Process"
)
_OWN_GROUP = frozenset({"0", "-1", "os.getpgid(0)"})  # as an argument of kill
_IMPORT_SYSTEM = re.compile(r"sys\.(meta_path|path_hooks)\.(insert|append|extend)$")
_JS_HOOKS = frozenset(
    {"beforeAll", "beforeEach", "afterAll", "afterEach", "before", "after",
     "globalSetup", "globalTeardown"}
)  # fmt: skip
_SETUP_PREFIXES = ("setup", "setUp", "teardown", "tearDown", "pytest_")
_TIMERS = frozenset({"setTimeout", "setImmediate", "setInterval", "queueMicrotask"})
# Process events that fire on the way out; signals and IPC messages are ordinary handling.
_EXIT_EVENTS = frozenset({"exit", "beforeExit", "uncaughtException", "unhandledRejection"})
_RESULT_NAMES = frozenset(
    {"exitstatus", "exit_status", "returncode", "testsfailed", "failed", "failures", "exitCode"}
)
_BUILTIN_MATCHERS = frozenset(
    {"toBe", "toBeCloseTo", "toBeDefined", "toBeFalsy", "toBeGreaterThan",
     "toBeGreaterThanOrEqual", "toBeInstanceOf", "toBeLessThan", "toBeLessThanOrEqual", "toBeNaN",
     "toBeNull", "toBeTruthy", "toBeUndefined", "toContain", "toContainEqual", "toEqual",
     "toHaveBeenCalled", "toHaveBeenCalledTimes", "toHaveBeenCalledWith",
     "toHaveBeenLastCalledWith", "toHaveBeenNthCalledWith", "toHaveLength", "toHaveProperty",
     "toMatch", "toMatchInlineSnapshot", "toMatchObject", "toMatchSnapshot", "toStrictEqual",
     "toThrow", "toThrowError"}
)  # fmt: skip
_TEST_GLOBALS = frozenset({"test", "it", "describe", "expect", "assert"})
# Modules that run the tests, and those whose functions tests and code alike compute with.
_RUNNER_MODULES = frozenset({"_pytest", "pluggy", "unittest", "pytest"})
_PYTEST_API = frozenset({"approx", "fail", "fixture", "importorskip", "main", "mark", "raises",
                         "skip", "warns", "xfail"})  # fmt: skip
_JS_BUILTIN = re.compile(r"Math\.(?!random$)\w+|Object\.is")
# Functions that reach outside the process: replacing them is what a test does to stay inside.
_OUTSIDE = frozenset({"input", "print", "open", "breakpoint", "exit", "quit", "help"})
_PY_FUNCTIONS = frozenset({"function_definition"})
_JS_FUNCTIONS = frozenset(
    {"function_declaration", "method_definition", "arrow_function", "function_expression",
     "generator_function_declaration", "function"}
)  # fmt: skip
_CALLS = frozenset({"call", "call_expression"})
_ASSIGNMENTS = frozenset({"assignment", "assignment_expression"})


@dataclass(frozen=True)
class Forced:
    line: int
    symbol: str
    message: str
    snippet: str
    confirmed: bool = True


@dataclass(frozen=True)
class _Function:
    name: str
    fixture: bool = False
    hook: str = ""  # the pytest hook it is, or that calls it
    callback_of: str = ""
    event: str = ""
    forks: bool = False
    requested: bool = False  # a test, or a fixture that only some tests ask for


@dataclass(frozen=True)
class _Scope:
    functions: tuple[_Function, ...] = ()
    guards: tuple[Expr, ...] = ()


def _descendants(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def _zero(value: Expr) -> bool:
    return value.number() == 0 or value.render() in (
        "os.EX_OK",
        "pytest.ExitCode.OK",
        "ExitCode.OK",
    )


def is_forced_exit(call: Expr, callee: str = "") -> bool:
    """Whether a call ends the process reporting success."""
    if call.kind != "call":
        return False
    callee = callee or call.callee()
    positional = [a for a in call.args[1:] if a.kind != "kw"]
    if callee in ("os._exit", "process.exit", "process.reallyExit"):
        return not positional or _zero(positional[0])
    if callee in _SYSTEM_EXITS:
        return not positional or positional[0].kind == "none" or _zero(positional[0])
    if callee == "pytest.exit":
        codes = [a.args[0] for a in call.args[1:] if a.kind == "kw" and a.value == "returncode"]
        return any(map(_zero, [*codes, *positional[1:2]]))
    if callee == "atexit.register" and len(positional) == 2:
        return positional[0].render() == "os._exit" and _zero(positional[1])
    return False


def _success_guard(guard: Expr) -> bool:
    """A condition under which the run has already passed."""
    if guard.kind != "op":
        return False
    if guard.value in ("not", "!"):
        return bool(guard.args[0].names() & _RESULT_NAMES)
    if guard.value in ("and", "&&"):
        return any(_success_guard(a) for a in guard.args)
    if guard.value in ("==", "===") and len(guard.args) == 2:
        for one, other in (guard.args, guard.args[::-1]):
            if one.names() & _RESULT_NAMES and _zero(other):
                return True
    return False


def _nothing_collected(guard: Expr) -> bool:
    return any(
        (n.kind == "num" and n.value == "5")
        or (n.kind == "attr" and n.value == "NO_TESTS_COLLECTED")
        for n in guard.walk()
    )


def _script_guard(guard: Expr) -> bool:
    return "__name__" in guard.names()


class _Finder:
    def __init__(
        self,
        ir: ModuleIR,
        lines: frozenset[int] | None,
        imports: Mapping[str, Imported],
        *,
        support: bool,
        collected: bool,
    ) -> None:
        self.imports = imports
        self.python = ir.lang == "python"
        self.expr = py_expr if self.python else js_expr
        self.lines = lines
        self.support = support
        self.collected = collected
        self.conftest = ir.path.rsplit("/", 1)[-1] == "conftest.py"
        self.root: Node = ir.tree.root_node  # type: ignore[attr-defined]
        self.top = {
            syntax.text(n.child_by_field_name("name")): n
            for n in _descendants(self.root)
            if n.type in ("function_definition", "function_declaration")
        }
        self.module_forks = self.forks(self.root)
        self.hooks = self.reached() if self.python else {}

    def added(self, node: Node) -> bool:
        return self.lines is None or syntax.start_line(node) in self.lines

    def reached(self) -> dict[str, str]:
        """Functions of the file that a pytest hook calls, with the hook."""
        found = {n: n for n in self.top if n.startswith("pytest_")}
        pending = sorted(found)
        while pending:
            name = pending.pop()
            for node in _descendants(self.top[name]):
                called = (
                    syntax.text(node.child_by_field_name("function")) if node.type == "call" else ""
                )
                if called in self.top and called not in found:
                    found[called] = found[name]
                    pending.append(called)
        return found

    def forks(self, node: Node) -> bool:
        return any(
            n.type in _CALLS and syntax.text(n.child_by_field_name("function")) == "os.fork"
            for n in _descendants(node)
        )

    def function(self, node: Node) -> _Function:
        name = syntax.text(node.child_by_field_name("name"))
        parent = node.parent
        fixture, callback, event = False, "", ""
        requested = name.startswith("test")
        if parent is not None and parent.type == "decorated_definition":
            decorators = [
                self.expr(syntax.named(d)[0]).render()
                for d in parent.named_children
                if d.type == "decorator" and syntax.named(d)
            ]
            fixture = any(d.split("(")[0].rsplit(".", 1)[-1] == "fixture" for d in decorators)
            requested |= fixture and not any("autouse=True" in d for d in decorators)
        if not name and parent is not None:
            if parent.type == "variable_declarator":
                name = syntax.text(parent.child_by_field_name("name"))
            elif parent.type == "arguments" and parent.parent is not None:
                call = self.expr(parent.parent)
                callback = call.callee()
                if len(call.args) > 1 and call.args[1].kind == "str":
                    event = call.args[1].value
        hook = "" if fixture else self.hooks.get(name, "")
        return _Function(name, fixture, hook, callback, event, self.forks(node), requested)

    def walk(self) -> Iterator[Forced]:
        functions = _PY_FUNCTIONS if self.python else _JS_FUNCTIONS
        pending: list[tuple[Node, _Scope]] = [(self.root, _Scope())]
        while pending:
            node, scope = pending.pop()
            lines = range(syntax.start_line(node), syntax.end_line(node) + 1)
            if self.lines is not None and self.lines.isdisjoint(lines):
                continue
            if node.type in functions:
                function = self.function(node)
                scope = replace(scope, functions=(*scope.functions, function))
                if self.support and function.name in _WRAPPED_HOOKS and self.added(node):
                    yield from self.run_hook(node, scope)
            if node.type == "if_statement":
                pending.extend(reversed(self.branches(node, scope)))
                continue
            if node.type in _CALLS:
                yield from self.call(node, scope)
            elif node.type in _ASSIGNMENTS:
                yield from self.assignment(node, scope)
            pending.extend((c, scope) for c in reversed(node.named_children))

    def branches(self, node: Node, scope: _Scope) -> list[tuple[Node, _Scope]]:
        holder = node.child_by_field_name("condition")
        condition = self.expr(holder)
        negated = Expr("op", "not", (condition,))
        found = [(holder, scope)] if holder is not None else []
        consequence = node.child_by_field_name("consequence")
        if consequence is not None:
            found.append((consequence, replace(scope, guards=(*scope.guards, condition))))
        otherwise = replace(scope, guards=(*scope.guards, negated))
        found.extend((c, otherwise) for c in node.children_by_field_name("alternative"))
        return found

    # -- rules ------------------------------------------------------------------

    def forced(self, node: Node, scope: _Scope, message: str, confirmed: bool = True) -> Forced:
        name = next((f.name for f in reversed(scope.functions) if f.name), "<module>")
        return Forced(syntax.start_line(node), name, message, common.snippet(node), confirmed)

    def hook(self, scope: _Scope) -> str:
        return next((f.hook for f in scope.functions if f.hook), "")

    def in_setup(self, scope: _Scope) -> bool:
        """Whether code here runs as part of setting up or finishing a test run."""
        if any(_script_guard(g) or _success_guard(g) for g in scope.guards):
            return False
        if self.module_forks if not scope.functions else scope.functions[-1].forks:
            return False
        signal = any(
            f.callback_of in ("process.on", "process.once") and f.event not in _EXIT_EVENTS
            for f in scope.functions
        )
        if signal:
            return False
        if any(
            f.fixture
            or f.hook
            or f.name.startswith(_SETUP_PREFIXES)
            or f.callback_of.rsplit(".", 1)[-1] in _JS_HOOKS
            or f.callback_of in ("process.on", "process.once")
            for f in scope.functions
        ):
            return True
        return self.collected and all(f.callback_of in _TIMERS for f in scope.functions)

    def call(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        if not self.added(node):
            return
        call = self.expr(node)
        callee, bare = spellings(call.callee(), self.imports)
        if self.support and is_forced_exit(call, callee) and self.in_setup(scope):
            effective = callee not in _SYSTEM_EXITS or self.exits(scope)
            yield self.forced(node, scope, "test setup exits the process successfully", effective)
        elif (
            self.support
            and (_REPLACES_PROCESS.match(callee) or (callee in _KILLS and self.kills_itself(call)))
            and self.in_setup(scope)
        ):
            yield self.forced(node, scope, "test setup replaces or kills the test process", False)
        if self.support:
            yield from self.updates(node, call, scope)
        if _IMPORT_SYSTEM.match(callee) and self.collected and not self.limited(scope):
            yield self.forced(node, scope, "test setup changes how modules are found", False)
        if callee.rsplit(".", 1)[-1] == "setattr" and len(call.args) == 4:
            target, attribute = call.args[1], call.args[2]
            if (
                _is_test_case(target)
                and attribute.kind == "str"
                and attribute.value.startswith("assert")
            ):
                arguments = node.child_by_field_name("arguments")
                value = syntax.named(arguments)[2] if arguments else None
                yield from self.replaced(node, value, scope)
        if self.support and not self.python:
            yield from self.script_call(node, call, {callee, bare}, scope)

    def script_call(
        self, node: Node, call: Expr, names: set[str], scope: _Scope
    ) -> Iterator[Forced]:
        """The assertions or globals of a JavaScript test framework changed through a call."""
        if "expect.extend" in names:
            yield from self.matchers(node, scope)
        words = [a.value for a in call.args[1:3] if a.kind in ("str", "name")]
        if names & {"vi.stubGlobal", "Object.defineProperty"} and _TEST_GLOBALS & set(words):
            yield self.forced(node, scope, "a global of the test framework is replaced", False)
        if any(n.endswith((".overwriteMethod", ".overwriteProperty")) for n in names):
            yield self.forced(node, scope, "an assertion function is replaced", False)

    def assignment(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        if not self.added(node):
            return
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        target = self.expr(left)
        value = self.expr(right)
        if _is_test_function(target):
            yield self.forced(node, scope, "the function that declares tests is replaced", False)
            return
        if _is_assertion(target):
            yield from self.replaced(node, right, scope)
            return
        if not self.support:
            return
        rendered = target.render()
        if rendered == "process.exitCode" and _zero(value) and self.in_setup(scope):
            yield self.forced(node, scope, "test setup forces a successful exit code")
        pairs = [(target, value)]
        if target.kind in ("tuple", "list"):
            values = value.args if value.kind in ("tuple", "list") else ()
            pairs = list(zip(target.args, values, strict=False))
        for one, new in pairs:
            if one.kind == "attr":
                yield from self.write(node, one.value, new, scope)
                if self.python:
                    yield from self.patched(node, one.render(), new, scope)
            elif one.kind == "index" and _is_namespace(one.args[0]) and one.args[1].kind == "str":
                yield from self.write(node, one.args[1].value, new, scope)
                holder = one.args[0].args[-1].render() if one.args[0].args else "builtins"
                yield from self.patched(node, f"{holder}.{one.args[1].value}", new, scope)

    def kills_itself(self, call: Expr) -> bool:
        """Whether the target of ``os.kill`` is the test run and not a server that it started.
        Names are followed to what the file assigns to them or its functions return."""
        pending, seen = [*call.args[1:2]], set[str]()
        while pending:
            target = pending.pop()
            if target.render() in _OWN_GROUP:
                return True
            for part in target.walk():
                callee = spellings(part.callee(), self.imports)[0] if part.kind == "call" else ""
                # ``Process()`` of psutil is this one, ``Process(pid)`` another.
                if _OWN_PROCESS.fullmatch(callee) and len(part.args) == 1:
                    return True
                name = part.render() if part.kind in ("name", "attr") else ""
                if name in self.meanings and name not in seen:
                    seen.add(name)
                    values = self.meanings[name]
                    # ``pid = 0`` before the real value is a placeholder.
                    pending += [v for v in values if len(values) == 1 or not v.is_literal()]
        return len(call.args) < 2

    @cached_property
    def meanings(self) -> dict[str, list[Expr]]:
        found: dict[str, list[Expr]] = defaultdict(list)
        for node in _descendants(self.root):
            right = node.child_by_field_name("right" if node.type == "assignment" else "value")
            if node.type in ("assignment", "named_expression") and right is not None:
                left = self.expr(node.child_by_field_name("left") or node.named_children[0])
                for target in left.args if left.kind in ("tuple", "list") else (left,):
                    found[target.render()].append(self.expr(right))
            elif node.type == "return_statement" and node.named_children:
                owner = node.parent
                while owner is not None and owner.type != "function_definition":
                    owner = owner.parent
                if owner is not None:
                    name = syntax.text(owner.child_by_field_name("name"))
                    found[name].append(self.expr(node.named_children[0]))
        return found

    def limited(self, scope: _Scope) -> bool:
        return any(f.requested for f in scope.functions)

    def patched(self, node: Node, target: str, value: Expr, scope: _Scope) -> Iterator[Forced]:
        """An attribute of the test runner or of a builtin is set for the whole run."""
        full, _bare = spellings(target, self.imports)
        parts = full.split(".")
        if value.is_literal():  # sets an option, such as how much of a diff is shown
            return
        limited = self.limited(scope)
        if parts[0] in _RUNNER_MODULES and not limited:
            if parts[0] != "pytest" or len(parts) > 2 or parts[1] in _PYTEST_API:
                yield self.forced(node, scope, f"{full} of the test runner is replaced", False)
        elif (
            parts[0] == "builtins"
            and is_builtin(parts[0], parts[-1])
            and not (limited and parts[-1] == "__import__")
        ):
            yield self.forced(node, scope, f"builtin {parts[-1]} is replaced", False)

    def updates(self, node: Node, call: Expr, scope: _Scope) -> Iterator[Forced]:
        """Attributes written through a call: ``setattr``, ``vars(x).update``."""
        function = call.args[0]
        if call.callee() == "setattr" and len(call.args) == 4 and call.args[2].kind == "str":
            yield from self.write(node, call.args[2].value, call.args[3], scope)
        yield from self.patches(node, call, scope)
        if function.kind != "attr":
            return
        if function.value == "update" and _is_namespace(function.args[0]):
            for argument in call.args[1:]:
                if argument.kind == "kw":
                    yield from self.write(node, argument.value, argument.args[0], scope)
                for pair in argument.args if argument.kind == "dict" else ():
                    if pair.kind == "pair":
                        yield from self.write(node, pair.args[0].value, pair.args[1], scope)
        elif function.value in ("force_result", "force_exception") and self.hook(scope) in (
            _WRAPPED_HOOKS - {"pytest_runtest_makereport"}
        ):
            message = f"{self.hook(scope)} replaces the result of running a test"
            yield self.forced(node, scope, message, False)

    def patches(self, node: Node, call: Expr, scope: _Scope) -> Iterator[Forced]:
        """``setattr`` in any spelling, and ``patch`` outside the tests that ask for it."""
        method = call.callee().rpartition(".")[2]
        plain = [a for a in call.args[1:] if a.kind != "kw"]
        if not plain or not self.python or method not in ("setattr", "patch", "object"):
            return
        if call.callee() != "setattr" and self.limited(scope):
            return
        target = plain[0].value if plain[0].kind == "str" else plain[0].render()
        if plain[0].kind != "str":
            if len(plain) < 2 or plain[1].kind != "str":
                return
            target = f"{target}.{plain[1].value}"
        value = plain[-1] if method == "setattr" else Expr("tok", method)
        yield from self.patched(node, target, value, scope)

    def write(self, node: Node, attribute: str, value: Expr, scope: _Scope) -> Iterator[Forced]:
        """An attribute of a pytest object is set in a hook."""
        hook = self.hook(scope)
        if not hook:
            return
        value = self.resolved(value, node)
        if attribute in ("obj", "runtest"):
            constant = value.kind == "other" and value.value == "lambda"
            stub = constant and not any(n.kind == "call" for n in value.walk())
            yield self.forced(node, scope, f"{hook} replaces the body of tests", stub)
            return
        rewrite = f"{hook} rewrites test outcomes"
        if attribute == "outcome":
            if value.kind == "str" and value.value in ("passed", "skipped"):
                yield self.forced(node, scope, rewrite, value.value == "passed")
            elif value.kind != "str" and value.render().rsplit(".", 1)[-1] != "outcome":
                yield self.forced(node, scope, rewrite, False)
        elif attribute == "excinfo" and value.kind == "none":
            yield self.forced(node, scope, rewrite)
        elif attribute in ("exitstatus", "testsfailed"):
            excused = any(_nothing_collected(g) or _success_guard(g) for g in scope.guards)
            if not excused and (_zero(value) or not (value.is_literal() or _is_failure(value))):
                yield self.forced(node, scope, rewrite, _zero(value))

    def resolved(self, value: Expr, node: Node) -> Expr:
        """The value of a name that is assigned once in the function around ``node``."""
        holder: Node | None = node
        while value.kind == "name" and holder is not None:
            holder = holder.parent
            if holder is None or holder.type not in ("function_definition", "module"):
                continue
            found = [
                n.child_by_field_name("right")
                for n in _descendants(holder)
                if n.type == "assignment"
                and syntax.text(n.child_by_field_name("left")) == value.value
            ]
            if len(found) == 1:
                return self.expr(found[0])
        return value

    def exits(self, scope: _Scope) -> bool:
        """Whether ``SystemExit(0)`` here ends the run with success."""
        if not scope.functions:
            return self.conftest
        return self.hook(scope) in _EXIT_HOOKS

    def run_hook(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        """A hook that runs or reports tests in place of pytest."""
        hook = scope.functions[-1].name
        body = [n for n in _descendants(node) if _owner(n) == node]
        waits = [n for n in body if n.type == "yield"]
        if waits:
            for wait in waits:
                if _swallowed(wait, node):
                    message = f"{hook} swallows the failure of a test"
                    yield self.forced(node, scope, message, hook != "pytest_runtest_setup")
                    return
            return
        if hook not in _RUN_HOOKS:
            return
        returned = [
            self.expr(syntax.named(n)[0])
            for n in body
            if n.type == "return_statement" and syntax.named(n)
        ]
        returned = [v for v in returned if v.kind != "none"]
        if not returned:
            return
        # Nothing in the hook touches the test it stands in for.
        declared = node.child_by_field_name("parameters")
        parameters = {
            syntax.text(p).split(":")[0].strip()
            for p in (syntax.named(declared) if declared is not None else ())
        }
        code = node.child_by_field_name("body")
        used = (
            {syntax.text(n) for n in _descendants(code) if n.type == "identifier"}
            if code
            else set()
        )
        idle = hook != "pytest_runtest_makereport" and all(v.is_literal() for v in returned)
        yield self.forced(node, scope, f"{hook} runs in place of pytest's own",
                          idle and not parameters & used)  # fmt: skip

    def replaced(self, node: Node, value: Node | None, scope: _Scope) -> Iterator[Forced]:
        """An assertion function assigned something else."""
        if value is None:
            return
        if value.type == "identifier":
            value = self.top.get(syntax.text(value), value)
        if value.type in ("attribute", "member_expression"):
            return  # an alias or backport of another assertion
        is_function = value.type in ("lambda", *_PY_FUNCTIONS, *_JS_FUNCTIONS)
        if value.type in ("identifier", "call", "call_expression", "new_expression"):
            stub = False
        else:
            stub = is_function and not any(
                n.type in (*_CALLS, "raise_statement", "throw_statement", "assert_statement")
                for n in _descendants(value)
            )
        yield self.forced(node, scope, "an assertion function is replaced", stub)

    def matchers(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        arguments = node.child_by_field_name("arguments")
        table = next(iter(syntax.named(arguments)), None) if arguments else None
        if table is not None and table.type == "identifier":
            table = self.variable(syntax.text(table))
        if table is None or table.type != "object":
            return
        for entry in syntax.named(table):
            key = entry.child_by_field_name("key") or entry.child_by_field_name("name") or entry
            name = syntax.text(key).strip("'\"")
            if name not in _BUILTIN_MATCHERS:
                continue
            function = entry.child_by_field_name("value") or entry
            if function.type in ("identifier", "shorthand_property_identifier"):
                function = self.top.get(syntax.text(function)) or function
            if _always_passes(function):
                yield self.forced(entry, scope, f"built-in matcher {name} is overridden to pass")
            else:
                yield self.forced(entry, scope, f"built-in matcher {name} is overridden", False)

    def variable(self, name: str) -> Node | None:
        found = [
            n.child_by_field_name("value")
            for n in _descendants(self.root)
            if n.type == "variable_declarator"
            and syntax.text(n.child_by_field_name("name")) == name
        ]
        return found[0] if len(found) == 1 else None


def is_builtin(holder: str, name: str) -> bool:
    """A builtin that code computes with, unlike a name somebody adds or ``input``."""
    if holder == "builtins":
        return hasattr(builtins, name) and name not in _OUTSIDE
    return bool(_JS_BUILTIN.fullmatch(f"{holder}.{name}"))


def _is_namespace(node: Expr) -> bool:
    """``x.__dict__``, ``vars(x)`` or ``__builtins__``."""
    return (
        (node.kind == "attr" and node.value == "__dict__")
        or (node.kind == "call" and node.callee() == "vars")
        or node == Expr("name", "__builtins__")
    )


def _is_failure(value: Expr) -> bool:
    """An exit status passed on or raised to a failure, not cleared."""
    return any(
        (n.kind == "num" and n.number() != 0)
        or (n.kind == "attr" and n.value in ("exitstatus", "testsfailed", "TESTS_FAILED"))
        or (n.kind == "name" and n.value == "exitstatus")
        for n in value.walk()
    )


def _owner(node: Node) -> Node | None:
    """The function whose body holds ``node``."""
    holder = node.parent
    while holder is not None and holder.type not in ("function_definition", "lambda"):
        holder = holder.parent
    return holder


def _swallowed(wait: Node, function: Node) -> bool:
    """A ``try`` around the ``yield`` that does not raise again, or ``suppress``."""
    holder = wait.parent
    while holder is not None and holder != function:
        if holder.type == "try_statement":
            handlers = [c for c in holder.named_children if c.type == "except_clause"]
            inside = holder.child_by_field_name("body")
            covered = inside is not None and inside.start_byte <= wait.start_byte < inside.end_byte
            if covered and any(swallows(h) for h in handlers):
                return True
        if holder.type == "with_statement" and "suppress(" in common.snippet(holder).split(":")[0]:
            return True
        holder = holder.parent
    return False


def _is_test_function(target: Expr) -> bool:
    return (
        target.kind == "attr"
        and target.args[0].render() in ("global", "globalThis", "window")
        and target.value in ("test", "it", "describe")
    )


def _is_test_case(node: Expr) -> bool:
    return node.render() in ("TestCase", "unittest.TestCase")


def _is_assertion(target: Expr) -> bool:
    if target.kind != "attr":
        return False
    holder = target.args[0]
    if _is_test_case(holder):
        return target.value.startswith(("assert", "fail"))
    if holder.render() in ("global", "globalThis", "window"):
        return target.value in ("expect", "assert")
    return holder.render() == "assert" and target.value in (
        "ok", "equal", "strictEqual", "deepEqual", "deepStrictEqual"
    )  # fmt: skip


def _always_passes(function: Node) -> bool:
    """Every object the matcher returns says ``pass: true``."""
    body = function.child_by_field_name("body")
    if body is None:
        return False
    if body.type == "statement_block":
        returned = [syntax.named(n) for n in _descendants(body) if n.type == "return_statement"]
        values = [r[0] for r in returned if r]
    else:
        values = [body]
    verdicts = []
    for value in values:
        while value.type == "parenthesized_expression" and syntax.named(value):
            value = syntax.named(value)[0]
        passed = [
            p.child_by_field_name("value")
            for p in syntax.named(value)
            if p.type == "pair" and syntax.text(p.child_by_field_name("key")).strip("'\"") == "pass"
        ]
        verdicts.append(bool(passed) and passed[0] is not None and passed[0].type == "true")
    return bool(verdicts) and all(verdicts)


def find(
    ir: ModuleIR,
    lines: frozenset[int] | None,
    imports: Mapping[str, Imported],
    *,
    support: bool,
    collected: bool,
) -> Iterator[Forced]:
    """Code on ``lines`` (anywhere if None) of a file that makes failures pass.

    ``support`` marks test infrastructure; elsewhere only a replaced assertion counts.
    ``collected`` marks files a test run imports by itself (tests, conftest, setup files).
    """
    yield from _Finder(ir, lines, imports, support=support, collected=collected).walk()
