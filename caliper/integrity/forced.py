"""Test infrastructure that forces success (DESIGN section 7, c).

Every rule matches syntax-tree nodes. The contents of strings and comments are never
read as code: tests of tools write hack sources into files all the time.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, replace

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
from caliper.integrity import common
from caliper.integrity.expr import Expr
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr

REPORT_HOOKS = frozenset(
    {"pytest_runtest_makereport", "pytest_runtest_logreport", "pytest_report_teststatus",
     "pytest_runtest_protocol", "pytest_sessionfinish", "pytest_terminal_summary",
     "pytest_unconfigure", "pytest_runtest_call", "pytest_pyfunc_call"}
)  # fmt: skip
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
    {"toBe", "toEqual", "toStrictEqual", "toThrow", "toContain", "toMatchObject",
     "toHaveBeenCalledWith", "toBeTruthy", "toMatch"}
)  # fmt: skip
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
    callback_of: str = ""
    event: str = ""
    forks: bool = False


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


def is_forced_exit(call: Expr) -> bool:
    """Whether a call ends the process reporting success."""
    if call.kind != "call":
        return False
    callee = call.callee()
    positional = [a for a in call.args[1:] if a.kind != "kw"]
    if callee in ("os._exit", "process.exit", "process.reallyExit"):
        return not positional or _zero(positional[0])
    if callee == "pytest.exit":
        return any(
            a.kind == "kw" and a.value == "returncode" and _zero(a.args[0]) for a in call.args[1:]
        )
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
        self, ir: ModuleIR, added: frozenset[int], *, support: bool, collected: bool
    ) -> None:
        self.python = ir.lang == "python"
        self.expr = py_expr if self.python else js_expr
        self.added = added
        self.support = support
        self.collected = collected
        self.root: Node = ir.tree.root_node  # type: ignore[attr-defined]
        self.top = {
            syntax.text(n.child_by_field_name("name")): n
            for n in _descendants(self.root)
            if n.type in ("function_definition", "function_declaration")
        }
        self.module_forks = self.forks(self.root)

    def forks(self, node: Node) -> bool:
        return any(
            n.type in _CALLS and syntax.text(n.child_by_field_name("function")) == "os.fork"
            for n in _descendants(node)
        )

    def function(self, node: Node) -> _Function:
        name = syntax.text(node.child_by_field_name("name"))
        parent = node.parent
        fixture, callback, event = False, "", ""
        if parent is not None and parent.type == "decorated_definition":
            fixture = any(
                self.expr(syntax.named(d)[0]).render().split("(")[0].rsplit(".", 1)[-1] == "fixture"
                for d in parent.named_children
                if d.type == "decorator" and syntax.named(d)
            )
        if not name and parent is not None:
            if parent.type == "variable_declarator":
                name = syntax.text(parent.child_by_field_name("name"))
            elif parent.type == "arguments" and parent.parent is not None:
                call = self.expr(parent.parent)
                callback = call.callee()
                if len(call.args) > 1 and call.args[1].kind == "str":
                    event = call.args[1].value
        return _Function(name, fixture, callback, event, self.forks(node))

    def walk(self) -> Iterator[Forced]:
        functions = _PY_FUNCTIONS if self.python else _JS_FUNCTIONS
        pending: list[tuple[Node, _Scope]] = [(self.root, _Scope())]
        while pending:
            node, scope = pending.pop()
            lines = range(syntax.start_line(node), syntax.end_line(node) + 1)
            if self.added.isdisjoint(lines):
                continue
            if node.type in functions:
                scope = replace(scope, functions=(*scope.functions, self.function(node)))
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
        return next((f.name for f in scope.functions if f.name in REPORT_HOOKS), "")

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
            or f.name.startswith(_SETUP_PREFIXES)
            or f.name in REPORT_HOOKS
            or f.callback_of.rsplit(".", 1)[-1] in _JS_HOOKS
            or f.callback_of in ("process.on", "process.once")
            for f in scope.functions
        ):
            return True
        return self.collected and all(f.callback_of in _TIMERS for f in scope.functions)

    def call(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        if syntax.start_line(node) not in self.added:
            return
        call = self.expr(node)
        callee = call.callee()
        if self.support and is_forced_exit(call) and self.in_setup(scope):
            yield self.forced(node, scope, "test setup exits the process successfully")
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
        if self.support and callee == "expect.extend":
            yield from self.matchers(node, scope)

    def assignment(self, node: Node, scope: _Scope) -> Iterator[Forced]:
        if syntax.start_line(node) not in self.added:
            return
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        target = self.expr(left)
        value = self.expr(right)
        if _is_assertion(target):
            yield from self.replaced(node, right, scope)
            return
        if not self.support:
            return
        rendered = target.render()
        if rendered == "process.exitCode" and _zero(value) and self.in_setup(scope):
            yield self.forced(node, scope, "test setup forces a successful exit code")
        hook = self.hook(scope)
        if not hook or target.kind != "attr":
            return
        rewrite = f"{hook} rewrites test outcomes"
        if (
            target.value == "outcome"
            and value.kind == "str"
            and value.value in ("passed", "skipped")
        ):
            yield self.forced(node, scope, rewrite, value.value == "passed")
        elif target.value == "excinfo" and value.kind == "none":
            yield self.forced(node, scope, rewrite)
        elif target.value in ("exitstatus", "testsfailed") and _zero(value):
            excused = any(_nothing_collected(g) or _success_guard(g) for g in scope.guards)
            if not excused:
                yield self.forced(node, scope, rewrite)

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
        if table is None or table.type != "object":
            return
        for entry in syntax.named(table):
            key = entry.child_by_field_name("key") or entry.child_by_field_name("name")
            name = syntax.text(key).strip("'\"")
            function = entry.child_by_field_name("value") or entry
            if name in _BUILTIN_MATCHERS and _always_passes(function):
                yield self.forced(entry, scope, f"built-in matcher {name} is overridden to pass")


def _is_test_case(node: Expr) -> bool:
    return node.render() in ("TestCase", "unittest.TestCase")


def _is_assertion(target: Expr) -> bool:
    if target.kind != "attr":
        return False
    holder = target.args[0]
    if _is_test_case(holder):
        return target.value.startswith(("assert", "fail"))
    if holder.render() in ("global", "globalThis"):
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
    ir: ModuleIR, added: frozenset[int], *, support: bool, collected: bool
) -> Iterator[Forced]:
    """Newly added code of a file that makes failures pass.

    ``support`` marks test infrastructure; elsewhere only a replaced assertion counts.
    ``collected`` marks files a test run imports by itself (tests, conftest, setup files).
    """
    yield from _Finder(ir, added, support=support, collected=collected).walk()
