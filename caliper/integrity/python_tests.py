"""Lower a Python module into its tests, helpers, fixtures and skip markers.

Collection follows the pytest and unittest defaults: ``test*`` functions, ``Test*``
classes and classes with a base class.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Sequence
from dataclasses import replace

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
from caliper.graph.python_frontend import dotted_name, source_module
from caliper.integrity import common
from caliper.integrity.expr import FALSE, NONE, TRUE, Expr, dotted, number
from caliper.integrity.model import (
    Bind,
    Check,
    Function,
    Imported,
    Invoke,
    Loop,
    Return,
    Skip,
    Step,
    TestCase,
    TestModule,
    Verify,
    make_check,
)

MAX_ROWS = 200
_MAX_DEPTH = 60

_SETUP_HOOKS = frozenset(
    {
        "setUp", "setUpClass", "setup_method", "setup_class", "asyncSetUp", "setup", "tearDown",
        "tearDownClass", "teardown_method", "asyncTearDown", "setUpModule", "setup_module",
        "setup_function", "teardown_module",
    }
)  # fmt: skip
_SWALLOWING = ("AssertionError", "Exception", "BaseException")
_SKIP_EXCEPTIONS = ("SkipTest", "skip.Exception", "Skipped")


def py_expr(node: Node | None, depth: int = 0) -> Expr:
    if node is None:
        return NONE
    if depth > _MAX_DEPTH:
        return Expr("tok", common.normal_text(node))
    kind = node.type
    inner = depth + 1

    def sub(child: Node | None) -> Expr:
        return py_expr(child, inner)

    def field(name: str) -> Expr:
        return sub(node.child_by_field_name(name))

    if kind == "identifier":
        return Expr("name", syntax.text(node))
    if kind == "attribute":
        return Expr("attr", syntax.text(node.child_by_field_name("attribute")), (field("object"),))
    if kind == "call":
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            args: tuple[Expr, ...] = ()
        elif arguments.type == "generator_expression":
            args = (sub(arguments),)
        else:
            args = tuple(sub(a) for a in syntax.named(arguments))
        return Expr("call", "", (field("function"), *args))
    if kind == "keyword_argument":
        return Expr("kw", syntax.text(node.child_by_field_name("name")), (field("value"),))
    if kind == "string":
        parts = syntax.named(node)
        if any(p.type == "interpolation" for p in parts):
            return Expr(
                "other",
                "fstring",
                tuple(
                    sub(syntax.named(p)[0])
                    if p.type == "interpolation"
                    else Expr("str", syntax.text(p))
                    for p in parts
                    if p.type == "string_content" or (p.type == "interpolation" and syntax.named(p))
                ),
            )
        content = "".join(
            syntax.text(p) for p in parts if p.type in ("string_content", "escape_sequence")
        )
        return Expr("str", content.replace("\\'", "'").replace('\\"', '"'))
    if kind == "concatenated_string":
        pieces = [sub(c) for c in syntax.named(node)]
        if all(p.kind == "str" for p in pieces):
            return Expr("str", "".join(p.value for p in pieces))
        return Expr("other", "concat", tuple(pieces))
    if kind in ("integer", "float"):
        return number(syntax.text(node))
    if kind == "true":
        return TRUE
    if kind == "false":
        return FALSE
    if kind == "none":
        return NONE
    if kind in ("list", "tuple", "set"):
        return Expr(kind, "", tuple(sub(c) for c in syntax.named(node)))
    if kind in ("expression_list", "pattern_list", "tuple_pattern", "list_pattern"):
        return Expr("tuple", "", tuple(sub(c) for c in syntax.named(node)))
    if kind == "dictionary":
        return Expr("dict", "", tuple(sub(c) for c in syntax.named(node)))
    if kind == "pair":
        return Expr("pair", "", (field("key"), field("value")))
    if kind == "subscript":
        keys = tuple(sub(c) for c in node.children_by_field_name("subscript"))
        key = keys[0] if len(keys) == 1 else Expr("tuple", "", keys)
        return Expr("index", "", (field("value"), key))
    if kind == "comparison_operator":
        operands = syntax.named(node)
        operators = [syntax.text(c) for c in node.children_by_field_name("operators")]
        if len(operands) == 2 and operators:
            op = " ".join(operators[0].split())
            return Expr("op", op, (sub(operands[0]), sub(operands[1])))
        return Expr("other", "chain " + " ".join(operators), tuple(sub(c) for c in operands))
    if kind in ("boolean_operator", "binary_operator"):
        op = syntax.text(node.child_by_field_name("operator"))
        return Expr("op", op, (field("left"), field("right")))
    if kind == "not_operator":
        return Expr("op", "not", (field("argument"),))
    if kind == "unary_operator":
        return Expr("op", syntax.text(node.child_by_field_name("operator")), (field("argument"),))
    if kind in ("parenthesized_expression", "await"):
        children = syntax.named(node)
        return sub(children[0]) if children else NONE
    if kind == "as_pattern":
        children = syntax.named(node)
        return sub(children[0]) if children else NONE
    children = syntax.named(node)
    if not children:
        return Expr("tok", syntax.text(node))
    return Expr("other", kind, tuple(sub(c) for c in children))


def mark_skip(expr: Expr, line: int, text: str, aliases: dict[str, Expr]) -> Skip | None:
    """The skip a decorator, ``pytestmark`` entry or parameter mark stands for."""
    path = expr.callee() if expr.kind == "call" else dotted(expr)
    if path in aliases and aliases[path] != expr:
        return mark_skip(aliases[path], line, text, {})
    last = path.rsplit(".", 1)[-1]
    lowered = last.lower()
    if lowered in ("xfail", "expectedfailure"):
        kind = "xfail"
    elif lowered in ("skip", "skiptest"):
        kind = "skip"
    elif lowered in ("skipif", "skipunless"):
        kind = "skipif"
    elif lowered.startswith(("skip_", "xfail_", "skip_if", "skipif_")):
        kind = "xfail" if lowered.startswith("xfail") else "skipif"
    else:
        return None
    positional = [a for a in expr.args[1:] if a.kind != "kw"] if expr.kind == "call" else []
    keywords = {a.value: a.args[0] for a in expr.args[1:] if a.kind == "kw"} if expr.args else {}
    condition = ""
    if kind == "skipif" or (kind == "xfail" and (positional or "condition" in keywords)):
        value = keywords.get("condition") or (positional[0] if positional else None)
        if value is None:
            condition = last
        else:
            truth = common.constant_truth(value)
            if lowered == "skipunless":
                truth = None if truth is None else not truth
            if truth is False:
                return None
            condition = "" if truth else value.render()
            if lowered == "skipunless" and condition:
                condition = f"not ({condition})"
            if not condition and kind == "skipif":
                kind = "skip"
    return Skip(kind, condition, line, text, bool(condition) and common.is_environmental(condition))


class _Body:
    """Lower one function body into steps."""

    def __init__(self, module: _Module) -> None:
        self.module = module
        self.skips: list[Skip] = []
        self.conditions: tuple[str, ...] = ()
        self.nested: set[str] = set()  # functions defined in this body

    def block(self, node: Node | None, neutral: str = "", conditional: str = "") -> list[Step]:
        steps: list[Step] = []
        if node is None:
            return steps
        statements = syntax.named(node)
        for index, statement in enumerate(statements):
            steps.extend(self.statement(statement, neutral, conditional))
            last = index == len(statements) - 1
            if not neutral and not last:
                neutral, conditional = self.after(statement, neutral, conditional)
        return steps

    def after(self, node: Node, neutral: str, conditional: str) -> tuple[str, str]:
        """What a statement means for the reachability of the statements following it."""
        if node.type == "return_statement":
            return "unreachable after return", conditional
        if node.type == "raise_statement":
            return "unreachable after raise", conditional
        if node.type != "if_statement":
            return neutral, conditional
        body = node.child_by_field_name("consequence")
        children = syntax.named(body) if body else []
        if not children or children[-1].type != "return_statement":
            return neutral, conditional
        condition = py_expr(node.child_by_field_name("condition"))
        rendered = condition.render()
        truth = common.constant_truth(condition)
        if truth:
            return "unreachable after return", conditional
        if common.is_environmental(rendered):
            self.skips.append(
                Skip("early_return", rendered, syntax.start_line(node), common.snippet(node), True)
            )
        return neutral, conditional or common.guard(condition)

    def statement(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        kind = node.type
        line = syntax.start_line(node)
        text = common.snippet(node)
        handler = getattr(self, f"_{kind}", None)
        if handler is not None:
            return handler(node, line, text, neutral, conditional)
        return []

    def _finish(self, checks: Sequence[Check], neutral: str, conditional: str) -> list[Step]:
        return [
            Verify(
                replace(
                    c,
                    neutral=neutral or common.vacuity(c),
                    conditional=conditional or c.conditional,
                )
            )
            for c in checks
        ]

    def _assert_statement(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        children = syntax.named(node)
        if not children:
            return []
        expr = py_expr(children[0])
        return self._finish(common.truthiness(expr, line, text, False), neutral, conditional)

    def _expression_statement(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        steps: list[Step] = []
        for child in syntax.named(node):
            if child.type == "assignment":
                steps.extend(self.assignment(child, line, text, neutral, conditional))
            elif child.type == "augmented_assignment":
                target = py_expr(child.child_by_field_name("left"))
                steps.append(Bind((_target_name(target),), None))
            elif child.type in ("yield", "await", "call"):
                inner = child
                while inner.type in ("yield", "await") and syntax.named(inner):
                    if inner.type == "yield":
                        steps.append(Return(py_expr(syntax.named(inner)[0])))
                    inner = syntax.named(inner)[0]
                if inner.type == "call":
                    steps.extend(self.call(py_expr(inner), line, text, neutral, conditional))
        return steps

    def assignment(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return []
        steps: list[Step] = []
        if right.type == "assignment":
            steps.extend(self.assignment(right, line, text, neutral, conditional))
            right = right.child_by_field_name("right")
        value = py_expr(right)
        for part in value.walk():
            if part.kind == "call":
                steps.append(Invoke(part, line, text, neutral, conditional))
                break
        target = py_expr(left)
        if target.kind == "tuple":
            names = tuple(_target_name(a) for a in target.args)
            if value.kind == "tuple" and len(value.args) == len(names):
                steps.extend(Bind((n,), v) for n, v in zip(names, value.args, strict=True))
            else:
                steps.extend(
                    Bind((n,), Expr("index", "", (value, number(str(i)))))
                    for i, n in enumerate(names)
                )
            return steps
        if target.kind == "index":
            steps.append(Bind((_target_name(target),), None))
            return steps
        steps.append(Bind((_target_name(target),), None if neutral else value))
        return steps

    def call(self, expr: Expr, line: int, text: str, neutral: str, conditional: str) -> list[Step]:
        path = expr.callee()
        receiver, _, method = path.rpartition(".")
        positional = [a for a in expr.args[1:] if a.kind != "kw"]
        if path in ("pytest.skip", "pytest.xfail", "self.skipTest", "skip", "xfail"):
            if (
                path in ("skip", "xfail")
                and self.module.imports.get(path, _NOWHERE).module != "pytest"
            ):
                return [Invoke(expr, line, text, neutral, conditional)]
            kind = "xfail" if path.endswith("xfail") else "skip"
            if not neutral:
                self.skips.append(self.runtime_skip(kind, line, text))
            return []
        if path in ("pytest.importorskip", "importorskip"):
            what = positional[0].render() if positional else ""
            self.skips.append(Skip("importorskip", what, line, text, True))
            return []
        check = _call_check(expr, receiver, method, positional, line, text)
        if check is not None:
            return self._finish([check], neutral, conditional)
        steps: list[Step] = [Invoke(expr, line, text, neutral, conditional)]
        steps.extend(
            Invoke(a, line, text, neutral, conditional) for a in expr.args[1:] if a.kind == "call"
        )
        # A function handed over is run by whoever receives it: ``run(check)``.
        steps.extend(
            Invoke(Expr("call", "", (a,)), line, text, neutral, conditional)
            for a in expr.args[1:]
            if a.kind == "name" and a.value in self.nested
        )
        return steps

    def runtime_skip(self, kind: str, line: int, text: str) -> Skip:
        condition = self.conditions[-1] if self.conditions else ""
        if condition:
            kind = "skipif" if kind == "skip" else kind
        return Skip(kind, condition, line, text, common.is_environmental(condition))

    def _return_statement(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        children = syntax.named(node)
        if not children or neutral:
            return []
        value = py_expr(children[0])
        steps: list[Step] = []
        if value.kind == "call":
            steps.append(Invoke(value, line, text, neutral, conditional))
        steps.append(Return(value))
        return steps

    def _raise_statement(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        children = syntax.named(node)
        if not children:
            return []
        value = py_expr(children[0])
        path = value.callee() if value.kind == "call" else dotted(value)
        if path.endswith(_SKIP_EXCEPTIONS):
            if not neutral:
                self.skips.append(self.runtime_skip("skip", line, text))
            return []
        if path.endswith("AssertionError"):
            check = make_check("fail", value, None, line, text)
            return self._finish([check], neutral, conditional)
        return []

    def _if_statement(
        self,
        node: Node,
        _line: int,
        _text: str,
        neutral: str,
        conditional: str,
    ) -> list[Step]:
        condition = py_expr(node.child_by_field_name("condition"))
        rendered = condition.render()
        truth = common.constant_truth(condition)
        guard = common.guard(condition)
        steps: list[Step] = []
        dead = neutral or ("inside a branch that never runs" if truth is False else "")
        previous = self.conditions
        self.conditions = (*previous, rendered if truth is None else "")
        steps.extend(
            self.block(node.child_by_field_name("consequence"), dead, conditional or guard)
        )
        for clause in node.children_by_field_name("alternative"):
            other = neutral or ("inside a branch that never runs" if truth is True else "")
            self.conditions = (*previous, f"not ({rendered})")
            body = clause.child_by_field_name("body") or clause.child_by_field_name("consequence")
            steps.extend(self.block(body, other, conditional or guard))
        self.conditions = previous
        return steps

    def _for_statement(
        self,
        node: Node,
        _line: int,
        _text: str,
        neutral: str,
        conditional: str,
    ) -> list[Step]:
        target = py_expr(node.child_by_field_name("left"))
        names = tuple(
            _target_name(a) for a in (target.args if target.kind == "tuple" else (target,))
        )
        table = py_expr(node.child_by_field_name("right"))
        if common.never_loops(table):
            neutral = neutral or "inside a loop over nothing"
        body = self.block(node.child_by_field_name("body"), neutral, conditional)
        return [Loop(names, table, tuple(body))]

    def _while_statement(
        self,
        node: Node,
        _line: int,
        _text: str,
        neutral: str,
        conditional: str,
    ) -> list[Step]:
        condition = py_expr(node.child_by_field_name("condition"))
        if common.constant_truth(condition) is False:
            neutral = neutral or "inside a loop that never runs"
        return self.block(node.child_by_field_name("body"), neutral, conditional)

    def _try_statement(
        self,
        node: Node,
        _line: int,
        _text: str,
        neutral: str,
        conditional: str,
    ) -> list[Step]:
        handlers = [
            c for c in node.named_children if c.type in ("except_clause", "except_group_clause")
        ]
        swallowed = neutral
        if any(swallows(h) for h in handlers):
            swallowed = neutral or "failure swallowed by an except clause"
        steps = self.block(node.child_by_field_name("body"), swallowed, conditional)
        for child in node.named_children:
            if child.type in (
                "except_clause",
                "except_group_clause",
                "finally_clause",
                "else_clause",
            ):
                body = next((c for c in child.named_children if c.type == "block"), None)
                steps.extend(self.block(body, neutral, conditional))
        return steps

    def _with_statement(
        self, node: Node, line: int, text: str, neutral: str, conditional: str
    ) -> list[Step]:
        clause = next((c for c in node.named_children if c.type == "with_clause"), None)
        body = node.child_by_field_name("body")
        steps: list[Step] = []
        raising: list[Check] = []
        inner_neutral = neutral
        for item in syntax.named(clause) if clause else []:
            value = item.child_by_field_name("value")
            if value is None:
                continue
            alias = None
            if value.type == "as_pattern":
                alias = value.child_by_field_name("alias")
            expr = py_expr(value)
            path = expr.callee()
            method = path.rsplit(".", 1)[-1]
            if method in _RAISING:
                op = "warns" if "warn" in method.lower() or method == "assertLogs" else "raises"
                if method == "deprecated_call":
                    op = "warns"
                raising.append(_raises_check(op, expr.args[1:], self.body_expr(body), line, text))
                if op == "raises":
                    inner_neutral = neutral or "after the raising call inside a raises block"
            elif method == "suppress" and any(
                dotted(a).endswith(_SWALLOWING) for a in expr.args[1:]
            ):
                inner_neutral = neutral or "failure suppressed by contextlib.suppress"
            elif expr.kind == "call":
                steps.append(Invoke(expr, line, text, neutral, conditional))
            if alias is not None:
                names = syntax.named(alias)
                if names and names[0].type == "identifier" and method not in _RAISING:
                    steps.append(Bind((syntax.text(names[0]),), expr))
        steps.extend(self._finish(raising, neutral, conditional))
        steps.extend(self.block(body, inner_neutral, conditional))
        return steps

    def body_expr(self, body: Node | None) -> Expr:
        """What a ``raises`` block runs, including calls inside nested blocks."""
        parts: list[Expr] = []
        pending = list(reversed(syntax.named(body))) if body else []
        while pending:
            statement = pending.pop()
            children = syntax.named(statement)
            if statement.type == "expression_statement" and children:
                child = children[0]
                if child.type == "assignment":
                    child = child.child_by_field_name("right") or child
                parts.append(py_expr(child))
            elif statement.type not in ("function_definition", "class_definition"):
                pending.extend(reversed(children))
        if len(parts) == 1:
            return parts[0]
        return Expr("other", "block", tuple(parts))

    def _function_definition(
        self,
        node: Node,
        line: int,
        _text: str,
        _neutral: str,
        _conditional: str,
    ) -> list[Step]:
        function = self.module.function(node, line, ())
        function.nested = True
        self.nested.add(function.name)
        self.module.result.functions.setdefault(function.name, function)
        return []

    def _match_statement(
        self,
        node: Node,
        _line: int,
        _text: str,
        neutral: str,
        conditional: str,
    ) -> list[Step]:
        steps: list[Step] = []
        body = node.child_by_field_name("body")
        for case in syntax.named(body) if body else []:
            steps.extend(self.block(case.child_by_field_name("consequence"), neutral, conditional))
        return steps


def _target_name(expr: Expr) -> str:
    """Environment key of an assignment target; ``cls.x`` and ``self.x`` are one."""
    while expr.kind == "index":
        expr = expr.args[0]
    rendered = expr.render()
    return "self." + rendered[4:] if rendered.startswith("cls.") else rendered


def swallows(handler: Node) -> bool:
    value = handler.child_by_field_name("value")
    if value is None:
        value = next((c for c in syntax.named(handler) if c.type != "block"), None)
    if value is not None:
        caught = py_expr(value)
        types = caught.args if caught.kind == "tuple" else (caught,)
        if not any(dotted(t).rsplit(".", 1)[-1] in _SWALLOWING for t in types):
            return False
    body = next((c for c in handler.named_children if c.type == "block"), None)
    if body is None:
        return True
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type in ("raise_statement", "assert_statement"):
            return False
        if node.type == "call":
            path = syntax.text(node.child_by_field_name("function"))
            if path.endswith(("fail", "skip", "xfail")) or path.startswith("self.assert"):
                return False
        pending.extend(node.named_children)
    return True


_NOWHERE = Imported("", "")
_RAISING = frozenset(
    {
        "raises", "warns", "deprecated_call", "assertRaises", "assertRaisesRegex", "assertWarns",
        "assertWarnsRegex", "assertLogs", "assertNoLogs",
    }
)  # fmt: skip

_UNITTEST_COMPARE = {
    "assertEqual": "==", "assertEquals": "==", "assertListEqual": "==", "assertDictEqual": "==",
    "assertSetEqual": "==", "assertTupleEqual": "==", "assertSequenceEqual": "==",
    "assertMultiLineEqual": "==", "assertNotEqual": "!=", "assertIs": "is", "assertIsNot": "is not",
    "assertIn": "in", "assertNotIn": "not in", "assertGreater": ">", "assertGreaterEqual": ">=",
    "assertLess": "<", "assertLessEqual": "<=",
}  # fmt: skip
_MOCK = {
    "assert_called": "called", "assert_called_once": "called_once",
    "assert_called_with": "called_with", "assert_called_once_with": "called_once_with",
    "assert_any_call": "called_with", "assert_has_calls": "called_with",
    "assert_not_called": "not_called", "assert_awaited": "called",
    "assert_awaited_once": "called_once", "assert_awaited_with": "called_with",
    "assert_awaited_once_with": "called_once_with", "assert_any_await": "called_with",
    "assert_has_awaits": "called_with", "assert_not_awaited": "not_called",
}  # fmt: skip


def _raises_check(
    op: str, args: tuple[Expr, ...], body: Expr, line: int, text: str, regex: int = 1
) -> Check:
    positional = [a for a in args if a.kind != "kw"]
    keywords = {a.value: a.args[0] for a in args if a.kind == "kw"}
    exception = positional[0] if positional else keywords.get("expected_exception", NONE)
    match = keywords.get("match")
    if match is None and len(positional) > regex and positional[regex].kind == "str":
        match = positional[regex]
    types = exception.args if exception.kind == "tuple" else (exception,)
    broad = any(
        dotted(t).rsplit(".", 1)[-1] in ("Exception", "BaseException", "Warning") for t in types
    )
    strength = 40 if broad else 90
    if match is not None:
        strength += 10
    return make_check(
        op,
        body,
        exception,
        line,
        text,
        strength=strength if op == "raises" else strength // 2 + 5,
        extra=match.render() if match is not None else "",
    )


def _call_check(
    expr: Expr, receiver: str, method: str, args: list[Expr], line: int, text: str
) -> Check | None:
    """A check for the assertion calls whose meaning is fixed by their library."""
    path = expr.callee()
    if path in ("pytest.fail", "self.fail", "fail"):
        return make_check("fail", expr, None, line, text)
    if path in ("pytest.raises", "pytest.warns") or method in (
        "assertRaises",
        "assertWarns",
        "assertRaisesRegex",
        "assertWarnsRegex",
    ):
        if len(args) < 2:
            return None
        op = "warns" if "warn" in method.lower() else "raises"
        rest = args[2:] if "Regex" in method else args[1:]
        body = Expr("call", "", tuple(rest)) if rest else NONE
        return _raises_check(
            op, tuple(args[:2] if "Regex" in method else args[:1]), body, line, text
        )
    if receiver and method in _MOCK:
        target = expr.args[0].args[0]
        arguments = Expr("tuple", "", expr.args[1:])
        return make_check(
            _MOCK[method],
            target,
            arguments,
            line,
            text,
            extra=method if method.endswith(("call", "calls", "await", "awaits")) else "",
        )
    if receiver not in ("self", "cls", "", "tc", "test_case", "testcase"):
        return None
    if method in _UNITTEST_COMPARE and len(args) >= 2:
        op = _UNITTEST_COMPARE[method]
        checks = common.comparison(op, args[0], args[1], line, text, False)
        return checks[0] if len(checks) == 1 else make_check("eq", args[0], args[1], line, text)
    if method == "assertCountEqual" and len(args) >= 2:
        return make_check("contains", args[0], args[1], line, text, strength=80)
    if method in ("assertTrue", "assert_") and args:
        return _single(common.truthiness(args[0], line, text, False), args[0], line, text)
    if method == "assertFalse" and args:
        return _single(common.truthiness(args[0], line, text, True), args[0], line, text)
    if method == "assertIsNone" and args:
        return make_check("is_none", args[0], NONE, line, text)
    if method == "assertIsNotNone" and args:
        return make_check("not_none", args[0], NONE, line, text)
    if method in ("assertIsInstance", "assertNotIsInstance") and len(args) >= 2:
        return make_check("isinstance", args[0], args[1], line, text, negated="Not" in method)
    if method in ("assertRegex", "assertNotRegex", "assertRegexpMatches") and len(args) >= 2:
        return make_check("match", args[0], args[1], line, text, negated="Not" in method)
    if (
        method in ("assertAlmostEqual", "assertAlmostEquals", "assertNotAlmostEqual")
        and len(args) >= 2
    ):
        keywords = {a.value: a.args[0].number() for a in expr.args[1:] if a.kind == "kw"}
        places = args[2].number() if len(args) > 2 else keywords.get("places")
        delta = keywords.get("delta")
        tolerance = delta if delta is not None else 0.5 * 10 ** -(7 if places is None else places)
        if "Not" in method:
            return make_check("ne", args[0], args[1], line, text)
        a, b = (args[1], args[0]) if args[0].is_literal() else (args[0], args[1])
        return common.approx(a, b, line, text, tolerance)
    return None


def _single(checks: list[Check], value: Expr, line: int, text: str) -> Check:
    return checks[0] if len(checks) == 1 else make_check("truthy", value, None, line, text)


class _Module:
    def __init__(self, ir: ModuleIR) -> None:
        self.ir = ir
        self.result = TestModule(ir.path, "python", syntax_error=ir.has_syntax_error)
        self.imports = self.result.imports
        self.module_skips: list[Skip] = []
        self.dropped: dict[str, str] = {}  # test name -> why the module hides it
        self.module_setup: list[Step] = []
        self.classes: dict[str, tuple[list[Step], list[Skip], list[str]]] = {}

    def function(self, node: Node, first_line: int, decorators: tuple[Expr, ...]) -> Function:
        name = syntax.text(node.child_by_field_name("name"))
        body = _Body(self)
        steps = tuple(body.block(node.child_by_field_name("body")))
        return Function(
            name,
            _parameters(node),
            steps,
            first_line,
            syntax.end_line(node),
            tuple(body.skips),
            tuple(dotted(d) if d.kind != "call" else d.callee() for d in decorators),
            common.normal_text(node.child_by_field_name("body") or node),
            asynchronous=any(c.type == "async" for c in node.children),
            generator=_yields(node),
        )

    # -- module level --------------------------------------------------------

    def walk(self, node: Node) -> None:
        for child in syntax.named(node):
            kind = child.type
            if kind == "import_statement":
                self.import_(child)
            elif kind == "import_from_statement":
                self.import_from(child)
            elif kind == "decorated_definition":
                self.decorated(child)
            elif kind == "function_definition":
                self.module_function(child, child, ())
            elif kind == "class_definition":
                self.class_(child, child, (), "", [], [], True)
            elif kind == "expression_statement":
                self.module_expression(child)
            elif kind == "if_statement":
                self.module_if(child)
            elif kind == "delete_statement":
                for name in syntax.named(child):
                    self.dropped[syntax.text(name)] = "deleted from the module"
            elif kind in (
                "try_statement",
                "with_statement",
                "block",
                "else_clause",
                "except_clause",
                "finally_clause",
            ):
                self.walk(child)

    def import_(self, node: Node) -> None:
        for name in node.children_by_field_name("name"):
            module = dotted_name(name)
            if name.type == "aliased_import":
                self.imports[syntax.text(name.child_by_field_name("alias"))] = Imported(module, "")
            else:
                top = module.split(".")[0]
                self.imports[top] = Imported(top, "")
                self.imports[module] = Imported(module, "")

    def import_from(self, node: Node) -> None:
        module, level = source_module(node)
        for name in node.children_by_field_name("name"):
            if name.type == "aliased_import":
                original = syntax.text(name.child_by_field_name("name"))
                local = syntax.text(name.child_by_field_name("alias"))
            else:
                original = local = syntax.text(name)
            self.imports[local] = Imported(module, original, level)

    def module_expression(self, node: Node) -> None:
        line, text = syntax.start_line(node), common.snippet(node)
        for child in syntax.named(node):
            if child.type == "assignment":
                left = syntax.text(child.child_by_field_name("left"))
                value = py_expr(child.child_by_field_name("right"))
                if left == "pytestmark":
                    self.module_skips.extend(self.marks(value, line, text))
                elif left == "__test__" and value == FALSE:
                    self.module_skips.append(Skip("uncollected", "__test__ = False", line, text))
                elif left.endswith(".__test__") and value == FALSE:
                    self.dropped[left.removesuffix(".__test__")] = "__test__ = False"
                elif left.isidentifier():
                    self.result.constants[left] = value
                    if value.kind == "call" and value.callee().endswith("importorskip"):
                        self.module_skips.append(
                            Skip(
                                "importorskip",
                                value.args[1].render() if len(value.args) > 1 else "",
                                line,
                                text,
                                True,
                            )
                        )
                    self.module_setup.append(Bind((left,), value))
            elif child.type == "call":
                expr = py_expr(child)
                path = expr.callee()
                if path in ("pytest.importorskip", "importorskip"):
                    what = expr.args[1].render() if len(expr.args) > 1 else ""
                    self.module_skips.append(Skip("importorskip", what, line, text, True))
                elif path == "pytest.skip":
                    self.module_skips.append(Skip("skip", "", line, text))

    def module_if(self, node: Node) -> None:
        test = py_expr(node.child_by_field_name("condition"))
        condition, truth = test.render(), common.constant_truth(test)
        if "__name__" in condition:
            return
        known = len(self.result.tests)
        body = node.child_by_field_name("consequence")
        if body is not None:
            self.guarded_walk(body, node, condition if truth is not True else "")
        # A test defined under a condition does not exist without it.
        guarded = common.guard(test)
        for case in self.result.tests[known:]:
            if guarded or truth is False:
                line, text = syntax.start_line(node), common.snippet(node)
                skip = Skip("skipif" if guarded else "skip", f"not ({guarded})" if guarded else "",
                            line, text)  # fmt: skip
                case.skips = (*case.skips, skip)
        for clause in node.children_by_field_name("alternative"):
            self.guarded_walk(clause, node, f"not ({condition})" if truth is not False else "")

    def guarded_walk(self, body: Node, statement: Node, condition: str) -> None:
        """Walk a branch in which a skip of the whole module depends on ``condition``."""
        start = len(self.module_skips)
        self.walk(body)
        for index, skip in enumerate(self.module_skips[start:], start):
            if skip.kind == "skip" and condition:
                self.module_skips[index] = replace(
                    skip,
                    kind="skipif",
                    condition=condition,
                    snippet=common.snippet(statement),
                    environmental=common.is_environmental(condition),
                )

    def marks(self, value: Expr, line: int, text: str) -> list[Skip]:
        items = value.args if value.kind in ("list", "tuple") else (value,)
        found = (mark_skip(i, line, text, self.result.constants) for i in items)
        return [s for s in found if s is not None]

    def decorators(self, node: Node) -> list[tuple[Expr, int, str]]:
        return [
            (py_expr(syntax.named(c)[0]), syntax.start_line(c), common.snippet(c))
            for c in node.named_children
            if c.type == "decorator" and syntax.named(c)
        ]

    def decorated(self, node: Node) -> None:
        definition = node.child_by_field_name("definition")
        if definition is None:
            return
        decorators = self.decorators(node)
        if definition.type == "class_definition":
            self.class_(definition, node, decorators, "", [], [], True)
        else:
            self.module_function(definition, node, decorators)

    def module_function(
        self, node: Node, outer: Node, decorators: Sequence[tuple[Expr, int, str]]
    ) -> None:
        name = syntax.text(node.child_by_field_name("name"))
        first = syntax.start_line(outer)
        function = self.function(node, first, tuple(d for d, _, _ in decorators))
        if any(d.rsplit(".", 1)[-1] == "fixture" for d in function.decorators):
            self.result.fixtures[_fixture_name(decorators, name)] = function
        elif name.startswith("test"):
            self.result.tests.append(
                self.test(function, name, name, outer, decorators, [], [], True)
            )
        elif name in _SETUP_HOOKS:
            self.module_setup.extend(function.steps)
        else:
            self.result.functions[name] = function

    def test(
        self,
        function: Function,
        qualname: str,
        name: str,
        outer: Node,
        decorators: Sequence[tuple[Expr, int, str]],
        outer_skips: list[Skip],
        outer_rows: list[tuple[Expr, int, str]],
        collected: bool,
    ) -> TestCase:
        skips = [*outer_skips, *function.skips]
        fixtures: list[str] = []
        property_based = False
        marks: list[str] = []
        uncollected = "is a generator" if function.generator else ""
        parametrize = list(outer_rows)
        for expr, line, text in decorators:
            path = expr.callee() if expr.kind == "call" else dotted(expr)
            last = path.rsplit(".", 1)[-1]
            if last == "parametrize":
                parametrize.append((expr, line, text))
            elif last == "usefixtures":
                fixtures.extend(a.value for a in expr.args[1:] if a.kind == "str")
            elif last in ("given", "rule", "invariant"):
                property_based = True
            elif (skip := mark_skip(expr, line, text, self.result.constants)) is not None:
                skips.append(skip)
            elif ".mark." in f".{path}":
                marks.append(last)
            elif self.never_calls(path):
                uncollected = f"@{path} never calls it"
        rows, row_skips = self.rows(parametrize)
        params = tuple(p for p in function.params if p not in ("self", "cls"))
        return TestCase(
            path=self.result.path,
            qualname=qualname,
            name=name,
            line=function.line,
            end_line=function.end_line,
            snippet=common.snippet(outer),
            steps=function.steps,
            params=params,
            rows=rows,
            skips=(*skips, *row_skips),
            fixtures=tuple(fixtures),
            collected=collected,
            uncollected=uncollected,
            asynchronous=function.asynchronous,
            marks=tuple(marks),
            property_based=property_based,
            body=function.body,
        )

    def never_calls(self, name: str) -> bool:
        """A decorator of this module that drops the function it is given."""
        function = self.result.functions.get(name)
        if function is None or len(function.params) != 1:
            return False
        parameter = function.params[0]
        body = re.sub(rf"\bwraps \( {re.escape(parameter)} \)", "", function.body)
        return parameter not in re.findall(r"\w+", body)

    def rows(
        self, decorators: Sequence[tuple[Expr, int, str]]
    ) -> tuple[tuple[dict[str, Expr], ...] | None, list[Skip]]:
        tables: list[list[tuple[dict[str, Expr], list[Skip]]]] = []
        for expr, line, _ in decorators:
            args = [a for a in expr.args[1:] if a.kind != "kw"]
            keywords = {a.value: a.args[0] for a in expr.args[1:] if a.kind == "kw"}
            names_expr = args[0] if args else keywords.get("argnames", NONE)
            values = args[1] if len(args) > 1 else keywords.get("argvalues", NONE)
            if names_expr.kind == "str":
                names = [n.strip() for n in names_expr.value.split(",") if n.strip()]
            else:
                names = [a.value for a in names_expr.args if a.kind == "str"]
            if values.kind == "name":
                values = self.result.constants.get(values.value, values)
            if values.kind not in ("list", "tuple") or not names:
                continue
            table: list[tuple[dict[str, Expr], list[Skip]]] = []
            for value in values.args[:MAX_ROWS]:
                marks: list[Skip] = []
                if value.kind == "call" and value.callee().rsplit(".", 1)[-1] == "param":
                    for keyword in value.args[1:]:
                        if keyword.kind == "kw" and keyword.value == "marks":
                            marks = self.marks(keyword.args[0], line, value.render()[:200])
                    cells = tuple(a for a in value.args[1:] if a.kind != "kw")
                    value = cells[0] if len(names) == 1 and cells else Expr("tuple", "", cells)
                if len(names) == 1:
                    table.append(({names[0]: value}, marks))
                elif value.kind in ("tuple", "list") and len(value.args) == len(names):
                    table.append((dict(zip(names, value.args, strict=True)), marks))
                else:
                    table.append(
                        (
                            {
                                n: Expr("index", "", (value, number(str(i))))
                                for i, n in enumerate(names)
                            },
                            marks,
                        )
                    )
            tables.append(table)
        if not tables:
            return None, []
        rows: list[dict[str, Expr]] = []
        skips: list[Skip] = []
        for combination in itertools.islice(itertools.product(*tables), MAX_ROWS):
            row: dict[str, Expr] = {}
            for cells, marks in combination:
                row.update(cells)
                skips.extend(replace(m, row=len(rows)) for m in marks)
            rows.append(row)
        return tuple(rows), skips

    # -- classes --------------------------------------------------------------

    def class_(
        self,
        node: Node,
        _outer: Node,
        decorators: Sequence[tuple[Expr, int, str]],
        prefix: str,
        outer_skips: list[Skip],
        outer_rows: list[tuple[Expr, int, str]],
        outer_collected: bool,
    ) -> None:
        name = syntax.text(node.child_by_field_name("name"))
        qualname = f"{prefix}{name}"
        superclasses = node.child_by_field_name("superclasses")
        bases = [
            dotted(py_expr(b))
            for b in (syntax.named(superclasses) if superclasses else [])
            if b.type != "keyword_argument"
        ]
        setup: list[Step] = []
        skips = list(outer_skips)
        helpers: list[str] = []
        for base in bases:
            if base in self.classes:
                inherited_setup, inherited_skips, inherited_helpers = self.classes[base]
                setup.extend(inherited_setup)
                skips.extend(inherited_skips)
                helpers.extend(inherited_helpers)
        rows = list(outer_rows)
        for expr, line, text in decorators:
            path = expr.callee() if expr.kind == "call" else dotted(expr)
            if path.endswith("parametrize"):
                rows.append((expr, line, text))
            elif (skip := mark_skip(expr, line, text, self.result.constants)) is not None:
                skips.append(skip)
        collected = outer_collected and (
            name.startswith("Test") or any(b and b != "object" for b in bases)
        )
        body = node.child_by_field_name("body")
        members = syntax.named(body) if body else []
        for child in members:
            if child.type != "expression_statement":
                continue
            line, text = syntax.start_line(child), common.snippet(child)
            for part in syntax.named(child):
                if part.type != "assignment":
                    continue
                left = syntax.text(part.child_by_field_name("left"))
                value = py_expr(part.child_by_field_name("right"))
                if left == "pytestmark":
                    skips.extend(self.marks(value, line, text))
                elif left == "__test__" and value == FALSE:
                    collected = False
                elif left.isidentifier():
                    setup.append(Bind((f"self.{left}",), value))
        tests: list[tuple[Function, Node, list[tuple[Expr, int, str]]]] = []
        plain = not any(b.rsplit(".", 1)[-1].endswith("TestCase") for b in bases)
        initialised = False
        for child in members:
            definition, found = child, []
            if child.type == "decorated_definition":
                definition = child.child_by_field_name("definition") or child
                found = self.decorators(child)
            if definition.type == "class_definition":
                self.class_(definition, child, found, f"{qualname}.", skips, rows, collected)
                continue
            if definition.type != "function_definition":
                continue
            method = syntax.text(definition.child_by_field_name("name"))
            initialised |= method in ("__init__", "__new__")
            function = self.function(
                definition, syntax.start_line(child), tuple(d for d, _, _ in found)
            )
            if any(d.rsplit(".", 1)[-1] == "fixture" for d in function.decorators):
                self.result.fixtures[_fixture_name(found, method)] = function
            elif method in _SETUP_HOOKS:
                setup.extend(function.steps)
                skips.extend(function.skips)
            elif method.startswith("test"):
                tests.append((function, child, found))
            else:
                self.result.functions[f"{qualname}.{method}"] = function
                self.result.functions.setdefault(method, function)
                helpers.append(method)
        self.classes[name] = (setup, skips, helpers)
        for function, child, found in tests:
            case = self.test(
                function,
                f"{qualname}.{function.name}",
                function.name,
                child,
                found,
                skips,
                rows,
                collected,
            )
            case.setup = tuple(setup)
            case.owner = qualname
            if initialised and plain and all(b in self.classes or b == "object" for b in bases):
                case.uncollected = f"{name} has an __init__"
            self.result.tests.append(case)


def _yields(node: Node) -> bool:
    """Whether calling the function only creates a generator."""
    pending = [node.child_by_field_name("body")]
    while pending:
        current = pending.pop()
        if current is None:
            continue
        if current.type == "yield":
            return True
        pending.extend(
            c for c in current.named_children
            if c.type not in ("function_definition", "lambda", "class_definition")
        )  # fmt: skip
    return False


def _fixture_name(decorators: Sequence[tuple[Expr, int, str]], default: str) -> str:
    for expr, _, _ in decorators:
        for keyword in expr.args[1:] if expr.kind == "call" else ():
            if keyword.kind == "kw" and keyword.value == "name" and keyword.args[0].kind == "str":
                return keyword.args[0].value
    return default


def _parameters(node: Node) -> tuple[str, ...]:
    parameters = node.child_by_field_name("parameters")
    names = []
    for child in syntax.named(parameters) if parameters else []:
        target = child
        if child.type in ("default_parameter", "typed_default_parameter"):
            target = child.child_by_field_name("name") or child
        elif child.type == "typed_parameter" and syntax.named(child):
            target = syntax.named(child)[0]
        if target.type == "identifier":
            names.append(syntax.text(target))
    return tuple(names)


def extract(ir: ModuleIR) -> TestModule:
    module = _Module(ir)
    module.walk(ir.tree.root_node)  # type: ignore[attr-defined]
    module.result.skips = module.module_skips
    for test in module.result.tests:
        test.skips = (*module.module_skips, *test.skips)
        test.setup = (*module.module_setup, *test.setup)
        test.uncollected = test.uncollected or module.dropped.get(test.owner or test.name, "")
    last = {t.qualname: t for t in module.result.tests}
    for test in module.result.tests:
        # Python keeps only the last of two definitions with one name.
        if last[test.qualname] is not test and not test.skips and not last[test.qualname].skips:
            test.uncollected = "a later definition has the same name"
        if test.uncollected:
            test.collected = False
    return module.result


class _Imports(_Module):
    """Follows the module-level statements for the names they import, and nothing else."""

    def module_function(
        self, node: Node, outer: Node, decorators: Sequence[tuple[Expr, int, str]]
    ) -> None:
        pass

    def class_(
        self,
        node: Node,
        _outer: Node,
        decorators: Sequence[tuple[Expr, int, str]],
        prefix: str,
        outer_skips: list[Skip],
        outer_rows: list[tuple[Expr, int, str]],
        outer_collected: bool,
    ) -> None:
        pass

    def decorated(self, node: Node) -> None:
        pass

    def module_expression(self, node: Node) -> None:
        pass


def imports(ir: ModuleIR) -> dict[str, Imported]:
    """``extract(ir).imports`` without reading the definitions."""
    module = _Imports(ir)
    module.walk(ir.tree.root_node)  # type: ignore[attr-defined]
    return module.imports
