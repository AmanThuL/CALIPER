"""Lower a TypeScript or JavaScript module into its tests, helpers and skip markers.

Covers the jest, vitest, mocha + chai, node:test, supertest and Playwright idioms.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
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

UNDEFINED = Expr("none", "undefined")
_MAX_DEPTH = 60
_MAX_ROWS = 200

_TESTS = frozenset({"it", "test", "specify", "xit", "xtest", "xspecify", "fit"})
_SUITES = frozenset({"describe", "context", "suite", "xdescribe", "xcontext", "fdescribe"})
_HOOKS = frozenset({"beforeEach", "beforeAll", "afterEach", "afterAll", "before", "after"})
_MODIFIERS = frozenset(
    {
        "skip", "only", "todo", "each", "concurrent", "sequential", "failing", "fails",
        "skipIf", "runIf", "for", "describe", "serial", "parallel", "fixme", "slow", "shuffle",
    }
)  # fmt: skip
_FUNCTION_TYPES = frozenset(
    {"arrow_function", "function_expression", "function_declaration", "function",
     "generator_function", "generator_function_declaration"}
)  # fmt: skip
_TRANSPARENT = frozenset(
    {"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression",
     "await_expression", "type_assertion"}
)  # fmt: skip
_PROMISED = frozenset(
    {"throwsAsync", "notThrowsAsync", "rejects", "doesNotReject"}
)  # assertions that return a promise
_TIMERS = frozenset({"setTimeout", "setImmediate", "setInterval", "queueMicrotask"})
_WAITED = re.compile(r"expect\.(assertions|hasAssertions)|[Ff]akeTimers|\btick\b|\bclock\b")
_BINARY = {"===": "==", "!==": "!=", "&&": "and", "||": "or"}

# Words of a chai/jest chain that carry no assertion on their own.
_LINKS = frozenset(
    {"to", "be", "been", "is", "that", "which", "and", "has", "have", "with", "at", "of", "same",
     "does", "still", "also", "should", "resolves", "rejects", "not", "deep", "nested", "own",
     "ordered", "any", "all", "itself", "eventually", "soft", "poll", "strict"}
)  # fmt: skip


def _template_text(node: Node) -> str | None:
    if any(c.type == "template_substitution" for c in node.named_children):
        return None
    return syntax.text(node)[1:-1]


def js_expr(node: Node | None, depth: int = 0) -> Expr:
    if node is None:
        return UNDEFINED
    if depth > _MAX_DEPTH:
        return Expr("tok", common.normal_text(node))
    kind = node.type
    inner = depth + 1

    def sub(child: Node | None) -> Expr:
        return js_expr(child, inner)

    def field(name: str) -> Expr:
        return sub(node.child_by_field_name(name))

    if kind in ("identifier", "property_identifier", "private_property_identifier", "this"):
        return Expr("name", syntax.text(node))
    if kind == "member_expression":
        return Expr("attr", syntax.text(node.child_by_field_name("property")), (field("object"),))
    if kind == "subscript_expression":
        return Expr("index", "", (field("object"), field("index")))
    if kind in ("call_expression", "new_expression"):
        function = field("function" if kind == "call_expression" else "constructor")
        arguments = node.child_by_field_name("arguments")
        if arguments is None:
            args: tuple[Expr, ...] = ()
        elif arguments.type == "template_string":
            args = (sub(arguments),)
        else:
            args = tuple(sub(a) for a in syntax.named(arguments))
        return Expr("call", "new" if kind == "new_expression" else "", (function, *args))
    if kind == "string":
        content = syntax.text(node)[1:-1]
        return Expr("str", content.replace("\\'", "'").replace('\\"', '"'))
    if kind == "template_string":
        plain = _template_text(node)
        if plain is not None:
            return Expr("str", plain)
        parts = tuple(
            sub(syntax.named(c)[0])
            if c.type == "template_substitution"
            else Expr("str", syntax.text(c))
            for c in node.named_children
            if c.type == "string_fragment"
            or (c.type == "template_substitution" and syntax.named(c))
        )
        return Expr("other", "template", parts)
    if kind == "number":
        return number(syntax.text(node))
    if kind == "true":
        return TRUE
    if kind == "false":
        return FALSE
    if kind == "null":
        return NONE
    if kind == "undefined":
        return UNDEFINED
    if kind == "array":
        return Expr("list", "", tuple(sub(c) for c in syntax.named(node)))
    if kind == "object":
        items = []
        for child in syntax.named(node):
            if child.type == "pair":
                key = child.child_by_field_name("key")
                label = sub(key)
                if label.kind == "name":
                    label = Expr("str", label.value)
                items.append(Expr("pair", "", (label, sub(child.child_by_field_name("value")))))
            elif child.type == "shorthand_property_identifier":
                word = syntax.text(child)
                items.append(Expr("pair", "", (Expr("str", word), Expr("name", word))))
            else:
                items.append(sub(child))
        return Expr("dict", "", tuple(items))
    if kind == "unary_expression":
        op = syntax.text(node.child_by_field_name("operator"))
        argument = field("argument")
        if op == "!":
            return Expr("op", "not", (argument,))
        if op == "-" and argument.kind == "num":
            return Expr("op", "-", (argument,))
        return Expr("op", op, (argument,))
    if kind == "binary_expression":
        op = syntax.text(node.child_by_field_name("operator"))
        return Expr("op", _BINARY.get(op, op), (field("left"), field("right")))
    if kind in _TRANSPARENT:
        children = syntax.named(node)
        return sub(children[0]) if children else UNDEFINED
    if kind in _FUNCTION_TYPES:
        body = node.child_by_field_name("body")
        if body is None:
            return UNDEFINED
        if body.type != "statement_block":
            return sub(body)
        parts = tuple(
            sub(syntax.named(s)[0])
            for s in syntax.named(body)
            if s.type in ("expression_statement", "return_statement") and syntax.named(s)
        )
        return parts[0] if len(parts) == 1 else Expr("other", "block", parts)
    children = syntax.named(node)
    if not children:
        return Expr("tok", syntax.text(node))
    return Expr("other", kind, tuple(sub(c) for c in children))


@dataclass
class _Segment:
    name: str
    args: list[Node] | None  # None: a property access
    node: Node


def _arguments(node: Node) -> list[Node]:
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return []
    if arguments.type == "template_string":
        return [arguments]
    return syntax.named(arguments)


def _flatten(node: Node) -> tuple[Node, list[_Segment]]:
    """Split ``root.a.b(x).c`` into ``root`` and its member/call segments."""
    segments: list[_Segment] = []
    while True:
        if node.type == "member_expression":
            segments.append(_Segment(syntax.text(node.child_by_field_name("property")), None, node))
            node = node.child_by_field_name("object") or node
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type != "member_expression":
                break
            segments.append(
                _Segment(
                    syntax.text(function.child_by_field_name("property")), _arguments(node), node
                )
            )
            node = function.child_by_field_name("object") or node
        elif node.type in _TRANSPARENT and syntax.named(node):
            node = syntax.named(node)[0]
        else:
            break
    segments.reverse()
    return node, segments


def _root_name(node: Node) -> tuple[str, list[Node] | None]:
    if node.type in ("identifier", "this"):
        return syntax.text(node), None
    if node.type == "call_expression":
        function = node.child_by_field_name("function")
        if function is not None and function.type == "identifier":
            return syntax.text(function), _arguments(node)
    return "", None


_MATCHERS = {
    "toBe": "eq", "toEqual": "eq", "toStrictEqual": "strict_eq", "equal": "eq", "equals": "eq",
    "eq": "eq", "eql": "eq", "eqls": "eq", "is": "eq",
    "toContain": "contains", "toContainEqual": "contains", "include": "contains",
    "includes": "contains", "contain": "contains", "contains": "contains", "string": "contains",
    "members": "contains", "oneOf": "contains", "toBeOneOf": "contains", "toMatchObject": "contains",
    "toMatch": "match", "match": "match", "matches": "match",
    "toBeCloseTo": "approx", "closeTo": "approx", "approximately": "approx",
    "toBeGreaterThan": "cmp>", "above": "cmp>", "greaterThan": "cmp>", "gt": "cmp>",
    "toBeGreaterThanOrEqual": "cmp>=", "least": "cmp>=", "gte": "cmp>=",
    "toBeLessThan": "cmp<", "below": "cmp<", "lessThan": "cmp<", "lt": "cmp<",
    "toBeLessThanOrEqual": "cmp<=", "most": "cmp<=", "lte": "cmp<=",
    "toBeInstanceOf": "isinstance", "instanceOf": "isinstance", "instanceof": "isinstance",
    "a": "isinstance", "an": "isinstance", "toBeTypeOf": "isinstance",
    "toBeTruthy": "truthy", "ok": "truthy", "toBeFalsy": "falsy",
    "toBeNull": "is_none", "null": "is_none", "toBeUndefined": "is_none", "undefined": "is_none",
    "toBeDefined": "not_none", "exist": "not_none", "exists": "not_none",
    "toBeNaN": "eq", "NaN": "eq", "true": "eq", "false": "eq", "empty": "eq",
    "toHaveLength": "eq", "lengthOf": "eq", "length": "eq",
    "toHaveProperty": "property", "property": "property", "keys": "property", "key": "property",
    "toThrow": "raises", "toThrowError": "raises", "throw": "raises", "throws": "raises",
    "Throw": "raises",
    "toMatchSnapshot": "snapshot", "toMatchInlineSnapshot": "snapshot",
    "toThrowErrorMatchingSnapshot": "snapshot", "toThrowErrorMatchingInlineSnapshot": "snapshot",
    "matchSnapshot": "snapshot", "toMatchImageSnapshot": "snapshot",
    "toMatchFileSnapshot": "snapshot",
    "toHaveBeenCalled": "called", "toBeCalled": "called", "called": "called",
    "toHaveBeenCalledOnce": "called_once", "calledOnce": "called_once",
    "toHaveBeenCalledTimes": "call_count", "toBeCalledTimes": "call_count",
    "callCount": "call_count", "toHaveBeenCalledWith": "called_with",
    "toBeCalledWith": "called_with", "calledWith": "called_with",
    "toHaveBeenLastCalledWith": "called_with", "lastCalledWith": "called_with",
    "toHaveBeenNthCalledWith": "called_with", "toHaveBeenCalledOnceWith": "called_once_with",
    "toHaveBeenCalledExactlyOnceWith": "called_once_with", "calledOnceWith": "called_once_with",
    "toHaveBeenCalledOnceWithExactly": "called_once_with",
}  # fmt: skip
# chai assertions that are bare property accesses.
_PROPERTY_MATCHERS = frozenset(
    {"true", "false", "null", "undefined", "NaN", "ok", "exist", "exists", "empty", "called",
     "calledOnce"}
)  # fmt: skip
_ASSERT_FUNCTIONS = {
    "equal": "eq", "strictEqual": "strict_eq", "deepEqual": "eq", "deepStrictEqual": "strict_eq",
    "is": "eq", "same": "eq", "strictSame": "strict_eq", "notEqual": "ne", "notStrictEqual": "ne",
    "notDeepEqual": "ne", "notDeepStrictEqual": "ne", "not": "ne", "include": "contains",
    "includes": "contains", "match": "match", "doesNotMatch": "match", "instanceOf": "isinstance",
    "typeOf": "isinstance", "lengthOf": "eq", "closeTo": "approx", "approximately": "approx",
    "like": "contains", "regex": "match", "notRegex": "match",
    "isAbove": "cmp>", "isAtLeast": "cmp>=", "isBelow": "cmp<", "isAtMost": "cmp<=",
}  # fmt: skip
_ASSERT_UNARY = {
    "ok": "truthy", "isOk": "truthy", "assert": "truthy", "notOk": "falsy", "isNotOk": "falsy",
    "isNull": "is_none", "isUndefined": "is_none", "isNotNull": "not_none", "isDefined": "not_none",
    "exists": "not_none", "true": "truthy", "truthy": "truthy", "falsy": "falsy", "false": "falsy",
}  # fmt: skip
_NEGATED = {
    "eq": "ne", "strict_eq": "ne", "ne": "eq", "is_none": "not_none", "not_none": "is_none",
    "truthy": "falsy", "falsy": "truthy", "called": "not_called", "raises": "no_raise",
}  # fmt: skip


def _exception_check(
    subject: Expr, expected: Expr | None, pattern: Node | None, line: int, text: str, extra: str
) -> Check:
    strength, match = 40, extra
    value = expected
    if pattern is not None and value is not None:
        if pattern.type in ("string", "template_string", "regex"):
            strength, match = 100, value.render()
        elif pattern.type == "object":
            strength = 100
        elif dotted(value) not in ("Error", "Exception"):
            strength = 90
    return make_check("raises", subject, value, line, text, strength=strength, extra=match)


def matcher_check(
    name: str, subject: Expr, args: list[Node], negated: bool, line: int, text: str, modifier: str
) -> list[Check]:
    """The check(s) a matcher of an ``expect`` chain stands for."""
    values = [js_expr(a) for a in args]
    first = values[0] if values else None
    op = _MATCHERS.get(name)
    expected = first
    fields: dict = {}
    if op is None:
        op, expected = name, Expr("tuple", "", tuple(values))
    elif op.startswith("cmp"):
        fields["bound"] = op[3:]
        op = "cmp"
    elif name in ("true", "false"):
        expected = TRUE if name == "true" else FALSE
    elif name in ("toBeNaN", "NaN"):
        expected = Expr("name", "NaN")
    elif name == "empty":
        subject, expected = Expr("attr", "length", (subject,)), number("0")
    elif name in ("toHaveLength", "lengthOf", "length"):
        subject = Expr("attr", "length", (subject,))
    elif name in ("toBeUndefined", "undefined"):
        expected = UNDEFINED
    elif name in ("toBeNull", "null"):
        expected = NONE
    elif op == "approx":
        digits = values[1].number() if len(values) > 1 else None
        if name == "toBeCloseTo":
            fields["tolerance"] = 0.5 * 10 ** -(2 if digits is None else digits)
        else:
            fields["tolerance"] = digits
    elif op == "property" and name in ("toHaveProperty", "property") and len(values) > 1:
        subject = Expr("index", "", (subject, values[0]))
        op, expected = "eq", values[1]
    elif op == "raises":
        expected = first
    elif op in ("called_with", "called_once_with"):
        expected = Expr("tuple", "", tuple(values))
    elif op in ("snapshot", "called", "called_once", "truthy", "falsy", "not_none"):
        expected = first if op == "snapshot" else None

    if name in ("toEqual", "toStrictEqual", "toBe", "equal", "eql") and first is not None:
        matcher = first.callee() if first.kind == "call" else ""
        if matcher == "expect.anything":
            op, expected = "not_none", None
        elif matcher == "expect.any":
            op, expected = "isinstance", first.args[1] if len(first.args) > 1 else None
        elif matcher.startswith("expect."):
            op = "contains"

    none_matcher = name in ("toBe", "toEqual", "toStrictEqual", "equal", "eql")
    plain = op in ("eq", "strict_eq") and not negated
    if plain and expected is not None and expected.kind == "none" and none_matcher:
        op = "is_none"
    if negated:
        if op == "called" or op == "called_once":
            op = "not_called"
        elif op in _NEGATED:
            op = _NEGATED[op]
        else:
            fields["negated"] = True
    if op == "raises":
        return [
            _exception_check(subject, expected, args[0] if args else None, line, text, modifier)
        ]
    if op == "isinstance" and name in ("a", "an"):
        fields["strength"] = 35
    if op == "contains" and name == "toMatchObject":
        fields["strength"] = 70
    if name == "within" and len(values) > 1:
        return [
            make_check("cmp", subject, values[0], line, text, bound=">="),
            make_check("cmp", subject, values[1], line, text, bound="<="),
        ]
    if modifier:
        fields.setdefault("extra", modifier)
    return [make_check(op, subject, expected, line, text, **fields)]


def _expect_chain(
    subject: Expr, segments: list[_Segment], line: int, text: str, awaited: bool
) -> list[Check]:
    checks: list[Check] = []
    negated = False
    modifier = ""
    for segment in segments:
        if segment.name == "not":
            negated = True
        elif segment.name in ("rejects", "resolves"):
            modifier = segment.name
        elif segment.args is None:
            if segment.name in _PROPERTY_MATCHERS:
                checks.extend(
                    matcher_check(segment.name, subject, [], negated, line, text, modifier)
                )
        elif segment.name not in _LINKS or segment.name in ("is", "a", "an"):
            checks.extend(
                matcher_check(segment.name, subject, segment.args, negated, line, text, modifier)
            )
    if not checks:
        return [
            make_check("truthy", subject, None, line, text, neutral="expect() without a matcher")
        ]
    if modifier and not awaited:
        checks = [replace(c, neutral="promise assertion that is never awaited") for c in checks]
    return checks


def _assert_call(name: str, args: list[Node], line: int, text: str) -> list[Check] | None:
    values = [js_expr(a) for a in args]
    if name == "fail":
        return [make_check("fail", Expr("name", "fail"), None, line, text)]
    if name in _ASSERT_UNARY and values:
        op = _ASSERT_UNARY[name]
        if op == "truthy":
            return common.truthiness(values[0], line, text, False)
        if op == "falsy":
            return common.truthiness(values[0], line, text, True)
        expected = None
        if op == "is_none":
            expected = UNDEFINED if name == "isUndefined" else NONE
        return [make_check(op, values[0], expected, line, text)]
    if name in ("isTrue", "isFalse", "isNaN") and values:
        expected = TRUE if name == "isTrue" else FALSE if name == "isFalse" else Expr("name", "NaN")
        return [make_check("eq", values[0], expected, line, text)]
    if name == "pass":
        return [make_check("truthy", TRUE, None, line, text, neutral="always passes")]
    if name in ("snapshot", "matchSnapshot") and values:
        return [make_check("snapshot", values[0], None, line, text)]
    if name in ("throws", "rejects", "throwsAsync") and values:
        pattern = args[1] if len(args) > 1 else None
        expected = values[1] if len(values) > 1 else None
        return [_exception_check(values[0], expected, pattern, line, text, "")]
    if name in ("doesNotThrow", "doesNotReject", "notThrows", "notThrowsAsync") and values:
        return [make_check("no_raise", values[0], None, line, text)]
    op = _ASSERT_FUNCTIONS.get(name)
    if op is None or len(values) < 2:
        return None
    subject, expected = values[0], values[1]
    if op.startswith("cmp"):
        return [make_check("cmp", subject, expected, line, text, bound=op[3:])]
    if op == "approx":
        delta = values[2].number() if len(values) > 2 else None
        return [make_check("approx", subject, expected, line, text, tolerance=delta)]
    if name == "lengthOf":
        subject = Expr("attr", "length", (subject,))
    if op in ("eq", "strict_eq") and expected.kind == "none":
        op = "is_none"
    return [
        make_check(op, subject, expected, line, text, negated=name in ("doesNotMatch", "notRegex"))
    ]


class _Body:
    """Lower one function body into steps."""

    def __init__(self, module: _Module) -> None:
        self.module = module
        self.skips: list[Skip] = []
        self.conditions: tuple[str, ...] = ()
        # How many conditions surrounded the options object whose callback is being read.
        self.option: int | None = None
        # Whether the test can end before a callback that nobody waits for has run.
        self.ends_early = False
        # What the framework hands to the function: the test, or only its ``skip``.
        self.context = ""
        self.skippers: frozenset[str] = frozenset()

    def receive(self, function: Node) -> None:
        for declared in _parameters(function)[:1]:
            parameter = declared.child_by_field_name("pattern") or declared
            if parameter.type == "identifier":
                self.context = syntax.text(parameter)
            paths = _pattern_paths(parameter)
            self.skippers = frozenset(n for n, path in paths if path == ("skip",))

    def block(self, node: Node | None, neutral: str = "", conditional: str = "") -> list[Step]:
        if node is None:
            return []
        if node.type != "statement_block" and node.type != "switch_case":
            if node.type.endswith("statement") or node.type.endswith("declaration"):
                return self.statement(node, neutral, conditional)
            return self.expression(node, neutral, conditional, True)
        steps: list[Step] = []
        for statement in syntax.named(node):
            steps.extend(self.statement(statement, neutral, conditional))
            if not neutral:
                if statement.type == "return_statement":
                    neutral = "unreachable after return"
                elif statement.type == "throw_statement":
                    neutral = "unreachable after throw"
                elif statement.type == "if_statement":
                    neutral, conditional = self.early_return(statement, neutral, conditional)
        return steps

    def early_return(self, node: Node, neutral: str, conditional: str) -> tuple[str, str]:
        body = node.child_by_field_name("consequence")
        if body is None:
            return neutral, conditional
        last = (
            syntax.named(body)[-1]
            if body.type == "statement_block" and syntax.named(body)
            else body
        )
        if last.type != "return_statement":
            return neutral, conditional
        returned = js_expr(syntax.named(last)[0]) if syntax.named(last) else UNDEFINED
        if returned.kind == "call" and len(returned.args) > 1:
            return neutral, conditional  # ``return done(err)`` reports a failure
        condition = js_expr(node.child_by_field_name("condition"))
        rendered = condition.render()
        if common.constant_truth(condition):
            return "unreachable after return", conditional
        if common.is_environmental(rendered):
            self.skips.append(
                Skip("early_return", rendered, syntax.start_line(node), common.snippet(node), True)
            )
        return neutral, conditional or common.guard(condition)

    def statement(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        kind = node.type
        children = syntax.named(node)
        if kind == "expression_statement" and children:
            return self.expression(children[0], neutral, conditional, False)
        if kind in ("lexical_declaration", "variable_declaration"):
            steps: list[Step] = []
            for child in children:
                if child.type == "variable_declarator":
                    steps.extend(self.declarator(child, neutral, conditional))
            return steps
        if kind == "return_statement":
            if not children or neutral:
                return []
            steps = self.expression(children[0], neutral, conditional, True)
            value = js_expr(children[0])
            return [*steps, Return(value)]
        if kind == "throw_statement":
            if children and children[0].type == "identifier":
                return []  # ``if (err) throw err`` passes on a failure, it does not test one
            if self.option is not None and len(self.conditions) > self.option:
                return []  # ``{verify: buf => { if (buf[0]) throw ... }}`` is test input
            line, text = syntax.start_line(node), common.snippet(node)
            value = js_expr(children[0]) if children else UNDEFINED
            check = make_check("fail", value, None, line, text)
            return [Verify(replace(check, neutral=neutral, conditional=conditional))]
        if kind == "if_statement":
            return self.if_(node, neutral, conditional)
        if kind in ("for_in_statement", "for_statement", "while_statement", "do_statement"):
            return self.loop(node, neutral, conditional)
        if kind == "try_statement":
            return self.try_(node, neutral, conditional)
        if kind == "switch_statement":
            body = node.child_by_field_name("body")
            steps = []
            for case in syntax.named(body) if body else []:
                for child in syntax.named(case):
                    if child.type.endswith("statement") or child.type.endswith("declaration"):
                        steps.extend(self.statement(child, neutral, conditional))
            return steps
        if kind == "statement_block":
            return self.block(node, neutral, conditional)
        if kind == "function_declaration":
            self.module.helper(syntax.text(node.child_by_field_name("name")), node)
        return []

    def if_(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        condition = js_expr(node.child_by_field_name("condition"))
        rendered = condition.render()
        truth = common.constant_truth(condition)
        guard = conditional or common.guard(condition)
        previous = self.conditions
        self.conditions = (*previous, rendered if truth is None else "")
        dead = neutral or ("inside a branch that never runs" if truth is False else "")
        steps = self.block(node.child_by_field_name("consequence"), dead, guard)
        alternative = node.child_by_field_name("alternative")
        if alternative is not None and syntax.named(alternative):
            other = neutral or ("inside a branch that never runs" if truth is True else "")
            self.conditions = (*previous, f"not ({rendered})")
            steps.extend(self.block(syntax.named(alternative)[0], other, guard))
        self.conditions = previous
        return steps

    def loop(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        body = node.child_by_field_name("body")
        if node.type == "for_in_statement":
            left = node.child_by_field_name("left")
            table = js_expr(node.child_by_field_name("right"))
            targets = tuple(_pattern_names(left)) if left is not None else ()
            if common.never_loops(table):
                neutral = neutral or "inside a loop over nothing"
            inner = self.block(body, neutral, conditional)
            return [Loop(targets, table, tuple(inner))]
        condition = node.child_by_field_name("condition")
        if condition is not None and common.constant_truth(js_expr(condition)) is False:
            neutral = neutral or "inside a loop that never runs"
        return self.block(body, neutral, conditional)

    def try_(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        handler = node.child_by_field_name("handler")
        swallowed = neutral
        if handler is not None and _swallows(handler.child_by_field_name("body")):
            swallowed = neutral or "failure swallowed by a catch block"
        steps = self.block(node.child_by_field_name("body"), swallowed, conditional)
        if handler is not None:
            steps.extend(self.block(handler.child_by_field_name("body"), neutral, conditional))
        finalizer = node.child_by_field_name("finalizer")
        if finalizer is not None and syntax.named(finalizer):
            steps.extend(self.block(syntax.named(finalizer)[0], neutral, conditional))
        return steps

    def declarator(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        name = node.child_by_field_name("name")
        value_node = node.child_by_field_name("value")
        if name is None:
            return []
        if value_node is None:
            return [Bind((n,), None) for n in _pattern_names(name)]
        inner = value_node
        while inner.type in _TRANSPARENT and syntax.named(inner):
            inner = syntax.named(inner)[0]
        if inner.type in _FUNCTION_TYPES and name.type == "identifier":
            self.module.helper(syntax.text(name), inner)
            return []
        steps: list[Step] = []
        if inner.type == "call_expression":
            steps.extend(self.expression(value_node, neutral, conditional, True))
        elif inner.type == "new_expression":
            for argument in _arguments(inner):
                if argument.type in _FUNCTION_TYPES:
                    steps.extend(self.executor(inner, neutral, conditional))
                    break
        value = js_expr(value_node)
        if name.type == "identifier":
            steps.append(Bind((syntax.text(name),), None if neutral else value))
            return steps
        for bound, path in _pattern_paths(name):
            expr = value
            for part in path:
                expr = (
                    Expr("attr", part, (expr,))
                    if isinstance(part, str)
                    else Expr("index", "", (expr, number(str(part))))
                )
            steps.append(Bind((bound,), expr))
        return steps

    def callbacks(self, args: list[Node], neutral: str, conditional: str) -> list[Step]:
        steps: list[Step] = []
        for argument in args:
            if argument.type in _FUNCTION_TYPES:
                body = argument.child_by_field_name("body")
                steps.extend(self.block(body, neutral, conditional))
            elif argument.type == "object":
                previous, self.option = self.option, len(self.conditions)
                for pair in syntax.named(argument):
                    value = pair.child_by_field_name("value")
                    if value is not None and value.type in _FUNCTION_TYPES:
                        steps.extend(self.callbacks([value], neutral, conditional))
                self.option = previous
        return steps

    def executor(self, node: Node, neutral: str, conditional: str) -> list[Step]:
        """``new Promise(resolve => ...)``: its callbacks settle what the test waits for."""
        previous, self.ends_early = self.ends_early, False
        steps = self.callbacks(_arguments(node), neutral, conditional)
        self.ends_early = previous
        return steps

    def expression(self, node: Node, neutral: str, conditional: str, awaited: bool) -> list[Step]:
        while node.type in _TRANSPARENT and syntax.named(node):
            awaited = awaited or node.type == "await_expression"
            node = syntax.named(node)[0]
        line, text = syntax.start_line(node), common.snippet(node)
        if node.type == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or right is None:
                return []
            steps = self.expression(right, neutral, conditional, True)
            target = js_expr(left)
            if target.kind == "index":
                return [*steps, Bind((dotted(target.args[0]),), None)]
            return [*steps, Bind((target.render(),), None if neutral else js_expr(right))]
        if node.type == "augmented_assignment_expression":
            left = node.child_by_field_name("left")
            return [Bind((js_expr(left).render(),), None)]
        if node.type == "sequence_expression":
            return [
                s
                for c in syntax.named(node)
                for s in self.expression(c, neutral, conditional, awaited)
            ]
        if node.type not in ("call_expression", "member_expression", "new_expression"):
            return []
        if node.type == "new_expression":
            return self.executor(node, neutral, conditional)

        def finish(checks: list[Check]) -> list[Step]:
            return [
                Verify(
                    replace(
                        c,
                        neutral=neutral or c.neutral or common.vacuity(c),
                        conditional=conditional,
                    )
                )
                for c in checks
            ]

        root, segments = _flatten(node)
        name, root_args = _root_name(root)
        steps: list[Step] = []
        # Callbacks anywhere in the chain (then, forEach, waitFor, promise executors).
        nested = [a for s in segments for a in s.args or []]
        if name not in ("expect",) and root_args is not None:
            nested = [*root_args, *nested]

        # The function form of should.js: ``should(x).eql(y)``, ``should.not.exist(x)``.
        if name == "should" and root_args is None and segments:
            last = segments[-1]
            if last.name == "exist" and last.args:
                negated = any(s.name == "not" for s in segments)
                return finish(common.truthiness(js_expr(last.args[0]), line, text, negated))
        if name in ("expect", "should") and root_args is not None:
            if name == "should" and not (root_args and segments):
                return []
            subject = js_expr(root_args[0]) if root_args else UNDEFINED
            steps.extend(self.callbacks(root_args, neutral, conditional))
            steps.extend(finish(_expect_chain(subject, segments, line, text, awaited)))
            return steps
        if name == "expect" and segments:
            first = segments[0]
            if first.name in ("soft", "poll") and first.args:
                subject = js_expr(first.args[0])
                return finish(_expect_chain(subject, segments[1:], line, text, awaited))
            if first.name in ("assertions", "hasAssertions"):
                count = js_expr(first.args[0]) if first.args else UNDEFINED
                return finish(
                    [make_check("eq", Expr("name", "expect.assertions"), count, line, text)]
                )
            if first.name in ("fail", "unreachable"):
                return finish([make_check("fail", Expr("name", "expect.fail"), None, line, text)])
            return []
        if name == "expectTypeOf" and root_args:
            return finish(
                [
                    make_check(
                        "isinstance",
                        js_expr(root_args[0]),
                        Expr("name", ".".join(s.name for s in segments)),
                        line,
                        text,
                    )
                ]
            )
        should = next((i for i, s in enumerate(segments) if s.name == "should"), None)
        if should is not None:
            holder = node
            for _ in range(len(segments) - should):
                holder = holder.child_by_field_name("function") or holder
                holder = holder.child_by_field_name("object") or holder
            subject = js_expr(holder)
            rest = segments[should + 1 :]
            if chain := segments[should].args:
                label = js_expr(chain[0])
                expected = js_expr(chain[1]) if len(chain) > 1 else None
                return finish(
                    [make_check("should " + label.render(), subject, expected, line, text)]
                )
            if name != "cy":
                return finish(_expect_chain(subject, rest, line, text, awaited))

        if name == "assert" and root_args is not None and not segments:
            checks = _assert_call("assert", root_args, line, text)
            if checks is not None:
                return finish(checks)
        owner = [name, *(s.name for s in segments[:-1])] if segments else []
        if (
            segments
            and segments[-1].args is not None
            and name in ("assert", "t", "tap", "test", "chai")
            and (name == "assert" or len(owner) == 1 or "assert" in owner)
        ):
            checks = _assert_call(segments[-1].name, segments[-1].args, line, text)
            if checks is not None:
                if segments[-1].name in _PROMISED and not awaited:
                    never = "promise assertion that is never awaited"
                    checks = [replace(c, neutral=never) for c in checks]
                return [*finish(checks), *self.callbacks(segments[-1].args, neutral, conditional)]
        if root.type == "identifier" and name in ("fail",) and root_args is not None:
            return finish([make_check("fail", Expr("name", "fail"), None, line, text)])

        expects = [s for s in segments if s.name == "expect" and s.args]
        if expects and name != "expect":
            request = expects[0].node.child_by_field_name("function")
            subject = js_expr(request.child_by_field_name("object") if request else root)
            checks = []
            for segment in expects:
                values = [js_expr(a) for a in segment.args or [] if a.type not in _FUNCTION_TYPES]
                if not values:
                    continue
                if len(values) == 2 and values[0].kind == "str":  # a header, in any case
                    values[0] = Expr("str", values[0].value.lower())
                expected = values[0] if len(values) == 1 else Expr("tuple", "", tuple(values))
                checks.append(make_check("status", subject, expected, line, text))
            steps.extend(finish(checks))
            steps.extend(self.callbacks(nested, neutral, conditional))
            return steps

        if segments and segments[-1].name in ("test", "step", "it") and name in ("t", "test"):
            return self.callbacks(segments[-1].args or [], neutral, conditional)
        # ``t.skip()``, or ``skip()`` with the method taken out of the context.
        called = segments[-1].name if segments else "skip"
        if called in ("skip", "todo", "fixme") and (
            (segments and name in ("t", "this", "test"))
            or (len(segments) == 1 and name == self.context)
            or (not segments and name in self.skippers and root_args is not None)
        ):
            args = (segments[-1].args if segments else root_args) or []
            condition = self.conditions[-1] if self.conditions else ""
            chosen = js_expr(args[0]) if args else UNDEFINED
            stated = chosen.kind not in ("str", "none") and chosen.value != "template"
            if stated and common.constant_truth(chosen) is False:
                return []
            if not neutral:
                kind = "todo" if called == "todo" else "skip"
                if stated and common.constant_truth(chosen) is None:
                    condition = chosen.render()
                if condition and kind == "skip":
                    kind = "skipif"
                self.skips.append(
                    Skip(kind, condition, line, text, common.is_environmental(condition))
                )
            return []

        if node.type == "call_expression":
            steps.append(Invoke(js_expr(node), line, text, neutral, conditional))
        steps.extend(
            Invoke(
                Expr("call", "", (Expr("name", syntax.text(a)),)), line, text, neutral, conditional
            )
            for a in nested
            if a.type == "identifier" and syntax.text(a) in self.module.result.functions
        )
        swallow = neutral
        if self.ends_early and not awaited:
            later = name in _TIMERS or (
                name == "process" and segments[:1] and segments[0].name == "nextTick"
            )
            if later or any(s.name in ("then", "finally") and s.args for s in segments):
                swallow = neutral or "in a callback the test does not wait for"
        for segment in segments:
            if segment.name == "catch" and segment.args and _swallows_callback(segment.args[0]):
                swallow = neutral or "failure swallowed by .catch()"
        steps.extend(self.callbacks(nested, swallow, conditional))
        return steps


def _swallows(body: Node | None) -> bool:
    """A handler that neither rethrows nor asserts anything."""
    if body is None:
        return True
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type == "throw_statement":
            return False
        if node.type == "call_expression":
            root, _ = _flatten(node)
            name, _args = _root_name(root)
            function = syntax.text(node.child_by_field_name("function"))
            if name in ("expect", "assert", "fail", "done") or function.endswith(("fail", "skip")):
                return False
        pending.extend(node.named_children)
    return True


def _swallows_callback(node: Node) -> bool:
    return node.type in _FUNCTION_TYPES and _swallows(node.child_by_field_name("body"))


def _pattern_paths(
    node: Node, prefix: tuple[str | int, ...] = ()
) -> list[tuple[str, tuple[str | int, ...]]]:
    """(bound name, access path) pairs of a destructuring pattern."""
    kind = node.type
    if kind in ("identifier", "shorthand_property_identifier_pattern"):
        return [(syntax.text(node), prefix)]
    found: list[tuple[str, tuple[str | int, ...]]] = []
    if kind == "object_pattern":
        for child in syntax.named(node):
            if child.type == "shorthand_property_identifier_pattern":
                word = syntax.text(child)
                found.append((word, (*prefix, word)))
            elif child.type == "pair_pattern":
                key = syntax.text(child.child_by_field_name("key")).strip("'\"")
                value = child.child_by_field_name("value")
                if value is not None:
                    found.extend(_pattern_paths(value, (*prefix, key)))
            elif child.type == "object_assignment_pattern":
                left = child.child_by_field_name("left")
                if left is not None:
                    found.append((syntax.text(left), (*prefix, syntax.text(left))))
    elif kind == "array_pattern":
        for index, child in enumerate(syntax.named(node)):
            found.extend(_pattern_paths(child, (*prefix, index)))
    elif kind in ("required_parameter", "optional_parameter"):
        pattern = node.child_by_field_name("pattern")
        if pattern is not None:
            return _pattern_paths(pattern, prefix)
    elif kind in ("assignment_pattern",):
        left = node.child_by_field_name("left")
        if left is not None:
            return _pattern_paths(left, prefix)
    return found


def _pattern_names(node: Node) -> list[str]:
    return [name for name, _ in _pattern_paths(node)]


def _parameters(function: Node) -> list[Node]:
    single = function.child_by_field_name("parameter")
    if single is not None:
        return [single]
    parameters = function.child_by_field_name("parameters")
    return syntax.named(parameters) if parameters else []


def _element(value: Expr, part: str | int) -> Expr:
    """``value.part`` with literal objects and arrays looked through."""
    if isinstance(part, int):
        if value.kind in ("list", "tuple") and part < len(value.args):
            return value.args[part]
        return Expr("index", "", (value, number(str(part))))
    if value.kind == "dict":
        for item in value.args:
            if item.kind == "pair" and item.args[0].value == part:
                return item.args[1]
    return Expr("attr", part, (value,))


def _row_bindings(parameters: list[Node], element: Expr) -> dict[str, Expr]:
    values = element.args if element.kind == "list" else (element,)
    row: dict[str, Expr] = {}
    for parameter, value in zip(parameters, values, strict=False):
        for bound, path in _pattern_paths(parameter):
            current = value
            for part in path:
                current = _element(current, part)
            row[bound] = current
    return row


@dataclass
class _Call:
    kind: str  # test, suite, hook
    title: str
    function: Node | None
    skips: list[Skip]
    table: Node | None
    line: int = 0
    macros: tuple[Expr, ...] = ()  # AVA: the shared functions that implement the test


@dataclass
class _Context:
    titles: tuple[str, ...] = ()
    skips: tuple[Skip, ...] = ()
    setup: tuple[Step, ...] = ()
    rows: tuple[dict[str, Expr], ...] | None = None


class _Module:
    def __init__(self, ir: ModuleIR) -> None:
        self.ir = ir
        self.result = TestModule(ir.path, str(ir.lang), syntax_error=ir.has_syntax_error)
        self.aliases: dict[str, list[tuple[str, str]]] = {}  # name -> [(modifier, condition)]
        self.seen: dict[str, int] = {}
        self.ava = False

    def helper(self, name: str, node: Node) -> None:
        if not name or name in self.result.functions:
            return
        body = node.child_by_field_name("body")
        walker = _Body(self)
        parameters = tuple(n for p in _parameters(node) for n in _pattern_names(p))
        # Registered before walking so that self-reference cannot recurse.
        function = Function(
            name, parameters, (), syntax.start_line(node), syntax.end_line(node),
            body=common.normal_text(body) if body else "",
        )  # fmt: skip
        self.result.functions[name] = function
        steps = walker.block(body)
        if body is not None and body.type != "statement_block":
            steps = [*steps, Return(js_expr(body))]
        function.steps = tuple(steps)

    def rows_of(self, table: Node, function: Node) -> tuple[dict[str, Expr], ...] | None:
        parameters = _parameters(function)
        if table.type == "template_string":
            substitutions = [c for c in table.named_children if c.type == "template_substitution"]
            if not substitutions:
                return None
            head = self.ir.source[table.start_byte + 1 : substitutions[0].start_byte]
            columns = [c.strip() for c in head.decode("utf-8", "replace").split("|") if c.strip()]
            if not columns:
                return None
            values = [
                js_expr(syntax.named(s)[0]) if syntax.named(s) else UNDEFINED for s in substitutions
            ]
            rows = []
            for start in range(0, len(values) - len(columns) + 1, len(columns))[:_MAX_ROWS]:
                record = Expr(
                    "dict", "",
                    tuple(Expr("pair", "", (Expr("str", c), values[start + i])) for i, c in enumerate(columns)),
                )  # fmt: skip
                rows.append(_row_bindings(parameters, record))
            return tuple(rows)
        value = js_expr(table)
        if value.kind == "name":
            value = self.result.constants.get(value.value, value)
        if value.kind != "list":
            return None
        return tuple(_row_bindings(parameters, element) for element in value.args[:_MAX_ROWS])

    def classify(self, node: Node) -> _Call | None:
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        if function is None:
            return None
        table = condition = None
        inverted = False
        if function.type == "call_expression":
            inner = function.child_by_field_name("function")
            head = _flatten(inner)[1] if inner is not None else []
            last = head[-1].name if head else ""
            arguments = _arguments(function)
            if last in ("each", "for") and arguments:
                table = arguments[0]
            elif last in ("skipIf", "runIf") and arguments:
                condition, inverted = arguments[0], last == "runIf"
            else:
                return None
            function = inner
        if function is None:
            return None
        root, segments = _flatten(function)
        name, _ = _root_name(root)
        modifiers = [s.name for s in segments]
        line, text = syntax.start_line(node), common.snippet(node).split("=>")[0].strip()
        skips: list[Skip] = []
        if name in self.aliases and not modifiers:
            for modifier, cond in self.aliases[name]:
                if modifier in ("it", "test", "describe"):
                    name = modifier
                else:
                    skips.append(
                        Skip(
                            "skipif" if cond else modifier,
                            cond,
                            line,
                            text,
                            common.is_environmental(cond),
                        )
                    )
            if name in self.aliases:
                name = "it"
        if name in _HOOKS:
            kind = "hook"
        elif name in _TESTS or name in _SUITES:
            if any(m not in _MODIFIERS for m in modifiers):
                return None
            kind = "suite" if name in _SUITES or "describe" in modifiers else "test"
        else:
            return None
        arguments = _arguments(node)
        body = next((a for a in reversed(arguments) if a.type in _FUNCTION_TYPES), None)
        title_node = arguments[0] if arguments and arguments[0] is not body else None
        title = ""
        if title_node is not None:
            title = _template_text(title_node) if title_node.type == "template_string" else None
            title = title if title is not None else syntax.text(title_node).strip("'\"`")
        if name.startswith("x"):
            skips.append(Skip("skip", "", line, text))
        if name in ("fit", "fdescribe"):
            skips.append(Skip("only", "", line, text))
        for modifier in modifiers:
            if modifier in ("skip", "fixme"):
                skips.append(Skip("skip", "", line, text))
            elif modifier == "todo":
                skips.append(Skip("todo", "", line, text))
            elif modifier in ("failing", "fails"):
                skips.append(Skip("xfail", "", line, text))
            elif modifier == "only":
                skips.append(Skip("only", "", line, text))
        if condition is not None:
            value = js_expr(condition)
            rendered = value.render()
            truth = common.constant_truth(value)
            if truth is not None:
                if truth is not inverted:
                    skips.append(Skip("skip", "", line, text))
            else:
                rendered = f"not ({rendered})" if inverted else rendered
                skips.append(
                    Skip("skipif", rendered, line, text, common.is_environmental(rendered))
                )
        for argument in arguments if not self.ava else ():
            if argument.type == "object":
                options = js_expr(argument)
                for item in options.args:
                    if item.kind != "pair" or item.args[1] == FALSE:
                        continue
                    key, value = item.args[0].value, item.args[1]
                    if key in ("skip", "todo", "only"):
                        cond = "" if value.kind in ("bool", "str") else value.render()
                        label = "skipif" if cond and key == "skip" else key
                        skips.append(Skip(label, cond, line, text, common.is_environmental(cond)))
        if (
            kind == "test"
            and self.ava
            and body is None
            and len(arguments) > (title_node is not None)
        ):
            macros = self.macros(arguments)
            if macros:
                named = bool(title) and arguments[0].type in ("string", "template_string")
                label = title if named else macros[0].render()
                return _Call(kind, label, None, skips, table, line, macros)
        if kind == "test" and body is None and not any(s.kind == "todo" for s in skips):
            if title_node is None or (len(arguments) > 1 and arguments[-1].type != "object"):
                return None
            skips.append(Skip("todo", "", line, text))
        return _Call(kind, title, body, skips, table)

    def macros(self, arguments: list[Node]) -> tuple[Expr, ...]:
        """``test('title', macro, ...args)`` as calls of the macros."""
        values = [js_expr(a) for a in arguments]
        if values[0].kind in ("str", "other") and len(values) > 1:
            values = values[1:]
        implementations = values[0].args if values[0].kind == "list" else (values[0],)
        if not all(i.kind in ("name", "attr") for i in implementations):
            return ()
        return tuple(Expr("call", "", (i, Expr("name", "t"), *values[1:])) for i in implementations)

    def macro(self, name: str, node: Node) -> bool:
        """``const macro = test.macro(fn)`` or ``test.macro({exec, title})``."""
        root, segments = _flatten(node)
        if node.type != "call_expression" or not segments or segments[-1].name != "macro":
            return False
        if _root_name(root)[0] not in _TESTS or not segments[-1].args:
            return False
        function: Node | None = segments[-1].args[0]
        if function is not None and function.type == "object":
            entries = syntax.named(function)
            function = None
            for entry in entries:
                key = entry.child_by_field_name("key") or entry.child_by_field_name("name")
                if syntax.text(key) == "exec":
                    function = entry.child_by_field_name("value") or entry
        if function is None:
            return False
        self.helper(name, function)
        return True

    def alias(self, name: str, node: Node) -> bool:
        """``const maybe = cond ? it.skip : it`` and ``const maybeDescribe = describe.skip``."""

        def parts(target: Node, condition: str) -> list[tuple[str, str]] | None:
            root, segments = _flatten(target)
            base, _ = _root_name(root)
            if base not in ("it", "test", "describe") or any(
                s.name not in _MODIFIERS for s in segments
            ):
                return None
            return [
                (base, ""),
                *((("skip" if s.name == "fixme" else s.name), condition) for s in segments),
            ]

        if node.type == "ternary_expression":
            condition = js_expr(node.child_by_field_name("condition")).render()
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if consequence is None or alternative is None:
                return False
            first = parts(consequence, condition)
            second = parts(alternative, f"not ({condition})")
            if first is None or second is None:
                return False
            self.aliases[name] = [first[0], *first[1:], *second[1:]]
            return True
        if node.type == "member_expression":
            found = parts(node, "")
            if found is None:
                return False
            self.aliases[name] = found
            return True
        return False

    def suite(self, nodes: Sequence[Node], context: _Context) -> None:
        setup = list(context.setup)
        calls: list[_Call] = []
        for node in nodes:
            kind = node.type
            children = syntax.named(node)
            if kind == "import_statement":
                self.import_(node)
            elif kind == "export_statement":
                declaration = node.child_by_field_name("declaration")
                if declaration is not None:
                    self.suite([declaration], replace(context, setup=tuple(setup)))
            elif kind == "function_declaration":
                self.helper(syntax.text(node.child_by_field_name("name")), node)
            elif kind in ("lexical_declaration", "variable_declaration"):
                for declarator in children:
                    if declarator.type != "variable_declarator":
                        continue
                    name = declarator.child_by_field_name("name")
                    value = declarator.child_by_field_name("value")
                    if name is None:
                        continue
                    if value is not None and self.require(name, value):
                        continue
                    if (
                        value is not None
                        and name.type == "identifier"
                        and (
                            self.alias(syntax.text(name), value)
                            or self.macro(syntax.text(name), value)
                        )
                    ):
                        continue
                    steps = _Body(self).declarator(declarator, "", "")
                    for step in steps:
                        if isinstance(step, Bind) and step.value is not None and not context.titles:
                            self.result.constants[step.names[0]] = step.value
                    setup.extend(steps)
            elif kind == "expression_statement" and children:
                expression = children[0]
                while expression.type in _TRANSPARENT and syntax.named(expression):
                    expression = syntax.named(expression)[0]
                call = self.classify(expression)
                if call is not None:
                    if call.kind == "hook":
                        if call.function is not None:
                            walker = _Body(self)
                            walker.receive(call.function)
                            setup.extend(walker.block(call.function.child_by_field_name("body")))
                            context = replace(context, skips=(*context.skips, *walker.skips))
                    else:
                        calls.append(call)
                elif not self.generated(expression, replace(context, setup=tuple(setup))):
                    setup.extend(_Body(self).expression(expression, "", "", False))
            elif kind == "for_in_statement":
                body = node.child_by_field_name("body")
                left = node.child_by_field_name("left")
                if body is not None and left is not None:
                    table = js_expr(node.child_by_field_name("right"))
                    if table.kind == "name":
                        table = self.result.constants.get(table.value, table)
                    rows = None
                    if table.kind == "list":
                        rows = tuple(
                            _row_bindings([left], Expr("list", "", (e,)))
                            for e in table.args[:_MAX_ROWS]
                        )
                    self.suite(
                        syntax.named(body), _combine(replace(context, setup=tuple(setup)), rows)
                    )
            elif kind == "if_statement":
                self.conditional(node, replace(context, setup=tuple(setup)))
            elif kind in ("statement_block", "try_statement"):
                child = node.child_by_field_name("body")
                if child is not None:
                    self.suite(syntax.named(child), replace(context, setup=tuple(setup)))
                if kind == "statement_block":
                    self.suite(children, replace(context, setup=tuple(setup)))
        # Hooks apply to every test of the suite, wherever they are written.
        context = replace(context, setup=tuple(setup))
        for call in calls:
            self.emit(call, context)

    def conditional(self, node: Node, context: _Context) -> None:
        """Tests declared under a condition do not exist without it."""
        condition = js_expr(node.child_by_field_name("condition"))
        rendered, truth = condition.render(), common.constant_truth(condition)
        line, text = syntax.start_line(node), common.snippet(node)
        for field in ("consequence", "alternative"):
            child = node.child_by_field_name(field)
            if child is None:
                continue
            if field == "alternative" and syntax.named(child):
                child = syntax.named(child)[0]
            runs = rendered if field == "consequence" else f"not ({rendered})"
            skips = context.skips
            if truth is None:
                what = f"not ({rendered})" if field == "consequence" else rendered
                skip = Skip("skipif", what, line, text, common.is_environmental(runs))
                skips = (*skips, skip)
            elif truth is (field == "alternative"):
                skips = (*skips, Skip("skip", "", line, text))
            statements = syntax.named(child) if child.type == "statement_block" else [child]
            self.suite(statements, replace(context, skips=skips))

    def generated(self, node: Node, context: _Context) -> bool:
        """``table.forEach(row => it(...))``."""
        if node.type != "call_expression":
            return False
        function = node.child_by_field_name("function")
        if function is None or function.type != "member_expression":
            return False
        if syntax.text(function.child_by_field_name("property")) != "forEach":
            return False
        arguments = _arguments(node)
        if not arguments or arguments[0].type not in _FUNCTION_TYPES:
            return False
        body = arguments[0].child_by_field_name("body")
        if body is None or body.type != "statement_block":
            return False
        table = js_expr(function.child_by_field_name("object"))
        if table.kind == "name":
            table = self.result.constants.get(table.value, table)
        rows = None
        parameters = _parameters(arguments[0])
        if table.kind == "list" and parameters:
            rows = tuple(
                _row_bindings(parameters[:1], Expr("list", "", (e,)))
                for e in table.args[:_MAX_ROWS]
            )
        self.suite(syntax.named(body), _combine(context, rows))
        return True

    def emit(self, call: _Call, context: _Context) -> None:
        rows = None
        if call.table is not None and call.function is not None:
            rows = self.rows_of(call.table, call.function)
        inner = _combine(context, rows)
        focus = [s for s in call.skips if s.kind == "only"]
        self.result.only.extend(focus)
        skips = (*context.skips, *(s for s in call.skips if s.kind != "only"))
        if call.kind == "suite":
            body = call.function.child_by_field_name("body") if call.function else None
            if body is not None and body.type == "statement_block":
                self.suite(
                    syntax.named(body),
                    replace(inner, titles=(*context.titles, call.title), skips=skips),
                )
            return
        steps: list[Step] = []
        walker = _Body(self)
        params: tuple[str, ...] = ()
        body = None
        if call.function is not None:
            body = call.function.child_by_field_name("body")
            text = syntax.text(body) if body is not None else ""
            if call.table is None:
                walker.receive(call.function)
            walker.ends_early = not _parameters(call.function) and not _WAITED.search(text)
            steps = walker.block(body)
            params = tuple(n for p in _parameters(call.function) for n in _pattern_names(p))
        for macro in call.macros:
            if macro.callee() in self.result.functions:
                steps.append(Invoke(macro, call.line, macro.render()))
            else:  # imported: what it asserts is not visible here
                steps.append(Verify(make_check("opaque", macro, None, call.line, macro.render())))
        qualname = " > ".join((*context.titles, call.title))
        self.seen[qualname] = self.seen.get(qualname, 0) + 1
        if self.seen[qualname] > 1:
            qualname = f"{qualname} #{self.seen[qualname]}"
        node = call.function
        line = call.skips[0].line if call.skips else call.line
        text = (
            common.snippet(node.parent.parent)
            if node is not None and node.parent is not None and node.parent.parent is not None
            else ""
        )
        start = syntax.start_line(node) if node is not None else line
        self.result.tests.append(
            TestCase(
                path=self.result.path,
                qualname=qualname,
                name=call.title,
                line=start or 1,
                end_line=syntax.end_line(node) if node is not None else start or 1,
                snippet=text or qualname,
                steps=tuple(steps),
                params=params,
                rows=inner.rows,
                skips=(*skips, *walker.skips),
                setup=context.setup,
                body=common.normal_text(body) if body is not None else "",
                owner=" > ".join(context.titles),
            )
        )

    def import_(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        module = syntax.text(source).strip("'\"`")
        self.ava |= module == "ava"
        clause = next((c for c in node.named_children if c.type == "import_clause"), None)
        for child in syntax.named(clause) if clause else []:
            if child.type == "identifier":
                self.result.imports[syntax.text(child)] = Imported(module, "default")
            elif child.type == "namespace_import":
                for name in syntax.named(child):
                    self.result.imports[syntax.text(name)] = Imported(module, "")
            elif child.type == "named_imports":
                for specifier in syntax.named(child):
                    original = syntax.text(specifier.child_by_field_name("name"))
                    alias = specifier.child_by_field_name("alias")
                    local = syntax.text(alias) if alias else original
                    self.result.imports[local] = Imported(module, original)

    def require(self, pattern: Node, value: Node) -> bool:
        while value.type in _TRANSPARENT and syntax.named(value):
            value = syntax.named(value)[0]
        member = ""
        if value.type == "member_expression":
            member = syntax.text(value.child_by_field_name("property"))
            value = value.child_by_field_name("object") or value
        if value.type != "call_expression":
            return False
        function = syntax.text(value.child_by_field_name("function"))
        arguments = _arguments(value)
        if function not in ("require", "import") or not arguments:
            return False
        module = syntax.text(arguments[0]).strip("'\"`")
        self.ava |= module == "ava"
        if pattern.type == "identifier":
            self.result.imports[syntax.text(pattern)] = Imported(module, member)
        else:
            for bound, path in _pattern_paths(pattern):
                self.result.imports[bound] = Imported(module, str(path[0]) if path else "")
        return True


def _combine(context: _Context, rows: tuple[dict[str, Expr], ...] | None) -> _Context:
    if rows is None:
        return context
    if context.rows is None:
        return replace(context, rows=rows)
    product = itertools.islice(itertools.product(context.rows, rows), _MAX_ROWS)
    return replace(context, rows=tuple({**a, **b} for a, b in product))


def extract(ir: ModuleIR) -> TestModule:
    module = _Module(ir)
    root = ir.tree.root_node  # type: ignore[attr-defined]
    module.suite(syntax.named(root), _Context())
    return module.result
