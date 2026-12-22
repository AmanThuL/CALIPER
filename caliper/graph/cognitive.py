"""Cognitive Complexity (SonarSource specification) and control-flow nesting depth.

Rules as implemented:

* +1 plus the nesting level: ``if``, ternary, loops, ``catch``/``except``,
  ``switch``/``match``.
* +1 without a nesting bonus: ``elif``, ``else`` and ``else if`` (including the
  ``else`` of Python loops and ``try``), each run of like boolean operators,
  direct recursion (once per function), ``break``/``continue`` to a label.
* Nesting only: nested functions and lambdas.
* Free: ``try``, ``finally``, ``with``, early ``return``/``break``/``continue``,
  ``??`` and ``?.``, comprehension clauses (shorthand, like ``?.``; ternaries and
  boolean operators inside them still count), and ``cond && <Jsx/>`` rendering.
* Compensating usages from the specification: a Python function that holds only
  a nested function and a ``return`` (decorator idiom) does not nest it, and
  neither does a purely declarative outermost JavaScript function.

Every function's score includes its nested functions. ``nesting`` is the deepest
stack of ``if``/loop/``switch``/``try`` statements inside one function. A nested
function that is reported on its own keeps its statements to itself; an inline
one (an anonymous callback or a lambda) is part of the enclosing function, so its
statements stack on top of the ones around it.

The computation visits only structural nodes, in pre-order, and keeps running
totals, so it is linear in module size and never recurses.
"""

from __future__ import annotations

from collections.abc import Container
from dataclasses import dataclass

from tree_sitter import Node

from caliper.graph import syntax

PYTHON_FUNCTIONS = frozenset({"function_definition", "lambda"})
ECMA_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)

_PYTHON_QUERY = """
[(function_definition) (lambda) (class_definition) (if_statement) (elif_clause) (else_clause)
 (for_statement) (while_statement) (try_statement) (except_clause) (match_statement)
 (conditional_expression)] @node
(boolean_operator) @bool
(call function: (identifier) @callee)
(call function: (attribute object: (identifier)) @callee)
"""

_ECMA_QUERY = """
[(function_declaration) (generator_function_declaration) (function_expression)
 (generator_function) (arrow_function) (method_definition) (if_statement) (else_clause)
 (for_statement) (for_in_statement) (while_statement) (do_statement) (try_statement)
 (catch_clause) (switch_statement) (ternary_expression)] @node
(binary_expression operator: ["&&" "||"]) @bool
(break_statement label: (_)) @jump
(continue_statement label: (_)) @jump
(call_expression function: (identifier) @callee)
(call_expression function: (member_expression object: (this)) @callee)
(variable_declarator name: (identifier) value: [(arrow_function) (function_expression)]) @declared
"""

_JSX_QUERY = '(jsx_expression (binary_expression operator: "&&") @jsx)'

_LOOPS = frozenset({"for_statement", "for_in_statement", "while_statement", "do_statement"})
_SWITCHES = frozenset({"switch_statement", "match_statement"})

# Statement kinds an outer JavaScript function may hold and still count as a namespace.
_DECLARATIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "lexical_declaration",
        "variable_declaration",
        "class_declaration",
        "empty_statement",
        "interface_declaration",
        "type_alias_declaration",
    }
)


@dataclass(frozen=True)
class Complexity:
    cognitive: int
    nesting: int


@dataclass(slots=True)
class _Function:
    key: tuple[int, int]
    name: str
    is_method: bool
    base: int
    flat: int
    bonused: int
    levels: int
    transparent: bool
    inline: bool  # its nesting belongs to the enclosing function
    deepest: int = 0
    recursive: bool = False


@dataclass(slots=True)
class _Frame:
    end: int
    level: int
    depth: int
    regions: tuple[tuple[int, int], ...] = ()
    function: _Function | None = None
    is_class: bool = False


class _Meter:
    def __init__(self, python: bool, separate: Container[tuple[int, int]] | None) -> None:
        self.python = python
        self.separate = separate
        self.flat = 0  # every +1
        self.bonused = 0  # increments that also pay their nesting level
        self.levels = 0  # sum of the absolute nesting levels of those
        self.stack: list[_Frame] = []
        self.functions: list[_Function] = []
        self.by_name: dict[str, list[_Function]] = {}
        self.declared: dict[tuple[int, int], str] = {}
        self.else_ifs: set[int] = set()
        self.consumed: set[tuple[int, int]] = set()
        self.jsx: set[tuple[int, int]] = set()
        self.results: dict[tuple[int, int], Complexity] = {}

    def close(self, position: int) -> None:
        while self.stack and position >= self.stack[-1].end:
            done = self.stack.pop().function
            if done is None:
                continue
            bonused = self.bonused - done.bonused
            score = self.flat - done.flat + self.levels - done.levels - done.base * bonused
            self.results[done.key] = Complexity(score, done.deepest)
            self.functions.pop()
            if done.inline and self.functions:
                outer = self.functions[-1]
                outer.deepest = max(outer.deepest, done.deepest)
            if done.name:
                self.by_name[done.name].pop()

    def place(self, node: Node) -> tuple[int, int, _Frame | None]:
        start = node.start_byte
        self.close(start)
        if not self.stack:
            return 0, 0, None
        parent = self.stack[-1]
        nested = any(low <= start < high for low, high in parent.regions)
        return parent.level + nested, parent.depth, parent

    def structural(self, level: int) -> None:
        self.flat += 1
        self.bonused += 1
        self.levels += level

    def control(self, depth: int) -> int:
        if self.functions:
            current = self.functions[-1]
            current.deepest = max(current.deepest, depth + 1)
        return depth + 1

    def visit(self, node: Node) -> None:
        kind = node.type
        level, depth, parent = self.place(node)
        frame = _Frame(node.end_byte, level, depth)
        if kind in PYTHON_FUNCTIONS or kind in ECMA_FUNCTIONS:
            self.enter_function(node, frame, parent)
        elif kind == "class_definition":
            frame.is_class = True
        elif kind == "if_statement":
            if node.start_byte not in self.else_ifs:
                self.structural(level)
                frame.depth = self.control(depth)
            frame.regions = _fields(node, "consequence")
        elif kind in _LOOPS or kind in _SWITCHES:
            self.structural(level)
            frame.depth = self.control(depth)
            frame.regions = _fields(node, "body")
        elif kind == "try_statement":
            frame.depth = self.control(depth)
        elif kind in ("except_clause", "catch_clause"):
            self.structural(level)
            body = node.child_by_field_name("body")
            if body is None:
                body = next((c for c in node.named_children if c.type == "block"), None)
            frame.regions = (syntax.span(body),) if body else ()
        elif kind == "elif_clause":
            self.flat += 1
            frame.regions = _fields(node, "consequence")
        elif kind == "else_clause":
            self.flat += 1
            self.enter_else(node, frame)
        elif kind in ("conditional_expression", "ternary_expression"):
            self.structural(level)
            if self.python:
                parts = syntax.named(node)
                frame.regions = tuple(syntax.span(part) for part in parts[::2])
            else:
                frame.regions = _fields(node, "consequence", "alternative")
        self.stack.append(frame)

    def enter_else(self, node: Node, frame: _Frame) -> None:
        if self.python:
            frame.regions = _fields(node, "body")
            return
        children = syntax.named(node)
        if not children:
            return
        if children[0].type == "if_statement":
            self.else_ifs.add(children[0].start_byte)
        else:
            frame.regions = (syntax.span(children[0]),)

    def enter_function(self, node: Node, frame: _Frame, parent: _Frame | None) -> None:
        key = syntax.span(node)
        enclosing = self.functions[-1] if self.functions else None
        adds = 0 if enclosing is not None and enclosing.transparent else 1
        body = node.child_by_field_name("body")
        if body is not None and adds:
            frame.regions = (syntax.span(body),)
        name = self.declared.get(key) or syntax.text(node.child_by_field_name("name"))
        if self.python:
            is_method = parent is not None and parent.is_class
            transparent = body is not None and _is_decorator_wrapper(body)
        else:
            is_method = node.type == "method_definition"
            transparent = body is not None and enclosing is None and is_declarative(body)
        separate = bool(name) if self.separate is None else key in self.separate
        inline = not separate and enclosing is not None
        frame.depth = parent.depth if inline and parent is not None else 0
        frame.function = _Function(
            key,
            name,
            is_method,
            frame.level + adds,
            self.flat,
            self.bonused,
            self.levels,
            transparent,
            inline,
        )
        self.functions.append(frame.function)
        if name:
            self.by_name.setdefault(name, []).append(frame.function)

    def boolean(self, node: Node) -> None:
        self.close(node.start_byte)
        key = syntax.span(node)
        if key in self.consumed:
            return
        operators: list[str] = []
        operands: list[Node] = []
        pending: list[Node | str] = [node]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                operators.append(item)
                continue
            inner = _unparenthesized(item)
            operator = _logical_operator(inner)
            if operator is None:
                operands.append(inner)
                continue
            self.consumed.add(syntax.span(inner))
            left = inner.child_by_field_name("left")
            right = inner.child_by_field_name("right")
            pending += [part for part in (right, operator, left) if part is not None]
        if key in self.jsx and set(operators) == {"&&"} and operands[-1].type.startswith("jsx"):
            return
        self.flat += sum(1 for i, op in enumerate(operators) if i == 0 or op != operators[i - 1])

    def call(self, callee: Node) -> None:
        self.close(callee.start_byte)
        if callee.type == "identifier":
            name, on_self = syntax.text(callee), False
        else:
            if self.python:
                if syntax.text(callee.child_by_field_name("object")) not in ("self", "cls"):
                    return
                name = syntax.text(callee.child_by_field_name("attribute"))
            else:
                name = syntax.text(callee.child_by_field_name("property"))
            on_self = True
        for function in reversed(self.by_name.get(name, [])):
            if function.is_method == on_self:
                if not function.recursive:
                    function.recursive = True
                    self.flat += 1
                return


def _fields(node: Node, *names: str) -> tuple[tuple[int, int], ...]:
    children = (node.child_by_field_name(name) for name in names)
    return tuple(syntax.span(child) for child in children if child is not None)


def _unparenthesized(node: Node) -> Node:
    while node.type == "parenthesized_expression":
        inner = syntax.named(node)
        if not inner:
            break
        node = inner[0]
    return node


def _logical_operator(node: Node) -> str | None:
    if node.type not in ("boolean_operator", "binary_expression"):
        return None
    operator = syntax.text(node.child_by_field_name("operator"))
    return operator if operator in ("and", "or", "&&", "||") else None


def _is_decorator_wrapper(body: Node) -> bool:
    statements = syntax.named(body)
    if statements and statements[0].type == "expression_statement":
        first = syntax.named(statements[0])
        if len(first) == 1 and first[0].type == "string":
            statements = statements[1:]
    kinds = sorted(statement.type for statement in statements)
    return kinds in (
        ["function_definition", "return_statement"],
        ["decorated_definition", "return_statement"],
    )


def is_declarative(body: Node) -> bool:
    """Whether a JavaScript function body only declares things (the namespace idiom)."""
    if body.type != "statement_block":
        return False
    for statement in syntax.named(body):
        if statement.type in _DECLARATIONS:
            continue
        inner = syntax.named(statement)
        if statement.type == "expression_statement":
            allowed = bool(inner) and inner[0].type in ("assignment_expression", "string")
        else:
            returned = not inner or inner[0].type in ("identifier", "object")
            allowed = statement.type == "return_statement" and returned
        if not allowed:
            return False
    return True


def measure(
    root: Node, grammar: str, separate: Container[tuple[int, int]] | None = None
) -> dict[tuple[int, int], Complexity]:
    """Score every function and lambda under ``root``, keyed by (start_byte, end_byte).

    ``separate`` holds the spans of the functions that are reported on their own;
    every other one is inline. By default those are the functions that have a name.
    """
    python = grammar == "python"
    found = syntax.captures(grammar, _PYTHON_QUERY if python else _ECMA_QUERY, root)
    meter = _Meter(python, separate)
    if grammar in ("javascript", "tsx"):
        jsx = syntax.captures(grammar, _JSX_QUERY, root).get("jsx", [])
        meter.jsx = {syntax.span(node) for node in jsx}
    for node, tag in syntax.ordered(found):
        if tag == "node":
            meter.visit(node)
        elif tag == "bool":
            meter.boolean(node)
        elif tag == "callee":
            meter.call(node)
        elif tag == "jump":
            meter.close(node.start_byte)
            meter.flat += 1
        else:
            value = node.child_by_field_name("value")
            if value is not None:
                meter.declared[syntax.span(value)] = syntax.text(node.child_by_field_name("name"))
    meter.close(root.end_byte + 1)
    return meter.results
