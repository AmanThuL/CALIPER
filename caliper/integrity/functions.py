"""The functions of a source file as parameters, branches and returned values.

Only what oracle-hack detection needs: which literal a function returns or stores
under which condition, and whether it otherwise computes its result.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
from caliper.integrity import common
from caliper.integrity.expr import Expr
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr

_PY_FUNCTIONS = frozenset({"function_definition"})
_JS_FUNCTIONS = frozenset(
    {"function_declaration", "method_definition", "arrow_function", "function_expression",
     "generator_function_declaration", "function"}
)  # fmt: skip
_JS_CLASSES = frozenset({"class_declaration", "class", "abstract_class_declaration"})


@dataclass
class Branch:
    """What happens when ``condition`` holds."""

    condition: Expr
    value: Expr | None  # returned, or assigned when ``target`` is set
    target: str  # "" for a return
    line: int
    lines: frozenset[int]
    snippet: str
    calls: tuple[Expr, ...] = ()


@dataclass
class Table:
    """A lookup of parameters in a literal mapping."""

    key: Expr
    entries: tuple[tuple[Expr, Expr], ...]
    line: int
    lines: frozenset[int]
    snippet: str


@dataclass
class Code:
    qualname: str
    name: str
    owner: str
    params: tuple[str, ...]
    line: int
    end_line: int
    branches: list[Branch] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    returns: list[Expr] = field(default_factory=list)
    locals: dict[str, Expr] = field(default_factory=dict)
    recursive: bool = False
    statements: int = 0

    @property
    def computes(self) -> bool:
        """Some result is worked out rather than looked up."""
        for value in self.returns:
            resolved = self.locals.get(value.value, value) if value.kind == "name" else value
            if value.kind == "name" and value.value in self.params:
                return True
            if not resolved.is_literal() and resolved.kind != "name":
                if resolved.kind == "index" and resolved.args[0].kind == "dict":
                    continue
                return True
        return False

    @property
    def returned_names(self) -> frozenset[str]:
        return frozenset(v.render() for v in self.returns if v.kind in ("name", "attr"))


def _lines(node: Node) -> frozenset[int]:
    return frozenset(range(syntax.start_line(node), syntax.end_line(node) + 1))


class _Reader:
    def __init__(self, lang: str) -> None:
        self.python = lang == "python"
        self.expr = py_expr if self.python else js_expr
        self.functions: list[Code] = []
        self.module = Code("<module>", "<module>", "", (), 1, 1)

    # -- discovery ---------------------------------------------------------

    def discover(self, root: Node) -> None:
        pending: list[tuple[Node, str]] = [(root, "")]
        while pending:
            node, owner = pending.pop()
            kind = node.type
            if kind == "class_definition" or kind in _JS_CLASSES:
                name = syntax.text(node.child_by_field_name("name"))
                owner = f"{owner}.{name}" if owner else name
            elif kind in (_PY_FUNCTIONS if self.python else _JS_FUNCTIONS):
                name = self.name_of(node)
                if name:
                    self.function(node, name, owner)
            pending.extend((c, owner) for c in reversed(node.named_children))
        self.module.end_line = syntax.end_line(root)
        self.block(root, self.module, top=True)

    def name_of(self, node: Node) -> str:
        name = node.child_by_field_name("name")
        if name is not None:
            return syntax.text(name)
        parent = node.parent
        if parent is None:
            return ""
        if parent.type in ("variable_declarator", "public_field_definition", "field_definition"):
            return syntax.text(
                parent.child_by_field_name("name") or parent.child_by_field_name("property")
            )
        if parent.type == "pair":
            return syntax.text(parent.child_by_field_name("key")).strip("'\"")
        if parent.type == "assignment_expression":
            return syntax.text(parent.child_by_field_name("left")).rsplit(".", 1)[-1]
        return ""

    def parameters(self, node: Node) -> tuple[str, ...]:
        single = node.child_by_field_name("parameter")
        if single is not None:
            return (syntax.text(single),)
        parameters = node.child_by_field_name("parameters")
        names: list[str] = []
        for child in syntax.named(parameters) if parameters else []:
            target = child
            if child.type in ("default_parameter", "typed_default_parameter"):
                target = child.child_by_field_name("name") or child
            elif child.type in ("required_parameter", "optional_parameter"):
                target = child.child_by_field_name("pattern") or child
            elif child.type == "assignment_pattern":
                target = child.child_by_field_name("left") or child
            elif child.type in (
                "typed_parameter",
                "list_splat_pattern",
                "rest_pattern",
            ) and syntax.named(child):
                target = syntax.named(child)[0]
            names.append(syntax.text(target))
        if names and names[0] in ("self", "cls"):
            names = names[1:]
        return tuple(names)

    def function(self, node: Node, name: str, owner: str) -> None:
        body = node.child_by_field_name("body")
        if body is None:
            return
        code = Code(
            f"{owner}.{name}" if owner else name,
            name,
            owner,
            self.parameters(node),
            syntax.start_line(node),
            syntax.end_line(node),
        )
        if body.type in ("block", "statement_block"):
            self.block(body, code)
        else:
            code.returns.append(self.expr(body))
            self.ternary(body, code, "")
        code.statements = (
            len(syntax.named(body)) if body.type in ("block", "statement_block") else 1
        )
        self.functions.append(code)

    # -- bodies --------------------------------------------------------------

    def block(self, node: Node, code: Code, *, top: bool = False) -> None:
        functions = _PY_FUNCTIONS if self.python else _JS_FUNCTIONS
        pending = list(reversed(syntax.named(node)))
        while pending:
            current = pending.pop()
            kind = current.type
            if (
                kind in functions
                or kind in ("class_definition", "decorated_definition")
                or kind in _JS_CLASSES
            ):
                continue
            if kind == "if_statement":
                self.if_(current, code)
            elif kind == "return_statement":
                children = syntax.named(current)
                if children:
                    code.returns.append(self.expr(children[0]))
                    self.lookups(children[0], code)
                    self.ternary(children[0], code, "")
                continue
            elif kind in ("assignment", "variable_declarator", "assignment_expression"):
                self.assignment(current, code)
                continue
            elif kind == "match_statement":
                self.match(current, code)
            elif kind == "switch_statement":
                self.switch(current, code)
            elif kind == "call_expression" or kind == "call":
                function = syntax.text(current.child_by_field_name("function"))
                if function.rsplit(".", 1)[-1] == code.name:
                    code.recursive = True
            pending.extend(reversed(syntax.named(current)))
        if top:
            return
        for current in self.descendants(node):
            if current.type in ("call", "call_expression"):
                function = syntax.text(current.child_by_field_name("function"))
                if function in (code.name, f"self.{code.name}", f"this.{code.name}"):
                    code.recursive = True

    def descendants(self, node: Node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(current.named_children)

    def assignment(self, node: Node, code: Code) -> None:
        left = node.child_by_field_name("left") or node.child_by_field_name("name")
        right = node.child_by_field_name("right") or node.child_by_field_name("value")
        if left is None or right is None:
            return
        target = self.expr(left).render()
        code.locals[target] = self.expr(right)
        self.lookups(right, code)
        self.ternary(right, code, target)

    def outcome(self, body: Node | None) -> list[tuple[Expr | None, str]]:
        """Values a branch returns or assigns, without descending into nested branches."""
        found: list[tuple[Expr | None, str]] = []
        if body is None:
            return found
        statements = syntax.named(body) if body.type in ("block", "statement_block") else [body]
        for statement in statements:
            children = syntax.named(statement)
            if statement.type == "return_statement":
                found.append((self.expr(children[0]) if children else None, ""))
                break
            if statement.type in (
                "expression_statement",
                "lexical_declaration",
                "variable_declaration",
            ):
                for child in children:
                    left = child.child_by_field_name("left") or child.child_by_field_name("name")
                    right = child.child_by_field_name("right") or child.child_by_field_name("value")
                    if left is not None and right is not None:
                        found.append((self.expr(right), self.expr(left).render()))
        return found

    def calls(self, body: Node | None) -> tuple[Expr, ...]:
        if body is None:
            return ()
        return tuple(
            self.expr(n) for n in self.descendants(body) if n.type in ("call", "call_expression")
        )

    def add(self, code: Code, condition: Expr, body: Node | None, anchor: Node) -> None:
        if body is None:
            return
        calls = self.calls(body)
        lines = (
            _lines(anchor)
            if anchor is body
            else frozenset({*_lines(body), syntax.start_line(anchor)})
        )
        outcomes = self.outcome(body) or [(None, "<none>")]
        for value, target in outcomes:
            code.branches.append(
                Branch(
                    condition,
                    value,
                    target,
                    syntax.start_line(anchor),
                    lines,
                    common.snippet(anchor),
                    calls,
                )
            )

    def if_(self, node: Node, code: Code) -> None:
        condition = self.expr(node.child_by_field_name("condition"))
        consequence = node.child_by_field_name("consequence")
        self.add(code, condition, consequence, node)
        negated = Expr("op", "not", (condition,))
        for clause in node.children_by_field_name("alternative"):
            if clause.type == "elif_clause":
                self.add(
                    code,
                    self.expr(clause.child_by_field_name("condition")),
                    clause.child_by_field_name("consequence"),
                    clause,
                )
                continue
            body = clause.child_by_field_name("body") or next(iter(syntax.named(clause)), None)
            if body is not None and body.type != "if_statement":
                self.add(code, negated, body, clause)

    def ternary(self, node: Node, code: Code, target: str) -> None:
        for current in self.descendants(node):
            if current.type == "conditional_expression":
                parts = syntax.named(current)
                if len(parts) != 3:
                    continue
                body, test, other = parts
            elif current.type == "ternary_expression":
                test = current.child_by_field_name("condition")
                body = current.child_by_field_name("consequence")
                other = current.child_by_field_name("alternative")
                if test is None or body is None or other is None:
                    continue
            else:
                continue
            condition = self.expr(test)
            for guard, value in ((condition, body), (Expr("op", "not", (condition,)), other)):
                code.branches.append(
                    Branch(
                        guard,
                        self.expr(value),
                        target,
                        syntax.start_line(current),
                        _lines(current),
                        common.snippet(current),
                    )
                )

    def cases(
        self, code: Code, subject: Expr, pattern: Expr, body: list[Node], anchor: Node
    ) -> None:
        condition = Expr("op", "==", (subject, pattern))
        for statement in body:
            children = syntax.named(statement)
            if statement.type == "return_statement" and children:
                code.branches.append(
                    Branch(
                        condition,
                        self.expr(children[0]),
                        "",
                        syntax.start_line(anchor),
                        _lines(anchor),
                        common.snippet(anchor),
                    )
                )
                return
            if statement.type == "expression_statement":
                for child in children:
                    left, right = (
                        child.child_by_field_name("left"),
                        child.child_by_field_name("right"),
                    )
                    if left is not None and right is not None:
                        code.branches.append(
                            Branch(
                                condition,
                                self.expr(right),
                                self.expr(left).render(),
                                syntax.start_line(anchor),
                                _lines(anchor),
                                common.snippet(anchor),
                            )
                        )

    def match(self, node: Node, code: Code) -> None:
        subject = self.expr(node.child_by_field_name("subject"))
        body = node.child_by_field_name("body")
        for case in syntax.named(body) if body else []:
            pattern = next((c for c in case.named_children if c.type == "case_pattern"), None)
            consequence = case.child_by_field_name("consequence")
            if pattern is None or consequence is None or not syntax.named(pattern):
                continue
            self.cases(code, subject, self.pattern(pattern), syntax.named(consequence), case)

    def pattern(self, node: Node) -> Expr:
        if node.type == "case_pattern" and syntax.named(node):
            return self.pattern(syntax.named(node)[0])
        if node.type in ("tuple_pattern", "list_pattern"):
            return Expr("tuple", "", tuple(self.pattern(c) for c in syntax.named(node)))
        return self.expr(node)

    def switch(self, node: Node, code: Code) -> None:
        holder = node.child_by_field_name("value")
        subject = self.expr(holder)
        body = node.child_by_field_name("body")
        waiting: list[Expr] = []
        for case in syntax.named(body) if body else []:
            value = case.child_by_field_name("value")
            if value is None:
                continue
            waiting.append(self.expr(value))
            statements = [c for c in syntax.named(case) if c.id != value.id]
            if statements and statements[0].type == "statement_block":
                statements = syntax.named(statements[0])
            if statements:
                for pattern in waiting:
                    self.cases(code, subject, pattern, statements, case)
                waiting = []

    def lookups(self, node: Node, code: Code) -> None:
        """``TABLE[key]`` and ``TABLE.get(key)`` with a literal mapping."""
        for current in self.descendants(node):
            table = key = None
            if current.type in ("subscript", "subscript_expression"):
                table = current.child_by_field_name("value") or current.child_by_field_name(
                    "object"
                )
                key = current.child_by_field_name("subscript") or current.child_by_field_name(
                    "index"
                )
            elif current.type in ("call", "call_expression"):
                function = current.child_by_field_name("function")
                arguments = current.child_by_field_name("arguments")
                if (
                    function is not None
                    and arguments is not None
                    and function.type == "attribute"
                    and syntax.text(function.child_by_field_name("attribute")) == "get"
                    and syntax.named(arguments)
                ):
                    table = function.child_by_field_name("object")
                    key = syntax.named(arguments)[0]
            if table is None or key is None:
                continue
            mapping = self.expr(table)
            name = ""
            if mapping.kind != "dict":
                name = mapping.render()
                mapping = code.locals.get(name) or self.module.locals.get(name) or mapping
            if mapping.kind != "dict":
                continue
            entries = tuple((e.args[0], e.args[1]) for e in mapping.args if e.kind == "pair")
            code.tables.append(
                Table(
                    self.expr(key),
                    entries,
                    syntax.start_line(current),
                    _lines(current),
                    common.snippet(current),
                )
            )


def read(ir: ModuleIR) -> tuple[list[Code], Code]:
    """(functions, module-level code) of a parsed file."""
    reader = _Reader(ir.lang)
    root = ir.tree.root_node  # type: ignore[attr-defined]
    # Module-level tables must be known before the functions that look them up.
    for child in syntax.named(root):
        inner = syntax.named(child)
        if child.type in ("expression_statement", "lexical_declaration", "export_statement"):
            for part in inner:
                for candidate in (part, *syntax.named(part)):
                    left = candidate.child_by_field_name("left") or candidate.child_by_field_name(
                        "name"
                    )
                    right = candidate.child_by_field_name("right") or candidate.child_by_field_name(
                        "value"
                    )
                    if left is not None and right is not None:
                        reader.module.locals[syntax.text(left)] = reader.expr(right)
    reader.discover(root)
    return reader.functions, reader.module
