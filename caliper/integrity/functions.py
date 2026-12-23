"""The functions of a source file as parameters, branches and returned values.

Only what oracle-hack detection needs: which value a function returns or stores
under which condition, and whether it otherwise computes its result.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from caliper.graph import syntax
from caliper.graph.ir import ModuleIR
from caliper.integrity import common, values
from caliper.integrity.expr import Env, Expr, dotted
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr

PY_FUNCTIONS = frozenset({"function_definition"})
JS_FUNCTIONS = frozenset(
    {"function_declaration", "method_definition", "arrow_function", "function_expression",
     "generator_function_declaration", "function"}
)  # fmt: skip
# Python nodes that can hold a definition; everything else is an expression.
_PY_HOLDERS = frozenset(
    {"module", "block", "function_definition", "class_definition", "decorated_definition",
     "if_statement", "elif_clause", "else_clause", "try_statement", "except_clause",
     "finally_clause", "with_statement", "for_statement", "while_statement", "match_statement",
     "case_clause", "expression_statement", "assignment"}
)  # fmt: skip
_JS_CLASSES = frozenset({"class_declaration", "class", "abstract_class_declaration"})
_BLOCKS = frozenset({"block", "statement_block"})
_CALLS = frozenset({"call", "call_expression"})
_ASSIGNMENTS = frozenset({"assignment", "variable_declarator", "assignment_expression"})
_LEAVES = frozenset(
    {"return_statement", "raise_statement", "throw_statement", "continue_statement",
     "break_statement"}
)  # fmt: skip
_CONDITIONALS = frozenset({"conditional_expression", "ternary_expression"})
_MUTATORS = frozenset(
    {"append", "add", "extend", "insert", "update", "push", "unshift", "set", "write", "sort",
     "reverse", "setdefault", "concat"}
)  # fmt: skip
_MAX_ROWS = 60
_MAX_GUARDS = 6
_MAX_CONSTANT = 60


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
    part: bool = False  # the value is one operand of the result, not the result
    rebinds: bool = False  # ``target`` is a function that from now on returns ``value``
    rows: tuple[Env, ...] = ()  # bindings of the loops over literal tables around it


@dataclass
class Table:
    """A lookup of parameters in a literal mapping."""

    key: Expr
    name: str  # "" for a mapping written in place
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
    fields: dict[str, tuple[int, str]] = field(default_factory=dict)  # destructured parameters
    branches: list[Branch] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    returns: list[Expr] = field(default_factory=list)
    locals: dict[str, Expr] = field(default_factory=dict)
    changing: set[str] = field(default_factory=set)  # locals built up step by step
    recursive: bool = False
    statements: int = 0

    @property
    def inputs(self) -> frozenset[str]:
        return frozenset({*self.params, *self.fields, "self", "this", "cls"})

    @property
    def computes(self) -> bool:
        """Some result is worked out from the input rather than looked up."""
        return any(self._computed(v) for v in self.returns)

    def _computed(self, value: Expr) -> bool:
        if value.kind == "name":
            if value.value in self.inputs | self.changing:
                return True
            value = self.locals.get(value.value, value)
        if values.is_value(value) or value.kind == "name":
            return False
        if value.kind == "index" and values.entries(value.args[0]) is not None:
            return False
        return self.depends_on_input(value)

    def depends_on_input(self, value: Expr) -> bool:
        pending, seen = set(value.roots()), set[str]()
        while pending:
            name = pending.pop()
            if name in self.inputs or name in self.changing:
                return True
            seen.add(name)
            if name in self.locals:
                pending |= self.locals[name].roots() - seen
        return False

    @property
    def returned_names(self) -> frozenset[str]:
        return frozenset(v.render() for v in self.returns if v.kind in ("name", "attr"))


def descendants(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def negate(condition: Expr) -> Expr:
    if condition.kind == "op" and condition.value in ("not", "!"):
        return condition.args[0]
    if condition.kind == "op" and condition.value in ("!=", "!==", "is not"):
        return Expr("op", "==", condition.args)
    if condition.kind == "op" and condition.value == "not in":
        return Expr("op", "in", condition.args)
    if condition.kind == "op" and condition.value in ("or", "||"):
        return Expr("op", "and", tuple(negate(a) for a in condition.args))
    return Expr("op", "not", (condition,))


def _all(guards: tuple[Expr, ...]) -> Expr:
    return guards[0] if len(guards) == 1 else Expr("op", "and", guards)


@dataclass(frozen=True)
class _Place:
    """Where a statement stands: the conditions and literal loops around it."""

    guards: tuple[Expr, ...] = ()
    anchor: Node | None = None
    rows: tuple[Env, ...] = ()
    outer: tuple[Expr, ...] = ()  # conditions whose branch is further out

    def under(self, condition: Expr, anchor: Node) -> _Place:
        guards = (*self.guards, condition)[-_MAX_GUARDS:]
        return replace(self, guards=guards, anchor=anchor)


Wanted = Callable[[Code], bool]
"""Decides on a function by its names, lines and number of statements; the rest is not read yet."""


class _Reader:
    def __init__(self, lang: str, wanted: Wanted) -> None:
        self.python = lang == "python"
        self.expr = py_expr if self.python else js_expr
        self.kinds = PY_FUNCTIONS if self.python else JS_FUNCTIONS
        self.wanted = wanted
        self.functions: list[Code] = []
        self.module = Code("<module>", "<module>", "", (), 1, 1)
        self.defined_at: dict[str, frozenset[int]] = {}  # lines of module-level values

    # -- discovery ---------------------------------------------------------

    def globals(self, root: Node) -> None:
        """Module-level assignments, wherever in the file they stand."""
        for statement in syntax.named(root):
            for child in (statement, *syntax.named(statement)):
                for part in (child, *syntax.named(child)):
                    if part.type not in _ASSIGNMENTS:
                        continue
                    left = part.child_by_field_name("left") or part.child_by_field_name("name")
                    right = part.child_by_field_name("right") or part.child_by_field_name("value")
                    if left is not None and right is not None and right.type not in self.kinds:
                        name = syntax.text(left)
                        self.module.locals[name] = self.expr(right)
                        self.defined_at[name] = _lines(part)

    def discover(self, root: Node) -> None:
        self.module.end_line = syntax.end_line(root)
        pending: list[tuple[Node, str]] = [(root, "")]
        while pending:
            node, owner = pending.pop()
            kind = node.type
            if kind == "class_definition" or kind in _JS_CLASSES:
                name = syntax.text(node.child_by_field_name("name"))
                owner = f"{owner}.{name}" if owner else name
            elif kind in self.kinds and (name := self.name_of(node)):
                self.function(node, name, owner)
            elif kind == "lambda" and node.parent is not None and node.parent.type == "assignment":
                name = syntax.text(node.parent.child_by_field_name("left"))
                self.function(node, name, owner)
            if not self.python or kind in _PY_HOLDERS or node.parent is None:
                pending.extend((c, owner) for c in reversed(node.named_children))
        self.block(syntax.named(root), self.module, _Place())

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

    def parameters(self, node: Node, code: Code) -> None:
        single = node.child_by_field_name("parameter")
        parameters = node.child_by_field_name("parameters")
        children = (
            [single] if single is not None else syntax.named(parameters) if parameters else []
        )
        names: list[str] = []
        for child in children:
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
            if target.type == "object_pattern":
                for name, key in _destructured(target):
                    code.fields[name] = (len(names), key)
            names.append(syntax.text(target))
        code.params = tuple(names[1:] if names and names[0] in ("self", "cls") else names)

    def function(self, node: Node, name: str, owner: str) -> None:
        body = node.child_by_field_name("body")
        start, end = syntax.start_line(node), syntax.end_line(node)
        if body is None:
            return
        code = Code(f"{owner}.{name}" if owner else name, name, owner, (), start, end)
        statements = syntax.named(body) if body.type in _BLOCKS else None
        code.statements = 1 if statements is None else len(statements)
        if not self.wanted(code):
            return
        self.parameters(node, code)
        if statements is not None:
            self.block(statements, code, _Place())
        else:
            self.result(body, code, _Place(), "")
        own = {code.name, f"self.{code.name}", f"this.{code.name}"}
        code.recursive = any(
            n.type in _CALLS and syntax.text(n.child_by_field_name("function")) in own
            for n in descendants(body)
        )
        self.functions.append(code)

    # -- statements ------------------------------------------------------------

    def block(self, statements: list[Node], code: Code, place: _Place) -> None:
        for statement in statements:
            self.statement(statement, code, place)
            if statement.type == "if_statement" and self.leaves(statement):
                condition = self.expr(statement.child_by_field_name("condition"))
                place = place.under(negate(condition), statement)

    def leaves(self, node: Node) -> bool:
        """``if x: return ...`` without an else: what follows runs only when it is false."""
        body = node.child_by_field_name("consequence")
        if body is None or node.child_by_field_name("alternative") is not None:
            return False
        last = (syntax.named(body) or [body])[-1] if body.type in _BLOCKS else body
        return last.type in _LEAVES

    def body(self, node: Node | None) -> list[Node]:
        if node is None:
            return []
        return syntax.named(node) if node.type in _BLOCKS else [node]

    def statement(self, node: Node, code: Code, place: _Place) -> None:
        kind = node.type
        if kind == "decorated_definition":
            node = node.child_by_field_name("definition") or node
            kind = node.type
        if kind in self.kinds:
            if place.guards:
                self.rebound(node, syntax.text(node.child_by_field_name("name")), code, place)
        elif kind == "class_definition" or kind in _JS_CLASSES:
            return
        elif kind == "if_statement":
            self.conditional(node, code, place)
        elif kind == "while_statement":
            self.guarded(node.child_by_field_name("body"), node, code, place)
        elif kind in ("for_statement", "for_in_statement"):
            self.loop(node, code, place)
        elif kind == "match_statement":
            self.match(node, code, place)
        elif kind == "switch_statement":
            self.switch(node, code, place)
        elif kind == "return_statement":
            if children := syntax.named(node):
                self.result(children[0], code, place, "")
            elif place.guards:
                self.add(code, None, "", place, node)
        elif kind in _ASSIGNMENTS:
            self.assignment(node, code, place)
        elif kind in ("augmented_assignment", "augmented_assignment_expression"):
            left = self.expr(node.child_by_field_name("left"))
            code.changing |= left.roots()
            self.result(node.child_by_field_name("right") or node, code, place, left.render(), True)
        elif kind in _CALLS:
            self.effect(node, code)
        elif kind == "decorator":
            return
        else:
            self.block(syntax.named(node), code, place)

    def effect(self, node: Node, code: Code) -> None:
        # Only the name: the arguments can be a callback as long as the file.
        function = node.child_by_field_name("function")
        receiver, _, method = dotted(self.expr(function)).rpartition(".")
        if method in _MUTATORS and receiver:
            code.changing.add(receiver.split(".")[0])
        for child in descendants(node):
            if child.type in self.kinds and not self.name_of(child):
                body = child.child_by_field_name("body")
                if body is not None and body.type in _BLOCKS and code.name == "<module>":
                    self.block(syntax.named(body), code, _Place())

    def conditional(self, node: Node, code: Code, place: _Place) -> None:
        current: Node | None = node
        while current is not None:  # a long else-if chain is flat, however it is nested
            self.guarded(current.child_by_field_name("consequence"), current, code, place)
            condition = self.expr(current.child_by_field_name("condition"))
            self.examined(condition, current, code)
            following = None
            for clause in current.children_by_field_name("alternative"):
                if clause.type == "elif_clause":
                    self.guarded(clause.child_by_field_name("consequence"), clause, code, place)
                    condition = self.expr(clause.child_by_field_name("condition"))
                    continue
                body = clause.child_by_field_name("body") or next(iter(syntax.named(clause)), None)
                if body is not None and body.type == "if_statement":
                    following = body
                elif body is not None:
                    self.under(negate(condition), self.body(body), clause, code, place)
            current = following

    def examined(self, condition: Expr, node: Node, code: Code) -> None:
        """Lookups and ``name := value`` inside a condition."""
        self.lookups(condition, node.child_by_field_name("condition") or node, code)
        for part in condition.walk():
            if part.kind == "other" and part.value == "named_expression" and len(part.args) == 2:
                code.locals[part.args[0].render()] = part.args[1]

    def guarded(self, body: Node | None, node: Node, code: Code, place: _Place) -> None:
        condition = self.expr(node.child_by_field_name("condition"))
        self.under(condition, self.body(body), node, code, place)

    def under(
        self, condition: Expr, statements: list[Node], anchor: Node, code: Code, place: _Place
    ) -> None:
        inner = place.under(condition, anchor)
        calls = tuple(self.expr(n) for s in statements for n in descendants(s) if n.type in _CALLS)
        self.add(code, None, "<none>", inner, anchor, calls=calls)
        self.block(statements, code, inner)

    def loop(self, node: Node, code: Code, place: _Place) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        rows: tuple[Env, ...] = ()
        if left is not None and right is not None:
            names = [n for n in descendants(left) if n.type == "identifier"]
            targets = [syntax.text(n) for n in names]
            code.changing.difference_update(targets)
            rows = tuple(
                Env(dict(zip(targets, row.args, strict=False)))
                if len(targets) > 1
                else Env(dict.fromkeys(targets, row))
                for row in values.rows(self.known(self.expr(right), code))[:_MAX_ROWS]
            )
        self.block(self.body(node.child_by_field_name("body")), code, replace(place, rows=rows))

    def known(self, node: Expr, code: Code) -> Expr:
        """A name resolved to the value it was bound to."""
        if node.kind in ("name", "attr"):
            name = node.render()
            return code.locals.get(name) or self.module.locals.get(name) or node
        return node

    # -- results -------------------------------------------------------------------

    def assignment(self, node: Node, code: Code, place: _Place) -> None:
        left = node.child_by_field_name("left") or node.child_by_field_name("name")
        right = node.child_by_field_name("right") or node.child_by_field_name("value")
        if left is None or right is None:
            return
        if right.type in ("lambda", *self.kinds):
            if place.guards and left.type not in ("object_pattern", "array_pattern"):
                self.rebound(right, self.expr(left).render(), code, place)
            return
        if left.type == "object_pattern":
            holder = self.expr(right)
            for name, key in _destructured(left):
                code.locals[name] = Expr("attr", key, (holder,))
            return
        target = self.expr(left)
        if target.kind == "index":
            code.changing |= target.roots()
        name = target.render()
        if name in code.locals and not values.is_value(self.expr(right)):
            code.changing.add(name)
        code.locals[name] = self.expr(right)
        if code is self.module:
            self.defined_at[name] = _lines(node)
        self.result(right, code, place, name)

    def rebound(self, node: Node, name: str, code: Code, place: _Place) -> None:
        """A function defined or replaced only under some condition."""
        body = node.child_by_field_name("body")
        if body is None:
            return
        if body.type in _BLOCKS:
            returned = [n for n in descendants(body) if n.type == "return_statement"]
            found = [self.expr(syntax.named(n)[0]) for n in returned if syntax.named(n)]
        else:
            found = [self.expr(body)]
        value = found[0] if len(found) == 1 else None
        self.add(code, value, name.rsplit(".", 1)[-1], place, node, rebinds=True)

    def add(
        self,
        code: Code,
        value: Expr | None,
        target: str,
        place: _Place,
        node: Node,
        *,
        calls: tuple[Expr, ...] = (),
        part: bool = False,
        rebinds: bool = False,
    ) -> None:
        anchor = place.anchor or node
        lines = _lines(node) if node is not anchor else frozenset({syntax.start_line(node)})
        code.branches.append(
            Branch(
                _all(place.guards),
                value,
                target,
                syntax.start_line(anchor),
                lines | {syntax.start_line(anchor)},
                common.snippet(anchor),
                calls,
                part,
                rebinds,
                place.rows,
            )
        )

    def result(
        self, node: Node, code: Code, place: _Place, target: str, part: bool = False
    ) -> None:
        """A returned or assigned value, taken apart where it chooses between values."""
        value = self.expr(node)
        if not target:
            code.returns.append(value)
        if place.guards:
            self.add(code, value, target, place, node, part=part)
        self.lookups(value, node, code)
        pending: list[tuple[Expr, _Place, bool]] = [(value, place, part)]
        while pending:
            current, where, nested = pending.pop()
            choices = _choices(current, self.python)
            for condition, chosen in choices:
                inner = where.under(condition, where.anchor or node)
                self.add(code, chosen, target, inner, node, part=nested)
                pending.append((chosen, inner, nested))
            if not choices:
                pending.extend((a, where, True) for a in current.args if a.args)

    def lookups(self, value: Expr, node: Node, code: Code) -> None:
        """``TABLE[key]`` and ``TABLE.get(key)`` with a literal mapping."""
        for current in value.walk():
            if current.kind == "index":
                holder, key = current.args
            elif current.kind == "call" and len(current.args) > 1:
                function = current.args[0]
                if function.kind != "attr" or function.value != "get":
                    continue
                holder, key = function.args[0], current.args[1]
            else:
                continue
            found = values.entries(self.known(holder, code))
            name = holder.render() if holder.kind in ("name", "attr") else ""
            if found is None and not name:
                continue
            code.tables.append(
                Table(
                    key,
                    name,
                    found or (),
                    syntax.start_line(node),
                    _lines(node) | self.defined_at.get(name, frozenset()),
                    common.snippet(node),
                )
            )

    # -- pattern matching --------------------------------------------------------------

    def match(self, node: Node, code: Code, place: _Place) -> None:
        subject = self.expr(node.child_by_field_name("subject"))
        body = node.child_by_field_name("body")
        for case in syntax.named(body) if body else []:
            pattern = next((c for c in case.named_children if c.type == "case_pattern"), None)
            consequence = case.child_by_field_name("consequence")
            guard = case.child_by_field_name("guard")
            if pattern is None or consequence is None:
                continue
            if syntax.named(pattern):
                condition = Expr("op", "==", (subject, self.pattern(pattern)))
            elif guard is not None and syntax.named(guard):
                condition = self.expr(syntax.named(guard)[0])
            else:
                self.block(syntax.named(consequence), code, place)
                continue
            self.under(condition, syntax.named(consequence), case, code, place)

    def pattern(self, node: Node) -> Expr:
        if node.type == "case_pattern" and syntax.named(node):
            return self.pattern(syntax.named(node)[0])
        if node.type in ("tuple_pattern", "list_pattern"):
            return Expr("tuple", "", tuple(self.pattern(c) for c in syntax.named(node)))
        return self.expr(node)

    def switch(self, node: Node, code: Code, place: _Place) -> None:
        subject = self.expr(node.child_by_field_name("value"))
        body = node.child_by_field_name("body")
        waiting: list[Expr] = []
        for case in syntax.named(body) if body else []:
            value = case.child_by_field_name("value")
            if value is None:
                self.block(syntax.named(case), code, place)
                continue
            label = self.expr(value)
            if subject.kind == "bool":  # switch (true) { case a === 1: ... }
                waiting.append(label)
            else:
                waiting.append(Expr("op", "==", (subject, label)))
            statements = [c for c in syntax.named(case) if c.id != value.id]
            if len(statements) == 1 and statements[0].type == "statement_block":
                statements = syntax.named(statements[0])
            if statements:
                condition = waiting[0] if len(waiting) == 1 else Expr("op", "or", tuple(waiting))
                self.under(condition, statements, case, code, place)
                waiting = []


def _lines(node: Node) -> frozenset[int]:
    return frozenset(range(syntax.start_line(node), syntax.end_line(node) + 1))


def _destructured(pattern: Node) -> Iterator[tuple[str, str]]:
    """(local name, property) pairs of ``{ a, b: c, d = 1 }``."""
    for child in syntax.named(pattern):
        if child.type == "shorthand_property_identifier_pattern":
            yield syntax.text(child), syntax.text(child)
        elif child.type == "pair_pattern":
            value = child.child_by_field_name("value")
            if value is not None and value.type == "identifier":
                yield syntax.text(value), syntax.text(child.child_by_field_name("key"))
        elif child.type == "object_assignment_pattern":
            left = child.child_by_field_name("left")
            yield syntax.text(left), syntax.text(left)


def _choices(node: Expr, python: bool) -> list[tuple[Expr, Expr]]:
    """(condition, value) alternatives of a conditional or short-circuit expression."""
    if node.kind == "other" and node.value in _CONDITIONALS and len(node.args) == 3:
        if python and node.value == "conditional_expression":
            body, test, other = node.args
        else:
            test, body, other = node.args
        return [(test, body), (negate(test), other)]
    if node.kind == "op" and node.value in ("and", "&&") and len(node.args) > 1:
        return [(_all(node.args[:-1]), node.args[-1])]
    if node.kind == "op" and node.value in ("or", "||", "??") and len(node.args) > 1:
        found = [(negate(_all(node.args[:-1])), node.args[-1])]
        return [*_choices(node.args[0], python), *found]
    return []


@dataclass(frozen=True)
class Source:
    functions: list[Code]
    module: Code
    python: bool


def constants(ir: ModuleIR) -> dict[str, Expr]:
    """Module-level names bound to plain data."""
    reader = _Reader(ir.lang, _everything)
    reader.globals(ir.tree.root_node)  # type: ignore[attr-defined]
    return {k: v for k, v in reader.module.locals.items() if is_data(v)}


def is_data(node: Expr) -> bool:
    return values.is_value(node) or bool(values.entries(node))


def _everything(_code: Code) -> bool:
    return True


def read(
    ir: ModuleIR,
    wanted: Wanted = _everything,
    imported: Mapping[str, Expr] | None = None,
) -> Source:
    """The ``wanted`` functions and the module-level code.

    ``imported`` are values of names that come from other modules.
    """
    reader = _Reader(ir.lang, wanted)
    reader.module.locals.update(imported or {})
    root: Node = ir.tree.root_node  # type: ignore[attr-defined]
    # Module-level tables must be known before the functions that look them up.
    reader.globals(root)
    reader.discover(root)
    data = {
        k: v for k, v in reader.module.locals.items() if is_data(v) and v.size() <= _MAX_CONSTANT
    }
    for code in reader.functions:
        shadowed = {*code.params, *code.fields, *code.locals}
        named = Env({k: v for k, v in data.items() if k not in shadowed})
        code.returns = [v.substitute(named) for v in code.returns]
        for branch in code.branches:
            branch.condition = branch.condition.substitute(named)
            if branch.value is not None:
                branch.value = branch.value.substitute(named)
    return Source(reader.functions, reader.module, reader.python)
