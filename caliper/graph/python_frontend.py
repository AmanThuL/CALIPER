"""Extract functions, classes, imports and public symbols from a Python tree.

``public_symbols`` is the static ``__all__`` when a module declares one, otherwise
the module-level functions, classes and assigned names without a leading
underscore (imported names are not counted). A definition's line range starts at
its first decorator; its ``sloc`` counts code lines of the body only.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from tree_sitter import Node, Tree

from caliper.graph import cognitive, syntax
from caliper.graph.ir import ClassIR, FunctionIR, ImportIR

_BY_NAME = """
(call function: [(identifier) @_callee (attribute attribute: (identifier) @_callee)]
 (#any-of? @_callee "import_module" "__import__")) @node
"""
_QUERY = f"""
[(function_definition) (class_definition) (decorated_definition) (if_statement)
 (try_statement) (with_statement) (import_statement) (import_from_statement)
 (future_import_statement)] @node
(comment) @comment
{_BY_NAME}"""

_TYPE_CHECKING = frozenset({"TYPE_CHECKING", "typing.TYPE_CHECKING", "t.TYPE_CHECKING"})
_IMPORT_ERRORS = ("ImportError", "ModuleNotFoundError", "Exception", "BaseException")


@dataclass
class Parts:
    functions: list[FunctionIR]
    classes: list[ClassIR]
    imports: list[ImportIR]
    public_symbols: list[str]
    code_lines: frozenset[int]


@dataclass(slots=True)
class _Scope:
    end: int
    qualname: str = ""
    kind: str = ""  # "function", "class" or "" for a plain block statement
    in_function: bool = False
    type_only: bool = False
    optional: bool = False
    names: tuple[str, ...] = ()
    type_ranges: tuple[tuple[int, int], ...] = ()
    optional_ranges: tuple[tuple[int, int], ...] = ()


@dataclass(slots=True)
class _Definition:
    node: Node
    kind: str
    qualname: str
    names: tuple[str, ...]  # enclosing definition names, outermost first, then its own
    first_line: int
    decorators: tuple[str, ...]
    local: bool  # defined inside a function
    is_method: bool


def docstring_of(body: Node) -> Node | None:
    for child in body.named_children:
        if child.type == "comment":
            continue
        if child.type == "expression_statement" and child.named_child_count == 1:
            value = child.named_children[0]
            if value.type in ("string", "concatenated_string"):
                return value
        return None
    return None


def _inside(position: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(low <= position < high for low, high in ranges)


def _type_ranges(node: Node) -> tuple[tuple[int, int], ...]:
    condition = syntax.text(node.child_by_field_name("condition"))
    if condition in _TYPE_CHECKING:
        body = node.child_by_field_name("consequence")
        return (syntax.span(body),) if body else ()
    if condition.removeprefix("not ").strip() in _TYPE_CHECKING:
        return tuple(syntax.span(c) for c in node.named_children if c.type == "else_clause")
    return ()


def _optional_ranges(node: Node) -> tuple[tuple[int, int], ...]:
    handlers: list[tuple[int, int]] = []
    for clause in node.named_children:
        if clause.type != "except_clause":
            continue
        caught = clause.child_by_field_name("value")
        if caught is None:
            caught = next((c for c in syntax.named(clause) if c.type != "block"), None)
        if caught is None or any(name in syntax.text(caught) for name in _IMPORT_ERRORS):
            handlers.append(syntax.span(clause))
    body = node.child_by_field_name("body")
    if not handlers or body is None:
        return ()
    return (syntax.span(body), *handlers)


def _suppressed_ranges(node: Node) -> tuple[tuple[int, int], ...]:
    clause = next((c for c in node.named_children if c.type == "with_clause"), None)
    described = syntax.text(clause)
    body = node.child_by_field_name("body")
    if body and "suppress(" in described and any(n in described for n in _IMPORT_ERRORS):
        return (syntax.span(body),)
    return ()


def dotted_name(node: Node | None) -> str:
    """The name an import statement gives, without the white space Python allows in it."""
    if node is not None and node.type == "aliased_import":
        node = node.child_by_field_name("name")
    if node is None:
        return ""
    return "".join(syntax.text(c) for c in node.children if c.type in ("identifier", "."))


def source_module(statement: Node) -> tuple[str, int]:
    """Module and level that ``from ... import`` takes names from."""
    source = statement.child_by_field_name("module_name")
    if source is None or source.type != "relative_import":
        return dotted_name(source), 0
    parts = {child.type: child for child in source.named_children}
    return dotted_name(parts.get("dotted_name")), syntax.text(parts.get("import_prefix")).count(".")


def _imports(node: Node, scope: _Scope) -> list[ImportIR]:
    start = node.start_byte
    type_only = scope.type_only or _inside(start, scope.type_ranges)
    optional = scope.optional or _inside(start, scope.optional_ranges)
    line = syntax.start_line(node)

    def make(module: str, names: tuple[str, ...], level: int) -> ImportIR:
        return ImportIR(module, names, level, line, type_only, scope.in_function, optional)

    imported = node.children_by_field_name("name")
    if node.type == "import_statement":
        return [make(dotted_name(name), (), 0) for name in imported]
    if node.type == "future_import_statement":
        return [make("__future__", tuple(dotted_name(n) for n in imported), 0)]
    module, level = source_module(node)
    names = tuple(dotted_name(name) for name in imported)
    if not names and any(c.type == "wildcard_import" for c in node.named_children):
        names = ("*",)
    return [make(module, names, level)]


def _string_value(node: Node | None) -> str | None:
    """The value of a plain string literal."""
    if node is None or node.type not in ("string", "concatenated_string"):
        return None
    try:
        value = ast.literal_eval(syntax.text(node))
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _imports_by_name(function: Node | None) -> bool:
    if function is None or function.type != "attribute":
        return syntax.text(function) in ("import_module", "__import__")
    parts = [syntax.text(function.child_by_field_name(f)) for f in ("object", "attribute")]
    return parts == ["importlib", "import_module"]


def _import_arguments(call: Node) -> dict[str, Node | None]:
    """``name`` and ``package`` of a call that imports by name, empty for any other call."""
    arguments = call.child_by_field_name("arguments")
    given: dict[str, Node | None] = {}
    if arguments is None or not _imports_by_name(call.child_by_field_name("function")):
        return given
    for position, value in enumerate(syntax.named(arguments)):
        if value.type == "keyword_argument":
            keyword = syntax.text(value.child_by_field_name("name"))
            given[keyword] = value.child_by_field_name("value")
        elif position < 2:
            given["package" if position else "name"] = value
    return given


def computed_imports(root: Node) -> list[int]:
    """Lines that import a module whose name is not written there."""
    calls = syntax.captures("python", _BY_NAME, root).get("node", ())
    return [
        syntax.start_line(call)
        for call in calls
        if (name := _import_arguments(call).get("name")) is not None and _string_value(name) is None
    ]


def _dynamic_import(call: Node, scope: _Scope) -> ImportIR | None:
    """``importlib.import_module("a.b")`` and ``__import__("a.b")`` with a literal name.

    Marked optional: code that imports by name usually copes with the module's absence.
    """
    given = _import_arguments(call)
    name = _string_value(given.get("name"))
    if not name:
        return None
    module = name.lstrip(".")
    level = len(name) - len(module)
    if level:
        package = given.get("package")
        if syntax.text(package) != "__package__":
            anchor = _string_value(package)
            if anchor is None or level > 1:
                return None
            module, level = f"{anchor}.{module}", 0
    if not all(part.isidentifier() for part in module.split(".")):
        return None
    start = call.start_byte
    type_only = scope.type_only or _inside(start, scope.type_ranges)
    line = syntax.start_line(call)
    return ImportIR(module, (), level, line, type_only, scope.in_function, optional=True)


def _parameter_count(node: Node, is_method: bool) -> int:
    parameters = node.child_by_field_name("parameters")
    if parameters is None:
        return 0
    skipped = ("positional_separator", "keyword_separator")
    found = [p for p in syntax.named(parameters) if p.type not in skipped]
    if is_method and found and syntax.text(found[0]).split(":")[0] in ("self", "cls"):
        return len(found) - 1
    return len(found)


def _string_values(node: Node) -> tuple[list[str], bool]:
    """String literals in an ``__all__`` expression, and whether anything was not literal."""
    values: list[str] = []
    dynamic = False
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type == "string":
            content = [c for c in current.named_children if c.type == "string_content"]
            values.extend(syntax.text(c) for c in content)
        elif current.type in (
            "list",
            "tuple",
            "set",
            "binary_operator",
            "parenthesized_expression",
        ):
            pending.extend(syntax.named(current))
        else:
            dynamic = True
    return values, dynamic


# Statements that hold further module-level statements.
_BLOCKS = frozenset(
    {
        "block",
        "else_clause",
        "elif_clause",
        "except_clause",
        "finally_clause",
        "try_statement",
        "with_statement",
    }
)


@dataclass
class _Symbols:
    names: set[str] = field(default_factory=set)
    exported: set[str] | None = None  # the ``__all__`` entries, once one is seen
    dynamic: bool = False  # ``__all__`` has parts that are not literals

    def export(self, value: Node | None) -> None:
        values, unknown = _string_values(value) if value else ([], False)
        self.exported = (self.exported or set()) | set(values)
        self.dynamic = self.dynamic or unknown

    def statement(self, node: Node) -> list[Node]:
        """Record what ``node`` binds and return the statements nested in it."""
        kind = node.type
        if kind in ("function_definition", "class_definition"):
            self.names.add(syntax.text(node.child_by_field_name("name")))
        elif kind == "type_alias_statement":
            self.names.add(syntax.text(node.child_by_field_name("left")).split("[")[0])
        elif kind == "expression_statement":
            for expression in node.named_children:
                self.assignments(expression)
                self.all_call(expression)
        elif kind == "if_statement":
            if "__name__" not in syntax.text(node.child_by_field_name("condition")):
                return node.named_children
        elif kind in _BLOCKS:
            return node.named_children
        return []

    def assignments(self, expression: Node) -> None:
        """Follow a chain such as ``a = b = value``."""
        current: Node | None = expression
        while current is not None and current.type in ("assignment", "augmented_assignment"):
            left = current.child_by_field_name("left")
            if left is None:
                return
            current = current.child_by_field_name("right")
            self.target(left, current)

    def target(self, left: Node, value: Node | None) -> None:
        if syntax.text(left) == "__all__":
            self.export(value)
        elif left.type == "identifier":
            self.names.add(syntax.text(left))
        elif left.type in ("pattern_list", "tuple_pattern"):
            found = (c for c in left.named_children if c.type == "identifier")
            self.names.update(syntax.text(c) for c in found)

    def all_call(self, expression: Node) -> None:
        """``__all__.append(...)`` and ``__all__.extend(...)``."""
        if expression.type != "call":
            return
        callee = syntax.text(expression.child_by_field_name("function"))
        arguments = expression.child_by_field_name("arguments")
        if callee in ("__all__.append", "__all__.extend") and arguments:
            for argument in syntax.named(arguments):
                self.export(argument)


def module_symbols(root: Node) -> tuple[list[str], list[str] | None, bool]:
    """Module-level names, the ``__all__`` entries if declared, and whether it is dynamic."""
    symbols = _Symbols()
    pending = list(reversed(root.named_children))
    while pending:
        node = pending.pop()
        if node.type == "decorated_definition":
            node = node.child_by_field_name("definition") or node
        pending.extend(reversed(symbols.statement(node)))
    exported = None if symbols.exported is None else sorted(symbols.exported)
    return sorted(symbols.names), exported, symbols.dynamic


def _is_public(definition: _Definition, exported: list[str] | None) -> bool:
    if definition.local:
        return False
    top, *members = definition.names
    if exported is None:
        if top.startswith("_"):
            return False
    elif top not in exported:
        return False
    return all(not m.startswith("_") or (m.startswith("__") and m.endswith("__")) for m in members)


class _Extractor:
    """Walks the captured statements in pre-order, tracking the enclosing scopes."""

    def __init__(self, source: bytes, noncode: list[tuple[int, int]]) -> None:
        self.noncode = noncode  # comment and docstring spans
        self.definitions: list[_Definition] = []
        self.imports: list[ImportIR] = []
        self.decorated: dict[int, tuple[int, tuple[str, ...]]] = {}
        self.stack = [_Scope(end=len(source) + 1)]

    def visit(self, node: Node) -> None:
        while len(self.stack) > 1 and node.start_byte >= self.stack[-1].end:
            self.stack.pop()
        outer = self.stack[-1]
        kind = node.type
        if kind.endswith("import_statement") or kind == "import_from_statement":
            self.imports.extend(_imports(node, outer))
        elif kind == "call":
            item = _dynamic_import(node, outer)
            if item is not None:
                self.imports.append(item)
        elif kind == "decorated_definition":
            self.decorators(node)
        elif kind in ("function_definition", "class_definition"):
            self.stack.append(self.definition(node, outer))
        else:
            self.stack.append(_block_scope(node, outer))

    def decorators(self, node: Node) -> None:
        inner = node.child_by_field_name("definition")
        if inner is None:
            return
        marks = tuple(
            syntax.text(c)[1:].strip() for c in node.named_children if c.type == "decorator"
        )
        self.decorated[inner.start_byte] = (syntax.start_line(node), marks)

    def definition(self, node: Node, outer: _Scope) -> _Scope:
        name = syntax.text(node.child_by_field_name("name"))
        body = node.child_by_field_name("body")
        doc = docstring_of(body) if body is not None else None
        if doc is not None:
            self.noncode.append(syntax.span(doc))
        is_function = node.type == "function_definition"
        first_line, marks = self.decorated.get(node.start_byte, (syntax.start_line(node), ()))
        scope = _block_scope(node, outer)
        scope.qualname = f"{outer.qualname}.{name}" if outer.qualname else name
        scope.names = (*outer.names, name)
        scope.kind = "function" if is_function else "class"
        scope.in_function = outer.in_function or is_function
        self.definitions.append(
            _Definition(
                node,
                scope.kind,
                scope.qualname,
                scope.names,
                first_line,
                marks,
                local=outer.in_function,
                is_method=is_function and outer.kind == "class",
            )
        )
        return scope


def _block_scope(node: Node, outer: _Scope) -> _Scope:
    """The scope inside ``node``: flags are inherited, and some statements add ranges."""
    scope = _Scope(
        end=node.end_byte,
        qualname=outer.qualname,
        kind=outer.kind,
        in_function=outer.in_function,
        type_only=outer.type_only or _inside(node.start_byte, outer.type_ranges),
        optional=outer.optional or _inside(node.start_byte, outer.optional_ranges),
        names=outer.names,
        type_ranges=outer.type_ranges,
        optional_ranges=outer.optional_ranges,
    )
    if node.type == "if_statement":
        scope.type_ranges = _type_ranges(node) or scope.type_ranges
    elif node.type == "try_statement":
        scope.optional_ranges = _optional_ranges(node) or scope.optional_ranges
    elif node.type == "with_statement":
        scope.optional_ranges = _suppressed_ranges(node) or scope.optional_ranges
    return scope


def _public_symbols(root: Node) -> tuple[list[str], list[str] | None]:
    """The module's public names, and the ``__all__`` that decides visibility if static."""
    names, exported, dynamic = module_symbols(root)
    underscored_out = [n for n in names if not n.startswith("_")]
    if exported is None:
        return underscored_out, None
    if dynamic:
        return sorted(set(exported) | set(underscored_out)), None
    return exported, exported


def _class_ir(definition: _Definition, exported: list[str] | None) -> ClassIR:
    superclasses = definition.node.child_by_field_name("superclasses")
    bases = tuple(
        syntax.text(b)
        for b in (syntax.named(superclasses) if superclasses else [])
        if b.type != "keyword_argument"
    )
    return ClassIR(
        definition.qualname,
        definition.names[-1],
        definition.first_line,
        syntax.end_line(definition.node),
        _is_public(definition, exported),
        bases,
    )


def _function_ir(
    definition: _Definition,
    exported: list[str] | None,
    sloc: int,
    score: cognitive.Complexity,
) -> FunctionIR:
    return FunctionIR(
        definition.qualname,
        definition.names[-1],
        definition.first_line,
        syntax.end_line(definition.node),
        sloc,
        score.cognitive,
        score.nesting,
        _parameter_count(definition.node, definition.is_method),
        _is_public(definition, exported),
        definition.is_method,
        definition.decorators,
    )


def analyze(tree: Tree, source: bytes) -> Parts:
    root = tree.root_node
    found = syntax.captures("python", _QUERY, root)
    noncode = [syntax.span(c) for c in found.get("comment", ())]
    module_doc = docstring_of(root)
    if module_doc is not None:
        noncode.append(syntax.span(module_doc))
    extractor = _Extractor(source, noncode)
    for node, _ in syntax.ordered(found, "node"):
        extractor.visit(node)

    lines = syntax.code_lines(source, noncode)
    ordered_lines = sorted(lines)
    public, visibility = _public_symbols(root)
    scores = cognitive.measure(root, "python")

    functions: list[FunctionIR] = []
    classes: list[ClassIR] = []
    for definition in extractor.definitions:
        if definition.kind == "class":
            classes.append(_class_ir(definition, visibility))
            continue
        node = definition.node
        score = scores.get(syntax.span(node), cognitive.Complexity(0, 0))
        sloc = syntax.body_sloc(node, ordered_lines)
        functions.append(_function_ir(definition, visibility, sloc, score))
    return Parts(functions, classes, extractor.imports, public, lines)
