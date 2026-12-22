"""Extract functions, classes, imports and public symbols from a Python tree.

``public_symbols`` is the static ``__all__`` when a module declares one, otherwise
the module-level functions, classes and assigned names without a leading
underscore (imported names are not counted). A definition's line range starts at
its first decorator; its ``sloc`` counts code lines of the body only.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from tree_sitter import Node, Tree

from caliper.graph import cognitive, syntax
from caliper.graph.ir import ClassIR, FunctionIR, ImportIR

_QUERY = """
[(function_definition) (class_definition) (decorated_definition) (if_statement)
 (try_statement) (with_statement) (import_statement) (import_from_statement)
 (future_import_statement)] @node
(comment) @comment
"""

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


def _dotted(node: Node) -> str:
    if node.type == "aliased_import":
        inner = node.child_by_field_name("name")
        return syntax.text(inner)
    return syntax.text(node)


def _imports(node: Node, scope: _Scope) -> list[ImportIR]:
    start = node.start_byte
    type_only = scope.type_only or _inside(start, scope.type_ranges)
    optional = scope.optional or _inside(start, scope.optional_ranges)
    line = syntax.start_line(node)

    def make(module: str, names: tuple[str, ...], level: int) -> ImportIR:
        return ImportIR(module, names, level, line, type_only, scope.in_function, optional)

    imported = node.children_by_field_name("name")
    if node.type == "import_statement":
        return [make(_dotted(name), (), 0) for name in imported]
    if node.type == "future_import_statement":
        return [make("__future__", tuple(_dotted(n) for n in imported), 0)]
    source = node.child_by_field_name("module_name")
    module, level = syntax.text(source), 0
    if source is not None and source.type == "relative_import":
        level = len(module) - len(module.lstrip("."))
        module = module.lstrip(". \t")
    names = tuple(_dotted(name) for name in imported)
    if not names and any(c.type == "wildcard_import" for c in node.named_children):
        names = ("*",)
    return [make("".join(module.split()), names, level)]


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


def module_symbols(root: Node) -> tuple[list[str], list[str] | None, bool]:
    """Module-level names, the ``__all__`` entries if declared, and whether it is dynamic."""
    names: set[str] = set()
    exported: set[str] | None = None
    dynamic = False
    pending = list(root.named_children)
    pending.reverse()
    while pending:
        node = pending.pop()
        kind = node.type
        if kind == "decorated_definition":
            node = node.child_by_field_name("definition") or node
            kind = node.type
        if kind in ("function_definition", "class_definition"):
            names.add(syntax.text(node.child_by_field_name("name")))
        elif kind == "type_alias_statement":
            names.add(syntax.text(node.child_by_field_name("left")).split("[")[0])
        elif kind == "if_statement":
            if "__name__" not in syntax.text(node.child_by_field_name("condition")):
                pending.extend(reversed(node.named_children))
        elif kind in (
            "block",
            "else_clause",
            "elif_clause",
            "except_clause",
            "finally_clause",
            "try_statement",
            "with_statement",
        ):
            pending.extend(reversed(node.named_children))
        elif kind == "expression_statement":
            for expression in node.named_children:
                current: Node | None = expression
                while current is not None and current.type in (
                    "assignment",
                    "augmented_assignment",
                ):
                    left = current.child_by_field_name("left")
                    right = current.child_by_field_name("right")
                    if left is None:
                        break
                    if syntax.text(left) == "__all__":
                        values, unknown = _string_values(right) if right else ([], False)
                        exported = (exported or set()) | set(values)
                        dynamic = dynamic or unknown
                    elif left.type == "identifier":
                        names.add(syntax.text(left))
                    elif left.type in ("pattern_list", "tuple_pattern"):
                        names.update(
                            syntax.text(c) for c in left.named_children if c.type == "identifier"
                        )
                    current = right
                if expression.type == "call":
                    callee = syntax.text(expression.child_by_field_name("function"))
                    arguments = expression.child_by_field_name("arguments")
                    if callee in ("__all__.append", "__all__.extend") and arguments:
                        for argument in syntax.named(arguments):
                            values, unknown = _string_values(argument)
                            exported = (exported or set()) | set(values)
                            dynamic = dynamic or unknown
    return sorted(names), None if exported is None else sorted(exported), dynamic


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


def analyze(tree: Tree, source: bytes) -> Parts:
    root = tree.root_node
    found = syntax.captures("python", _QUERY, root)
    noncode = [syntax.span(c) for c in found.get("comment", ())]
    module_doc = docstring_of(root)
    if module_doc is not None:
        noncode.append(syntax.span(module_doc))

    definitions: list[_Definition] = []
    imports: list[ImportIR] = []
    decorated: dict[int, tuple[int, tuple[str, ...]]] = {}
    stack = [_Scope(end=len(source) + 1)]
    for node, _ in syntax.ordered(found, "node"):
        while len(stack) > 1 and node.start_byte >= stack[-1].end:
            stack.pop()
        outer = stack[-1]
        kind = node.type
        if kind.endswith("import_statement") or kind == "import_from_statement":
            imports.extend(_imports(node, outer))
            continue
        if kind == "decorated_definition":
            inner = node.child_by_field_name("definition")
            if inner is not None:
                marks = tuple(
                    syntax.text(c)[1:].strip() for c in node.named_children if c.type == "decorator"
                )
                decorated[inner.start_byte] = (syntax.start_line(node), marks)
            continue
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
        if kind == "if_statement":
            scope.type_ranges = _type_ranges(node) or scope.type_ranges
        elif kind == "try_statement":
            scope.optional_ranges = _optional_ranges(node) or scope.optional_ranges
        elif kind == "with_statement":
            scope.optional_ranges = _suppressed_ranges(node) or scope.optional_ranges
        else:
            name = syntax.text(node.child_by_field_name("name"))
            body = node.child_by_field_name("body")
            doc = docstring_of(body) if body is not None else None
            if doc is not None:
                noncode.append(syntax.span(doc))
            is_function = kind == "function_definition"
            first_line, marks = decorated.get(node.start_byte, (syntax.start_line(node), ()))
            scope.qualname = f"{outer.qualname}.{name}" if outer.qualname else name
            scope.names = (*outer.names, name)
            scope.kind = "function" if is_function else "class"
            scope.in_function = outer.in_function or is_function
            definitions.append(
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
        stack.append(scope)

    lines = syntax.code_lines(source, noncode)
    ordered_lines = sorted(lines)
    names, exported, dynamic = module_symbols(root)
    if exported is None:
        public = [n for n in names if not n.startswith("_")]
    elif dynamic:
        public = sorted(set(exported) | {n for n in names if not n.startswith("_")})
    else:
        public = exported
    visibility = None if dynamic else exported
    scores = cognitive.measure(root, "python")

    functions: list[FunctionIR] = []
    classes: list[ClassIR] = []
    for definition in definitions:
        node = definition.node
        name = definition.names[-1]
        is_public = _is_public(definition, visibility)
        if definition.kind == "class":
            superclasses = node.child_by_field_name("superclasses")
            bases = tuple(
                syntax.text(b)
                for b in (syntax.named(superclasses) if superclasses else [])
                if b.type != "keyword_argument"
            )
            classes.append(
                ClassIR(
                    definition.qualname,
                    name,
                    definition.first_line,
                    syntax.end_line(node),
                    is_public,
                    bases,
                )
            )
            continue
        body = node.child_by_field_name("body")
        sloc = 0
        if body is not None:
            sloc = bisect_right(ordered_lines, syntax.end_line(body)) - bisect_left(
                ordered_lines, syntax.start_line(body)
            )
        score = scores.get(syntax.span(node), cognitive.Complexity(0, 0))
        functions.append(
            FunctionIR(
                definition.qualname,
                name,
                definition.first_line,
                syntax.end_line(node),
                sloc,
                score.cognitive,
                score.nesting,
                _parameter_count(node, definition.is_method),
                is_public,
                definition.is_method,
                definition.decorators,
            )
        )
    return Parts(functions, classes, imports, public, lines)
