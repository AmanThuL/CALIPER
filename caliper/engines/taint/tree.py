"""Expressions of Python, JavaScript and TypeScript syntax trees behind one vocabulary."""

from __future__ import annotations

from collections.abc import Iterator

from tree_sitter import Node

from caliper.graph import syntax

Path = tuple[str, ...]
"""An access path: ``body["host"]``, ``body.get("host")`` and ``body.host`` are the same."""

FUNCTIONS = frozenset(
    {
        "function_definition",
        "lambda",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "arrow_function",
        "method_definition",
    }
)
CLASSES = frozenset({"class_definition", "class_declaration", "class"})
BLOCKS = frozenset({"module", "block", "program", "statement_block", "switch_case"})
STRINGS = frozenset({"string", "concatenated_string", "template_string"})
CALLS = frozenset({"call", "call_expression", "new_expression"})
_MEMBERS = {"attribute": "attribute", "member_expression": "property"}
_SUBSCRIPTS = {
    "subscript": ("value", "subscript"),
    "subscript_expression": ("object", "index"),
}
# Wrappers that do not change which value is meant.
_TRANSPARENT = frozenset(
    {
        "parenthesized_expression",
        "await",
        "await_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "expression_statement",
    }
)
NAMES = frozenset({"identifier", "shorthand_property_identifier", "this"})
# Calls that hand one entry of their receiver on.
_GETTERS = frozenset(
    {"get", "getlist", "getAll", "query", "param", "params", "header", "headers", "queries"}
)
# Methods whose result is the receiver in another form.
REWORKING = frozenset(
    [
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "casefold",
        "title",
        "capitalize",
        "split",
        "rsplit",
        "splitlines",
        "partition",
        "rpartition",
        "replace",
        "removeprefix",
        "removesuffix",
        "decode",
        "encode",
        "format",
        "format_map",
        "translate",
        "zfill",
        "join",
        "resolve",
        "absolute",
        "expanduser",
        "as_posix",
        "with_suffix",
        "toString",
        "trim",
        "trimStart",
        "trimEnd",
        "toLowerCase",
        "toUpperCase",
        "toLocaleLowerCase",
        "toLocaleUpperCase",
        "replaceAll",
        "slice",
        "substring",
        "substr",
        "concat",
        "padStart",
        "padEnd",
        "repeat",
        "normalize",
        "valueOf",
    ]
)

REQUEST_DATA = (
    r"(?:(?:flask\.|self\.)?request\.(?:args|form|values|json|data|cookies|headers|view_args|GET"
    r"|POST|COOKIES|query_params|path_params|match_info|get_json|get_data|query|body|params)\b"
    r"|req\.(?:query|body|params|headers|cookies|args|form|GET|POST)\b"
    r"|(?:ctx|c|context)\.req(?:uest)?\.(?:query|param|header|body|json|parseBody)\b)"
)
"""Text of an expression, without spaces, that reads what a client has sent."""

text = syntax.text


def named(node: Node) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"]


def field(node: Node | None, name: str) -> Node | None:
    return node.child_by_field_name(name) if node is not None else None


def inner(node: Node) -> Node:
    """The expression without parentheses, ``await``, casts and assertions."""
    while node.type in _TRANSPARENT:
        children = named(node)
        if not children:
            break
        node = children[0]
    return node


def same(a: Node | None, b: Node | None) -> bool:
    return a is not None and b is not None and a.id == b.id


def walk(node: Node) -> Iterator[Node]:
    """The node and everything below it, in document order."""
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.children))


def ancestors(node: Node) -> Iterator[Node]:
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def function_of(node: Node) -> Node | None:
    return next((a for a in ancestors(node) if a.type in FUNCTIONS), None)


def statement_of(node: Node) -> Node:
    """The statement that holds an expression."""
    current = node
    while current.parent is not None and current.parent.type not in BLOCKS:
        current = current.parent
    return current


def operator(node: Node) -> str:
    """The operator of a binary, unary or boolean expression, or of a comparison."""
    found = field(node, "operator") or field(node, "operators")
    return " ".join(text(found).split())  # `not in` can be spread over lines


def operands(node: Node) -> list[Node]:
    """Operands of a boolean, comparison or binary expression."""
    left, right = field(node, "left"), field(node, "right")
    if left is not None and right is not None:
        return [left, right]
    return named(node)


def negated(node: Node) -> Node | None:
    """The operand of ``not x`` or ``!x``."""
    if node.type == "not_operator" or (node.type == "unary_expression" and operator(node) == "!"):
        return field(node, "argument")
    return None


def callee(node: Node) -> Node | None:
    if node.type not in CALLS:
        return None
    return field(node, "constructor" if node.type == "new_expression" else "function")


def arguments(node: Node) -> list[Node]:
    """Positional and keyword arguments; a generator argument counts as one."""
    found = field(node, "arguments")
    if found is None:
        return []
    return named(found) if found.type in ("arguments", "argument_list") else [found]


def member(node: Node | None) -> tuple[Node, str] | None:
    """Object and name of ``object.name``."""
    if node is None or node.type not in _MEMBERS:
        return None
    owner = field(node, "object")
    return (owner, text(field(node, _MEMBERS[node.type]))) if owner is not None else None


def subscript(node: Node) -> tuple[Node, Node] | None:
    names = _SUBSCRIPTS.get(node.type)
    if names is None:
        return None
    owner, index = field(node, names[0]), field(node, names[1])
    return (owner, index) if owner is not None and index is not None else None


def method(node: Node) -> tuple[Node, str] | None:
    """Receiver and name of a method call."""
    return member(callee(node))


def call_name(node: Node) -> str:
    """Dotted text of what is called, without whitespace."""
    target = callee(node)
    return "".join(text(target).split()) if target is not None else ""


_QUOTES = frozenset({"string_start", "string_end"})


def literal(node: Node | None) -> str | None:
    """Content of a string without interpolation; escapes stay as written."""
    if node is None or node.type not in STRINGS:
        return None
    if node.type == "concatenated_string":
        parts = [literal(c) for c in named(node)]
        return None if None in parts else "".join(p for p in parts if p is not None)
    if any(c.type in ("interpolation", "template_substitution") for c in node.children):
        return None
    return "".join(text(c) for c in node.named_children if c.type not in _QUOTES)


def path_of(node: Node | None) -> Path | None:
    """Access path of an expression, None if it computes something."""
    steps: list[str] = []
    while node is not None:
        node = inner(node)
        if node.type in NAMES or node.type == "shorthand_property_identifier_pattern":
            return (text(node), *reversed(steps))
        if owned := member(node):
            node, name = owned
            steps.append(name)
        elif indexed := subscript(node):
            node, index = indexed
            key = literal(index)
            steps.append(key if key is not None else f"[{text(index)}]")
        elif node.type in CALLS and node.type != "new_expression":
            called, given = method(node), arguments(node)
            key = literal(given[0]) if given else None
            if called is not None and called[1] in _GETTERS and key is not None:
                node = called[0]
                steps.append(key)
                if called[1] not in ("get", "getlist", "getAll"):
                    steps.append(called[1])
            elif not given:
                node = callee(node)
                steps.append("()")
            else:
                return None
        else:
            return None
    return None


# What a string says about itself, not a part of it.
TESTS = frozenset({"isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric", "isidentifier"})


def reach(node: Node) -> Node:
    """The longest access path that starts with ``node``, up to a call that reworks it."""
    while (parent := node.parent) is not None:
        base: Node | None = None
        if parent.type in _TRANSPARENT and parent.type != "expression_statement":
            base = node
        elif owned := member(parent):
            base = owned[0] if owned[1] not in REWORKING | TESTS else None
        elif indexed := subscript(parent):
            base = indexed[0]
        elif parent.type in CALLS:
            base = callee(parent)
        if not same(base, node) or path_of(parent) is None:
            break
        node = parent
    return node


# Further methods whose result still holds the value: accessors and views.
KEEPING = REWORKING | frozenset(
    {
        *("get", "getlist", "getAll", "pop", "copy", "items", "values", "keys", "dict", "entries"),
        *("model_dump", "read", "readline", "readlines", "getvalue", "with_name", "joinpath"),
        *("filter", "find", "at", "shift", "flat", "reverse", "sort"),
        *("to_dict", "getall", "urlencode", "clone", "json", "text"),
    }
)


def discarding_call(node: Node) -> Node | None:
    """``source.ids.count()``: a call on the value whose result says little about it."""
    if node.parent is not None and same(callee(node.parent), node):
        node = node.parent  # `c.req.query("name")`: the source itself is a method
    while (parent := node.parent) is not None:
        if parent.type in _TRANSPARENT and parent.type != "expression_statement":
            node = parent
            continue
        owned, indexed = member(parent), subscript(parent)
        if (owned and same(owned[0], node)) or (indexed and same(indexed[0], node)):
            node = parent
            continue
        if parent.type not in CALLS or not same(callee(parent), node):
            return None
        name = method(parent)
        if name is None:
            return None
        given = arguments(parent)
        if any(converts(a) for a in given):
            return parent
        mapped = name[1] in ("map", "flatMap") and given and uses_parameter(given[0])
        if name[1] not in KEEPING and not mapped:
            return parent
        node = parent
    return None


def converts(argument: Node) -> bool:
    """``args.get("page", type=int)``"""
    if argument.type != "keyword_argument" or text(field(argument, "name")) != "type":
        return False
    return text(field(argument, "value")) in ("int", "float", "bool", "UUID", "uuid.UUID")


def uses_parameter(function: Node) -> bool:
    body = field(function, "body")
    listed = field(function, "parameter") or field(function, "parameters")
    if body is None or listed is None:
        return False
    first = listed if listed.type == "identifier" else (named(listed) or [None])[0]
    names = {text(n) for n in walk(first) if n.type in NAMES} if first is not None else set()
    return any(n.type in NAMES and text(n) in names for n in walk(body))


def bound_names(target: Node | None) -> list[str]:
    """Names that an assignment target, loop variable or parameter list binds."""
    if target is None:
        return []
    if target.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [text(target)]
    if target.type in _MEMBERS or target.type in _SUBSCRIPTS:
        path = path_of(target)
        return [".".join(path)] if path else []
    if target.type == "pair_pattern":
        return bound_names(field(target, "value"))
    if target.type in ("object_assignment_pattern", "assignment_pattern"):
        return bound_names(field(target, "left"))
    if target.type in (
        "pattern_list",
        "tuple_pattern",
        "list_pattern",
        "object_pattern",
        "array_pattern",
        "rest_pattern",
        "list_splat_pattern",
        "as_pattern_target",
        "tuple",
        "list",
    ):
        return [name for child in named(target) for name in bound_names(child)]
    return []


def binding(node: Node) -> tuple[Node | None, Node | None] | None:
    """Target and value of any construct that gives a name its value."""
    if node.type in ("assignment", "assignment_expression", "for_statement", "for_in_statement"):
        return field(node, "left"), field(node, "right")
    if node.type in ("augmented_assignment", "augmented_assignment_expression", "for_in_clause"):
        return field(node, "left"), field(node, "right")
    if node.type in ("variable_declarator", "named_expression"):
        return field(node, "name"), field(node, "value")
    if node.type == "as_pattern":
        children = named(node)
        return (children[-1], children[0]) if len(children) > 1 else None
    return None


LOOPS = frozenset({"for_statement", "for_in_statement", "for_in_clause"})
AUGMENTED = frozenset({"augmented_assignment", "augmented_assignment_expression"})


def name_of(function: Node) -> str:
    """Name of a function, also of ``const name = () => {}``."""
    parent = function.parent
    found = field(function, "name")
    if found is None and parent is not None and parent.type == "variable_declarator":
        found = field(parent, "name")
    return text(found)


def results(function: Node) -> list[Node]:
    """The expressions a function returns."""
    body = field(function, "body")
    if body is None:
        return []
    if body.type not in BLOCKS:
        return [body]
    found = []
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type in FUNCTIONS or node.type in CLASSES:
            continue
        if node.type == "return_statement":
            found += named(node)[:1]
            continue
        pending.extend(node.children)
    return sorted(found, key=lambda n: n.start_byte)
