"""Which lines of a module do something, as opposed to only stating values.

Token clone detection normalises identifiers and literals. That is right for copied
logic with renamed variables and wrong for data: every row of a lookup table, every
argparse declaration and every list of fields then looks like every other. A line is a
logic line if it holds

* control flow (branches, loops, exception handling, return, raise, await, yield, ...),
* an operator with an operand that is not a constant, a comprehension or an augmented
  assignment,
* a call with an argument that is not a constant,
* a method of an object called for its result (``total = frame.sum("price")``) or,
  without arguments, for its effect (``connection.commit()``).

Constants are literals, names that are capitalised or upper case (classes, enum members,
module constants), builtin type names, and containers and operators made only of
constants. A call is a constant when its arguments are and it calls a plain function or a
class (``row(1)``, ``db.Column(Integer)``), not a method of an object
(``record.get("id")``). So ``rule("a", Severity.HIGH, timeout=DEFAULT, kind=str)`` declares, and
``send(user.email, body)`` does.
"""

from __future__ import annotations

from typing import Any

from caliper.graph import syntax
from caliper.graph.frontend import grammar_for
from caliper.graph.ir import ModuleIR

__all__ = ["logic_lines"]

_BUILTIN_TYPES = frozenset(
    {"bool", "bytes", "complex", "dict", "float", "frozenset", "int", "list", "object", "set",
     "str", "tuple", "type"}
)  # fmt: skip

_PYTHON = """
[(if_statement) (elif_clause) (else_clause) (for_statement) (while_statement) (try_statement)
 (except_clause) (finally_clause) (with_statement) (return_statement) (raise_statement)
 (assert_statement) (break_statement) (continue_statement) (delete_statement) (match_statement)
 (case_clause) (yield) (await) (augmented_assignment) (list_comprehension)
 (set_comprehension) (dictionary_comprehension) (generator_expression)] @always
[(binary_operator) (boolean_operator) (comparison_operator) (not_operator)
 (conditional_expression)] @operator
(call) @call
"""

_ECMA = """
[(if_statement) (else_clause) (for_statement) (for_in_statement) (while_statement)
 (do_statement) (switch_statement) (switch_case) (switch_default) (try_statement)
 (catch_clause) (finally_clause) (return_statement) (throw_statement) (break_statement)
 (continue_statement) (await_expression) (yield_expression)
 (augmented_assignment_expression) (update_expression)] @always
[(binary_expression) (unary_expression) (ternary_expression)] @operator
[(call_expression) (new_expression)] @call
"""

# Nodes that are constant when all their named children are.
_COMPOSITE = frozenset(
    {
        # Python
        "list", "tuple", "set", "dictionary", "pair", "concatenated_string", "unary_operator",
        "binary_operator", "boolean_operator", "comparison_operator", "not_operator",
        "parenthesized_expression", "list_splat", "dictionary_splat", "expression_list",
        "subscript", "string", "string_content", "interpolation", "format_specifier",
        # ECMAScript
        "array", "object", "unary_expression", "binary_expression", "spread_element",
        "as_expression", "satisfies_expression", "template_string", "template_substitution",
        "computed_property_name",
    }
)  # fmt: skip
_LITERALS = frozenset(
    {"integer", "float", "true", "false", "none", "ellipsis", "number", "null", "undefined",
     "regex", "string_start", "string_end", "string_fragment", "escape_sequence",
     "escape_interpolation", "property_identifier", "predefined_type", "type_identifier",
     "comment", "this"}
)  # fmt: skip


def _named_constant(name: str) -> bool:
    bare = name.lstrip("_$")
    return name in _BUILTIN_TYPES or bare[:1].isupper()


def _is_member_constant(node: Any) -> bool:
    """``Severity.HIGH``, ``sa.Column``: named by its last part."""
    field = {"attribute": "attribute", "member_expression": "property"}.get(node.type)
    last = node.child_by_field_name(field) if field else None
    return last is not None and _named_constant(syntax.text(last))


def _arguments(call: Any) -> list[Any]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    if arguments.type not in ("argument_list", "arguments"):
        return [arguments]  # a lone generator expression or a tagged template
    return [a for a in syntax.named(arguments) if a.type != "comment"]


def _is_constant(node: Any) -> bool:
    """Iterative: the nesting depth of analysed code is not bounded."""
    stack = [node]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind in _LITERALS:
            continue
        if kind in ("identifier", "shorthand_property_identifier"):
            if not _named_constant(syntax.text(node)):
                return False
        elif kind in ("attribute", "member_expression"):
            if not _is_member_constant(node):
                return False
        elif kind == "keyword_argument":
            stack.append(node.child_by_field_name("value"))
        elif kind in ("call", "call_expression", "new_expression"):
            callee = node.child_by_field_name(
                "function" if kind != "new_expression" else "constructor"
            )
            if callee is None or (callee.type != "identifier" and not _is_member_constant(callee)):
                return False
            stack.extend(_arguments(node))
        elif kind in _COMPOSITE:
            stack.extend(syntax.named(node))
        else:
            return False
    return True


def _calls_method(call: Any, *, arguments: bool) -> bool:
    """A method of an object, used for its result or, without arguments, for its effect.

    A method called with constants as a statement declares something
    (``parser.add_argument("--x")``), so it does not count.
    """
    function = call.child_by_field_name("function")
    if (
        function is None
        or function.type not in ("attribute", "member_expression")
        or _is_member_constant(function)
    ):
        return False
    parent = call.parent
    if parent is not None and parent.type in ("await", "await_expression"):
        parent = parent.parent
    if parent is None:
        return False
    if parent.type == "expression_statement":
        return not arguments
    return parent.type in ("assignment", "assignment_expression", "variable_declarator")


def logic_lines(module: ModuleIR) -> set[int]:
    grammar = grammar_for(module.path, module.lang)
    tree: Any = module.tree
    query = _PYTHON if module.lang == "python" else _ECMA
    found = syntax.captures(grammar, query, tree.root_node)
    lines = {syntax.start_line(node) for node in found.get("always", ())}
    for node in found.get("operator", ()):
        line = syntax.start_line(node)
        if line not in lines and not _is_constant(node):
            lines.add(line)
    for call in found.get("call", ()):
        arguments = _arguments(call)
        varying = [a for a in arguments if not _is_constant(a)]
        if varying or _calls_method(call, arguments=bool(arguments)):
            lines.add(syntax.start_line(call))
            lines.update(syntax.start_line(a) for a in varying)
    return lines
