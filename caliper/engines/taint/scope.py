"""Where names get their values."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from tree_sitter import Node

from caliper.engines.taint import tree as t

_PARAMETERS = frozenset(
    {
        "typed_parameter",
        "typed_default_parameter",
        "default_parameter",
        "required_parameter",
        "optional_parameter",
    }
)


@dataclass(frozen=True)
class Definition:
    name: str
    node: Node
    """The assignment, loop or declaration."""
    value: Node | None
    function: Node | None


@dataclass(frozen=True)
class Parameter:
    name: str
    node: Node
    annotation: str
    default: Node | None


def parameters(function: Node) -> list[Parameter]:
    """Parameters in order, without the ones that collect the rest."""
    single = t.field(function, "parameter")  # x => ...
    listed = t.field(function, "parameters")
    nodes = [single] if single is not None else t.named(listed) if listed is not None else []
    found = []
    for node in nodes:
        target: Node | None = node
        annotation, default = "", None
        if node.type in _PARAMETERS:
            target = t.field(node, "name") or t.field(node, "pattern") or t.named(node)[0]
            annotation = t.text(t.field(node, "type")).lstrip(": ")
            default = t.field(node, "value")
        elif node.type in ("assignment_pattern", "object_assignment_pattern"):
            target, default = t.field(node, "left"), t.field(node, "right")
        found += [Parameter(n, node, annotation, default) for n in t.bound_names(target)]
    return found


def _pairs(target: Node | None, value: Node | None) -> list[tuple[Node | None, Node | None]]:
    """``a, b = 1, x`` is two definitions."""
    if target is not None and value is not None and target.type in _TUPLES:
        names, values = t.named(target), t.named(value)
        plain = not any("splat" in n.type for n in (*names, *values))
        if value.type in _TUPLES and len(names) == len(values) and plain:
            return list(zip(names, values, strict=True))
    return [(target, value)]


_TUPLES = frozenset({"pattern_list", "tuple_pattern", "expression_list", "tuple"})


_OWNERS = t.CLASSES | t.FUNCTIONS


@dataclass
class Scope:
    """Every definition of a module, found on first use."""

    root: Node
    _definitions: dict[str, list[Definition]] | None = None
    _functions: list[Node] = field(default_factory=list)
    _named: dict[str, list[Node]] = field(default_factory=dict)
    _classes: dict[str, Node] = field(default_factory=dict)

    def _index(self) -> dict[str, list[Definition]]:
        if self._definitions is not None:
            return self._definitions
        found: dict[str, list[Definition]] = {}
        # The enclosing function travels with the walk: asking each node for it is quadratic.
        pending: list[tuple[Node, Node | None]] = [(self.root, None)]
        while pending:
            node, function = pending.pop()
            bound = t.binding(node)
            for target, value in _pairs(*bound) if bound is not None else ():
                for name in t.bound_names(target):
                    found.setdefault(name, []).append(Definition(name, node, value, function))
            if node.type in ("class_definition", "class_declaration"):
                self._classes.setdefault(t.text(t.field(node, "name")), node)
            if node.type in t.FUNCTIONS:
                self._functions.append(node)
                self._named.setdefault(t.name_of(node), []).append(node)
                function = node
            pending.extend((child, function) for child in reversed(node.children))
        self._definitions = found
        return found

    def functions(self) -> list[Node]:
        self._index()
        return self._functions

    def function_named(self, name: str, *, method: bool = False) -> Node | None:
        """The function (or method) that a name means, if the file has only one of that name."""
        self._index()
        found = self._named.get(name, []) if name else []
        if len(found) != 1:
            return None
        around = next((a.type for a in t.ancestors(found[0]) if a.type in _OWNERS), "")
        return found[0] if (around in t.CLASSES) is method else None

    def called(self, call: Node) -> Node | None:
        """The function of this file that a call runs before anything else happens."""
        owner, _, name = t.call_name(call).rpartition(".")
        if owner not in ("", "self", "this", "cls") or call.type == "new_expression":
            return None
        found = self.function_named(name, method=owner != "")
        if found is None or found.children[0].type != "async":
            return found
        awaited = call.parent is not None and call.parent.type in ("await", "await_expression")
        return found if awaited else None

    def attribute(self, name: str) -> list[Definition]:
        """What ``self.name`` can be: set in a method or in the body of the class."""
        known = self._index()
        own = [d for owner in ("self", "this", "cls") for d in known.get(f"{owner}.{name}", ())]
        return own + [d for d in known.get(name, ()) if d.function is None]

    def class_named(self, name: str) -> Node | None:
        self._index()
        return self._classes.get(name)

    def parameter(self, name: str, at: Node) -> Parameter | None:
        """The parameter that ``name`` means at a place, unless it is shadowed."""
        for function in [a for a in t.ancestors(at) if a.type in t.FUNCTIONS]:
            for parameter in parameters(function):
                if parameter.name == name:
                    return parameter
            if any(t.same(d.function, function) for d in self._index().get(name, ())):
                return None
        return None

    def definitions(self, name: str, at: Node) -> list[Definition]:
        """Definitions of a name in the innermost function that has any, in order."""
        known = self._index().get(name, [])
        for function in [a for a in t.ancestors(at) if a.type in t.FUNCTIONS]:
            if local := [d for d in known if t.same(d.function, function)]:
                return local
            if any(p.name == name for p in parameters(function)):
                return []
        return [d for d in known if d.function is None]

    def before(self, name: str, at: Node) -> Definition | None:
        """The last definition in front of a place, or the comprehension around it."""
        known = self.definitions(name, at)
        for definition in known:
            clause = definition.node
            if clause.type == "for_in_clause" and clause.parent is not None:
                around = clause.parent
                if around.start_byte <= at.start_byte < around.end_byte:
                    return definition
        found = [d for d in known if d.node.start_byte < at.start_byte]
        return found[-1] if found else None


def calls_on(function: Node | None, name: str, methods: frozenset[str]) -> Iterator[Node]:
    """Calls such as ``name.append(x)`` inside a function."""
    if function is None:
        return
    for node in t.walk(function):
        called = t.method(node) if node.type in t.CALLS else None
        if called is not None and called[1] in methods and t.text(called[0]) == name:
            yield node
