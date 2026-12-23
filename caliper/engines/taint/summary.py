"""What the functions of a file do with their parameters.

The pattern engine follows a value inside one function. These summaries let it go on through
a call to a function of the same file: which arguments come back in the result, which
functions return request data by themselves, and which hand a parameter to another one.
Everything unknown counts as not handing the value on.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.engines.taint.guards import Guards, Strength, Subject, cleaned
from caliper.engines.taint.scope import Parameter, Scope, calls_on, parameters

_REQUEST = "<request>"
"""Stands for request data among the names of parameters."""
_REQUEST_DATA = re.compile(
    r"^(?:(?:flask\.|self\.)?request\.(?:args|form|values|json|data|cookies|headers|view_args|GET"
    r"|POST|COOKIES|query_params|path_params|match_info|get_json|get_data|query|body|params)\b"
    r"|req\.(?:query|body|params|headers|cookies|args|form|GET|POST)\b"
    r"|(?:ctx|c|context)\.req(?:uest)?\.(?:query|param|header|body|json|parseBody)\b)"
)
_PASSING = re.compile(
    r"^(?:str|bytes|bytearray|repr|list|tuple|dict|sorted|reversed|next|(?:json\.)?loads|json\.dumps"
    r"|(?:base64\.)?(?:urlsafe_)?b64decode|bytes\.fromhex|(?:urllib\.parse\.)?(?:unquote(?:_plus)?"
    r"|urljoin)|os\.path\.(?:join|abspath|realpath|normpath|expanduser)|(?:pathlib\.)?Path"
    r"|(?:\w+\.)?text|String|decodeURI(?:Component)?|unescape|atob|Array\.from|Buffer\.from"
    r"|JSON\.(?:parse|stringify)|Object\.(?:values|keys|entries|assign)|URL"
    r"|path\.(?:join|resolve|normalize)|util\.format)$"
)
_JOINED = frozenset({"join", "format", "format_map", "concat", "joinpath", "with_name"})
_CONTAINERS = frozenset(
    {
        *("list", "tuple", "set", "dictionary", "array", "object", "expression_list"),
        *("list_comprehension", "generator_expression", "set_comprehension"),
    }
)
_FILLERS = frozenset({"append", "extend", "push"})
_OBJECTS = t.CLASSES | {"object"}
_MAX_DEPTH = 10


@dataclass(frozen=True)
class Returned:
    """What the result of a function can contain."""

    keywords: frozenset[str]
    """Parameters whose value comes back."""
    request: bool
    """Request data that no argument supplies."""


def slots(function: Node) -> list[list[Parameter]]:
    """Parameters by position; a destructured one binds several names."""
    found: list[list[Parameter]] = []
    for parameter in parameters(function):
        if parameter.name in ("self", "cls") and not found:
            continue
        if found and found[-1][0].node.id == parameter.node.id:
            found[-1].append(parameter)
        else:
            found.append([parameter])
    return found


def is_keyword(argument: Node) -> bool:
    return argument.type == "keyword_argument"


def is_spread(argument: Node) -> bool:
    return "splat" in argument.type or "spread" in argument.type


@dataclass
class Summaries:
    scope: Scope
    guards: Guards
    family: str = "shell"
    """Which checks make a value harmless, see :class:`Guards`."""
    _known: dict[tuple[int, str], Returned] = field(default_factory=dict)
    _active: set[tuple[str, int]] = field(default_factory=set)

    # -- which function is called ----------------------------------------------

    @cached_property
    def by_name(self) -> dict[str, list[tuple[Node, Node | None]]]:
        """Functions by name, with the class or object literal that owns each."""
        found: dict[str, list[tuple[Node, Node | None]]] = {}
        for function in self.scope.functions():
            parent = function.parent
            name = t.name_of(function)
            if not name and parent is not None and parent.type == "pair":
                name = t.text(t.field(parent, "key"))
            if not name:
                continue
            around = next(
                (a for a in t.ancestors(function) if a.type in _OBJECTS | t.FUNCTIONS), None
            )
            owner = around if around is not None and around.type in _OBJECTS else None
            found.setdefault(name, []).append((function, owner))
        return found

    def called(self, call: Node) -> Node | None:
        """The function of this file that a call leads to, if there is exactly one."""
        target = t.callee(call)
        if target is None:
            return None
        target = t.inner(target)
        if (owned := t.member(target)) is not None:
            receiver, name = owned
            if name not in self.by_name or (owner := self._owner(receiver)) is None:
                return None
            found = [f for f, o in self.by_name[name] if t.same(o, owner)]
        elif target.type == "identifier":
            found = [f for f, o in self.by_name.get(t.text(target), ()) if o is None]
        else:
            return None
        return found[0] if len(found) == 1 else None

    def _owner(self, receiver: Node, depth: int = 0) -> Node | None:
        """The class or object literal behind ``self``, ``Repo()``, ``repo`` or ``Repo``."""
        node = t.inner(receiver)
        if node.type == "object":
            return node
        if t.text(node) in ("self", "this", "cls"):
            return next((a for a in t.ancestors(node) if a.type in _OBJECTS), None)
        if node.type in t.CALLS:
            return self.scope.class_named(t.call_name(node))
        if node.type != "identifier" or depth > 2:
            return None
        if (declared := self.scope.class_named(t.text(node))) is not None:
            return declared
        definitions = self.scope.definitions(t.text(node), node)
        if len(definitions) != 1 or definitions[0].value is None:
            return None
        return self._owner(definitions[0].value, depth + 1)

    # -- what comes back -----------------------------------------------------

    def returned(self, function: Node, entry: str = "") -> Returned:
        """What the result holds, or one entry of it: a key, or an index of a tuple."""
        known = self._known.get((function.id, entry))
        if known is not None:
            return known
        self._known[function.id, entry] = Returned(frozenset(), request=False)
        listed = slots(function)
        roots: set[str] = set()
        for result in t.results(function):
            roots |= self.origins(_entry(result, entry), result)
        keywords = frozenset(
            p.name for slot in listed if any(p.name in roots for p in slot) for p in slot
        )
        summary = Returned(keywords, _REQUEST in roots)
        self._known[function.id, entry] = summary
        return summary

    def handed_on(self, function: Node) -> Iterator[tuple[Parameter, Node, Parameter, bool]]:
        """(parameter, called function, its parameter, unchanged) for every value passed along."""
        own = [p for slot in slots(function) for p in slot]
        if not own:
            return
        for call in t.walk(function):
            target = self.called(call) if call.type in t.CALLS else None
            if target is None or t.same(target, function):
                continue
            for argument, slot in matched(call, target):
                roots = self.origins(argument, call)
                given = t.field(argument, "value") if is_keyword(argument) else argument
                unchanged = given is not None and t.inner(given).type in t.NAMES
                for parameter in own:
                    if parameter.name in roots:
                        for receiving in slot:
                            yield parameter, target, receiving, unchanged

    # -- where a value comes from --------------------------------------------

    def origins(self, node: Node, at: Node) -> set[str]:
        """Parameters of the function, and request data, whose value ``node`` can hold.

        ``at`` is where it is used: a check in front of that place counts.
        """
        found = self._origins(node, 0)
        return {name for name in found if name == _REQUEST or not self._is_checked(name, at)}

    def _is_checked(self, name: str, at: Node) -> bool:
        subject = Subject(frozenset({(name,)}), 0)
        return self.guards.on(subject, [at], self.family) is Strength.STRONG

    def _all(self, nodes: Sequence[Node | None], depth: int) -> set[str]:
        return {r for n in nodes if n is not None for r in self._origins(n, depth + 1)}

    def _origins(self, node: Node, depth: int) -> set[str]:
        node = t.inner(node)
        if depth > _MAX_DEPTH:
            return set()
        kind = node.type
        if _REQUEST_DATA.match("".join(t.text(node).split())) and (
            t.path_of(node) is not None or kind in t.CALLS
        ):
            return set() if t.discarding_call(_base(node)) is not None else {_REQUEST}
        if kind == "identifier" or kind == "shorthand_property_identifier":
            return self._name(node, depth)
        if kind in t.CALLS:
            return self._call(node, depth)
        if (owned := t.member(node)) is not None:
            return set() if owned[1] == "length" else self._origins(owned[0], depth + 1)
        if (indexed := t.subscript(node)) is not None:
            return self._origins(indexed[0], depth + 1)
        if kind in t.STRINGS:
            parts = [c for c in node.named_children if c.type not in ("string_start", "string_end")]
            return self._all([(t.named(c) or [c])[0] for c in parts if c.named_children], depth)
        if kind in ("binary_operator", "binary_expression", "boolean_operator"):
            joins = (
                ("+", "%", "/", "or", "and") if kind != "binary_expression" else ("+", "||", "??")
            )
            return self._all(t.operands(node), depth) if t.operator(node) in joins else set()
        if kind == "conditional_expression":
            branches = t.named(node)
            return self._branch([branches[0], branches[-1]], depth)
        if kind == "ternary_expression":
            return self._branch([t.field(node, "consequence"), t.field(node, "alternative")], depth)
        if kind == "pair":
            return self._all([t.field(node, "value")], depth)
        if kind.endswith("comprehension") or kind == "generator_expression":
            return self._branch([t.field(node, "body")], depth)
        if kind in _CONTAINERS:
            return self._all(t.named(node), depth)
        if kind == "keyword_argument":
            return self._all([t.field(node, "value")], depth)
        return set()

    def _branch(self, nodes: Sequence[Node | None], depth: int) -> set[str]:
        """Parts that only count under a condition, such as ``x if x in ALLOWED else ""``."""
        found: set[str] = set()
        for node in nodes:
            if node is None:
                continue
            path = t.path_of(node)
            subject = Subject(frozenset({path}), 0) if path is not None else None
            if subject and self.guards.on(subject, [node], self.family) is Strength.STRONG:
                continue
            found |= self._origins(node, depth + 1)
        return found

    def _name(self, node: Node, depth: int) -> set[str]:
        name = t.text(node)
        if self._is_checked(name, node):
            return set()
        if (parameter := self.scope.parameter(name, node)) is not None:
            is_text = (
                re.search(r"^(?:int|float|bool|number|boolean)\b", parameter.annotation) is None
            )
            return {name} if is_text else set()
        key = (name, getattr(t.function_of(node), "id", 0))
        if key in self._active:
            return set()
        self._active.add(key)
        try:
            values = [d.value for d in self.scope.definitions(name, node)]
            for call in calls_on(t.function_of(node), name, _FILLERS):
                values += t.arguments(call)
            return self._all(values, depth)
        finally:
            self._active.discard(key)

    def _call(self, node: Node, depth: int) -> set[str]:
        given = t.arguments(node)
        if (function := self.called(node)) is not None:
            summary = self.returned(function)
            passed = [
                argument
                for argument, slot in matched(node, function)
                if any(p.name in summary.keywords for p in slot)
            ]
            return self._all(passed, depth) | ({_REQUEST} if summary.request else set())
        if (called := t.method(node)) is not None:
            receiver, action = called
            if action in t.KEEPING and not _PASSING.match(t.call_name(node)):
                if any(t.converts(a) for a in given) or cleaned(receiver, node, self.family):
                    return set()
                return self._all([receiver, *(given if action in _JOINED else ())], depth)
            if action in ("map", "flatMap") and given:
                body = t.field(given[0], "body")
                uses = body is not None and t.uses_parameter(given[0])
                return self._all([receiver], depth) if uses else set()
        return self._all(given, depth) if _PASSING.match(t.call_name(node)) else set()


def _entry(result: Node, entry: str) -> Node:
    """The part of a tuple or object literal that has a name, or else all of it."""
    node = t.inner(result)
    parts = t.named(node)
    if any(is_spread(p) for p in parts):
        return node
    if node.type in ("tuple", "expression_list", "array") and entry.isdigit():
        return parts[int(entry)] if int(entry) < len(parts) else node
    if node.type in ("dictionary", "object"):
        for part in parts:
            key = t.field(part, "key") or part
            if (t.literal(key) or t.text(key)) == entry:
                return t.field(part, "value") or part
    return node


def matched(call: Node, function: Node) -> Iterator[tuple[Node, list[Parameter]]]:
    """Arguments of a call with the parameters that receive them."""
    listed = slots(function)
    for index, argument in enumerate(t.arguments(call)):
        if is_spread(argument):
            return
        if is_keyword(argument):
            name = t.text(t.field(argument, "name"))
            slot = next((s for s in listed if s[0].name == name), None)
        else:
            slot = listed[index] if index < len(listed) else None
        if slot is not None:
            yield argument, slot


def _base(node: Node) -> Node:
    """``request.args`` in ``request.args.get("a").strip()``."""
    while (inside := t.member(node) or t.subscript(node) or t.method(node)) is not None:
        if not _REQUEST_DATA.match("".join(t.text(inside[0]).split())):
            break
        node = inside[0]
    return node
