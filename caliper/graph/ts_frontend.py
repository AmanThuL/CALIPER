"""Extract functions, classes, imports and exports from TypeScript and JavaScript trees.

A function is reported when it has a name: its own, or the variable, property,
field or assignment target it is bound to. An anonymous function is reported (as
``<callee>.<callback>``) only when no enclosing function is reported and it has
non-zero cognitive complexity, so that top-level request handlers cannot escape
the complexity gate. In test files, suite callbacks (``describe``), and everywhere purely
declarative IIFE wrappers, are transparent: their contents are reported individually.

``public_symbols`` is the module's export surface (ES and CommonJS), with
``default`` for the default export.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, replace
from functools import cache

from tree_sitter import Node, Tree

from caliper.graph import cognitive, syntax
from caliper.graph.ir import ClassIR, FunctionIR, ImportIR
from caliper.graph.python_frontend import Parts

_CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_FUNCTIONS = cognitive.ECMA_FUNCTIONS
_FIELDS = frozenset({"field_definition", "public_field_definition"})
_NAMESPACES = frozenset({"internal_module", "module"})
_TYPE_CONTEXTS = frozenset({"type_alias_declaration", "type_annotation", "interface_declaration"})
_SUITES = frozenset({"describe", "fdescribe", "xdescribe", "context", "suite"})
# Higher-order wrappers whose result is still "the function" bound to the name.
_WRAPPERS = frozenset(
    {
        "memo", "forwardRef", "useCallback", "observer", "debounce", "throttle", "asyncHandler",
        "catchAsync", "defineComponent", "React.memo", "React.forwardRef", "React.useCallback",
    }
)  # fmt: skip
_TRANSPARENT_EXPRESSIONS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "await_expression",
    }
)

# Expressions with the value of their last part: ``(a, b)`` and ``<T>b``.
_LAST_PART = frozenset({"sequence_expression", "type_assertion"})

_ESCAPE = re.compile(
    r"\\(?:x(?P<hex>[0-9a-fA-F]{2})|u(?P<short>[0-9a-fA-F]{4})|u\{(?P<long>[0-9a-fA-F]{1,8})\}"
    r"|(?P<octal>[0-7]{1,3})|(?P<line>\r\n|[\n\r\u2028\u2029])|(?P<other>.))",
    re.DOTALL,
)
_SINGLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}


@cache
def _query(grammar: str) -> str:
    kinds = [
        *sorted(_FUNCTIONS),
        "class_declaration",
        "class",
        "variable_declarator",
        "pair",
        "assignment_expression",
        "export_statement",
        "import_statement",
        "call_expression",
        "try_statement",
    ]
    if grammar == "javascript":
        kinds.append("field_definition")
    else:
        kinds += ["abstract_class_declaration", "public_field_definition", "class_body"]
        kinds += [*sorted(_NAMESPACES), *sorted(_TYPE_CONTEXTS)]
    pattern = "[" + " ".join(f"({kind})" for kind in kinds) + "] @node\n"
    pattern += "[(comment) (hash_bang_line)] @comment\n"
    if grammar != "typescript":
        pattern += "(jsx_expression) @jsx\n"
    return pattern


@cache
def _import_query(grammar: str) -> str:
    kinds = [
        "import_statement",
        "export_statement",
        "call_expression",
        "variable_declarator",
        "try_statement",
        *sorted(_FUNCTIONS),
    ]
    if grammar != "javascript":
        kinds += [*sorted(_NAMESPACES), *sorted(_TYPE_CONTEXTS)]
    return "[" + " ".join(f"({kind})" for kind in kinds) + "] @node\n"


@dataclass(slots=True)
class _Scope:
    end: int
    chain: tuple[str, ...] = ()
    in_function: bool = False
    reported: bool = False  # some enclosing function is reported
    optional: bool = False
    type_context: bool = False
    optional_range: tuple[int, int] | None = None


@dataclass(slots=True)
class _Binding:
    name: str
    first_line: int
    member: bool = False
    private: bool = False


@dataclass(slots=True)
class _Record:
    node: Node
    name: str
    chain: tuple[str, ...]
    first_line: int
    local: bool
    private: bool
    is_method: bool = False
    decorators: tuple[str, ...] = ()
    anonymous: bool = False


def _unquoted(node: Node | None) -> str:
    value = syntax.text(node)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'`":
        return value[1:-1]
    return value


def _decoded(match: re.Match[str]) -> str:
    digits = match["hex"] or match["short"] or match["long"]
    if digits:
        code = int(digits, 16)
        # Half of a surrogate pair is no text of its own, and no path holds one.
        return match[0] if code > sys.maxunicode or 0xD800 <= code < 0xE000 else chr(code)
    if match["octal"]:
        return chr(int(match["octal"], 8))
    if match["line"]:
        return ""
    return _SINGLE_ESCAPES.get(match["other"], match["other"])


def _literal(node: Node) -> str | None:
    """The value of a string argument without substitutions, escapes decoded."""
    if node.type not in ("string", "template_string") or any(
        c.type == "template_substitution" for c in node.named_children
    ):
        return None
    value = _unquoted(node)
    return _ESCAPE.sub(_decoded, value) if "\\" in value else value


def _unwrap(node: Node | None) -> Node | None:
    """The function, class or object a binding refers to, through casts and known wrappers."""
    while node is not None:
        if node.type in _TRANSPARENT_EXPRESSIONS:
            children = syntax.named(node)
            node = children[0] if children else None
        elif node.type == "call_expression":
            callee = syntax.text(node.child_by_field_name("function"))
            arguments = node.child_by_field_name("arguments")
            if callee not in _WRAPPERS or arguments is None:
                return node
            candidates = syntax.named(arguments)
            node = candidates[0] if candidates else None
        else:
            return node
    return None


def _root_identifier(node: Node | None) -> str:
    while node is not None:
        if node.type == "member_expression":
            node = node.child_by_field_name("object")
        elif node.type == "call_expression":
            node = node.child_by_field_name("function")
        else:
            return syntax.text(node) if node.type == "identifier" else ""
    return ""


def _callee_label(node: Node) -> str:
    if node.type == "identifier":
        return syntax.text(node)
    if node.type == "member_expression":
        member = syntax.text(node.child_by_field_name("property"))
        owner = node.child_by_field_name("object")
        if owner is not None and owner.type in ("identifier", "this"):
            return f"{syntax.text(owner)}.{member}"
        return member
    return ""


def _decorator_text(node: Node) -> str:
    return syntax.text(node)[1:].strip()


def _pattern_names(node: Node) -> list[str]:
    """Identifiers bound by a declarator name (plain or destructuring)."""
    names: list[str] = []
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in ("identifier", "shorthand_property_identifier_pattern"):
            names.append(syntax.text(current))
        elif current.type == "pair_pattern":
            value = current.child_by_field_name("value")
            if value is not None:
                pending.append(value)
        elif current.type in ("assignment_pattern", "object_assignment_pattern"):
            left = current.child_by_field_name("left")
            if left is not None:
                pending.append(left)
        elif current.type in ("object_pattern", "array_pattern", "rest_pattern"):
            pending.extend(syntax.named(current))
    return names


def _required_names(pattern: Node) -> tuple[str, ...]:
    """Names taken from a module by ``const {a, b: c} = require(...)``."""
    if pattern.type != "object_pattern":
        return ()
    names: list[str] = []
    for child in syntax.named(pattern):
        if child.type == "shorthand_property_identifier_pattern":
            names.append(syntax.text(child))
        elif child.type == "pair_pattern":
            names.append(_unquoted(child.child_by_field_name("key")))
        elif child.type == "object_assignment_pattern":
            names.append(syntax.text(child.child_by_field_name("left")))
    return tuple(names)


def _declared_names(declaration: Node) -> list[str]:
    if declaration.type == "ambient_declaration":
        return [n for child in syntax.named(declaration) for n in _declared_names(child)]
    if declaration.type in ("lexical_declaration", "variable_declaration"):
        names: list[str] = []
        for child in syntax.named(declaration):
            pattern = child.child_by_field_name("name")
            if pattern is not None:
                names.extend(_pattern_names(pattern))
        return names
    name = declaration.child_by_field_name("name")
    return [_unquoted(name)] if name is not None else []


def _specifiers(clause: Node) -> list[tuple[str, str, bool]]:
    """(local name, outer name, type-only) for each import or export specifier."""
    found = []
    for child in syntax.named(clause):
        if child.type not in ("import_specifier", "export_specifier"):
            continue
        local = _unquoted(child.child_by_field_name("name"))
        alias = child.child_by_field_name("alias")
        outer = _unquoted(alias) if alias is not None else local
        found.append((local, outer, syntax.has_token(child, "type")))
    return found


def _parameter_count(node: Node) -> int:
    if node.child_by_field_name("parameter") is not None:
        return 1
    parameters = node.child_by_field_name("parameters")
    if parameters is None:
        return 0
    count = 0
    for child in syntax.named(parameters):
        if child.type == "decorator":
            continue
        pattern = child.child_by_field_name("pattern")
        count += pattern is None or pattern.type != "this"
    return count


class _Extractor:
    def __init__(self, source: bytes, test: bool) -> None:
        self.test = test
        self.imports: list[ImportIR] = []
        self.requirers = {"require"}  # names of a ``require`` function
        self.create_requirers = {"createRequire"}
        self.module_namespaces: set[str] = set()
        self.functions: list[_Record] = []
        self.classes: list[_Record] = []
        self.bindings: dict[tuple[int, int], _Binding] = {}
        self.callbacks: dict[tuple[int, int], str] = {}
        self.transparent: set[tuple[int, int]] = set()
        self.required: dict[tuple[int, int], tuple[str, ...]] = {}
        self.decorators: dict[tuple[int, int], tuple[str, ...]] = {}
        self.exported: set[str] = set()
        self.public: set[str] = set()
        self.stack = [_Scope(end=len(source) + 1)]

    def visit(self, node: Node) -> None:
        while len(self.stack) > 1 and node.start_byte >= self.stack[-1].end:
            self.stack.pop()
        outer = self.stack[-1]
        kind = node.type
        inside = outer.optional_range
        optional = outer.optional or (
            inside is not None and inside[0] <= node.start_byte < inside[1]
        )
        scope = replace(outer, end=node.end_byte, optional=optional)
        push = False
        if kind in _FUNCTIONS:
            self.function(node, scope)
            push = True
        elif kind in _CLASSES:
            self.class_(node, scope)
            push = True
        elif kind == "variable_declarator":
            push = self.declarator(node, scope)
        elif kind == "pair":
            key = node.child_by_field_name("key")
            push = self.bind(node, scope, _unquoted(key), "value", member=True)
        elif kind in _FIELDS:
            self.field(node)
        elif kind == "assignment_expression":
            push = self.assignment(node, scope)
        elif kind == "export_statement":
            self.export(node, scope)
        elif kind == "import_statement":
            self.import_(node, scope)
        elif kind == "call_expression":
            self.call(node, scope)
        elif kind == "class_body":
            self.member_decorators(node)
        elif kind == "try_statement":
            body = node.child_by_field_name("body")
            if body is not None and node.child_by_field_name("handler") is not None:
                scope.optional_range = syntax.span(body)
                push = True
        elif kind in _NAMESPACES:
            name = node.child_by_field_name("name")
            if name is not None:
                scope.chain = (*outer.chain, _unquoted(name))
                push = True
        elif kind in _TYPE_CONTEXTS:
            scope.type_context = True
            push = True
        if push:
            self.stack.append(scope)

    def bind(
        self, node: Node, scope: _Scope, name: str, field: str, *, member: bool = False
    ) -> bool:
        """Name the function or class in ``field``; an object value opens a naming scope."""
        value = _unwrap(node.child_by_field_name(field))
        if value is None or not name:
            return False
        if value.type in _FUNCTIONS or value.type in _CLASSES:
            self.bindings[syntax.span(value)] = _Binding(name, syntax.start_line(node), member)
        elif value.type == "object":
            scope.chain = (*scope.chain, name)
            return True
        return False

    def declarator(self, node: Node, scope: _Scope) -> bool:
        pattern = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if pattern is None or value is None:
            return False
        if value.type == "call_expression":
            self.required[syntax.span(value)] = _required_names(pattern)
        if pattern.type == "identifier" and self.requires(value):
            self.requirers.add(syntax.text(pattern))
        if pattern.type == "identifier" and self._is_create_require(value):
            self.create_requirers.add(syntax.text(pattern))
        if pattern.type != "identifier":
            return False
        return self.bind(node, scope, syntax.text(pattern), "value")

    def field(self, node: Node) -> None:
        name = node.child_by_field_name("name") or node.child_by_field_name("property")
        value = _unwrap(node.child_by_field_name("value"))
        if name is None or value is None or value.type not in _FUNCTIONS:
            return
        private = name.type == "private_property_identifier" or _restricted(node)
        self.bindings[syntax.span(value)] = _Binding(
            _unquoted(name), syntax.start_line(node), True, private
        )

    def assignment(self, node: Node, scope: _Scope) -> bool:
        left = node.child_by_field_name("left")
        if left is None or left.type not in ("identifier", "member_expression"):
            return False
        target = syntax.text(left)
        if target == "module.exports" or target.startswith(("exports.", "module.exports.")):
            self.commonjs(target, node.child_by_field_name("right"))
        member = left.type == "member_expression" and ".prototype." in target
        return self.bind(node, scope, target, "right", member=member)

    def commonjs(self, target: str, right: Node | None) -> None:
        self.exported.add(target)
        value = _unwrap(right)
        if target != "module.exports":
            name = target.rsplit(".", 1)[-1]
            self.public.add(name)
            self.exported.add(name)
            if value is not None and value.type == "identifier":
                self.exported.add(syntax.text(value))
            return
        if value is None:
            return
        if value.type != "object":
            self.public.add("default")
            if value.type == "identifier":
                self.exported.add(syntax.text(value))
            return
        for child in syntax.named(value):
            if child.type == "shorthand_property_identifier":
                self.public.add(syntax.text(child))
                self.exported.add(syntax.text(child))
            elif child.type == "pair":
                self.public.add(_unquoted(child.child_by_field_name("key")))
                bound = child.child_by_field_name("value")
                if bound is not None and bound.type == "identifier":
                    self.exported.add(syntax.text(bound))
            elif child.type == "method_definition":
                self.public.add(syntax.text(child.child_by_field_name("name")))

    def export(self, node: Node, scope: _Scope) -> None:
        self.exported_require(node, scope)
        source = node.child_by_field_name("source")
        clause = next((c for c in node.named_children if c.type == "export_clause"), None)
        namespace = next((c for c in node.named_children if c.type == "namespace_export"), None)
        top = not scope.chain
        specifiers = _specifiers(clause) if clause is not None else []
        if top:
            self.public.update(outer for _, outer, _ in specifiers)
        if source is not None:
            names = tuple(local for local, _, _ in specifiers)
            if clause is None:
                names = ("*",)
            if namespace is not None and top:
                self.public.update(_unquoted(c) for c in syntax.named(namespace))
            type_only = _exports_types(node) or (
                bool(specifiers) and all(typed for _, _, typed in specifiers)
            )
            self.add_import(node, scope, _literal(source) or "", names, type_only)
            return
        self.exported.update(local for local, _, _ in specifiers)
        default = syntax.has_token(node, "default")
        declaration = node.child_by_field_name("declaration")
        value = node.child_by_field_name("value")
        if declaration is not None:
            names_ = _declared_names(declaration)
            self.exported.update(names_)
            if top:
                self.public.update(["default"] if default else names_)
            if default and not names_:
                self.default_value(declaration)
        elif value is not None:
            if top:
                self.public.add("default")
            self.default_value(value)
        elif syntax.has_token(node, "="):
            self.public.add("default")
            self.exported.update(
                syntax.text(c) for c in syntax.named(node) if c.type == "identifier"
            )
        marks = tuple(_decorator_text(c) for c in node.named_children if c.type == "decorator")
        if marks and declaration is not None:
            self.decorators[syntax.span(declaration)] = marks

    def default_value(self, value: Node) -> None:
        target = _unwrap(value)
        if target is None:
            return
        if target.type == "identifier":
            self.exported.add(syntax.text(target))
        elif target.type in _FUNCTIONS or target.type in _CLASSES:
            if target.child_by_field_name("name") is None:
                self.exported.add("default")
                self.bindings[syntax.span(target)] = _Binding("default", syntax.start_line(value))
        elif target.type == "object":
            self.exported.add("default")
            self.exported.update(
                syntax.text(c)
                for c in syntax.named(target)
                if c.type == "shorthand_property_identifier"
            )

    def add_import(
        self, node: Node, scope: _Scope, module: str, names: tuple[str, ...], type_only: bool
    ) -> None:
        self.imports.append(
            ImportIR(
                module,
                names,
                0,
                syntax.start_line(node),
                type_only or scope.type_context,
                scope.in_function,
                scope.optional,
            )
        )

    def import_(self, node: Node, scope: _Scope) -> None:
        required = next((c for c in node.named_children if c.type == "import_require_clause"), None)
        source = (required or node).child_by_field_name("source")
        if source is None:
            return
        clause = next((c for c in node.named_children if c.type == "import_clause"), None)
        names: list[str] = []
        typed: list[bool] = []
        module = _literal(source) or ""
        is_node_module = module in ("module", "node:module")
        for child in syntax.named(clause) if clause is not None else []:
            if child.type == "identifier":
                names.append("default")
                typed.append(False)
            elif child.type == "namespace_import":
                names.append("*")
                typed.append(False)
                if is_node_module:
                    ns = next((c for c in syntax.named(child) if c.type == "identifier"), None)
                    if ns is not None:
                        self.module_namespaces.add(syntax.text(ns))
            elif child.type == "named_imports":
                for local, outer, is_type in _specifiers(child):
                    names.append(local)
                    typed.append(is_type)
                    if is_node_module and local == "createRequire":
                        self.create_requirers.add(outer)
                    elif outer == "createRequire" and not is_node_module:
                        self.create_requirers.discard("createRequire")
        type_only = syntax.has_token(node, "type") or (bool(typed) and all(typed))
        self.add_import(node, scope, module, tuple(names), type_only)

    def exported_require(self, node: Node, scope: _Scope) -> None:
        """``export import a = require("a")``, which the grammar reads as two statements."""
        alias = next((c for c in node.named_children if c.type == "import_alias"), None)
        if alias is None or syntax.text(alias.children[-1]) == ";":
            return
        rest = node.next_named_sibling
        while rest is not None and rest.type == "comment":
            rest = rest.next_named_sibling
        value = syntax.named(rest)[:1] if rest is not None else []
        module = _literal(_called(value[0])) if value else None
        if module is not None and syntax.text(syntax.named(alias)[-1]) == "require":
            type_only = any(c.is_error for c in alias.children)
            self.add_import(node, scope, module, (), type_only)

    def call(self, node: Node, scope: _Scope) -> None:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None:
            return
        callee = _called(function)
        if callee.type == "import" or self.requires(callee):
            values = syntax.named(arguments)
            module = _literal(values[0]) if values else None
            if module is not None:
                names = self.required.get(syntax.span(node), ())
                self.add_import(node, scope, module, names, False)
            return
        if callee.type in _FUNCTIONS:
            self.callbacks[syntax.span(callee)] = "<iife>"
            body = callee.child_by_field_name("body")
            if body is not None and cognitive.is_declarative(body):
                self.transparent.add(syntax.span(callee))
            return
        if arguments.type != "arguments":
            return
        suite = self.test and _root_identifier(function) in _SUITES
        label = _callee_label(function)
        for argument in syntax.named(arguments):
            if argument.type in _FUNCTIONS:
                if suite:
                    self.transparent.add(syntax.span(argument))
                self.callbacks[syntax.span(argument)] = (
                    f"{label}.<callback>" if label else "<callback>"
                )

    def _is_create_require(self, node: Node) -> bool:
        if node.type == "identifier":
            return syntax.text(node) in self.create_requirers
        if node.type == "member_expression":
            owner = syntax.text(node.child_by_field_name("object"))
            prop = syntax.text(node.child_by_field_name("property"))
            return prop == "createRequire" and (owner in self.module_namespaces or bool(owner))
        return False

    def requires(self, callee: Node) -> bool:
        """Whether a callee is CommonJS ``require``, under any of its usual spellings."""
        if callee.type == "call_expression":
            target = callee.child_by_field_name("function")
            return target is not None and (
                self._is_create_require(_called(target)) or _makes_require(callee)
            )
        if callee.type == "identifier":
            return syntax.text(callee) in self.requirers
        return _is_module_require(callee)

    def member_decorators(self, body: Node) -> None:
        pending: list[str] = []
        for child in syntax.named(body):
            if child.type == "decorator":
                pending.append(_decorator_text(child))
            elif pending:
                self.decorators[syntax.span(child)] = tuple(pending)
                pending = []

    def own_decorators(self, node: Node) -> tuple[str, ...]:
        before = self.decorators.get(syntax.span(node), ())
        inside = tuple(_decorator_text(c) for c in node.named_children if c.type == "decorator")
        return (*before, *inside)

    def function(self, node: Node, scope: _Scope) -> None:
        key = syntax.span(node)
        binding = self.bindings.get(key)
        own = node.child_by_field_name("name")
        name = binding.name if binding else _unquoted(own)
        transparent = key in self.transparent
        anonymous = not name
        segment = name
        if anonymous and not transparent and not scope.reported:
            segment = self.callbacks.get(key, "<callback>")
            name = "<iife>" if segment == "<iife>" else "<callback>"
        is_method = node.type == "method_definition" or bool(binding and binding.member)
        if name and not transparent:
            private = bool(binding and binding.private)
            if node.type == "method_definition":
                private = private or _restricted(node) or name.startswith("#")
            self.functions.append(
                _Record(
                    node,
                    name,
                    (*scope.chain, segment),
                    binding.first_line if binding else syntax.start_line(node),
                    local=scope.in_function,
                    private=private,
                    is_method=is_method,
                    decorators=self.own_decorators(node),
                    anonymous=anonymous,
                )
            )
            if not anonymous:
                scope.chain = (*scope.chain, name)
            scope.reported = True
        scope.in_function = True

    def class_(self, node: Node, scope: _Scope) -> None:
        binding = self.bindings.get(syntax.span(node))
        name = binding.name if binding else syntax.text(node.child_by_field_name("name"))
        if not name:
            return
        self.classes.append(
            _Record(
                node,
                name,
                (*scope.chain, name),
                binding.first_line if binding else syntax.start_line(node),
                local=scope.in_function,
                private=False,
                decorators=self.own_decorators(node),
            )
        )
        scope.chain = (*scope.chain, name)

    def is_public(self, record: _Record) -> bool:
        if record.local or record.private or record.anonymous:
            return False
        top = record.chain[0]
        return top in self.exported or top.startswith(("exports.", "module.exports"))


def _exports_types(node: Node) -> bool:
    # The grammar predates `export type * from`, and puts the keyword in an error node.
    return any(c.type == "type" or (c.is_error and syntax.text(c) == "type") for c in node.children)


def _restricted(node: Node) -> bool:
    return any(
        c.type == "accessibility_modifier" and syntax.text(c) in ("private", "protected")
        for c in node.named_children
    )


def _called(node: Node) -> Node:
    """What a callee evaluates to: ``f`` in ``(f)()``, ``(0, f)()``, ``f!()`` and ``(f as T)()``."""
    while node.type in _TRANSPARENT_EXPRESSIONS or node.type in _LAST_PART:
        children = syntax.named(node)
        if not children:
            break
        node = children[-1 if node.type in _LAST_PART else 0]
    return node


def _is_module_require(callee: Node) -> bool:
    """``module.require`` and ``module["require"]``."""
    owner = callee.child_by_field_name("object")
    if owner is None or syntax.text(_called(owner)) != "module":
        return False
    index = callee.child_by_field_name("index")
    member = callee.child_by_field_name("property")
    return (_literal(index) if index is not None else syntax.text(member)) == "require"


def computed_imports(root: Node, grammar: str) -> list[int]:
    """Lines that import a module whose name is not written there."""
    found = []
    for call in syntax.captures(grammar, "(call_expression) @call", root).get("call", ()):
        function = call.child_by_field_name("function")
        arguments = call.child_by_field_name("arguments")
        if function is None or arguments is None or not syntax.named(arguments):
            continue
        callee = _called(function)
        if (
            callee.type == "import"
            or syntax.text(callee) == "require"
            or _is_module_require(callee)
        ) and _literal(syntax.named(arguments)[0]) is None:
            found.append(syntax.start_line(call))
    return found


def _makes_require(call: Node) -> bool:
    """``createRequire(import.meta.url)``, however the function was imported."""
    callee = syntax.text(call.child_by_field_name("function"))
    return callee == "createRequire" or callee.endswith(".createRequire")


def _bases(node: Node) -> tuple[str, ...]:
    heritage = next((c for c in node.named_children if c.type == "class_heritage"), None)
    if heritage is None:
        return ()
    bases: list[str] = []
    for child in syntax.named(heritage):
        if child.type == "extends_clause":
            bases += [syntax.text(v) for v in child.children_by_field_name("value")]
        elif child.type == "implements_clause":
            bases += [syntax.text(v) for v in syntax.named(child)]
        else:
            bases.append(syntax.text(child))
    return tuple(bases)


def analyze_imports(tree: Tree, source: bytes, grammar: str) -> list[ImportIR]:
    """Extract only imports (with scope flags), skipping complexity and symbol analysis."""
    if b"import" not in source and b"require" not in source and b"export" not in source:
        return []
    root = tree.root_node
    found = syntax.captures(grammar, _import_query(grammar), root)
    extractor = _Extractor(source, test=False)
    for node, _ in syntax.ordered(found, "node"):
        if node.type in _FUNCTIONS:
            while len(extractor.stack) > 1 and node.start_byte >= extractor.stack[-1].end:
                extractor.stack.pop()
            extractor.stack.append(
                replace(extractor.stack[-1], end=node.end_byte, in_function=True)
            )
        else:
            extractor.visit(node)
    return extractor.imports


def analyze(tree: Tree, source: bytes, grammar: str, *, test: bool = False) -> Parts:
    root = tree.root_node
    found = syntax.captures(grammar, _query(grammar), root)
    noncode = [syntax.span(c) for c in found.get("comment", ())]
    for expression in found.get("jsx", ()):
        children = expression.named_children
        if children and all(c.type == "comment" for c in children):
            noncode.append(syntax.span(expression))
    lines = syntax.code_lines(source, noncode)
    ordered_lines = sorted(lines)

    extractor = _Extractor(source, test)
    for node, _ in syntax.ordered(found, "node"):
        extractor.visit(node)

    reported = {syntax.span(record.node) for record in extractor.functions}
    scores = cognitive.measure(root, grammar, reported)
    functions: list[FunctionIR] = []
    for record in extractor.functions:
        node = record.node
        score = scores.get(syntax.span(node), cognitive.Complexity(0, 0))
        if record.anonymous and score.cognitive == 0:
            continue
        functions.append(
            FunctionIR(
                ".".join(record.chain),
                record.name,
                record.first_line,
                syntax.end_line(node),
                syntax.body_sloc(node, ordered_lines),
                score.cognitive,
                score.nesting,
                _parameter_count(node),
                extractor.is_public(record),
                record.is_method,
                record.decorators,
            )
        )
    classes = [
        ClassIR(
            ".".join(record.chain),
            record.name,
            record.first_line,
            syntax.end_line(record.node),
            extractor.is_public(record),
            _bases(record.node),
        )
        for record in extractor.classes
    ]
    return Parts(functions, classes, extractor.imports, sorted(extractor.public), lines)
