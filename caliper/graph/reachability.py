"""Static dead-code detection for Python and TypeScript/JavaScript.

``provable`` means no plausible dynamic use exists: a wrong ``True`` escalates a
pull request to human review, so every doubt yields ``False``. Spans are
reported for unused imports, unused private or module-local definitions, code
after ``return``/``raise``/``break``/``continue``/``throw``, branches behind a
constant condition and expression statements without effect. Public Python
definitions that nothing in ``project`` mentions are reported as
``unreferenced_symbol`` and are never provable (they may be library API).

Pass the whole repository as ``project``: without it, a name re-exported for
another module cannot be recognised.
"""

from __future__ import annotations

import posixpath
import re
import sys
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from tree_sitter import Node, Tree

from caliper.graph import syntax
from caliper.graph.frontend import grammar_for, is_test_path
from caliper.graph.ir import ClassIR, FunctionIR, ModuleIR
from caliper.graph.python_frontend import module_symbols


@dataclass(frozen=True)
class DeadSpan:
    path: str
    start_line: int
    end_line: int
    kind: str  # unused_import | unused_function | unused_class | unused_variable | unused_type
    # | unreferenced_symbol | unreachable_code | constant_condition | noop_statement
    symbol: str
    provable: bool
    reason: str
    whole_lines: bool = True  # False when live code shares the line(s)


_NOTEBOOK_CELL = re.compile(rb"^# (?:%%|In\[[\d ]*\]:|COMMAND -{5,})", re.MULTILINE)
_WORD = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]*")

_PYTHON_REFS = """
(identifier) @id
(attribute attribute: (identifier) @attr)
(function_definition name: (identifier) @skip)
(class_definition name: (identifier) @skip)
(keyword_argument name: (identifier) @skip)
(assignment left: (identifier) @skip)
[(import_statement) (import_from_statement) (future_import_statement)] @import
(string_content) @string
(comment) @comment
(call function: (identifier) @call)
(call function: (attribute attribute: (identifier) @call))
"""

_PYTHON_DEAD = """
[(module) (block)] @block
[(if_statement) (elif_clause) (while_statement)] @condition
(expression_statement) @statement
[(try_statement) (with_statement)] @guard
"""

_ECMA_DEAD = """
[(program) (statement_block) (switch_case) (switch_default)] @block
[(if_statement) (while_statement)] @condition
(expression_statement) @statement
(try_statement) @guard
"""

# Decorators that transform a function without registering it anywhere.
_INERT_DECORATORS = frozenset(
    {
        "staticmethod", "classmethod", "property", "cached_property", "functools.cached_property",
        "lru_cache", "functools.lru_cache", "cache", "functools.cache", "wraps",
        "functools.wraps", "contextmanager", "contextlib.contextmanager", "typing.final", "final",
        "dataclass", "dataclasses.dataclass", "total_ordering", "functools.total_ordering",
    }
)  # fmt: skip
_ENTRY_POINTS = re.compile(
    r"^(main|run|setup|teardown|app|application|create_app|handler|lambda_handler|setUp|tearDown"
    r"|upgrade|downgrade|Meta|Config|Command|Migration)$|^(test|Test|pytest_|visit_|do_|on_|handle_)"
)
_SIDE_EFFECT_STDLIB = frozenset(
    {"readline", "rlcompleter", "encodings", "antigravity", "this", "site"}
)
_PY_TERMINATORS = frozenset(
    {"return_statement", "raise_statement", "break_statement", "continue_statement"}
)
_JS_TERMINATORS = frozenset(
    {"return_statement", "throw_statement", "break_statement", "continue_statement"}
)
# Declarations that still take effect when written after a jump (hoisting, types).
_JS_HOISTED = frozenset(
    {
        "function_declaration", "generator_function_declaration", "interface_declaration",
        "type_alias_declaration", "empty_statement", "function_signature",
    }
)  # fmt: skip
_EFFECTS = frozenset(
    {
        "call", "call_expression", "new_expression", "await", "await_expression", "yield",
        "yield_expression", "named_expression", "assignment", "augmented_assignment",
        "assignment_expression", "augmented_assignment_expression", "update_expression",
        "list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression",
    }
)  # fmt: skip
_PY_PURE = frozenset(
    {"identifier", "integer", "float", "true", "false", "none", "string", "concatenated_string",
     "comparison_operator", "not_operator", "list", "tuple", "dictionary", "set"}
)  # fmt: skip
_PY_MAYBE_PURE = frozenset({"attribute", "subscript", "binary_operator", "unary_operator"})
_JS_PURE = frozenset(
    {"identifier", "number", "string", "true", "false", "null", "undefined", "binary_expression",
     "array", "template_string", "regex", "this"}
)  # fmt: skip
_JS_MAYBE_PURE = frozenset(
    {"member_expression", "subscript_expression", "unary_expression", "ternary_expression"}
)


@dataclass
class _Refs:
    """What one module mentions.

    ``names`` and ``attributes`` map a name to the first and last byte offsets
    that use it, which is all it takes to tell whether any use lies outside a
    definition.
    """

    names: dict[str, tuple[int, int]] = field(default_factory=dict)
    attributes: dict[str, tuple[int, int]] = field(default_factory=dict)
    words: set[str] = field(default_factory=set)  # inside strings and type comments
    calls: set[str] = field(default_factory=set)
    noqa: set[int] = field(default_factory=set)  # line numbers

    def used_outside(self, name: str, start: int, end: int) -> bool:
        if name in self.words:
            return True
        uses = (self.names.get(name), self.attributes.get(name))
        return any(use is not None and (use[0] < start or use[1] >= end) for use in uses)

    def uses(self, name: str) -> bool:
        return name in self.names or name in self.words


def _record(table: dict[str, tuple[int, int]], name: str, offset: int) -> None:
    low, high = table.get(name, (offset, offset))
    table[name] = (min(low, offset), max(high, offset))


def _ecma_refs_query(grammar: str) -> str:
    ids = "(identifier) (shorthand_property_identifier)"
    classes = "class_declaration"
    extra = ""
    if grammar != "javascript":
        ids += " (type_identifier)"
        extra = """
(abstract_class_declaration name: (_) @skip)
(interface_declaration name: (_) @skip)
(type_alias_declaration name: (_) @skip)
(enum_declaration name: (_) @skip)
"""
    return f"""
[{ids}] @id
(member_expression property: (_) @attr)
(pair_pattern key: (property_identifier) @attr)
(shorthand_property_identifier_pattern) @attr
(function_declaration name: (_) @skip)
(generator_function_declaration name: (_) @skip)
(function_expression name: (_) @skip)
({classes} name: (_) @skip)
(variable_declarator name: (identifier) @skip)
{extra}
(import_statement) @import
(export_statement source: (_)) @import
(string_fragment) @string
(comment) @comment
(call_expression function: (identifier) @call)
(new_expression constructor: (identifier) @call)
(subscript_expression) @computed
"""


_ECMA_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }
)


def _may_call_member(access: Node) -> bool:
    """Whether ``object[index]`` may reach a method by a name computed at run time."""
    target, index = access.child_by_field_name("object"), access.child_by_field_name("index")
    if target is None or index is None or index.type in ("string", "number"):
        return False
    while target.type in _ECMA_WRAPPERS and target.named_children:
        # `<T>x` has the type first, `x as T` and `x!` the value.
        target = target.named_children[-1 if target.type == "type_assertion" else 0]
    called = access.parent is not None and access.parent.type == "call_expression"
    return called or target.type == "this"


def _collect(module: ModuleIR) -> _Refs:
    tree: Tree = module.tree  # type: ignore[assignment]
    grammar = grammar_for(module.path, module.lang)
    pattern = _PYTHON_REFS if module.lang == "python" else _ecma_refs_query(grammar)
    found = syntax.captures(grammar, pattern, tree.root_node)
    source = module.source
    refs = _Refs()

    def word(node: Node) -> str:
        return source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    skipped = {node.start_byte for node in found.get("skip", ())}
    skipped.update(node.start_byte for node in found.get("attr", ()) if node.type == "identifier")
    imports = sorted(span for span in map(syntax.span, found.get("import", ())))
    position = 0
    for node in sorted(found.get("id", ()), key=lambda n: n.start_byte):
        start = node.start_byte
        while position < len(imports) and imports[position][1] <= start:
            position += 1
        if start in skipped or (position < len(imports) and imports[position][0] <= start):
            continue
        _record(refs.names, word(node), start)
    for node in found.get("attr", ()):
        _record(refs.attributes, word(node), node.start_byte)
    for node in found.get("string", ()):
        refs.words.update(
            w.decode() for w in _WORD.findall(source[node.start_byte : node.end_byte])
        )
    for node in found.get("comment", ()):
        comment = source[node.start_byte : node.end_byte]
        if b"noqa" in comment:
            refs.noqa.add(node.start_point[0] + 1)
        # Type comments and JSDoc tags refer to imported names.
        if b"type:" in comment if module.lang == "python" else b"@" in comment:
            refs.words.update(w.decode() for w in _WORD.findall(comment))
    refs.calls = {word(node) for node in found.get("call", ())}
    if any(map(_may_call_member, found.get("computed", ()))):
        refs.calls.add("this[]")
    return refs


def _stem(path: str) -> str:
    """The name other modules import a file by."""
    base = posixpath.basename(path).rsplit(".", 1)[0]
    if base in ("__init__", "index"):
        return posixpath.basename(posixpath.dirname(path))
    return base


@dataclass
class _Project:
    words: set[str] = field(default_factory=set)
    attributes: set[str] = field(default_factory=set)
    imported: set[str] = field(default_factory=set)  # names taken by any `from x import name`
    taken_from: set[tuple[str, str]] = field(default_factory=set)  # (last module segment, name)
    stems: set[str] = field(default_factory=set)
    names: dict[str, set[str]] = field(default_factory=dict)  # name -> paths that use it
    tested: set[str] = field(default_factory=set)  # attributes that tests access

    def add(self, module: ModuleIR, refs: _Refs, test: bool) -> None:
        if test:
            self.tested.update(refs.attributes)
        self.words |= refs.words
        self.attributes.update(refs.attributes)
        self.stems.add(_stem(module.path))
        for name in refs.names:
            self.names.setdefault(name, set()).add(module.path)
        for item in module.imports:
            last = re.split(r"[./]", item.module.rstrip("/"))[-1] if item.module else ""
            if not last and item.level:
                directory = posixpath.dirname(module.path)
                for _ in range(item.level - 1):
                    directory = posixpath.dirname(directory)
                last = posixpath.basename(directory)
            for name in item.names:
                self.imported.add(name)
                self.taken_from.add((last, name))

    def mentions(self, name: str, path: str) -> bool:
        """Whether any other module could be using ``name`` defined in ``path``."""
        return (
            name in self.words
            or name in self.attributes
            or name in self.imported
            or bool(self.names.get(name, set()) - {path})
        )


def _walk_has(node: Node, kinds: frozenset[str]) -> bool:
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in kinds:
            return True
        pending.extend(current.named_children)
    return False


class _Ranges:
    """Answers whether a position lies in any of many (start, end) ranges."""

    def __init__(self, ranges: Iterable[tuple[int, int]]) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []
        for start, end in sorted(ranges):
            if self.ends and start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], end)
            else:
                self.starts.append(start)
                self.ends.append(end)

    def contain(self, position: int) -> bool:
        index = bisect_right(self.starts, position) - 1
        return index >= 0 and position < self.ends[index]


def _lines(nodes: Iterable[Node]) -> set[int]:
    return {n for node in nodes for n in range(node.start_point[0], node.end_point[0] + 1)}


def _span(
    module: ModuleIR,
    first: Node,
    last: Node,
    kind: str,
    symbol: str,
    provable: bool,
    reason: str,
    whole: bool = True,
) -> DeadSpan:
    if provable and module.has_syntax_error:
        provable, reason = False, "file has syntax errors"
    return DeadSpan(
        module.path,
        syntax.start_line(first),
        syntax.end_line(last),
        kind,
        symbol,
        provable,
        reason,
        whole,
    )


def _verdict(doubts: Iterable[tuple[bool, str]], certainty: str) -> tuple[bool, str]:
    for applies, reason in doubts:
        if applies:
            return False, reason
    return True, certainty


# -- statements (both language families) ------------------------------------


def _is_constant(condition: Node | None) -> bool | None:
    if condition is None:
        return None
    if condition.type == "parenthesized_expression":
        inner = syntax.named(condition)
        condition = inner[0] if len(inner) == 1 else condition
    if condition.type == "false" or (
        condition.type in ("integer", "number") and syntax.text(condition) == "0"
    ):
        return False
    if condition.type == "true" or (
        condition.type in ("integer", "number") and syntax.text(condition) == "1"
    ):
        return True
    return None


def _is_yield(statement: Node) -> bool:
    """``yield`` or ``x = yield`` as a statement."""
    values = syntax.named(statement) if statement.type == "expression_statement" else []
    value: Node | None = values[0] if values else None
    if value is not None and value.type == "assignment":
        value = value.child_by_field_name("right")
    return value is not None and value.type == "yield"


def _takes_effect(statement: Node) -> bool:
    """Whether a JavaScript statement means something although a jump comes before it."""
    if statement.type in _JS_HOISTED:
        return True
    if statement.type == "variable_declaration":
        return all(d.child_by_field_name("value") is None for d in syntax.named(statement))
    # A `const enum` is inlined where it is used.
    return statement.type == "enum_declaration" and syntax.has_token(statement, "const")


def _after_jump(module: ModuleIR, block: Node) -> Iterator[DeadSpan]:
    python = module.lang == "python"
    terminators = _PY_TERMINATORS if python else _JS_TERMINATORS
    statements = syntax.named(block)
    for index, statement in enumerate(statements):
        if statement.type not in terminators:
            continue
        dead = statements[index + 1 :]
        if python:
            # `return; yield` is the idiom that turns a function into an empty generator.
            dead = [s for s in dead if not _is_yield(s)]
        else:
            dead = [s for s in dead if not _takes_effect(s)]
        if dead:
            provable, reason = _verdict(
                [(statement.has_error, "preceding statement did not parse")],
                f"follows a {statement.type.removesuffix('_statement')} in the same block",
            )
            shared = dead[0].start_point[0] == statement.end_point[0]
            yield _span(
                module, dead[0], dead[-1], "unreachable_code", "", provable, reason, not shared
            )
        return


def _constant_branch(module: ModuleIR, node: Node) -> Iterator[DeadSpan]:
    value = _is_constant(node.child_by_field_name("condition"))
    if value is None:
        return
    reason = f"condition is always {str(value).lower()}"
    if value is False:
        body = node.child_by_field_name("consequence") or node.child_by_field_name("body")
        if body is None or (body.type in ("block", "statement_block") and not syntax.named(body)):
            return
        statements = syntax.named(body) if body.type == "block" else [body]
        # `if False: import x` is an old spelling of TYPE_CHECKING.
        if all(s.type.startswith("import") for s in statements):
            return
        # `while False: yield` is what makes an abstract method a generator.
        if _walk_has(body, frozenset({"yield", "yield_expression"})):
            return
        yield _span(
            module, body, body, "constant_condition", "", not module.has_syntax_error, reason
        )
    elif node.type != "while_statement":
        for child in node.children_by_field_name("alternative"):
            yield _span(module, child, child, "constant_condition", "", True, reason)


class _Layout:
    """Statement order of one block, computed once however many strings it holds."""

    def __init__(self, block: Node) -> None:
        self.statements = [s for s in syntax.named(block) if s.type != "hash_bang_line"]
        self.position = {s.start_byte: i for i, s in enumerate(self.statements)}
        self.directives = 0
        for statement in self.statements:
            expression = syntax.named(statement)[:1]
            if statement.type != "expression_statement" or not expression:
                break
            if expression[0].type != "string":
                break
            self.directives += 1


def _noop(
    module: ModuleIR,
    statement: Node,
    block: Node | None,
    guarded: bool,
    test: bool,
    displayed: bool,
    layouts: dict[int, _Layout],
) -> DeadSpan | None:
    children = syntax.named(statement)
    if len(children) != 1:
        return None
    value = children[0]
    python = module.lang == "python"
    pure = _PY_PURE if python else _JS_PURE
    maybe = _PY_MAYBE_PURE if python else _JS_MAYBE_PURE
    if value.type not in pure and value.type not in maybe:
        return None
    if _walk_has(value, _EFFECTS):
        return None
    if value.type in ("binary_operator", "binary_expression", "unary_expression"):
        operator = syntax.text(value.child_by_field_name("operator"))
        # Overloaded DSL operators (pipelines) and operators with effects.
        if operator in (">>", "<<", "|", "&&", "||", "??", "void", "delete"):
            return None
    if value.type in ("string", "concatenated_string", "template_string") and block is not None:
        if block.start_byte not in layouts:
            layouts[block.start_byte] = _Layout(block)
        layout = layouts[block.start_byte]
        index = layout.position.get(statement.start_byte, 0)
        if python:
            # Docstrings and attribute docstrings are documentation, not dead code.
            if index == 0:
                return None
            before = layout.statements[index - 1]
            described = syntax.named(before)[:1]
            if before.type == "type_alias_statement" or (
                described and described[0].type == "assignment"
            ):
                return None
        elif index < layout.directives:
            return None  # directive prologue such as "use strict"
    provable, reason = _verdict(
        [
            (value.type in maybe, "attribute access or an overloaded operator may have effects"),
            (guarded, "evaluated inside a try/with that may rely on it raising"),
            (test, "test module: the bare expression may be a type or lazy-evaluation check"),
            (displayed, "notebooks and Streamlit scripts show the value of a bare expression"),
        ],
        "expression result is discarded and it has no effect",
    )
    return _span(
        module, statement, statement, "noop_statement", syntax.text(value)[:60], provable, reason
    )


def _statements(module: ModuleIR, test: bool) -> Iterator[DeadSpan]:
    tree: Tree = module.tree  # type: ignore[assignment]
    grammar = grammar_for(module.path, module.lang)
    found = syntax.captures(
        grammar, _PYTHON_DEAD if module.lang == "python" else _ECMA_DEAD, tree.root_node
    )
    for block in found.get("block", ()):
        yield from _after_jump(module, block)
    for node in found.get("condition", ()):
        yield from _constant_branch(module, node)

    guards = sorted(syntax.span(g) for g in found.get("guard", ()))
    blocks = [(syntax.span(b), b) for b in found.get("block", ())]
    blocks.sort(key=lambda item: (item[0][0], -item[0][1]))
    open_blocks: list[Node] = []
    open_guard = 0  # furthest end of any guard that starts before the statement
    next_block = next_guard = 0
    layouts: dict[int, _Layout] = {}
    displayed = module.lang == "python" and (
        any(item.module.split(".")[0] == "streamlit" for item in module.imports)
        or _NOTEBOOK_CELL.search(module.source) is not None
    )
    for statement in sorted(found.get("statement", ()), key=lambda n: n.start_byte):
        start = statement.start_byte
        while next_block < len(blocks) and blocks[next_block][0][0] <= start:
            open_blocks.append(blocks[next_block][1])
            next_block += 1
        while open_blocks and open_blocks[-1].end_byte <= start:
            open_blocks.pop()
        while next_guard < len(guards) and guards[next_guard][0] <= start:
            open_guard = max(open_guard, guards[next_guard][1])
            next_guard += 1
        block = open_blocks[-1] if open_blocks else None
        span = _noop(module, statement, block, start < open_guard, test, displayed, layouts)
        if span is not None:
            yield span


# -- Python symbols ---------------------------------------------------------


def _import_bindings(statement: Node) -> Iterator[tuple[Node, str, str, bool]]:
    """(name node, bound name, imported name, explicit re-export) for one import."""
    for node in statement.children_by_field_name("name"):
        if node.type == "aliased_import":
            imported = syntax.text(node.child_by_field_name("name"))
            alias = syntax.text(node.child_by_field_name("alias"))
            yield node, alias, imported, alias == imported
        else:
            imported = syntax.text(node)
            yield node, imported.split(".")[0], imported, False


def _python_imports(
    module: ModuleIR, refs: _Refs, project: _Project, exported: set[str], test: bool
) -> Iterator[DeadSpan]:
    if posixpath.basename(module.path) in ("__init__.py", "conftest.py"):
        return  # imports there are re-exports and fixture registrations
    tree: Tree = module.tree  # type: ignore[assignment]
    found = syntax.captures(
        "python",
        "[(import_statement) (import_from_statement)] @import (try_statement) @try",
        tree.root_node,
    )
    tries = _Ranges(syntax.span(t) for t in found.get("try", ()))
    stem = _stem(module.path)
    dynamic = refs.calls & {"eval", "exec", "globals", "locals", "vars"}
    for statement in found.get("import", ()):
        bindings = list(_import_bindings(statement))
        unused = [
            b
            for b in bindings
            if not b[3]
            and not b[1].startswith("__")
            and not refs.uses(b[1])
            and b[1] not in exported
            and (stem, b[1]) not in project.taken_from
        ]
        source = syntax.text(statement.child_by_field_name("module_name"))
        guarded = tries.contain(statement.start_byte)
        lines = range(statement.start_point[0] + 1, statement.end_point[0] + 2)
        kept = any(n in refs.noqa for n in lines)
        everything = len(unused) == len(bindings)
        dropped = {b[0].start_byte for b in unused}
        shared = _lines(b[0] for b in bindings if b[0].start_byte not in dropped)
        for node, bound, imported, _ in unused:
            whole_module = statement.type == "import_statement"
            top = imported.split(".")[0]
            plain_stdlib = top in sys.stdlib_module_names and top not in _SIDE_EFFECT_STDLIB
            submodule = not whole_module and imported in project.stems
            relative_module = source.strip(".") == "" and source != "" and imported.islower()
            provable, reason = _verdict(
                [
                    (test, "test module: the import may register fixtures or plugins"),
                    (
                        not (module.functions or module.classes or refs.names),
                        "module only re-exports",
                    ),
                    (bool(dynamic), "module inspects its own namespace dynamically"),
                    (kept, "marked noqa, so probably intentional"),
                    (guarded, "import inside try may be an availability probe"),
                    ((stem, "*") in project.taken_from, "module is star-imported elsewhere"),
                    (
                        stem in project.imported and bound in project.attributes,
                        "may be read as an attribute of this module",
                    ),
                    (submodule or relative_module, "importing a submodule may register handlers"),
                    (
                        whole_module and not (plain_stdlib and "." not in imported),
                        "importing a module may have side effects",
                    ),
                ],
                "name is never used in this module",
            )
            target = statement if everything else node
            shares = not shared.isdisjoint(_lines([node]))
            yield _span(
                module, target, target, "unused_import", bound, provable, reason, not shares
            )


def _inert(decorators: tuple[str, ...]) -> bool:
    return all(
        d.split("(")[0] in _INERT_DECORATORS or d.endswith((".setter", ".deleter"))
        for d in decorators
    )


_DYNAMIC_NAMESPACE = frozenset({"eval", "exec", "globals", "locals", "vars"})


@dataclass
class _PythonModule:
    """What judging the definitions of one module needs to know about it."""

    module: ModuleIR
    refs: _Refs
    project: _Project
    exported: set[str]
    test: bool
    whole_project: bool

    def __post_init__(self) -> None:
        self.functions = {f.qualname for f in self.module.functions}
        self.classes: dict[str, ClassIR] = {c.qualname: c for c in self.module.classes}
        self.lines = self.module.source.split(b"\n")
        tree: Tree = self.module.tree  # type: ignore[assignment]
        query = "[(function_definition) (class_definition)] @def"
        nodes = syntax.captures("python", query, tree.root_node).get("def", [])
        self.nodes = {
            (syntax.text(n.child_by_field_name("name")), syntax.end_line(n)): n for n in nodes
        }

    def span(self, item: FunctionIR | ClassIR) -> tuple[int, int]:
        node = self.nodes.get((item.name, item.end_line))
        return syntax.span(node) if node is not None else (0, 0)

    def is_managed(self, owner: ClassIR) -> bool:
        """Whether a metaclass, class arguments or a decorator process a class's members."""
        node = self.nodes.get((owner.name, owner.end_line))
        if node is None:
            return True
        arguments = node.child_by_field_name("superclasses")
        if arguments is not None and any(
            c.type == "keyword_argument" for c in arguments.named_children
        ):
            return True
        outer = node.parent
        marks = outer.named_children if outer and outer.type == "decorated_definition" else []
        return not _inert(tuple(syntax.text(m)[1:].strip() for m in marks if m.type == "decorator"))

    def is_used(self, item: FunctionIR | ClassIR, parent: str) -> bool:
        name = item.name
        if name in self.exported and not parent:
            return True
        if self.refs.used_outside(name, *self.span(item)):
            return True
        return parent not in self.functions and self.project.mentions(name, self.module.path)

    def decorators(self, item: FunctionIR | ClassIR) -> tuple[str, ...]:
        if isinstance(item, FunctionIR):
            return item.decorators
        # ClassIR carries no decorators; a decorated class starts on its decorator line.
        decorated = self.lines[item.start_line - 1].lstrip().startswith(b"@")
        return ("registered",) if decorated else ()

    def judge_private(self, item: FunctionIR | ClassIR, parent: str) -> tuple[bool, str]:
        """Verdict for an unused private or nested definition."""
        local = parent in self.functions
        owner = self.classes.get(parent)
        private = item.name.startswith("_")
        reflection = "getattr" in self.refs.calls or "import_module" in self.refs.calls
        hooks = owner is not None and bool(set(owner.bases) - {"object"})
        public_method = owner is not None and owner.is_public and not private
        protocol = private and item.name.endswith("_")
        return _verdict(
            [
                (self.test, "test module: may be collected or injected by the test runner"),
                (not _inert(self.decorators(item)), "decorator may register it"),
                (bool(self.refs.calls & _DYNAMIC_NAMESPACE), "module looks names up dynamically"),
                (reflection and not local, "module uses getattr or dynamic imports"),
                (hooks, "may override or implement a hook of a base class"),
                (
                    owner is not None and self.is_managed(owner),
                    "the class is processed by a decorator, a metaclass or its base class",
                ),
                (protocol, "a name such as _repr_html_ is looked up by a library"),
                (public_method, "public method"),
            ],
            "nested function is never used by its enclosing function"
            if local
            else "private name is referenced nowhere",
        )

    def may_be_unreferenced(self, item: FunctionIR | ClassIR, parent: str) -> bool:
        """Whether an unused public definition is worth reporting at all."""
        package_init = posixpath.basename(self.module.path).startswith("__init__.")
        if not self.whole_project or parent or package_init or self.test:
            return False
        return not self.decorators(item) and not _ENTRY_POINTS.search(item.name)

    def judge(self, item: FunctionIR | ClassIR) -> DeadSpan | None:
        name = item.name
        parent = item.qualname.rpartition(".")[0]
        if (name.startswith("__") and name.endswith("__")) or self.is_used(item, parent):
            return None
        if name.startswith("_") or parent in self.functions:
            kind = "unused_function" if isinstance(item, FunctionIR) else "unused_class"
            provable, reason = self.judge_private(item, parent)
        elif self.may_be_unreferenced(item, parent):
            kind, provable = "unreferenced_symbol", False
            reason = (
                "public name referenced nowhere in the project; "
                "it may be external API or an entry point"
            )
        else:
            return None
        return DeadSpan(
            self.module.path,
            item.start_line,
            item.end_line,
            kind,
            item.qualname,
            provable and not self.module.has_syntax_error,
            reason,
        )


def _python_definitions(
    module: ModuleIR,
    refs: _Refs,
    project: _Project,
    exported: set[str],
    test: bool,
    whole_project: bool,
) -> Iterator[DeadSpan]:
    judge = _PythonModule(module, refs, project, exported, test, whole_project).judge
    for item in (*module.functions, *module.classes):
        span = judge(item)
        if span is not None:
            yield span


def _python_constants(
    module: ModuleIR, refs: _Refs, project: _Project, exported: set[str], test: bool
) -> Iterator[DeadSpan]:
    tree: Tree = module.tree  # type: ignore[assignment]
    literals = frozenset(
        {
            "integer",
            "float",
            "string",
            "true",
            "false",
            "none",
            "list",
            "tuple",
            "set",
            "dictionary",
        }
    )
    for statement in tree.root_node.named_children:
        if statement.type != "expression_statement" or statement.named_child_count != 1:
            continue
        assignment = statement.named_children[0]
        if assignment.type != "assignment":
            continue
        left, right = (
            assignment.child_by_field_name("left"),
            assignment.child_by_field_name("right"),
        )
        if left is None or right is None or left.type != "identifier":
            continue
        name = syntax.text(left)
        if not name.startswith("_") or name.startswith("__") or name == "_" or name in exported:
            continue
        if refs.uses(name) or name in refs.attributes or project.mentions(name, module.path):
            continue
        provable, reason = _verdict(
            [
                (test, "test module"),
                (
                    bool(refs.calls & {"eval", "exec", "globals", "locals", "vars"}),
                    "module looks names up dynamically",
                ),
                (
                    right.type not in literals or _walk_has(right, _EFFECTS),
                    "the assigned expression may have effects",
                ),
            ],
            "private module variable is never read",
        )
        yield _span(module, statement, statement, "unused_variable", name, provable, reason)


# -- TypeScript / JavaScript symbols ----------------------------------------

_ECMA_SYMBOLS = """
(import_statement) @import
(export_statement) @export
[(function_declaration) (generator_function_declaration) (class_declaration)] @declaration
(variable_declarator name: (identifier) value: [(arrow_function) (function_expression)]) @declarator
"""


def _clause_bindings(clause: Node) -> Iterator[tuple[Node, str]]:
    """(node, bound name) for everything one ``import`` clause binds."""
    for child in syntax.named(clause):
        if child.type == "identifier":
            yield child, syntax.text(child)
        elif child.type == "namespace_import":
            for name in syntax.named(child):
                yield name, syntax.text(name)
        elif child.type == "named_imports":
            for specifier in syntax.named(child):
                bound = specifier.child_by_field_name("alias") or specifier.child_by_field_name(
                    "name"
                )
                if bound is not None:
                    yield specifier, syntax.text(bound)


def _ecma_bindings(statement: Node) -> Iterator[tuple[Node, str]]:
    for clause in statement.named_children:
        if clause.type == "import_clause":
            yield from _clause_bindings(clause)
        elif clause.type == "import_require_clause":
            name = next((c for c in clause.named_children if c.type == "identifier"), None)
            if name is not None:
                yield name, syntax.text(name)


def _ecma_captures(module: ModuleIR) -> dict[str, list[Node]]:
    grammar = grammar_for(module.path, module.lang)
    tree: Tree = module.tree  # type: ignore[assignment]
    pattern = _ECMA_SYMBOLS
    if grammar != "javascript":
        pattern += "[(abstract_class_declaration) (interface_declaration) (type_alias_declaration)] @declaration\n"
        pattern += "(method_definition (accessibility_modifier) @access) @method\n"
        pattern += "[(ambient_declaration) (module)] @ambient\n"
    pattern += "(method_definition name: (private_property_identifier)) @method\n"
    return syntax.captures(grammar, pattern, tree.root_node)


def _ecma_imports(
    module: ModuleIR, refs: _Refs, statements: list[Node], test: bool
) -> Iterator[DeadSpan]:
    jsx = module.path.endswith(("x", ".js"))
    dynamic = bool(refs.calls & {"eval", "Function"})
    for statement in statements:
        bindings = list(_ecma_bindings(statement))
        unused = [
            (node, name)
            for node, name in bindings
            if not refs.uses(name) and not (jsx and name in ("React", "h", "Fragment"))
        ]
        everything = len(unused) == len(bindings)
        shared = _lines(node for node, name in bindings if refs.uses(name))
        for node, name in unused:
            provable, reason = _verdict(
                [(test, "test module"), (dynamic, "module evaluates code dynamically")],
                "imported binding is never used",
            )
            target = statement if everything else node
            shares = not everything and not shared.isdisjoint(_lines([node]))
            yield _span(module, target, target, "unused_import", name, provable, reason, not shares)


def _declaration_kind(node: Node) -> str:
    if node.type in ("interface_declaration", "type_alias_declaration"):
        return "unused_type"
    return "unused_class" if "class" in node.type else "unused_function"


def _module_locals(found: dict[str, list[Node]]) -> Iterator[tuple[Node, Node, str]]:
    """(statement, name node, kind) for definitions that are not exported where written."""
    exports = found.get("export", ())
    declarations = [(e, e.child_by_field_name("declaration")) for e in exports]
    exported = {syntax.span(d) for _, d in declarations if d is not None}
    exported_lines = _Ranges(
        (syntax.start_line(e), syntax.end_line(e) + 1) for e, d in declarations if d is not None
    )
    # `declare global` and `declare module` augment names that other files use.
    augmented = _Ranges(syntax.span(a) for a in found.get("ambient", ()))
    for node in found.get("declaration", ()):
        name = node.child_by_field_name("name")
        if name is None or syntax.span(node) in exported:
            continue
        if not augmented.contain(node.start_byte):
            yield node, name, _declaration_kind(node)
    for node in found.get("declarator", ()):
        name = node.child_by_field_name("name")
        if name is not None and not exported_lines.contain(syntax.start_line(node)):
            yield node, name, "unused_function"


def _is_script(refs: _Refs, found: dict[str, list[Node]]) -> bool:
    """Neither an ES nor a CommonJS module, so its names are global."""
    if found.get("export") or found.get("import"):
        return False
    return not (refs.calls & {"require"} or "module" in refs.names or "exports" in refs.names)


def _ecma_declarations(
    module: ModuleIR, refs: _Refs, found: dict[str, list[Node]], test: bool
) -> Iterator[DeadSpan]:
    script = _is_script(refs, found)
    dynamic = bool(refs.calls & {"eval", "Function"})
    for node, name_node, kind in _module_locals(found):
        name = syntax.text(name_node)
        if refs.used_outside(name, *syntax.span(node)):
            continue
        provable, reason = _verdict(
            [
                (script, "script without imports or exports: the name is global"),
                (test, "test module"),
                (dynamic, "module evaluates code dynamically"),
                (
                    any(c.type == "decorator" for c in node.named_children),
                    "decorator may register it",
                ),
                (
                    kind == "unused_type" and name.startswith("_"),
                    "the type may only be there to be checked",
                ),
            ],
            "not exported and referenced nowhere in the module",
        )
        yield _span(module, node, node, kind, name, provable, reason)


def _is_private_method(node: Node, name: str) -> bool:
    if name == "constructor":
        return False
    if name.startswith("#"):
        return True
    return any(
        c.type == "accessibility_modifier" and syntax.text(c) == "private"
        for c in node.named_children
    )


def _is_decorated(method: Node) -> bool:
    """Decorators of a method are siblings before it (TypeScript) or its children."""
    before = method.prev_named_sibling
    while before is not None and before.type == "comment":
        before = before.prev_named_sibling
    inside = any(child.type == "decorator" for child in method.named_children)
    return inside or (before is not None and before.type == "decorator")


def _ecma_methods(
    module: ModuleIR, refs: _Refs, project: _Project, methods: list[Node]
) -> Iterator[DeadSpan]:
    dynamic = bool(refs.calls & {"eval", "Function"}) or "this[]" in refs.calls
    for node in methods:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            continue
        name = syntax.text(name_node)
        if not _is_private_method(node, name) or refs.used_outside(name, *syntax.span(node)):
            continue
        provable, reason = _verdict(
            [
                (dynamic, "members are accessed dynamically"),
                (_is_decorated(node), "decorator may register it"),
                (
                    name in project.words or name in project.tested,
                    "a test, or an access by string, may use it",
                ),
            ],
            "private method is never called",
        )
        yield _span(module, node, node, "unused_function", name, provable, reason)


def _ecma_symbols(
    module: ModuleIR, refs: _Refs, project: _Project, test: bool
) -> Iterator[DeadSpan]:
    found = _ecma_captures(module)
    yield from _ecma_imports(module, refs, found.get("import", []), test)
    yield from _ecma_declarations(module, refs, found, test)
    yield from _ecma_methods(module, refs, project, found.get("method", []))


# -- entry point -------------------------------------------------------------


def find_dead_code(
    modules: Iterable[ModuleIR],
    *,
    project: Iterable[ModuleIR] | None = None,
    is_test: Callable[[str], bool] = is_test_path,
) -> list[DeadSpan]:
    """Dead spans in ``modules``, judged against every module in ``project``."""
    targets = {m.path: m for m in modules}
    universe = {m.path: m for m in project} if project is not None else {}
    universe.update(targets)
    index = _Project()
    collected: dict[str, _Refs] = {}
    for path, module in universe.items():
        refs = _collect(module)
        index.add(module, refs, is_test(path))
        if path in targets:
            collected[path] = refs

    spans: list[DeadSpan] = []
    for path, module in sorted(targets.items()):
        if path.endswith((".pyi", ".d.ts", ".d.mts", ".d.cts")):
            continue
        refs = collected[path]
        test = is_test(path)
        spans.extend(_statements(module, test))
        if module.lang == "python":
            tree: Tree = module.tree  # type: ignore[assignment]
            exported = set(module_symbols(tree.root_node)[1] or ())
            spans.extend(_python_imports(module, refs, index, exported, test))
            spans.extend(
                _python_definitions(module, refs, index, exported, test, project is not None)
            )
            spans.extend(_python_constants(module, refs, index, exported, test))
        else:
            spans.extend(_ecma_symbols(module, refs, index, test))
    return sorted(set(spans), key=lambda s: (s.path, s.start_line, s.end_line, s.kind, s.symbol))


def dead_lines(
    module: ModuleIR, spans: Iterable[DeadSpan], *, provable_only: bool = True
) -> set[int]:
    """Code lines of ``module`` covered by wholly dead spans (overlaps counted once)."""
    covered: set[int] = set()
    for span in spans:
        if span.path == module.path and span.whole_lines and (span.provable or not provable_only):
            covered.update(range(span.start_line, span.end_line + 1))
    return covered & module.code_lines
