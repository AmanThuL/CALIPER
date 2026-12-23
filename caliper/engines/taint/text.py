"""Strings under construction: what is fixed in them and where the traced value lands."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.engines.taint.scope import Scope, calls_on, parameters

_MAX_DEPTH = 12


class Kind(Enum):
    FIXED = "fixed"
    """Text written in the source."""
    OTHER = "other"
    """A value the caller of the program does not control, as far as the trace tells."""
    TRACED = "traced"


@dataclass(frozen=True)
class Piece:
    kind: Kind
    text: str = ""
    node: Node | None = None


# -- values ------------------------------------------------------------------

_CONVERSIONS = frozenset(
    {"str", "String", "bytes", "encodeURI", "decodeURI", "decodeURIComponent", "text"}
)
_LAST_STEP = re.compile(r"(?<![\w$])[\w$]+$")
_FORMAT_FIELD = re.compile(r"\{(\w*)[^{}]*\}")
_PERCENT_FIELD = re.compile(r"%(?:\((\w+)\))?[-+ #0]*[\d*]*(?:\.[\d*]+)?[sdrfixXgGeEa]")
Step = Callable[[Node], Node | None]


def pieces(
    node: Node, scope: Scope, is_traced: Callable[[Node], bool], previous: Step, depth: int = 0
) -> list[Piece]:
    """An expression as a sequence of fixed, other and traced parts.

    ``previous`` leads from a name on the trace to the expression it was assigned from.
    """

    def more(child: Node) -> list[Piece]:
        return pieces(child, scope, is_traced, previous, depth + 1)

    node = t.inner(node)
    if is_traced(node):
        return [Piece(Kind.TRACED, node=node)]
    if depth > _MAX_DEPTH:
        return [Piece(Kind.OTHER, node=node)]
    if node.type in ("string", "template_string", "concatenated_string"):
        return _string(node, more)
    if node.type in ("binary_operator", "binary_expression") and t.operator(node) == "+":
        return [p for operand in t.operands(node) for p in more(operand)]
    if node.type == "binary_operator" and t.operator(node) == "%":
        return _filled(_PERCENT_FIELD, t.operands(node), more)
    if node.type in ("binary_expression", "boolean_operator"):
        # `base || "https://..."`: the value is the first operand, a default does not help.
        return more(t.operands(node)[0])
    if node.type in t.NAMES or t.member(node) is not None:
        source = previous(node)
        if source is not None:
            return more(source)
        if node.type == "identifier" and (known := scope.before(t.text(node), node)) is not None:
            value = known.value
            if value is not None and known.node.type not in (*t.LOOPS, *t.AUGMENTED):
                fixed = t.literal(value)
                if fixed is not None:
                    return [Piece(Kind.FIXED, fixed)]
        return _opaque(node, is_traced)
    if node.type in t.CALLS:
        if (called := t.method(node)) is not None:
            if called[1] == "format" and (given := t.arguments(node)):
                return _filled(_FORMAT_FIELD, [called[0], *given], more)
            if called[1] in t.REWORKING - {"split", "rsplit", "splitlines", "join"}:
                return more(called[0])
        name = _LAST_STEP.search(t.call_name(node))
        given = t.arguments(node)
        if name and name[0] in _CONVERSIONS and given:
            return more(given[0])
    return _opaque(node, is_traced)


def _opaque(node: Node, is_traced: Callable[[Node], bool]) -> list[Piece]:
    traced = next((n for n in t.walk(node) if is_traced(n)), None)
    if traced is not None:
        return [Piece(Kind.TRACED, node=traced)]
    return [Piece(Kind.OTHER, t.text(node), node)]


def _string(node: Node, more: Callable[[Node], list[Piece]]) -> list[Piece]:
    found: list[Piece] = []
    for child in node.named_children:
        if child.type in ("string", "template_string"):
            found += _string(child, more)
        elif child.type in ("interpolation", "template_substitution"):
            found += more(t.named(child)[0]) if t.named(child) else []
        elif child.type not in ("string_start", "string_end"):
            found.append(Piece(Kind.FIXED, t.text(child)))
    return found


def _filled(
    slot: re.Pattern[str], operands: Sequence[Node], more: Callable[[Node], list[Piece]]
) -> list[Piece]:
    """A format string with its values put in place."""
    template = t.literal(operands[0])
    values: list[Node] = []
    names: dict[str, Node] = {}
    for given in operands[1:]:
        if given.type == "keyword_argument":
            value = t.field(given, "value")
            if value is not None:
                names[t.text(t.field(given, "name"))] = value
        elif given.type == "dictionary":
            for pair in t.named(given):
                key, value = t.literal(t.field(pair, "key")), t.field(pair, "value")
                if key is not None and value is not None:
                    names[key] = value
        elif given.type == "tuple":
            values += t.named(given)
        else:
            values.append(given)
    if template is None:
        return [p for operand in (operands[0], *values, *names.values()) for p in more(operand)]
    found, position = [], 0
    remaining = iter(values)
    for match in slot.finditer(template):
        found.append(Piece(Kind.FIXED, template[position : match.start()]))
        name = match[1] or ""
        value = names.get(name)
        if value is None:
            value = values[int(name)] if name.isdigit() and int(name) < len(values) else None
        if value is None:
            value = next(remaining, None)
        found += more(value) if value is not None else [Piece(Kind.OTHER, name)]
        position = match.end()
    return [*found, Piece(Kind.FIXED, template[position:])]


# -- evidence ----------------------------------------------------------------

_SQL = re.compile(
    r"""(?isx) \b(?:
      select\b.{0,2000}?\bfrom\b | insert\s+(?:\w+\s+){0,2}into\b | replace\s+into\b
    | update\s+\S+\s+(?:as\s+\w+\s+|\w+\s+)?set\b | delete\s+from\b | merge\s+into\b
    | (?:create|drop|alter|truncate)\s+(?:\w+\s+){0,2}
      (?:table|index|view|database|schema|user|role|function|procedure|trigger|sequence|type)\b
    | union\s+(?:all\s+)?select\b | (?:order|group)\s+by\b | where\s+\S+\s*(?:=|<|>|!=|in\b|like\b|is\b)
    | with\s+\w+\s+as\s*\( | (?:inner|left|right|outer|cross)\s+join\b | having\s+\S+\s*[<>=]
    | pragma\s+\w | explain\s+\w | call\s+\w+\s*\( | grant\s+\w+\s+on\b | set\s+\w+\s*=
    | (?:and|or)\s+[\w.]+\s*(?:=|<|>|like\b|in\s*\() | limit\s+(?:\d|$) | select\s+\w+\s*\(
    )
    | (?<![\w.])[\w.]++\s*+=\s*+'\s*+$ | ^\s*select\s"""
)
_TAGS = (
    "a abbr address article aside audio b base blockquote body br button canvas center code "
    "dd div dl dt em embed fieldset figure font footer form frame h[1-6] head header hr html i "
    "iframe img input ins label legend li link main map meta nav object ol option p pre script "
    "section select small source span strong style sub sup svg table tbody td template textarea "
    "tfoot th thead title tr u ul video"
)
_MARKUP = re.compile(rf"(?i)<(?:/?(?:{'|'.join(_TAGS.split())})(?=[\s>/]|$)|!doctype\b|!--)")
_OTHER_CONTENT = re.compile(
    r"(?i)text/(?:plain|csv|event-stream|css|javascript|markdown|calendar|xml|x-)|"
    r"application/(?!xhtml)|image/(?!svg)|audio/|video/|"
    r"\.type\(\s*['\"](?:txt|text|json|csv|xml|js|css)['\"]"
)
_HTML_CONTENT = re.compile(r"(?i)text/html|\.type\(\s*['\"]html?['\"]|\bHTMLResponse\b")


def fixed_text(nodes: Sequence[Node]) -> str:
    """All string content below the nodes; what is filled in becomes a space."""
    found = []
    for node in nodes:
        for part in t.walk(node):
            if part.type in ("string_content", "string_fragment", "escape_sequence"):
                found.append(text if (text := t.text(part)) not in ("\\n", "\\t") else " ")
            elif part.type in ("string_end", "interpolation", "template_substitution", '"', "'"):
                found.append(" ")
    return "".join(found)


def is_sql(content: str) -> bool:
    return _SQL.search(content) is not None


def is_markup(content: str) -> bool:
    return _MARKUP.search(content) is not None


def declares_html(content: str) -> bool:
    return _HTML_CONTENT.search(content) is not None


def declares_other_content(content: str) -> bool:
    """Whether a handler names a content type that browsers do not render as HTML."""
    return _OTHER_CONTENT.search(content) is not None and not declares_html(content)


# -- URLs --------------------------------------------------------------------

_FIXED_HOST = re.compile(
    # `https://host/`, `/path`, and `./path?`, `page?`, which stay on the current host
    r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//[^/?#\\]+[/?#]|^/(?![/\\])|^[?#]|^[\w.%~-]+[/?#]"
)
# A configured base: `API_URL + path` keeps the host unless the constant ends inside it.
_CONFIGURED = re.compile(
    r"^(?:(?:self|cls|this|settings|config|cfg|conf|env|app\.config|process\.env|os\.environ)\b.*"
    r"|(?:\w+\.)*_?[A-Z][A-Z0-9_]{2,}|.*(?:base|api|service|server)_?(?:url|uri))$"
)
_HOLE = "\x00"


def fixes_host(parts: Sequence[Piece]) -> bool:
    """Whether the traced value can only end up behind the host of a URL."""
    prefix = ""
    configured = False
    for part in parts:
        if part.kind is Kind.TRACED:
            break
        prefix += part.text if part.kind is Kind.FIXED else _HOLE
        configured |= part.kind is Kind.OTHER and bool(_CONFIGURED.match(part.text))
    else:
        return False
    if prefix.startswith(_HOLE):
        # A base of unknown content is taken to be a complete origin.
        return configured or re.search(r"[/?#]", prefix.removeprefix(_HOLE)) is not None
    return _FIXED_HOST.match(prefix) is not None


# -- constants ---------------------------------------------------------------

_CONSTANT_NAME = re.compile(r"^_{0,2}[A-Z][A-Z0-9_]*$")
_NUMERIC_TYPES = re.compile(r"^(?:int|float|bool|number|boolean|bigint|Decimal|UUID|uuid\.UUID)$")
_TEXT_TYPES = re.compile(r"\b(?:str|string|bytes|Any|any|unknown|object|dict|Dict|list|List)\b|^$")
_NUMERIC_CALLS = frozenset(
    [
        "int",
        "float",
        "len",
        "bool",
        "abs",
        "round",
        "id",
        "Number",
        "parseInt",
        "parseFloat",
        "BigInt",
        "ord",
        "hash",
        "UUID",
        "fromisoformat",
        "strptime",
    ]
)
_NEUTRAL_CALLS = frozenset(
    [
        "max",
        "min",
        "str",
        "String",
        "repr",
        "list",
        "tuple",
        "sorted",
        "set",
        "dict",
        "Array",
        "Array.from",
        "Object.keys",
        "Object.values",
        "reversed",
        "enumerate",
        "zip",
        "range",
        "sql",
        "text",
    ]
)
_QUOTING = re.compile(
    r"(?i)(?:quote|escape)_?(?:id|ident|identifier|name|literal|table|column)|^_*(?:quote|esc|escape)"
)
_OTHER_ESCAPES = re.compile(r"^(?:re|html|cgi|markupsafe|glob|shlex|urllib\.parse)\.")
_FILLERS = frozenset({"append", "extend", "insert", "add", "push", "unshift", "update"})
_LITERALS = frozenset(
    {
        *("integer", "float", "number", "true", "false", "none", "null", "undefined"),
        *("string_start", "string_content", "string_end", "string_fragment", "escape_sequence"),
    }
)


class Constants:
    """Decides whether an expression can only hold text its author wrote, or a number."""

    def __init__(self, scope: Scope, is_checked: Callable[[Node], bool]) -> None:
        self._scope = scope
        self._is_checked = is_checked
        self._active: set[tuple[str, int]] = set()

    def all(self, nodes: Sequence[Node | None]) -> bool:
        return all(node is None or self.holds(node) for node in nodes)

    def holds(self, node: Node) -> bool:
        node = t.inner(node)
        if self._computes(node):
            return True
        return t.path_of(node) is not None and self._is_checked(node)

    def _computes(self, node: Node) -> bool:
        kind = node.type
        if kind in _LITERALS:
            return True
        if kind in t.STRINGS:
            return self.all(
                [
                    n
                    for c in node.named_children
                    for n in (t.named(c)[:1] if "tion" in c.type else [c])
                    if n.type not in ("escape_interpolation",)
                ]
            )
        if kind == "undefined" or (kind == "identifier" and t.text(node) == "undefined"):
            return True
        if kind == "identifier":
            return self._name(node)
        if owned := t.member(node):
            return self._attribute(node, *owned)
        if indexed := t.subscript(node):
            return self.holds(indexed[0])
        if kind in t.CALLS:
            return self._call(node)
        if kind == "conditional_expression":
            branches = t.named(node)
            return self.all([branches[0], branches[-1]])
        if kind == "ternary_expression":
            return self.all([t.field(node, "consequence"), t.field(node, "alternative")])
        if kind in ("binary_operator", "binary_expression"):
            sides = t.operands(node)
            if t.operator(node) in ("-", "*", "/", "//", "%", "**"):
                # Arithmetic gives a number, and `["?"] * n` repeats its left side.
                return kind == "binary_expression" or any(self.holds(s) for s in sides[:1])
            return self.all(sides)
        if kind == "boolean_operator":
            return self.all(t.operands(node))
        if kind in ("unary_expression", "unary_operator"):
            return t.operator(node) in ("+", "-", "~")
        if kind in ("list", "tuple", "set", "array", "dictionary", "object"):
            return self.all(t.named(node))
        if kind == "pair":
            return self.all([t.field(node, "value")])
        if kind in ("list_comprehension", "generator_expression", "set_comprehension"):
            return self.all([t.field(node, "body")])
        return False

    def _attribute(self, node: Node, owner: Node, name: str) -> bool:
        if _CONSTANT_NAME.match(name) or name == "length":
            return True
        if name in ("value", "name") and owner.type == "identifier":
            # A member of an enumeration, as far as the annotation tells.
            found = self._scope.parameter(t.text(owner), node)
            return found is not None and _TEXT_TYPES.search(found.annotation) is None
        return self.holds(owner) if owner.type not in ("this",) else False

    def _call(self, node: Node) -> bool:
        name, given = t.call_name(node), t.arguments(node)
        last = name.rsplit(".", 1)[-1]
        if last in _NUMERIC_CALLS or name.startswith("Math."):
            return True
        if _QUOTING.search(last) and not _OTHER_ESCAPES.match(name):
            return True
        if name in _NEUTRAL_CALLS:
            return self.all(given)
        if (local := self._scope.function_named(name)) is not None:
            return self._gives_constants(local)
        called = t.method(node)
        if called is not None:
            receiver, action = called
            if action == "join":  # sep.join(items) in Python, items.join(sep) in JavaScript
                return self.all([receiver, *given])
            if action in ("map", "flatMap"):
                return bool(given) and self._callback(given[0], receiver)
            if action == "fill":
                return self.all(given)
            if action == "get" and given:
                return self.all([receiver, *given[1:]])
            if action in ("keys", "values", "items", "filter", "find", "at", "pop", "copy"):
                return self.holds(receiver)
            if action in t.REWORKING:
                return self.all([receiver, *given])
        return False

    def _callback(self, function: Node, items: Node) -> bool:
        """``items.map(f)``: the results are constant if the items are or are not used."""
        if function.type not in t.FUNCTIONS:  # ids.map(Number), names.map(db.escape)
            name = t.text(function).rsplit(".", 1)[-1]
            known = name in _NUMERIC_CALLS or _QUOTING.search(name) is not None
            return known or self.holds(items)
        return self._gives_constants(function)

    def _gives_constants(self, function: Node) -> bool:
        key = ("()", function.id)
        if key in self._active:
            return True  # recursion: decided by the other results
        self._active.add(key)
        try:
            results = t.results(function)
            return bool(results) and self.all(results)
        finally:
            self._active.discard(key)

    def _name(self, node: Node) -> bool:
        name = t.text(node)
        if _CONSTANT_NAME.match(name):
            return True
        key = (name, getattr(t.function_of(node), "id", 0))
        if key in self._active:
            return True  # `sql = sql + "..."`: decided by the other definitions
        self._active.add(key)
        try:
            parameter = self._scope.parameter(name, node)
            if parameter is not None and not self._argument(parameter.node, parameter.annotation):
                return False
            definitions = self._scope.definitions(name, node)
            if not definitions:
                return parameter is not None
            for definition in definitions:
                if definition.value is None:
                    continue
                if definition.node.type not in t.LOOPS and _is_unpacking(definition.node):
                    if not _validated(self._scope, name, definition.value):
                        return False
                elif not self.holds(definition.value):
                    return False
            filled = calls_on(t.function_of(node), name, _FILLERS)
            return self.all([given for call in filled for given in t.arguments(call)])
        finally:
            self._active.discard(key)

    def _argument(self, node: Node, annotation: str) -> bool:
        if _NUMERIC_TYPES.match(annotation):
            return True
        # The parameter of `items.map(item => ...)` is an item.
        function = next((a for a in t.ancestors(node) if a.type in t.FUNCTIONS), None)
        call = function.parent.parent if function is not None and function.parent else None
        called = t.method(call) if call is not None else None
        if function is None or called is None or called[1] not in ("map", "flatMap", "forEach"):
            return False
        position = [p.node.id for p in parameters(function)].index(node.id)
        return position == 1 or self.holds(called[0])


def _is_unpacking(node: Node) -> bool:
    bound = t.binding(node)
    return bound is not None and bound[0] is not None and bound[0].type == "object_pattern"


_CLOSED_FIELD = r"\b{}\s*:\s*z\s*\.\s*(?:enum|nativeEnum|literal|number|boolean|bigint|coerce\s*\.\s*(?:number|boolean))\b"


def _validated(scope: Scope, name: str, value: Node) -> bool:
    """``const { sort } = Schema.parse(input)`` with an enumeration or number in the schema."""
    called = t.method(t.inner(value))
    if called is None or called[1] not in ("parse", "parseAsync"):
        return False
    schema = scope.before(t.text(called[0]), value)
    pattern = _CLOSED_FIELD.format(re.escape(name))
    return (
        schema is not None
        and schema.value is not None
        and re.search(pattern, t.text(schema.value)) is not None
    )


# Names of tables and columns cannot be bound, so a statement that is built from them has no
# better form. One that is given a value has.
_BEFORE_NAME = re.compile(
    r"(?i)(?:\b(?:from|join|into|update|table|exists|view|index|on|by|select|distinct|set|as|add"
    r"|column|analyze|vacuum|attach|schema|database)|[\w\"`\]]\s*\.)\s*[\"`\[]?$"
)


def only_names(parts: Sequence[Piece], is_constant: Callable[[Node], bool]) -> bool:
    """Whether everything variable in an SQL statement stands where a name belongs."""
    before = ""
    for part in parts:
        if part.kind is Kind.FIXED:
            before += part.text
        elif part.node is None or is_constant(part.node) or _BEFORE_NAME.search(before):
            before += "x"
        else:
            return False
    return True
