"""Judging one traced flow."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property

from tree_sitter import Node

from caliper.engines.taint import text
from caliper.engines.taint import tree as t
from caliper.engines.taint.guards import Guards, Strength, Subject, cleaned
from caliper.engines.taint.scope import Scope, parameters
from caliper.graph import syntax

Span = tuple[int, int]
"""Byte offsets in the analysed copy."""


class Verdict(Enum):
    PROVEN = "proven"
    DOUBTFUL = "doubtful"
    """The value arrives, but something on the way may make it harmless."""
    REFUTED = "refuted"


@dataclass(frozen=True)
class Flow:
    source: Span
    via: tuple[Span, ...]
    sink: Span
    kind: str
    """What makes the sink dangerous: ``shell``, ``code``, ``sql``, ``path``, ``url``,
    ``redirect``, ``markup`` or ``data``."""
    names: Mapping[str, str]
    """What the rule captured, e.g. ``$CUR`` -> ``self.session``."""


@dataclass(frozen=True)
class Judgement:
    verdict: Verdict
    reason: str = ""
    cut: tuple[Span, ...] = ()
    """Uses of the value that are now accounted for. Without them, the same rule shows what
    else reaches the sink: it reports only one flow for each."""


_REFUTED = Judgement(Verdict.REFUTED)
_PROVEN = Judgement(Verdict.PROVEN)
_UNKNOWN_MODEL = "the type of the request field is declared in another file"
_CHECKED = "a condition restricts the value, but does not evidently make it safe"
_NO_SQL = "no SQL text was seen on the way"

_ROUTES = re.compile(r"\.(?:route|get|post|put|delete|patch|websocket|api_route)$")
_BODY_ROUTES = re.compile(r"\.(?:route|post|put|patch|delete|api_route)$")
_MOCKS = re.compile(r"(?:^|\.)(?:mock|mocker|responses|requests_mock|respx\w*|httpx_mock)\.")
_CLOSED_CONVERTER = r"<\s*(?:int|float|uuid|any)\s*(?:\([^)]*\))?\s*:\s*{}\s*>"
_OPEN_CONVERTER = r"<\s*(?:(?!int|float|uuid|any)\w+\s*(?:\([^)]*\))?\s*:\s*)?{}\s*>|\{{{}\b"
_DATABASE = re.compile(
    r"(?i)^(?:c|.*(?:cur|cursor|conn|connection|db|database|sql|sqlite\w*|knex|sequelize|prisma"
    r"|dbh|mysql|pg|postgres|queryrunner|datasource|tx|trx|transaction)(?:\(\))?)$"
)
_STATEMENT_METHODS = re.compile(r"^(?:execute\w*|query|raw|\$\w+Unsafe|unsafe|read_sql\w*)$")
_ALWAYS_HTML = re.compile(r"(?:Markup|mark_safe|format_html|HTMLResponse|innerHTML|HTML)$")
_UPLOADS = re.compile(r"(?:^|\.)req(?:uest)?\.files?$")
_STORED = frozenset({"path", "tempFilePath", "destination", "size", "buffer"})
_UNMARKED = frozenset({"unescape", "striptags"})
# FastAPI injects these by type, or their name says that an alias does.
_INJECTED = re.compile(
    r"(?:Request|Response|WebSocket|BackgroundTasks|Session|Connection|Pool|Client|Service|"
    r"Settings|Config|Repository|Manager|Dep|Deps|Depends|User|Principal|Context|Engine|"
    r"Database|Redis|Cache|Logger|HTTPConnection|SecurityScopes|UploadFile)$"
)


class Statement(Enum):
    FIXED = "fixed"
    NAMES = "names"
    """Variable names of tables or columns, fixed values."""
    VALUES = "values"


class Program:
    """One analysed file. Everything is computed when the first flow asks for it."""

    def __init__(self, grammar: str, source: bytes) -> None:
        self._grammar = grammar
        self._source = source

    @cached_property
    def _root(self) -> Node:
        return syntax.parse_tree(self._grammar, self._source).root_node

    @cached_property
    def scope(self) -> Scope:
        return Scope(self._root)

    @cached_property
    def _guards(self) -> Guards:
        return Guards(self.scope)

    def node(self, span: Span) -> Node:
        """The smallest node that covers a span."""
        found = self._root.descendant_for_byte_range(*span)
        assert found is not None
        return found

    def excerpt(self, span: Span) -> str:
        return self._source[slice(*span)].decode("utf-8", "replace")

    def statement(self, span: Span) -> Statement:
        """What an SQL statement that is put together from strings is made of."""

        def is_checked(node: Node) -> bool:
            path = t.path_of(node)
            if path is None:
                return False
            return self._guards.on(Subject(frozenset({path}), 0), [node], "sql") is Strength.STRONG

        built = t.inner(self.node(span))
        constants = text.Constants(self.scope, is_checked)
        if built.type in t.CALLS and t.call_name(built).rsplit(".", 1)[-1] == "text":
            return Statement.FIXED  # `sql = text("..." + x)` is reported where text() is called
        if constants.holds(built):
            return Statement.FIXED
        parts = text.pieces(built, self.scope, lambda _: False, lambda _: None)
        return Statement.NAMES if text.only_names(parts, constants.holds) else Statement.VALUES

    def helpers(self, sinks: frozenset[str]) -> frozenset[str]:
        """Functions that are called in this file and themselves call one of ``sinks``."""
        inner = {t.name_of(f): f for f in self.scope.functions() if parameters(f)}
        inner.pop("", None)
        called = set()
        for node in t.walk(self._root) if inner else ():
            path = t.path_of(t.callee(node)) if node.type in t.CALLS else None
            if path is not None and (len(path) == 1 or path[0] in ("self", "this")):
                called.add(path[-1])
        return frozenset(
            name
            for name in called & inner.keys()
            if any(
                t.call_name(node).rsplit(".", 1)[-1] in sinks
                for node in t.walk(inner[name])
                if node.type in t.CALLS
            )
        )

    def is_stored_upload(self, source: Span, sink: Span) -> bool:
        """``remove(req.file)`` that uses ``file.path``, which the upload middleware chose."""
        path = t.path_of(self.node(sink))
        uploaded = _UPLOADS.search(t.text(self.node(source))) is not None
        return uploaded and path is not None and path[-1] in _STORED

    # -- the trace -----------------------------------------------------------

    def judge(self, flow: Flow) -> Judgement:
        trace = _Trace(self, flow)
        if _within(trace.sink, trace.source) and not t.same(trace.sink, trace.source):
            return _REFUTED  # `req.query(name)` taken for a database
        origin = self._origin(trace)
        if origin.verdict is Verdict.REFUTED or t.discarding_call(trace.source) is not None:
            return Judgement(Verdict.REFUTED, cut=_spans(trace.uses[0]))
        if stray := trace.stray():
            return Judgement(Verdict.REFUTED, cut=_spans(stray))
        for check in (self._sink, self._checked):
            found = check(trace)
            if found.verdict is Verdict.REFUTED:
                return found
            if origin.verdict is Verdict.PROVEN:
                origin = found
        return origin

    def judge_call(self, flow: Flow) -> Judgement:
        """A flow that ends in the argument of a local function."""
        trace = _Trace(self, flow)
        checks = [self._origin, self._checked]
        if flow.kind in ("url", "redirect"):
            checks.append(self._sink)
        for check in checks:
            if (found := check(trace)).verdict is Verdict.REFUTED:
                return found
        return _PROVEN

    def _origin(self, trace: _Trace) -> Judgement:
        """Whether a parameter of a request handler can hold arbitrary text."""
        source = trace.source
        if _UPLOADS.search(t.text(source)) and trace.uses[0]:
            # The upload middleware chooses where it stores a file.
            chosen = (t.path_of(use) for use in trace.uses[0])
            if all(path is not None and path[-1] in _STORED for path in chosen):
                return _REFUTED
        if source.type in t.NAMES:
            parameter = next(
                (
                    p
                    for f in t.ancestors(source)
                    if f.type == "function_definition"
                    for p in parameters(f)
                    if p.node.start_byte <= source.start_byte < p.node.end_byte
                ),
                None,
            )
            if parameter is None:
                return _PROVEN
            routes = _routes(parameter.node)
            if not routes and trace.flow.names.get("$ROUTE"):
                return _REFUTED
            closed = [
                re.search(_CLOSED_CONVERTER.format(re.escape(parameter.name)), r) for r in routes
            ]
            open_ = _OPEN_CONVERTER.format(*[re.escape(parameter.name)] * 2)
            if any(closed) and not any(re.search(open_, r) for r in routes):
                return _REFUTED
            return self._declared(parameter.node, parameter.name)
        owned = t.member(source)
        if owned is None or not trace.flow.names.get("$MODEL"):
            return _PROVEN
        return self._model_field(source, *owned)

    def _model_field(self, source: Node, owner: Node, name: str) -> Judgement:
        """``body.name`` of a handler parameter with a declared model."""
        parameter = self.scope.parameter(t.text(owner), source)
        if parameter is None or not _routes(parameter.node):
            return _REFUTED
        if parameter.default is not None and re.match(
            r"^(?:fastapi\.)?(?:Depends|Security)\b", t.text(parameter.default)
        ):
            return _REFUTED
        declared = _field_of(self.scope, parameter.annotation, name)
        if declared is None:
            model = self.scope.class_named(parameter.annotation)
            if model is not None:
                # Declared here without such a field: an enumeration, or an inherited field.
                bases = t.text(t.field(model, "superclasses"))
                closed = re.search(r"Enum\b|^\(?\s*(?:\w+\.)?(?:BaseModel|object)?\s*\)?$", bases)
            else:
                closed = _INJECTED.search(parameter.annotation) or not _routes(
                    parameter.node, _BODY_ROUTES
                )
            return _REFUTED if closed else Judgement(Verdict.DOUBTFUL, _UNKNOWN_MODEL)
        annotation = t.text(t.field(declared, "type"))
        if not re.search(r"\b(?:str|constr|bytes|Any|SecretStr)\b", annotation):
            return _REFUTED
        model = next((a for a in t.ancestors(declared) if a.type == "class_definition"), None)
        validated = rf"validator\([^)]*[\"']{re.escape(name)}[\"']"
        if model is not None and re.search(validated, t.text(model)):
            return Judgement(Verdict.DOUBTFUL, _CHECKED)
        return self._declared(declared, name)

    def _declared(self, declaration: Node, name: str) -> Judgement:
        strength = self._guards.declared(declaration, name)
        if strength is Strength.STRONG:
            return _REFUTED
        return Judgement(Verdict.DOUBTFUL, _CHECKED) if strength is Strength.WEAK else _PROVEN

    def _checked(self, trace: _Trace) -> Judgement:
        """Checks on any form that the value takes on its way."""
        weakest = _PROVEN
        family = {"redirect": "url"}.get(trace.flow.kind, trace.flow.kind)
        for uses, region in trace.steps():
            if uses and all(cleaned(use, region, family) for use in uses):
                return Judgement(Verdict.REFUTED, cut=_spans(uses))
        for subject, uses, targets in trace.links():
            strength = self._guards.on(subject, targets, family)
            cut = _spans(uses)
            if strength is Strength.STRONG:
                return Judgement(Verdict.REFUTED, cut=cut)
            if strength is Strength.WEAK:
                weakest = Judgement(Verdict.DOUBTFUL, _CHECKED, cut)
        return weakest

    # -- the sink ------------------------------------------------------------

    def _sink(self, trace: _Trace) -> Judgement:
        kind = trace.flow.kind
        if kind == "sql":
            return self._sql(trace)
        if kind in ("url", "redirect"):
            parts = trace.pieces()
            if text.fixes_host(parts):
                traced = next(p.node for p in parts if p.kind is text.Kind.TRACED)
                cut = ((traced.start_byte, traced.end_byte),) if traced is not None else ()
                return Judgement(Verdict.REFUTED, cut=cut)
        if kind == "markup":
            return self._markup(trace)
        return _PROVEN

    def _sql(self, trace: _Trace) -> Judgement:
        if text.is_sql(text.fixed_text(trace.expressions())):
            return _PROVEN
        names = trace.flow.names
        receiver, action = names.get("$DB", ""), names.get("$M", "")
        if receiver and not (
            _DATABASE.match(receiver.rsplit(".", 1)[-1]) and _STATEMENT_METHODS.match(action)
        ):
            return _REFUTED
        return Judgement(Verdict.DOUBTFUL, _NO_SQL)

    def _markup(self, trace: _Trace) -> Judgement:
        call = next((a for a in (trace.sink, *t.ancestors(trace.sink)) if a.type in t.CALLS), None)
        target = t.call_name(call) if call is not None else ""
        outer = call.parent.parent if call is not None and call.parent is not None else None
        if outer is not None and (used := t.method(outer)) is not None and used[1] in _UNMARKED:
            return _REFUTED  # Markup(x).unescape()
        returning = t.function_of(trace.sink)
        if trace.flow.names.get("$REPLY") and returning is not None and _is_python(returning):
            routed = returning.parent
            if routed is None or routed.type != "decorated_definition":
                return _REFUTED  # what a function inside the handler returns
        if _ALWAYS_HTML.search(target) or trace.flow.names.get("$HTML"):
            return _PROVEN
        value = t.inner(trace.sink)
        if value.type in ("dictionary", "object", "list", "array"):
            return _REFUTED
        function = t.function_of(trace.sink)
        handler = t.text(function if function is not None else trace.sink)
        if text.is_markup(text.fixed_text(trace.expressions())):
            return _REFUTED if text.declares_other_content(handler) else _PROVEN
        # Without markup the response has to be HTML by default or by declaration.
        reflecting = trace.flow.names.get("$REPLY") is not None
        if text.declares_html(handler) or (
            reflecting and not text.declares_other_content(handler) and not _is_json(trace)
        ):
            return _PROVEN
        return _REFUTED


def _spans(nodes: Iterable[Node]) -> tuple[Span, ...]:
    return tuple((n.start_byte, n.end_byte) for n in nodes)


def _within(node: Node, other: Node) -> bool:
    return other.start_byte <= node.start_byte and node.end_byte <= other.end_byte


def _is_python(function: Node) -> bool:
    return function.type in ("function_definition", "lambda")


def _is_json(trace: _Trace) -> bool:
    content = " ".join(t.text(e) for e in trace.expressions())
    return re.search(r"\b(?:json\.dumps|JSON\.stringify|jsonify|to_json)\b", content) is not None


def _routes(parameter: Node, methods: re.Pattern[str] = _ROUTES) -> list[str]:
    """Paths of the route decorators of the function that has the parameter."""
    function = next((a for a in t.ancestors(parameter) if a.type in t.FUNCTIONS), None)
    decorated = function.parent if function is not None else None
    if decorated is None or decorated.type != "decorated_definition":
        return []
    found = []
    for decorator in t.named(decorated):
        call = t.named(decorator)[0] if decorator.type == "decorator" else decorator
        name = t.call_name(call)
        if not methods.search(name) or _MOCKS.search(name):
            continue
        given = t.arguments(call)
        path = t.literal(given[0]) if given else None
        if path is None or path == "" or path.startswith(("/", "^", "<", "{")):
            found.append(path or "/")
    return found


def _field_of(scope: Scope, model: str, name: str, depth: int = 0) -> Node | None:
    """Declaration of a model field, looked up through base classes of the same file."""
    declared = scope.class_named(model)
    if declared is None or depth > 5:
        return None
    body = t.field(declared, "body")
    for statement in t.named(body) if body is not None else []:
        assignment = t.named(statement)[0] if t.named(statement) else statement
        if t.text(t.field(assignment, "left")) == name:
            return assignment
    bases = t.field(declared, "superclasses")
    for base in t.named(bases) if bases is not None else []:
        if (found := _field_of(scope, t.text(base), name, depth + 1)) is not None:
            return found
    return None


@dataclass
class _Trace:
    program: Program
    flow: Flow
    _tokens: list[Node] = field(init=False)
    source: Node = field(init=False)
    sink: Node = field(init=False)

    def __post_init__(self) -> None:
        self.source = self.program.node(self.flow.source)
        self.sink = self.program.node(self.flow.sink)
        tokens = (self.program.node(span) for span in self.flow.via)
        # An unpacking assignment is on the trace twice, as a whole and by name.
        self._tokens = [n for n in tokens if t.bound_names(n) or n.type in t.NAMES]

    @cached_property
    def _regions(self) -> list[Node]:
        """For each token the expression that gives it its value, then the sink."""
        return [*(_value_of(token) for token in self._tokens), self.sink]

    @cached_property
    def uses(self) -> list[list[Node]]:
        """Where each link of the chain is used in the next one."""
        origin = t.reach(self.source)
        first = self._regions[0]
        if origin.start_byte >= first.start_byte and origin.end_byte <= first.end_byte:
            found = [[origin]]
        else:
            # A parameter, or a value unpacked where it is declared.
            found = [_occurrences(first, t.text(t.inner(self.source)))]
        for token, region in zip(self._tokens, self._regions[1:], strict=True):
            found.append(_occurrences(region, t.text(token)))
        return found

    def steps(self) -> Iterable[tuple[list[Node], Node]]:
        """(uses of the value, the expression around them) for each link."""
        return zip(self.uses, self._regions, strict=True)

    def links(self) -> Iterable[tuple[Subject, list[Node], list[Node]]]:
        """(the value under its current name, its uses, the places they lead to)."""
        origin = t.reach(self.source)
        starts = [origin.start_byte if origin.type in t.NAMES else 0]
        starts += [token.start_byte for token in self._tokens]
        bare = [t.path_of(origin), *(t.path_of(token) for token in self._tokens)]
        for index, uses in enumerate(self.uses):
            paths = {p for node in uses if (p := t.path_of(node)) is not None}
            if not paths and bare[index] is not None:
                paths = {bare[index]}
            if paths:
                known = frozenset(p for p in paths if p is not None)
                yield Subject(known, starts[index]), uses, self._regions[index:]

    def stray(self) -> list[Node]:
        """Uses of a container without the value that was put into it.

        ``session["name"] = value`` says nothing about ``session["next"]``, and nothing of a
        list is in its length.
        """
        for uses in self.uses:
            paths = [t.path_of(use) for use in uses]
            if paths and all(path is not None and path[-1] == "length" for path in paths):
                return uses
        for index, token in enumerate(self._tokens):
            target = _target_of(token)
            path = t.path_of(target) if target is not None else None
            if path is None or len(path) < 2:
                continue
            uses = self.uses[index + 1]
            others = [p for use in uses if (p := t.path_of(use)) is not None]
            if others and all(_diverge(path, other) for other in others):
                return uses
        return []

    def expressions(self) -> list[Node]:
        """Everything the value was built into: the sink and what the names on the way,
        including earlier parts of the same string, were given."""
        found = {node.id: node for node in self._regions}
        for token in self._tokens:
            name = t.text(token)
            for definition in self.program.scope.definitions(name, token):
                if definition.node.start_byte < self.sink.start_byte and definition.value:
                    found.setdefault(definition.value.id, definition.value)
        return sorted(found.values(), key=lambda node: node.start_byte)

    def pieces(self) -> list[text.Piece]:
        origin = t.reach(self.source)
        names = {t.text(token) for token in self._tokens}
        parameter = t.text(self.source) if self.source.type in t.NAMES else None

        def is_traced(node: Node) -> bool:
            if t.same(node, origin) or t.same(node, self.source):
                return True
            return parameter is not None and node.type in t.NAMES and t.text(node) == parameter

        def previous(node: Node) -> Node | None:
            name = t.text(node)
            if name not in names:
                return None
            earlier = [
                (token, region)
                for token, region in zip(self._tokens, self._regions, strict=False)
                if t.text(token) == name and token.start_byte < node.start_byte
            ]
            if not earlier:
                return None
            _, region = earlier[-1]
            return region if not t.same(region, node) else None

        return text.pieces(self.sink, self.program.scope, is_traced, previous)


def _target_of(token: Node) -> Node | None:
    """The whole target of the assignment that gives a token its value."""
    for parent in t.ancestors(token):
        if parent.type in t.BLOCKS:
            return None
        bound = t.binding(parent)
        if bound is not None:
            target = bound[0]
            inside = target is not None and target.start_byte <= token.start_byte < target.end_byte
            return target if inside else None
    return None


def _diverge(one: t.Path, other: t.Path) -> bool:
    """Whether two access paths name different entries; a computed key could be any."""
    for a, b in zip(one, other, strict=False):
        if a.startswith("[") or b.startswith("["):
            return False
        if a != b:
            return True
    return False


def _value_of(token: Node) -> Node:
    """The expression assigned to a name on the trace."""
    current = token
    for parent in t.ancestors(token):
        bound = t.binding(parent)
        target, value = bound if bound is not None else (None, None)
        inside = target is not None and target.start_byte <= token.start_byte < target.end_byte
        if inside and value is not None:
            return value
        if parent.type in t.CALLS and t.same(t.callee(parent), current):
            return t.field(parent, "arguments") or parent  # parts.append(value)
        if parent.type in t.BLOCKS:
            break
        current = parent
    return t.statement_of(token)


def _occurrences(region: Node, name: str) -> list[Node]:
    """Access paths in an expression that start with a name."""
    return [
        t.reach(node)
        for node in t.walk(region)
        if node.type in t.NAMES and t.text(node) == name and not _is_property(node)
    ]


def _is_property(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "keyword_argument":
        return t.same(t.field(parent, "name"), node)
    owned = t.member(parent)
    return owned is not None and not t.same(owned[0], node)


__all__ = ["Flow", "Judgement", "Program", "Span", "Verdict"]
