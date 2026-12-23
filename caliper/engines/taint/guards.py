"""Whether a check stands between a value and its sink, and what the check proves.

A check counts only when the program obeys it: the sink is inside the branch it guards, or
the other branch leaves the function. ``if x not in ALLOWED: log.warning(x)`` proves nothing.

A check is strong only if it was evaluated. One that is known by its name alone, such as an
imported ``validate(x)``, restricts the value as far as anybody can tell: it is weak.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum, IntEnum
from functools import cached_property

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.engines.taint.patterns import is_harmless, leaves_harmless
from caliper.engines.taint.scope import Definition, Scope, parameters


class Strength(IntEnum):
    NONE = 0
    """Says nothing about the content of the value."""
    WEAK = 1
    """Restricts the value, but not evidently enough for the sink."""
    STRONG = 2
    """Only values the author chose, or of a harmless form, pass."""


@dataclass(frozen=True)
class Subject:
    """One link of a trace: the access paths under which the value was used."""

    paths: frozenset[t.Path]
    start: int
    """Where the value first had this form; an earlier check was about something else."""


@dataclass(frozen=True)
class _Check:
    condition: Node
    truth: bool | None
    """The value of the condition on the way to the sink; None for a call that returned."""
    limit: Strength = Strength.STRONG
    """How sure it is that the sink is not reached otherwise."""
    others: tuple[Node, ...] = ()
    """Conditions of which one was true if ``condition`` was not."""


# -- control flow ------------------------------------------------------------

_ENDING = frozenset({"return_statement", "raise_statement", "throw_statement"})
_PLAIN_STATEMENTS = frozenset(
    {"expression_statement", "lexical_declaration", "variable_declaration"}
)
_JUMPING = frozenset({"continue_statement", "break_statement"})
_HANDLERS = frozenset({"except_clause", "catch_clause"})
_LEAVING_CALL = re.compile(
    r"^(?:(?:(?:flask|quart|bottle|os|process)\.)?abort|(?:sys\.|process\.|os\.)?_?exit|quit"
    r"|(?:ctx|context)\.throw|pytest\.fail)$"
)
# What a framework throws to answer a request. Elsewhere, `redirect` only makes a response.
_THROWN = frozenset({"redirect", "permanentRedirect", "notFound", "forbidden", "unauthorized"})
_THROWING_FRAMEWORK = re.compile(rb"""\bfrom\s{0,9}["'](?:next/navigation|@sveltejs/kit)["']""")
_SAID_TO_LEAVE = re.compile(
    r"^(?:[\w.]*\.)?(?:abort|exit|fail|die|bail|panic|notFound|(?:raise|throw)_?\w*)$"
)
_LONG_NAME = 200


def _statements(node: Node | None) -> list[Node]:
    if node is None:
        return []
    if node.type in ("elif_clause", "else_clause", *_HANDLERS):
        body = t.field(node, "consequence") or t.field(node, "body") or t.named(node)[-1]
        return _statements(body)
    return t.named(node) if node.type in t.BLOCKS else [node]


def _branches(statement: Node) -> list[tuple[Node | None, Node | None]]:
    """(condition, body) of an if chain; the final ``else`` has no condition."""
    found: list[tuple[Node | None, Node | None]] = [
        (t.field(statement, "condition"), t.field(statement, "consequence"))
    ]
    for clause in statement.children_by_field_name("alternative"):
        if clause.type == "elif_clause":
            found.append((t.field(clause, "condition"), t.field(clause, "consequence")))
        else:
            body = t.field(clause, "body") or (t.named(clause) or [None])[0]
            if body is not None and body.type == "if_statement":
                found += _branches(body)
            else:
                found.append((None, body))
    return found


def _calls(node: Node) -> Iterator[Node]:
    """Calls that are made whenever an expression is evaluated."""
    pending: list[Node | None] = [node]
    while pending:
        current = pending.pop()
        if current is None or current.type in t.FUNCTIONS:
            continue
        kind = current.type
        if kind in t.CALLS:
            yield current
        if kind == "conditional_expression":
            pending += t.named(current)[1:2]
        elif kind == "ternary_expression":
            pending.append(t.field(current, "condition"))
        elif t.operator(current) in ("and", "&&", "or", "||", "??"):
            pending += t.operands(current)[:1]
        elif kind != "generator_expression" and not any(
            c.type == "if_clause" for c in current.children
        ):
            pending += current.children


def _returns(body: Node) -> Iterator[Node]:
    """The return statements of a function."""
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type == "return_statement":
            yield node
        elif node.type not in t.FUNCTIONS and node.type not in t.CLASSES:
            pending.extend(node.children)


def _around(node: Node, *, is_local: bool) -> Iterator[_Check]:
    """Conditions that hold because of where a node stands."""
    current = node
    for parent in t.ancestors(node):
        kind = parent.type
        if is_local and kind in t.FUNCTIONS:
            return
        if kind == "if_statement":
            for condition, body in _branches(parent):
                inside = body is not None and body.start_byte <= node.start_byte < body.end_byte
                if condition is not None and not inside:
                    if node.start_byte < condition.end_byte:
                        break
                    yield _Check(condition, truth=False)
                    continue
                if condition is not None:
                    yield _Check(condition, truth=True)
                break
        elif kind == "while_statement" and t.same(t.field(parent, "body"), current):
            condition = t.field(parent, "condition")
            if condition is not None:
                yield _Check(condition, truth=True)
        elif kind == "conditional_expression":
            body, condition, other = (t.named(parent) * 3)[:3]
            if t.same(body, current):
                yield _Check(condition, truth=True)
            elif t.same(other, current):
                yield _Check(condition, truth=False)
        elif kind == "ternary_expression":
            condition = t.field(parent, "condition")
            if condition is not None and not t.same(condition, current):
                yield _Check(condition, t.same(t.field(parent, "consequence"), current))
        elif kind in ("boolean_operator", "binary_expression"):
            word = t.operator(parent)
            if word in ("and", "&&", "or", "||") and t.same(t.field(parent, "right"), current):
                yield _Check(t.operands(parent)[0], truth=word in ("and", "&&"))
        elif kind in ("switch_case", "case_clause"):
            yield _Check(parent, truth=True)
        elif kind in ("list_comprehension", "generator_expression", "set_comprehension"):
            for clause in t.named(parent):
                if clause.type == "if_clause":
                    yield _Check(t.named(clause)[0], truth=True)
        current = parent


# -- vocabulary --------------------------------------------------------------

_VALIDATOR = re.compile(
    r"(?i)^(?:[\w.$?]*\.)?_{0,2}(?:"
    r"is_?(?:valid|safe|allowed|permitted|trusted|known|whitelisted|allowlisted)\w*|validate\w*"
    r"|verify\w*|check_?(?!_?output|_?call)\w*|(?:ensure|assert|require)_?(?:safe|valid|allowed)\w*"
    r"|\w+_?is_?(?:valid|safe|allowed)"
    r"|(?:is|has)_?(?:in)?(?:valid|safe|bad|malicious|suspicious|forbidden|dangerous)\w*)$"
)
# is_sub_path_of(p, root), isPathInside(p, root), is_within_directory(root, p)
_CONFINES = re.compile(
    r"(?i)^(?:[\w.$]*\.)?_{0,2}(?:is|ensure|assert|check|require)_?\w*"
    r"(?:sub|inside|within|child|under|contain|relative)\w*$"
)
_ANSWERS = re.compile(r"(?i)^(?:[\w.$]*\.)?_*(?:is|has)_?[a-z]")
# These raise unless the text is a number or the like. Not `ip_address`, whose zone
# (`::1%any text`) can hold anything, nor `inet_aton`, which ignores what follows a space.
_RAISING = re.compile(
    r"^(?:int|float|Decimal|BigInt|(?:uuid\.)?UUID|(?:ipaddress\.)?IPv4(?:Address|Network)"
    r"|(?:socket\.)?inet_pton)$"
)
_RESTRICTING = re.compile(r"^(?:ipaddress\.)?ip_(?:address|network|interface)$|(?:^|\.)inet_aton$")
_FORM_TESTS = t.TESTS | frozenset(
    [
        "isInteger",
        "isSafeInteger",
        "isFinite",
        # validator.js; its other tests admit quotes and other marks
        "isUUID",
        "isInt",
        "isFloat",
        "isDecimal",
        "isNumeric",
        "isAlpha",
        "isAlphanumeric",
        "isHexadecimal",
        "isMongoId",
        "isBoolean",
    ]
)
# `assert(x in ALLOWED)` of Node.js; what others do with a false condition is a guess.
_ASSERTING = re.compile(r"(?i)^(?:assert(?:\.ok)?|invariant|require|ensure|precondition)$")
_COMPARING = frozenset({"compare_digest", "timingSafeEqual"})
_MATCHING = frozenset({"fullmatch", "match", "test", "search", "exec"})
_NUMBERS = frozenset(
    ["int", "float", "bool", "UUID", "datetime", "date", "Number", "number", "boolean", "bigint"]
)
_PRESERVING = frozenset(
    {"str", "String", "set", "list", "tuple", "Array.from", "bytes", "Number", "BigInt"}
)
# Forms in which the whole value is still there, and ones that may have lost some of it.
_REFORMING = frozenset(
    {
        *("strip", "lstrip", "rstrip", "trim", "trimStart", "trimEnd", "normalize", "valueOf"),
        *("lower", "upper", "casefold", "title", "capitalize", "toLowerCase", "toUpperCase"),
        *("toLocaleLowerCase", "toLocaleUpperCase", "decode", "encode", "toString", "as_posix"),
        *("resolve", "absolute", "expanduser", "zfill"),
    }
)
_REMOVING = frozenset(
    {"strip", "lstrip", "rstrip", "replace", "replaceAll", "removeprefix", "removesuffix"}
)
_SPLITTING = frozenset({"split", "rsplit", "splitlines"})
_PRESENCE = frozenset({"len", "type", "typeof", "isinstance", "hasattr", "Array.isArray"})
_URL_PARTS = frozenset({"hostname", "netloc", "host", "origin"})
_SCHEME_ONLY = re.compile(r"^(?:https?)?(?::/{0,2})?$")
_FIXED_ORIGIN = re.compile(r"^https?://[^/]+/")
_EMPTY = frozenset(
    {"()", "[]", "{}", "set()", "list()", "dict()", "newSet()", "newSet([])", "newMap()", '""'}
) | {"''"}

_RESOLVING = frozenset({"resolve", "realpath", "abspath", "normpath", "normalize", "realpathSync"})
_RELATIVE = re.compile(r"\b(?:relative|relpath)\(")
_SUPPRESSING = re.compile(r"(?:^|\.)suppress$")

# Regular expressions whose flags change neither the anchors nor how the text is read.
_PLAIN_FLAGS = re.compile(
    r"^(?:(?:flags=|re\.|[|()\s])*+(?:IGNORECASE|ASCII|UNICODE|DOTALL|[IAUS]\b|[\"'][dgisuy]*[\"']|$))*+$"
)
_NEGATED_CLASS = re.compile(r"^\[\^((?:\\.|[^\]\\])++)\][+*]?$")

# -- collections --
_REQUESTED = re.compile(rf"(?<![\w.$]){t.REQUEST_DATA}|\b(?:searchParams|formData)\b")
_CONSTANT_NAME = re.compile(r"^_{0,2}[A-Z][A-Z0-9_]*$")
_COLLECTING = frozenset(
    {
        *("set", "frozenset", "list", "tuple", "dict", "sorted", "Set", "Map", "Array", "Array.of"),
        *("Array.from", "Object.keys", "Object.values", "Object.entries", "Object.freeze"),
        *("get_args", "typing.get_args", "MappingProxyType", "types.MappingProxyType", "map"),
        *("Path", "pathlib.Path", "os.path.join", "os.path.realpath", "os.path.abspath"),
        *("path.join", "path.resolve"),
    }
)
_VIEWS = frozenset(
    {
        *("keys", "values", "items", "copy", "split", "union", "concat", "map", "filter", "lower"),
        *("resolve", "absolute"),
    }
)
# `string.printable` has every mark there is.
_ANY_TEXT = frozenset({"printable", "punctuation", "whitespace"})
_LISTING = frozenset({"listdir", "readdir", "readdirSync"})


def _sounds_like_a_check(name: str) -> bool:
    if len(name) > _LONG_NAME:
        return False
    return _VALIDATOR.match(name) is not None or _CONFINES.match(name) is not None


def _rejecting(pattern: str, family: str) -> Strength:
    """What a value that does not match can contain: ``[^a-z]`` leaves only letters."""
    found = _NEGATED_CLASS.match(pattern)
    if found and leaves_harmless(f"[{found[1]}]*", family, whole=True):
        return Strength.STRONG
    return Strength.WEAK


def cleaned(value: Node, region: Node, family: str) -> bool:
    """``x.replace(/[^a-z0-9]/g, "")`` around a value: nothing but the class is left of it."""
    for call in (value, *t.ancestors(value)):
        called = t.method(call) if call.type in t.CALLS else None
        given = t.arguments(call)
        if called is not None and len(given) == 2 and called[1] in ("replace", "replaceAll"):
            inside = called[0].start_byte <= value.start_byte < called[0].end_byte
            pattern, flags = given[0], t.text(t.field(given[0], "flags"))
            if inside and pattern.type == "regex" and "g" in flags and t.literal(given[1]) == "":
                allowed = t.text(t.field(pattern, "pattern"))
                goals = PATH_GOALS if family == "path" else (family,)
                if all(_rejecting(allowed, goal) is Strength.STRONG for goal in goals):
                    return True
        if call.id == region.id:
            break
    return False


def _is_true(node: Node | None) -> bool | None:
    """The truth of a constant, None for anything else."""
    kind = t.inner(node).type if node is not None else "none"
    if kind in ("none", "null", "undefined", "false"):
        return False
    text = t.literal(node)
    return True if kind == "true" else None if text is None else text != ""


# -- evaluation --------------------------------------------------------------

# A path leaves its directory by `..`, and `join(ROOT, "/etc")` forgets the directory.
PATH_GOALS = ("climbing", "absolute")
_MAX_NESTING = 8


class _Role(Enum):
    LOCATES = "p.relative_to(ROOT)"
    CONVERTS = "int(x)"
    ASSERTS = "assert(x in ALLOWED)"
    CHECKS = "validate(x)"
    LOCAL = "a function of the file"


@dataclass
class Guards:
    scope: Scope
    _outcomes: dict[tuple[object, ...], Strength] = field(default_factory=dict)
    origins: dict[int, Strength] = field(default_factory=dict)
    """Who chose the values that names are given, by the node of the value."""
    _tests: dict[int, list[tuple[Node, _Role]]] = field(default_factory=dict)
    _nesting: int = 0

    @cached_property
    def is_script(self) -> bool:
        return self.scope.root.type == "program"

    @cached_property
    def _throws_answers(self) -> bool:
        return _THROWING_FRAMEWORK.search(self.scope.root.text or b"") is not None

    def on(self, subject: Subject, targets: Sequence[Node], family: str) -> Strength:
        """The best check on ``subject`` that every way to one of the ``targets`` passes."""
        if family != "path":
            return self._best(subject, targets, family)
        goals = PATH_GOALS[:1] if self._is_appended(subject, targets) else PATH_GOALS
        found = [self._best(subject, targets, goal) for goal in goals]
        return max(min(found), min(max(found), Strength.WEAK))

    def _best(self, subject: Subject, targets: Iterable[Node], family: str) -> Strength:
        judge = _Judge(self, subject, family)
        return self._strongest(judge, (c for n in targets for c in self._checks(n, judge)))

    def _strongest(self, judge: _Judge, checks: Iterable[_Check]) -> Strength:
        best = Strength.NONE
        for check in checks:
            if check.condition.start_byte >= judge.subject.start:
                ways = (judge.proven(c, check.truth) for c in (check.condition, *check.others))
                best = max(best, min(check.limit, *ways))
            if best is Strength.STRONG:
                break
        return best

    def declared(self, declaration: Node, name: str, family: str) -> Strength:
        """The pattern that a framework enforces: ``name: str = Query(pattern="^[a-z]+$")``."""
        if family == "path":
            return min(self.declared(declaration, name, goal) for goal in PATH_GOALS)
        judge = _Judge(self, Subject(frozenset({(name,)}), 0), family)
        found = [
            Strength.STRONG if leaves_harmless(source, family, lines=lines) else Strength.WEAK
            for node in t.walk(declaration)
            if node.type == "keyword_argument"
            and t.text(t.field(node, "name")) in ("pattern", "regex")
            and (value := t.field(node, "value")) is not None
            for source, lines in [judge.regex(value) or ("", True)]
        ]
        return max(found, default=Strength.NONE)

    # -- calls that raise an exception for some values -----------------------

    def tests(self, node: Node) -> list[tuple[Node, _Role]]:
        """The calls below a node that can prove something by returning."""
        if node.id not in self._tests:
            roles = ((call, self._role(call)) for call in _calls(node))
            self._tests[node.id] = [(call, role) for call, role in roles if role is not None]
        return self._tests[node.id]

    def _role(self, call: Node) -> _Role | None:
        name, given = t.call_name(call), t.arguments(call)
        if name.endswith(".relative_to"):
            return _Role.LOCATES
        if given and (_RAISING.match(name) or self._is_enumeration(name)):
            return _Role.CONVERTS
        if given and _ASSERTING.match(name):
            return _Role.ASSERTS
        if _RESTRICTING.search(name) or (_sounds_like_a_check(name) and not _ANSWERS.match(name)):
            return _Role.CHECKS
        return _Role.LOCAL if self.scope.called(call) is not None else None

    def _is_enumeration(self, name: str) -> bool:
        """``Kind(x)``, which raises unless ``x`` is a value of ``class Kind(Enum)``."""
        found = self.scope.class_named(name)
        bases = t.text(t.field(found, "superclasses"))
        is_enumeration = re.search(r"\b(?:Str|Int)?Enum\b", bases) is not None
        return is_enumeration and "_missing_" not in t.text(found)

    # -- the way to a place --------------------------------------------------

    def _checks(self, target: Node, judge: _Judge) -> Iterator[_Check]:
        yield from _around(target, is_local=judge.is_local)
        current = target
        for parent in t.ancestors(target):
            if parent.type in t.FUNCTIONS and judge.is_local:
                return
            if parent.type in t.BLOCKS:
                for statement in t.named(parent):
                    if statement.start_byte >= current.start_byte:
                        break
                    yield from self._after(statement, judge)
            current = parent

    def _after(self, statement: Node, judge: _Judge, *, jumps: bool = True) -> Iterator[_Check]:
        """What is known once a statement has completed.

        ``jumps``: whether ``break`` and ``continue`` lead away from what follows.
        """

        def left(body: Node | None) -> Strength:
            return Strength.STRONG if judge.reassigns(body) else self._leaves(body, jumps=jumps)

        kind = statement.type
        if kind == "if_statement":
            yield from self._after_if(_branches(statement), left)
        elif kind == "assert_statement":
            yield _Check(t.named(statement)[0], truth=True)
        elif kind in t.LOOPS:
            # Without an element there is no check, so it has to be about the elements.
            elements = t.bound_names(t.field(statement, "left"))
            for child in _statements(t.field(statement, "body")):
                for check in self._after(child, judge, jumps=False):
                    parts = t.walk(check.condition)
                    if any(p.type in t.NAMES and t.text(p) in elements for p in parts):
                        yield check
        elif kind in ("switch_statement", "match_statement"):
            *cases, last = [statement, *t.named(t.field(statement, "body") or statement)]
            rest = [s for part in t.named(last) for s in _statements(part)]
            if (last.type == "switch_default" or t.text(last).startswith("case _:")) and any(
                judge.reassigns(s) or self._leaves(s, jumps=False) is Strength.STRONG for s in rest
            ):
                yield _Check(cases[-1], truth=True, others=tuple(cases[1:-1]))
        elif kind in ("try_statement", "with_statement"):
            handlers = [c for c in statement.children if c.type in _HANDLERS]
            limit = min((left(h) for h in handlers), default=Strength.STRONG)
            header = (c for c in statement.children if c.type == "with_clause")
            if limit is Strength.NONE or any(
                _SUPPRESSING.search(t.call_name(call)) for c in header for call in _calls(c)
            ):
                return
            for child in _statements(t.field(statement, "body")):
                for check in self._after(child, judge, jumps=jumps):
                    yield replace(check, limit=min(limit, check.limit))
        elif kind in _PLAIN_STATEMENTS and self.tests(statement):
            # A call that raises unless the value is fine: `validate(x)`, `int(x)`.
            yield _Check(statement, truth=None)

    def _after_if(
        self,
        branches: list[tuple[Node | None, Node | None]],
        left: Callable[[Node | None], Strength],
    ) -> Iterator[_Check]:
        limit = Strength.STRONG
        staying: list[Node] = []
        for condition, body in branches:
            sure = left(body)
            if sure is not Strength.NONE:
                limit = min(limit, sure)
            if condition is None:
                if sure is not Strength.NONE and staying:
                    yield _Check(staying[0], truth=True, limit=limit, others=tuple(staying[1:]))
            elif sure is Strength.NONE:
                staying.append(condition)
            elif not staying:
                yield _Check(condition, truth=False, limit=limit)

    def _leaves(self, node: Node | None, *, jumps: bool = True) -> Strength:
        """How sure it is that a block does not go on to what follows it."""
        best = Strength.NONE
        for statement in _statements(node):
            if statement.type in _ENDING or (jumps and statement.type in _JUMPING):
                return Strength.STRONG
            if statement.type == "expression_statement" and t.named(statement):
                best = max(best, self._throws(t.inner(statement)))
            if statement.type == "if_statement":
                branches = _branches(statement)
                if branches[-1][0] is None:
                    best = max(best, min(self._leaves(b, jumps=jumps) for _, b in branches))
        return best

    def _throws(self, call: Node) -> Strength:
        """Whether a call does not return."""
        name = t.call_name(call)
        if not name or len(name) > _LONG_NAME:
            return Strength.NONE
        if _LEAVING_CALL.match(name) or (name in _THROWN and self._throws_answers):
            return Strength.STRONG
        if (function := self.scope.called(call)) is not None:
            return self._never_returns(function)
        return Strength.WEAK if _SAID_TO_LEAVE.match(name) else Strength.NONE

    def _never_returns(self, function: Node) -> Strength:
        key = (function.id,)
        if key not in self._outcomes:
            self._outcomes[key] = Strength.NONE  # recursion
            body = t.field(function, "body")
            if body is not None and body.type in t.BLOCKS and not any(_returns(body)):
                self._outcomes[key] = self._leaves(body)
        return self._outcomes[key]

    # -- functions of the file -----------------------------------------------

    def outcome(
        self, function: Node, subject: Subject, truth: bool | None, family: str
    ) -> Strength:
        """What is proven about an argument once a function has returned something true,
        something false or (None) anything."""
        key = (function.id, subject.paths, truth, family)
        if key in self._outcomes:
            return self._outcomes[key]
        if self._nesting >= _MAX_NESTING:
            return Strength.NONE
        self._outcomes[key] = Strength.NONE  # recursion
        self._nesting += 1
        try:
            judge = _Judge(self, subject, family, is_local=True)
            found = min(self._endings(function, judge, truth), default=Strength.NONE)
            if truth is None and found is Strength.WEAK and not self._can_stop(function, judge):
                found = Strength.NONE  # it returns for every value
            self._outcomes[key] = found
        finally:
            self._nesting -= 1
        return self._outcomes[key]

    def _can_stop(self, function: Node, judge: _Judge) -> bool:
        return any(
            node.type in ("raise_statement", "throw_statement", "assert_statement")
            or (node.type in t.CALLS and max(self._throws(node), judge.proven(node, None)))
            for node in t.walk(function)
        )

    def _endings(self, function: Node, judge: _Judge, truth: bool | None) -> Iterator[Strength]:
        """What is proven at every place where a function can end with such a result."""
        body = t.field(function, "body")
        if body is None:
            yield Strength.NONE
            return
        if body.type not in t.BLOCKS:  # x => /^[a-z]+$/.test(x)
            yield from self._results(body, judge, truth)
            return
        for place in _returns(body):
            if results := list(self._results((t.named(place) or [None])[0], judge, truth)):
                yield max(self._strongest(judge, self._checks(place, judge)), min(results))
        if truth is not True and self._leaves(body) is not Strength.STRONG:
            yield self._strongest(judge, (c for s in t.named(body) for c in self._after(s, judge)))

    def _results(self, value: Node | None, judge: _Judge, truth: bool | None) -> Iterator[Strength]:
        """What is proven by every value of an expression that has such a truth."""
        value = t.inner(value) if value is not None else None
        if value is not None and value.type in ("conditional_expression", "ternary_expression"):
            condition, chosen, other = (t.named(value) * 3)[:3]
            if value.type == "conditional_expression":
                condition, chosen = chosen, condition
            for side, held in ((chosen, True), (other, False)):
                known = judge.proven(condition, held)
                yield from (max(known, s) for s in self._results(side, judge, truth))
            return
        constant = _is_true(value)
        if truth is None or constant is not (not truth):
            if value is None or constant is not None:
                yield Strength.NONE
            else:
                yield judge.proven(value, truth)

    # -- paths ---------------------------------------------------------------

    def _is_appended(self, subject: Subject, targets: Iterable[Node]) -> bool:
        """Whether there is always something in front of the value, so that a slash at its
        start does not matter."""
        uses = [
            use
            for target in targets
            for name in t.walk(target)
            if name.type in t.NAMES and t.path_of(use := t.reach(name)) in subject.paths
        ]
        return bool(uses) and all(self._stands_behind_text(use) for use in uses)

    def _stands_behind_text(self, use: Node) -> bool:
        current = use
        for parent in t.ancestors(use):
            if parent.type in t.BLOCKS:
                return False
            if parent.type in t.STRINGS:
                parts = [c for c in t.named(parent) if c.type != "string_start"]
                if parts and not t.same(parts[0], current):
                    return True
            if t.operator(parent) == "+" and t.same(t.operands(parent)[-1], current):
                return True
            behind = t.arguments(parent)[1:] if self.joins(parent) else []
            if any(t.same(argument, current) for argument in behind):
                return True
            if parent.type != "arguments":
                current = parent
        return False

    def joins(self, call: Node) -> bool:
        """``path.join()`` of Node.js, which resolves ``..`` and keeps the first part."""
        name = t.call_name(call)
        return self.is_script and re.search(r"(?:^|\bpath\.|\bposix\.)join$", name) is not None


class _Judge:
    """Evaluates conditions on one value for one kind of sink."""

    def __init__(
        self, guards: Guards, subject: Subject, family: str, *, is_local: bool = False
    ) -> None:
        self._guards = guards
        self._scope = guards.scope
        self.subject = subject
        self._family = family
        self._depth = 0
        self._settled: dict[int, bool] = {}
        self.is_local = is_local
        """The value is a parameter, so nothing outside of the function is about it."""

    @property
    def _is_path(self) -> bool:
        return self._family in PATH_GOALS

    # -- is this expression about the value? ---------------------------------

    def reassigns(self, body: Node | None) -> bool:
        """Whether a branch replaces the value with one that is not derived from it."""
        roots = {path[0] for path in self.subject.paths}
        for statement in _statements(body):
            for node in t.walk(statement) if statement.type in _PLAIN_STATEMENTS else ():
                bound = t.binding(node) if node.type not in t.AUGMENTED else None
                if bound is None or bound[1] is None:
                    continue
                target = t.path_of(bound[0])
                names = {t.text(n) for n in t.walk(bound[1]) if n.type in t.NAMES}
                if target in self.subject.paths and roots.isdisjoint(names):
                    return True
        return False

    def _peeled(self, node: Node) -> Node:
        """The value itself below ``str(x).strip().lower()``."""
        while True:
            node = t.inner(node)
            called = t.method(node)
            if node.type == "unary_expression" and t.operator(node) == "+":
                node = t.named(node)[0]
            elif called is not None and self._keeps_value(node, called[1]):
                node = called[0]
            elif t.call_name(node) in _PRESERVING and t.arguments(node):
                node = t.arguments(node)[0]
            else:
                return node

    def _keeps_value(self, call: Node, action: str) -> bool:
        """Whether a harmless result means a harmless value: ``x.replace("-", "")``."""
        given = t.arguments(call)
        if action in _REMOVING and given:
            removed = t.literal(given[0])
            if removed is not None:
                return is_harmless(removed, self._family)
            pattern = self.regex(given[0]) if given[0].type == "regex" else None
            return pattern is not None and leaves_harmless(pattern[0], self._family, whole=True)
        return action in _REFORMING

    def _is_subject(self, node: Node) -> bool:
        path = t.path_of(self._peeled(node))
        return path is not None and self._covers(path)

    def _covers(self, path: t.Path) -> bool:
        return any(used[: len(path)] == path for used in self.subject.paths)

    def _mentions(self, node: Node) -> bool:
        for part in t.walk(node):
            if part.type in t.NAMES:
                found = t.reach(part)
                path = t.path_of(found) or ()
                is_method = t.same(t.callee(found.parent or found), found)
                if len(path) > 1 and (is_method or path[-1] in ("parents", "parts")):
                    path = path[:-1]  # `x.includes("..")`
                if path and self._covers(path):
                    return True
        return False

    def _derivation(self, node: Node) -> Definition | None:
        """How a name in a condition was computed from the value, if it was."""
        node = self._peeled(node)
        path = t.path_of(node)
        if path is None:
            return None
        found = self._scope.before(path[0], node)
        if found is None or found.value is None or not self._mentions(found.value):
            return None
        return found

    def _relates(self, node: Node) -> bool:
        """The value, an element of it, or something computed from it."""
        return self._mentions(node) or any(
            self._derivation(part) is not None for part in t.walk(node) if part.type == "identifier"
        )

    # -- conditions ----------------------------------------------------------

    def proven(self, node: Node, truth: bool | None) -> Strength:
        """What is known when an expression had this truth, or (None) was evaluated at all."""
        if node.type in ("switch_case", "case_clause"):
            return self._selected(node)
        found = self.holds(node, truth=truth) if truth is not None else Strength.NONE
        for call, role in self._guards.tests(node):
            if found is Strength.STRONG:
                break
            found = max(found, self.completed(call, role))
        return found

    def holds(self, node: Node, *, truth: bool) -> Strength:
        """What is proven about the value when ``node`` evaluated to ``truth``."""
        self._depth += 1
        try:
            return self._holds(node, truth) if self._depth < 12 else Strength.NONE
        finally:
            self._depth -= 1

    def _holds(self, node: Node, truth: bool) -> Strength:
        node = t.inner(node)
        if (operand := t.negated(node)) is not None:
            return self.holds(operand, truth=not truth)
        if node.type == "named_expression":
            value = t.field(node, "value")
            return self.holds(value, truth=truth) if value is not None else Strength.NONE
        word = t.operator(node)
        if word in ("and", "&&", "or", "||"):
            sides = [self.holds(side, truth=truth) for side in t.operands(node)]
            # Both sides are known only if the whole says so.
            return max(sides) if (word in ("and", "&&")) is truth else min(sides)
        if not self._relates(node):
            return Strength.NONE
        if node.type in ("comparison_operator", "binary_expression"):
            return self._comparison(node, word, truth)
        if self._is_subject(node):
            return Strength.NONE  # `if request.args.get("name"):`
        if node.type in t.CALLS:
            return self._call(node, truth)
        if word == "-" and not truth:
            return self._subset(*t.operands(node))
        result = t.member(node) or (t.named(node) if word == "~" else None)
        if result is not None and t.inner(result[0]).type in t.CALLS:
            # `schema.safeParse(x).success`
            return min(self.holds(result[0], truth=truth), Strength.WEAK)
        if (indexed := t.subscript(node)) is not None and self._is_subject(indexed[1]):
            return self._table(indexed[0]) if truth else Strength.NONE  # if (!COLUMNS[x]) return
        if node.type == "identifier" and not self._is_subject(node):
            derived = self._derivation(node)
            if derived is not None and derived.value is not None:
                value = t.inner(derived.value)
                computed = value.type in (*t.CALLS, "comparison_operator", "binary_expression")
                computed |= t.subscript(value) is not None
                if computed and t.operator(value) != "+" and not self._is_subject(value):
                    return self.holds(value, truth=truth)
        return Strength.NONE

    def _selected(self, case: Node) -> Strength:
        """``switch (x) { case "a": ... }`` and ``match x: case "a":``."""
        switch = case.parent.parent if case.parent is not None else None
        on = t.field(switch, "value") or t.field(switch, "subject")
        choices = [t.field(case, "value") or t.named(case)[0]]
        while len(choices) == 1 and choices[0].type in ("case_pattern", "union_pattern"):
            choices = t.named(choices[0])
        fixed = bool(choices) and all(t.literal(choice) is not None for choice in choices)
        if on is not None and fixed and self._is_subject(on):
            return Strength.STRONG
        return Strength.NONE

    def _comparison(self, node: Node, word: str, truth: bool) -> Strength:
        sides = t.operands(node)
        if len(sides) != 2:
            return Strength.WEAK
        left, right = sides
        if word in ("not in", "!=", "!==", "is not", "not instanceof"):
            truth = not truth
        if word in ("in", "not in"):
            return self._membership(left, right, truth)
        if word in ("==", "!=", "===", "!==", "is", "is not"):
            return self._equality(left, right, truth)
        if word in ("<", ">", "<=", ">="):
            return self._ordering(left, right, word, truth)
        return Strength.WEAK

    def _membership(self, item: Node, container: Node, truth: bool) -> Strength:
        if self._is_path and "parents" in t.text(container):
            return self._confined(container) if truth else Strength.NONE
        if self._relates(item) and not self._mentions(container):
            if "".join(t.text(container).split()) in _EMPTY:
                return Strength.NONE
            if not truth:
                return Strength.WEAK
            return min(self._partial(item), self._collection(container))
        # `"evil" in x`: a list of what is known to be bad.
        return self._denied(item, truth)

    def _denied(self, unwanted: Node | None, truth: bool) -> Strength:
        text = t.literal(unwanted)
        if unwanted is not None and t.text(unwanted) in ("os.sep", "path.sep"):
            text = "/"
        if not truth and self._is_path and self._lacks(text):
            return Strength.STRONG
        return Strength.WEAK

    def _lacks(self, text: str | None) -> bool:
        """Whether a path without this text is harmless."""
        return text == "/" or (self._family == "climbing" and text in ("..", "../"))

    def _is_host(self, node: Node) -> bool:
        """``urlparse(x).hostname``, or a name for it."""
        peeled = self._peeled(node)
        member = t.member(peeled)
        if member is None and (derived := self._derivation(peeled)) and derived.value is not None:
            member = t.member(self._peeled(derived.value))
        return member is not None and member[1] in _URL_PARTS

    def _partial(self, node: Node) -> Strength:
        """A trusted value for the whole, or only for some part of it."""
        peeled = self._peeled(node)
        if self._is_subject(peeled):
            return Strength.STRONG
        if self._is_host(peeled):
            return Strength.STRONG if self._family == "url" else Strength.WEAK
        derived = self._derivation(peeled)
        path = t.path_of(peeled)
        if derived is None or derived.value is None or path is None or len(path) > 1:
            # `re.sub(...)`, `os.path.splitext(x)[1]`, `"".join(...)`: something about the value.
            return Strength.WEAK
        bound = t.binding(derived.node)
        if bound is not None and len(t.bound_names(bound[0])) != 1:
            return Strength.WEAK  # `name, extension = x.split(".")`
        if derived.node.type in t.LOOPS:
            return self._elements(derived.value)
        return Strength.STRONG if self._is_subject(derived.value) else Strength.WEAK

    def _elements(self, iterated: Node) -> Strength:
        """Every element of the value is checked, unless some were taken away before."""
        node = self._peeled(iterated)
        called = t.method(node)
        if called is not None and called[1] in _SPLITTING:
            node = self._peeled(called[0])
        path = t.path_of(node)
        # Going over an object gives its keys, which say nothing of `x["name"]`.
        whole = path in self.subject.paths
        return Strength.STRONG if whole else Strength.WEAK

    def _equality(self, left: Node, right: Node, truth: bool) -> Strength:
        subject, other = (left, right) if self._relates(left) else (right, left)
        if t.inner(subject).type == "unary_expression":  # typeof x === "number"
            numeric = t.literal(other) in _NUMBERS
            return Strength.STRONG if numeric and truth else Strength.NONE
        if self._is_path and re.search(r"commonp(?:ath|refix)", t.text(subject)):
            return self._confined(subject) if truth else Strength.NONE
        bare = t.inner(other)
        absent = bare.type in ("none", "null", "undefined") or t.text(bare) == "undefined"
        if absent or t.literal(bare) == "":
            matched = t.method(t.inner(subject))
            if matched is not None and matched[1] in _MATCHING:
                return self.holds(subject, truth=not truth)  # re.fullmatch(...) is not None
            computed = t.path_of(self._peeled(subject)) is None and not truth
            looked_up = matched is not None and matched[1] == "get"
            if self._is_subject(subject) or (computed and not looked_up):
                return Strength.NONE
            function = self._scope.called(t.inner(subject))
            if not truth and function is not None and self._answers_no(function):
                return Strength.WEAK  # `ok(x) is not None`, but it returns False
            # `ROWS.get(x) is None`: the lookup is the check.
            return self.holds(subject, truth=not truth)
        called = t.method(self._peeled(subject))
        if called is not None and called[1] in ("indexOf", "search", "find", "count"):
            missing = t.text(bare) in ("-1", "0")
            given = t.arguments(self._peeled(subject))
            if t.text(bare) == "0" and called[1] == "indexOf" and given:
                return self._prefix(called[0], given[0], truth)
            if given and self._relates(given[0]) and not self._mentions(called[0]):
                return self._membership(given[0], called[0], truth is not missing)
            return self._denied(given[0] if given else None, truth is not missing)
        if not truth or self._relates(other):
            return Strength.NONE
        return min(self._partial(subject), self._origin(other))

    @staticmethod
    def _answers_no(function: Node) -> bool:
        values = (t.named(place) for place in _returns(t.field(function, "body") or function))
        return any(v and t.text(v[0]) in ("False", "false", "0", '""', "''") for v in values)

    def _ordering(self, left: Node, right: Node, word: str, truth: bool) -> Strength:
        called = t.method(t.inner(left))
        if called is not None and called[1] == "indexOf":
            # x.indexOf(y) >= 0, > -1 and < 0
            given = t.arguments(t.inner(left))
            present = truth is (word in (">", ">="))
            if given and self._relates(given[0]) and not self._mentions(called[0]):
                return self._membership(given[0], called[0], present)
            return self._denied(given[0] if given else None, present)
        return self._subset(left, right) if word == "<=" and truth else Strength.NONE

    def _subset(self, left: Node, right: Node) -> Strength:
        """``set(x) <= ALLOWED`` and ``not set(x) - ALLOWED``."""
        if self._mentions(right) or not self._relates(left) or "set" not in t.text(left):
            return Strength.NONE
        return min(self._elements(left), self._collection(right))

    # -- calls ---------------------------------------------------------------

    def completed(self, call: Node, role: _Role) -> Strength:
        """What is proven once a call has not raised an exception."""
        if not self._relates(call):
            return Strength.NONE
        given = t.arguments(call)
        if role is _Role.LOCATES:
            return self._confined(call) if self._is_path else Strength.WEAK
        if role is _Role.CONVERTS:
            return max(self._partial(given[0]), Strength.WEAK)
        inside = self._look_inside(call, truth=None)
        found = Strength.NONE if inside is None else inside
        if role is _Role.ASSERTS:
            sure = t.call_name(call).startswith("assert") and inside is None
            limit = Strength.STRONG if sure else Strength.WEAK
            found = max(found, min(self.holds(given[0], truth=True), limit))
        return max(found, Strength.WEAK) if role is _Role.CHECKS else found

    def _call(self, node: Node, truth: bool) -> Strength:
        name = t.call_name(node)
        given = t.arguments(node)
        last = name.rsplit(".", 1)[-1]
        if (inside := self._look_inside(node, truth)) is not None:
            return max(inside, Strength.WEAK)
        if name in ("bool", "Boolean") and given:
            return self.holds(given[0], truth=truth)
        if name in _PRESENCE:
            types = re.findall(r"\w+(?!\w*\.)", t.text(given[1])) if len(given) > 1 else []
            numeric = name == "isinstance" and bool(types) and _NUMBERS.issuperset(types)
            return Strength.STRONG if numeric and truth else Strength.NONE
        if name in ("isNaN", "Number.isNaN"):
            return Strength.NONE if truth or not given else self._partial(given[0])
        if last in _COMPARING and len(given) == 2:
            return self._equality(given[0], given[1], truth)
        if last == "url_has_allowed_host_and_scheme":
            return Strength.STRONG if truth and self._family == "url" else Strength.WEAK
        if last in ("relative_to", "is_relative_to"):
            return self._confined(node) if truth and self._is_path else Strength.WEAK
        if last in ("all", "every", "any", "some", "find"):
            return self._quantified(last, node, given, truth)
        called = t.method(node)
        if called is None or _sounds_like_a_check(name):
            return Strength.WEAK
        receiver, action = called
        if action in _FORM_TESTS:
            value = given[0] if given and self._relates(given[0]) else receiver
            return self._partial(value) if truth else Strength.NONE
        if action in _MATCHING:
            return self._pattern(receiver, action, given, truth)
        if action == "isIn" and len(given) == 2:
            return self._membership(given[0], given[1], truth)
        on_value = self._relates(receiver) and not (given and self._mentions(given[0]))
        if action in ("startswith", "startsWith") and on_value and given:
            return self._prefix(receiver, given[0], truth)
        if action in ("endswith", "endsWith") and on_value and given:
            domain = (t.literal(given[0]) or "").startswith(".")
            host = self._family == "url" and domain and self._is_host(receiver)
            return Strength.STRONG if host and truth else Strength.WEAK
        if action in ("isAbsolute", "isabs", "is_absolute"):
            relative = self._family == "absolute" and not truth
            return Strength.STRONG if relative else Strength.NONE
        if action in ("exists", "is_file", "existsSync"):
            return Strength.NONE
        if action == "issubset" and on_value and given:
            subset = min(self._elements(receiver), self._collection(given[0]))
            return subset if truth else Strength.NONE
        if name in ("Object.hasOwn", "Object.prototype.hasOwnProperty.call") and len(given) == 2:
            return self._membership(given[1], given[0], truth)
        if action in ("includes", "has", "hasOwnProperty", "__contains__"):
            if on_value:
                return self._denied(given[0] if given else None, truth)
            return self._membership(given[-1], receiver, truth) if given else Strength.NONE
        if action == "get" and given and not on_value and truth:
            return self._table(receiver)
        return Strength.WEAK

    def _look_inside(self, call: Node, truth: bool | None) -> Strength | None:
        """What a function of the same file proves: ``def ok(x): return x in ALLOWED``."""
        function = self._scope.called(call)
        if function is None:
            return None
        listed = [p for p in parameters(function) if p.name not in ("self", "cls")]
        if len({p.node.id for p in listed}) != len(listed):
            return None  # an object that is taken apart
        for index, argument in enumerate(t.arguments(call)):
            name, value = listed[index].name if index < len(listed) else "", argument
            if argument.type == "keyword_argument":
                name = t.text(t.field(argument, "name"))
                value = t.field(argument, "value") or argument
            path = t.path_of(self._peeled(value))
            if path is None or not name or not self._covers(path):
                continue
            used = {(name, *p[len(path) :]) for p in self.subject.paths if p[: len(path)] == path}
            return self._guards.outcome(function, Subject(frozenset(used), 0), truth, self._family)
        return None

    def _prefix(self, value: Node, prefix: Node, truth: bool) -> Strength:
        fixed = self._constant(prefix)
        if self._is_path:
            return self._path_prefix(value, prefix, fixed, truth)
        if self._family != "url" or not truth:
            return Strength.WEAK
        if fixed is None:
            # `BASE + "/"`; without the slash, `https://a.example` begins `https://a.example.org`.
            return Strength.STRONG if t.text(prefix)[-2:-1] == "/" else Strength.WEAK
        if _SCHEME_ONLY.match(fixed):
            return Strength.NONE
        return Strength.STRONG if _FIXED_ORIGIN.match(fixed) else Strength.WEAK

    def _path_prefix(self, value: Node, prefix: Node, fixed: str | None, truth: bool) -> Strength:
        if truth:
            if fixed is not None and not fixed.strip("/"):
                return Strength.NONE
            chosen = self._origin(prefix) is Strength.NONE
            return Strength.NONE if chosen else self._confined(value)
        if fixed is None:
            return Strength.WEAK
        if fixed.startswith(".."):
            derived = self._derivation(value)
            origin = derived.value if derived is not None and derived.value is not None else value
            # What `relative(ROOT, x)` gives begins with `..` for everything outside.
            relative = _RELATIVE.search("".join(t.text(origin).split())) is not None
            settled = self._family == "climbing" and self._is_settled(value)
            return Strength.STRONG if relative or settled else Strength.WEAK
        rooted = self._family == "absolute" and fixed == "/"
        return Strength.STRONG if rooted else Strength.WEAK

    def _confined(self, node: Node) -> Strength:
        """A comparison with a directory. It only compares names, so ``/srv/../etc`` is in
        ``/srv`` unless something resolved the path before."""
        called = t.method(t.inner(node))
        compared = called[0] if called and called[1].endswith("relative_to") else node
        settled = self._family == "absolute" or self._is_settled(compared)
        return Strength.STRONG if settled else Strength.WEAK

    def _is_settled(self, node: Node, depth: int = 0) -> bool:
        """Whether ``..`` was resolved in every part of an expression that has the value."""
        node = t.inner(node)
        if depth > 12:
            return False
        if node.type in t.CALLS:
            name = t.call_name(node)
            if name.rsplit(".", 1)[-1] in _RESOLVING or self._guards.joins(node):
                return True
        if (owned := t.member(node)) and self._is_settled(owned[0], depth + 1):
            return True  # p.resolve().parents
        if (path := t.path_of(node)) is not None:
            names = (".".join(path[:n]) for n in range(len(path), 0, -1))
            found = next((d for name in names if (d := self._scope.before(name, node))), None)
            if found is None or found.value is None:
                return False
            if found.value.id not in self._settled:
                self._settled[found.value.id] = False  # recursion
                self._settled[found.value.id] = self._is_settled(found.value, depth + 1)
            return self._settled[found.value.id]
        parts = [part for part in t.named(node) if self._relates(part)]
        return bool(parts) and all(self._is_settled(part, depth + 1) for part in parts)

    # -- what a value is compared with ---------------------------------------

    def _constant(self, node: Node) -> str | None:
        """The text of a string, also behind a name."""
        node = t.inner(node)
        for _ in range(3):
            if (fixed := t.literal(node)) is not None:
                return fixed
            found = self._scope.before(t.text(node), node) if node.type == "identifier" else None
            if found is None or found.value is None or found.node.type in (*t.LOOPS, *t.AUGMENTED):
                return None
            node = t.inner(found.value)
        return None

    def _collection(self, node: Node, depth: int = 0) -> Strength:
        """Whether every element is the author's; those of a string are its characters."""
        node = t.inner(node)
        if depth < 12 and t.operator(node) == "+":
            return min(self._collection(side, depth + 1) for side in t.operands(node))
        if (characters := self._constant(node)) is not None:
            harmless = is_harmless(characters, self._family)
            return Strength.STRONG if harmless else Strength.WEAK
        return self._origin(node)

    def _table(self, node: Node) -> Strength:
        """A lookup proves the key only if the author wrote the table; a cache has any key."""
        path = t.path_of(node)
        if path is None or _CONSTANT_NAME.match(path[-1]):
            return self._origin(node)
        known = self._scope.before(".".join(path), node) is not None
        return self._origin(node) if known else Strength.WEAK

    def _origin(self, node: Node, depth: int = 0) -> Strength:
        """Who chose a value or the elements of a collection: strong for the author, none
        for the request, weak if it does not show."""
        node = t.inner(node)
        kind = node.type
        if _REQUESTED.search("".join(t.text(node).split())):
            return Strength.NONE
        if depth > 8:
            return Strength.WEAK

        def every(nodes: Iterable[Node | None]) -> Strength:
            found = [self._origin(n, depth + 1) for n in nodes if n is not None]
            return min(found, default=Strength.WEAK)

        if kind in ("integer", "float", "number", "true", "false", "none", "null", "regex"):
            return Strength.STRONG
        if kind in t.STRINGS:
            return Strength.STRONG if t.literal(node) is not None else Strength.WEAK
        if kind in ("list", "tuple", "set", "array", "expression_list"):
            return every(t.named(node))
        if kind in ("dictionary", "object"):
            return every(t.field(n, "key") or n for n in t.named(node))
        if kind in ("property_identifier", "computed_property_name"):
            return Strength.STRONG if kind == "property_identifier" else every(t.named(node))
        if "splat" in kind or "spread" in kind:
            return every(t.named(node))
        if kind == "conditional_expression":
            return every(t.named(node)[::2])
        if kind == "ternary_expression":
            return every([t.field(node, "consequence"), t.field(node, "alternative")])
        if kind in ("binary_operator", "binary_expression", "boolean_operator"):
            return every(t.operands(node))
        if kind.endswith("comprehension") or kind == "generator_expression":
            clauses = (c for c in t.named(node) if c.type == "for_in_clause")
            return every(t.field(c, "right") for c in clauses)
        if (indexed := t.subscript(node)) is not None:
            return every([indexed[0]])
        if kind in t.CALLS:
            return self._made_by(node, every)
        return self._named_origin(node, depth)

    def _made_by(self, call: Node, every: Callable[[Iterable[Node | None]], Strength]) -> Strength:
        name, given = t.call_name(call), t.arguments(call)
        called = t.method(call)
        if name in _COLLECTING:
            return every(n for n in given if n.type not in t.FUNCTIONS)
        if called is not None and called[1] in _VIEWS:
            return every([called[0]])
        listed = self._is_path and name.rsplit(".", 1)[-1] in _LISTING
        return Strength.STRONG if listed else Strength.WEAK

    def _named_origin(self, node: Node, depth: int) -> Strength:
        path = t.path_of(node)
        if path is None:
            return Strength.WEAK
        name = path[-1]
        if _CONSTANT_NAME.match(name):
            definitions = self._scope.definitions(name, node) if len(path) == 1 else []
        elif path[0] in ("self", "this", "cls") and len(path) == 2:
            definitions = self._scope.attribute(name)
            if not definitions:
                return Strength.WEAK
        elif len(path) > 1:
            root = next(n for n in t.walk(node) if n.type in t.NAMES)
            return Strength.WEAK if name in _ANY_TEXT else self._origin(root, depth + 1)
        elif self._scope.parameter(name, node) is not None:
            return Strength.WEAK
        else:
            definitions = self._scope.definitions(name, node)
        # Nothing here defines an imported name: the author did, in another file.
        found = [self._defined(d, depth) for d in definitions if d.value is not None]
        return min(found, default=Strength.STRONG)

    def _defined(self, definition: Definition, depth: int) -> Strength:
        value = definition.value
        if value is None or "".join(t.text(value).split()) in _EMPTY:
            return Strength.WEAK  # filled by something else
        known = self._guards.origins
        if value.id not in known:
            known[value.id] = Strength.STRONG  # recursion: decided by the other definitions
            found = self._origin(value, depth + 1)
            if definition.function is None and found is Strength.WEAK:
                found = Strength.STRONG  # computed when the program starts
            known[value.id] = found
        return known[value.id]

    # -- regular expressions -------------------------------------------------

    def _pattern(self, receiver: Node, action: str, given: list[Node], truth: bool) -> Strength:
        """``re.fullmatch(RE, x)``, ``RE.match(x)``, ``/re/.test(x)`` and ``x.match(/re/)``."""
        flags: list[Node] = []
        on_value = False
        if t.text(receiver) == "re" and len(given) > 1:
            expression, value, flags = given[0], given[1], given[2:]
        elif given and self._relates(given[0]):
            expression, value = receiver, given[0]
        elif given:
            expression, value, on_value = given[0], receiver, True
        else:
            return Strength.WEAK
        found = self.regex(expression, flags)
        if found is None:
            return Strength.WEAK
        source, lines = found
        if truth:
            if action == "search" and on_value:
                return Strength.WEAK  # the position in JavaScript, 0 for a match at the start
            # In Python, `match` only looks at the beginning.
            begins = action == "match" and not on_value and not source.startswith("^")
            harmless = leaves_harmless(
                f"^{source}" if begins else source,
                self._family,
                whole=action == "fullmatch",
                lines=lines,
            )
            strength = Strength.STRONG if harmless else Strength.WEAK
        else:
            strength = _rejecting(source, self._family)
            parts = re.sub(r"\\([./])", r"\1", source).split("|")
            if self._is_path and any(self._lacks(p) for p in parts):
                strength = Strength.STRONG
        return min(strength, max(self._partial(value), Strength.WEAK))

    def regex(self, node: Node, flags: Sequence[Node] = ()) -> tuple[str, bool] | None:
        """The text of a regular expression, and whether its flags may change the meaning of
        the anchors."""
        node = t.inner(node)
        changed = any(not _PLAIN_FLAGS.match(t.text(f)) for f in flags)
        for _ in range(3):
            if node.type == "regex":
                return t.text(t.field(node, "pattern")), "m" in t.text(t.field(node, "flags"))
            if (fixed := t.literal(node)) is not None:
                if re.match(r"(?i)^[bu]*r", t.text(node)) is None:
                    fixed = fixed.replace("\\\\", "\\")
                return fixed, changed
            if node.type in t.CALLS and t.arguments(node):  # re.compile("..."), new RegExp("...")
                if t.call_name(node) not in ("re.compile", "compile", "RegExp"):
                    return None
                node, *more = t.arguments(node)
                node = t.inner(node)
                changed |= any(not _PLAIN_FLAGS.match(t.text(f)) for f in more)
                continue
            found = self._scope.before(t.text(node), node) if node.type == "identifier" else None
            if found is None or found.value is None:
                return None
            node = t.inner(found.value)
        return None

    def _quantified(self, name: str, node: Node, given: list[Node], truth: bool) -> Strength:
        """``all(c in ALLOWED for c in x)`` and ``x.every((c) => ALLOWED.has(c))``."""
        function = t.inner(given[0]) if given else None
        body = t.field(function, "body")
        if function is None or body is None:
            return Strength.WEAK if given else Strength.NONE
        called = t.method(node) if function.type in t.FUNCTIONS else None
        clause = next((c for c in t.named(function) if c.type == "for_in_clause"), None)
        elements = called[0] if called is not None else t.field(clause, "right")
        if elements is None or any(c.type == "if_clause" for c in t.named(function)):
            return Strength.WEAK
        if not self._relates(elements):
            some = name not in ("all", "every") and truth
            return self._one_of(function, body, elements) if some else Strength.NONE
        if (name in ("all", "every")) is not truth:
            return Strength.NONE
        if called is None:
            return self.holds(body, truth=truth)
        listed = parameters(function)
        if not listed:
            return Strength.WEAK
        element = Subject(frozenset({(listed[0].name,)}), 0)
        proven = self._guards.outcome(function, element, truth, self._family)
        return min(proven, self._elements(elements))

    def _one_of(self, function: Node, body: Node, elements: Node) -> Strength:
        """``any(x == a for a in ALLOWED)`` and ``ALLOWED.some((a) => a === x)``."""
        listed = parameters(function) if function.type in t.FUNCTIONS else []
        body = t.inner(body)
        if listed and t.operator(body) in ("==", "==="):
            for item, value in (t.operands(body), t.operands(body)[::-1]):
                if t.text(item) == listed[0].name:
                    return min(self._partial(value), self._origin(elements))
        return self.holds(body, truth=True)
