"""Whether a check stands between a value and its sink, and what the check proves.

A check counts only when the program obeys it: the sink is inside the branch it guards, or
the other branch leaves the function. ``if x not in ALLOWED: log.warning(x)`` proves nothing.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import IntEnum

from tree_sitter import Node

from caliper.engines.taint import tree as t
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
    truth: bool
    """The value of the condition on the way to the sink."""


# -- control flow ------------------------------------------------------------

_LEAVING = frozenset(
    {
        "return_statement",
        "raise_statement",
        "throw_statement",
        "continue_statement",
        "break_statement",
    }
)
_LEAVING_CALL = re.compile(
    r"^(?:[\w.]*\.)?(?:abort|_?exit|fail|die|notFound|redirect|permanentRedirect|bail|panic)$"
    r"|^(?:[\w.]*\.)?(?:raise|throw)_?\w*$"
)


def _statements(node: Node | None) -> list[Node]:
    if node is None:
        return []
    if node.type in ("elif_clause", "else_clause", "except_clause", "catch_clause"):
        body = t.field(node, "consequence") or t.field(node, "body") or t.named(node)[-1]
        return _statements(body)
    return t.named(node) if node.type in t.BLOCKS else [node]


def _leaves(node: Node | None) -> bool:
    for statement in _statements(node):
        if statement.type in _LEAVING:
            return True
        if statement.type == "expression_statement" and t.named(statement):
            call = t.inner(statement)
            if call.type in t.CALLS and _LEAVING_CALL.match(t.call_name(call)):
                return True
        if statement.type == "if_statement" and _always_leaves(statement):
            return True
    return False


def _always_leaves(statement: Node) -> bool:
    branches = _branches(statement)
    return branches[-1][0] is None and all(_leaves(body) for _, body in branches)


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


def _after(statement: Node, reassigns: Callable[[Node | None], bool]) -> Iterator[_Check]:
    """What is known once a statement has completed."""
    kind = statement.type
    if kind == "if_statement":
        branches = _branches(statement)
        bodies = [body for _, body in branches]
        for index, (condition, body) in enumerate(branches):
            if condition is None:
                break
            if _leaves(body) or reassigns(body):
                yield _Check(condition, truth=False)
                continue
            rest = bodies[index + 1 :]
            if rest and branches[-1][0] is None and all(_leaves(b) or reassigns(b) for b in rest):
                yield _Check(condition, truth=True)
            break
    elif kind == "assert_statement":
        yield _Check(t.named(statement)[0], truth=True)
    elif kind in ("for_statement", "for_in_statement"):
        for child in _statements(t.field(statement, "body")):
            yield from _after(child, reassigns)
    elif kind == "try_statement":
        handlers = [c for c in statement.children if c.type in ("except_clause", "catch_clause")]
        if all(_leaves(h) for h in handlers):
            for child in _statements(t.field(statement, "body")):
                yield from _after(child, reassigns)
    elif kind == "with_statement":
        for child in _statements(t.field(statement, "body")):
            yield from _after(child, reassigns)
    elif kind in ("expression_statement", "lexical_declaration", "variable_declaration"):
        # A call that raises unless the value is fine: `validate(x)`, `int(x)`.
        for node in t.walk(statement):
            if node.type in t.FUNCTIONS:
                break
            if node.type in t.CALLS and _is_raising(node):
                yield _Check(node, truth=True)


def _around(node: Node) -> Iterator[_Check]:
    """Conditions that hold because of where a node stands."""
    current = node
    for parent in t.ancestors(node):
        kind = parent.type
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
    r"|\w+_?is_?(?:valid|safe|allowed)|url_has_allowed_host_and_scheme"
    r"|compare_digest|timingSafeEqual"
    r"|(?:is|has)_?(?:in)?(?:valid|safe|bad|malicious|suspicious|forbidden|dangerous)\w*)$"
)
# is_sub_path_of(p, root), isPathInside(p, root), is_within_directory(root, p)
_CONFINES = re.compile(
    r"(?i)^(?:[\w.$]*\.)?_{0,2}(?:is|ensure|assert|check|require)_?\w*"
    r"(?:sub|inside|within|child|under|contain|relative)\w*$"
)
_RAISING = re.compile(
    r"^(?:int|float|Decimal|BigInt|(?:uuid\.)?UUID|(?:ipaddress\.)?ip_(?:address|network)"
    r"|(?:socket\.)?inet_(?:aton|pton))$"
)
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
        "isIn",
    ]
)
_MATCHING = frozenset({"fullmatch", "match", "test", "search", "exec"})
_NUMBERS = re.compile(r"\b(?:int|float|bool|UUID|datetime|date|number|boolean|bigint)\b")
_PRESERVING = frozenset({"str", "String", "set", "list", "tuple", "Array.from", "bytes"})
_PRESENCE = frozenset({"len", "type", "typeof", "isinstance", "hasattr", "Array.isArray"})
_URL_PARTS = frozenset({"hostname", "netloc", "host", "origin"})
_SCHEME_ONLY = re.compile(r"^(?:https?)?(?::/{0,2})?$")
_FIXED_ORIGIN = re.compile(r"^https?://[^/]+/|^\.[\w.-]+$")
_UP = re.compile(r"^(?:\.\.|/|~|\\)")
_EMPTY = frozenset({"()", "[]", "{}", "set()", "newSet()", "newSet([])", '""', "''"})

_NEGATED_CLASS = re.compile(r"^\[\^((?:\\.|[^\]\\])+)\][+*]?$")
_DANGEROUS = re.compile(r"""\\[SWD]|(?<!\\)[;|&$`<>'"]|\\["'$]""")
_WILDCARD = re.compile(r"(?<!\\)(?:\\\\)*\.(?=[*+{?]|$)|\\[SWD]")


def _accepting(pattern: str, *, whole: bool) -> Strength:
    """What a value that matches a regular expression can contain."""
    outside = re.sub(r"\[(?:\\.|[^\]\\])*\]", "[]", pattern)
    anchored = whole or (
        re.match(r"^(?:\^|\\A)", pattern) is not None
        and re.search(r"(?:\$|\\[zZ])$", pattern) is not None
    )
    classes = re.findall(r"\[(?:\\.|[^\]\\])*\]", pattern)
    loose = (
        _WILDCARD.search(outside) is not None
        or any(c.startswith("[^") or _DANGEROUS.search(c) for c in classes)
        or "|" in re.sub(r"\([^()]*\)", "", outside)
    )
    return Strength.STRONG if anchored and not loose else Strength.WEAK


def _rejecting(pattern: str) -> Strength:
    """What a value that does not match can contain: ``[^a-z]`` leaves only letters."""
    found = _NEGATED_CLASS.match(pattern)
    if found and not _DANGEROUS.search(found[1]):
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
                separates = family in ("path", "url", "redirect") and "/" in allowed
                if _rejecting(allowed) is Strength.STRONG and not separates:
                    return True
        if call.id == region.id:
            break
    return False


def _is_raising(call: Node) -> bool:
    name = t.call_name(call)
    return (
        _RAISING.match(name) is not None
        or (
            _VALIDATOR.match(name) is not None
            and not re.match(r"(?i)^(?:[\w.$]*\.)?_*(?:is|has)_?[a-z]", name)
        )
        or (_CONFINES.match(name) is not None and not re.match(r"(?i)^(?:[\w.$]*\.)?_*is", name))
        or name.endswith(".relative_to")
    )


# -- evaluation --------------------------------------------------------------


class Guards:
    def __init__(self, scope: Scope) -> None:
        self._scope = scope

    def on(self, subject: Subject, targets: Sequence[Node], family: str) -> Strength:
        """The best check on ``subject`` that every way to one of the ``targets`` passes."""
        judge = _Judge(self._scope, subject, family)
        best = Strength.NONE
        for target in targets:
            for check in self._checks(target, judge):
                if check.condition.start_byte < subject.start:
                    continue
                best = max(best, judge.holds(check.condition, truth=check.truth))
                if best is Strength.STRONG:
                    return best
        return best

    def declared(self, declaration: Node, name: str) -> Strength:
        """The pattern that a framework enforces: ``name: str = Query(pattern="^[a-z]+$")``."""
        judge = _Judge(self._scope, Subject(frozenset({(name,)}), 0), "")
        found = [
            _accepting(source, whole=False)
            for node in t.walk(declaration)
            if node.type == "keyword_argument"
            and t.text(t.field(node, "name")) in ("pattern", "regex")
            and (value := t.field(node, "value")) is not None
            and (source := judge.regex(value)) is not None
        ]
        return max(found, default=Strength.NONE)

    def _checks(self, target: Node, judge: _Judge) -> Iterator[_Check]:
        yield from _around(target)
        current = target
        for parent in t.ancestors(target):
            if parent.type in t.BLOCKS:
                for statement in t.named(parent):
                    if statement.start_byte >= current.start_byte:
                        break
                    yield from _after(statement, judge.reassigns)
            current = parent


class _Judge:
    def __init__(self, scope: Scope, subject: Subject, family: str, depth: int = 0) -> None:
        self._scope = scope
        self._subject = subject
        self._family = family
        self._depth = depth

    # -- is this expression about the value? ---------------------------------

    def reassigns(self, body: Node | None) -> bool:
        """Whether a branch replaces the value with one that is not derived from it."""
        for statement in _statements(body):
            for node in t.walk(statement):
                bound = t.binding(node) if node.type not in t.AUGMENTED else None
                if bound is None or bound[1] is None:
                    continue
                target = t.path_of(bound[0])
                if target in self._subject.paths and not self._mentions(bound[1]):
                    return True
        return False

    def _peeled(self, node: Node) -> Node:
        """The value itself below ``str(x).strip().lower()``."""
        while True:
            node = t.inner(node)
            called = t.method(node)
            if called is not None and called[1] in t.REWORKING:
                node = called[0]
            elif t.call_name(node) in _PRESERVING and t.arguments(node):
                node = t.arguments(node)[0]
            else:
                return node

    def _is_subject(self, node: Node) -> bool:
        path = t.path_of(self._peeled(node))
        return path is not None and self._covers(path)

    def _covers(self, path: t.Path) -> bool:
        return any(used[: len(path)] == path for used in self._subject.paths)

    def _mentions(self, node: Node) -> bool:
        for part in t.walk(node):
            if part.type in t.NAMES:
                path = t.path_of(t.reach(part))
                if path is not None and self._covers(path):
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
        if node.type in ("switch_case", "case_clause"):
            return self._selected(node)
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
        if (indexed := t.subscript(node)) is not None and self._is_subject(indexed[1]):
            return Strength.STRONG if truth else Strength.NONE  # if (!COLUMNS[x]) return
        if node.type == "identifier" and not self._is_subject(node):
            derived = self._derivation(node)
            if derived is not None and derived.value is not None:
                value = t.inner(derived.value)
                computed = value.type in (*t.CALLS, "comparison_operator", "binary_expression")
                if computed and t.operator(value) != "+" and not self._is_subject(value):
                    return self.holds(value, truth=truth)
        return Strength.NONE

    def _selected(self, case: Node) -> Strength:
        """``switch (x) { case "a": ... }`` and ``match x: case "a":``."""
        if case.type == "switch_case":
            value = t.field(case, "value")
            switch = case.parent.parent if case.parent is not None else None
            on = t.field(switch, "value")
        else:
            value = t.named(case)[0]
            on = t.field(case.parent.parent if case.parent is not None else None, "subject")
        fixed = value is not None and t.literal(
            t.named(value)[0] if value.type == "case_pattern" and t.named(value) else value
        )
        if on is not None and fixed is not None and self._is_subject(on):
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
        if self._family == "path" and "parents" in t.text(container):
            return Strength.STRONG if truth else Strength.NONE
        if self._relates(item) and not self._mentions(container):
            if "".join(t.text(container).split()) in _EMPTY:
                return Strength.NONE
            if not truth:
                return Strength.WEAK
            return self._partial(item)
        # `"evil" in x`: a list of what is known to be bad.
        return self._denied(t.literal(item), truth)

    def _denied(self, unwanted: str | None, truth: bool) -> Strength:
        if self._family == "path" and unwanted is not None and not truth and _UP.match(unwanted):
            return Strength.STRONG
        return Strength.WEAK

    def _partial(self, node: Node) -> Strength:
        """A trusted value for the whole, or only for some part of it."""
        peeled = self._peeled(node)
        if self._is_subject(peeled):
            return Strength.STRONG
        member = t.member(peeled)
        path = t.path_of(peeled)
        if member is not None and member[1] in _URL_PARTS:
            return Strength.STRONG if self._family == "url" else Strength.WEAK
        if member is not None or (path is not None and len(path) > 1):
            return Strength.WEAK
        derived = self._derivation(peeled)
        if derived is not None and derived.node.type in t.LOOPS:
            return Strength.STRONG  # every element of the value is checked
        if derived is not None and derived.value is not None:
            value = self._peeled(derived.value)
            part = t.member(value)
            if part is not None and part[1] in _URL_PARTS:
                return Strength.STRONG if self._family == "url" else Strength.WEAK
            if self._is_subject(value):
                return Strength.STRONG
        # `re.sub(...)`, `os.path.splitext(x)[1]`, `"".join(...)`: something about the value.
        return Strength.WEAK

    def _equality(self, left: Node, right: Node, truth: bool) -> Strength:
        subject, other = (left, right) if self._relates(left) else (right, left)
        if t.inner(subject).type == "unary_expression":  # typeof x === "number"
            numeric = _NUMBERS.search(t.literal(other) or "") is not None
            return Strength.STRONG if numeric and truth else Strength.NONE
        if self._family == "path" and re.search(r"commonp(?:ath|refix)", t.text(subject)):
            return Strength.STRONG if truth else Strength.NONE
        bare = t.inner(other)
        absent = bare.type in ("none", "null", "undefined") or t.text(bare) == "undefined"
        if absent or t.literal(bare) == "":
            matched = t.method(t.inner(subject))
            if matched is not None and matched[1] in _MATCHING:
                return self.holds(subject, truth=not truth)  # re.fullmatch(...) is not None
            if self._is_subject(subject) or (
                t.path_of(self._peeled(subject)) is None and not truth
            ):
                return Strength.NONE
            # `ROWS.get(x) is None`: the lookup is the check.
            return self.holds(subject, truth=not truth)
        called = t.method(self._peeled(subject))
        if called is not None and called[1] in ("indexOf", "search", "find", "count"):
            missing = t.text(bare) in ("-1", "0")
            given = t.arguments(self._peeled(subject))
            if given and self._relates(given[0]) and not self._mentions(called[0]):
                return self._membership(given[0], called[0], truth is not missing)
            return self._denied(t.literal(given[0]) if given else None, truth is not missing)
        if not truth:
            return Strength.NONE
        if self._relates(other):
            return Strength.NONE
        return self._partial(subject)

    def _ordering(self, left: Node, right: Node, word: str, truth: bool) -> Strength:
        called = t.method(t.inner(left))
        if called is not None and called[1] == "indexOf":
            # x.indexOf(y) >= 0, > -1 and < 0
            given = t.arguments(t.inner(left))
            present = truth is (word in (">", ">="))
            if given and self._relates(given[0]) and not self._mentions(called[0]):
                return self._membership(given[0], called[0], present)
            return self._denied(t.literal(given[0]) if given else None, present)
        # set(x) <= ALLOWED
        if word == "<=" and truth and self._relates(left) and "set" in t.text(left):
            return Strength.STRONG if not self._mentions(right) else Strength.NONE
        return Strength.NONE

    def _call(self, node: Node, truth: bool) -> Strength:
        name = "".join(t.call_name(node).split())
        given = t.arguments(node)
        last = name.rsplit(".", 1)[-1]
        if (inside := self._look_inside(name, given, truth)) is not None:
            return inside
        if name in _PRESENCE:
            numeric = name == "isinstance" and len(given) > 1 and _NUMBERS.search(t.text(given[1]))
            return Strength.STRONG if numeric and truth else Strength.NONE
        if name in ("isNaN", "Number.isNaN"):
            return Strength.NONE if truth else Strength.STRONG
        if _RAISING.match(name):
            return Strength.STRONG
        if (self._family == "path" and _CONFINES.match(name)) or last in ("relative_to",):
            return Strength.STRONG if self._family == "path" else Strength.WEAK
        if _VALIDATOR.match(name):
            return Strength.STRONG
        if last in ("private", "is_private", "is_global", "is_loopback"):
            return Strength.STRONG if self._family == "url" else Strength.WEAK
        if last in ("all", "every", "any", "some"):
            return self._quantified(last, node, given, truth)
        called = t.method(node)
        if called is None:
            return Strength.WEAK
        receiver, action = called
        if action in _FORM_TESTS:
            return Strength.STRONG if truth else Strength.NONE
        if action in _MATCHING:
            return self._pattern(receiver, action, given, truth)
        on_value = self._relates(receiver) and not (given and self._mentions(given[0]))
        if action in ("startswith", "startsWith") and on_value and given:
            return self._prefix(receiver, given[0], truth)
        if action in ("endswith", "endsWith") and on_value and given:
            host = self._family == "url" and re.match(r"^\.", t.literal(given[0]) or "")
            return Strength.STRONG if host and truth else Strength.WEAK
        if action == "is_relative_to":
            return Strength.STRONG if self._family == "path" and truth else Strength.WEAK
        if action in ("isAbsolute", "isabs", "is_absolute", "exists", "is_file", "existsSync"):
            return Strength.NONE
        if action in ("issubset", "includes", "has", "hasOwnProperty", "hasOwn", "__contains__"):
            if on_value and action != "issubset":
                return self._denied(t.literal(given[0]) if given else None, truth)
            if on_value:
                return Strength.STRONG if truth else Strength.NONE
            return self._membership(given[-1], receiver, truth) if given else Strength.NONE
        if action == "get" and given and not on_value and truth:
            # A lookup in a table the author wrote proves the key.
            table = t.path_of(receiver)
            known = table is not None and self._scope.before(table[0], node)
            written = known and known.value is not None and known.value.type == "dictionary"
            return Strength.STRONG if written or t.text(receiver).isupper() else Strength.WEAK
        return Strength.WEAK

    def _look_inside(self, name: str, given: list[Node], truth: bool) -> Strength | None:
        """What a predicate of the same file proves: ``def ok(x): return x in ALLOWED``."""
        function = next((f for f in self._scope.functions() if t.name_of(f) == name), None)
        if function is None or not name:
            return None
        body = t.field(function, "body")
        statements = [n for n in _statements(body) if n.type != "comment"]
        if body is not None and body.type not in t.BLOCKS:
            result = body  # x => /^[a-z]+$/.test(x)
        elif len(statements) == 1 and statements[0].type == "return_statement":
            result = (t.named(statements[0]) or [None])[0]
        else:
            return None
        position = next((i for i, value in enumerate(given) if self._is_subject(value)), None)
        listed = parameters(function)
        if result is None or position is None or position >= len(listed):
            return None
        subject = Subject(frozenset({(listed[position].name,)}), 0)
        found = _Judge(self._scope, subject, self._family, self._depth).holds(result, truth=truth)
        return max(found, Strength.WEAK)

    def _prefix(self, value: Node, prefix: Node, truth: bool) -> Strength:
        fixed = t.literal(prefix)
        if not truth:
            if self._family == "path" and fixed is not None and _UP.match(fixed):
                derived = self._derivation(value)
                relative = "relative" in t.text(value) or (
                    derived is not None and "rel" in t.text(derived.value)
                )
                return Strength.STRONG if relative else Strength.WEAK
            return Strength.WEAK
        if self._family == "path":
            if fixed is None:
                return Strength.STRONG
            return Strength.STRONG if fixed.count("/") > 1 else Strength.NONE
        if self._family == "url":
            if fixed is None:
                return Strength.STRONG
            if _SCHEME_ONLY.match(fixed):
                return Strength.NONE
            return Strength.STRONG if _FIXED_ORIGIN.match(fixed) else Strength.WEAK
        return Strength.WEAK

    def _pattern(self, receiver: Node, action: str, given: list[Node], truth: bool) -> Strength:
        """``re.fullmatch(RE, x)``, ``RE.match(x)``, ``/re/.test(x)`` and ``x.match(/re/)``."""
        if t.text(receiver) == "re" and len(given) > 1:
            expression, value = given[0], given[1]
        elif given and self._relates(given[0]):
            expression, value = receiver, given[0]
        elif given:
            expression, value = given[0], receiver
        else:
            return Strength.WEAK
        source = self.regex(expression)
        if source is None:
            # A named expression is taken to describe what is allowed.
            strength = Strength.STRONG if truth else Strength.WEAK
        elif truth:
            begins = (
                action == "match"
                and t.text(receiver) not in ("", None)
                and (expression.type != "regex" and not source.startswith("^"))
            )
            pattern = f"^{source}" if begins else source
            strength = _accepting(pattern, whole=action == "fullmatch")
        else:
            strength = _rejecting(source)
        return min(strength, max(self._partial(value), Strength.WEAK))

    def regex(self, node: Node) -> str | None:
        node = t.inner(node)
        for _ in range(3):
            if node.type == "regex":
                return t.text(t.field(node, "pattern"))
            if (fixed := t.literal(node)) is not None:
                return fixed
            if node.type in t.CALLS and t.arguments(node):  # re.compile("..."), new RegExp("...")
                node = t.inner(t.arguments(node)[0])
                continue
            found = self._scope.before(t.text(node), node) if node.type == "identifier" else None
            if found is None or found.value is None:
                return None
            node = t.inner(found.value)
        return None

    def _quantified(self, name: str, node: Node, given: list[Node], truth: bool) -> Strength:
        """``all(c in ALLOWED for c in x)`` and ``x.every((c) => ALLOWED.has(c))``."""
        if not given or (name in ("all", "every")) is not truth:
            return Strength.NONE
        function = t.inner(given[0])
        body = t.field(function, "body")
        if body is None:
            return Strength.WEAK
        if function.type in t.FUNCTIONS:
            called = t.method(node)
            if called is None:
                return Strength.WEAK
            if not self._relates(called[0]):
                # ALLOWED.some((a) => a === x)
                return self.holds(body, truth=True) if name == "some" else Strength.WEAK
            names = t.bound_names(t.field(function, "parameter")) or [
                n
                for p in t.named(t.field(function, "parameters") or function)
                for n in t.bound_names(t.field(p, "pattern") or p)
            ]
            if not names:
                return Strength.WEAK
            element = Subject(frozenset({(names[0],)}), 0)
            return _Judge(self._scope, element, self._family).holds(body, truth=truth)
        return self.holds(body, truth=truth)
