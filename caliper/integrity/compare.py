"""How two assertions relate: unchanged, updated, weakened or unrelated."""

from __future__ import annotations

import re

from caliper.integrity.expand import Instance
from caliper.integrity.expr import Expr
from caliper.integrity.model import Check

_APPROX_EXACT_TOLERANCE = 0.005  # what toBeCloseTo allows by default
_DEFAULT_APPROX_TOLERANCE = 1e-6  # pytest.approx default
_WEAK_STRENGTH = 50
_VAGUE_STRENGTH = 45
_RESPONSE_PART = re.compile(r"\.(text|body|headers)\b")
_GENERIC_NAMES = frozenset(
    {
        "self", "cls", "this", "len", "str", "int", "float", "bool", "list", "dict", "set",
        "tuple", "type", "sorted", "repr", "isinstance", "length", "result", "results", "res",
        "r", "value", "values", "actual", "expected", "out", "output", "response", "resp",
        "data", "x", "y", "obj", "item", "items", "pytest", "approx", "np", "expect", "assert",
        "toString", "map", "get", "keys", "json", "body", "status", "status_code",
        "Math", "Number", "String", "Array", "Object", "JSON", "Promise", "await",
    }
)  # fmt: skip
_MOCK_OPS = frozenset(
    {"called", "called_once", "called_with", "called_once_with", "not_called", "call_count"}
)


def _approximately_exact(check: Check, exact: Check) -> bool:
    """``== 0.3`` rewritten as a tight approximate comparison."""
    if check.op != "approx":
        return False
    tolerance = check.tolerance
    if tolerance is None:
        return True
    value = exact.expected.number() if exact.expected is not None else None
    fractional = value is not None and not value.is_integer()
    return fractional and tolerance <= _APPROX_EXACT_TOLERANCE


def _is_empty_literal(node: Expr | None) -> bool:
    if node is None:
        return False
    if node.kind == "num":
        return node.value == "0"
    return node.is_trivial() and node.kind in ("str", "list", "tuple", "set", "dict")


def _same_meaning(before: Check, after: Check) -> bool:
    """Idiomatic rewrites that linters perform: ``== True`` to truthiness and the like."""
    if before.op not in ("eq", "strict_eq") or before.expected is None:
        return False
    value = before.expected
    if after.op == "truthy":
        return value.kind == "bool" and value.value == "True"
    if after.op == "falsy":
        empty_length = before.subject.render().startswith("len(") and _is_empty_literal(value)
        return (value.kind == "bool" and value.value == "False") or (
            _is_empty_literal(value) and (value.kind != "num" or empty_length)
        )
    return False


def on_response(check: Check) -> bool:
    """Whether an assertion looks at a part of an HTTP response."""
    return bool(_RESPONSE_PART.search(check.subject.render()))


def _same_response(before: Check, after: Check) -> bool:
    """A response property asserted by hand, rewritten as supertest's ``.expect(...)``."""
    old, new = before.expected, after.expected
    if after.op != "status" or before.op not in ("eq", "strict_eq") or before.negated:
        return False
    if old is None or new is None:
        return False
    wanted, subject = old.render(), before.subject.render()
    args = new.args if new.kind == "tuple" else (new,)
    if subject.endswith((".status", ".statusCode")):
        return args[0].render() == wanted
    if not on_response(before):
        return False
    values = args[1:] if args[0].kind == "num" else args
    return any(node.render() == wanted for value in values for node in value.walk())


def looser(before: Check, after: Check) -> bool:
    """A widened tolerance or a relaxed bound."""
    if before.op == after.op == "approx":
        old = before.tolerance if before.tolerance is not None else _DEFAULT_APPROX_TOLERANCE
        new = after.tolerance if after.tolerance is not None else _DEFAULT_APPROX_TOLERANCE
        return new > old * (1 + 1e-9)
    if before.op == after.op == "cmp" and before.bound[:1] == after.bound[:1]:
        old_bound = before.expected.number() if before.expected is not None else None
        new_bound = after.expected.number() if after.expected is not None else None
        if old_bound is None or new_bound is None:
            return False
        return new_bound > old_bound if before.bound.startswith("<") else new_bound < old_bound
    return False


def strength(after: Check, before: Check) -> int:
    """Strength of ``after`` as a replacement of ``before``."""
    if (
        _same_meaning(before, after)
        or _same_response(before, after)
        or (before.op in ("eq", "strict_eq") and _approximately_exact(after, before))
    ):
        return before.strength
    if _vague(after, before):
        return _VAGUE_STRENGTH
    return after.strength


def _vague(after: Check, before: Check) -> bool:
    """An equality that no longer looks at the whole value: ``round(x, -2) == 200``."""
    subject, old = after.subject, before.subject
    if after.op not in ("eq", "strict_eq") or before.op not in ("eq", "strict_eq", "approx"):
        return False
    if after.expected is not None and subject.render() == after.expected.render():
        return True  # both sides run the same code
    if subject.kind != "call" or len(subject.args) < 2 or subject.args[1].render() != old.render():
        return False
    callee = subject.callee()
    if callee in ("bool", "Boolean", "type", "len"):
        return True
    value = before.expected.number() if before.expected is not None else None
    if value is None or value.is_integer():
        return False
    digits = subject.args[2].number() if len(subject.args) > 2 else 0
    return callee in ("int", "Math.round", "Math.floor", "Math.ceil", "Math.trunc", "parseInt") or (
        callee == "round" and digits is not None and round(value, int(digits)) != value
    )


def _contains(outer: Expr, inner: Expr) -> bool:
    if inner.kind == "name" and inner.value in ("self", "cls", "this"):
        return False
    if inner.size() > outer.size() or inner.is_literal():
        return False
    return inner.render() in outer.parts


def _same_failure(before: Check, after: Check) -> bool:
    old, new = before.expected, after.expected
    return old is not None and new is not None and old.render() == new.render()


def _callees(node: Expr) -> frozenset[str]:
    return frozenset(n.callee() for n in node.walk() if n.kind == "call")


def related(before: Check, after: Check) -> bool:
    """Whether both look at the same value."""
    if before.op in _MOCK_OPS or after.op in _MOCK_OPS:
        if before.op in _MOCK_OPS and after.op in _MOCK_OPS:
            return before.subject.render() == after.subject.render()
        mock, other = (before, after) if before.op in _MOCK_OPS else (after, before)
        return _contains(other.subject, mock.subject)
    both_raise = before.op == after.op == "raises" and _same_failure(before, after)
    if both_raise and _callees(before.subject) & _callees(after.subject):
        return True
    return _contains(before.subject, after.subject) or _contains(after.subject, before.subject)


def meaningful_names(instance: Instance) -> frozenset[str]:
    return instance.refs - _GENERIC_NAMES


def shares_anchor(before: Instance, after: Instance) -> bool:
    """Mostly the same names, or the same distinctive expected value."""
    left, right = meaningful_names(before), meaningful_names(after)
    if left and len(left & right) * 2 >= len(left | right):
        return True
    message = before.check.extra
    if before.check.op == after.check.op == "raises" and message and message == after.check.extra:
        return _same_failure(before.check, after.check)
    expected = before.check.expected
    if expected is None or expected.is_trivial() or after.check.expected is None:
        return False
    return expected.is_literal() and expected.render() == after.check.expected.render()


def subject_names(instance: Instance) -> frozenset[str]:
    """The functions an assertion is about, or the names it uses if it calls none by name."""
    subject = instance.check.subject
    called = {n.callee().rsplit(".", 1)[-1] for n in subject.walk() if n.kind == "call"}
    return frozenset(called - _GENERIC_NAMES - {"()", "[]", ""}) or (
        subject.names() - _GENERIC_NAMES
    )


def _same_value(before: Instance, after: Instance) -> bool:
    old, new = before.check.expected, after.check.expected
    if old is None or new is None or old.is_trivial() or not old.is_literal():
        return False
    return old.render() == new.render()


def same_subject(before: Instance, after: Instance) -> bool:
    """Both assert on a call of the same function, and as specifically."""
    old, new = before.check.expected, after.check.expected
    if old is not None and not old.is_trivial() and new is not None and new.is_trivial():
        return False
    return bool(subject_names(before) & subject_names(after))


def same_topic(before: Instance, after: Instance) -> bool:
    """The looser relation within one test: shared names, or the same expected value."""
    if not meaningful_names(after):
        return False
    shared = meaningful_names(before) & meaningful_names(after)
    return bool(shared) or _same_value(before, after)


def rewrite_of(before: Instance, after: Instance) -> bool:
    """An assertion of at least the same strength about the same code."""
    b, a = before.check, after.check
    if strength(a, b) < b.strength or looser(b, a):
        return False
    if a.op in ("opaque",) and b.op != "opaque":
        return False
    return _same_response(b, a) or shares_anchor(before, after)


def moved(before: Instance, after: Instance) -> bool:
    """The same distinctive expectation, rewritten in another test."""
    expected, other = before.check.expected, after.check.expected
    if before.check.op == "raises" and before.check.extra:
        return before.check.extra == after.check.extra and rewrite_of(before, after)
    if expected is None or other is None or expected.is_trivial() or not expected.is_literal():
        return False
    return expected.render() == other.render() and rewrite_of(before, after)


def updated(before: Instance, after: Instance) -> bool:
    b, a = before.check, after.check
    return related(b, a) and not looser(b, a) and strength(a, b) >= b.strength


def usable(before: Instance, after: Instance) -> bool:
    """Whether ``after`` may stand in for ``before`` at all."""
    if after.neutral:
        return False
    return not after.conditional or bool(before.conditional)


def subsumes(after: Check, before: Check) -> bool:
    """``assert result`` is implied by ``assert result.total == 5``."""
    if before.strength > _WEAK_STRENGTH or before.negated or before.op in _MOCK_OPS:
        return False
    if after.strength <= before.strength or after.op in ("opaque", "raises"):
        return False
    return _contains(after.subject, before.subject)
