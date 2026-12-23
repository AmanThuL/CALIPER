"""Which expressions are plain data, and when two spellings of data are the same value."""

from __future__ import annotations

import operator
import re

from caliper.integrity.expr import Expr, number

_NUMBER_TYPES = frozenset(
    {"Decimal", "Fraction", "float", "int", "Number", "BigInt", "Big", "BigNumber", "parseFloat",
     "parseInt", "D"}
)  # fmt: skip
_PLAIN_TYPES = frozenset(
    {"str", "String", "bytes", "bytearray", "tuple", "list", "set", "frozenset", "Array", "Date",
     "date", "datetime", "time", "timedelta", "Set", "UUID", "Path"}
)  # fmt: skip
_CONSTRUCTOR = re.compile(r"^[A-Z](?=[A-Z0-9]*[a-z])[A-Za-z0-9]*$")
_FROZEN = frozenset({"MappingProxyType", "freeze", "frozendict", "OrderedDict"})
_MAPPINGS = frozenset({"dict", "Map", "fromEntries"}) | _FROZEN
_NUMERIC = re.compile(r"-?\d[\d_]*(\.\d+)?")


def _type_name(node: Expr) -> str:
    return node.callee().rsplit(".", 1)[-1]


def is_value(node: Expr) -> bool:
    """A literal, or an object built from literals only: ``Decimal("1.5")``, ``Point(1, 2)``."""
    if node.is_literal():
        return True
    if _folded(node) is not None:
        return True
    if node.kind == "call" and len(node.args) > 1:
        name = _type_name(node)
        if name not in _NUMBER_TYPES | _PLAIN_TYPES and not _CONSTRUCTOR.match(name):
            return False
        return all(is_value(a.args[0] if a.kind == "kw" else a) for a in node.args[1:])
    if node.kind in ("list", "tuple", "set", "dict", "pair"):
        return all(is_value(a) for a in node.args)
    return False


_ARITHMETIC = {
    "+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv,
}  # fmt: skip


def _folded(node: Expr) -> float | None:
    """``234 + 0.57``: arithmetic on number literals."""
    if node.kind != "op" or node.value not in _ARITHMETIC or len(node.args) != 2:
        return None
    left, right = (a.number() if a.args == () else _folded(a) for a in node.args)
    if left is None or right is None or (node.value == "/" and right == 0):
        return None
    return round(_ARITHMETIC[node.value](left, right), 12)


def plain(node: Expr) -> Expr:
    """The value without the number type around it, so that ``Decimal("5")`` equals ``5``."""
    folded = _folded(node)
    if folded is not None:
        return number(repr(folded))
    if node.kind == "call" and len(node.args) == 2 and _type_name(node) in _NUMBER_TYPES:
        inner = plain(node.args[1])
        if inner.kind == "str" and _NUMERIC.fullmatch(inner.value.strip()):
            return number(inner.value.strip())
        return inner if inner.number() is not None else node
    if node.kind in ("list", "tuple", "set", "dict", "pair", "call", "kw") and node.args:
        args = tuple(plain(a) for a in node.args)
        kind = "list" if node.kind == "tuple" else node.kind
        return node if args == node.args and kind == node.kind else Expr(kind, node.value, args)
    return node


def same(one: Expr, two: Expr) -> bool:
    left, right = plain(one), plain(two)
    if left.render() == right.render():
        return True
    if left.kind == "span":  # a narrow range around the value: see functions.py
        value, low, high = right.number(), left.args[0].number(), left.args[1].number()
        return None not in (value, low, high) and low <= value <= high  # type: ignore[operator]
    if left.kind == "str" and right.kind == "num":
        return left.value == right.value
    if left.kind == right.kind == "list":
        return len(left.args) == len(right.args) and all(map(same, left.args, right.args))
    return False


def entries(node: Expr) -> tuple[tuple[Expr, Expr], ...] | None:
    """The pairs of a literal mapping: ``{...}``, ``dict([...])``, ``new Map([...])``."""
    if node.kind == "dict":
        return tuple((e.args[0], e.args[1]) for e in node.args if e.kind == "pair")
    if node.kind == "call" and _type_name(node) in _MAPPINGS and len(node.args) == 2:
        inner = node.args[1]
        if inner.kind == "list":
            rows = [r.args for r in inner.args if r.kind in ("list", "tuple") and len(r.args) == 2]
            return tuple((r[0], r[1]) for r in rows) if len(rows) == len(inner.args) else None
        return entries(inner)
    return None


def rows(node: Expr) -> tuple[Expr, ...]:
    """The elements of a literal sequence, or the pairs of a mapping being iterated."""
    if node.kind == "call" and node.callee().endswith((".items", ".entries")):
        holder = node.args[1] if len(node.args) == 2 else node.args[0].args[0]
        return tuple(Expr("tuple", "", pair) for pair in entries(holder) or ())
    if node.kind == "call" and _type_name(node) in _FROZEN | {"tuple", "list"}:
        return rows(node.args[1]) if len(node.args) == 2 else ()
    return node.args if node.kind in ("list", "tuple", "set") else ()
