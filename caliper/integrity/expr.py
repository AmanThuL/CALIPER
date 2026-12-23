"""A small language-neutral expression tree.

Python and TypeScript/JavaScript expressions are lowered into the same shape so that
assertions can be compared across reformatting, quote style, unittest/pytest and
framework changes, and so that variables can be substituted with their values.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property

# Substitution stops growing an expression beyond this many nodes.
MAX_SIZE = 250

_LITERAL_KINDS = frozenset({"str", "num", "bool", "none"})
_CONTAINERS = frozenset({"list", "tuple", "set", "dict", "pair"})


@dataclass(frozen=True)
class Expr:
    """``kind``: name, str, num, bool, none, list, tuple, set, dict, pair, attr, index,
    call, kw, op, other, tok."""

    kind: str
    value: str = ""
    args: tuple[Expr, ...] = ()

    def render(self) -> str:
        return self._rendered

    # Trees are immutable and compared thousands of times in large test suites.
    @cached_property
    def _rendered(self) -> str:
        kind, args = self.kind, self.args
        if kind == "str":
            return repr(self.value)
        if kind in ("name", "num", "bool", "none", "tok"):
            return self.value
        if kind == "attr":
            return f"{args[0].render()}.{self.value}"
        if kind == "index":
            return f"{args[0].render()}[{args[1].render()}]"
        if kind == "call":
            return f"{args[0].render()}({_join(args[1:])})"
        if kind == "kw":
            return f"{self.value}={args[0].render()}"
        if kind == "list":
            return f"[{_join(args)}]"
        if kind == "tuple":
            return f"({_join(args)})"
        if kind == "set":
            return f"{{{_join(args)}}}"
        if kind == "dict":
            return f"{{{_join(args)}}}"
        if kind == "pair":
            return f"{args[0].render()}: {args[1].render()}"
        if kind == "op":
            if len(args) == 1:
                gap = " " if self.value.isalpha() else ""
                return f"{self.value}{gap}{_wrap(args[0])}"
            return f" {self.value} ".join(_wrap(a) for a in args)
        return f"{self.value}<{_join(args)}>"

    def walk(self) -> Iterator[Expr]:
        stack: list[Expr] = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.args))

    @cached_property
    def parts(self) -> frozenset[str]:
        """The tree and all its subtrees, rendered."""
        return frozenset(n.render() for n in self.walk())

    def size(self) -> int:
        return self._size

    @cached_property
    def _size(self) -> int:
        return 1 + sum(a._size for a in self.args)

    def names(self) -> frozenset[str]:
        """Identifiers referenced, including attribute names."""
        return self._names

    @cached_property
    def _names(self) -> frozenset[str]:
        found = frozenset().union(*(a._names for a in self.args))
        return found | {self.value} if self.kind in ("name", "attr") else found

    def roots(self) -> frozenset[str]:
        """Plain identifiers, without attribute names."""
        return self._roots

    @cached_property
    def _roots(self) -> frozenset[str]:
        if self.kind == "name":
            return frozenset((self.value,))
        return frozenset().union(*(a._roots for a in self.args))

    def is_literal(self) -> bool:
        if self.kind in _LITERAL_KINDS:
            return True
        if self.kind in _CONTAINERS:
            return all(a.is_literal() for a in self.args)
        if self.kind == "op" and self.value == "-" and len(self.args) == 1:
            return self.args[0].kind == "num"
        return False

    def is_trivial(self) -> bool:
        """0, 1, -1, "", None, booleans and empty containers."""
        if self.kind in ("bool", "none"):
            return True
        if self.kind == "num":
            return self.value in ("0", "1", "-1")
        if self.kind == "str":
            return self.value == ""
        if self.kind in ("list", "tuple", "set", "dict"):
            return not self.args
        return self.kind == "op" and self.value == "-" and self.args[0].value == "1"

    def number(self) -> float | None:
        if self.kind == "num":
            try:
                return float(self.value)
            except ValueError:
                return None
        if self.kind == "op" and self.value == "-" and len(self.args) == 1:
            inner = self.args[0].number()
            return None if inner is None else -inner
        return None

    def substitute(self, env: Mapping[str, Expr]) -> Expr:
        """Replace names bound in ``env``; keys such as ``self.x`` or ``row['a']`` also match."""
        roots = self.roots()
        if not env or not roots:
            return self
        heads = env.heads() if isinstance(env, Env) else Env(env).heads()
        if heads.isdisjoint(roots):
            return self
        budget = [MAX_SIZE]

        def visit(node: Expr, depth: int) -> Expr:
            if heads.isdisjoint(node.roots()):
                return node
            if node.kind in ("name", "attr", "index"):
                found = env.get(node.value if node.kind == "name" else node.render())
                if found is not None:
                    size = found.size()
                    if size <= budget[0]:
                        budget[0] -= size
                        return found
                    return node
            if not node.args or depth > 40:
                return node
            args = tuple(visit(a, depth + 1) for a in node.args)
            return node if args == node.args else Expr(node.kind, node.value, args)

        return visit(self, 0)

    def callee(self) -> str:
        """Dotted name of a call's function, ``""`` when it is not a plain path."""
        return dotted(self.args[0]) if self.kind == "call" else ""


class Env(dict[str, Expr]):
    """Bindings for :meth:`Expr.substitute`, with the plain names they start with at hand."""

    __slots__ = ("_heads",)

    def __init__(self, *args: Mapping[str, Expr]) -> None:
        super().__init__(*args)
        self._heads: frozenset[str] | None = None

    def heads(self) -> frozenset[str]:
        if self._heads is None:
            self._heads = frozenset(key.partition(".")[0].partition("[")[0] for key in self)
        return self._heads

    def bind(self, name: str, value: Expr | None) -> None:
        """Set a name, or forget it when nothing is known about its value."""
        if value is not None:
            self[name] = value
        elif self.pop(name, None) is None:
            return
        self._heads = None


def _join(args: tuple[Expr, ...]) -> str:
    return ", ".join(a.render() for a in args)


def _wrap(node: Expr) -> str:
    return f"({node.render()})" if node.kind == "op" and len(node.args) > 1 else node.render()


def dotted(node: Expr) -> str:
    parts: list[str] = []
    while node.kind in ("attr", "call", "index"):
        if node.kind == "attr":
            parts.append(node.value)
        elif node.kind == "call":
            parts.append("()")
        else:
            parts.append("[]")
        node = node.args[0]
    if node.kind != "name":
        return ".".join(reversed(parts))
    parts.append(node.value)
    return ".".join(reversed(parts))


def name(value: str) -> Expr:
    return Expr("name", value)


def string(value: str) -> Expr:
    return Expr("str", value)


def number(text: str) -> Expr:
    """Canonical numeric literal: ``1_000``, ``0x3e8`` and ``1000.0`` compare equal."""
    cleaned = text.replace("_", "").rstrip("n")
    try:
        value: int | float = int(cleaned, 0)
    except ValueError:
        try:
            value = float(cleaned)
        except ValueError:
            return Expr("num", cleaned)
        if value.is_integer() and abs(value) < 1e15:
            value = int(value)
    if value < 0:
        return Expr("op", "-", (Expr("num", repr(-value)),))
    return Expr("num", repr(value))


TRUE = Expr("bool", "True")
FALSE = Expr("bool", "False")
NONE = Expr("none", "None")
