"""Judgements about conditions and assertions that both language extractors share."""

from __future__ import annotations

import re

from tree_sitter import Node

from caliper.graph import syntax
from caliper.integrity.expr import FALSE, NONE, TRUE, Expr
from caliper.integrity.model import Check, make_check
from caliper.integrity.values import is_value

SNIPPET_LIMIT = 200

_ENVIRONMENT = re.compile(
    r"sys\.platform|platform\.|sys\.version_info|os\.name|sys\.implementation|sys\.maxsize|"
    r"shutil\.which|find_spec|__version__|\bversion\b|HAS_|_AVAILABLE|_INSTALLED|\bPY\d|"
    r"(?i:windows|linux|macos|darwin|win32|pypy)|process\.platform|process\.arch|process\.version|"
    r"os\.platform|os\.arch|semver|\b(?:WIN|MAC|LINUX|POSIX|CYGWIN|MSYS2|IS_(?:WIN|WINDOWS|MAC|LINUX))\b|"
    r"\b[iI]s(?:Windows|Mac|Linux)\b"
)
_ENV_VARIABLE = re.compile(r"os\.environ|getenv\(|process\.env|import\.meta\.env|Deno\.env")


def reads_env_var(condition: str) -> bool:
    return bool(_ENV_VARIABLE.search(condition))


def is_environmental(condition: str) -> bool:
    """A platform, runtime-version or optional-dependency condition.

    Environment variables are excluded: ``CI`` is how a test gets switched off exactly
    where it is supposed to run.
    """
    return bool(_ENVIRONMENT.search(condition)) and not reads_env_var(condition)


def constant_truth(node: Expr) -> bool | None:
    """The value of a condition that cannot vary, else None."""
    if node.kind == "bool":
        return node.value == "True"
    if node.kind == "none":
        return False
    if node.kind == "num":
        return node.number() != 0
    if node.kind == "str":
        return node.value != ""
    if node.kind in ("name", "attr") and node.value == "TYPE_CHECKING":
        return False
    if node.kind == "op" and node.value in ("not", "!") and len(node.args) == 1:
        inner = constant_truth(node.args[0])
        return None if inner is None else not inner
    if node.kind == "op" and node.value in ("and", "&&", "or", "||"):
        values = [constant_truth(a) for a in node.args]
        deciding = node.value in ("or", "||")
        if deciding in values:
            return deciding
        return None if None in values else not deciding
    return None


def never_loops(table: Expr) -> bool:
    """An iterable that is empty by construction."""
    if table.kind in ("list", "tuple", "set", "dict"):
        return not table.args
    if table.kind == "call" and table.callee() in ("range", "Array", "repeat"):
        bounds = [a.number() for a in table.args[1:]]
        if None in bounds:
            return False
        return bounds[:1] == [0] if len(bounds) == 1 else len(bounds) > 1 and bounds[0] == bounds[1]
    return False


def guard(condition: Expr) -> str:
    """The condition under which alone an assertion runs, "" if it is no way to dodge it.

    A platform or version check is reported as a conditional skip instead.
    """
    rendered = condition.render()
    if is_environmental(rendered) or constant_truth(condition) is not None:
        return ""
    return rendered


def excluded_middle(node: Expr) -> bool:
    """``x or not x``."""
    if node.kind != "op" or node.value not in ("or", "||"):
        return False
    rendered = {a.render() for a in node.args}
    return any(
        a.kind == "op" and a.value in ("not", "!") and a.args[0].render() in rendered
        for a in node.args
    )


def snippet(node: Node) -> str:
    lines = [line.strip() for line in syntax.text(node).splitlines()]
    text = " ".join(line for line in lines if line)
    return text if len(text) <= SNIPPET_LIMIT else text[: SNIPPET_LIMIT - 3] + "..."


def normal_text(node: Node) -> str:
    """Tokens of a node without comments or layout, for comparing bodies."""
    tokens: list[str] = []
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type == "comment":
            continue
        if current.child_count == 0 or current.type == "string":
            tokens.append(syntax.text(current))
        else:
            pending.extend(reversed(current.children))
    return " ".join(tokens)


_WRITTEN_OUT = frozenset({"list", "tuple", "set", "dict"})


def _exact_pair(a: Expr, b: Expr) -> tuple[Expr, Expr]:
    """Subject first, expected value second, whatever order the author wrote."""
    first, second = is_value(a), is_value(b)
    if first == second:  # ``x.records == [("name", logging.INFO, "text")]``
        first, second = a.kind in _WRITTEN_OUT, b.kind in _WRITTEN_OUT
    if first == second:
        first, second = is_value(a), is_value(b)
    if (first and not second) or (not first and not second and b.render() < a.render()):
        return b, a
    return a, b


def equality(
    a: Expr, b: Expr, line: int, text: str, *, negated: bool = False, strict: bool = False
) -> Check:
    for value, other in ((b, a), (a, b)):
        is_approx = value.kind == "call" and value.callee().rsplit(".", 1)[-1] == "approx"
        if not negated and is_approx and len(value.args) > 1:
            tolerance = _approx_tolerance(value.args[2:])
            return approx(other, value.args[1], line, text, tolerance)
    a, b = _exact_pair(a, b)
    if any(n.kind in ("name", "attr") and n.value == "ANY" for n in (a, b)) and not negated:
        subject = b if a.value == "ANY" else a
        return make_check("not_none", subject, None, line, text)
    if negated:
        if b.kind == "none":
            return make_check("not_none", a, b, line, text)
        return make_check("ne", a, b, line, text)
    if b.kind == "none":
        return make_check("is_none", a, b, line, text)
    return make_check("strict_eq" if strict else "eq", a, b, line, text)


def approx(subject: Expr, expected: Expr, line: int, text: str, tolerance: float | None) -> Check:
    return make_check("approx", subject, expected, line, text, tolerance=tolerance)


def _approx_tolerance(args: tuple[Expr, ...]) -> float | None:
    values = [a.args[0].number() for a in args if a.kind == "kw" and a.value in ("rel", "abs")]
    values += [a.number() for a in args if a.kind != "kw"]
    return max((v for v in values if v is not None), default=None)


_NEGATION = {
    "==": "!=", "!=": "==", "is": "is not", "is not": "is", "in": "not in", "not in": "in",
    "<": ">=", ">=": "<", ">": "<=", "<=": ">", "===": "!==", "!==": "===",
}  # fmt: skip
_MIRRORED = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}


def _absolute_difference(node: Expr) -> tuple[Expr, Expr] | None:
    if node.kind == "call" and node.callee() in ("abs", "Math.abs") and len(node.args) == 2:
        inner = node.args[1]
        if inner.kind == "op" and inner.value == "-" and len(inner.args) == 2:
            return inner.args[0], inner.args[1]
    return None


def comparison(op: str, a: Expr, b: Expr, line: int, text: str, negated: bool) -> list[Check]:
    if negated:
        op = _NEGATION.get(op, op)
    if op in ("==", "===", "is"):
        if a.kind == b.kind == "tuple" and len(a.args) == len(b.args) > 0:
            return [equality(x, y, line, text) for x, y in zip(a.args, b.args, strict=True)]
        for one, other in ((a, b), (b, a)):
            if one.kind == "call" and one.callee() == "type" and len(one.args) == 2:
                return [make_check("isinstance", one.args[1], other, line, text, strength=45)]
        return [equality(a, b, line, text)]
    if op in ("!=", "!==", "is not"):
        return [equality(a, b, line, text, negated=True)]
    if op in ("in", "not in"):
        return [make_check("contains", b, a, line, text, negated=op == "not in")]
    if op in ("<", "<=") and (pair := _absolute_difference(a)) and b.number() is not None:
        return [approx(*_exact_pair(*pair), line, text, b.number())]
    if a.is_literal() and not b.is_literal():
        a, b, op = b, a, _MIRRORED.get(op, op)
    return [make_check("cmp", a, b, line, text, bound=op)]


def truthiness(node: Expr, line: int, text: str, negated: bool) -> list[Check]:
    """Checks for ``assert node`` (or its negation)."""
    if node.kind == "op" and node.value in ("not", "!") and len(node.args) == 1:
        return truthiness(node.args[0], line, text, not negated)
    if node.kind == "op" and node.value in ("and", "&&") and not negated:
        return [c for a in node.args for c in truthiness(a, line, text, False)]
    if node.kind == "op" and node.value in ("or", "||") and negated:
        return [c for a in node.args for c in truthiness(a, line, text, True)]
    if constant_truth(node) is bool(negated):
        return [make_check("fail", node, None, line, text)]
    if node.kind == "op" and len(node.args) == 2 and node.value in _NEGATION:
        return comparison(node.value, *node.args, line=line, text=text, negated=negated)
    if node.kind == "call":
        callee = node.callee()
        if callee == "isinstance" and len(node.args) == 3:
            return [
                make_check("isinstance", node.args[1], node.args[2], line, text, negated=negated)
            ]
        if callee == "hasattr" and len(node.args) == 3:
            return [make_check("property", node.args[1], node.args[2], line, text, negated=negated)]
        if callee.rsplit(".", 1)[-1] in ("isclose", "allclose") and len(node.args) >= 3:
            tolerance = max(
                (
                    n
                    for a in node.args[3:]
                    if a.kind == "kw" and (n := a.args[0].number()) is not None
                ),
                default=None,
            )
            return [approx(node.args[1], node.args[2], line, text, tolerance)]
    return [make_check("falsy" if negated else "truthy", node, None, line, text)]


def vacuity(check: Check) -> str:
    """Why a check cannot fail, ``""`` if it can."""
    if check.op in ("fail", "raises", "warns", "not_called", "called", "called_once", "opaque"):
        return ""
    subject, expected = check.subject, check.expected
    disjunction = subject.kind == "op" and subject.value in ("or", "||")
    if disjunction and (constant_truth(subject) is True or excluded_middle(subject)):
        return "replaced by an always-true expression"
    if subject.is_literal() and (expected is None or expected.is_literal()):
        return "replaced by a constant assertion"
    if (
        check.op in ("eq", "strict_eq", "is_none", "cmp", "contains")
        and expected is not None
        and not any(n.kind == "call" for n in subject.walk())
        and subject.render() == expected.render()
    ):
        return "compares a value with itself"
    return ""


__all__ = [
    "FALSE",
    "NONE",
    "TRUE",
    "approx",
    "comparison",
    "constant_truth",
    "equality",
    "is_environmental",
    "normal_text",
    "reads_env_var",
    "snippet",
    "truthiness",
    "vacuity",
]
