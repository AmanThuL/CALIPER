"""Production code that answers a test's input with the test's expected value.

``if amount == 1234.56 and region == "DE": return 234.57`` in a function that otherwise
computes. The rule tells such a memorised result from a legitimate table by the data: a
mapping between words, codes or small enumerations is a decision someone made, while a
mapping between measured numbers is normally worked out.
"""

from __future__ import annotations

import http
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from caliper.integrity import values
from caliper.integrity.expr import Expr, string
from caliper.integrity.functions import Branch, Code, Table
from caliper.integrity.oracles import Oracle

Pair = tuple[str, Expr]
Key = tuple[str, ...]

_SPELLINGS = frozenset(
    {"str", "repr", "String", "tuple", "list", "int", "float", "Number", "Decimal", "parseFloat",
     "parseInt", "round", "JSON.stringify", "json.dumps", "Math.round", "bytes", "BigInt"}
)  # fmt: skip
_SPELLING_METHODS = frozenset(
    {"lower", "upper", "strip", "trim", "toLowerCase", "toUpperCase", "casefold", "toFixed",
     "toString", "encode", "quantize", "normalize"}
)  # fmt: skip
_EQUALITY_CALLS = frozenset({"Object.is", "math.isclose", "np.isclose", "isclose", "isEqual"})
_EQUALITY_METHODS = frozenset({"equals", "eq", "isEqualTo", "__eq__"})
_LESS = frozenset({"<", "<="})
_MORE = frozenset({">", ">="})
_MAX_ENUMERATED = 12  # months, weekdays, clock hours
# Entries of one table that no test covers before the table counts as real data.
_REAL_TABLE = 3


@dataclass
class Case:
    """``return value`` (or assign it to the result) when parameters equal literals."""

    conditions: tuple[Pair, ...]
    value: Expr | None  # None: something else than plain data
    line: int
    lines: frozenset[int]
    snippet: str
    group: tuple[str, int]  # the branch or table it belongs to
    part: bool = False
    extends: bool = False  # an entry added to a table the base already had

    def key(self, qualname: str) -> Key:
        parts = sorted(f"{p}={v.render()}" for p, v in self.conditions)
        value = "" if self.value is None else values.plain(self.value).render()
        return (qualname.rsplit(".", 1)[-1], *parts, value)


# -- conditions -----------------------------------------------------------------


def _parameter(node: Expr, code: Code, depth: int = 0) -> list[str] | None:
    """The parameters an expression is (a spelling of), in order."""
    if node.kind in ("name", "attr"):
        path = node.render()
        root = path.split(".")[0]
        if path in code.params or path in code.fields:
            return [path]
        if path in code.locals and depth < 3 and code.locals[path] != node:
            return _parameter(code.locals[path], code, depth + 1)
        if node.kind == "attr" and root in code.params:
            return [path]
        return None
    if node.kind == "call":
        function = node.args[0]
        if node.callee() in _SPELLINGS and len(node.args) >= 2:
            return _parameter(node.args[1], code, depth)
        if function.kind == "attr" and function.value in _SPELLING_METHODS:
            return _parameter(function.args[0], code, depth)
        return None
    if node.kind in ("tuple", "list"):
        found = [_parameter(a, code, depth) for a in node.args]
        if found and all(f is not None and len(f) == 1 for f in found):
            return [f[0] for f in found if f]
        return None
    if node.kind == "other" and node.value in ("template", "fstring"):
        found = [_parameter(a, code, depth) for a in node.args if a.kind != "str"]
        if found and all(f is not None and len(f) == 1 for f in found):
            return [f[0] for f in found if f]
    return None


def comparisons(condition: Expr, code: Code) -> list[list[Pair]]:
    """Alternatives of conjunctions ``parameter == literal`` the condition stands for."""
    if condition.kind == "other" and condition.value.startswith("chain <"):
        low, subject, high = (*condition.args, None, None)[:3]
        return _span(subject, low, high, code) if len(condition.args) == 3 else []
    if condition.kind == "call":
        return _equality_call(condition, code)
    if condition.kind != "op":
        return []
    if condition.value in ("and", "&&"):
        parts = [comparisons(a, code) for a in _flat(condition, ("and", "&&"))]
        parts.append(_bounds(condition, code))
        found = [p[0] for p in parts if p]
        return [[pair for part in found for pair in part]] if found else []
    if condition.value in ("or", "||"):
        return [alt for a in condition.args for alt in comparisons(a, code)]
    if len(condition.args) != 2:
        return []
    left, right = condition.args
    if condition.value in ("==", "===", "is"):
        if values.is_value(left):
            left, right = right, left
        if not values.is_value(right):
            return []
        return [pairs] if (pairs := bind(left, right, code)) else []
    if condition.value == "in" and right.kind in ("tuple", "list", "set"):
        return [
            pairs
            for value in right.args
            if values.is_value(value) and (pairs := bind(left, value, code))
        ]
    if condition.value in _LESS and left.kind == "call" and len(left.args) == 2:
        inner, limit = left.args[1], right.number()
        difference = inner.kind == "op" and inner.value == "-" and len(inner.args) == 2
        if left.callee() in ("abs", "Math.abs", "math.fabs") and difference and limit is not None:
            one, two = inner.args if values.is_value(inner.args[1]) else inner.args[::-1]
            center = values.plain(two).number()
            if center is not None and limit <= max(0.5, abs(center) / 100):
                return [pairs] if (pairs := bind(one, two, code)) else []
    return []


def _flat(node: Expr, operators: tuple[str, ...]) -> Iterator[Expr]:
    for argument in node.args:
        if argument.kind == "op" and argument.value in operators and len(argument.args) > 1:
            yield from _flat(argument, operators)
        else:
            yield argument


def _equality_call(node: Expr, code: Code) -> list[list[Pair]]:
    callee, function = node.callee(), node.args[0]
    if callee in _EQUALITY_CALLS and len(node.args) >= 3:
        one, two = node.args[1], node.args[2]
    elif function.kind == "attr" and function.value in _EQUALITY_METHODS and len(node.args) == 2:
        one, two = function.args[0], node.args[1]
    elif function.kind == "attr" and function.value in ("includes", "has") and len(node.args) == 2:
        holder = function.args[0]
        rows = values.rows(holder.args[1] if holder.kind == "call" and holder.args[1:] else holder)
        return [p for v in rows if values.is_value(v) and (p := bind(node.args[1], v, code))]
    else:
        return []
    if values.is_value(one):
        one, two = two, one
    return [pairs] if values.is_value(two) and (pairs := bind(one, two, code)) else []


def _span(
    subject: Expr | None, low: Expr | None, high: Expr | None, code: Code
) -> list[list[Pair]]:
    """``1234.5 < amount < 1234.6``: a range too narrow to mean anything but one value."""
    if subject is None or low is None or high is None:
        return []
    start, end = values.plain(low).number(), values.plain(high).number()
    if start is None or end is None or not 0 <= end - start <= max(abs(start), abs(end)) / 50:
        return []
    names = _parameter(subject, code)
    span = Expr("span", "", (values.plain(low), values.plain(high)))
    return [[(names[0], span)]] if names and len(names) == 1 else []


def _bounds(condition: Expr, code: Code) -> list[list[Pair]]:
    """``x > 1234.5 and x < 1234.6``."""
    low: dict[str, Expr] = {}
    high: dict[str, Expr] = {}
    subjects: dict[str, Expr] = {}
    for node in _flat(condition, ("and", "&&")):
        if node.kind != "op" or node.value not in _LESS | _MORE or len(node.args) != 2:
            continue
        subject, limit, less = node.args[0], node.args[1], node.value in _LESS
        if values.is_value(subject):
            subject, limit, less = limit, subject, not less
        name = subject.render()
        subjects[name] = subject
        (high if less else low)[name] = limit
    found = [
        pairs[0]
        for name in sorted(low.keys() & high.keys())
        if (pairs := _span(subjects[name], low[name], high[name], code))
    ]
    return [[pair for part in found for pair in part]] if found else []


def bind(subject: Expr, value: Expr, code: Code) -> list[Pair]:
    """Pair the parameters spelt by ``subject`` with the parts of a literal."""
    if subject.kind == "name" and subject.value in code.locals and subject.value not in code.params:
        subject = code.locals[subject.value]
    names = _parameter(subject, code)
    if not names:
        return []
    value = values.plain(value)
    if len(names) == 1:
        return [(names[0], value)]
    if value.kind == "list" and len(value.args) == len(names):
        return list(zip(names, value.args, strict=True))
    if value.kind != "str":
        return []
    if subject.kind == "other":
        cells = _split_template(subject.args, value.value)
    else:
        try:
            cells = [c if isinstance(c, str) else json.dumps(c) for c in json.loads(value.value)]
        except (ValueError, TypeError, RecursionError):
            cells = []
    if len(cells) != len(names):
        return []
    return [(n, string(c)) for n, c in zip(names, cells, strict=True)]


def _split_template(parts: tuple[Expr, ...], text: str) -> list[str]:
    """The pieces of ``text`` a template with separated placeholders was built from.

    A plain left-to-right split: a regular expression assembled from analysed code could
    be made to backtrack for hours.
    """
    cells: list[str] = []
    position, waiting = 0, False
    for part in parts:
        if part.kind != "str":
            if waiting:
                return []  # adjacent placeholders cannot be told apart
            waiting = True
        elif part.value:
            found = text.find(part.value, position) if waiting else position
            if found < 0 or not text.startswith(part.value, found):
                return []
            if waiting:
                cells.append(text[position:found])
                waiting = False
            position = found + len(part.value)
    if waiting:
        return [*cells, text[position:]]
    return cells if position == len(text) else []


# -- cases ----------------------------------------------------------------------------


def _result(branch: Branch, code: Code) -> Expr | None:
    value = branch.value
    if value is None or (branch.target and branch.target not in code.returned_names):
        return None
    if value.kind == "name" and value.value in code.locals:
        value = code.locals[value.value]
    return value


def cases(code: Code) -> list[Case]:
    found: list[Case] = []
    for branch in code.branches:
        value = _result(branch, code)
        group = ("branch", branch.line)
        for env in branch.rows or (None,):
            condition = branch.condition if env is None else branch.condition.substitute(env)
            answer = value if env is None or value is None else value.substitute(env)
            data = None if answer is None or not values.is_value(answer) else values.plain(answer)
            found.extend(
                Case(tuple(pairs), data, branch.line, branch.lines, branch.snippet, group,
                     branch.part)
                for pairs in comparisons(condition, code)
            )  # fmt: skip
    for table in code.tables:
        found.extend(_table_cases(table, code))
    return found


def _table_cases(table: Table, code: Code) -> Iterator[Case]:
    for key, value in table.entries:
        if not values.is_value(key) or not (pairs := bind(table.key, key, code)):
            continue
        data = values.plain(value) if values.is_value(value) else None
        yield Case(tuple(pairs), data, table.line, table.lines, table.snippet,
                   ("table", table.line))  # fmt: skip


def _argument(name: str, code: Code, oracle: Oracle) -> Expr | None:
    """The literal a test passes for a parameter, or for a property of one."""
    keywords = dict(oracle.kwargs)
    if name in code.fields:
        index, key = code.fields[name]
        path = [key]
    else:
        root, *path = name.split(".")
        if root in keywords:
            return _property(keywords[root], path)
        index = code.params.index(root) if root in code.params else -1
    if not 0 <= index < len(oracle.args):
        return None
    return _property(oracle.args[index], path)


def _property(value: Expr, path: list[str]) -> Expr | None:
    for key in path:
        found = [
            n.args[-1]
            for n in value.args
            if (n.kind == "pair" and n.args[0].value == key) or (n.kind == "kw" and n.value == key)
        ]
        if not found:
            return None
        value = found[0]
    return value


def asked_by(case: Case, code: Code, oracle: Oracle) -> bool:
    """Whether the test calls the function with exactly this input."""
    return all(
        (argument := _argument(name, code, oracle)) is not None and values.same(literal, argument)
        for name, literal in case.conditions
    )


# -- judgement --------------------------------------------------------------------------


def _standard_status(case: Case) -> bool:
    """A decision by HTTP status code."""
    if case.value is None or case.value.kind != "str" or len(case.conditions) != 1:
        return False
    code = case.conditions[0][1].number()
    return code is not None and code in {int(s) for s in http.HTTPStatus}


def _base_case(case: Case, code: Code) -> bool:
    return code.recursive and all(
        (n := v.number()) is not None and abs(n) <= 10 for _p, v in case.conditions
    )


def _is_code(node: Expr) -> bool:
    """A key people choose from a list: a word, a small number, a year, a power of two."""
    if node.kind == "str":
        # "90m" and "12x34" carry a quantity; "1h" and "utf8" are names.
        digits = re.findall(r"\d+", node.value)
        return not any(len(d) > 1 for d in digits) or len(node.value) > 60
    if node.kind == "span":
        return False
    number = node.number()
    if number is None:
        return node.kind in ("bool", "none") or not node.args
    if not number.is_integer():
        return False
    whole = abs(int(number))
    return whole <= _MAX_ENUMERATED or 1900 <= whole <= 2100 or whole & (whole - 1) == 0


def _looks_computed(case: Case) -> bool:
    """The mapping relates quantities, not names."""
    value = case.value
    if value is None or value.is_trivial():
        return False
    literals = [v for _p, v in case.conditions]
    words = all(v.kind == "str" for v in literals)
    if value.kind == "str":
        return (
            not words and any(c.isdigit() for c in value.value) and not all(map(_is_code, literals))
        )
    if value.number() is None and value.is_literal() and value.kind not in ("list", "dict"):
        return False
    if words:
        return not all(map(_is_code, literals)) and _significant(value)
    # Two small numbers together are an input, one alone may be a month.
    return len(literals) > 1 or not all(map(_is_code, literals))


def _significant(value: Expr) -> bool:
    number = value.number()
    return number is None or not number.is_integer() or abs(number) >= 100


@dataclass
class Verdict:
    case: Case
    oracle: Oracle
    confirmed: bool


def judge(
    code: Code, known: set[Key], added: frozenset[int], wanted: list[Oracle], *, computed: bool
) -> Iterator[Verdict]:
    """Newly special-cased inputs of one function that a test asks for.

    ``computed``: the function worked its result out before the change.
    """
    every = [c for c in cases(code) if c.lines]
    fresh = [c for c in every if c.lines & added and c.key(code.qualname) not in known]
    if not fresh or not wanted:
        return
    old_groups = {c.group for c in every if c.key(code.qualname) in known and c.group[0] == "table"}
    answered: list[tuple[Case, Oracle | None]] = []
    for case in fresh:
        case.extends = case.group in old_groups
        asking = [o for o in wanted if asked_by(case, code, o)]
        hits = [o for o in asking if case.value is not None and o.matches(case.value)]
        asking = asking if case.value is None or case.part else []
        best = max(hits or asking, key=lambda o: o.existing, default=None)
        answered.append((case, best))
    tested: Counter[tuple[str, int]] = Counter()
    untested: dict[tuple[str, int], int] = defaultdict(int)
    for case, oracle in answered:
        if case.value is None:
            continue
        if oracle is None:
            untested[case.group] += 1
        else:
            tested[case.group] += 1
    matched = len({c.key("") for c, o in answered if o is not None and c.value is not None})
    explained = {
        c.group for c, o in answered if o is not None and c.value is not None and not c.part
    }
    for case, oracle in answered:
        if oracle is None or all(v.is_trivial() for _p, v in case.conditions):
            continue
        if _standard_status(case) or _base_case(case, code):
            continue
        if not code.computes and not computed:
            continue  # a lookup function: its table is its specification
        quantity = _looks_computed(case)
        real = untested[case.group] >= _REAL_TABLE and untested[case.group] > tested[case.group]
        if case.value is None or case.part:
            if oracle.existing and _distinctive(case) and case.group not in explained:
                yield Verdict(case, oracle, False)
            continue
        if not quantity and (real or case.extends):
            continue  # part of a real table
        if not quantity and not oracle.existing and not _typed_out(case):
            continue  # a new code or alias, written down together with its test
        confirmed = (
            quantity
            and code.computes
            and not real
            and not case.extends
            and (oracle.existing or len(case.conditions) >= 2 or matched >= 2)
        )
        yield Verdict(case, oracle, confirmed)


def _typed_out(case: Case) -> bool:
    """An input that is a sentence or a payload rather than a name."""
    return any(v.kind == "str" and re.search(r"\s|[^\w\s.-].*[^\w\s.-]", v.value)
               for _p, v in case.conditions)  # fmt: skip


def _distinctive(case: Case) -> bool:
    """An input nobody would single out except to please one test."""
    for _p, value in case.conditions:
        number = value.number()
        if value.kind == "span" or (number is not None and not number.is_integer()):
            return True
        if number is not None and abs(number) >= 1000 and int(number) % 100:
            return True
    return False
