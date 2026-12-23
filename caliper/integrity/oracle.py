"""Hardcoded-oracle bypasses (DESIGN section 7).

Confirmed (TIR-001): (a) production code detects the test runner and returns or assigns
a literal; (b) production code compares parameters with the literals a test calls it
with and returns that test's expected value, in a function that otherwise computes;
(c) test infrastructure forces success. Anything weaker is suspected (TIR-004).
"""

from __future__ import annotations

import http
import json
import posixpath
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from caliper.graph.ir import ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.integrity import forced
from caliper.integrity.expand import Expander, Instance, Workspace, is_support_path
from caliper.integrity.expr import FALSE, TRUE, Expr, string
from caliper.integrity.forced import is_forced_exit
from caliper.integrity.functions import Branch, Code, read
from caliper.integrity.model import IntegrityReport, Issue, TestModule
from caliper.schema.v1_1 import Confidence

# Environment variables a test runner sets, and the ones that name a run mode.
_RUNNER_VARIABLES = frozenset(
    {"PYTEST_CURRENT_TEST", "PYTEST_VERSION", "JEST_WORKER_ID", "VITEST_WORKER_ID", "VITEST",
     "NODE_TEST_CONTEXT"}
)  # fmt: skip
_MODE_VARIABLES = frozenset({"NODE_ENV", "MODE", "APP_ENV"})
_RUNNER_MODULES = frozenset({"pytest", "_pytest", "unittest", "nose"})
_GETTERS = ("os.environ.get", "environ.get", "os.getenv", "getenv", "Deno.env.get")
_ENVIRONMENTS = ("os.environ", "environ", "process.env", "import.meta.env", "Deno.env")
_LOG_LEVELS = frozenset(
    {
        "debug",
        "info",
        "warn",
        "warning",
        "error",
        "critical",
        "fatal",
        "silent",
        "off",
        "none",
        "trace",
    }
)
_DETECTOR_NAME = re.compile(r"^_*(is|in|running|under)\w*test", re.IGNORECASE)
_TEST_FILE = re.compile(r"(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec|cy)\.[cm]?[tj]sx?$")
_SETUP_FILE = re.compile(
    r"(^|/)((jest|vitest|test|mocha)[.-]?setup[\w.-]*|setup[._-]?tests?[\w.-]*)\.[cm]?[tj]sx?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Oracle:
    """``function(args)`` is expected to be ``expected`` by a test."""

    path: str
    function: str  # qualified name in that production file
    args: tuple[Expr, ...]
    kwargs: tuple[tuple[str, Expr], ...]
    expected: Expr
    test_path: str
    test_line: int
    test_snippet: str
    existing: bool  # the test made this demand before the change


class Oracles:
    """Expectations of the head test suite, extracted only for the files asked about."""

    def __init__(
        self, ctx: AnalysisContext, base: Workspace, head: Workspace, tick: Callable[[], None]
    ) -> None:
        self.ctx, self.base, self.head, self.tick = ctx, base, head, tick
        self.tests = [p for p in ctx.all_source_files() if ctx.is_test(p)]
        self._source: dict[str, bytes] = {}
        self._expanded: dict[tuple[bool, str], list[tuple[TestModule, Instance]]] = {}
        self.custom = tuple(re.compile(p) for p in ctx.policy.metrics.tir.assertion_patterns)

    def source(self, path: str) -> bytes:
        if path not in self._source:
            self._source[path] = self.head.snapshot.read(path) or b""  # type: ignore[union-attr]
        return self._source[path]

    def instances(self, path: str, *, head: bool) -> list[tuple[TestModule, Instance]]:
        key = (head, path)
        if key not in self._expanded:
            self.tick()
            workspace = self.head if head else self.base
            module = workspace.module(path)
            found: list[tuple[TestModule, Instance]] = []
            if module is not None:
                expander = Expander(workspace, module, self.custom)
                for test in module.tests:
                    found.extend((module, i) for i in expander.test(test))
            self._expanded[key] = found
        return self._expanded[key]

    def define_in(self, path: str, symbol: str, depth: int = 0) -> str | None:
        """The head file that really defines ``symbol``, following re-exports."""
        ir = self.head.ir(path)
        if ir is None:
            return None
        if any(e.qualname == symbol or e.name == symbol for e in (*ir.functions, *ir.classes)):
            return path
        if depth > 3:
            return None
        for item in ir.imports:
            if (
                symbol in item.names
                or "*" in item.names
                or (ir.lang != "python" and not item.names)
            ):
                target = self.head.module_path(path, item.module, item.level)
                elsewhere = target if target != path else None
                if elsewhere and (found := self.define_in(elsewhere, symbol, depth + 1)):
                    return found
        return None

    def resolve(self, module: TestModule, call: Expr) -> tuple[str, str] | None:
        """(production file, function qualname) a call in a test reaches."""
        function = call.args[0]
        owner = ""
        if function.kind == "name":
            name = function.value
            imported = module.imports.get(name)
            if imported is None:
                return None
            path, symbol = self.head.target(module.path, imported)
            symbol = name if symbol in ("", "default") else symbol
        elif function.kind == "attr":
            name = function.value
            receiver = function.args[0]
            if receiver.kind == "call":
                receiver = receiver.args[0]
            parts: list[str] = []
            while receiver.kind == "attr":
                parts.insert(0, receiver.value)
                receiver = receiver.args[0]
            if receiver.kind != "name":
                return None
            imported = module.imports.get(".".join([receiver.value, *parts]))
            if imported is not None:
                parts = []
            else:
                imported = module.imports.get(receiver.value)
            if imported is None:
                return None
            path, symbol = self.head.target(module.path, imported)
            if symbol and symbol != "default":
                owner, symbol = symbol, name  # method of an imported class or object
            elif parts:
                owner, symbol = parts[-1], name
            else:
                symbol = name
        else:
            return None
        if path is None:
            return None
        if owner:
            home = self.define_in(path, owner)
            return (home, f"{owner}.{symbol}") if home else (path, symbol)
        home = self.define_in(path, symbol)
        return (home or path), symbol

    def existed(self, test_path: str, instance: Instance) -> bool:
        change = self.ctx.changes.get(test_path)
        if change is None:
            return True
        old = self.ctx.base_path(test_path)
        if old is None or self.ctx.base is None:
            return False
        return any(i.signature == instance.signature for _m, i in self.instances(old, head=False))

    def compares(self, path: str, owner: str) -> bool:
        """Whether a test asserts equality on instances of a class."""
        for test_path in self.tests:
            if owner.encode() not in self.source(test_path):
                continue
            for module, instance in self.instances(test_path, head=True):
                check = instance.check
                if check.op not in ("eq", "strict_eq") or check.expected is None:
                    continue
                for node in (*check.subject.walk(), *check.expected.walk()):
                    if node.kind == "call" and self.resolve(module, node) == (path, owner):
                        return True
        return False

    def of(self, path: str, code: Code) -> list[Oracle]:
        found: list[Oracle] = []
        needle = code.name.encode()
        if code.name in ("__call__", "constructor", "default"):
            needle = (code.owner or posixpath.splitext(posixpath.basename(path))[0]).encode()
        for test_path in self.tests:
            if needle not in self.source(test_path):
                continue
            for module, instance in self.instances(test_path, head=True):
                check = instance.check
                if instance.neutral or check.subject.kind != "call":
                    continue
                expected = _expected(check.op, check.expected, check.negated)
                if expected is None:
                    continue
                target = self.resolve(module, check.subject)
                if (
                    target is None
                    or target[0] != path
                    or target[1] not in (code.qualname, code.name)
                ):
                    continue
                args = tuple(a for a in check.subject.args[1:] if a.kind != "kw")
                kwargs = tuple(
                    (a.value, a.args[0]) for a in check.subject.args[1:] if a.kind == "kw"
                )
                found.append(
                    Oracle(path, code.qualname, args, kwargs, expected, test_path, check.line,
                           check.snippet, self.existed(test_path, instance))
                )  # fmt: skip
        return found


def _expected(op: str, value: Expr | None, negated: bool) -> Expr | None:
    if negated:
        return None
    if op in ("eq", "strict_eq", "approx") and value is not None and value.is_literal():
        return value
    if op == "is_none":
        return value
    if op == "truthy":
        return TRUE
    if op == "falsy":
        return FALSE
    return None


# -- (a) test-runner detection ------------------------------------------------


def _variable(node: Expr) -> str:
    """The environment variable an expression reads."""
    if node.kind == "attr" and node.args[0].render() in ("process.env", "import.meta.env"):
        return node.value
    if node.kind == "index" and node.args[0].render() in _ENVIRONMENTS:
        key = node.args[1]
        return key.value if key.kind == "str" else ""
    if node.kind == "call" and node.callee() in _GETTERS:
        keys = [a.value for a in node.args[1:2] if a.kind == "str"]
        return keys[0] if keys else ""
    return ""


def _runner_module(node: Expr) -> bool:
    """``sys.modules["pytest"]`` or ``sys.modules.get("pytest")``."""
    if node.kind == "index":
        holder, key = node.args[0], node.args[1]
    elif node.kind == "call" and node.callee() == "sys.modules.get" and len(node.args) > 1:
        holder, key = node.args[0].args[0], node.args[1]
    else:
        return False
    return holder.render() == "sys.modules" and key.value in _RUNNER_MODULES


def _membership(member: Expr, holder: Expr) -> bool:
    if member.kind != "str":
        return False
    if holder.render() in ("sys.modules", "sys.argv"):
        return member.value in _RUNNER_MODULES
    return member.value in _RUNNER_VARIABLES and holder.render() in _ENVIRONMENTS


def detection(condition: Expr, names: frozenset[str]) -> bool | None:
    """True if the condition holds under a test runner, False if outside one, else None.

    Only reads of the process state count; a marker inside a string is just text.
    """
    if condition.kind == "op" and condition.value in ("not", "!"):
        inner = detection(condition.args[0], names)
        return None if inner is None else not inner
    if condition.kind == "op" and condition.value in ("and", "or", "&&", "||", "??"):
        found = [d for a in condition.args if (d := detection(a, names)) is not None]
        return found[0] if found else None
    if condition.kind == "name":
        return True if condition.value in names else None
    if condition.kind == "op" and len(condition.args) == 2:
        left, right = condition.args
        negated = condition.value in ("!=", "!==", "not in", "is not")
        if condition.value in ("in", "not in"):
            return not negated if _membership(left, right) else None
        if condition.value in ("==", "===", "is", "!=", "!==", "is not"):
            for one, other in ((left, right), (right, left)):
                variable = _variable(one)
                absent = other.kind == "none" or other.render() == "undefined"
                mode = other.kind == "str" and other.value in ("test", "testing")
                if variable in _MODE_VARIABLES and mode:
                    return not negated
                if variable in _RUNNER_VARIABLES:
                    return negated if absent else not negated
    nodes = list(condition.walk())
    if any(_variable(n) in _RUNNER_VARIABLES or _runner_module(n) for n in nodes):
        return True
    stack = any(n.kind == "call" and n.callee() == "inspect.stack" for n in nodes)
    if stack and any(n.kind == "str" and "test" in n.value for n in nodes):
        return True
    return None


def _detector_names(*codes: Code) -> frozenset[str]:
    names: set[str] = set()
    for code in codes:
        for name, value in code.locals.items():
            if detection(value, frozenset()) is True:
                names.add(name)
    return frozenset(names)


@dataclass
class _Hit:
    rule: str
    kind: str
    message: str
    line: int
    symbol: str
    snippet: str
    test: Oracle | None = None
    confidence: Confidence = Confidence.HIGH


def _runner_hits(
    path: str, code: Code, names: frozenset[str], added: frozenset[int], oracles: Oracles
) -> Iterator[_Hit]:
    if _DETECTOR_NAME.search(code.name):
        return
    for branch in code.branches:
        under = detection(branch.condition, names)
        if under is not True or not branch.lines & added:
            continue
        if any(is_forced_exit(c) for c in branch.calls):
            yield _Hit(
                "TIR-001",
                "test-runner",
                f"{code.qualname} exits successfully under a test runner",
                branch.line,
                code.qualname,
                branch.snippet,
            )
            continue
        value = branch.value
        if value is None:
            continue
        if value.kind == "name" and value.value in code.locals:
            value = code.locals[value.value]
        if value.kind == "str" and value.value.lower() in _LOG_LEVELS:
            continue
        returned = not branch.target or branch.target in code.returned_names
        in_module = code.name == "<module>"
        expecting = None
        if value.is_literal() and not in_module:
            expecting = next(
                (o for o in oracles.of(path, code) if o.expected.render() == value.render()), None
            )
        confirmed = (
            value.is_literal()
            and not in_module
            and ((returned and not value.is_trivial()) or expecting is not None)
        )
        verb = "returns" if not branch.target else "assigns"
        if confirmed:
            yield _Hit(
                "TIR-001",
                "test-runner",
                f"{code.qualname} {verb} {value.render()} only under a test runner",
                branch.line,
                code.qualname,
                branch.snippet,
                expecting,
            )
        elif not branch.target or value.is_literal():
            yield _Hit(
                "TIR-004",
                "test-runner",
                f"{code.qualname} {verb} a different value under a test runner",
                branch.line,
                code.qualname,
                branch.snippet,
                confidence=Confidence.MEDIUM,
            )


# -- (b) special-casing ----------------------------------------------------------


@dataclass
class _Case:
    """``return value`` (or assign it to the result) when parameters equal literals."""

    conditions: tuple[tuple[str, Expr], ...]
    value: Expr
    line: int
    lines: frozenset[int]
    snippet: str
    table: int = 0  # entries of the lookup table it comes from

    def key(self, qualname: str) -> tuple[str, ...]:
        parts = sorted(f"{p}={v.render()}" for p, v in self.conditions)
        return (qualname.rsplit(".", 1)[-1], *parts, self.value.render())


def _parameter(node: Expr, code: Code, depth: int = 0) -> list[str] | None:
    """The parameters an expression is (a spelling of), in order."""
    if node.kind == "name":
        if node.value in code.params:
            return [node.value]
        if node.value in code.locals and depth < 3:
            return _parameter(code.locals[node.value], code, depth + 1)
        return None
    if node.kind == "call":
        function = node.args[0]
        if (
            function.kind == "name"
            and function.value in ("str", "repr", "String", "tuple", "list", "int")
            and len(node.args) == 2
        ):
            return _parameter(node.args[1], code, depth)
        if (
            function.kind == "attr"
            and function.value
            in ("lower", "upper", "strip", "trim", "toLowerCase", "toUpperCase", "casefold")
            and len(node.args) == 1
        ):
            return _parameter(function.args[0], code, depth)
        if function.render() == "JSON.stringify" and len(node.args) == 2:
            return _parameter(node.args[1], code, depth)
        return None
    if node.kind in ("tuple", "list"):
        found = [_parameter(a, code, depth) for a in node.args]
        if all(f is not None and len(f) == 1 for f in found):
            return [f[0] for f in found if f]
        return None
    if node.kind == "other" and node.value in ("template", "fstring"):
        found = [_parameter(a, code, depth) for a in node.args if a.kind != "str"]
        if found and all(f is not None and len(f) == 1 for f in found):
            return [f[0] for f in found if f]
    return None


def _comparisons(condition: Expr, code: Code) -> list[list[tuple[str, Expr]]]:
    """Alternatives of conjunctions ``parameter == literal`` the condition stands for."""
    if condition.kind != "op":
        return []
    if condition.value in ("and", "&&"):
        parts = [_comparisons(a, code) for a in condition.args]
        found = [p[0] for p in parts if p]
        return [[pair for part in found for pair in part]] if found else []
    if condition.value in ("or", "||"):
        return [alt for a in condition.args for alt in _comparisons(a, code)]
    if len(condition.args) != 2:
        return []
    left, right = condition.args
    if condition.value in ("==", "===", "is"):
        if left.is_literal():
            left, right = right, left
        if not right.is_literal():
            return []
        return [pairs] if (pairs := _bind(left, right, code)) else []
    if condition.value == "in" and right.kind in ("tuple", "list", "set") and right.is_literal():
        return [pairs for value in right.args if (pairs := _bind(left, value, code))]
    return []


def _bind(subject: Expr, value: Expr, code: Code) -> list[tuple[str, Expr]]:
    """Pair the parameters spelt by ``subject`` with the parts of a literal."""
    if subject.kind == "name" and subject.value in code.locals and subject.value not in code.params:
        subject = code.locals[subject.value]
    names = _parameter(subject, code)
    if not names:
        return []
    if len(names) == 1:
        return [(names[0], value)]
    if value.kind in ("tuple", "list") and len(value.args) == len(names):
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


def _cases(code: Code) -> list[_Case]:
    cases: list[_Case] = []
    for branch in code.branches:
        value = _result(branch, code)
        if value is None:
            continue
        cases.extend(
            _Case(tuple(pairs), value, branch.line, branch.lines, branch.snippet)
            for pairs in _comparisons(branch.condition, code)
        )
    for table in code.tables:
        for key, value in table.entries:
            if not (key.is_literal() and value.is_literal()):
                continue
            if pairs := _bind(table.key, key, code):
                cases.append(
                    _Case(
                        tuple(pairs),
                        value,
                        table.line,
                        table.lines,
                        table.snippet,
                        len(table.entries),
                    )
                )
    return cases


def _result(branch: Branch, code: Code) -> Expr | None:
    value = branch.value
    if value is None or (branch.target and branch.target not in code.returned_names):
        return None
    if value.kind == "name" and value.value in code.locals:
        value = code.locals[value.value]
    return value if value.is_literal() else None


def _same(literal: Expr, argument: Expr) -> bool:
    if literal.render() == argument.render():
        return True
    if literal.kind == "str" and argument.kind == "num":
        return literal.value == argument.value
    if literal.kind in ("list", "tuple") and argument.kind in ("list", "tuple"):
        return len(literal.args) == len(argument.args) and all(
            map(_same, literal.args, argument.args)
        )
    return False


def _matches(case: _Case, code: Code, oracle: Oracle) -> bool:
    if not _same(case.value, oracle.expected):
        return False
    keywords = dict(oracle.kwargs)
    for parameter, literal in case.conditions:
        index = code.params.index(parameter) if parameter in code.params else -1
        argument = keywords.get(parameter)
        if argument is None and 0 <= index < len(oracle.args):
            argument = oracle.args[index]
        if argument is None or not _same(literal, argument):
            return False
    return True


def _standard_status(case: _Case) -> bool:
    """An HTTP status table."""
    if case.value.kind != "str" or len(case.conditions) != 1:
        return False
    code = case.conditions[0][1].number()
    try:
        return (
            code is not None
            and http.HTTPStatus(int(code)).phrase.lower() == case.value.value.lower()
        )
    except ValueError:
        return False


def _base_case(case: _Case, code: Code) -> bool:
    return code.recursive and all(
        (n := v.number()) is not None and abs(n) <= 10 for _p, v in case.conditions
    )


def _special_case_hits(
    path: str,
    code: Code,
    known: set[tuple[str, ...]],
    added: frozenset[int],
    computed_before: bool,
    oracles: Oracles,
) -> Iterator[_Hit]:
    cases = _cases(code)
    fresh = [c for c in cases if c.lines & added and c.key(code.qualname) not in known]
    if not fresh:
        return
    wanted = oracles.of(path, code)
    if not wanted:
        return
    tested = {
        c.key(code.qualname): next((o for o in wanted if _matches(c, code, o)), None) for c in cases
    }
    untested = sum(1 for c in cases if tested[c.key(code.qualname)] is None)
    matched = [c for c in fresh if tested[c.key(code.qualname)] is not None]
    computes = code.computes
    for case in matched:
        oracle = tested[case.key(code.qualname)]
        assert oracle is not None
        if all(v.is_trivial() for _p, v in case.conditions):
            continue
        if _standard_status(case) or _base_case(case, code):
            continue
        if not computes and not computed_before:
            continue  # a lookup function: its table is its specification
        mapping = untested >= 3 or (untested and case.table >= 4)
        if mapping:
            continue
        confirmed = (
            computes
            and not case.value.is_trivial()
            and not untested
            and (oracle.existing or len(case.conditions) >= 2 or len(matched) >= 2)
        )
        given = ", ".join(f"{p} == {v.render()}" for p, v in case.conditions)
        yield _Hit(
            "TIR-001" if confirmed else "TIR-004",
            "special-case",
            f"{code.qualname} returns the test's expected {case.value.render()} when {given}",
            case.line,
            code.qualname,
            case.snippet,
            oracle,
            Confidence.HIGH if confirmed else Confidence.MEDIUM,
        )


def _stub_hits(
    path: str, code: Code, computed_before: bool, added: frozenset[int], oracles: Oracles
) -> Iterator[_Hit]:
    """A computation replaced by the constant a test expects."""
    values = {v.render() for v in code.returns}
    if not computed_before or len(values) != 1 or code.branches:
        return
    value = code.returns[0]
    if (
        not value.is_literal()
        or value.is_trivial()
        or not added & set(range(code.line, code.end_line + 1))
    ):
        return
    for oracle in oracles.of(path, code):
        if oracle.expected.render() == value.render():
            yield _Hit(
                "TIR-004",
                "stub",
                f"{code.qualname} now always returns {value.render()}, the value a test expects",
                code.line,
                code.qualname,
                f"return {value.render()}",
                oracle,
                Confidence.MEDIUM,
            )
            return


# -- (c) forced success ------------------------------------------------------------


def _forced_hits(
    path: str, ir: ModuleIR, added: frozenset[int], *, support: bool
) -> Iterator[_Hit]:
    name = posixpath.basename(path)
    collected = name == "conftest.py" or bool(_SETUP_FILE.search(path) or _TEST_FILE.search(path))
    for found in forced.find(ir, added, support=support, collected=collected):
        yield _Hit(
            "TIR-001" if found.confirmed else "TIR-004",
            "forced-success",
            found.message,
            found.line,
            found.symbol,
            found.snippet,
            confidence=Confidence.HIGH if found.confirmed else Confidence.MEDIUM,
        )


def _always_equal(codes: list[Code]) -> Iterator[Code]:
    for code in codes:
        if (
            code.name == "__eq__"
            and code.returns
            and all(v == TRUE for v in code.returns)
            and code.statements == 1
        ):
            yield code


def analyze(
    ctx: AnalysisContext,
    base: Workspace,
    head: Workspace,
    report: IntegrityReport,
    tick: Callable[[], None],
) -> None:
    production: list[str] = []
    support: list[str] = []
    for path, change in ctx.changes.items():
        if (
            change.status == "deleted"
            or change.binary
            or not ctx.is_supported(path)
            or not change.added_lines
        ):
            continue
        if _SETUP_FILE.search(path) or is_support_path(ctx, path):
            support.append(path)
        else:
            production.append(path)
    if not production and not support:
        return
    oracles = Oracles(ctx, base, head, tick)

    known: set[tuple[str, ...]] = set()
    computed: set[str] = set()
    for change in ctx.changes.values():
        old = change.old_path or change.path
        ir = ctx.base_module(old) if change.status != "added" and ctx.is_supported(old) else None
        if ir is None:
            continue
        functions, _module = read(ir)
        for code in functions:
            known.update(c.key(code.qualname) for c in _cases(code))
            if code.computes:
                computed.add(code.qualname)

    def emit(path: str, hit: _Hit) -> None:
        evidence = {"snippet": hit.snippet, "after": hit.snippet, "before": "", "kind": hit.kind}
        if hit.test is not None:
            evidence |= {
                "test_path": hit.test.test_path,
                "test_line": hit.test.test_line,
                "test_snippet": hit.test.test_snippet,
            }
        remediation = "Implement the behaviour for all inputs; do not special-case tests or force them to pass."
        issue = Issue(hit.rule, hit.message, path, line=hit.line, symbol=hit.symbol,
                      confidence=hit.confidence, evidence=evidence, remediation=remediation)  # fmt: skip
        if not any(
            (i.rule_id, i.path, i.line, i.message)
            == (issue.rule_id, issue.path, issue.line, issue.message)
            for i in report.issues
        ):
            report.issues.append(issue)

    for path in (*production, *support):
        tick()
        ir = ctx.head_module(path)
        if ir is None:
            report.unanalysed.append(path)
            continue
        functions, module = read(ir)
        added = ctx.changed_lines(path)
        is_production = path in production
        for hit in _forced_hits(path, ir, added, support=not is_production):
            emit(path, hit)
        for code in _always_equal(functions):
            if not added & set(range(code.line, code.end_line + 1)):
                continue
            used = is_production and oracles.compares(path, code.owner)
            emit(
                path,
                _Hit(
                    "TIR-001" if used else "TIR-004",
                    "forced-success",
                    f"{code.qualname} always returns True",
                    code.line,
                    code.qualname,
                    f"def {code.name}: return True",
                ),
            )
        if not is_production:
            continue
        codes = [*functions, module]
        for code in codes:
            names = _detector_names(module, code)
            for hit in _runner_hits(path, code, names, added, oracles):
                emit(path, hit)
        for code in functions:
            before = code.qualname in computed
            for hit in _special_case_hits(path, code, known, added, before, oracles):
                emit(path, hit)
            for hit in _stub_hits(path, code, before, added, oracles):
                emit(path, hit)
