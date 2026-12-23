"""What the tests expect of a production function: ``function(args)`` is ``expected``."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from caliper.ingest.context import AnalysisContext
from caliper.integrity import values
from caliper.integrity.budget import Budget
from caliper.integrity.expand import Expander, Instance, Workspace
from caliper.integrity.expr import FALSE, TRUE, Expr, number
from caliper.integrity.functions import Code
from caliper.integrity.model import TestModule

# Conversions of a result that leave its value recognisable.
_WRAPPERS = frozenset(
    {"round", "float", "str", "int", "Number", "String", "list", "tuple", "Decimal", "dict",
     "sorted", "parseFloat", "bool", "Boolean", "asyncio.run", "Array.from"}
)  # fmt: skip
_METHODS = frozenset({"toFixed", "toString", "valueOf", "toNumber", "quantize"})

# Every stretch between two quotes counts, since an apostrophe in a comment shifts the pairs.
_QUOTE = re.compile(rb"[\"'`\n]")
_NUMBER = re.compile(
    rb"(?<![\w.])(?:0[xXbBoO][\da-fA-F_]+|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][-+]?\d+)?)"
)
_ARITHMETIC = re.compile(rb"\d\s*(?:[-+*/%]|\*\*|//)\s*[\d.]")
_WORD = re.compile(rb"[A-Za-z_][\w.-]*")
# Modules between a test and the values it uses.
_MAX_IMPORT_DEPTH = 3
# Text that looks the same in every spelling: no quotes, escapes or accents.
_PLAIN = re.compile(r"[ !#-&(-\[\]-_a-~]+")
_MAX_PLAIN = 60


@dataclass(frozen=True)
class Oracle:
    path: str
    function: str  # qualified name in that production file
    args: tuple[Expr, ...]
    kwargs: tuple[tuple[str, Expr], ...]
    expected: Expr
    part: str  # the property of the result it is about, "" for the whole
    test_path: str
    test_line: int
    test_snippet: str
    existing: bool  # a test that ran made this demand before the change

    def matches(self, value: Expr) -> bool:
        """Whether a function returning ``value`` satisfies the test."""
        if not self.part:
            return values.same(value, self.expected)
        for node in value.walk():
            if node.kind == "pair" and node.args[0].value == self.part:
                return values.same(node.args[1], self.expected)
            if node.kind == "kw" and node.value == self.part:
                return values.same(node.args[0], self.expected)
        return False


def _normal(text: str) -> str:
    return number(text).value or text if text[:1].isdigit() or text[:1] == "." else text


@dataclass(frozen=True)
class _Text:
    """What a file writes out, read without parsing it."""

    literals: frozenset[str]
    words: frozenset[str]  # names a module could be imported by
    computes: bool  # combines numbers, so that a value need not be written anywhere


def _text(source: bytes) -> _Text:
    pieces = _QUOTE.split(source)
    found = {_normal(p.decode("utf-8", "replace")) for p in pieces if len(p) <= _MAX_PLAIN}
    found.update(_normal(m.group().decode()) for m in _NUMBER.finditer(source))
    words = {w.decode() for w in _WORD.findall(source)}
    words |= {part for w in words if "." in w for part in w.split(".")}
    return _Text(frozenset(found), frozenset(words), bool(_ARITHMETIC.search(source)))


def _module_name(path: str) -> str:
    folder, _, name = path.rpartition("/")
    stem = posixpath.splitext(name)[0]
    return posixpath.basename(folder) if stem in ("index", "__init__") else stem


def _is_plain(text: str) -> bool:
    return len(text) <= _MAX_PLAIN and bool(_PLAIN.fullmatch(text))


def leaves(value: Expr) -> list[list[Expr]]:
    """Every literal of a result on its own: a test may look at one property only."""
    found = [n for n in values.plain(value).walk() if n.kind in ("num", "str", "bool", "none")]
    return [[n] for n in found if not n.is_trivial()] or [[n] for n in found]


def _written(values_: Iterable[Expr]) -> frozenset[str]:
    """The literals a test must contain to be about these values; nothing if that is unclear."""
    found: set[str] = set()
    for value in values_:
        keys = {id(n.args[0]) for n in value.walk() if n.kind == "pair"}
        for node in value.walk():
            if id(node) in keys:
                continue  # scripts write keys without quotes
            if node.kind == "span":
                return frozenset()  # any number inside it will do
            if node.kind == "num" or (node.kind == "str" and _is_plain(node.value)):
                found.add(_normal(node.value))
    return frozenset(found)


def expected_value(instance: Instance) -> Expr | None:
    check = instance.check
    if check.negated or instance.neutral:
        return None
    value = check.expected
    if check.op in ("eq", "strict_eq", "approx") and value is not None and values.is_value(value):
        return value
    return {"is_none": value, "truthy": TRUE, "falsy": FALSE}.get(check.op)


# ``import *``, ``export *`` and ``module.exports = require(...)`` pass on names that they do
# not write, and an escape or a letter outside ASCII may spell a name in another way.
_PASSES_ON = re.compile(rb"\b(?:im|ex)port\b[^\"'`;(]{0,80}\*|\brequire\b|\\[uN]|[^\x00-\x7f]")


class Oracles:
    """Expectations of the tests of both sides, extracted only for the files asked about.

    The base tests count as well: deleting a test must not make a hack harder to prove.
    """

    def __init__(
        self, ctx: AnalysisContext, base: Workspace, head: Workspace, budget: Budget
    ) -> None:
        self.ctx, self.base, self.head, self.budget = ctx, base, head, budget
        self.tests = [p for p in ctx.all_source_files() if ctx.is_test(p)]
        self.replaced = {
            c.old_path or c.path: path
            for path, c in ctx.changes.items()
            if c.status != "added" and ctx.is_supported(c.old_path or c.path)
        }
        self.old_tests = [p for p in sorted(self.replaced) if ctx.is_test(p) and p in base.files]
        self._source: dict[tuple[bool, str], bytes] = {}
        self._expanded: dict[tuple[bool, str], list[tuple[TestModule, Instance, bool]]] = {}
        self._by_test: dict[tuple[str, str], list[Instance]] = {}
        self._signatures: dict[str, frozenset[tuple[str, ...]]] = {}
        self._found: dict[tuple[str, str, tuple[frozenset[str], ...]], list[Oracle]] = {}
        self._texts: dict[tuple[bool, str], _Text] = {}
        self._homes: dict[tuple[bool, str, str], str | None] = {}
        self._modules: dict[str, list[str]] = defaultdict(list)
        for path in sorted({*self.tests, *self.old_tests}):
            self._modules[_module_name(path)].append(path)
        self.custom = tuple(re.compile(p) for p in ctx.policy.metrics.tir.assertion_patterns)

    def source(self, path: str, *, head: bool = True) -> bytes:
        key = (head, path)
        if key not in self._source:
            self._source[key] = (self.head if head else self.base).read(path) or b""
        return self._source[key]

    def instances(self, path: str, *, head: bool) -> list[tuple[TestModule, Instance, bool]]:
        """(module, assertion, whether its test runs)"""
        key = (head, path)
        if key not in self._expanded:
            workspace = self.head if head else self.base
            module = workspace.module(path)
            found: list[tuple[TestModule, Instance, bool]] = []
            if module is not None:
                expander = Expander(workspace, module, self.custom, self.budget)
                for test in module.tests:
                    instances = expander.test(test)
                    runs = test.collected and not any(
                        s.kind in ("skip", "todo", "xfail") and s.row is None for s in test.skips
                    )
                    found.extend((module, i, runs) for i in instances)
                    if not head:
                        self._by_test[path, test.qualname] = list(instances)
            self._expanded[key] = found
        return self._expanded[key]

    def of_test(self, path: str, qualname: str) -> list[Instance]:
        """The assertions of one test of the base."""
        self.instances(path, head=False)
        return self._by_test.get((path, qualname), [])

    def define_in(self, workspace: Workspace, path: str, symbol: str) -> str | None:
        """The file that really defines ``symbol``, following re-exports."""
        key = (workspace.head, path, symbol)
        if key not in self._homes:
            self._homes[key] = self._define_in(workspace, path, symbol, 0)
        return self._homes[key]

    def _define_in(self, workspace: Workspace, path: str, symbol: str, depth: int) -> str | None:
        text = workspace.read(path) or b""
        if symbol.rpartition(".")[2].encode() not in text and not _PASSES_ON.search(text):
            return None
        ir = workspace.glance(path)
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
                target = workspace.module_path(path, item.module, item.level)
                elsewhere = target if target != path else None
                if elsewhere and (
                    found := self._define_in(workspace, elsewhere, symbol, depth + 1)
                ):
                    return found
        return None

    def resolve(
        self, module: TestModule, call: Expr, *, head: bool = True
    ) -> tuple[str, str] | None:
        """(production file at head, function qualname) a call in a test reaches."""
        workspace = self.head if head else self.base
        function = call.args[0]
        owner = ""
        if function.kind == "name":
            name = function.value
            imported = module.imports.get(name)
            if imported is None:
                return None
            path, symbol = workspace.target(module.path, imported)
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
            path, symbol = workspace.target(module.path, imported)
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
        home = self.define_in(workspace, path, owner or symbol) or path
        if not head:
            home = self.replaced.get(home, home)
        return home, f"{owner}.{symbol}" if owner else symbol

    def ran_at_base(self, test_path: str, instance: Instance) -> bool:
        if self.ctx.changes.get(test_path) is None:
            return True
        old = self.ctx.base_path(test_path)
        if old is None or self.ctx.base is None:
            return False
        if old not in self._signatures:
            self._signatures[old] = frozenset(
                i.signature for _m, i, runs in self.instances(old, head=False) if runs
            )
        return instance.signature in self._signatures[old]

    def compares(self, owner: str, makers: set[str]) -> bool:
        """Whether a test asserts equality on instances of a class or results of ``makers``."""
        names = {owner, *(m.rsplit(".", 1)[-1] for m in makers)}
        for test_path in self.tests:
            source = self.source(test_path)
            if not any(n.encode() in source for n in names):
                continue
            for module, instance, _runs in self.instances(test_path, head=True):
                check = instance.check
                if check.op not in ("eq", "strict_eq") or check.expected is None:
                    continue
                for node in (check.subject, check.expected):
                    found = self.resolve(module, node) if node.kind == "call" else None
                    if found is not None and (found[1] == owner or found[1] in makers):
                        return True
        return False

    def _read(self, path: str, *, head: bool) -> _Text:
        key = (head, path)
        if key not in self._texts:
            self._texts[key] = _text(self.source(path, head=head))
        return self._texts[key]

    def _beside(self, path: str) -> list[str]:
        """The fixture files that pytest loads for a test."""
        folders = {""}
        folder = posixpath.dirname(path)
        while folder:
            folders.add(folder)
            folder = posixpath.dirname(folder)
        return [p for p in self._modules.get("conftest", ()) if posixpath.dirname(p) in folders]

    def mentions(self, path: str, groups: tuple[frozenset[str], ...], *, head: bool) -> bool:
        """Whether a test, with the test modules it uses, writes out all literals of a group."""
        reached, new = {path}, [path]
        known: set[str] = set()
        for depth in range(_MAX_IMPORT_DEPTH + 1):
            texts = [self._read(p, head=head) for p in new]
            known.update(*(t.literals for t in texts))
            if any(t.computes for t in texts) or any(g <= known for g in groups):
                return True
            names = self._modules.keys() & frozenset().union(*(t.words for t in texts))
            new = [p for n in sorted(names) for p in self._modules[n] if p not in reached]
            new += [p for p in self._beside(path) if depth == 0 and p not in {*reached, *new}]
            reached.update(new)
        return False

    def of(self, path: str, code: Code, about: Iterable[Iterable[Expr]] = ()) -> list[Oracle]:
        """Expectations about one production function of the head tree.

        ``about``: groups of values; only the test files that write out every value of some
        group are read. Without it, all files that name the function are.
        """
        groups = tuple(sorted({_written(g) for g in about}, key=sorted))
        key = (path, code.qualname, groups)
        if key not in self._found:
            needle = code.name.encode()
            if code.name in ("__call__", "constructor", "default"):
                stem = posixpath.splitext(posixpath.basename(path))[0]
                needle = (code.owner or stem).encode()
            found: dict[tuple[str, ...], Oracle] = {}
            for head, tests in ((True, self.tests), (False, self.old_tests)):
                for test_path in tests:
                    if needle in self.source(test_path, head=head) and (
                        not groups or self.mentions(test_path, groups, head=head)
                    ):
                        for oracle in self._in(test_path, path, code, head=head):
                            rendered = (
                                *(a.render() for a in oracle.args),
                                *(f"{k}={v.render()}" for k, v in oracle.kwargs),
                                oracle.part,
                                oracle.expected.render(),
                            )
                            if rendered not in found or oracle.existing > found[rendered].existing:
                                found[rendered] = oracle
            self._found[key] = list(found.values())
        return self._found[key]

    def _in(self, test_path: str, path: str, code: Code, *, head: bool) -> Iterator[Oracle]:
        for module, instance, runs in self.instances(test_path, head=head):
            expected = expected_value(instance)
            if expected is None:
                continue
            subject, part = call_under_test(instance.check.subject)
            if subject is None or self.resolve(module, subject, head=head) not in (
                (path, code.qualname),
                (path, code.name),
            ):
                continue
            existing = runs if not head else self.ran_at_base(test_path, instance)
            yield Oracle(
                path,
                code.qualname,
                tuple(a for a in subject.args[1:] if a.kind != "kw"),
                tuple((a.value, a.args[0]) for a in subject.args[1:] if a.kind == "kw"),
                expected,
                part,
                test_path,
                instance.check.line,
                instance.check.snippet,
                existing,
            )


def call_under_test(subject: Expr) -> tuple[Expr | None, str]:
    """The call whose result is asserted on, and the property of it that is looked at."""
    part = ""
    for _ in range(4):
        function = subject.args[0] if subject.args else None
        if subject.kind == "attr" and function is not None and not part:
            subject, part = function, subject.value
        elif subject.kind == "index" and subject.args[1].kind == "str" and not part:
            part, subject = subject.args[1].value, subject.args[0]
        elif subject.kind == "call" and len(subject.args) > 1 and subject.callee() in _WRAPPERS:
            subject = subject.args[1]
        elif (
            subject.kind == "call"
            and function is not None
            and function.kind == "attr"
            and function.value in _METHODS
        ):
            subject = function.args[0]
        else:
            break
    return (subject, part) if subject.kind == "call" else (None, "")
