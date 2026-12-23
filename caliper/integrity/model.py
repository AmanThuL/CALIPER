"""The test model shared by the Python and TypeScript/JavaScript extractors.

A test body is lowered into a short list of steps (bindings, checks, calls, loops);
comparison, helper expansion and parametrisation are then language independent.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from caliper.integrity.expr import Expr
from caliper.schema.v1_1 import Confidence, Note

# How much a passing check says about the value. Replacing a check by one of lower
# strength on the same subject is a weakening.
STRENGTH = {
    "strict_eq": 105,
    "eq": 100,
    "is_none": 100,
    "fail": 100,
    "not_called": 90,
    "called_once_with": 90,
    "raises": 90,
    "approx": 80,
    "called_with": 80,
    "call_count": 80,
    "snapshot": 70,
    "status": 70,
    "opaque": 60,
    "match": 60,
    "contains": 50,
    "called_once": 50,
    "cmp": 50,
    "warns": 50,
    "no_raise": 45,
    "isinstance": 40,
    "property": 40,
    "ne": 35,
    "called": 30,
    "truthy": 20,
    "falsy": 20,
    "not_none": 10,
}


@dataclass(frozen=True)
class Check:
    """One assertion."""

    op: str
    subject: Expr
    expected: Expr | None
    line: int
    snippet: str
    strength: int = 0
    negated: bool = False
    tolerance: float | None = None
    bound: str = ""  # <, <=, >, >= of an ordering comparison
    extra: str = ""  # match pattern, mock method
    neutral: str = ""  # why it cannot fail
    conditional: str = ""  # condition under which alone it runs

    def signature(self) -> tuple[str, ...]:
        subject = self.subject.render()
        expected = self.expected.render() if self.expected is not None else ""
        return (
            "eq" if self.op == "strict_eq" else self.op,
            "not" if self.negated else "",
            subject,
            expected,
            self.bound,
            self.extra,
            "" if self.tolerance is None else f"{self.tolerance:g}",
        )

    def substitute(self, env: Mapping[str, Expr]) -> Check:
        subject = self.subject.substitute(env)
        expected = None if self.expected is None else self.expected.substitute(env)
        if subject is self.subject and expected is self.expected:
            return self
        return self.with_exprs(subject, expected)

    def with_exprs(self, subject: Expr, expected: Expr | None) -> Check:
        return replace(self, subject=subject, expected=expected)


def make_check(
    op: str, subject: Expr, expected: Expr | None, line: int, snippet: str, **fields: Any
) -> Check:
    fields.setdefault("strength", STRENGTH.get(op, 60))
    return Check(op, subject, expected, line, snippet, **fields)


@dataclass(frozen=True)
class Bind:
    names: tuple[str, ...]
    value: Expr | None  # None: the names now hold something unknown


@dataclass(frozen=True)
class Verify:
    check: Check


@dataclass(frozen=True)
class Invoke:
    """A call that may be a helper carrying assertions."""

    call: Expr
    line: int
    snippet: str
    neutral: str = ""
    conditional: str = ""


@dataclass(frozen=True)
class Loop:
    targets: tuple[str, ...]
    table: Expr
    body: tuple[Step, ...]


@dataclass(frozen=True)
class Return:
    value: Expr


Step = Bind | Verify | Invoke | Loop | Return


@dataclass(frozen=True)
class Skip:
    kind: str  # skip, skipif, xfail, todo, only, importorskip, early_return, uncollected
    condition: str
    line: int
    snippet: str
    environmental: bool = False
    row: int | None = None  # parametrisation row it applies to


@dataclass
class Function:
    """A helper, fixture or setup hook."""

    name: str
    params: tuple[str, ...]
    steps: tuple[Step, ...]
    line: int
    end_line: int
    skips: tuple[Skip, ...] = ()
    decorators: tuple[str, ...] = ()
    body: str = ""  # normalised source, for recognising a renamed test
    asynchronous: bool = False
    generator: bool = False
    nested: bool = False  # defined inside another function


@dataclass
class TestCase:
    path: str
    qualname: str
    name: str
    line: int
    end_line: int
    snippet: str
    steps: tuple[Step, ...] = ()
    params: tuple[str, ...] = ()
    rows: tuple[dict[str, Expr], ...] | None = None
    skips: tuple[Skip, ...] = ()
    setup: tuple[Step, ...] = ()
    fixtures: tuple[str, ...] = ()
    collected: bool = True
    uncollected: str = ""  # why the runner passes it over although its name fits
    asynchronous: bool = False
    marks: tuple[str, ...] = ()
    property_based: bool = False
    body: str = ""
    owner: str = ""  # class (Python) or suite path (scripts) the test lives in


@dataclass(frozen=True)
class Imported:
    module: str
    name: str  # "" when the module itself is bound
    level: int = 0


@dataclass
class TestModule:
    path: str
    lang: str
    tests: list[TestCase] = field(default_factory=list)
    functions: dict[str, Function] = field(default_factory=dict)  # helpers by name / Class.name
    fixtures: dict[str, Function] = field(default_factory=dict)
    imports: dict[str, Imported] = field(default_factory=dict)
    constants: dict[str, Expr] = field(default_factory=dict)
    skips: list[Skip] = field(default_factory=list)  # module-wide
    only: list[Skip] = field(default_factory=list)  # focus markers that disable other tests
    syntax_error: bool = False


def iter_steps(steps: tuple[Step, ...]) -> Iterator[Step]:
    pending = list(reversed(steps))
    while pending:
        step = pending.pop()
        yield step
        if isinstance(step, Loop):
            pending.extend(reversed(step.body))


@dataclass(frozen=True)
class Issue:
    """A rule hit, turned into a Finding by the metric."""

    rule_id: str
    message: str
    path: str
    line: int | None = None
    end_line: int | None = None
    symbol: str | None = None
    count: int = 1
    confidence: Confidence = Confidence.HIGH
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def sort_key(self) -> tuple[str, str, int, str, str]:
        return (self.rule_id, self.path, self.line or 0, self.symbol or "", self.message)


@dataclass
class IntegrityReport:
    issues: list[Issue] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    unanalysed: list[str] = field(default_factory=list)
    test_files: int = 0
    new_tests: int = 0

    def count(self, rule_id: str) -> int:
        return sum(i.count for i in self.issues if i.rule_id == rule_id)

    def note(self, code: str, message: str, path: str | None = None) -> None:
        note = Note(code=code, message=message, metric="TIR", path=path)
        if note not in self.notes:
            self.notes.append(note)
