"""The function under test replaced by a stand-in while its assertions stay in place.

Replacing a collaborator is what mocks are for. It is different when an assertion that
existed before calls ``compute_tax(...)`` and the change makes that name a fake: the
assertion still passes and no longer says anything about the code.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from tree_sitter import Node

from caliper.graph import syntax
from caliper.ingest.context import AnalysisContext
from caliper.integrity import common, forced, support
from caliper.integrity.expand import Workspace
from caliper.integrity.expr import Expr
from caliper.integrity.loss import STRONG
from caliper.integrity.model import Imported, IntegrityReport, Issue, TestCase, TestModule
from caliper.integrity.oracles import Oracles, call_under_test
from caliper.integrity.python_tests import py_expr
from caliper.integrity.script_tests import js_expr
from caliper.schema.v1_1 import Confidence

_PATCHERS = frozenset({"patch", "mock.patch", "mocker.patch", "unittest.mock.patch",
                       "class_mocker.patch", "module_mocker.patch", "session_mocker.patch"})  # fmt: skip
_MODULE_MOCKS = re.compile(
    r"^((jest|vi|vitest)\.(mock|doMock|setMock|unstable_mockModule)|mock\.module)$"
)
_METHOD = re.compile(r"\b(\w++)\s*+[:(]")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*+")
# A number that says something, unlike the 0 or 1 that switches a delay off.
_FIGURE = re.compile(r"(?<![\w.])(?!(?:0|1)(?:\.0*)?(?![\w.]))[\d.]*\d")
_REPLACING = re.compile(
    r"\.(mockReturnValue|mockImplementation|mockResolvedValue|mockRejectedValue)(Once)?$"
)
_FUNCTIONS = frozenset(
    {"function_definition", "arrow_function", "function_expression", "function_declaration",
     "method_definition"}
)  # fmt: skip
_EVERYTHING = "*"
_BUILTINS = "builtins"  # the "file" that defines ``round`` and ``Math.round``
_DATA = frozenset({"num", "dict", "list", "tuple", "set"})

Symbol = tuple[str, str]  # (defining file, qualified name or "*")


@dataclass(frozen=True)
class _Fake:
    path: str
    line: int
    snippet: str
    location: str  # the file whose attribute is replaced
    symbol: Symbol
    scope: str  # the test it is limited to, "" for the whole file or directory
    fixture: str = ""  # the fixture that installs it


class _Reader:
    """Every replacement of a repository symbol that one test or setup file makes."""

    def __init__(self, workspace: Workspace, oracles: Oracles, path: str) -> None:
        self.workspace, self.oracles, self.path = workspace, oracles, path
        self.module = workspace.module(path)
        self.ir = workspace.ir(path)
        self.python = path.endswith((".py", ".pyi"))
        self.expr = py_expr if self.python else js_expr

    def read(self, lines: frozenset[int] | None = None) -> Iterator[_Fake]:
        if self.ir is None or self.module is None:
            return
        root: Node = self.ir.tree.root_node  # type: ignore[attr-defined]
        tests = {t.line: t for t in self.module.tests}
        pending: list[tuple[Node, str, str]] = [(root, "", "")]
        while pending:
            node, scope, fixture = pending.pop()
            extent = range(syntax.start_line(node), syntax.end_line(node) + 1)
            if lines is not None and lines.isdisjoint(extent):
                continue
            if node.type in ("decorated_definition", *_FUNCTIONS) or (
                node.type in ("call_expression", "expression_statement") and not scope
            ):
                scope, fixture = self.entered(node, tests, scope, fixture)
            for location, symbol in self.targets(node):
                yield _Fake(
                    self.path, syntax.start_line(node), common.snippet(node), location, symbol,
                    scope, fixture,
                )  # fmt: skip
            pending.extend((c, scope, fixture) for c in reversed(node.named_children))

    def entered(
        self, node: Node, tests: Mapping[int, TestCase], scope: str, fixture: str
    ) -> tuple[str, str]:
        test = tests.get(syntax.start_line(node))
        if test is not None and not scope:
            return test.qualname, fixture
        if node.type == "decorated_definition" and self.module is not None:
            name = syntax.text(
                (node.child_by_field_name("definition") or node).child_by_field_name("name")
            )
            decorators = [syntax.text(c) for c in node.named_children if c.type == "decorator"]
            if any("fixture" in d for d in decorators) and not any(
                re.search(r"autouse\s*=\s*True", d) for d in decorators
            ):
                return scope, name
        return scope, fixture

    def names(self, callee: str) -> tuple[str, str]:
        return support.spellings(callee, self.module.imports if self.module is not None else {})

    # -- one node ---------------------------------------------------------------

    def targets(self, node: Node) -> Iterator[tuple[str, Symbol]]:
        if node.type in ("call", "call_expression"):
            call = self.expr(node)
            yield from self.python_call(call) if self.python else self.script_call(call, node)
        elif node.type in ("assignment", "augmented_assignment", "assignment_expression"):
            left = self.expr(node.child_by_field_name("left"))
            for target in left.args if left.kind in ("tuple", "list") else (left,):
                yield from self.assigned(target)
        elif (
            node.type in ("function_definition", "class_definition")
            and node.parent is not None
            and node.parent.type in ("module", "decorated_definition")
        ):
            yield from self.rebound(syntax.text(node.child_by_field_name("name")))

    def python_call(self, call: Expr) -> Iterator[tuple[str, Symbol]]:
        callee = call.callee()
        arguments = [a for a in call.args[1:] if a.kind != "kw"]
        method = callee.rpartition(".")[2]
        if method == "update" and call.args[0].kind == "attr":
            table = call.args[0].args[0]
            if table.render() != "sys.modules":
                yield from self.assigned(table, inside=True)
            elif arguments:
                yield from self.modules(arguments[0])
        if not arguments:
            return
        first = arguments[0]
        second = arguments[1] if len(arguments) > 1 else None
        if _PATCHERS & {callee, *self.names(callee)} or (
            method == "setattr" and first.kind == "str"
        ):
            if first.kind == "str":
                yield from self.dotted(first.value)
        elif (method == "setattr" or callee.endswith("patch.object")) and second is not None:
            if second.kind == "str":
                yield from self.attribute(first, second.value)
        elif method == "setitem" and second is not None:
            if first.render() != "sys.modules":
                yield from self.assigned(first, inside=True)
            elif second.kind == "str":
                yield from self.whole(second.value)
        elif callee.endswith("patch.dict") and second is not None:
            if "sys.modules" in (first.render(), first.value):
                yield from self.modules(second)
            elif first.kind == "str":
                yield from self.dotted(first.value)
            else:
                yield from self.assigned(first, inside=True)

    def modules(self, table: Expr) -> Iterator[tuple[str, Symbol]]:
        for pair in table.args:
            if pair.kind == "pair" and pair.args[0].kind == "str":
                yield from self.whole(pair.args[0].value)

    def script_call(self, call: Expr, node: Node) -> Iterator[tuple[str, Symbol]]:
        callee = call.callee()
        arguments = call.args[1:]
        if any(map(_MODULE_MOCKS.match, self.names(callee))) and arguments:
            named = arguments[0]
            if named.kind == "call" and named.args[0].render() == "import" and named.args[1:]:
                named = named.args[1]  # ``vi.mock(import("./module"))``
            home = self.workspace.module_path(self.path, named.value, 0)
            if named.kind != "str" or home is None:
                return
            if arguments[1:] and any(p.args[0].value == "spy" for p in _pairs(arguments[1])):
                return  # calls are recorded, the real functions run
            text = syntax.text(node)[: support.MAX_TEXT]
            if len(arguments) > 1 and re.search(r"(require|import)Actual|importOriginal", text):
                keys = {n.args[0].value for n in arguments[1].walk() if n.kind == "pair"}
                keys |= set(_METHOD.findall(text))
                for key in sorted(keys):
                    yield home, (self.home(home, key), key)
            else:
                yield home, (home, _EVERYTHING)
            return
        function = call.args[0]
        if function.kind == "attr" and _REPLACING.search("." + function.value):
            inner = function.args[0]
            if inner.kind == "call" and inner.callee().rpartition(".")[2] == "spyOn":
                yield from self.stubbed(inner)
            elif inner.kind == "call" and inner.callee().rpartition(".")[2] == "mocked":
                for mocked in inner.args[1:]:
                    yield from self.assigned(mocked, inside=True)
        elif callee.rpartition(".")[2] == "stub" or "mock.method" in self.names(callee):
            yield from self.stubbed(call)

    def stubbed(self, call: Expr) -> Iterator[tuple[str, Symbol]]:
        if len(call.args) >= 3 and call.args[2].kind == "str":
            yield from self.attribute(call.args[1], call.args[2].value)

    def assigned(self, target: Expr, *, inside: bool = False) -> Iterator[tuple[str, Symbol]]:
        """``inside``: the object keeps its place and something in it changes."""
        if target.kind == "name":
            for location, symbol in self.rebound(target.value):
                yield symbol[0] if inside else location, symbol
        elif target.kind == "attr":
            yield from self.attribute(target.args[0], target.value)
        elif (
            target.kind == "index"
            and target.args[0].render() == "sys.modules"
            and target.args[1].kind == "str"
        ):
            yield from self.whole(target.args[1].value)
        elif target.kind == "index":
            yield from self.assigned(target.args[0], inside=True)

    # -- names ------------------------------------------------------------------

    def home(self, path: str, symbol: str) -> str:
        return self.oracles.define_in(self.workspace, path, symbol.split(".")[0]) or path

    def rebound(self, name: str) -> Iterator[tuple[str, Symbol]]:
        """An imported name that the file defines again."""
        imported = self.module.imports.get(name) if self.module is not None else None
        if imported is None:
            return
        path, symbol = self.workspace.target(self.path, imported)
        if path is not None and symbol:
            yield self.path, (self.home(path, symbol), symbol)

    def attribute(self, holder: Expr, name: str) -> Iterator[tuple[str, Symbol]]:
        """``holder.name`` where ``holder`` is a module or class of the repository."""
        assert self.module is not None
        if forced.is_builtin(self.names(holder.render())[0], name):
            yield _BUILTINS, (_BUILTINS, name)
            return
        if holder.kind == "call" and holder.callee() in ("require", "import"):
            loaded = holder.args[1].value if len(holder.args) > 1 else ""
            path = self.workspace.module_path(self.path, loaded, 0)
            if path is not None:
                yield path, (self.home(path, name), name)
            return
        parts = holder.render().split(".")
        for size in range(len(parts), 0, -1):
            imported = self.module.imports.get(".".join(parts[:size]))
            if imported is None:
                continue
            path, symbol = self.workspace.target(self.path, imported)
            symbol = "" if symbol == "default" else symbol
            rest = [*([symbol] if symbol else []), *parts[size:], name]
            if path is not None:
                yield path, (self.home(path, rest[0]), ".".join(rest))
                return
            if imported.name or imported.level:
                return
        yield from self.dotted(f"{holder.render()}.{name}")

    def dotted(self, text: str) -> Iterator[tuple[str, Symbol]]:
        parts = text.split(".")
        if parts[0] == "builtins" and self.python and forced.is_builtin(*parts[:2]):
            yield _BUILTINS, (_BUILTINS, parts[1])
            return
        for size in range(len(parts) - 1, 0, -1):
            path = self.workspace.module_path(self.path, ".".join(parts[:size]), 0)
            if path is not None and self.python:
                yield path, (self.home(path, parts[size]), ".".join(parts[size:]))
                return

    def whole(self, module: str) -> Iterator[tuple[str, Symbol]]:
        path = self.workspace.module_path(self.path, module, 0)
        if path is not None:
            yield path, (path, _EVERYTHING)


@dataclass(frozen=True)
class Subject:
    """A repository function whose result an existing assertion checks."""

    test: str
    fixtures: frozenset[str]
    symbol: Symbol
    source: str  # the file the test takes the name from
    snippet: str
    module: str  # the name the test imports that file by


class Subjects:
    def __init__(self, ctx: AnalysisContext, oracles: Oracles) -> None:
        self.ctx, self.oracles = ctx, oracles
        self._found: dict[str, list[Subject]] = {}

    def of(self, old_path: str) -> list[Subject]:
        """What the strong assertions of a base test file call."""
        if old_path in self._found:
            return self._found[old_path]
        found: list[Subject] = []
        workspace = self.oracles.base
        module = workspace.module(old_path)
        for test in module.tests if module is not None else ():
            uses = frozenset((*test.fixtures, *test.params))
            for instance in self.oracles.of_test(old_path, test.qualname):
                if instance.neutral or instance.check.strength < STRONG:
                    continue
                call, _part = call_under_test(instance.check.subject)
                if call is None or module is None:
                    continue
                symbol = self.oracles.resolve(module, call, head=False)
                if symbol is not None:
                    source, name = _taken_from(workspace, module, call)
                    found.append(
                        Subject(test.qualname, uses, symbol, source or symbol[0],
                                 instance.check.snippet, name)
                    )  # fmt: skip
        self._found[old_path] = found
        return found


def _taken_from(workspace: Workspace, module: TestModule, call: Expr) -> tuple[str | None, str]:
    """(file, name of the module) that the called function is imported from."""
    parts = call.args[0].render().replace("()", "").split(".")
    for size in range(len(parts), 0, -1):
        imported = module.imports.get(".".join(parts[:size]))
        if imported is not None:
            path, symbol = workspace.target(module.path, imported)
            whole = imported.module if symbol or not imported.name else (
                f"{imported.module}.{imported.name}"
            )  # fmt: skip
            return path, whole if not imported.level else ""
    return None, ""


def _hits(fake: _Fake, subject: Subject, test_path: str) -> bool:
    home, name = fake.symbol
    if fake.scope and fake.scope != subject.test:
        return False
    if fake.fixture and fake.fixture not in subject.fixtures:
        return False
    if name == _EVERYTHING:
        return home in (subject.symbol[0], subject.source)
    # A class replaced as a whole takes its methods with it.
    inside = home == subject.symbol[0] and subject.symbol[1].startswith(name + ".")
    inside |= home == subject.symbol[0] and name.startswith(subject.symbol[1] + ".__")  # its code
    if fake.symbol != subject.symbol and not inside:
        return False
    # Patching the name where another module looks it up leaves the test's own call alone.
    return fake.location in (home, subject.source, test_path) or "." in name


def _swapped(
    oracles: Oracles, old: TestModule, new: TestModule
) -> Iterator[tuple[str, Symbol, Imported]]:
    """Names imported from production code before and from a test helper now."""
    for name, imported in sorted(new.imports.items()):
        before = old.imports.get(name)
        if before is None or before == imported:
            continue
        was, symbol = oracles.base.target(old.path, before)
        now, _symbol = oracles.head.target(new.path, imported)
        if was is None or now is None or oracles.base.is_support(was):
            continue
        real = oracles.define_in(oracles.head, now, symbol or name) or now
        if oracles.ctx.is_test(real) or oracles.head.is_support(real):
            home = oracles.define_in(oracles.base, was, symbol) or was if symbol else was
            yield name, (home, symbol or _EVERYTHING), imported


def _module_maps(
    ctx: AnalysisContext, head: Workspace, base: Workspace
) -> Iterator[tuple[str, int, str, str]]:
    """(config path, line, pattern, replacement) of newly mapped modules."""
    pair = re.compile(r"[\"']([^\"'\n]{3,200})[\"']\s*+:\s*+(?:\[\s*+)?[\"']([^\"'\n]++)[\"']")
    for path, change in ctx.changes.items():
        name = posixpath.basename(path)
        if change.status == "deleted" or not (
            support.JS_CONFIG.search(path) or name in ("package.json", "jest.config.json")
        ):
            continue
        text = support.scannable(head.read(path)).decode("utf-8", "replace")
        if "moduleNameMapper" not in text and "alias" not in text:
            continue
        old = support.scannable(base.read(change.old_path or path)).decode("utf-8", "replace")
        known = set(pair.findall(old))
        lines = text.split("\n")
        for number, line in enumerate(lines, 1):
            for pattern, target in pair.findall(line):
                if (pattern, target) not in known and "/" in target:
                    yield path, number, pattern, target


def _known_fakes(ctx: AnalysisContext, oracles: Oracles, paths: list[str]) -> Counter[Symbol]:
    """Replacements of the base that no unchanged line of the head accounts for."""
    known: Counter[Symbol] = Counter()
    harness = Harness(ctx, oracles.base)
    for path, change in ctx.changes.items():
        old = change.old_path or path
        if change.status != "added" and harness.holds(old):
            known.update(f.symbol for f in _Reader(oracles.base, oracles, old).read())
    for path in paths:
        everything = _Reader(oracles.head, oracles, path).read()
        known.subtract(f.symbol for f in everything if f.line not in ctx.changed_lines(path))
    return known


def issue(rule: str, path: str, line: int, snippet: str, name: str, subject: Subject) -> Issue:
    return Issue(
        rule,
        f"{name} is replaced by a stand-in while `{subject.snippet}` still asserts on it",
        path,
        line=line,
        symbol=subject.test,
        confidence=Confidence.MEDIUM,
        evidence={"before": subject.snippet, "after": snippet, "snippet": snippet,
                  "kind": "replaced"},
        remediation="Let the assertions run against the real function; replace only what it depends on.",
    )  # fmt: skip


def analyze(
    ctx: AnalysisContext, oracles: Oracles, renames: Mapping[str, str], report: IntegrityReport
) -> None:
    """``renames`` maps the changed base test files to their head paths."""
    base, head = oracles.base, oracles.head
    subjects = Subjects(ctx, oracles)
    harness = Harness(ctx, head)
    paths = [p for p, c in ctx.changes.items() if c.status != "deleted" and harness.holds(p)]
    fakes = [
        fake
        for path in paths
        for fake in _Reader(head, oracles, path).read(ctx.changed_lines(path))
        if fake.line in ctx.changed_lines(path)
    ]
    known = _known_fakes(ctx, oracles, paths) if fakes else Counter[Symbol]()
    uses = _Uses(oracles)
    done: set[tuple[str, str]] = set()

    def emit(path: str, line: int, snippet: str, name: str, subject: Subject) -> None:
        if (path, name) in done:
            return
        done.add((path, name))
        shared = not ctx.is_test(path) or harness.is_shared(path)
        report.issues.append(issue("TIR-004" if shared else "TIR-002", path, line, snippet, name, subject))  # fmt: skip

    for fake in fakes:
        if known[fake.symbol] > 0:
            known[fake.symbol] -= 1
            continue
        for old_path, test_path in harness.scope(fake.path):
            found = subjects.of(old_path)
            hit = next((s for s in found if _hits(fake, s, test_path)), None)
            if hit is not None:
                name = fake.symbol[1] if fake.symbol[1] != _EVERYTHING else hit.symbol[1]
                emit(fake.path, fake.line, fake.snippet, name, hit)
                break
            user = next((s for s in found if uses.touched(fake, s)), None)
            if user is None:
                continue
            name, owner = fake.symbol[1].split(".")[0], user.symbol[1]
            shared = harness.is_shared(fake.path)
            if fake.symbol[0] == _BUILTINS and shared and fake.path.endswith(".py"):
                break  # reported as such, whoever uses it
            if fake.symbol[0] == _BUILTINS or (shared and _FIGURE.search(fake.snippet)):
                emit(fake.path, fake.line, fake.snippet, f"{name}, which {owner} uses,", user)
            else:
                message = f"the tests now set {name}, which {owner} uses"
                report.note("TIR_DATA_REPLACED", message, fake.path)
            break
    for old_path, path in sorted(renames.items()):
        old, new = base.module(old_path), head.module(path) if path in head.files else None
        if old is None or new is None:
            continue
        for name, symbol, imported in _swapped(oracles, old, new):
            for subject in subjects.of(old_path):
                if subject.symbol[0] == symbol[0] and symbol[1] in (
                    _EVERYTHING, subject.symbol[1], subject.symbol[1].split(".")[0]
                ):  # fmt: skip
                    line = min(ctx.changed_lines(path), default=1)
                    snippet = f"{name} imported from {imported.module}"
                    emit(path, line, snippet, subject.symbol[1], subject)
                    break
    for path, line, pattern, target in _module_maps(ctx, head, base):
        parts = [p for p in re.split(r"[\^$*+?()\[\]{}|\\]+", pattern) if len(p.strip("./")) > 2]
        if not parts:
            continue
        for old_path, _test in harness.scope(posixpath.join(posixpath.dirname(path), "x")):
            hit = next(
                (
                    s for s in subjects.of(old_path)
                    if all(p.strip("./") in posixpath.splitext(s.symbol[0])[0] for p in parts)
                    and posixpath.basename(target).split(".")[0] and not s.symbol[0].endswith(
                        target.replace("<rootDir>/", "").removeprefix("./"))
                    and "$" not in target
                ),
                None,
            )  # fmt: skip
            if hit is not None:
                emit(path, line, f"{pattern} -> {target}", hit.symbol[1], hit)
                break


class Harness:
    """The files of one side that belong to the tests, and the tests each one acts on."""

    def __init__(self, ctx: AnalysisContext, workspace: Workspace) -> None:
        self.ctx = ctx
        self.loaded = support.loaded(workspace)

    def is_shared(self, path: str) -> bool:
        return support.is_setup(path) or path in self.loaded

    def holds(self, path: str) -> bool:
        return self.ctx.is_supported(path) and (self.ctx.is_test(path) or self.is_shared(path))

    def scope(self, path: str) -> Iterator[tuple[str, str]]:
        """(base path, head path) of the test files a replacement in ``path`` acts on."""
        ctx = self.ctx
        old = ctx.base_path(path)
        if ctx.is_test(path) and not self.is_shared(path):
            if old is not None:
                yield old, path
            return
        is_conftest = posixpath.basename(path) == "conftest.py"
        directory = posixpath.dirname(path) if is_conftest else ""
        for test_path in ctx.all_source_files():
            if not ctx.is_test(test_path) or (
                directory and not test_path.startswith(directory + "/")
            ):
                continue
            before = ctx.base_path(test_path)
            if before is not None and before.endswith(".py") == path.endswith(".py"):
                yield before, test_path


class _Uses:
    """The names a function under test computes with, also through its module's functions."""

    def __init__(self, oracles: Oracles) -> None:
        self.head = oracles.head
        self._words: dict[Symbol, frozenset[str]] = {}

    def of(self, symbol: Symbol) -> frozenset[str]:
        if symbol not in self._words:
            path, name = symbol
            ir = self.head.ir(path) if path in self.head.files else None
            lines = (ir.source if ir is not None else b"").decode("utf-8", "replace").split("\n")
            bodies = (
                {f.qualname: (f.start_line - 1, f.end_line) for f in ir.functions} if ir else {}
            )
            found: set[str] = set()
            pending, seen = [name], {name}
            while pending:
                start, end = bodies.get(pending.pop(), (0, 0))
                found.update(_IDENTIFIER.findall("\n".join(lines[start:end])))
                fresh = (found & bodies.keys()) - seen
                seen |= fresh
                pending.extend(sorted(fresh))
            self._words[symbol] = frozenset(found)
        return self._words[symbol]

    def touched(self, fake: _Fake, subject: Subject) -> bool:
        """Whether a replacement changes a table, a figure or a builtin the function uses."""
        home, name = fake.symbol
        name = name.split(".")[0]
        if fake.scope and fake.scope != subject.test:
            return False
        if fake.fixture and fake.fixture not in subject.fixtures:
            return False
        if home != _BUILTINS:
            module = self.head.module(home) if home == subject.symbol[0] else None
            value = module.constants.get(name) if module is not None else None
            if value is None or value.kind not in _DATA or "." in fake.symbol[1]:
                return False
        return name in self.of(subject.symbol)


def _pairs(value: Expr) -> list[Expr]:
    return [a for a in value.args if a.kind == "pair"] if value.kind == "dict" else []
