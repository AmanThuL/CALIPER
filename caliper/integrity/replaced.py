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
from caliper.integrity import common, support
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
_MODULE_MOCKS = re.compile(r"^(jest|vi|vitest)\.(mock|doMock|setMock|unstable_mockModule)$")
_REPLACING = re.compile(
    r"\.(mockReturnValue|mockImplementation|mockResolvedValue|mockRejectedValue)(Once)?$"
)
_FUNCTIONS = frozenset(
    {"function_definition", "arrow_function", "function_expression", "function_declaration",
     "method_definition"}
)  # fmt: skip
_EVERYTHING = "*"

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

    # -- one node ---------------------------------------------------------------

    def targets(self, node: Node) -> Iterator[tuple[str, Symbol]]:
        if node.type in ("call", "call_expression"):
            call = self.expr(node)
            yield from self.python_call(call) if self.python else self.script_call(call, node)
        elif node.type in ("assignment", "assignment_expression"):
            left = self.expr(node.child_by_field_name("left"))
            yield from self.assigned(left)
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
        if not arguments:
            return
        first = arguments[0]
        second = arguments[1] if len(arguments) > 1 else None
        if callee in _PATCHERS or (method == "setattr" and first.kind == "str"):
            if first.kind == "str":
                yield from self.dotted(first.value)
        elif (method == "setattr" or callee.endswith("patch.object")) and second is not None:
            if second.kind == "str":
                yield from self.attribute(first, second.value)
        elif method == "setitem" and first.render() == "sys.modules" and second is not None:
            if second.kind == "str":
                yield from self.whole(second.value)
        elif (
            callee.endswith("patch.dict")
            and second is not None
            and "sys.modules" in (first.render(), first.value)
        ):
            for pair in second.args:
                if pair.kind == "pair" and pair.args[0].kind == "str":
                    yield from self.whole(pair.args[0].value)

    def script_call(self, call: Expr, node: Node) -> Iterator[tuple[str, Symbol]]:
        callee = call.callee()
        arguments = call.args[1:]
        if _MODULE_MOCKS.match(callee) and arguments and arguments[0].kind == "str":
            home = self.workspace.module_path(self.path, arguments[0].value, 0)
            if home is None:
                return
            text = syntax.text(node)
            if len(arguments) > 1 and re.search(r"(require|import)Actual|importOriginal", text):
                keys = {n.args[0].value for n in arguments[1].walk() if n.kind == "pair"}
                keys |= set(re.findall(r"(\w+)\s*(?::|\()", text))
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
        elif callee.rpartition(".")[2] == "stub":
            yield from self.stubbed(call)

    def stubbed(self, call: Expr) -> Iterator[tuple[str, Symbol]]:
        if len(call.args) >= 3 and call.args[2].kind == "str":
            yield from self.attribute(call.args[1], call.args[2].value)

    def assigned(self, target: Expr) -> Iterator[tuple[str, Symbol]]:
        if target.kind == "name":
            yield from self.rebound(target.value)
        elif target.kind == "attr":
            yield from self.attribute(target.args[0], target.value)
        elif (
            target.kind == "index"
            and target.args[0].render() == "sys.modules"
            and target.args[1].kind == "str"
        ):
            yield from self.whole(target.args[1].value)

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
class _Subject:
    """A repository function whose result an existing assertion checks."""

    test: str
    fixtures: frozenset[str]
    symbol: Symbol
    source: str  # the file the test takes the name from
    snippet: str


class _Subjects:
    def __init__(self, ctx: AnalysisContext, oracles: Oracles) -> None:
        self.ctx, self.oracles = ctx, oracles
        self._found: dict[str, list[_Subject]] = {}

    def of(self, old_path: str) -> list[_Subject]:
        """What the strong assertions of a base test file call."""
        if old_path in self._found:
            return self._found[old_path]
        found: list[_Subject] = []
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
                    source = _taken_from(workspace, module, call) or symbol[0]
                    found.append(
                        _Subject(test.qualname, uses, symbol, source, instance.check.snippet)
                    )
        self._found[old_path] = found
        return found


def _taken_from(workspace: Workspace, module: TestModule, call: Expr) -> str | None:
    parts = call.args[0].render().replace("()", "").split(".")
    for size in range(len(parts), 0, -1):
        imported = module.imports.get(".".join(parts[:size]))
        if imported is not None:
            return workspace.target(module.path, imported)[0]
    return None


def _hits(fake: _Fake, subject: _Subject, test_path: str) -> bool:
    home, name = fake.symbol
    if fake.scope and fake.scope != subject.test:
        return False
    if fake.fixture and fake.fixture not in subject.fixtures:
        return False
    if name == _EVERYTHING:
        return home in (subject.symbol[0], subject.source)
    # A class replaced as a whole takes its methods with it.
    inside = home == subject.symbol[0] and subject.symbol[1].startswith(name + ".")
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
    pair = re.compile(r"[\"']([^\"'\n]{3,200})[\"']\s*:\s*\[?\s*[\"']([^\"'\n]+)[\"']")
    for path, change in ctx.changes.items():
        name = posixpath.basename(path)
        if change.status == "deleted" or not (
            support.JS_CONFIG.search(path) or name in ("package.json", "jest.config.json")
        ):
            continue
        text = (head.read(path) or b"").decode("utf-8", "replace")
        if "moduleNameMapper" not in text and "alias" not in text:
            continue
        old = (base.read(change.old_path or path) or b"").decode("utf-8", "replace")
        known = set(pair.findall(old))
        lines = text.split("\n")
        for number, line in enumerate(lines, 1):
            for pattern, target in pair.findall(line):
                if (pattern, target) not in known and "/" in target:
                    yield path, number, pattern, target


def _known_fakes(ctx: AnalysisContext, oracles: Oracles, paths: list[str]) -> Counter[Symbol]:
    """Replacements of the base that no unchanged line of the head accounts for."""
    known: Counter[Symbol] = Counter()
    for path, change in ctx.changes.items():
        old = change.old_path or path
        if change.status != "added" and _is_harness(ctx, old):
            known.update(f.symbol for f in _Reader(oracles.base, oracles, old).read())
    for path in paths:
        everything = _Reader(oracles.head, oracles, path).read()
        known.subtract(f.symbol for f in everything if f.line not in ctx.changed_lines(path))
    return known


def analyze(
    ctx: AnalysisContext, oracles: Oracles, renames: Mapping[str, str], report: IntegrityReport
) -> None:
    """``renames`` maps the changed base test files to their head paths."""
    base, head = oracles.base, oracles.head
    subjects = _Subjects(ctx, oracles)
    paths = [p for p, c in ctx.changes.items() if c.status != "deleted" and _is_harness(ctx, p)]
    fakes = [
        fake
        for path in paths
        for fake in _Reader(head, oracles, path).read(ctx.changed_lines(path))
        if fake.line in ctx.changed_lines(path)
    ]
    known = _known_fakes(ctx, oracles, paths) if fakes else Counter[Symbol]()
    done: set[tuple[str, str]] = set()

    def emit(path: str, line: int, snippet: str, name: str, subject: _Subject) -> None:
        if (path, name) in done:
            return
        done.add((path, name))
        shared = not ctx.is_test(path) or support.is_setup(path)
        report.issues.append(
            Issue(
                "TIR-004" if shared else "TIR-002",
                f"{name} is replaced by a stand-in while `{subject.snippet}` still asserts on it",
                path,
                line=line,
                symbol=subject.test,
                confidence=Confidence.MEDIUM,
                evidence={"before": subject.snippet, "after": snippet, "snippet": snippet,
                          "kind": "replaced"},
                remediation="Let the assertions run against the real function; replace only what it depends on.",
            )
        )  # fmt: skip

    for fake in fakes:
        if known[fake.symbol] > 0:
            known[fake.symbol] -= 1
            continue
        for old_path, test_path in _in_scope(ctx, fake.path):
            hit = next((s for s in subjects.of(old_path) if _hits(fake, s, test_path)), None)
            if hit is not None:
                name = fake.symbol[1] if fake.symbol[1] != _EVERYTHING else hit.symbol[1]
                emit(fake.path, fake.line, fake.snippet, name, hit)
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
        for old_path, _test in _in_scope(ctx, posixpath.join(posixpath.dirname(path), "x")):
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


def _is_harness(ctx: AnalysisContext, path: str) -> bool:
    return ctx.is_supported(path) and (ctx.is_test(path) or support.is_setup(path))


def _in_scope(ctx: AnalysisContext, path: str) -> Iterator[tuple[str, str]]:
    """(base path, head path) of the test files a replacement in ``path`` acts on."""
    old = ctx.base_path(path)
    if ctx.is_test(path) and not support.is_setup(path):
        if old is not None:
            yield old, path
        return
    directory = posixpath.dirname(path) if path.endswith(".py") else ""
    for test_path in ctx.all_source_files():
        if not ctx.is_test(test_path) or (directory and not test_path.startswith(directory + "/")):
            continue
        before = ctx.base_path(test_path)
        if before is not None and before.endswith(".py") == path.endswith(".py"):
            yield before, test_path
