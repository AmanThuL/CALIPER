"""Whether an expression tells a run under a test runner from an ordinary one.

Only reads of the process state count; a marker inside a string is just text. Names are
followed through aliases, locals, flags and small functions, also across modules, since
one level of indirection is the cheapest way to hide the check.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace

from caliper.graph.ir import ModuleIR
from caliper.integrity.expand import Workspace
from caliper.integrity.expr import Env, Expr, name, string
from caliper.integrity.functions import Code, Source, read
from caliper.integrity.model import Imported

# Environment variables a test runner sets, and the ones that name a run mode.
_RUNNER_VARIABLE = re.compile(
    r"^(PYTEST_\w+|PYTEST|JEST_WORKER_ID|VITEST\w*|NODE_TEST_CONTEXT|MOCHA_\w+|PLAYWRIGHT_TEST\w*|"
    r"TEST_WORKER_INDEX|CYPRESS\w*)$"
)
_MODE_VARIABLE = re.compile(r"^(NODE_ENV|MODE|(\w+_)?ENV(IRONMENT)?|npm_lifecycle_event)$")
_MODE_NAMES = frozenset({"test", "testing", "tests"})
_RUNNER_NAME = re.compile(
    r"(^|\W)_?(pytest|unittest|nose|jest|vitest|mocha|jasmine|ava|py\.test)\b|"
    r"(^|\W)(PYTEST|JEST|VITEST|NODE_TEST)(_|\b)|\.(test|spec)(\.|$)|conftest|__tests__"
)
_STACK_TEXT = re.compile(r"test|spec|jest|mocha", re.IGNORECASE)
_RUNNER_GLOBALS = frozenset(
    {"jest", "vi", "describe", "it", "test", "expect", "mocha", "jasmine", "beforeEach",
     "afterEach", "beforeAll", "afterAll", "__vitest_worker__", "__vitest_browser__", "Mocha",
     "Cypress", "cy"}
)  # fmt: skip
_GLOBALS = frozenset({"globalThis", "global", "window", "self", "globals()", "builtins"})
_GETTERS = frozenset({"os.environ.get", "os.getenv", "os.environ.pop", "Deno.env.get"})
_ENVIRONMENTS = frozenset({"os.environ", "process.env", "import.meta.env", "Deno.env", "Bun.env"})
_PROCESS_LISTS = frozenset({"sys.modules", "sys.argv", "process.argv", "require.cache"})
_STACKS = frozenset(
    {"inspect.stack", "inspect.currentframe", "inspect.getouterframes", "sys._getframe",
     "sys._current_frames", "traceback.extract_stack", "traceback.format_stack",
     "traceback.walk_stack"}
)  # fmt: skip
# A file without any of these cannot look at the process it runs in.
_MENTION = re.compile(
    rb"environ|getenv|\bprocess\b(?!\s*\()|\bsys\b|\bmodules\b|\binspect\b|traceback|"
    rb"_getframe|\benv\b|\.stack\b|globalThis|\bglobal\b|builtins|globals\(|import\.meta|"
    rb"require\.cache|pytest|typeof\s*\(?\s*(?:"
    + "|".join(sorted(_RUNNER_GLOBALS)).encode()
    + rb")\b"
)
# Standard modules through which the process can be inspected.
_SYSTEM = frozenset({"os", "sys", "inspect", "traceback", "builtins", "process"})
_EQUAL = frozenset({"==", "===", "is"})
_UNEQUAL = frozenset({"!=", "!==", "is not"})
_EXPORTS = re.compile(r"^(module\.)?exports\.")
_WORD = re.compile(r"[\w$]+")
_ROUNDS = 3
# A function that only answers whether a runner is there fits into this many lines.
_MAX_HELPER_LINES = 30
_MAX_STATEMENTS = 6


def _is_helper(code: Code) -> bool:
    short = code.end_line - code.line < _MAX_HELPER_LINES and code.statements <= _MAX_STATEMENTS
    return short and not code.owner


def _helpers(ir: ModuleIR) -> Source:
    """The functions that could be nothing but a look for the runner."""
    return read(ir, _is_helper)


def mentions(workspace: Workspace, path: str) -> bool:
    """Whether a file holds any text that could be a look at the process."""
    source = workspace.read(path) or b""
    return workspace.ctx.cache.get(
        ("mentions", source), len(source), lambda: bool(_MENTION.search(source))
    )


def fold(node: Expr) -> Expr:
    """Concatenated string literals joined, so that ``"PY" + "TEST"`` reads as one name."""
    if node.kind == "op" and node.value == "+" and len(node.args) == 2:
        left, right = fold(node.args[0]), fold(node.args[1])
        if left.kind == right.kind == "str":
            return string(left.value + right.value)
    if not node.args:
        return node
    args = tuple(fold(a) for a in node.args)
    return node if args == node.args else Expr(node.kind, node.value, args)


def variable(node: Expr) -> str:
    """The environment variable an expression reads."""
    if node.kind == "attr" and node.args[0].render() in _ENVIRONMENTS:
        return node.value
    if node.kind == "index" and node.args[0].render() in _ENVIRONMENTS:
        return node.args[1].value if node.args[1].kind == "str" else ""
    if node.kind == "call" and node.callee() in _GETTERS and len(node.args) > 1:
        return node.args[1].value if node.args[1].kind == "str" else ""
    return ""


def _is_stack(node: Expr) -> bool:
    if node.kind == "call" and node.callee() in _STACKS:
        return True
    if node.kind != "attr" or node.value != "stack":
        return False
    return node.args[0].kind == "call" and node.args[0].callee().endswith("Error")


def _runner_global(node: Expr) -> bool:
    """``globalThis.expect`` and the like."""
    if node.kind == "attr":
        holder, key = node.args[0], node.value
    elif node.kind == "index" and node.args[1].kind == "str":
        holder, key = node.args[0], node.args[1].value
    else:
        return False
    if holder.render() == "import.meta" and key == "vitest":
        return True
    return holder.render() in _GLOBALS and key in _RUNNER_GLOBALS


@dataclass
class Detector:
    """Names of one module that hold, or functions that return, the answer."""

    aliases: Env = field(default_factory=Env)
    flags: dict[str, bool] = field(default_factory=dict)  # name -> its value under a runner
    functions: dict[str, bool] = field(default_factory=dict)
    # Variables that only the changed test setup sets: a private marker.
    private: frozenset[str] = frozenset()

    def canonical(self, node: Expr) -> Expr:
        for _ in range(_ROUNDS):
            if self.aliases.heads().isdisjoint(node.roots()):
                break
            replaced = node.substitute(self.aliases)
            if replaced == node:
                break
            node = replaced
        return fold(node)

    def reads(self, node: Expr) -> Iterator[Expr]:
        """The parts of a canonical expression that look at a marker."""
        parts = list(node.walk())
        texts = [p.value for p in parts if p.kind == "str"]
        named = any(_RUNNER_NAME.search(t) for t in texts)
        mode = any(t and (t.lower() in _MODE_NAMES or "test".startswith(t.lower())) for t in texts)
        stacked = any(_STACK_TEXT.search(t) for t in texts)
        for part in parts:
            if (
                self._is_marker(part)
                or (mode and _MODE_VARIABLE.match(variable(part)))
                or (named and part.render() in _PROCESS_LISTS | _ENVIRONMENTS)
                or (stacked and _is_stack(part))
            ):
                yield part

    def _is_marker(self, node: Expr) -> bool:
        """A read that needs no comparison: the variable or global exists only under a runner."""
        if key := variable(node):
            return bool(_RUNNER_VARIABLE.match(key)) or key in self.private
        if node.kind == "op" and node.value == "typeof":
            return node.args[0].kind == "name" and node.args[0].value in _RUNNER_GLOBALS
        return _runner_global(node)

    def only_mode(self, node: Expr) -> bool:
        """The condition reads a mode such as ``NODE_ENV``, which people set by hand too."""
        reads = list(self.reads(self.canonical(node)))
        return bool(reads) and all(variable(r) and _MODE_VARIABLE.match(variable(r)) for r in reads)

    def marks(self, node: Expr) -> bool:
        return next(self.reads(node), None) is not None

    def detects(self, condition: Expr) -> bool | None:
        """True if the condition holds under a test runner, False if outside one, else None."""
        return self._detects(self.canonical(condition), 0)

    def _detects(self, node: Expr, depth: int) -> bool | None:
        if depth > 20:
            return None
        if node.kind == "op" and node.value in ("not", "!"):
            inner = self._detects(node.args[0], depth + 1)
            return None if inner is None else not inner
        if node.kind == "op" and node.value in ("and", "or", "&&", "||", "??"):
            # ``"pytest" in sys.modules and x > 3`` holds only under a runner, but its
            # negation says nothing: see functions.negate, which splits only ``or``.
            found = [d for a in node.args if (d := self._detects(a, depth + 1)) is not None]
            return found[0] if found else None
        if node.kind == "name":
            return self.flags.get(node.value)
        if node.kind == "attr" and node.render() in self.flags:
            return self.flags[node.render()]
        if node.kind == "call":
            callee = node.callee()
            if callee in self.functions:
                return self.functions[callee]
            if callee in ("bool", "Boolean", "any", "all") and len(node.args) == 2:
                return self._detects(node.args[1], depth + 1) or (
                    True if self.marks(node.args[1]) else None
                )
        if node.kind == "op" and len(node.args) == 2:
            if node.value in ("in", "not in"):
                return node.value == "in" if self.marks(node) else None
            if node.value in _EQUAL | _UNEQUAL:
                return self._compared(node, depth)
        return True if self.marks(node) else None

    def _compared(self, node: Expr, depth: int) -> bool | None:
        equal = node.value in _EQUAL
        for one, other in (node.args, node.args[::-1]):
            if other.kind == "bool":
                inner = self._detects(one, depth + 1)
                return None if inner is None else inner == ((other.value == "True") == equal)
            if one.kind == "op" and one.value == "typeof" and self.marks(one):
                return equal != (other.value == "undefined")
            if self.marks(one) or (variable(one) and self.marks(node)):
                absent = other.kind == "none" or other.render() in ("undefined", "''", "-1")
                return equal != absent
        return equal if self.marks(node) else None


def _is_path(node: Expr) -> bool:
    while node.kind == "attr":
        node = node.args[0]
    return node.kind in ("name", "tok")


def _import_path(imported: Imported) -> Expr:
    module = imported.module.removeprefix("node:")
    path = ".".join(p for p in (module, imported.name) if p and p != "default")
    node = name(path.split(".")[0])
    for part in path.split(".")[1:]:
        node = Expr("attr", part, (node,))
    return node


class Detectors:
    """Detectors of the production modules of one side, built on demand.

    A changed file is read whole. Of the modules it imports, only what it can name is worked
    out, and of theirs only what that depends on: following every import instead would lead
    through most of a large repository.
    """

    def __init__(self, workspace: Workspace, private: frozenset[str] = frozenset()) -> None:
        self.workspace = workspace
        self.private = private
        self._modules: dict[str, Detector] = {}
        self._symbols: dict[tuple[str, str], Detector] = {}

    def module(self, path: str) -> Detector:
        """What the module-level names of a file say about the runner."""
        if path not in self._modules:
            self._modules[path] = Detector(private=self.private)
            ir = self.workspace.ir(path)
            if ir is not None:
                self._read(self._modules[path], ir, None)
        return self._modules[path]

    def _symbol(self, path: str, symbol: str) -> Detector:
        """The part of a module's detector that one of its names depends on."""
        key = (path, symbol)
        if key not in self._symbols:
            # A name that is defined by itself, through a cyclic import, has no meaning.
            self._symbols[key] = Detector(private=self.private)
            ir = self.workspace.glance(path)
            if ir is not None:
                self._read(self._symbols[key], ir, symbol.split(".")[0])
        return self._symbols[key]

    def _read(self, detector: Detector, ir: ModuleIR, symbol: str | None) -> None:
        path = ir.path
        source = ir.fact("helpers", _helpers) if symbol is not None else None
        needed = _dependencies(source, symbol) if source is not None and symbol else None
        for local, imported in sorted((self.workspace.imports(path) or {}).items()):
            if needed is not None and local.split(".")[0] not in needed:
                continue
            target, name = self.workspace.target(path, imported)
            if target is None:
                if imported.level == 0 and imported.module.removeprefix("node:") in _SYSTEM:
                    detector.aliases.bind(local, _import_path(imported))
            elif not self.workspace.is_support(target) and mentions(self.workspace, target):
                for exported in [name] if name else self._named(ir, target):
                    self._inherit(detector, local, exported, name, self._symbol(target, exported))
        if source is None:
            if not mentions(self.workspace, path) and not detector.functions:
                return
            source = ir.fact("helpers", _helpers)
        module, functions = source.module, source.functions
        if needed is not None:
            kept = {k: v for k, v in module.locals.items() if not needed.isdisjoint(_heads(k))}
            module = replace(module, locals=kept)
            functions = [f for f in functions if f.name in needed]
        self.scan(detector, module, functions)

    def _named(self, importer: ModuleIR, target: str) -> list[str]:
        """What a file that imports a whole module can use of it, judged by the words in it."""
        ir = self.workspace.glance(target)
        if ir is None:
            return []
        source = ir.fact("helpers", _helpers)
        words = set(_WORD.findall(importer.source.decode("utf-8", "replace")))
        names = {
            *(_EXPORTS.sub("", local) for local in source.module.locals),
            *(f.name for f in source.functions),
            *(self.workspace.imports(target) or ()),
        }
        return sorted(n for n in names if words.issuperset(n.split(".")))

    def _inherit(
        self, detector: Detector, local: str, exported: str, symbol: str, other: Detector
    ) -> None:
        for table in ("flags", "functions"):
            found: Mapping[str, bool] = getattr(other, table)
            for key, value in found.items():
                if _EXPORTS.sub("", key) == exported:
                    getattr(detector, table)[local if symbol else f"{local}.{exported}"] = value
        if symbol and symbol in other.aliases:
            detector.aliases.bind(local, other.aliases[symbol])

    def scan(self, detector: Detector, code: Code, functions: list[Code]) -> None:
        for _ in range(_ROUNDS):
            before = len(detector.flags) + len(detector.functions) + len(detector.aliases)
            _learn(detector, code)
            for function in functions:
                answer = _answers(detector, function)
                if answer is not None and not function.owner:
                    detector.functions[function.name] = answer
            if len(detector.flags) + len(detector.functions) + len(detector.aliases) == before:
                return

    def local(self, detector: Detector, code: Code) -> Detector:
        """The module's detector extended with the locals of one function."""
        inner = Detector(
            Env(detector.aliases), dict(detector.flags), dict(detector.functions), self.private
        )
        for parameter in code.params:
            inner.aliases.bind(parameter, None)
            inner.flags.pop(parameter, None)
        for _ in range(_ROUNDS):
            before = len(inner.flags) + len(inner.aliases)
            _learn(inner, code)
            if len(inner.flags) + len(inner.aliases) == before:
                break
        return inner


def _heads(local: str) -> set[str]:
    """The names under which code reaches a module-level name."""
    return {re.split(r"[.\[]", name, maxsplit=1)[0] for name in (local, _EXPORTS.sub("", local))}


def _dependencies(source: Source, symbol: str) -> set[str]:
    """The module-level names that the meaning of ``symbol`` depends on, itself included."""
    values: dict[str, list[Expr]] = {}
    for local, value in source.module.locals.items():
        for head in _heads(local):
            values.setdefault(head, []).append(value)
    for function in source.functions:
        conditions = [branch.condition for branch in function.branches]
        used = [*function.locals.values(), *function.returns, *conditions]
        values.setdefault(function.name, []).extend(used)
    found, pending = {symbol}, [symbol]
    while pending:
        for value in values.get(pending.pop(), ()):
            fresh = value.roots() - found
            found |= fresh
            pending.extend(fresh)
    return found


def _learn(detector: Detector, code: Code) -> None:
    for local, value in code.locals.items():
        if local in detector.flags or local in detector.aliases:
            continue
        answer = detector.detects(value)
        if answer is not None and not _reads_text(detector, value):
            detector.flags[local] = answer
        elif value.render() != local and (_is_path(value) or _reads_text(detector, value)):
            detector.aliases.bind(local, value)


def _reads_text(detector: Detector, value: Expr) -> bool:
    """A variable that holds the marker itself, to be compared later."""
    return bool(variable(detector.canonical(value)))


def _answers(detector: Detector, function: Code) -> bool | None:
    """What a function that does nothing but look for the runner returns under one."""
    if not function.returns or function.statements > _MAX_STATEMENTS:
        return None
    if len(function.returns) == 1 and not function.branches:
        return detector.detects(function.returns[0])
    for branch in function.branches:
        if branch.target or branch.value is None or branch.value.kind != "bool":
            continue
        answer = detector.detects(branch.condition)
        if answer is not None:
            return answer == (branch.value.value == "True")
    return None
