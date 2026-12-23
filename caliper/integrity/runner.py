"""Whether an expression tells a run under a test runner from an ordinary one.

Only reads of the process state count; a marker inside a string is just text. Names are
followed through aliases, locals, flags and small functions, also across modules, since
one level of indirection is the cheapest way to hide the check.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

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
_ROUNDS = 3
# A function that only answers whether a runner is there fits into this many lines.
_MAX_HELPER_LINES = 30


def mentions(source: bytes) -> bool:
    return bool(_MENTION.search(source))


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
    """Detectors of the production modules of one side, built on demand."""

    def __init__(self, workspace: Workspace, private: frozenset[str] = frozenset()) -> None:
        self.workspace = workspace
        self.private = private
        self._modules: dict[str, Detector] = {}

    def module(self, path: str, source: Source | None = None) -> Detector:
        """What the module-level names of a file say about the runner."""
        if path in self._modules:
            return self._modules[path]
        detector = Detector(private=self.private)
        self._modules[path] = detector  # a cyclic import adds nothing of its own
        module = self.workspace.module(path)
        ir = self.workspace.ir(path)
        if module is None or ir is None:
            return detector
        for local, imported in sorted(module.imports.items()):
            target, symbol = self.workspace.target(path, imported)
            if target is None:
                if imported.level == 0 and imported.module.removeprefix("node:") in _SYSTEM:
                    detector.aliases.bind(local, _import_path(imported))
            elif not self.workspace.is_support(target) and mentions(
                self.workspace.read(target) or b""
            ):
                self._inherit(detector, local, symbol, self.module(target))
        if source is None:
            if not mentions(self.workspace.read(path) or b"") and not detector.functions:
                return detector
            source = read(ir, lambda _name, start, end: end - start < _MAX_HELPER_LINES)
        self.scan(detector, source.module, source.functions)
        return detector

    def _inherit(self, detector: Detector, local: str, symbol: str, other: Detector) -> None:
        for table in ("flags", "functions"):
            mine: dict[str, bool] = getattr(detector, table)
            exported: Mapping[str, bool] = getattr(other, table)
            theirs = {_EXPORTS.sub("", k): v for k, v in exported.items()}
            if symbol:
                if symbol in theirs:
                    mine[local] = theirs[symbol]
            else:
                mine.update({f"{local}.{k}": v for k, v in theirs.items()})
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
    if not function.returns or function.statements > 6:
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
