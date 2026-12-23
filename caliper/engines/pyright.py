"""Engine ``pyright``: module attributes and import symbols that do not exist.

The references in the files in scope are read from the syntax tree. A reference is a
suspect when its module is part of the standard library or installed in the project's
environment and no source of that module defines the name under any condition. Only
suspects are then put to Pyright, as generated import and attribute lines in a temporary
project with Caliper's configuration: no repository code or configuration reaches it, no
interpreter of the repository is started, and without a suspect it does not run at all.
The ``mcp`` profile never starts it.
"""

from __future__ import annotations

import ast
import importlib.metadata
import importlib.util
import json
import re
import sysconfig
import tempfile
import time
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from caliper.engines.base import EngineResult, find_tool, run_process
from caliper.ingest.context import AnalysisContext
from caliper.registry.names import (
    InstalledEnvironment,
    Tracked,
    find_environment,
    first_party_modules,
    import_data,
)
from caliper.schema.v1_1 import EngineStatus, Scope

__all__ = ["ApiData", "PyrightEngine", "UnknownSymbol"]

_PYTHON_VERSION = "3.13"
_ATTRIBUTE_ERRORS = frozenset({"AttributeError", "ImportError", "Exception", "BaseException"})
_UNRESOLVED_MODULE = re.compile(r'^Import "(?P<name>[\w.]+)" could not be resolved')
_UNKNOWN_IMPORT = re.compile(r'^"(?P<name>\w+)" is unknown import symbol')
_UNKNOWN_ATTRIBUTE = re.compile(r'^"(?P<name>\w+)" is not a known attribute of module ')
_MAX_SOURCE_BYTES = 30_000_000
_MAX_PACKAGE_BYTES = 200_000_000
_MAX_WILDCARD_DEPTH = 4
_DYNAMIC = re.compile(r"\bglobals\(\)|sys\.modules\[__name__\]|\bsetattr\(|__getattr__|__dict__")


@dataclass(frozen=True)
class UnknownSymbol:
    path: str
    line: int
    module: str
    symbol: str
    kind: str
    """``attribute``, ``import`` or ``module`` (a submodule)."""
    snippet: str


@dataclass
class ApiData:
    symbols: list[UnknownSymbol] = field(default_factory=list)
    checked_files: int = 0
    unchecked_libraries: list[str] = field(default_factory=list)
    """Imported third-party modules that are not installed, so their API was not checked."""
    environment: bool = False


def _typeshed() -> Path | None:
    spec = importlib.util.find_spec("pyright")
    if spec is None or spec.origin is None:
        return None
    found = Path(spec.origin).parent / "dist" / "dist" / "typeshed-fallback"
    return found if found.is_dir() else None


def _parse(source: bytes | str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in analysed code
            return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


@dataclass(frozen=True)
class _Reference:
    """One use of a library name, and the generated lines that put it to Pyright."""

    path: str
    line: int
    module: str
    symbol: str
    kind: str
    imports: tuple[str, ...]
    probe: str


def _names_of(node: ast.expr | None) -> set[str]:
    """The exception names an ``except`` clause or ``suppress`` argument lists."""
    if isinstance(node, ast.Tuple):
        return set().union(*(_names_of(item) for item in node.elts))
    if isinstance(node, ast.Attribute):
        return {node.attr}
    return {node.id} if isinstance(node, ast.Name) else set()


def _tolerated(node: ast.AST) -> list[ast.stmt]:
    """Statements under which a missing attribute is expected and handled."""
    if isinstance(node, ast.Try | ast.TryStar):
        caught = [h.type for h in node.handlers]
        if any(t is None or _names_of(t) & _ATTRIBUTE_ERRORS for t in caught):
            return node.body
    if isinstance(node, ast.With | ast.AsyncWith):
        for item in node.items:
            call = item.context_expr
            if (
                isinstance(call, ast.Call)
                and _names_of(call.func) == {"suppress"}
                and any(_names_of(a) & _ATTRIBUTE_ERRORS for a in call.args)
            ):
                return node.body
    return []


class _FileReferences:
    """The names one analysed file takes from modules.

    A name the file also binds in another way, or imports from two places, is left
    alone, as is an attribute the file probes for or assigns itself.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.imports: dict[str, list[tuple[str, str]]] = {}
        """Bound name to (module it stands for, import statement)."""
        self.froms: list[tuple[int, str, str]] = []
        self.modules: list[tuple[int, str]] = []
        self._rebound: set[str] = set()
        self._probed: set[str] = set()
        self._guarded: set[int] = set()
        self._attributes: list[ast.Attribute] = []
        for node in ast.walk(tree):
            self._visit(node)

    def _bind(self, name: str, module: str, statement: str) -> None:
        self.imports.setdefault(name, []).append((module, statement))

    def _visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                self.modules.append((alias.lineno, alias.name))
                if alias.asname:
                    self._bind(alias.asname, alias.name, f"import {alias.name} as {alias.asname}")
                else:
                    top = alias.name.split(".")[0]
                    self._bind(top, top, f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and not node.level:
                self.modules.append((node.lineno, node.module))
            for alias in node.names:
                if node.level or not node.module:
                    self._rebound.add(alias.asname or alias.name)
                elif alias.name != "*":
                    name = alias.asname or alias.name
                    statement = f"from {node.module} import {alias.name} as {name}"
                    self._bind(name, f"{node.module}.{alias.name}", statement)
                    self.froms.append((alias.lineno, node.module, alias.name))
        elif isinstance(node, ast.Attribute):
            if isinstance(node.ctx, ast.Load):
                self._attributes.append(node)
            else:
                self._probed.add(node.attr)
        elif isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                self._rebound.add(node.id)
        elif isinstance(node, ast.arg):
            self._rebound.add(node.arg)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self._rebound.add(node.name)
        elif isinstance(node, ast.Call):
            if _names_of(node.func) & {"hasattr", "getattr"} and len(node.args) > 1:
                name = node.args[1]
                if isinstance(name, ast.Constant) and isinstance(name.value, str):
                    self._probed.add(name.value)
        else:
            for statement in _tolerated(node):
                self._guarded.update(id(child) for child in ast.walk(statement))

    def references(self, path: str) -> Iterator[_Reference]:
        for line, module in self.modules:
            package, dot, name = module.rpartition(".")
            if dot:
                yield _Reference(path, line, package, name, "module", (), f"import {module}")
        for line, module, name in self.froms:
            probe = f"from {module} import {name} as _"
            yield _Reference(path, line, module, name, "import", (), probe)
        for node in self._attributes:
            if id(node) in self._guarded or node.attr in self._probed:
                continue
            parts: list[str] = []
            current: ast.expr = node.value
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if not isinstance(current, ast.Name) or current.id in self._rebound:
                continue
            bound = self.imports.get(current.id, [])
            if len({module for module, _ in bound}) != 1:
                continue
            chain = [*reversed(parts)]
            module = ".".join([bound[0][0], *chain])
            statements = tuple(sorted({statement for _, statement in bound}))
            probe = ".".join([current.id, *chain, node.attr])
            line = node.end_lineno or node.lineno
            yield _Reference(path, line, module, node.attr, "attribute", statements, probe)


def _module_files(base: Path) -> tuple[Path, ...]:
    """The files that can hold the module at ``base``, stubs first."""
    return (
        base.parent / f"{base.name}.pyi",
        base.parent / f"{base.name}.py",
        base / "__init__.pyi",
        base / "__init__.py",
    )


class _Definitions:
    """Whether a library or stub defines a name under any platform or version."""

    def __init__(self, typeshed: Path, env: InstalledEnvironment | None, stdlib: frozenset[str]):
        self.typeshed = typeshed
        self.env = env
        self.stdlib = stdlib
        self._names: dict[Path, set[str]] = {}
        self._located: dict[str, list[tuple[Path, Path]]] = {}
        self._answers: dict[tuple[str, str], bool] = {}

    def _roots(self, top: str) -> Iterator[tuple[Path, str]]:
        """(directory, top-level directory name) pairs that may describe ``top``."""
        if top in self.stdlib:
            yield self.typeshed / "stdlib", top
            return
        if self.env is not None:
            yield self.env.site_packages, top
            yield self.env.site_packages, f"{top}-stubs"
        for stubs in sorted((self.typeshed / "stubs").glob(f"*/{top}")):
            yield stubs.parent, top
        for stubs in sorted((self.typeshed / "stubs").glob(f"*/{top}.pyi")):
            yield stubs.parent, top

    def _files(self, module: str) -> list[tuple[Path, Path]]:
        """(file, root) of every source or stub of ``module``."""
        if module not in self._located:
            top, *rest = module.split(".")
            self._located[module] = [
                (candidate, root)
                for root, first in self._roots(top)
                for candidate in _module_files(root.joinpath(first, *rest))
                if candidate.is_file()
            ]
        return self._located[module]

    def _defined(self, path: Path, root: Path, depth: int = 0) -> set[str]:
        if path in self._names:
            return self._names[path]
        names: set[str] = self._names.setdefault(path, set())
        tree = None
        if path.stat().st_size <= _MAX_SOURCE_BYTES:
            tree = _parse(path.read_bytes())
        if tree is None:
            names.add("*")  # unreadable: nothing can be ruled out
            return names
        pending: list[ast.AST] = list(tree.body)
        while pending:
            node = pending.pop()
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                names.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.isidentifier():
                    names.add(node.value)  # __all__ entries and lazy-import tables
            else:
                if isinstance(node, ast.Import | ast.ImportFrom):
                    for alias in node.names:
                        if alias.name == "*" and isinstance(node, ast.ImportFrom):
                            names |= self._wildcard(path, root, node, depth)
                        else:
                            names.add(alias.asname or alias.name.split(".")[0])
                pending.extend(ast.iter_child_nodes(node))
        return names

    def _wildcard(self, path: Path, root: Path, node: ast.ImportFrom, depth: int) -> set[str]:
        if depth >= _MAX_WILDCARD_DEPTH:
            return {"*"}
        if node.level:
            directory = path.parent
            for _ in range(node.level - 1):
                directory = directory.parent
            base = directory.joinpath(*(node.module or "").split(".")) if node.module else directory
        else:
            base = root.joinpath(*(node.module or "").split("."))
            if not (base.is_dir() or base.parent.joinpath(f"{base.name}.pyi").is_file()):
                base = self.typeshed.joinpath("stdlib", *(node.module or "").split("."))
        for candidate in _module_files(base):
            if candidate.is_file():
                return self._defined(candidate, root, depth + 1)
        return {"*"}  # compiled or missing: it may export anything

    def _mentioned_in_package(self, top: str, symbol: str, compiled_only: bool) -> bool:
        """Whether the installed package mentions ``symbol`` anywhere (or cannot be ruled out)."""
        if self.env is None:
            return False
        package = self.env.site_packages / top
        files = package.rglob("*") if package.is_dir() else self.env.site_packages.glob(f"{top}.*")
        word = re.compile(rb"(?<![A-Za-z0-9])" + re.escape(symbol.encode()) + rb"(?![A-Za-z0-9])")
        total = 0
        for path in files:
            suffix = path.suffix
            if suffix not in ((".so", ".pyd") if compiled_only else (".so", ".pyd", ".py", ".pyi")):
                continue
            size = path.stat().st_size if path.is_file() else 0
            total += size
            if size > _MAX_SOURCE_BYTES or total > _MAX_PACKAGE_BYTES:
                return True
            if size and word.search(path.read_bytes()):
                return True
        return False

    def may_hold_module(self, package: str, name: str) -> bool:
        """True unless ``package.name`` is certainly not a module."""
        parts = [*package.split("."), name]
        top = parts[0]
        if not any(path.stem == "__init__" for path, _ in self._files(top)):
            return True  # a namespace, which other distributions extend, or a single file
        roots = [root / first for root, first in self._roots(top)]
        if top in self.stdlib:
            roots.append(Path(sysconfig.get_path("stdlib")) / top)
        for root in roots:
            base = root.joinpath(*parts[1:])
            if base.is_dir() or any(base.parent.glob(f"{name}.*")):
                return True
        # Some packages create submodules at run time, as six.moves is.
        return top not in self.stdlib and self._mentioned_in_package(top, name, compiled_only=False)

    def may_define(self, module: str, symbol: str) -> bool:
        """True unless the name is certainly not part of ``module``."""
        key = module, symbol
        if key not in self._answers:
            self._answers[key] = self._search(module, symbol)
        return self._answers[key]

    def _search(self, module: str, symbol: str) -> bool:
        files = self._files(module)
        if not files:
            return True
        for path, root in files:
            names = self._defined(path, root)
            if symbol in names or "*" in names:
                return True
            if path.stem == "__init__" and (
                (path.parent / symbol).is_dir() or any(path.parent.glob(f"{symbol}.*"))
            ):
                return True  # a submodule, possibly compiled
        top = module.split(".")[0]
        if top in self.stdlib or self.env is None:
            return False
        typed = (self.env.site_packages / top / "py.typed").is_file() or any(
            path.suffix == ".pyi" for path, _ in files
        )
        if not typed:
            dynamic = any(_DYNAMIC.search(path.read_text("utf-8", "replace")) for path, _ in files)
            if dynamic:
                return True
        return self._mentioned_in_package(top, symbol, compiled_only=typed)


class PyrightEngine:
    name = "pyright"

    def run(self, ctx: AnalysisContext) -> EngineResult[ApiData]:
        try:
            return self._run(ctx)
        except Exception as exc:  # engines must not raise; any bug here is INCOMPLETE
            return EngineResult(
                self.name, status=EngineStatus.CRASHED, detail=f"{type(exc).__name__}: {exc}"
            )

    def _targets(self, ctx: AnalysisContext) -> dict[str, bytes]:
        pr = ctx.mode is Scope.PR_DIFF
        targets = {}
        for path in ctx.analysed_files(tests=ctx.policy.includes_tests("PHR")):
            if ctx.language(path) != "python" or (pr and not ctx.changed_lines(path)):
                continue
            data = ctx.head.read(path)
            if data is not None and len(data) <= ctx.policy.limits.max_file_bytes:
                targets[path] = data
        return targets

    def _run(self, ctx: AnalysisContext) -> EngineResult[ApiData]:
        started = time.monotonic()

        def elapsed() -> int:
            return int((time.monotonic() - started) * 1000)

        targets = self._targets(ctx)
        if not targets:
            return EngineResult(
                self.name, status=EngineStatus.SKIPPED, detail="no Python file in scope"
            )
        tool = find_tool("pyright", exclude_under=ctx.repo)
        typeshed = _typeshed()
        if tool is None or typeshed is None:
            return EngineResult(
                self.name, status=EngineStatus.MISSING, detail="pyright is not installed"
            )
        listed = getattr(ctx.head, "links", None)
        links = tuple(listed()) if listed is not None else ()
        tracked = Tracked(ctx.repo, ctx.head.files(), links)
        env = find_environment(ctx.policy.registry.python_env, tracked)
        first_party = first_party_modules(ctx.head.files(), links)
        data = ApiData(
            checked_files=len(targets),
            unchecked_libraries=self._unchecked(ctx, targets, env, first_party),
            environment=env is not None,
        )
        suspects = self._suspects(ctx, targets, env, first_party, typeshed)
        version = importlib.metadata.version("pyright")
        if not suspects:
            return EngineResult(self.name, version=version, data=data, duration_ms=elapsed())
        if ctx.profile == "mcp":
            # Starting Pyright alone takes about a second, too much for this profile.
            names = sorted({f"{r.module}.{r.symbol}" for r in suspects})[:5]
            detail = f"the mcp profile does not confirm suspects: {', '.join(names)}"
            return EngineResult(
                self.name, status=EngineStatus.SKIPPED, detail=detail, duration_ms=elapsed()
            )
        with tempfile.TemporaryDirectory(prefix="caliper-pyright-") as scratch:
            root = Path(scratch).resolve()
            probes = self._project(root, suspects, env)
            proc = run_process(
                [tool, "--project", root / "pyrightconfig.json", "--outputjson"],
                root,
                ctx.policy.engine(self.name).timeout_s,
                env={
                    "PYRIGHT_PYTHON_IGNORE_WARNINGS": "1",
                    "PYRIGHT_PYTHON_FORCE_VERSION": "",
                    "PYRIGHT_PYTHON_PYLANCE_VERSION": "",
                },
            )
        duration = elapsed()
        if status := proc.failure_status:
            return EngineResult(
                self.name, status=status, detail=proc.stderr_text[:500], duration_ms=duration
            )
        files = len({name for name, _ in probes})
        document = self._report(proc.stdout, proc.returncode, files)
        if document is None:
            detail = f"exit {proc.returncode}: {(proc.stderr_text or proc.stdout_text)[:500]}"
            return EngineResult(
                self.name, status=EngineStatus.CRASHED, detail=detail, duration_ms=duration
            )
        data.symbols = self._confirmed(document, probes, targets)
        return EngineResult(self.name, version=version, data=data, duration_ms=duration)

    def _suspects(
        self,
        ctx: AnalysisContext,
        targets: dict[str, bytes],
        env: InstalledEnvironment | None,
        first_party: set[str],
        typeshed: Path,
    ) -> list[_Reference]:
        stdlib = import_data().stdlib
        definitions = _Definitions(typeshed, env, stdlib)
        suspects = []
        for path, source in targets.items():
            tree = _parse(source)
            if tree is None:
                continue
            for item in _FileReferences(tree).references(path):
                top = item.module.split(".")[0]
                if (
                    item.symbol.startswith("_")
                    or top in first_party
                    or (top not in stdlib and (env is None or not env.has_module(top)))
                    or not ctx.touches(path, item.line, item.line)
                    or self._optional(ctx, path, item.line)
                    or (
                        definitions.may_hold_module(item.module, item.symbol)
                        if item.kind == "module"
                        else definitions.may_define(item.module, item.symbol)
                    )
                ):
                    continue
                suspects.append(item)
        return suspects

    def _project(
        self, root: Path, suspects: list[_Reference], env: InstalledEnvironment | None
    ) -> dict[tuple[str, int], list[_Reference]]:
        """Lay out the temporary project; returns (file, line) to the references there."""
        (root / "files").mkdir()
        grouped: dict[tuple[str, ...], dict[str, list[_Reference]]] = {}
        for item in suspects:
            grouped.setdefault(item.imports, {}).setdefault(item.probe, []).append(item)
        probes = {}
        for number, (imports, lines) in enumerate(sorted(grouped.items())):
            name = f"f{number:05d}.py"
            source = [*imports, *sorted(lines)]
            (root / "files" / name).write_text("\n".join(source) + "\n", encoding="utf-8")
            for line, probe in enumerate(sorted(lines), start=len(imports) + 1):
                probes[name, line] = lines[probe]
        version = (env.python_version if env else "") or _PYTHON_VERSION
        # A valid virtual environment stops pyright from running a Python interpreter.
        library = root / "env" / "lib" / f"python{version}"
        library.mkdir(parents=True)
        if env is None:
            (library / "site-packages").mkdir()
        else:
            (library / "site-packages").symlink_to(env.site_packages, target_is_directory=True)
        config = {
            "include": ["files"],
            "exclude": [],
            "venvPath": ".",
            "venv": "env",
            "pythonVersion": version,
            "pythonPlatform": "Linux",
            "typeCheckingMode": "off",
            "useLibraryCodeForTypes": True,
            "reportAttributeAccessIssue": "error",
            "reportMissingImports": "error",
            "reportMissingModuleSource": "none",
        }
        (root / "pyrightconfig.json").write_text(json.dumps(config), encoding="utf-8")
        return probes

    def _report(self, output: bytes, code: int | None, files: int) -> dict[str, Any] | None:
        if code not in (0, 1):
            return None
        try:
            document = json.loads(output)
            if document["summary"]["filesAnalyzed"] < files:
                return None
            if not isinstance(document["generalDiagnostics"], list):
                return None
        except (ValueError, KeyError, TypeError):
            return None
        return document

    def _confirmed(
        self,
        document: dict[str, Any],
        probes: dict[tuple[str, int], list[_Reference]],
        targets: dict[str, bytes],
    ) -> list[UnknownSymbol]:
        symbols = set()
        for diagnostic in document["generalDiagnostics"]:
            message = str(diagnostic.get("message", "")).split("\n")[0]
            modules = diagnostic.get("rule") == "reportMissingImports"
            if modules:
                match = _UNRESOLVED_MODULE.match(message)
            elif diagnostic.get("rule") == "reportAttributeAccessIssue":
                match = _UNKNOWN_IMPORT.match(message) or _UNKNOWN_ATTRIBUTE.match(message)
            else:
                continue
            if not match:
                continue
            wanted = match["name"].rpartition(".")[2]
            name = Path(str(diagnostic.get("file", ""))).name
            for item in probes.get((name, diagnostic["range"]["start"]["line"] + 1), []):
                # An inner name of a chain is reported on its own probe, not on this one.
                if item.symbol != wanted or (item.kind == "module") != modules:
                    continue
                lines = targets[item.path].decode("utf-8", "replace").splitlines()
                snippet = lines[item.line - 1].strip()[:200] if item.line <= len(lines) else ""
                found = UnknownSymbol(
                    item.path, item.line, item.module, item.symbol, item.kind, snippet
                )
                symbols.add(found)
        return sorted(symbols, key=lambda s: (s.path, s.line, s.module, s.symbol))

    def _optional(self, ctx: AnalysisContext, path: str, line: int) -> bool:
        """An import inside ``try/except ImportError`` probes for the name."""
        module = ctx.head_module(path)
        return module is not None and any(i.optional and i.line == line for i in module.imports)

    def _unchecked(
        self,
        ctx: AnalysisContext,
        targets: dict[str, bytes],
        env: InstalledEnvironment | None,
        first_party: set[str],
    ) -> list[str]:
        data = import_data()
        missing = set()
        for path in targets:
            module = ctx.head_module(path)
            for item in module.imports if module else ():
                top = item.module.split(".")[0]
                if item.level or not top or item.optional:
                    continue
                if top in data.stdlib or top in first_party or top in data.host_modules:
                    continue
                if env is None or not env.has_module(top):
                    missing.add(top)
        return sorted(missing)
