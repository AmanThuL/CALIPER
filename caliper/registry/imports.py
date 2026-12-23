"""Imports that no manifest explains, as candidates to look up.

An import name is not a distribution name, so an import that resolves nowhere is a
question for a person, never proof that a package was invented.
"""

from __future__ import annotations

import ast
import posixpath
import re
import warnings
from collections.abc import Callable, Iterable, Iterator
from functools import cached_property
from typing import Any

from packaging.utils import canonicalize_name

from caliper.graph import python_frontend, ts_frontend
from caliper.graph.frontend import grammar_for, language_of
from caliper.graph.imports import build_import_graph
from caliper.graph.ir import ImportIR, ModuleIR
from caliper.ingest.context import AnalysisContext
from caliper.ingest.manifest_model import JSR_SCOPE
from caliper.ingest.manifests import Ecosystem, Manifests, valid_name
from caliper.ingest.projects import is_fixture, is_inside
from caliper.ingest.snapshot import Snapshot
from caliper.registry.coverage import listed
from caliper.registry.evidence import (
    NOTHING,
    Candidate,
    Evidence,
    Explainer,
    Location,
    Place,
    Strength,
)
from caliper.registry.names import (
    InstalledEnvironment,
    Tracked,
    affinity,
    first_party_modules,
    import_data,
    npm_package_of,
    popular_modules,
)

__all__ = ["ImportCollector", "spellings"]

_PATH_EDITS = frozenset({"path", "modules", "meta_path"})
_IMPORT_NODES = frozenset(
    {
        "import_statement",
        "import_from_statement",
        "future_import_statement",
        "export_statement",
        "import_require_clause",
        "call_expression",
    }
)
# A generator writes the module from a file that is in the repository.
_GENERATED = (
    (re.compile(r"^(.*)_pb2(?:_grpc)?$"), ".proto"),
    (re.compile(r"^(.*)_rc$"), ".qrc"),
    (re.compile(r"^ui_(.*)$"), ".ui"),
)
_PACKAGE_JSON_MARKERS = ("moduleNameMapper", "_moduleAliases", "module-resolver")
_IMPORT_MAPS = ("import_map.json", "importmap.json", "deno.json", "deno.jsonc")
_MAX_VARIANT_NAME = 40
_ADDED_PATH = Evidence(Strength.NEW, "this change adds a path of that name")
_INSTALLED = re.compile(r"(?:^|/)(?:node_modules|site-packages)/")


def spellings(ecosystem: Ecosystem, name: str) -> list[str]:
    """The likeliest distributions of a module called ``name``, other than itself."""
    if ecosystem == "npm":
        return [f"@types/{name}"] if not name.startswith("@") else []
    if len(name) > _MAX_VARIANT_NAME:
        return []
    found = {f"python-{name}", f"{name}-python", f"py-{name}", f"py{name}", f"{name}-py"}
    if name.startswith("py") and len(name) > 4 and name[2].isalnum():
        found.add(f"py-{name[2:]}")
    return sorted(found)


def _statement_ends(module: ModuleIR) -> dict[int, int]:
    """First line of each statement that can import something, to its last line."""
    found: dict[int, int] = {}
    tree: Any = module.tree
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type in _IMPORT_NODES:
            start, end = node.start_point[0] + 1, node.end_point[0] + 1
            # `require(...)` starts too many other calls to tell; its first line counts.
            if node.type != "call_expression" or node.child(0).type == "import":
                found[start] = max(end, found.get(start, end))
        pending.extend(node.children)
    return found


class _PythonFile:
    """Where one file imports only under a condition, and whether it edits the search path."""

    def __init__(self, source: bytes) -> None:
        self.conditional: set[int] = set()
        self.edits_path = False
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # invalid escapes in analysed code
                tree = ast.parse(source)
            for node in ast.walk(tree):
                self._visit(node)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return

    def _visit(self, node: ast.AST) -> None:
        if (
            isinstance(node, ast.Attribute)
            and node.attr in _PATH_EDITS
            and isinstance(node.value, ast.Name)
            and node.value.id == "sys"
        ):
            self.edits_path = True
        always = isinstance(node, ast.If) and isinstance(node.test, ast.Constant)
        if isinstance(node, ast.If | ast.Match | ast.ExceptHandler) and not always:
            self.conditional.update(
                child.lineno
                for child in ast.walk(node)
                if isinstance(child, ast.Import | ast.ImportFrom)
            )


class ImportCollector:
    """Finds the new imports of the files in scope that nothing known provides."""

    def __init__(
        self,
        ctx: AnalysisContext,
        scoped: Iterable[str],
        explainer: Explainer,
        env: InstalledEnvironment | None,
        tracked: Tracked,
        *,
        exempt: Callable[[Ecosystem, str], bool],
        note: Callable[[str, str], None],
    ) -> None:
        self.ctx = ctx
        self.scoped = list(scoped)
        self.explainer = explainer
        self.head: Manifests = explainer.head
        self.base = explainer.base
        self.env = env
        self.tracked = tracked
        self.exempt = exempt
        self.note = note
        self.data = import_data()
        # What a committed environment holds is not the repository's own code.
        self.files = [p for p in ctx.head.files() if not _INSTALLED.search(p)]
        self.links = _links(ctx.head)
        known = (explainer.base or explainer.head).local_names
        self.packages = [p for p in self.head.packages if (p.ecosystem, p.name) in known]
        self.packages_added = self.head.packages.difference(self.packages)
        self._python_files: dict[str, _PythonFile] = {}
        self._ends: dict[str, dict[int, int]] = {}

    @property
    def _pr(self) -> bool:
        return self.base is not None

    def collect(self) -> Iterator[Candidate]:
        self._unchecked()
        yield from self._python()
        yield from self._npm()

    # -- shared --------------------------------------------------------------

    def _is_new(self, path: str, item: ImportIR) -> bool:
        if not self._pr:
            return True
        if path not in self._ends:
            module = self.ctx.head_module(path)
            self._ends[path] = _statement_ends(module) if module else {}
        return self.ctx.touches(path, item.line, self._ends[path].get(item.line, item.line))

    def _names_at_base(
        self,
        wanted: set[str],
        languages: tuple[str, ...],
        name_of: Callable[[ImportIR], str | None],
    ) -> set[str]:
        """The ``wanted`` names that some file already imported before the change."""
        found: set[str] = set()
        if self.ctx.base is None or not self._pr:
            return found
        for path in self.ctx.base_source_files():
            if found == wanted:
                break
            if self.ctx.language(path) not in languages:
                continue
            data = self.ctx.base.read(path) or b""
            if not any(name.encode() in data for name in wanted - found):
                continue
            module = self.ctx.base_module(path)
            found.update(
                name
                for item in (module.imports if module else ())
                if (name := name_of(item)) in wanted and name is not None
            )
        return found

    def _candidate(
        self,
        ecosystem: Ecosystem,
        name: str,
        module: str,
        sites: list[tuple[str, ImportIR]],
        shared: Iterable[Evidence] = (),
    ) -> Candidate:
        found = Candidate(ecosystem, name, imported_as=module)
        private = []
        for path, item in sites:
            manifest = self.explainer.layout.nearest(path, ecosystem)
            evidence = (
                self._guard(path, item),
                self.explainer.index_evidence(ecosystem, manifest),
                *shared,
            )
            private.append(self.explainer.is_private(ecosystem, manifest))
            found.places.append(Place(Location(path, item.line), evidence))
        found.private = all(private)
        return found

    def _guard(self, path: str, item: ImportIR) -> Evidence:
        """Why this import alone proves nothing. A new guard is only a reason to look."""
        if self.ctx.is_test(path) or is_fixture(path):
            reason = "only tests import it, and tests create modules at run time"
            return Evidence(Strength.KNOWN, reason)
        if item.optional:
            reason = "the import is guarded against failure"
        elif item.type_only:
            reason = "the import is for type checking only"
        elif self.ctx.language(path) == "python":
            if path not in self._python_files:
                self._python_files[path] = _PythonFile(self.ctx.head.read(path) or b"")
            facts = self._python_files[path]
            if facts.edits_path:
                reason = "the importing file changes where modules are found"
            elif item.line in facts.conditional:
                reason = "the import is conditional, so the module may be optional"
            else:
                return NOTHING
        elif item.in_function:
            reason = "the import is deferred, so the module may be optional"
        else:
            return NOTHING
        return Evidence(Strength.NEW if self._pr else Strength.KNOWN, reason)

    def _unchecked(self) -> None:
        """Note the new imports that nobody can look up."""
        computed, foreign = [], []
        for path in self.scoped:
            module = None if self.ctx.is_test(path) else self.ctx.head_module(path)
            if module is None:
                continue
            root = module.tree.root_node  # type: ignore[attr-defined]
            if module.lang == "python":
                lines = python_frontend.computed_imports(root)
            else:
                lines = ts_frontend.computed_imports(root, grammar_for(path, module.lang))
            computed += [f"{path}:{n}" for n in lines if self.ctx.touches(path, n, n)]
            foreign += [i.module for i in module.imports if _on_jsr(i) and self._is_new(path, i)]
        if foreign:
            self.note("JSR_IMPORT_NOT_CHECKED", f"jsr.io was not asked about {listed(foreign)}")
        if computed:
            self.note(
                "IMPORT_NAME_COMPUTED",
                f"{len(computed)} import(s) compute the name of the module, so neither its package "
                f"nor its layer was checked: {listed(computed)}",
            )

    @cached_property
    def _paths_before(self) -> set[str]:
        """Names that the paths of the base explain, or those of a whole tree."""
        if self.ctx.base is None or not self._pr:
            return self._path_names(self.files, self.links)
        files = [p for p in self.ctx.base.files() if not _INSTALLED.search(p)]
        return self._path_names(files, _links(self.ctx.base))

    def _path_names(self, files: Iterable[str], links: Iterable[str]) -> set[str]:
        files = list(files)
        scripts = {
            p.rsplit("/", 1)[-1].split(".")[0]
            for p in files
            if language_of(p) in ("typescript", "javascript")
        }
        return first_party_modules(files, links) | scripts

    # -- Python --------------------------------------------------------------

    def _python(self) -> Iterator[Candidate]:
        with_source = self._modules_with_source()
        bare = first_party_modules(self.files, self.links) - with_source
        added = {p.name.replace("-", "_") for p in self.packages_added}
        added = (added | bare) - self._paths_before
        hand_declared = {
            d.name for d in self.head.declarations if d.ecosystem == "pypi" and not d.constraint
        } | self.head.foreign_names
        unknown: dict[str, list[tuple[str, ImportIR]]] = {}
        for path in self.scoped:
            module = self.ctx.head_module(path) if self.ctx.language(path) == "python" else None
            for item in module.imports if module else ():
                top = item.module.split(".")[0]
                if item.level or not top or top in self.data.stdlib | self.data.host_modules:
                    continue
                if top in with_source or not valid_name(top, "pypi"):
                    continue
                if self._generated(path, item, top):
                    continue
                if top in bare - added:
                    if self._is_new(path, item):
                        self.note(
                            "IMPORT_MATCHES_DIRECTORY",
                            f"{top} was taken for a directory of the repository without Python "
                            "source",
                        )
                    continue
                if not self._provided(path, item, top, hand_declared):
                    unknown.setdefault(top, []).append((path, item))
        yield from self._python_candidates(unknown, added)

    def _python_candidates(
        self, unknown: dict[str, list[tuple[str, ImportIR]]], added: set[str]
    ) -> Iterator[Candidate]:
        new = {
            top: sites
            for top, uses in unknown.items()
            if (sites := [s for s in uses if self._is_new(*s)])
        }
        before = self._names_at_base(
            set(new), ("python",), lambda i: None if i.level else i.module.split(".")[0]
        )
        for top, sites in sorted(new.items()):
            name = str(canonicalize_name(top))
            if top in before or self.exempt("pypi", name):
                continue
            shared = [_ADDED_PATH] if top in added else []
            candidate = self._candidate("pypi", name, top, sites, shared)
            candidate.providers = self._possible_providers(top)
            yield candidate

    def _modules_with_source(self) -> set[str]:
        found = set(self.head.modules)
        sources = [
            p for p in self.files if p.endswith((".py", ".pyi", ".pyx", ".pxd", ".so", ".pyd"))
        ]
        found |= first_party_modules(sources, self.links)
        return found | {p.name.replace("-", "_") for p in self.packages}

    def _generated(self, path: str, item: ImportIR, top: str) -> bool:
        for pattern, suffix in _GENERATED:
            if not (match := pattern.match(top)):
                continue
            wanted = f"{match.group(1)}{suffix}".lower()
            names = (posixpath.basename(p).lower().replace("-", "_") for p in self.files)
            if wanted in names:
                return True
            # The .proto files of others are often fetched when the project is built.
            if suffix == ".proto" and self._is_new(path, item):
                self.note(
                    "GENERATED_IMPORT_NOT_CHECKED",
                    f"{top} was taken for code generated from a .proto file, which is not in the "
                    "repository",
                )
            return suffix == ".proto"
        return False

    def _provided(self, path: str, item: ImportIR, top: str, declared: set[str]) -> bool:
        if self.env is not None and self.env.has_module(top):
            return True
        full = [item.module, *(f"{item.module}.{name}" for name in item.names)]
        if any(self.data.distributions_for(module) for module in full):
            return True
        if top in self.data.namespaces:
            prefix = f"{canonicalize_name(top)}-"
            if not any(d.startswith(prefix) or d == top for d in declared) and self._is_new(
                path, item
            ):
                self.note(
                    "NAMESPACE_IMPORT_NOT_CHECKED",
                    f"many packages share the namespace {top}, and no declared one is known to "
                    f"provide {item.module}",
                )
            return True
        return top in popular_modules().modules or canonicalize_name(top) in declared

    def _possible_providers(self, top: str) -> dict[str, Evidence]:
        """Dependencies whose import names nobody can tell, so they might ship ``top``.

        Names are known from the installed metadata, the curated table and the list of
        popular projects; modules any of those record are already ``_provided``.
        """
        installed = self.env.distributions if self.env else {}
        known = popular_modules().by_distribution.keys() | self.data.providers
        before = self.base if self.base is not None else self.head
        earlier = _hand_declared(before)
        found = {}
        for name in _hand_declared(self.head):
            if name in known or installed.get(name):
                continue
            related = affinity(top, name)
            # In a scan, any dependency nobody knows is a plausible source.
            strong = name in earlier and (related or not self._pr)
            strength = Strength.KNOWN if strong else Strength.NEW
            found[name] = Evidence(strength, f"the dependency {name} may provide this module")
        return found

    # -- JavaScript and TypeScript -------------------------------------------

    def _npm(self) -> Iterator[Candidate]:
        languages = ("typescript", "javascript")
        scripts = [
            p
            for p in self.files
            if self.ctx.language(p) in languages and not self.ctx.is_excluded(p)
        ]
        scoped = set(self.scoped)
        if not scoped.intersection(scripts):
            return
        graph = build_import_graph(
            scripts,
            lambda p: self.ctx.head_module(p) if p in scoped else None,
            read=self.ctx.head.read,
        )
        declared = self.head.names("npm") | self.head.aliases
        declared |= {p.name for p in self.packages if p.ecosystem == "npm"}
        new: dict[str, list[tuple[str, ImportIR]]] = {}
        for external, uses in sorted(graph.external.items()):
            name = npm_package_of(external)
            if (
                name is None
                or name in declared
                or name in self.data.node_builtins | self.data.node_host_modules
                or name.startswith(JSR_SCOPE)
                or external.startswith(self.data.virtual_prefixes)
                or self.exempt("npm", name)
            ):
                continue
            sites = [
                (path, item)
                for path, item in uses
                if self._is_new(path, item) and not self._installed(name, path, declared)
            ]
            if sites:
                new[name] = sites
        before = self._names_at_base(set(new), languages, lambda i: npm_package_of(i.module))
        configs = self._alias_configs() if new else []
        shared = NOTHING
        if not any(posixpath.basename(p) == "package.json" for p in self.files):
            strength = Strength.NEW if self._pr else Strength.KNOWN
            shared = Evidence(strength, "the repository has no package.json")
        before_change = {part.lower() for part in self._paths_before}
        first_party = {part.lower() for part in self._path_names(self.files, self.links)}
        for name, sites in sorted(new.items()):
            if name in before:
                continue
            evidence = [shared]
            top = name.lstrip("@").split("/")[0].lower()
            if top in first_party & before_change:
                evidence.append(Evidence(Strength.KNOWN, "it matches a path in the repository"))
            elif top in first_party:
                evidence.append(_ADDED_PATH)
            for path, _ in sites:
                manifest = self.explainer.layout.nearest(path, "npm")
                evidence.append(self.explainer.scope_evidence(name, manifest, "npm"))
                evidence.append(self._alias_evidence(name, path, configs))
            yield self._candidate("npm", name, name, sites, evidence)

    def _installed(self, name: str, path: str, declared: set[str]) -> bool:
        types = f"@types/{name.lstrip('@').replace('/', '__')}"
        if types in declared and self.ctx.language(path) == "typescript":
            return True
        layout = self.explainer.layout
        manifest = layout.nearest(path, "npm")
        members = [p for p in self.packages_added if (p.ecosystem, p.name) == ("npm", name)]
        if any(layout.together(p.path, manifest, "npm") for p in members):
            return True
        parts = path.split("/")[:-1]
        for size in range(len(parts) + 1):
            folder = self.ctx.repo.joinpath(*parts[:size], "node_modules", name)
            if folder.is_dir() and not self.tracked.holds(folder):
                return True
        return False

    def _alias_configs(self) -> list[tuple[str, bytes, bytes]]:
        """Files that rewrite bare import specifiers: path, text and text at base."""
        found = []
        for path in self.files:
            markers = self._alias_markers(path)
            if markers is None or self.ctx.is_excluded(path):
                continue
            text = self.ctx.head.read(path) or b""
            if any(m.encode() in text for m in markers):
                old = self.ctx.base_path(path) if self._pr else path
                before = self.ctx.base if self._pr else self.ctx.head
                found.append((path, text, (before.read(old) if before and old else None) or b""))
        return found

    def _alias_evidence(
        self, name: str, path: str, configs: list[tuple[str, bytes, bytes]]
    ) -> Evidence:
        """A configuration above ``path`` that names the package or its scope as an alias."""
        found = NOTHING
        word = re.compile(rb"(?<![\w-])" + re.escape(name.split("/")[0]).encode() + rb"(?![\w-])")
        for config, text, before in configs:
            if is_inside(path, posixpath.dirname(config)) and word.search(text):
                reason = f"{config} may define it as an alias"
                if word.search(before):
                    return Evidence(Strength.KNOWN, reason)
                found = Evidence(Strength.NEW, reason)
        return found

    def _alias_markers(self, path: str) -> tuple[str, ...] | None:
        """Texts of which one must be in the file, None for a file that defines no alias."""
        filename = posixpath.basename(path)
        if filename in _IMPORT_MAPS:
            return ("",)
        if filename == "package.json":
            return _PACKAGE_JSON_MARKERS
        return self.data.alias_markers if filename in self.data.alias_config_files else None


def _on_jsr(item: ImportIR) -> bool:
    return item.module.startswith(("jsr:", JSR_SCOPE))


def _links(snapshot: Snapshot) -> tuple[str, ...]:
    links = getattr(snapshot, "links", None)
    return tuple(links()) if links is not None else ()


def _hand_declared(manifests: Manifests) -> set[str]:
    return {
        d.name
        for d in manifests.declarations
        if d.ecosystem == "pypi" and not d.locked and not d.constraint
    } | manifests.foreign_names
