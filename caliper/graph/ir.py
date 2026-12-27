"""Language-neutral intermediate representation produced by the tree-sitter frontends."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

Lang = Literal["python", "typescript", "javascript"]


@dataclass(frozen=True)
class FunctionIR:
    qualname: str
    name: str
    start_line: int
    end_line: int
    sloc: int
    cognitive: int
    nesting: int
    params: int
    is_public: bool
    is_method: bool
    decorators: tuple[str, ...]


@dataclass(frozen=True)
class ClassIR:
    qualname: str
    name: str
    start_line: int
    end_line: int
    is_public: bool
    bases: tuple[str, ...]


@dataclass(frozen=True)
class ImportIR:
    module: str
    names: tuple[str, ...]
    level: int
    line: int
    type_only: bool  # TYPE_CHECKING block or `import type`
    in_function: bool  # deferred import
    optional: bool  # inside try/except ImportError, or `import_module("name")`


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    line: int


@dataclass(frozen=True)
class Alias:
    """An identifier written differently from the name the language uses for it."""

    line: int
    written: str
    name: str


# Literals that the grammar splits into delimiters and fragments are kept whole,
# so that token-based clone detection can normalise them as one literal.
_ATOMIC = frozenset({"string", "template_string", "regex"})
_INTERPOLATION = frozenset({"interpolation", "template_substitution"})


@dataclass
class ModuleIR:
    path: str
    lang: Lang
    source: bytes  # with every alias replaced by its name; `tree` belongs to this text
    loc: int
    sloc: int
    functions: list[FunctionIR]
    classes: list[ClassIR]
    imports: list[ImportIR]
    public_symbols: list[str]
    code_lines: frozenset[int]
    has_syntax_error: bool
    tree: object  # tree_sitter.Tree, for metric-specific queries
    aliases: tuple[Alias, ...] = ()
    _facts: dict[str, Any] = field(default_factory=dict, init=False, repr=False, compare=False)

    def fact[T](self, name: str, make: Callable[[ModuleIR], T]) -> T:
        """What ``make`` works out from this module alone, computed once.

        A module may outlive the run and serve both sides of a change, so a fact must not
        depend on anything else, and nobody may change it.
        """
        if name not in self._facts:
            self._facts[name] = make(self)
        return self._facts[name]

    def raw_tokens(self) -> Iterator[tuple[str, str, int]]:
        """Leaf ``(kind, text, line)`` tuples without allocating ``Token`` objects."""
        tree: Any = self.tree
        cursor = tree.walk()
        code_lines = self.code_lines
        while True:
            node = cursor.node
            kind = node.type
            atomic = kind in _ATOMIC and not any(c.type in _INTERPOLATION for c in node.children)
            descend = False
            if kind in ("comment", "hash_bang_line"):
                pass
            elif atomic or node.child_count == 0:
                line = node.start_point[0] + 1
                # A string on a line that holds no code is a docstring.
                if node.end_byte > node.start_byte and (kind != "string" or line in code_lines):
                    text = node.text.decode("utf-8", "replace")
                    if not text.isspace():
                        yield (kind, text, line)
            else:
                descend = True
            if descend and cursor.goto_first_child():
                continue
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return

    def tokens(self) -> list[Token]:
        """Leaf tokens in document order, without comments, docstrings or whitespace."""
        return [Token(kind, text, line) for kind, text, line in self.raw_tokens()]

    def _iter_tokens(self) -> Iterator[Token]:
        for kind, text, line in self.raw_tokens():
            yield Token(kind, text, line)


@dataclass(frozen=True)
class Unresolved:
    """An import of local code whose target is missing or only guessed."""

    source: str  # importing path
    item: ImportIR
    targets: tuple[str, ...]  # paths it probably leads to; they need not exist


@dataclass
class ImportGraph:
    modules: dict[str, str]  # module id -> path
    edges: dict[str, set[str]]  # runtime imports only; these form cycles
    edge_lines: dict[tuple[str, str], int]  # covers edges and type_edges
    external: dict[str, list[tuple[str, ImportIR]]]  # top-level external name -> (path, import)
    # Edges that exist only for the type checker: visible to layer rules, ignored by cycles.
    type_edges: dict[str, set[str]] = field(default_factory=dict)
    # Members of `edges` whose every import is function-level.
    deferred_edges: set[tuple[str, str]] = field(default_factory=set)
    # The statements behind every edge, each with only the names that reach the target.
    uses: dict[tuple[str, str], list[ImportIR]] = field(default_factory=dict)
    unresolved: list[Unresolved] = field(default_factory=list)
    unread_configs: set[str] = field(default_factory=set)  # too large, too deep or malformed

    def all_edges(self) -> dict[str, set[str]]:
        """Runtime and type-only edges together, for layer and boundary rules."""
        merged = {source: set(targets) for source, targets in self.edges.items()}
        for source, targets in self.type_edges.items():
            merged.setdefault(source, set()).update(targets)
        return merged
