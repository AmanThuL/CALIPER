"""Parse one source file into a :class:`ModuleIR`.

Malformed input never raises. Input outside the analysis budget (see
:func:`caliper.graph.syntax.check_budget`) raises ``TooComplexError``, which makes the
file unanalysable rather than the run endless.
"""

from __future__ import annotations

import re

from caliper.graph import python_frontend, syntax, ts_frontend
from caliper.graph.identifiers import resolve_names
from caliper.graph.ir import Lang, ModuleIR

_LANGUAGES: dict[str, Lang] = {
    ".py": "python",
    ".pyi": "python",
    ".pyw": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}


_TEST_FILE = re.compile(
    r"(^|/)(tests?|specs?|e2e|cypress|__tests__|testing|__mocks__)/"
    r"|(^|/)(test_[^/]*|[^/]*_test|conftest)\.pyi?$"
    r"|[._-](tests?|specs?|stories|cy|e2e)\.[cm]?[jt]sx?$"
)


def is_test_path(path: str) -> bool:
    """Whether a path is a test file by the usual conventions."""
    return _TEST_FILE.search(path) is not None


def is_declaration(path: str) -> bool:
    """Whether a file only declares types, so that none of it runs."""
    return path.endswith((".pyi", ".d.ts", ".d.mts", ".d.cts"))


def language_of(path: str) -> Lang | None:
    dot = path.rfind(".")
    return _LANGUAGES.get(path[dot:].lower()) if dot >= 0 else None


def grammar_for(path: str, lang: Lang) -> str:
    if lang == "typescript" and path.lower().endswith(".tsx"):
        return "tsx"
    return lang


def parse_imports(path: str, source: bytes, lang: Lang) -> ModuleIR:
    """Parse a module extracting only imports and the syntax tree (for ``import_graph``)."""
    grammar = grammar_for(path, lang)
    tree = syntax.parse_tree(grammar, source)
    syntax.check_budget(tree.root_node)
    has_syntax_error = tree.root_node.has_error
    if syntax.is_wreck(tree.root_node):
        tree = syntax.parse_tree(grammar, b"\n" * source.count(b"\n"))
    source, tree, aliases = resolve_names(grammar, source, tree)
    if lang == "python":
        imports = python_frontend.analyze_imports(tree, source)
    else:
        imports = ts_frontend.analyze_imports(tree, source, grammar)
    loc = source.count(b"\n") + bool(source and not source.endswith(b"\n"))
    return ModuleIR(
        path=path,
        lang=lang,
        source=source,
        loc=loc,
        sloc=0,
        functions=[],
        classes=[],
        imports=imports,
        public_symbols=[],
        code_lines=frozenset(),
        has_syntax_error=has_syntax_error,
        tree=tree,
        aliases=aliases,
    )


def parse_module(path: str, source: bytes, lang: Lang) -> ModuleIR:
    grammar = grammar_for(path, lang)
    tree = syntax.parse_tree(grammar, source)
    syntax.check_budget(tree.root_node)
    has_syntax_error = tree.root_node.has_error
    if syntax.is_wreck(tree.root_node):
        # There is no structure to query, and querying the remains takes quadratic time.
        tree = syntax.parse_tree(grammar, b"\n" * source.count(b"\n"))
    source, tree, aliases = resolve_names(grammar, source, tree)
    if lang == "python":
        parts = python_frontend.analyze(tree, source)
    else:
        parts = ts_frontend.analyze(tree, source, grammar, test=is_test_path(path))
    loc = source.count(b"\n") + bool(source and not source.endswith(b"\n"))
    return ModuleIR(
        path=path,
        lang=lang,
        source=source,
        loc=loc,
        sloc=len(parts.code_lines),
        functions=parts.functions,
        classes=parts.classes,
        imports=parts.imports,
        public_symbols=parts.public_symbols,
        code_lines=parts.code_lines,
        has_syntax_error=has_syntax_error,
        tree=tree,
        aliases=aliases,
    )
