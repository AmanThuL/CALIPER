"""Parse one source file into a :class:`ModuleIR`. Never raises on malformed input."""

from __future__ import annotations

from caliper.graph import python_frontend, syntax, ts_frontend
from caliper.graph.ir import Lang, ModuleIR

_LANGUAGES: dict[str, Lang] = {
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}


def language_of(path: str) -> Lang | None:
    dot = path.rfind(".")
    return _LANGUAGES.get(path[dot:].lower()) if dot >= 0 else None


def grammar_for(path: str, lang: Lang) -> str:
    if lang == "typescript" and path.lower().endswith(".tsx"):
        return "tsx"
    return lang


def parse_module(path: str, source: bytes, lang: Lang) -> ModuleIR:
    grammar = grammar_for(path, lang)
    tree = syntax.parse_tree(grammar, source)
    if lang == "python":
        parts = python_frontend.analyze(tree, source)
    else:
        parts = ts_frontend.analyze(tree, source, grammar)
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
        has_syntax_error=tree.root_node.has_error,
        tree=tree,
    )
