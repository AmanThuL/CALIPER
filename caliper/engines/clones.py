"""Native Type 1 and Type 2 token clone detection over the parsed modules.

Every window of ``min_tokens`` tokens that occurs twice without overlapping itself is
duplicated; the union of those windows is the union of all clones, so no line can be
counted twice. Two streams are compared per file: the tokens as written (Type 1) and
with identifiers and literals normalised (Type 2).

Three rules keep boilerplate from matching:

* Import statements are left out.
* Runs that repeat a short unit (data tables, field assignments, argument lists) are
  collapsed, so they are not long enough to match.
* A normalised (Type 2) window only counts if at least a quarter of its tokens are on
  lines that do something (:mod:`caliper.engines.logic`). A window of declarations or
  data therefore has to match as written: tables with different content are not clones,
  a copied table is.

The report also holds the optional Type 3 stage: functions whose normalised syntax
trees are nearly identical. It only feeds the score.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from itertools import accumulate
from operator import itemgetter
from typing import TYPE_CHECKING, Any

from caliper._version import __version__
from caliper.engines.base import EngineResult, EngineStatus
from caliper.engines.logic import logic_lines
from caliper.engines.staging import ECMA, source_files
from caliper.graph import syntax
from caliper.graph.frontend import grammar_for
from caliper.graph.ir import ModuleIR
from caliper.schema.v1_1 import Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["CloneEngine", "ClonePair", "CloneReport", "Region"]

_LANGUAGES = ("python", *ECMA)

# A run repeating a unit of at most _MAX_PERIOD tokens keeps only its first two units.
_GRAM = 8
_MAX_PERIOD = 32
_POSITION = (1 << 32) - 1

# Share of a Type 2 window that has to be on logic lines.
_LOGIC_SHARE = 0.25

_STRINGS = frozenset(
    {
        "string", "string_start", "string_content", "string_end", "string_fragment",
        "escape_sequence", "template_string", "regex", "jsx_text",
    }
)  # fmt: skip
_NUMBERS = frozenset({"integer", "float", "number"})

_PYTHON_IMPORTS = "[(import_statement) (import_from_statement) (future_import_statement)] @import"
_ECMA_IMPORTS = """
(import_statement) @import
(export_statement source: (_)) @import
((lexical_declaration (variable_declarator value: (call_expression function: (identifier) @_f)))
  @import (#eq? @_f "require"))
"""

# Type 3: functions are compared by their normalised subtrees.
_SIMILARITY = 0.8
_SUBTREE_NODES = 3
_ANCHOR_NODES = 8
_ANCHOR_POSTINGS = 64
_PY_FUNCTION = "(function_definition) @function"
_ECMA_FUNCTION = (
    "[(function_declaration) (method_definition) (arrow_function) (function_expression)] @function"
)

# mcp profile: unchanged files are only compared if they resemble the added code.
_SHINGLE_LINES = 4
_SHINGLE_CHARS = 40
_MCP_CANDIDATES = 40
_SHAPE_BYTES = 4  # memory of the windows of a file per byte of source
_STRING_TEXT = re.compile(rb""""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`]*`""")
_NUMBER_TEXT = re.compile(rb"\b\d[\w.]*")
_NAME_TEXT = re.compile(
    rb"\b(?!(?:and|async|await|break|case|catch|class|const|continue|def|del|elif|else|except"
    rb"|export|finally|for|from|function|global|if|import|in|is|let|new|not|or|pass|raise|return"
    rb"|try|var|while|with|yield)\b)[A-Za-z_$][\w$]*"
)
_BLANKS = re.compile(rb"[ \t\r]+")

# Lossless PR_DIFF candidate pre-filter (gate profile on large repos).
_PREFILTER_MIN_OTHERS = 100
_ANCHOR_LEN = 12
_UNSAFE_BYTES = (b'f"', b"f'", b'F"', b"F'", b"${", b"\\u")
_WORD_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_PY_KEYWORDS = frozenset(
    {
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
        "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
        "try", "while", "with", "yield",
    }
)  # fmt: skip
_ECMA_KEYWORDS = frozenset(
    {
        "as", "async", "await", "break", "case", "catch", "class", "const", "continue",
        "debugger", "default", "delete", "do", "else", "enum", "export", "extends", "false",
        "finally", "for", "from", "function", "if", "implements", "import", "in", "instanceof",
        "interface", "let", "new", "null", "of", "package", "private", "protected", "public",
        "return", "static", "super", "switch", "this", "throw", "true", "try", "type", "typeof",
        "undefined", "var", "void", "while", "with", "yield",
    }
)  # fmt: skip
_PY_LEX = re.compile(
    rb"#[^\n]*"
    rb'|[rRbBuU]{0,2}(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\')'
    rb"|\b\d[\w.]*"
    rb"|[A-Za-z_]\w*"
    rb"|\*\*=|//=|<<=|>>=|\*\*|//|<<|>>|==|!=|<=|>=|->|:=|[+\-*/%&|^@]="
    rb"|[^\s]"
)
_ECMA_LEX = re.compile(
    rb"//[^\n]*|/\*[\s\S]*?\*/"
    rb'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`'
    rb"|\b\d[\w.]*"
    rb"|[A-Za-z_$][\w$]*"
    rb"|===|!==|>>>=|>>>|<<=|>>=|&&=|\|\|=|\?\?=|=>|\.\.\.|==|!=|<=|>=|<<|>>|&&|\|\||\?\?|\?\.|\+\+|--|[+\-*/%&|^]="
    rb"|[^\s]"
)
_IDENT_MARKER = b"\x01"
_STR_MARKER = b"\x02"
_NUM_MARKER = b"\x03"
_ANCHOR_SEP = b"\x00"


@dataclass(frozen=True, order=True)
class Region:
    path: str
    start_line: int
    end_line: int


@dataclass(frozen=True, order=True)
class ClonePair:
    first: Region
    second: Region
    tokens: int


@dataclass
class CloneReport:
    pairs: list[ClonePair] = field(default_factory=list)
    """Clone pairs with at least one side in scope."""
    duplicated: dict[str, set[int]] = field(default_factory=dict)
    """Lines of files in scope that belong to a token clone."""
    new: dict[str, set[int]] = field(default_factory=dict)
    """PR_DIFF: added lines of duplication that did not exist at base."""
    semantic_pairs: list[ClonePair] = field(default_factory=list)
    semantic: dict[str, set[int]] = field(default_factory=dict)
    """Type 3 lines that are not token clone lines."""
    compared_files: int = 0
    detector: str = "native"
    corpus: _Corpus | None = field(default=None, repr=False, compare=False)

    def with_exact_pairs(self, pairs: Sequence[ClonePair], detector: str) -> CloneReport:
        """Add the Type 1 pairs of an external detector, judged like the native ones."""
        corpus = self.corpus
        assert corpus is not None
        found = _Found()
        for pair in pairs:
            corpus.add_external(found, pair)
        merged = replace(
            self,
            pairs=_distinct([*self.pairs, *found.pairs]),
            duplicated=_union(self.duplicated, found.lines(corpus)),
            new=_union(self.new, corpus.new_lines(found)),
            detector=detector,
        )
        merged.semantic = {
            path: lines - merged.duplicated.get(path, set())
            for path, lines in merged.semantic.items()
        }
        return merged


@dataclass(slots=True)
class _Stream:
    path: str
    norm: str
    """One character per token, identifiers and literals normalised."""
    lines: list[int]
    exact: str
    exact_at: list[int]
    """For each character of ``exact``, its token index."""
    renamed: str
    renamed_at: list[int]


@dataclass
class _Found:
    covered: dict[str, set[int]] = field(default_factory=dict)  # path -> token indices
    pairs: list[ClonePair] = field(default_factory=list)
    # Windows on added lines, by the stream they are counted in: key -> (path, token indices).
    renamed_new: dict[str, list[tuple[str, Sequence[int]]]] = field(default_factory=dict)
    exact_new: dict[str, list[tuple[str, Sequence[int]]]] = field(default_factory=dict)

    def lines(self, corpus: _Corpus) -> dict[str, set[int]]:
        return {
            path: {corpus.head[path].lines[i] for i in tokens}
            for path, tokens in sorted(self.covered.items())
        }


def _compress(text: str) -> list[int]:
    """Token indices that remain after collapsing runs of a repeated unit."""
    size = len(text)
    dropped = bytearray(size)
    last: dict[str, int] = {}
    start = period = 0

    def collapse(stop: int) -> None:
        # text[start - period : stop + _GRAM - 1] repeats with this period.
        end = stop + _GRAM - 1
        if period and end - (start - period) >= 3 * period:
            dropped[start + period : end] = b"\1" * (end - start - period)

    for index in range(size - _GRAM + 1):
        gram = text[index : index + _GRAM]
        distance = index - last.get(gram, -_MAX_PERIOD - 1)
        last[gram] = index
        if distance > _MAX_PERIOD:
            distance = 0
        if distance != period:
            collapse(index)
            start, period = index, distance
    collapse(size - _GRAM + 1)
    return [i for i in range(size) if not dropped[i]]


def _import_lines(module: ModuleIR) -> set[int]:
    grammar = grammar_for(module.path, module.lang)
    pattern = _PYTHON_IMPORTS if module.lang == "python" else _ECMA_IMPORTS
    tree: Any = module.tree
    found = syntax.captures(grammar, pattern, tree.root_node)
    return {
        line
        for node in found.get("import", ())
        for line in range(syntax.start_line(node), syntax.end_line(node) + 1)
    }


class _Corpus:
    """Token streams of the compared files, at head and (for changed files) at base."""

    def __init__(self, ctx: AnalysisContext, min_tokens: int) -> None:
        self.ctx = ctx
        self.k = min_tokens
        self.ids: dict[str, str] = {"\0name": "\1", "\0string": "\2", "\0number": "\3"}
        self.shapes: dict[str, str] = {}  # token kind -> normalised character, "" to keep
        self.head: dict[str, _Stream] = {}
        self.base: list[_Stream] = []
        self.unchanged: list[_Stream] = []
        self.changed: list[_Stream] = []

    def _shape(self, kind: str) -> str:
        if kind.endswith(("identifier", "identifier_pattern")):
            return self.ids["\0name"]
        if kind in _STRINGS:
            return self.ids["\0string"]
        return self.ids["\0number"] if kind in _NUMBERS else ""

    def stream(self, module: ModuleIR) -> _Stream:
        skipped = _import_lines(module)
        ids, shapes = self.ids, self.shapes
        raw: list[str] = []
        norm: list[str] = []
        lines: list[int] = []
        for kind, text, line in module.raw_tokens():
            if line in skipped:
                continue
            identity = ids.get(text)
            if identity is None:
                identity = ids[text] = chr(len(ids) + 1)
            shape = shapes.get(kind)
            if shape is None:
                shape = shapes[kind] = self._shape(kind)
            raw.append(identity)
            norm.append(shape or identity)
            lines.append(line)
        exact, renamed = "".join(raw), "".join(norm)
        exact_at, renamed_at = _compress(exact), _compress(renamed)
        return _Stream(
            module.path,
            renamed,
            lines,
            "".join(exact[i] for i in exact_at),
            exact_at,
            "".join(renamed[i] for i in renamed_at),
            renamed_at,
        )

    def build(self, matched: Iterable[str], changed: Iterable[str]) -> None:
        """Load the files compared at head, and both versions of the changed ones.

        A changed file that is not compared (a test) still counts towards whether
        code already existed, so that code moved out of it is not new.
        """
        ctx = self.ctx
        compared = set(matched)
        for path in sorted({*compared, *changed}):
            if (module := ctx.head_module(path)) is None:
                continue
            stream = self.stream(module)
            (self.changed if path in ctx.changes else self.unchanged).append(stream)
            if path in compared:
                self.head[path] = stream
        for change in sorted(ctx.changes.values(), key=lambda c: c.path):
            old = change.old_path or change.path
            if change.status == "added" or not ctx.is_supported(old):
                continue
            if (module := ctx.base_module(old)) is not None:
                self.base.append(self.stream(module))

    def token_matches(self, found: _Found, scope: Sequence[str], *, renamed: bool) -> None:
        """Windows of the files in ``scope`` that also occur elsewhere."""
        k = self.k
        streams = list(self.head.values())
        texts = [s.renamed if renamed else s.exact for s in streams]
        index_of = {s.path: i for i, s in enumerate(streams)}
        targets = sorted(index_of[p] for p in scope if p in index_of)
        repeated = _repeated_windows(texts, targets, k)

        for f in targets:
            stream, text = streams[f], texts[f]
            at = stream.renamed_at if renamed else stream.exact_at
            added = self.ctx.changed_lines(stream.path)
            marks = _prefix(stream.lines[token] in added for token in at)
            busy, needed = set(), 0
            if renamed and f in repeated and (module := self.ctx.head_module(stream.path)):
                busy, needed = logic_lines(module), math.ceil(k * _LOGIC_SHARE)
            logic = _prefix(stream.lines[token] in busy for token in at)
            covered = found.covered.setdefault(stream.path, set())
            run: tuple[int, int, int] | None = None  # (start, partner start, windows)
            done = 0  # positions before this one are already covered

            def close(run: tuple[int, int, int], f: int = f) -> None:
                start, partner, windows = run
                g, q = partner >> 32, partner & _POSITION
                length = windows + k - 1
                if g == f:
                    length = min(length, abs(q - start))
                if length < k:
                    return
                other = streams[g]
                other_at = other.renamed_at if renamed else other.exact_at
                own = streams[f]
                own_at = own.renamed_at if renamed else own.exact_at
                left = Region(
                    own.path, own.lines[own_at[start]], own.lines[own_at[start + length - 1]]
                )
                right = Region(
                    other.path, other.lines[other_at[q]], other.lines[other_at[q + length - 1]]
                )
                first, second = sorted((left, right))
                found.pairs.append(ClonePair(first, second, length))

            for i, occurrences in repeated.get(f, ()):
                if logic[i + k] - logic[i] < needed:
                    continue
                partner = _partner(occurrences, f, i, k, run)
                if run is not None and (i != run[0] + run[2] or partner != run[1] + run[2]):
                    close(run)
                    run = None
                if partner is None:
                    continue
                run = (run[0], run[1], run[2] + 1) if run else (i, partner, 1)
                covered.update(at[max(done, i) : i + k])
                done = i + k
                if marks[i + k] > marks[i]:
                    origin = at[i]
                    if renamed:
                        key, table = text[i : i + k], found.renamed_new
                    else:
                        key, table = stream.norm[origin : origin + k], found.exact_new
                    table.setdefault(key, []).append((stream.path, at[i : i + k]))
            if run is not None:
                close(run)

    def add_external(self, found: _Found, pair: ClonePair) -> None:
        """Record a pair reported by line range, unless it is only boilerplate."""
        k = self.k
        sides = []
        for region in (pair.first, pair.second):
            stream = self.head.get(region.path)
            if stream is None:
                return
            start = bisect_left(stream.lines, region.start_line)
            stop = bisect_right(stream.lines, region.end_line)
            at = stream.exact_at
            kept = at[bisect_left(at, start) : bisect_left(at, stop)]
            if len(kept) < k:
                return
            sides.append((stream, range(start, stop), kept))
        found.pairs.append(pair)
        for stream, tokens, kept in sides:
            found.covered.setdefault(stream.path, set()).update(kept)
            added = self.ctx.changed_lines(stream.path)
            for i in range(tokens.start, tokens.stop - k + 1):
                window = range(i, i + k)
                if any(stream.lines[j] in added for j in window):
                    key = stream.norm[i : i + k]
                    found.exact_new.setdefault(key, []).append((stream.path, window))

    def new_lines(self, found: _Found) -> dict[str, set[int]]:
        """Added lines of windows that occur more often at head than at base.

        Counting occurrences means that moving or renaming duplicated code adds nothing.
        """
        new: dict[str, set[int]] = {}
        for table, of in (
            (found.renamed_new, lambda s: s.renamed),
            (found.exact_new, lambda s: s.norm),
        ):
            if not table:
                continue
            shared = self._count(table, self.unchanged, of)
            head = shared + self._count(table, self.changed, of)
            base = shared + self._count(table, self.base, of)
            for key, windows in table.items():
                if head[key] <= base[key]:
                    continue
                for path, tokens in windows:
                    lines = {self.head[path].lines[i] for i in tokens}
                    new.setdefault(path, set()).update(lines & self.ctx.changed_lines(path))
        return {path: lines for path, lines in sorted(new.items()) if lines}

    def _count(
        self, wanted: dict[str, Any], streams: list[_Stream], of: Callable[[_Stream], str]
    ) -> Counter[str]:
        k = self.k
        counts: Counter[str] = Counter()
        for stream in streams:
            text = of(stream)
            counts.update(
                window for i in range(len(text) - k + 1) if (window := text[i : i + k]) in wanted
            )
        return counts


def _repeated_windows(
    texts: Sequence[str], targets: Sequence[int], k: int
) -> dict[int, list[tuple[int, list[int]]]]:
    """For each target file, its windows seen more than once, with every occurrence.

    Positions are packed as ``file << 32 | offset``. Windows are compared by content,
    so there are no hash collisions.
    """
    places: dict[str, int | list[int]] = {}
    wanted = set(targets)
    for f in [*targets, *(f for f in range(len(texts)) if f not in wanted)]:
        text = texts[f]
        for i in range(len(text) - k + 1):
            window = text[i : i + k]
            seen = places.get(window)
            if seen is None:
                if f in wanted:  # only windows of the targets matter
                    places[window] = f << 32 | i
            elif isinstance(seen, int):
                places[window] = [seen, f << 32 | i]
            else:
                seen.append(f << 32 | i)
    repeated: dict[int, list[tuple[int, list[int]]]] = {}
    for occurrences in places.values():
        if isinstance(occurrences, list):
            occurrences.sort()
            for packed in occurrences:
                if packed >> 32 in wanted:
                    repeated.setdefault(packed >> 32, []).append((packed & _POSITION, occurrences))
    for windows in repeated.values():
        windows.sort(key=itemgetter(0))
    return repeated


def _prefix(flags: Iterable[bool]) -> list[int]:
    """Running count, so that any window is counted by one subtraction."""
    return list(accumulate(flags, initial=0))


def _partner(
    occurrences: list[int], f: int, i: int, k: int, run: tuple[int, int, int] | None
) -> int | None:
    """Another, non-overlapping occurrence of the window at (f, i).

    The continuation of the current run wins, then the earliest occurrence.
    """
    base = f << 32
    low, high = base | max(0, i - k + 1), base | (i + k - 1)
    if run is not None:
        following = run[1] + run[2]
        at = bisect_left(occurrences, following)
        if at < len(occurrences) and occurrences[at] == following and not low <= following <= high:
            return following
    if not low <= occurrences[0] <= high:
        return occurrences[0]
    at = bisect_right(occurrences, high)
    return occurrences[at] if at < len(occurrences) else None


def _union(left: dict[str, set[int]], right: dict[str, set[int]]) -> dict[str, set[int]]:
    return {
        path: left.get(path, set()) | right.get(path, set()) for path in sorted({*left, *right})
    }


def _distinct(pairs: Sequence[ClonePair]) -> list[ClonePair]:
    """Sorted pairs without those contained in a longer pair."""

    def inside(inner: Region, outer: Region) -> bool:
        return (
            inner.path == outer.path
            and outer.start_line <= inner.start_line
            and inner.end_line <= outer.end_line
        )

    kept: dict[tuple[str, str], list[ClonePair]] = {}
    for pair in sorted(set(pairs), key=lambda p: (-p.tokens, p)):
        group = kept.setdefault((pair.first.path, pair.second.path), [])
        if not any(inside(pair.first, o.first) and inside(pair.second, o.second) for o in group):
            group.append(pair)
    return sorted(pair for group in kept.values() for pair in group)


# -- Type 3 --------------------------------------------------------------


@dataclass
class _Unit:
    region: Region
    subtrees: Counter[int]
    anchors: set[int]


def _units(module: ModuleIR, table: dict[tuple[Any, ...], int], min_tokens: int) -> list[_Unit]:
    logic = logic_lines(module)
    needed = math.ceil(min_tokens * _LOGIC_SHARE)
    grammar = grammar_for(module.path, module.lang)
    tree: Any = module.tree
    pattern = _PY_FUNCTION if module.lang == "python" else _ECMA_FUNCTION
    units = []
    for function in syntax.captures(grammar, pattern, tree.root_node).get("function", ()):
        subtrees: Counter[int] = Counter()
        anchors: set[int] = set()
        leaves = busy = 0
        # Post-order: a subtree's identity is its node type and its children's identities.
        stack: list[tuple[Any, bool]] = [(function, False)]
        results: list[tuple[int, int]] = []  # (identity, named nodes)
        while stack:
            node, expanded = stack.pop()
            if node.type == "comment":
                continue
            if not expanded:
                stack.append((node, True))
                stack.extend((child, False) for child in reversed(node.children))
                if not node.child_count:
                    leaves += 1
                    busy += syntax.start_line(node) in logic
                continue
            count = sum(1 for c in node.children if c.type != "comment")
            children = results[len(results) - count :] if count else []
            del results[len(results) - count :]
            shape = (node.type, *(identity for identity, _ in children))
            identity = table.setdefault(shape, len(table))
            size = node.is_named + sum(n for _, n in children)
            results.append((identity, size))
            if size >= _SUBTREE_NODES:
                subtrees[identity] += 1
            if size >= _ANCHOR_NODES:
                anchors.add(identity)
        if leaves >= min_tokens and busy >= needed:
            region = Region(module.path, syntax.start_line(function), syntax.end_line(function))
            units.append(_Unit(region, subtrees, anchors))
    return units


def _similar(
    ctx: AnalysisContext, paths: Iterable[str], scope: set[str], min_tokens: int
) -> list[ClonePair]:
    """Pairs of functions, at least one in scope, with nearly identical syntax trees."""
    table: dict[tuple[Any, ...], int] = {}
    units = [
        unit
        for path in sorted(paths)
        if (module := ctx.head_module(path)) is not None
        for unit in _units(module, table, min_tokens)
    ]
    index: dict[int, list[int]] = {}
    for number, unit in enumerate(units):
        for anchor in unit.anchors:
            index.setdefault(anchor, []).append(number)
    found: list[ClonePair] = []
    for number, unit in enumerate(units):
        if unit.region.path not in scope:
            continue
        others = {
            other
            for anchor in unit.anchors
            if len(index[anchor]) <= _ANCHOR_POSTINGS
            for other in index[anchor]
        }
        for other in sorted(others - {number}):
            candidate = units[other]
            if candidate.region.path in scope and other < number:
                continue  # already compared from the other side
            a, b = unit.region, candidate.region
            if a.path == b.path and a.start_line <= b.end_line and b.start_line <= a.end_line:
                continue  # nested functions
            total = unit.subtrees.total() + candidate.subtrees.total()
            similarity = 2 * (unit.subtrees & candidate.subtrees).total() / total
            if similarity >= _SIMILARITY:
                first, second = sorted((a, b))
                smaller = min(unit.subtrees.total(), candidate.subtrees.total())
                found.append(ClonePair(first, second, smaller))
    return found


# -- mcp candidate selection ----------------------------------------------


def _shingles(data: bytes) -> list[tuple[bytes, int, int]]:
    """(normalised window of code lines, first line, last line)."""
    text = _STRING_TEXT.sub(b"S", data)
    text = _BLANKS.sub(b"", _NAME_TEXT.sub(b"I", _NUMBER_TEXT.sub(b"N", text)))
    lines = [
        (number, line)
        for number, line in enumerate(text.split(b"\n"), 1)
        if line and not line.startswith((b"#", b"//", b"/*", b"*", b"import", b"from"))
    ]
    windows = []
    for start in range(len(lines) - _SHINGLE_LINES + 1):
        chunk = lines[start : start + _SHINGLE_LINES]
        joined = b"\n".join(line for _, line in chunk)
        if len(joined) >= _SHINGLE_CHARS:
            windows.append((joined, chunk[0][0], chunk[-1][0]))
    return windows


def _shapes(ctx: AnalysisContext, path: str) -> frozenset[bytes]:
    """The windows of a file, without where they are."""
    data = ctx.head.read(path) or b""
    return ctx.cache.get(
        ("shingles", data),
        _SHAPE_BYTES * len(data),
        lambda: frozenset(window for window, _, _ in _shingles(data)),
    )


def _candidates(ctx: AnalysisContext, scope: Sequence[str], others: Sequence[str]) -> list[str]:
    """Unchanged files most likely to hold a copy of the added code."""
    wanted: set[bytes] = set()
    for path in scope:
        added = sorted(ctx.changed_lines(path))
        if not added:
            continue
        for window, first, last in _shingles(ctx.head.read(path) or b""):
            at = bisect_left(added, first)
            if at < len(added) and added[at] <= last:
                wanted.add(window)
    if not wanted:
        return []
    shared: dict[str, set[bytes]] = {}
    for path in others:
        hits = wanted & _shapes(ctx, path)
        if hits:
            shared[path] = hits
    frequency = Counter(w for hits in shared.values() for w in hits)
    # Rare windows say more than the shapes every file has.
    rank = {path: math.fsum(1 / frequency[w] for w in hits) for path, hits in shared.items()}
    return sorted(sorted(rank, key=lambda p: (-rank[p], p))[:_MCP_CANDIDATES])


def _lex_normalized(data: bytes, *, python: bool) -> list[bytes]:
    """Fast C-regex byte tokenizer aligned with ``_norm_from_module``."""
    pattern = _PY_LEX if python else _ECMA_LEX
    keywords = _PY_KEYWORDS if python else _ECMA_KEYWORDS
    comment_prefix = b"#" if python else b"/"
    out: list[bytes] = []
    append = out.append
    for raw in pattern.findall(data):
        first = raw[0]
        if first == comment_prefix[0] and (python or raw[:2] in (b"//", b"/*")):
            continue
        if (first in (34, 39, 96)) or (
            python and first in (114, 82, 98, 66, 117, 85) and raw[-1] in (34, 39)
        ):
            append(_STR_MARKER)
        elif 48 <= first <= 57:
            append(_NUM_MARKER)
        elif (65 <= first <= 90) or (97 <= first <= 122) or first in (95, 36):
            append(raw if raw.decode("ascii", "replace") in keywords else _IDENT_MARKER)
        else:
            append(raw)
    return out


def _scope_anchors(ctx: AnalysisContext, scope: Sequence[str]) -> tuple[set[bytes], set[bytes]]:
    """Anchor n-grams from ``scope`` modules, split into (python, ecma)."""
    py_anchors: set[bytes] = set()
    ecma_anchors: set[bytes] = set()
    span = _ANCHOR_LEN
    sep = _ANCHOR_SEP
    for path in scope:
        module = ctx.head_module(path)
        if module is None:
            continue
        is_py = module.lang == "python"
        keywords = _PY_KEYWORDS if is_py else _ECMA_KEYWORDS
        skipped = _import_lines(module)
        tokens: list[bytes] = []
        for kind, text, line in module.raw_tokens():
            if line in skipped:
                continue
            if kind in _STRINGS:
                tokens.append(_STR_MARKER)
            elif kind in _NUMBERS:
                tokens.append(_NUM_MARKER)
            elif _WORD_RE.match(text):
                tokens.append(text.encode("utf-8") if text in keywords else _IDENT_MARKER)
            else:
                tokens.append(text.encode("utf-8"))
        target = py_anchors if is_py else ecma_anchors
        for i in range(len(tokens) - span + 1):
            target.add(sep.join(tokens[i : i + span]))
    return py_anchors, ecma_anchors


def _prefilter_candidates(
    ctx: AnalysisContext, scope: Sequence[str], others: Sequence[str], min_tokens: int
) -> list[str]:
    """Drop unchanged files that cannot share a ``min_tokens`` clone with ``scope``."""
    py_anchors, ecma_anchors = _scope_anchors(ctx, scope)
    if not py_anchors and not ecma_anchors:
        return []
    kept: list[str] = []
    span = _ANCHOR_LEN
    sep = _ANCHOR_SEP
    for path in others:
        is_py = ctx.language(path) == "python"
        anchors = py_anchors if is_py else ecma_anchors
        if not anchors:
            continue
        data = ctx.head.read(path) or b""
        if len(data) < min_tokens:
            continue
        if not data.isascii() or any(marker in data for marker in _UNSAFE_BYTES):
            kept.append(path)
            continue
        tokens = _lex_normalized(data, python=is_py)
        if len(tokens) < min_tokens:
            continue
        if any(sep.join(tokens[i : i + span]) in anchors for i in range(len(tokens) - span + 1)):
            kept.append(path)
    return kept


class CloneEngine:
    name = "clones"

    def run(self, ctx: AnalysisContext) -> EngineResult[CloneReport]:
        scope = source_files(ctx, "SC", *_LANGUAGES)
        if not scope:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="no source files")
        settings = ctx.policy.metrics.sc
        others = [
            p
            for p in ctx.all_source_files(tests=ctx.policy.includes_tests("SC"))
            if ctx.language(p) in _LANGUAGES and p not in ctx.changes
        ]
        changed = [p for p in ctx.changes if ctx.is_supported(p)]
        if ctx.mode is not Scope.PR_DIFF:
            measured = set(scope)
            others = [p for p in others if p not in measured]
        elif ctx.profile == "mcp":
            others = _candidates(ctx, scope, others)
        elif (
            not settings.semantic_enabled
            and len(others) > _PREFILTER_MIN_OTHERS
            and settings.min_tokens >= 16
        ):
            others = _prefilter_candidates(ctx, scope, others, settings.min_tokens)
        corpus = _Corpus(ctx, settings.min_tokens)
        corpus.build([*scope, *others], changed)
        found = _Found()
        corpus.token_matches(found, scope, renamed=False)
        corpus.token_matches(found, scope, renamed=True)
        report = CloneReport(
            pairs=_distinct(found.pairs),
            duplicated=found.lines(corpus),
            new=corpus.new_lines(found),
            compared_files=len(corpus.head),
            corpus=corpus,
        )
        if settings.semantic_enabled:
            self._semantic(ctx, report, corpus, scope)
        return EngineResult(self.name, __version__, detail="detector: native", data=report)

    def _semantic(
        self, ctx: AnalysisContext, report: CloneReport, corpus: _Corpus, scope: list[str]
    ) -> None:
        targets = set(scope)
        for pair in _similar(ctx, corpus.head, targets, ctx.policy.metrics.sc.min_tokens):
            extra: dict[str, set[int]] = {}
            for region in (pair.first, pair.second):
                module = ctx.head_module(region.path)
                if region.path not in targets or module is None:
                    continue
                span = range(region.start_line, region.end_line + 1)
                lines = module.code_lines.intersection(span) - report.duplicated.get(
                    region.path, set()
                )
                extra.setdefault(region.path, set()).update(lines)
            if any(extra.values()):
                report.semantic_pairs.append(pair)
                report.semantic = _union(report.semantic, extra)
        report.semantic_pairs.sort()
