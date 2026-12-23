"""Caliper's security rules, run by ``semgrep-core``.

The ``semgrep-core`` binary of the pinned semgrep package is called directly, not the
``semgrep`` command line. The core opens no network connection (there is no version check,
metrics or registry code in it), reads no ``.semgrepignore`` or ``nosemgrep`` comment,
analyses exactly the files it is given, returns dataflow traces and starts in a fraction
of the time. It only ever sees private copies of the files under numbered names, respelt by
:func:`caliper.engines.taint.respell`. What it finds is judged by
:class:`caliper.engines.taint.review.Review`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any

from caliper.engines.base import (
    EngineResult,
    EngineStatus,
    ProcResult,
    engine_home,
    run_process,
)
from caliper.engines.secrets import Level, Location, SecurityData, SecurityIssue, redact
from caliper.engines.staging import ECMA, stage
from caliper.engines.taint.respell import respell
from caliper.engines.taint.review import Lines, Match, Review, Reviewed
from caliper.engines.taint.rules import Rule, load_rules
from caliper.graph.frontend import grammar_for
from caliper.graph.ir import Lang
from caliper.schema.v1_1 import Confidence, Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["Rule", "SemgrepData", "SemgrepEngine", "core_argv", "is_minified", "load_rules"]

LANGUAGES = ("python", *ECMA)
_LANG: dict[str, Lang] = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
}
# semgrep-core's own threads stall each other in garbage collection on a busy machine, so
# each process is single threaded and files are sharded across processes.
_WORKERS = min(4, os.cpu_count() or 1)
_SHARD_BYTES = 60_000
_SNIPPET_CHARS = 200
_PARSE_ERRORS = frozenset(
    {"Syntax error", "Lexical error", "Other syntax error", "AST builder error", "PartialParsing"}
)
_WHOLE_FILE: Lines = (1, sys.maxsize)
_MIGRATION = re.compile(r"(?i)(?:^|/)(?:migrations?|alembic|versions)/")


# Bundlers put a program on a few very long lines. The dataflow analysis of one can take
# minutes, and what a person would have to read is the source it was built from.
_LONG_LINE = 500
_MINIFIED_BYTES = 10_000
# Compilers append the source map as one long comment.
_LINE_COMMENT = re.compile(rb"^[ \t]*(?://|#).*$", re.MULTILINE)
# An escape outside of a string is stepped over: a quote that is not closed is then the last of
# its kind on the line, and the search takes linear time.
_STRING_TEXT = re.compile(rb"""\\.|(["'`])(?:\\.|(?!\1)[^\\\n])*+\1""")
_STRING_LITERAL = re.compile(r"""\\.|(["'`])(?:\\.|(?!\1)[^\\])*+\1""")


def is_minified(source: bytes) -> bool:
    """Whether most of the code is on very long lines, apart from strings and comments."""
    if len(source) < _MINIFIED_BYTES or max(map(len, source.split(b"\n"))) <= _LONG_LINE:
        return False
    code = _STRING_TEXT.sub(b"", _LINE_COMMENT.sub(b"", source))
    lengths = [len(line) for line in code.split(b"\n")]
    return 2 * sum(n for n in lengths if n > _LONG_LINE) > sum(lengths)


@dataclass
class SemgrepData(SecurityData):
    unparsed: list[str] = field(default_factory=list)
    """Head files that the core could not parse completely."""
    gaps: dict[str, list[Lines]] = field(default_factory=dict)
    """The lines of each of them that it left out."""
    long_unparsed: list[str] = field(default_factory=list)
    """Those of them that were like that at base, and to which the change adds nothing."""
    minified: list[str] = field(default_factory=list)
    """Head files that were left out because they are minified."""


# The core gives the dataflow of each function a fixed amount of CPU time that no option
# changes. When that runs out it keeps what it has and says so only on stderr.
_CUT_SHORT = re.compile(r"Fixpoint timeout while performing taint analysis at ([^\s:]+):")


# -- execution ---------------------------------------------------------------


def _core_binary(repo: Path) -> Path | None:
    """``semgrep-core`` from ``engine/bin`` or from Caliper's own environment."""
    pinned = engine_home() / "bin" / "semgrep-core"
    if pinned.is_file() and os.access(pinned, os.X_OK):
        return pinned
    spec = importlib.util.find_spec("semgrep")
    if spec is None or spec.origin is None:
        return None
    binary = Path(spec.origin).resolve().parent / "bin" / "semgrep-core"
    # A `semgrep` directory in the analysed tree must never supply the executable.
    own = binary.is_relative_to(Path(sys.prefix).resolve())
    if not own and binary.is_relative_to(repo.resolve()):
        return None
    return binary if binary.is_file() else None


def core_argv(binary: Path, rules: Path, targets: Path, file_timeout: float) -> list[str]:
    return [
        str(binary),
        "-json_nodots",
        "-rules",
        str(rules),
        "-targets",
        str(targets),
        "-j",
        "1",
        "-timeout",
        str(file_timeout),
        "-timeout_threshold",
        "0",
    ]


class _Failure(Exception):
    def __init__(self, status: EngineStatus, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass(frozen=True)
class _Batch:
    rules: tuple[Rule, ...]
    targets: tuple[tuple[str, str], ...]
    """(staged relative name, language)."""


def _batches(files: Iterable[tuple[str, str, str, bytes]], rules: Sequence[Rule]) -> list[_Batch]:
    """Group files by the rules that can match them, then split big groups into shards."""
    groups: dict[tuple[str, ...], list[tuple[int, str, str]]] = {}
    chosen: dict[tuple[str, ...], tuple[Rule, ...]] = {}
    for name, path, language, content in files:
        applicable = tuple(
            r
            for r in rules
            if language in r.languages
            and (r.prefilter is None or r.prefilter.search(content))
            and (r.paths is None or path in r.paths)
        )
        key = tuple(r.id for r in applicable)
        chosen[key] = applicable
        groups.setdefault(key, []).append((len(content), name, language))
    batches = []
    for key in sorted(k for k in groups if k):
        members = sorted(groups[key], reverse=True)
        total = sum(size for size, _, _ in members)
        count = max(1, min(_WORKERS, len(members), total // _SHARD_BYTES + 1))
        shards: list[list[tuple[str, str]]] = [[] for _ in range(count)]
        loads = [0] * count
        for size, name, language in members:
            smallest = loads.index(min(loads))
            loads[smallest] += size
            shards[smallest].append((name, language))
        batches += [_Batch(chosen[key], tuple(sorted(shard))) for shard in shards]
    return batches


def _run_batch(
    binary: Path, work: Path, index: int, batch: _Batch, deadline: float
) -> tuple[dict[str, Any], ProcResult]:
    rules = work / f"rules{index}.json"
    rules.write_text(json.dumps({"rules": [r.body for r in batch.rules]}), "utf-8")
    targets = work / f"targets{index}.json"
    listed = [
        [
            "CodeTarget",
            {
                "path": {"fpath": name, "ppath": "/" + name},
                "analyzer": language,
                "products": ["sast"],
            },
        ]
        for name, language in batch.targets
    ]
    targets.write_text(json.dumps(["Targets", listed]), "utf-8")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _Failure(EngineStatus.TIMEOUT, "no time left for semgrep-core")
    # The only limit is the budget of the whole engine. One per file would make the result
    # depend on how busy the machine is.
    argv = core_argv(binary, rules, targets, remaining)
    proc = run_process(argv, work, remaining)
    if proc.failure_status is not None:
        raise _Failure(proc.failure_status, f"semgrep-core: {proc.stderr_text[-400:]}")
    try:
        output = json.loads(proc.stdout)
        if not {"results", "errors", "paths"} <= output.keys() or "scanned" not in output["paths"]:
            raise KeyError("missing output fields")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise _Failure(EngineStatus.CRASHED, f"unparseable semgrep-core output: {exc!r}") from exc
    return output, proc


def _check_errors(
    output: dict[str, Any], proc: ProcResult, batch: _Batch, names: dict[str, str]
) -> dict[str, set[Lines]]:
    """Files that did not parse completely and the lines left out; any other error fails the
    engine."""
    unparsed: dict[str, set[Lines]] = {}
    failures: list[tuple[EngineStatus, str]] = []
    for error in output["errors"]:
        kind, places = error.get("error_type"), []
        if isinstance(kind, list):
            kind, places = kind[0], list(_places(kind[1:]))
        location = (error.get("location") or {}).get("path", "")
        path = names.get(location)
        if kind in _PARSE_ERRORS and path is not None:
            left_out = [lines for _, lines in places] or [_WHOLE_FILE]
            unparsed.setdefault(path, set()).update(left_out)
            continue
        status = EngineStatus.TIMEOUT if kind == "Timeout" else EngineStatus.CRASHED
        detail = f"{kind} {error.get('rule_id', '')} {path or location}: {error.get('message', '')}"
        failures.append((status, " ".join(detail.split())[:300]))
    if failures:
        status, detail = sorted(failures, key=lambda f: (f[0].value, f[1]))[0]
        raise _Failure(status, f"{len(failures)} engine error(s), first: {detail}")
    if output.get("skipped_rules"):
        raise _Failure(EngineStatus.CRASHED, f"rules were skipped: {output['skipped_rules']}"[:400])
    if proc.returncode != 0:
        raise _Failure(EngineStatus.CRASHED, f"semgrep-core exit {proc.returncode}")
    if missing := {name for name, _ in batch.targets} - set(output["paths"]["scanned"]):
        raise _Failure(EngineStatus.CRASHED, f"files were not scanned: {len(missing)}")
    return unparsed


# -- results -----------------------------------------------------------------


def _places(node: Any) -> Iterable[tuple[tuple[int, int], tuple[int, int]]]:
    """(byte offsets, lines) of every place inside a trace node of semgrep-core's JSON."""
    if isinstance(node, dict):
        if "start" in node and "end" in node:
            start, end = node["start"], node["end"]
            yield (start["offset"], end["offset"]), (start["line"], end["line"])
            return
        node = list(node.values())
    if isinstance(node, list):
        for item in node:
            yield from _places(item)


def _match(result: dict[str, Any], rules: dict[str, Rule], names: dict[str, str]) -> Match:
    extra = result["extra"]
    found = Match(
        path=names[result["path"]],
        rule=rules[result["check_id"].rsplit(":", 1)[-1]],
        lines=(result["start"]["line"], result["end"]["line"]),
        names={
            name: (bound["start"]["offset"], bound["end"]["offset"])
            for name, bound in extra.get("metavars", {}).items()
        },
    )
    trace = extra.get("dataflow_trace") or {}
    ends = [list(_places(trace.get(key))) for key in ("taint_source", "taint_sink")]
    if not all(ends):
        return found
    source, sink = ends[0][0], ends[1][-1]
    via = list(_places(trace.get("intermediate_vars", [])))
    return replace(
        found,
        source=source[0],
        via=tuple(span for span, _ in via),
        sink=sink[0],
        steps=tuple(lines for _, lines in (source, *via, sink)),
    )


class _Source:
    """Redacted source lines of one side of the change."""

    def __init__(self, contents: Mapping[str, bytes]) -> None:
        self._contents = contents
        self._lines: dict[str, list[str]] = {}

    def line(self, path: str, number: int, *, mask_strings: bool = False) -> str:
        if path not in self._lines:
            self._lines[path] = self._contents[path].decode("utf-8", "replace").split("\n")
        lines = self._lines[path]
        text = lines[number - 1].strip() if 0 < number <= len(lines) else ""
        if mask_strings:
            text = _STRING_LITERAL.sub(lambda m: f"{m[1]}***{m[1]}" if m[1] else m[0], text)
        return redact(text)[:_SNIPPET_CHARS]


def _issue(reviewed: Reviewed, source: _Source) -> SecurityIssue:
    match, rule = reviewed.match, reviewed.match.rule
    line, end_line = match.lines
    level, confidence = rule.level, rule.confidence
    if not reviewed.certain and confidence is Confidence.HIGH:
        confidence = Confidence.MEDIUM
    # Names of tables cannot be bound, and a migration runs once, for its author.
    excused = not reviewed.certain or _MIGRATION.search(match.path) is not None
    if rule.kind == "sql" and rule.proof == "pattern" and excused:
        level = Level.MEDIUM
    note = f" This needs a person to decide: {reviewed.note}." if reviewed.note else ""
    return SecurityIssue(
        engine="semgrep",
        rule=rule.id,
        cwe=rule.cwe,
        level=level,
        confidence=confidence,
        proof="taint" if rule.proof == "taint" and match.steps else "pattern",
        path=match.path,
        line=line,
        end_line=end_line,
        message=rule.message + note,
        remediation=rule.remediation,
        snippet=source.line(match.path, line, mask_strings=rule.cwe == 798),
        trace=tuple(Location(match.path, a, b, source.line(match.path, a)) for a, b in match.steps),
    )


def _order(issue: SecurityIssue) -> tuple[Any, ...]:
    steps = tuple((s.line, s.end_line) for s in issue.trace)
    certain = issue.confidence is Confidence.HIGH
    place = (issue.path, issue.line, issue.end_line, issue.rule)
    return (*place, not certain, len(steps), steps, issue.message)


def _unique(issues: Iterable[SecurityIssue]) -> list[SecurityIssue]:
    """One result per rule and sink: the most certain one, then the shortest trace."""
    kept: dict[tuple[str, int, int, str], SecurityIssue] = {}
    for issue in sorted(issues, key=_order):
        kept.setdefault((issue.path, issue.line, issue.end_line, issue.rule), issue)
    return list(kept.values())


# -- the engine --------------------------------------------------------------


@dataclass
class _Core:
    """Runs rules over in-memory files."""

    ctx: AnalysisContext
    binary: Path
    deadline: float
    unparsed: dict[str, set[Lines]] = field(default_factory=dict)
    cut_short: set[str] = field(default_factory=set)

    def run(self, contents: Mapping[str, bytes], rules: Sequence[Rule]) -> list[Match]:
        with tempfile.TemporaryDirectory(prefix="caliper-semgrep-") as scratch:
            work = Path(scratch).resolve()
            names = stage(contents.get, sorted(contents), work)
            batches = _batches(
                (
                    (name, path, str(self.ctx.language(path)), contents[path])
                    for name, path in names.items()
                ),
                rules,
            )
            with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
                outputs = list(
                    pool.map(
                        lambda item: _run_batch(self.binary, work, item[0], item[1], self.deadline),
                        enumerate(batches),
                    )
                )
        by_id = {r.id: r for r in rules}
        found = []
        for batch, (output, proc) in zip(batches, outputs, strict=True):
            for path, gaps in _check_errors(output, proc, batch, names).items():
                self.unparsed.setdefault(path, set()).update(gaps)
            stopped = _CUT_SHORT.findall(proc.stderr_text)
            self.cut_short |= {names[name] for name in stopped if name in names}
            found += [_match(result, by_id, names) for result in output["results"]]
        return found


class SemgrepEngine:
    name = "semgrep"

    def __init__(self, rules_dir: Path | None = None) -> None:
        self._rules_dir = rules_dir

    def run(self, ctx: AnalysisContext) -> EngineResult[SemgrepData]:
        started = time.monotonic()

        def result(
            status: EngineStatus, detail: str = "", data: SemgrepData | None = None
        ) -> EngineResult[SemgrepData]:
            elapsed = int((time.monotonic() - started) * 1000)
            return EngineResult(self.name, version, status, detail[:500], elapsed, data)

        version = None
        try:
            version = metadata.version("semgrep")
            data = self._analyse(ctx, started)
        except _Failure as failure:
            return result(failure.status, failure.detail)
        except metadata.PackageNotFoundError:
            return result(EngineStatus.MISSING, "semgrep is not installed")
        except Exception as exc:  # A failure is a status, never "no findings".
            return result(EngineStatus.CRASHED, f"{type(exc).__name__}: {exc}")
        if data is None:
            return result(EngineStatus.SKIPPED, "no Python, TypeScript or JavaScript file to scan")
        return result(EngineStatus.OK, data=data)

    def _analyse(self, ctx: AnalysisContext, started: float) -> SemgrepData | None:
        tests = ctx.policy.includes_tests("SVD")
        limit = ctx.policy.limits.max_file_bytes
        data = SemgrepData()

        def load(snapshot: Any, paths: Iterable[str]) -> dict[str, bytes]:
            contents = {}
            for path in paths:
                content = snapshot.read(path)
                if content is None:
                    raise _Failure(EngineStatus.CRASHED, f"cannot read {path!r}")
                if len(content) > limit:
                    ctx.add_note(
                        "SEMGREP_SKIPPED_LARGE_FILE",
                        "not analysed: larger than limits.max_file_bytes",
                        metric="SVD",
                        path=path,
                    )
                elif not is_minified(content):
                    contents[path] = content
                elif snapshot is ctx.head:
                    data.minified.append(path)
                    ctx.add_note(
                        "MINIFIED_FILE",
                        "minified code was not analysed for security flaws",
                        metric="SVD",
                        path=path,
                    )
            return contents

        head = load(
            ctx.head,
            (p for p in ctx.analysed_files(tests=tests) if ctx.language(p) in LANGUAGES),
        )
        if not head:
            return data if data.minified else None
        binary = _core_binary(ctx.repo)
        if binary is None:
            raise _Failure(EngineStatus.MISSING, "semgrep-core not found")
        rules = load_rules(self._rules_dir)
        deadline = started + ctx.policy.engine(self.name).timeout_s
        data.files = sorted(head)
        data.issues, core = self._scan(ctx, binary, rules, head, deadline)
        data.unparsed = sorted(core.unparsed)
        data.gaps = {path: sorted(gaps) for path, gaps in core.unparsed.items()}
        # The core only parses files that some rule could match, so check all of them here.
        broken = {p for p in data.files if (m := ctx.head_module(p)) and m.has_syntax_error}
        for path in sorted(broken | core.unparsed.keys()):
            ctx.add_note(
                "SEMGREP_PARSE_ERROR",
                "the file does not parse completely; security findings there may be missing",
                metric="SVD",
                path=path,
            )
        for path in sorted(core.cut_short):
            ctx.add_note(
                "SEMGREP_PARTIAL_DATAFLOW",
                "a function is too complex to follow completely; security flows there may be missing",
                metric="SVD",
                path=path,
            )
        if ctx.mode is Scope.PR_DIFF and ctx.base is not None:
            data.baseline = []
            untouched = [p for p in data.unparsed if not ctx.changed_lines(p) and ctx.base_path(p)]
            # Without a result at head there is nothing a baseline could explain away.
            if data.issues or untouched:
                before = sorted(
                    c.old_path or c.path
                    for c in ctx.changes.values()
                    if c.status != "added" and not ctx.is_excluded(c.old_path or c.path)
                )
                base = load(ctx.base, (p for p in before if ctx.language(p) in LANGUAGES))
                # A counterpart at base is matched by rule, so other rules cannot matter.
                fired = {issue.rule for issue in data.issues}
                matching = [r for r in rules if untouched or r.id in fired]
                data.baseline, earlier = self._scan(ctx, binary, matching, base, deadline)
                data.long_unparsed = [p for p in untouched if ctx.base_path(p) in earlier.unparsed]
        return data

    def _scan(
        self,
        ctx: AnalysisContext,
        binary: Path,
        rules: Sequence[Rule],
        contents: dict[str, bytes],
        deadline: float,
    ) -> tuple[list[SecurityIssue], _Core]:
        core = _Core(ctx, binary, deadline)
        if not contents:
            return [], core
        languages = {path: str(ctx.language(path)) for path in contents}
        grammars = {p: grammar_for(p, _LANG[languages[p]]) for p in contents}
        prepared = {path: respell(grammars[path], data) for path, data in contents.items()}
        source = _Source(contents)
        results = Review(prepared, grammars, core.run).results(rules)
        return _unique(_issue(reviewed, source) for reviewed in results), core
