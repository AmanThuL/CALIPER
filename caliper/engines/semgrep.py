"""Caliper's security rules, run by ``semgrep-core``.

The ``semgrep-core`` binary of the pinned semgrep package is called directly, not the
``semgrep`` command line. The core opens no network connection (there is no version check,
metrics or registry code in it), reads no ``.semgrepignore`` or ``nosemgrep`` comment,
analyses exactly the files it is given, returns dataflow traces and starts in a fraction
of the time. It only ever sees private copies of the files under numbered names.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any

from caliper.config.loader import data_path
from caliper.engines.base import (
    EngineResult,
    EngineStatus,
    ProcResult,
    engine_home,
    run_process,
)
from caliper.engines.secrets import Level, Location, Proof, SecurityData, SecurityIssue, redact
from caliper.engines.staging import ECMA, stage
from caliper.errors import ConfigError
from caliper.schema.v1_1 import Confidence, Scope

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["Rule", "SemgrepEngine", "core_argv", "load_rules", "normalise_modules"]

LANGUAGES = ("python", *ECMA)
_FILE_TIMEOUT_S = 30
# semgrep-core's own threads stall each other in garbage collection on a busy machine, so
# each process is single threaded and files are sharded across processes.
_WORKERS = min(4, os.cpu_count() or 1)
_SHARD_BYTES = 60_000
_SNIPPET_CHARS = 200
_PARSE_ERRORS = frozenset(
    {"Syntax error", "Lexical error", "Other syntax error", "AST builder error", "PartialParsing"}
)


# -- rules -------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    id: str
    languages: frozenset[str]
    cwe: int
    level: Level
    confidence: Confidence
    proof: Proof
    remediation: str
    message: str
    prefilter: re.Pattern[bytes] | None
    """A file that does not match cannot contain a source of the rule."""
    body: dict[str, Any]


# Every source of a taint rule needs one of these strings in the file.
_SOURCE_HINTS = {
    "py": rb"\brequest\b|@[\w.]+\.(route|get|post|put|delete|patch)\(|get_(query_|body_)?argument|queryStringParameters|pathParameters",
    "js": rb"\b(req|request|_req)\b|\bctx\.|@(Query|Param|Body|Headers)\b|\b(GET|POST|PUT|PATCH|DELETE)\b|FormData",
    "dom": rb"location|document\.|window\.name|URLSearchParams|useSearchParams|\breq\.",
}


def _rule(body: dict[str, Any], source: str) -> Rule:
    try:
        meta = body["metadata"]
        taint = body.get("mode") == "taint"
        cwe = re.fullmatch(r"CWE-(\d+)", meta["cwe"])
        if cwe is None or meta["proof"] != ("taint" if taint else "pattern"):
            raise ValueError("inconsistent cwe or proof")
        languages = frozenset(body["languages"])
        hint = None
        if taint:
            kind = "py" if "python" in languages else "dom" if "dom" in body["id"] else "js"
            hint = re.compile(_SOURCE_HINTS[kind])
        return Rule(
            id=body["id"],
            languages=languages,
            cwe=int(cwe[1]),
            level=Level(meta["severity"]),
            confidence=Confidence(meta["confidence"]),
            proof=meta["proof"],
            remediation=meta["remediation"],
            message=body["message"],
            prefilter=hint,
            body=body,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"{source}: invalid rule {body.get('id')!r}: {exc}") from exc


@cache
def load_rules(directory: Path | None = None) -> tuple[Rule, ...]:
    """The curated rules, sorted by id."""
    import yaml

    rules: dict[str, Rule] = {}
    for path in sorted((directory or data_path("rules")).glob("*.yaml")):
        try:
            bodies = yaml.safe_load(path.read_bytes())["rules"]
        except (yaml.YAMLError, KeyError, TypeError) as exc:
            raise ConfigError(f"{path}: invalid rule file: {exc}") from exc
        for body in bodies:
            rule = _rule(body, path.name)
            if rule.id in rules:
                raise ConfigError(f"duplicate rule id {rule.id}")
            rules[rule.id] = rule
    if not rules:
        raise ConfigError("no security rules found")
    return tuple(rules[name] for name in sorted(rules))


# -- input preparation -------------------------------------------------------

_SPECIFIER = re.compile(
    rb"""(\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)(["'])(node:[a-z_/]+|fs/promises|fs-extra)\2"""
)
_DEFAULT_IMPORT = re.compile(
    rb"""^([ \t]*)import[ \t]+([A-Za-z_$][\w$]*)([ \t]*,[ \t]*(\{[^}\n]*\}))?[ \t]+from[ \t]+(["'](?:fs|child_process|jsonwebtoken)["'])""",
    re.MULTILINE,
)


def _specifier(match: re.Match[bytes]) -> bytes:
    name = match[3].removeprefix(b"node:")
    if name in (b"fs/promises", b"fs-extra"):
        name = b"fs"
    return match[1] + match[2] + name + match[2]


def _default_import(match: re.Match[bytes]) -> bytes:
    indent, name, _, named, module = match.groups()
    out = indent + b"import * as " + name + b" from " + module
    return out + (b"; import " + named + b" from " + module if named else b"")


def normalise_modules(source: bytes) -> bytes:
    """Spell JavaScript module imports the way the rules name them. Lines do not move."""
    return _DEFAULT_IMPORT.sub(_default_import, _SPECIFIER.sub(_specifier, source))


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


def _batches(files: Iterable[tuple[str, str, bytes]], rules: Sequence[Rule]) -> list[_Batch]:
    """Group files by the rules that can match them, then split big groups into shards."""
    groups: dict[tuple[str, ...], list[tuple[int, str, str]]] = {}
    chosen: dict[tuple[str, ...], tuple[Rule, ...]] = {}
    for name, language, content in files:
        applicable = tuple(
            r
            for r in rules
            if language in r.languages and (r.prefilter is None or r.prefilter.search(content))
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
    argv = core_argv(binary, rules, targets, min(_FILE_TIMEOUT_S, remaining))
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


def _note_unparsed(ctx: AnalysisContext, path: str) -> None:
    ctx.add_note(
        "SEMGREP_PARSE_ERROR",
        "the file does not parse completely; security findings there may be missing",
        metric="SVD",
        path=path,
    )


def _check_errors(
    ctx: AnalysisContext,
    output: dict[str, Any],
    proc: ProcResult,
    batch: _Batch,
    names: dict[str, str],
) -> None:
    """Parse errors become notes naming the file; anything else fails the engine."""
    failures: list[tuple[EngineStatus, str]] = []
    for error in output["errors"]:
        kind = error.get("error_type")
        kind = kind[0] if isinstance(kind, list) else str(kind)
        location = (error.get("location") or {}).get("path", "")
        path = names.get(location)
        if kind in _PARSE_ERRORS and path is not None:
            if location.startswith("head/"):
                _note_unparsed(ctx, path)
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


# -- results -----------------------------------------------------------------


class _Source:
    """Redacted source lines of one side of the change."""

    def __init__(self, contents: dict[str, bytes]) -> None:
        self._contents = contents
        self._lines: dict[str, list[str]] = {}

    def line(self, path: str, number: int, *, mask_strings: bool = False) -> str:
        if path not in self._lines:
            self._lines[path] = self._contents[path].decode("utf-8", "replace").split("\n")
        lines = self._lines[path]
        text = lines[number - 1].strip() if 0 < number <= len(lines) else ""
        if mask_strings:
            text = re.sub(r"([\"'`])(?:\\.|(?!\1).)*\1", r"\1***\1", text)
        return redact(text)[:_SNIPPET_CHARS]


def _spans(node: Any) -> Iterable[tuple[int, int]]:
    """Line ranges anywhere inside a trace node of semgrep-core's JSON."""
    if isinstance(node, dict):
        if "start" in node and "end" in node:
            yield node["start"]["line"], node["end"]["line"]
            return
        node = list(node.values())
    if isinstance(node, list):
        for item in node:
            yield from _spans(item)


def _trace(raw: dict[str, Any] | None, path: str, source: _Source) -> tuple[Location, ...]:
    """Source, intermediate variables and sink; empty unless both ends are known."""
    if not raw:
        return ()
    ends = [list(_spans(raw.get(key))) for key in ("taint_source", "taint_sink")]
    if not all(ends):
        return ()
    steps = [ends[0][0], *_spans(raw.get("intermediate_vars", [])), ends[1][-1]]
    return tuple(Location(path, a, b, source.line(path, a)) for a, b in steps)


def _issues(
    output: dict[str, Any], rules: dict[str, Rule], names: dict[str, str], source: _Source
) -> Iterable[tuple[str, SecurityIssue]]:
    for result in output["results"]:
        staged = result["path"]
        path = names[staged]
        rule = rules[result["check_id"].rsplit(":", 1)[-1]]
        line, end_line = result["start"]["line"], result["end"]["line"]
        trace = _trace(result["extra"].get("dataflow_trace"), path, source)
        yield (
            staged.partition("/")[0],
            SecurityIssue(
                engine="semgrep",
                rule=rule.id,
                cwe=rule.cwe,
                level=rule.level,
                confidence=rule.confidence,
                proof="taint" if rule.proof == "taint" and trace else "pattern",
                path=path,
                line=line,
                end_line=end_line,
                message=rule.message,
                remediation=rule.remediation,
                snippet=source.line(path, line, mask_strings=rule.cwe == 798),
                trace=trace,
            ),
        )


def _order(issue: SecurityIssue) -> tuple[Any, ...]:
    steps = tuple((s.line, s.end_line) for s in issue.trace)
    return (issue.path, issue.line, issue.end_line, issue.rule, len(steps), steps, issue.snippet)


def _unique(issues: Iterable[SecurityIssue]) -> list[SecurityIssue]:
    """One result per rule and sink, the shortest trace winning."""
    kept: dict[tuple[str, int, int, str], SecurityIssue] = {}
    for issue in sorted(issues, key=_order):
        kept.setdefault((issue.path, issue.line, issue.end_line, issue.rule), issue)
    return list(kept.values())


class SemgrepEngine:
    name = "semgrep"

    def __init__(self, rules_dir: Path | None = None) -> None:
        self._rules_dir = rules_dir

    def run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        started = time.monotonic()

        def result(
            status: EngineStatus, detail: str = "", data: SecurityData | None = None
        ) -> EngineResult[SecurityData]:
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

    def _analyse(self, ctx: AnalysisContext, started: float) -> SecurityData | None:
        tests = ctx.policy.includes_tests("SVD")
        limit = ctx.policy.limits.max_file_bytes

        def load(snapshot: Any, paths: Iterable[str]) -> dict[str, bytes]:
            contents = {}
            for path in paths:
                content = snapshot.read(path)
                if content is None:
                    raise _Failure(EngineStatus.CRASHED, f"cannot read {path!r}")
                if len(content) <= limit:
                    contents[path] = content
                else:
                    ctx.add_note(
                        "SEMGREP_SKIPPED_LARGE_FILE",
                        "not analysed: larger than limits.max_file_bytes",
                        metric="SVD",
                        path=path,
                    )
            return contents

        head = load(
            ctx.head,
            (p for p in ctx.analysed_files(tests=tests) if ctx.language(p) in LANGUAGES),
        )
        if not head:
            return None
        binary = _core_binary(ctx.repo)
        if binary is None:
            raise _Failure(EngineStatus.MISSING, "semgrep-core not found")
        rules = load_rules(self._rules_dir)
        deadline = started + ctx.policy.engine(self.name).timeout_s
        data = SecurityData(files=sorted(head))
        # The core only parses files some rule could match, so check all of them here.
        for path in data.files:
            module = ctx.head_module(path)
            if module is not None and module.has_syntax_error:
                _note_unparsed(ctx, path)
        data.issues = self._scan(ctx, binary, rules, "head", head, deadline)
        if ctx.mode is Scope.PR_DIFF and ctx.base is not None:
            data.baseline = []
            # Without a result at head there is nothing a baseline could explain away.
            if data.issues:
                before = sorted(
                    c.old_path or c.path
                    for c in ctx.changes.values()
                    if c.status != "added" and not ctx.is_excluded(c.old_path or c.path)
                )
                base = load(ctx.base, (p for p in before if ctx.language(p) in LANGUAGES))
                # A counterpart at base is matched by rule, so other rules cannot matter.
                fired = {issue.rule for issue in data.issues}
                matching = [r for r in rules if r.id in fired]
                data.baseline = self._scan(ctx, binary, matching, "base", base, deadline)
        return data

    def _scan(
        self,
        ctx: AnalysisContext,
        binary: Path,
        rules: Sequence[Rule],
        side: str,
        contents: dict[str, bytes],
        deadline: float,
    ) -> list[SecurityIssue]:
        if not contents:
            return []
        with tempfile.TemporaryDirectory(prefix="caliper-semgrep-") as scratch:
            work = Path(scratch).resolve()
            prepared = {
                p: normalise_modules(c) if ctx.language(p) in ECMA else c
                for p, c in contents.items()
            }
            staged = stage(prepared.get, sorted(prepared), work / side)
            names = {f"{side}/{name}": path for name, path in staged.items()}
            batches = _batches(
                ((name, str(ctx.language(path)), prepared[path]) for name, path in names.items()),
                rules,
            )
            with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
                outputs = list(
                    pool.map(
                        lambda item: _run_batch(binary, work, item[0], item[1], deadline),
                        enumerate(batches),
                    )
                )
        by_id = {r.id: r for r in rules}
        source = _Source(contents)
        issues = []
        for batch, (output, proc) in zip(batches, outputs, strict=True):
            _check_errors(ctx, output, proc, batch, names)
            issues += (issue for _, issue in _issues(output, by_id, names, source))
        return _unique(issues)
