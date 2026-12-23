"""Optional CodeQL adapter: ingests SARIF, or runs a ``codeql`` binary.

``CALIPER_CODEQL_SARIF`` names one or more SARIF files (``os.pathsep`` separated) produced
for the analysed head, typically by an earlier CI step. Without it the binary runs only
when the policy makes ``codeql`` required. Otherwise the engine is skipped.

CodeQL results have no base-side run here, so in a pull request they are filtered to
changed lines only. Suppressions recorded in the SARIF are ignored. Results in files that
the policy excludes are dropped and counted in a note, as such files are for every engine.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from caliper.engines.base import EngineResult, EngineStatus, find_tool, run_process
from caliper.engines.secrets import Level, Location, SecurityData, SecurityIssue, redact
from caliper.engines.staging import ECMA, stage
from caliper.errors import CaliperError
from caliper.ingest.gitio import GitRepo
from caliper.ingest.snapshot import WORKTREE_LABEL
from caliper.schema.v1_1 import Confidence

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["CodeqlEngine", "parse_sarif"]

SARIF_ENV = "CALIPER_CODEQL_SARIF"
_MAX_SARIF_BYTES = 50_000_000
_CWE_TAG = re.compile(r"external/cwe/cwe-0*(\d+)$")
_TOP_CWES = (89, 78, 94, 22, 918, 79, 502)
# Classes whose precision was measured to be high enough to block, see wiki/Metrics-Reference.md. A
# result of another class asks for review however precise its query claims to be.
_BLOCKING_CWES = frozenset({77, 78, 89, 94, 95, 96, 502, 564, 1336})
_SUITES = {
    "python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "javascript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
}
_PRECISION = {
    "very-high": Confidence.HIGH,
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}


class _Unusable(CaliperError):
    def __init__(self, detail: str, status: EngineStatus = EngineStatus.CRASHED) -> None:
        super().__init__(detail)
        self.status = status


def _level(score: float) -> Level:
    """GitHub's reading of ``security-severity``."""
    if score >= 9.0:
        return Level.CRITICAL
    if score >= 7.0:
        return Level.HIGH
    return Level.MEDIUM if score >= 4.0 else Level.LOW


def _relative(uri: str, root: Path) -> str | None:
    """Repository-relative POSIX path of an artifact URI, None when it leads elsewhere."""
    parts = urlsplit(uri)
    if parts.scheme not in ("", "file"):
        return None
    path = unquote(parts.path)
    if parts.scheme == "file" or path.startswith("/"):
        try:
            path = Path(path).relative_to(root).as_posix()
        except ValueError:
            return None
    path = path.removeprefix("./")
    return None if ".." in path.split("/") else path


class _Reader:
    """Locations of one SARIF file, restricted to files of the analysed head."""

    def __init__(self, ctx: AnalysisContext, renames: dict[str, str]) -> None:
        self.ctx = ctx
        self.files = frozenset(ctx.head.files())
        self.renames = renames
        self.excluded: dict[str, int] = {}
        """Results per file that is not to be analysed."""
        self._lines: dict[str, list[str]] = {}

    def location(self, node: dict[str, Any]) -> Location | None:
        physical = node.get("physicalLocation") or {}
        uri = (physical.get("artifactLocation") or {}).get("uri")
        region = physical.get("region") or {}
        line = region.get("startLine")
        if not isinstance(uri, str) or not isinstance(line, int) or line < 1:
            return None
        path = _relative(uri, self.ctx.repo)
        path = self.renames.get(path, path) if path is not None else None
        if path is None or path not in self.files:
            return None
        end = region.get("endLine", line)
        if path not in self._lines:
            data = self.ctx.head.read(path) or b""
            self._lines[path] = data.decode("utf-8", "replace").split("\n")
        lines = self._lines[path]
        code = redact(lines[line - 1].strip())[:200] if line <= len(lines) else ""
        return Location(path, line, end if isinstance(end, int) and end >= line else line, code)


def _rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool") or {}
    components = [tool.get("driver") or {}, *(tool.get("extensions") or [])]
    return {r["id"]: r for c in components for r in c.get("rules") or [] if "id" in r}


def _results(run: dict[str, Any], reader: _Reader) -> Iterator[SecurityIssue]:
    rules = _rules(run)
    for result in run.get("results") or []:
        rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id") or ""
        rule = rules.get(rule_id, {})
        properties = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
        score = properties.get("security-severity")
        if score is None:
            continue  # a code-quality query, not a security one
        cwes = sorted(
            int(m[1]) for t in properties.get("tags") or [] if (m := _CWE_TAG.match(str(t)))
        )
        cwe = next((c for c in _TOP_CWES if c in cwes), cwes[0] if cwes else None)
        locations = result.get("locations") or []
        sink = reader.location(locations[0]) if locations else None
        if sink is None:
            reader.ctx.add_note(
                "CODEQL_UNMAPPED_RESULT",
                f"a {rule_id} result points outside the analysed files",
                metric="SVD",
            )
            continue
        if reader.ctx.is_excluded(sink.path):
            reader.excluded[sink.path] = reader.excluded.get(sink.path, 0) + 1
            continue
        trace: tuple[Location, ...] = ()
        flows = result.get("codeFlows") or []
        if flows:
            steps = flows[0]["threadFlows"][0]["locations"]
            found = (reader.location(s.get("location") or {}) for s in steps)
            trace = tuple(s for s in found if s is not None)
        confidence = _PRECISION.get(properties.get("precision", ""), Confidence.MEDIUM)
        if confidence is Confidence.HIGH and cwe not in _BLOCKING_CWES:
            confidence = Confidence.MEDIUM
        message = (result.get("message") or {}).get("text", rule_id)
        summary = (rule.get("shortDescription") or {}).get("text", rule_id)
        yield SecurityIssue(
            engine="codeql",
            rule=rule_id,
            cwe=cwe,
            level=_level(float(score)),
            confidence=confidence,
            proof="taint" if len(trace) >= 2 else "pattern",
            path=sink.path,
            line=sink.line,
            end_line=sink.end_line,
            message=redact(" ".join(str(message).split()))[:300],
            remediation=str(summary)[:300],
            snippet=sink.code,
            trace=trace if len(trace) >= 2 else (),
        )


def parse_sarif(
    ctx: AnalysisContext, data: bytes, *, renames: dict[str, str] | None = None
) -> list[SecurityIssue]:
    """Security results of a SARIF 2.1.0 document; raises when it cannot be trusted."""
    try:
        document = json.loads(data)
        runs = document["runs"]
        if document.get("version") != "2.1.0" or not runs:
            raise _Unusable("not a SARIF 2.1.0 log with runs")
        reader = _Reader(ctx, renames or {})
        issues: list[SecurityIssue] = []
        for run in runs:
            if any(i.get("executionSuccessful") is False for i in run.get("invocations") or []):
                raise _Unusable("the SARIF records an unsuccessful CodeQL run")
            for origin in run.get("versionControlProvenance") or []:
                revision = origin.get("revisionId")
                if revision and ctx.head.label != WORKTREE_LABEL and revision != ctx.head.label:
                    raise _Unusable(f"SARIF is for revision {revision[:12]}, not the head")
            issues += _results(run, reader)
        for path, count in sorted(reader.excluded.items()):
            ctx.add_note(
                "CODEQL_EXCLUDED_RESULT",
                f"{count} CodeQL result(s) in an excluded file were ignored",
                metric="SVD",
                path=path,
            )
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        raise _Unusable(f"unreadable SARIF: {type(exc).__name__}: {exc}") from exc
    return sorted(issues, key=lambda i: (i.path, i.line, i.rule, i.snippet))


def _committed(ctx: AnalysisContext, path: Path) -> bool:
    """Whether the report is part of the analysed change, and so written by its author."""
    try:
        relative = path.resolve().relative_to(ctx.repo.resolve()).as_posix()
    except ValueError:
        return False
    if ctx.head.label == WORKTREE_LABEL:
        return bool(GitRepo(ctx.repo).output("ls-files", "-z", "--", f":(literal){relative}"))
    return relative in ctx.head.files()


def _read_sarif(ctx: AnalysisContext, name: str) -> bytes:
    path = Path(name)
    if _committed(ctx, path):
        raise _Unusable(f"refusing a SARIF file tracked in the analysed repository: {name}")
    try:
        with path.open("rb") as handle:
            data = handle.read(_MAX_SARIF_BYTES + 1)
    except OSError as exc:
        raise _Unusable(f"cannot read {name}: {exc.strerror}", EngineStatus.UNAVAILABLE) from exc
    if len(data) > _MAX_SARIF_BYTES:
        raise _Unusable(f"{name} is larger than {_MAX_SARIF_BYTES} bytes")
    return data


class CodeqlEngine:
    name = "codeql"

    def run(self, ctx: AnalysisContext) -> EngineResult[SecurityData]:
        started = time.monotonic()
        version = None

        def result(
            status: EngineStatus, detail: str = "", data: SecurityData | None = None
        ) -> EngineResult[SecurityData]:
            elapsed = int((time.monotonic() - started) * 1000)
            return EngineResult(self.name, version, status, detail[:500], elapsed, data)

        try:
            configured = [p for p in os.environ.get(SARIF_ENV, "").split(os.pathsep) if p]
            required = ctx.policy.engine(self.name).required
            if not configured and not required:
                return result(EngineStatus.SKIPPED, f"not configured ({SARIF_ENV} is unset)")
            if not ctx.analysed_files():
                return result(EngineStatus.SKIPPED, "no source file to analyse")
            if configured:
                issues = [
                    issue
                    for name in configured
                    for issue in parse_sarif(ctx, _read_sarif(ctx, name))
                ]
            else:
                binary = find_tool("codeql", exclude_under=ctx.repo)
                if binary is None:
                    return result(EngineStatus.MISSING, "codeql is required but not installed")
                issues, version = self._analyse(ctx, binary, started)
            data = SecurityData(issues=issues, files=ctx.analysed_files())
            return result(EngineStatus.OK, data=data)
        except _Unusable as exc:
            return result(exc.status, str(exc))
        except Exception as exc:  # A failure is a status, never "no findings".
            return result(EngineStatus.CRASHED, f"{type(exc).__name__}: {exc}")

    def _analyse(
        self, ctx: AnalysisContext, binary: Path, started: float
    ) -> tuple[list[SecurityIssue], str | None]:
        """One database per language over private copies of the analysed files."""
        deadline = started + ctx.policy.engine(self.name).timeout_s
        tests = ctx.policy.includes_tests("SVD")

        def call(work: Path, *arguments: str) -> bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _Unusable("codeql ran out of time", EngineStatus.TIMEOUT)
            proc = run_process([binary, *arguments], work, remaining)
            status = proc.failure_status
            if status is None and proc.returncode != 0:
                status = EngineStatus.CRASHED
            if status is not None:
                raise _Unusable(f"codeql {arguments[0]}: {proc.stderr_text[-300:]}", status)
            return proc.stdout

        issues: list[SecurityIssue] = []
        files = ctx.analysed_files(tests=tests)
        with tempfile.TemporaryDirectory(prefix="caliper-codeql-") as scratch:
            work = Path(scratch).resolve()
            version = call(work, "version", "--format=terse").decode("utf-8", "replace").strip()
            for language, members in (("python", ("python",)), ("javascript", ECMA)):
                paths = [p for p in files if ctx.language(p) in members]
                if not paths:
                    continue
                source = work / f"src-{language}"
                names = stage(ctx.head.read, paths, source)
                database, report = work / f"db-{language}", work / f"{language}.sarif"
                call(
                    work,
                    "database",
                    "create",
                    str(database),
                    f"--language={language}",
                    f"--source-root={source}",
                    "--build-mode=none",
                )
                call(
                    work,
                    "database",
                    "analyze",
                    str(database),
                    _SUITES[language],
                    "--format=sarif-latest",
                    f"--output={report}",
                )
                issues += self._staged(ctx, report.read_bytes(), source, names)
        return issues, version or None

    def _staged(
        self, ctx: AnalysisContext, data: bytes, source: Path, names: dict[str, str]
    ) -> list[SecurityIssue]:
        """Map the numbered staging names in a report back to repository paths."""
        document = json.loads(data)
        for run in document.get("runs") or []:
            run.pop("versionControlProvenance", None)
        text = json.dumps(document).replace(f"file://{source}/", "")
        return parse_sarif(ctx, text.encode(), renames=names)
