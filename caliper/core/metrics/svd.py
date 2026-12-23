"""SVD: security vulnerability density (SDD 5.3.2, DESIGN SVD-001..005).

SVD-005 (BLOCK) is a secret whose format was verified. SVD-001 (BLOCK, not enforced as
shipped) needs a critical Top-25 weakness that is traced from a source to a sink. Critical
without that proof, and high, ask for review; medium warns; low informs.

In a pull request a result counts only when the change introduces it:

1. The same engine is run over the base versions of the changed files, and every head
   result that has a counterpart there is dropped as pre-existing. Counterparts are
   matched by rule and source/sink text (also across files, so moved code stays old),
   then by rule and enclosing function if source or sink are still alike. Each base result
   absorbs one head result, and never one that blocks if it did not block itself: a
   weakened guard is a change.
2. What is left must involve the change: the sink or a step of the taint path is on an
   added line, or lines were removed from the function holding the sink (a deleted guard
   or sanitiser adds no line).

CodeQL has no base run, so only the second test applies to it, and its results at places
where another engine found a pre-existing result of the same weakness are dropped too.

A changed file that could not be read completely makes the metric INCOMPLETE, unless another
parser accepts it, or it was as unreadable before and nothing was added to it. A changed file that is minified asks for
review (CFG-002): it was not analysed.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass, replace
from difflib import SequenceMatcher
from typing import TYPE_CHECKING

from caliper.core import scoring
from caliper.core.verdict import PARSE_ERROR
from caliper.engines.second_parser import accepted_elsewhere
from caliper.engines.secrets import Level, SecurityData, SecurityIssue
from caliper.engines.semgrep import SemgrepData
from caliper.schema.v1_1 import (
    Confidence,
    Criticality,
    Finding,
    IncompleteCause,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Scope,
    compute_fingerprint,
)

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.ingest.context import AnalysisContext

__all__ = ["METRIC", "TOP25", "SvdMetric"]

# MITRE CWE Top 25 Most Dangerous Software Weaknesses, 2024 list.
TOP25 = frozenset(
    {
        *(79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77),
        *(287, 269, 502, 200, 863, 918, 119, 476, 798, 190, 400, 306),
    }
)
# Weaknesses that engines report under a parent or a variant id.
_FAMILY = {77: 78, 564: 89, 95: 94, 96: 94, 1336: 94, 80: 79, 23: 22, 36: 22, 73: 22}
_TITLES = {
    22: "Path traversal",
    78: "OS command injection",
    79: "Cross-site scripting",
    89: "SQL injection",
    94: "Code injection",
    209: "Error detail exposure",
    295: "Improper certificate validation",
    327: "Broken cryptography",
    338: "Weak random number generator",
    347: "Missing signature verification",
    352: "Cross-site request forgery",
    377: "Insecure temporary file",
    400: "Unbounded resource use",
    434: "Unrestricted file upload",
    489: "Debug mode",
    502: "Unsafe deserialisation",
    601: "Open redirect",
    611: "XML external entity",
    732: "Incorrect permissions",
    798: "Hard-coded credential",
    918: "Server-side request forgery",
    942: "Permissive cross-origin policy",
    1004: "Insecure cookie",
}
_RULE_BY_LEVEL = {
    Level.CRITICAL: "SVD-002",
    Level.HIGH: "SVD-002",
    Level.MEDIUM: "SVD-003",
    Level.LOW: "SVD-004",
}
_CONFIDENCE_RANK = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}
_MAX_FINDINGS = 500
_MAX_LISTED = 10


def _family(issue: SecurityIssue) -> Hashable:
    return issue.rule if issue.cwe is None else _FAMILY.get(issue.cwe, issue.cwe)


def _blocks(issue: SecurityIssue) -> bool:
    return (
        issue.level is Level.CRITICAL
        and issue.proof in ("taint", "verified-secret")
        and issue.confidence is Confidence.HIGH
        and issue.cwe in TOP25
    )


def _symbol(ctx: AnalysisContext, path: str, line: int, *, base: bool = False) -> str | None:
    module = ctx.base_module(path) if base else ctx.head_module(path)
    if module is None:
        return None
    holding = [f for f in module.functions if f.start_line <= line <= f.end_line]
    return max(holding, key=lambda f: f.start_line).qualname if holding else None


# -- baseline ----------------------------------------------------------------


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _text_key(issue: SecurityIssue) -> Hashable:
    if issue.digest:
        return (issue.digest,)
    source = issue.trace[0].code if issue.trace else ""
    return (issue.rule, _squash(issue.snippet), _squash(source))


# Two statements in one function are the same one, edited, from this similarity on.
_ALIKE = 0.6


def _edited(ctx: AnalysisContext, head: SecurityIssue, base: SecurityIssue) -> bool:
    """Whether a head result is a base result of the same function after an edit."""
    if not ctx.touches(head.path, head.line, head.end_line):
        return True
    now, before = _squash(head.snippet), _squash(base.snippet)
    if now == before:
        return True
    if not head.trace or not base.trace:
        return SequenceMatcher(None, before, now, autojunk=False).ratio() >= _ALIKE
    same_source = _squash(head.trace[0].code) == _squash(base.trace[0].code)
    return same_source and SequenceMatcher(None, before, now, autojunk=False).ratio() >= _ALIKE


def _added(ctx: AnalysisContext, issue: SecurityIssue) -> bool:
    if issue.introduced:
        return True
    spans = [(issue.path, issue.line, issue.end_line)]
    spans += [(s.path, s.line, s.end_line) for s in issue.trace]
    for path, first, last in spans:
        change = ctx.changes.get(path)
        # A file git treats as binary (UTF-16 text) has no line numbers.
        if change is not None and (change.binary or ctx.touches(path, first, last)):
            return True
    return False


def _lost_lines(ctx: AnalysisContext, issue: SecurityIssue) -> bool:
    """Whether the change removed lines from the function holding the sink."""
    change = ctx.changes.get(issue.path)
    before = ctx.base_path(issue.path)
    if change is None or before is None or not change.deleted_lines:
        return False
    symbol = _symbol(ctx, issue.path, issue.line)
    if symbol is None:
        return True
    module = ctx.base_module(before)
    if module is None:
        return True
    return any(
        f.start_line <= n <= f.end_line
        for f in module.functions
        if f.qualname == symbol
        for n in change.deleted_lines
    )


def _new_results(
    ctx: AnalysisContext, head: list[SecurityIssue], base: list[SecurityIssue]
) -> tuple[list[SecurityIssue], list[SecurityIssue]]:
    """(results with no counterpart at base, results that existed before)."""

    def at_base(issue: SecurityIssue) -> str:
        return ctx.base_path(issue.path) or ""

    def by_role(issue: SecurityIssue) -> Hashable:
        return ctx.is_test(issue.path), _text_key(issue)

    def tests_only(issue: SecurityIssue) -> Hashable:
        return _text_key(issue) if ctx.is_test(issue.path) else None

    # Code that moves keeps its results, except out of a test: there they weighed less.
    passes: list[tuple[Callable[[SecurityIssue], Hashable], Callable[[SecurityIssue], Hashable]]]
    passes = [
        (lambda i: (at_base(i), _text_key(i)), lambda i: (i.path, _text_key(i))),
        (by_role, by_role),
        (tests_only, _text_key),
        (
            lambda i: (at_base(i), i.rule, _symbol(ctx, i.path, i.line)),
            lambda i: (i.path, i.rule, _symbol(ctx, i.path, i.line, base=True)),
        ),
    ]
    # Untouched results claim their counterparts first, so the added one stays new.
    pending = sorted(head, key=lambda i: (_added(ctx, i), i.path, i.line, i.rule, i.digest))
    remaining = list(base)
    old: list[SecurityIssue] = []
    for number, (head_key, base_key) in enumerate(passes):
        by_function = number == len(passes) - 1
        available: dict[Hashable, list[SecurityIssue]] = {}
        for issue in remaining:
            available.setdefault(base_key(issue), []).append(issue)
        unmatched = []
        for issue in pending:
            candidates = available.get(head_key(issue), [])
            counterpart = next(
                (
                    c
                    for c in candidates
                    # A secret is only the same secret if its value is.
                    if (not issue.digest or c.digest == issue.digest)
                    and (_blocks(_cap_tests(ctx, c)) or not _blocks(_cap_tests(ctx, issue)))
                    and (not by_function or _edited(ctx, issue, c))
                ),
                None,
            )
            if counterpart is None:
                unmatched.append(issue)
            else:
                candidates.remove(counterpart)
                old.append(issue)
        pending = unmatched
        remaining = [issue for issues in available.values() for issue in issues]
    return pending, old


def _introduced(
    ctx: AnalysisContext, data: dict[str, SecurityData]
) -> tuple[list[SecurityIssue], int]:
    """Results the change is responsible for, and how many pre-existing weaknesses remain."""
    new: list[SecurityIssue] = []
    old: list[SecurityIssue] = []
    for name in sorted(data, key=lambda n: (data[n].baseline is None, n)):
        issues = data[name].issues
        baseline = data[name].baseline
        if baseline is None:
            known = {(i.path, _family(i), i.line) for i in old}
            fresh = [i for i in issues if (i.path, _family(i), i.line) not in known]
            new += [i for i in fresh if _added(ctx, i)]
        else:
            fresh, existing = _new_results(ctx, issues, baseline)
            old += existing
            new += [i for i in fresh if _added(ctx, i) or (not i.digest and _lost_lines(ctx, i))]
    return new, len(_merge(old))


# -- merging -----------------------------------------------------------------


@dataclass
class _Cluster:
    """Results of one weakness at one place, possibly from several engines."""

    members: list[SecurityIssue]
    path: str
    family: Hashable
    first: int
    last: int
    digest: str

    def accepts(self, issue: SecurityIssue) -> bool:
        return (
            issue.path == self.path
            and _family(issue) == self.family
            and issue.line <= self.last
            and issue.end_line >= self.first
            and (not issue.digest or self.digest in ("", issue.digest))
        )

    def add(self, issue: SecurityIssue) -> None:
        self.members.append(issue)
        self.first = min(self.first, issue.line)
        self.last = max(self.last, issue.end_line)
        self.digest = self.digest or issue.digest

    def best(self) -> SecurityIssue:
        return min(
            self.members,
            key=lambda i: (
                not _blocks(i),
                i.level.rank,
                i.proof == "pattern",
                _CONFIDENCE_RANK[i.confidence],
                -len(i.trace),
                i.engine,
                i.rule,
            ),
        )


def _merge(issues: Iterable[SecurityIssue]) -> list[_Cluster]:
    clusters: list[_Cluster] = []
    # Secrets with a value first, so that a rule on the same line joins the right one.
    ordered = sorted(
        issues, key=lambda i: (i.path, not i.digest, i.line, i.end_line, i.engine, i.rule)
    )
    for issue in ordered:
        cluster = next((c for c in clusters if c.accepts(issue)), None)
        if cluster is None:
            cluster = _Cluster([], issue.path, _family(issue), issue.line, issue.end_line, "")
            clusters.append(cluster)
        cluster.add(issue)
    return clusters


def _cap_tests(ctx: AnalysisContext, issue: SecurityIssue) -> SecurityIssue:
    """Test code is not deployed, so code weaknesses there do not block.

    The secret scanner grades its own results: a live credential is live anywhere.
    """
    if issue.engine == "secrets" or not ctx.is_test(issue.path):
        return issue
    certain = issue.proof == "taint" and issue.confidence is Confidence.HIGH
    cap = Level.HIGH if certain else Level.MEDIUM
    return replace(issue, level=cap) if issue.level.rank < cap.rank else issue


# -- files that were not analysed ---------------------------------------------


def _overlooked(ctx: AnalysisContext, path: str, gaps: Iterable[tuple[int, int]]) -> list[int]:
    """Added lines of code that the rules did not see."""
    change = ctx.changes.get(path)
    source = ctx.head.read(path) or b""
    module = ctx.head_module(path)
    lines = {n for n, line in enumerate(source.split(b"\n"), 1) if line.strip()}
    if change is not None and not change.binary:
        lines &= change.added_lines
    if module is not None and not module.has_syntax_error:
        lines &= module.code_lines
    return sorted(n for n in lines if any(first <= n <= last for first, last in gaps))


def _ranges(lines: list[int]) -> str:
    """``3-5, 9``"""
    parts: list[list[int]] = []
    for line in lines:
        if parts and parts[-1][1] == line - 1:
            parts[-1][1] = line
        else:
            parts.append([line, line])
    shown = [f"{a}-{b}" if b > a else str(a) for a, b in parts[:_MAX_LISTED]]
    return ", ".join(shown) + (" and more" if len(parts) > _MAX_LISTED else "")


def _unread(
    ctx: AnalysisContext, hub: EngineHub, data: SemgrepData
) -> tuple[list[IncompleteCause], list[Note]]:
    """Files that the rules could not read completely, by whose fault it is.

    What another parser accepts is valid, so the change is not to blame. Then only added
    lines among those left out are worth a mention.
    """
    changed = ctx.mode is Scope.PR_DIFF
    fresh = [p for p in data.unparsed if p not in data.long_unparsed]
    valid: set[str] = set()
    if changed:
        modules = {p: ctx.head_module(p) for p in fresh}
        valid = {p for p, m in modules.items() if m is not None and not m.has_syntax_error}
        if rejected := set(fresh) - valid:
            valid |= accepted_elsewhere(ctx, hub, rejected)
    missed = {p: _overlooked(ctx, p, data.gaps.get(p, ())) for p in sorted(valid)}
    notes = [
        Note(
            code="SEMGREP_UNREAD_LINES",
            message="added code in valid syntax that the security rules cannot read, not "
            f"checked: line {_ranges(lines)}",
            metric="SVD",
            path=path,
        )
        for path, lines in missed.items()
        if lines
    ]
    advisory = [p for p in data.unparsed if not changed or p not in fresh or missed.get(p)]
    failed = [p for p in fresh if changed and p not in valid]
    causes = []
    for paths, criticality in (
        (failed, Criticality.SECURITY),
        (advisory, Criticality.ADVISORY),
    ):
        if not paths:
            continue
        listed = ", ".join(paths[:_MAX_LISTED])
        more = f" and {len(paths) - _MAX_LISTED} more" if len(paths) > _MAX_LISTED else ""
        causes.append(
            IncompleteCause(
                engine="semgrep",
                code=PARSE_ERROR,
                criticality=criticality,
                detail=f"cannot be read completely by the security rules: {listed}{more}",
            )
        )
    return causes, notes


def _minified(ctx: AnalysisContext, data: SemgrepData) -> list[Finding]:
    """A change that adds minified code adds code that nobody can review as it is."""
    if ctx.mode is not Scope.PR_DIFF:
        return []
    return [
        ctx.finding(
            "CFG-002",
            f"changed source file was not analysed for security flaws because it is minified: {p}",
            path=p,
            evidence={"file": p, "reason": "minified"},
            remediation=(
                "Commit the source it was built from, or fetch the library as a dependency. If "
                "the file has to be here, compare it with the published build and let a code "
                "owner add its path to extend_exclude in the policy on the base branch."
            ),
        )
        for p in data.minified
    ]


# -- findings ----------------------------------------------------------------


def _finding(ctx: AnalysisContext, cluster: _Cluster) -> tuple[Level, Finding]:
    issue = cluster.best()
    rule_id = _RULE_BY_LEVEL[issue.level]
    if _blocks(issue):
        rule_id = "SVD-005" if issue.proof == "verified-secret" else "SVD-001"
    cwe = None if issue.cwe is None else f"CWE-{issue.cwe}"
    symbol = _symbol(ctx, issue.path, issue.line)
    title = _TITLES.get(issue.cwe or 0, "Security weakness")
    message = f"{title}{f' ({cwe})' if cwe else ''}: {issue.message}"
    evidence: dict[str, object] = {
        "cwe": cwe,
        "top25": issue.cwe in TOP25,
        "level": issue.level.value,
        "proof": issue.proof,
        "engines": sorted({i.engine for i in cluster.members}),
        "rules": sorted({i.rule for i in cluster.members}),
        "snippet": issue.snippet,
    }
    if issue.trace:
        source, sink = issue.trace[0], issue.trace[-1]
        evidence["source"] = {"path": source.path, "line": source.line, "code": source.code}
        evidence["sink"] = {"path": sink.path, "line": sink.line, "code": sink.code}
        message += f" Tainted input enters at line {source.line}."
    if issue.digest:
        evidence["secret"] = {"kind": issue.rule, "digest": issue.digest}
    finding = ctx.finding(
        rule_id,
        message,
        path=issue.path,
        start_line=issue.line,
        end_line=issue.end_line,
        symbol=symbol,
        value=cwe,
        confidence=issue.confidence,
        evidence=evidence,
        remediation=issue.remediation,
    )
    # Which engines agreed must not change the identity of a finding.
    identity = {"cwe": cwe, "snippet": issue.snippet, "digest": issue.digest}
    fingerprint = compute_fingerprint(rule_id, issue.path, symbol, identity)
    return issue.level, finding.model_copy(update={"fingerprint": fingerprint})


class SvdMetric:
    abbr = "SVD"
    pillar = Pillar.P3_SECURITY
    scopes = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines = ("semgrep", "secrets", "codeql")

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        results = hub.run_many(self.engines)
        notes: list[Note] = []
        data: dict[str, SecurityData] = {}
        unmeasured = False
        for name, result in results.items():
            if result.status.is_failure:
                # Semgrep and the secret scanner are the measurement; CodeQL adds to it.
                unmeasured |= name != "codeql" or ctx.policy.engine(name).required
                message = f"{name}: {result.status.value}: {result.detail}"
                notes.append(Note(code="ENGINE_FAILED", message=message, metric=self.abbr))
            elif result.data is not None:
                data[name] = result.data

        preexisting = 0
        if ctx.mode is Scope.PR_DIFF:
            issues, preexisting = _introduced(ctx, data)
        else:
            issues = [i for d in data.values() for i in d.issues]
        clusters = _merge(_cap_tests(ctx, i) for i in issues)
        found = [_finding(ctx, cluster) for cluster in clusters]
        found.sort(key=lambda f: f[1].sort_key())

        counts = Counter(level for level, _ in found)
        critical, high = counts[Level.CRITICAL], counts[Level.HIGH]
        medium = counts[Level.MEDIUM]
        kloc = ctx.sloc(tests=ctx.policy.includes_tests(self.abbr)) / 1000
        weight = scoring.vulnerability_weight(critical, high, medium)
        values: dict[str, object] = {
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": counts[Level.LOW],
            "w_vuln": round(weight, 6),
            "kloc": kloc,
            "w_vuln_per_kloc": round(weight / max(0.1, kloc), 6),
            "preexisting": preexisting,
            "files_scanned": len({p for d in data.values() for p in d.files}),
        }
        if len(found) > _MAX_FINDINGS:
            message = f"{len(found) - _MAX_FINDINGS} further finding(s) not listed"
            notes.append(Note(code="FINDINGS_TRUNCATED", message=message, metric=self.abbr))

        semgrep = data.get("semgrep")
        causes: list[IncompleteCause] = []
        unanalysed: list[Finding] = []
        if isinstance(semgrep, SemgrepData):
            causes, unread = _unread(ctx, hub, semgrep)
            notes += unread
            unanalysed = _minified(ctx, semgrep)

        score: float | None = None
        if unmeasured or any(c.criticality is Criticality.SECURITY for c in causes):
            status = MetricStatus.INCOMPLETE
        elif "semgrep" not in data:
            status = MetricStatus.NOT_APPLICABLE
            message = "no source file of a supported language was analysed"
            notes.append(Note(code="NOT_APPLICABLE", message=message, metric=self.abbr))
        else:
            status = MetricStatus.OK
            score = scoring.score_svd(critical, high, medium, kloc)
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            status=status,
            score=score,
            values=values,
            findings=[*unanalysed, *(finding for _, finding in found[:_MAX_FINDINGS])],
            incomplete=causes,
            notes=notes,
        )


METRIC = SvdMetric()
