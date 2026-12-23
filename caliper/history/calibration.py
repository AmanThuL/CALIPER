"""Calibration against the SDD 8.1 targets, from shadow telemetry or a labelled corpus.

Alerts on one PR are not independent: they come from the same change, author and habit.
So a PR counts once per rule, whatever the number of alerts. With several labelled alerts
it contributes the share that was right. Precision and recall are means over those PRs,
and their number is the sample size.

A PR is judged by its last run, under the most recent policy of its repository, so that
tuning shows. An earlier run of that PR under the same policy and tool version adds the
alerts that were labelled: an agreed alert that the author then fixed is what the gate is
for, and the last run no longer has it.

Recall is stated only when the data can contain misses: a corpus with expected results,
or telemetry in which a reviewer labelled at least one miss for that rule or tier. A BLOCK
rule does not pass without it.
The false-alert budget counts PRs: a PR is a false alert when an alert on it was labelled
false and none was labelled agree. PRs with unlabelled alerts only are extrapolated.

A status is given only with enough data: enough labelled PRs that one false alert can be
told apart from the target, and enough PRs that one false PR can be told apart from the
budget. This module recommends; it never changes policy.
"""

from __future__ import annotations

import csv
import json
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from caliper.config.models import RULE_CATALOG, Policy, RuleBand
from caliper.errors import UsageError
from caliper.history.db import RunRecord
from caliper.history.shadow import ShadowLabel, ShadowRecord, ShadowRun
from caliper.schema.v1_1 import MetricStatus

__all__ = [
    "CalibrationReport",
    "Correlation",
    "RuleStats",
    "calibrate",
    "calibrate_benchmark",
    "correlate_outcomes",
    "load_benchmark",
    "spearman",
    "wilson",
]

Status = Literal["pass", "fail", "insufficient_data"]
Tier = Literal["BLOCK", "REVIEW"]

_Z95 = 1.959963984540054
# SDD 8.1: minimum precision, minimum recall, false-alert PRs per 100 PRs.
_TARGETS: dict[str, tuple[float, float, float]] = {
    "BLOCK": (0.90, 0.75, 0.5),
    "REVIEW": (0.50, 0.80, 5.0),
}
_PRECISION_OVERRIDES = {"PHR-001": 0.99}
_DEFAULT_MIN_SAMPLES = 30
_RECALL_MISSING = (
    "recall not measured (target {target:.2f}): no missed defect was ever labelled, so nothing "
    "shows what {name} overlooks; label misses with `caliper shadow label PR RULE missed --path "
    "FILE`, or measure recall on a labelled corpus with `caliper shadow report --benchmark FILE`"
)
_RECALL_MISSING_IN_CORPUS = (
    "recall not measured (target {target:.2f}): no case of the corpus expects {name}"
)


def wilson(successes: float, total: int) -> tuple[float, float] | None:
    """95% Wilson score interval of a proportion, None without observations.

    ``successes`` is a fraction when an observation can be partly right.
    """
    if not 0 <= successes <= total:
        raise ValueError("successes must be between 0 and total")
    if total == 0:
        return None
    share = successes / total
    denominator = 1 + _Z95**2 / total
    centre = share + _Z95**2 / (2 * total)
    margin = _Z95 * math.sqrt(share * (1 - share) / total + _Z95**2 / (4 * total**2))
    return (
        max(0.0, (centre - margin) / denominator),
        min(1.0, (centre + margin) / denominator),
    )


_PullRequest = tuple[str, str]
"""Repository and pull request id."""
_AlertKey = tuple[_PullRequest, str, str]
"""Pull request, rule id and fingerprint."""


@dataclass
class _Outcome:
    """What one rule did on one PR."""

    agree: int = 0
    false: int = 0
    unlabelled: int = 0
    missed: int = 0

    def add(self, other: _Outcome) -> None:
        self.agree += other.agree
        self.false += other.false
        self.unlabelled += other.unlabelled
        self.missed += other.missed

    @property
    def alerts(self) -> int:
        return self.agree + self.false + self.unlabelled


def _share(pairs: Iterable[tuple[int, int]]) -> tuple[float, int]:
    """(summed share, count) of the (good, bad) pairs that hold an observation."""
    shares = [good / (good + bad) for good, bad in pairs if good + bad]
    return math.fsum(shares), len(shares)


@dataclass(frozen=True)
class RuleStats:
    """Numbers and judgement for one rule, or for a whole tier (``name`` = the tier)."""

    name: str
    tier: Tier
    prs: int
    alerts: int
    alerting_prs: int
    """PRs with at least one alert."""
    agree: int
    false_alerts: int
    unlabelled: int
    missed: int
    false_alert_prs: int
    """Flagged PRs with an alert labelled false and none labelled agree."""
    labelled_prs: int
    """Sample size of the precision: PRs with a labelled alert, once per rule."""
    precision: float | None
    precision_interval: tuple[float, float] | None
    recall: float | None
    recall_interval: tuple[float, float] | None
    alerts_per_100: float | None
    false_alerts_per_100: float | None
    """Share of false-alert PRs among judged PRs, extrapolated to the flagged ones."""
    target_precision: float
    target_recall: float
    false_alert_budget: float
    required_labelled: int
    required_prs: int
    status: Status
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class CalibrationReport:
    prs: int
    tiers: tuple[RuleStats, ...]
    rules: tuple[RuleStats, ...]
    enforce: tuple[str, ...] = ()
    """BLOCK rules whose data meets the targets: they may be enforced."""
    do_not_enforce: tuple[str, ...] = ()
    """BLOCK rules whose data misses the targets."""
    notes: tuple[str, ...] = field(default=())

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


@dataclass
class _Reasons:
    """Why a rule does not pass, by what each reason does to the status."""

    failures: list[str] = field(default_factory=list)
    shortfalls: list[str] = field(default_factory=list)
    remarks: list[str] = field(default_factory=list)

    @property
    def status(self) -> Status:
        return "fail" if self.failures else "insufficient_data" if self.shortfalls else "pass"


def _judge_precision(stats: RuleStats, reasons: _Reasons) -> None:
    if stats.labelled_prs < stats.required_labelled:
        reasons.shortfalls.append(
            f"{stats.labelled_prs} PRs with labelled alerts, {stats.required_labelled} needed "
            "(a PR counts once)"
        )
    elif stats.precision is not None and stats.precision < stats.target_precision:
        reasons.failures.append(
            f"precision {stats.precision:.3f} is below {stats.target_precision:.2f}"
        )


def _judge_budget(stats: RuleStats, worst_prs: int, reasons: _Reasons) -> None:
    """``worst_prs``: the false-alert PRs if every unlabelled alert turned out false."""
    budget, false_prs = stats.false_alert_budget, stats.false_alert_prs
    estimated = stats.false_alerts_per_100
    if false_prs > budget * max(stats.prs, stats.required_prs) / 100:
        # More false PRs than the budget allows even over the minimum number of PRs.
        reasons.failures.append(f"{false_prs} false-alert PRs exceed {budget:g} per 100 PRs")
    elif stats.prs < stats.required_prs:
        reasons.shortfalls.append(
            f"{stats.prs} PRs, {stats.required_prs} needed to judge the alert budget"
        )
    elif estimated is not None and estimated > budget:
        reasons.failures.append(
            f"estimated {estimated:.2f} false-alert PRs per 100 exceed {budget:g}"
        )
    elif stats.tier == "BLOCK" and worst_prs > budget * stats.prs / 100:
        # A false block is too costly to be judged by extrapolation.
        reasons.shortfalls.append(
            f"unlabelled alerts on {worst_prs - false_prs} PRs could break the budget"
        )


def _judge_recall(
    stats: RuleStats, truths: int, reasons: _Reasons, *, min_samples: int, complete_truth: bool
) -> None:
    """``truths``: the PRs with a known defect."""
    if stats.recall is None:
        missing = _RECALL_MISSING_IN_CORPUS if complete_truth else _RECALL_MISSING
        # An overlooked defect is why a BLOCK rule exists, so silence is not a pass.
        where = reasons.shortfalls if stats.tier == "BLOCK" else reasons.remarks
        where.append(missing.format(target=stats.target_recall, name=stats.name))
    elif stats.recall < stats.target_recall:
        text = f"recall {stats.recall:.3f}"
        if truths >= min_samples:
            reasons.failures.append(f"{text} is below {stats.target_recall:.2f}")
        else:
            reasons.shortfalls.append(f"{text} rests on only {truths} PRs with known defects")


def _evaluate(
    name: str,
    tier: Tier,
    per_pr: Sequence[_Outcome],
    per_rule: Sequence[_Outcome],
    prs: int,
    *,
    min_samples: int,
    complete_truth: bool,
) -> RuleStats:
    """``per_pr`` holds one outcome per PR, ``per_rule`` one per PR and rule."""
    target_precision, target_recall, budget = _TARGETS[tier]
    target_precision = _PRECISION_OVERRIDES.get(name, target_precision)
    total = _Outcome()
    for outcome in per_pr:
        total.add(outcome)
    flagged = [o for o in per_pr if o.alerts]
    judged = [o for o in flagged if o.agree or o.false]
    false_prs = sum(1 for o in judged if not o.agree)

    right, labelled = _share((o.agree, o.false) for o in per_rule)
    found, truths = _share((o.agree, o.missed) for o in per_rule)
    recall = found / truths if truths and (complete_truth or total.missed) else None
    estimated = None
    if judged and prs:
        estimated = 100.0 * false_prs / len(judged) * len(flagged) / prs
    elif prs and not flagged:
        estimated = 0.0
    stats = RuleStats(
        name=name,
        tier=tier,
        prs=prs,
        alerts=total.alerts,
        alerting_prs=len(flagged),
        agree=total.agree,
        false_alerts=total.false,
        unlabelled=total.unlabelled,
        missed=total.missed,
        false_alert_prs=false_prs,
        precision=right / labelled if labelled else None,
        labelled_prs=labelled,
        precision_interval=wilson(right, labelled),
        recall=recall,
        recall_interval=wilson(found, truths) if recall is not None else None,
        alerts_per_100=100.0 * total.alerts / prs if prs else None,
        false_alerts_per_100=estimated,
        target_precision=target_precision,
        target_recall=target_recall,
        false_alert_budget=budget,
        # One false alert among fewer samples than this cannot be told from the target.
        required_labelled=max(min_samples, math.ceil(round(1 / (1 - target_precision), 6))),
        required_prs=math.ceil(100 / budget),
        status="insufficient_data",
        reasons=(),
    )
    reasons = _Reasons()
    _judge_precision(stats, reasons)
    if not complete_truth:  # a corpus's mix of cases is not a PR stream: it has no budget
        _judge_budget(stats, sum(1 for o in flagged if not o.agree), reasons)
    _judge_recall(stats, truths, reasons, min_samples=min_samples, complete_truth=complete_truth)
    return replace(
        stats,
        status=reasons.status,
        reasons=(*reasons.failures, *reasons.shortfalls, *reasons.remarks),
    )


def _report(
    outcomes: Mapping[str, Mapping[_PullRequest, _Outcome]],
    prs: int,
    policy: Policy,
    *,
    min_samples: int,
    complete_truth: bool,
    notes: Iterable[str],
) -> CalibrationReport:
    """``outcomes`` maps rule id to PR to what happened."""
    tier_rules: dict[Tier, list[str]] = {
        "BLOCK": [r for r, c in sorted(policy.rules.items()) if c.band is RuleBand.BLOCK],
        "REVIEW": [r for r, c in sorted(policy.rules.items()) if c.band is RuleBand.REVIEW],
    }
    tiers: list[RuleStats] = []
    rules: list[RuleStats] = []
    for tier, members in tier_rules.items():
        combined: dict[_PullRequest, _Outcome] = {}
        separate: list[_Outcome] = []
        for rule_id in members:
            per_pr = outcomes.get(rule_id, {})
            separate += per_pr.values()
            for pr, outcome in per_pr.items():
                combined.setdefault(pr, _Outcome()).add(outcome)
            rules.append(
                _evaluate(
                    rule_id,
                    tier,
                    list(per_pr.values()),
                    list(per_pr.values()),
                    prs,
                    min_samples=min_samples,
                    complete_truth=complete_truth,
                )
            )
        tiers.append(
            _evaluate(
                tier,
                tier,
                list(combined.values()),
                separate,
                prs,
                min_samples=min_samples,
                complete_truth=complete_truth,
            )
        )
    block = [s for s in rules if s.tier == "BLOCK"]
    return CalibrationReport(
        prs=prs,
        tiers=tuple(tiers),
        rules=tuple(sorted(rules, key=lambda s: s.name)),
        enforce=tuple(s.name for s in block if s.status == "pass"),
        do_not_enforce=tuple(s.name for s in block if s.status == "fail"),
        notes=tuple(notes),
    )


def _latest(runs: Iterable[tuple[int, ShadowRun]]) -> ShadowRun:
    """The run that finished last; logs are merged, so file order only breaks ties."""
    return max(runs, key=lambda item: (item[1].generated_at, item[0]))[1]


def _select_runs(
    runs: Sequence[ShadowRun], digest: str | None, notes: list[str]
) -> list[ShadowRun]:
    """The runs under the policy to judge: ``digest``, else each repository's latest."""
    numbered = list(enumerate(runs))
    current = {
        repo: _latest(r for r in numbered if r[1].repo == repo).policy_digest
        for repo in {run.repo for run in runs}
    }
    if digest == "all":
        kept = list(runs)
    elif digest is not None:
        kept = [r for r in runs if digest and r.policy_digest.startswith(digest)]
        if not kept:
            raise UsageError(f"no recorded run has a policy digest starting with {digest!r}")
    else:
        kept = [r for r in runs if r.policy_digest == current[r.repo]]
        if len(kept) < len(runs):
            old = {(r.repo, r.policy_digest) for r in runs} - set(current.items())
            notes.append(
                f"warning: {len(runs) - len(kept)} run(s) under {len(old)} earlier policy "
                "version(s) are left out; choose with --policy-digest"
            )
    digests = sorted({r.policy_digest[:12] or "unknown" for r in kept})
    if len(digests) > 1:
        notes.append(f"warning: the runs mix {len(digests)} policies: {', '.join(digests)}")
    return kept


def _read_labels(
    records: Sequence[ShadowRecord],
) -> tuple[dict[_AlertKey, str], set[_AlertKey]]:
    """The latest label of each alert, and the misses."""
    labels: dict[_AlertKey, tuple[str, int, str]] = {}
    misses: set[_AlertKey] = set()
    for position, record in enumerate(records):
        if not isinstance(record, ShadowLabel):
            continue
        # A miss has no fingerprint; its path tells two misses on one PR apart.
        identity = record.fingerprint or f"path:{record.path or ''}"
        key = ((record.repo, record.pr), record.rule_id, identity)
        if record.label == "missed":
            misses.add(key)
        else:
            entry = (record.at or "", position, record.label)
            labels[key] = max(entry, labels.get(key, entry))
    return {key: label for key, (_, _, label) in labels.items()}, misses


def _counted_alerts(
    pr: _PullRequest, runs: Sequence[tuple[int, ShadowRun]], labels: Mapping[_AlertKey, str]
) -> set[_AlertKey]:
    """Alerts of the last run, and labelled ones of comparable earlier runs."""
    last = _latest(runs)
    basis = (last.policy_digest, last.tool_version)
    found: set[_AlertKey] = set()
    for _, run in runs:
        if (run.policy_digest, run.tool_version) == basis:
            keys = ((pr, a.rule_id, a.fingerprint) for a in run.findings)
            found.update(k for k in keys if run is last or k in labels)
    return found


def calibrate(
    records: Sequence[ShadowRecord],
    policy: Policy,
    *,
    min_samples: int = _DEFAULT_MIN_SAMPLES,
    policy_digest: str | None = None,
) -> CalibrationReport:
    """Judge every BLOCK and REVIEW rule of ``policy`` on shadow telemetry.

    ``policy_digest`` selects the runs under one policy (a prefix is enough) or ``all``;
    by default the most recent policy of each repository.
    """
    labels, misses = _read_labels(records)
    notes: list[str] = []
    every_run = [r for r in records if isinstance(r, ShadowRun)]
    selected: dict[_PullRequest, list[tuple[int, ShadowRun]]] = {}
    for position, run in enumerate(_select_runs(every_run, policy_digest, notes)):
        selected.setdefault((run.repo, run.pr), []).append((position, run))
    alerts: set[_AlertKey] = set()
    versions: set[str] = set()
    for pr, runs in selected.items():
        versions.add(_latest(runs).tool_version)
        alerts |= _counted_alerts(pr, runs, labels)
    if len(versions) > 1:
        notes.append(
            f"warning: the runs mix {len(versions)} Caliper versions: {', '.join(sorted(versions))}"
        )

    outcomes: dict[str, dict[_PullRequest, _Outcome]] = {}
    for key in alerts:
        pr, rule_id, _ = key
        outcome = outcomes.setdefault(rule_id, {}).setdefault(pr, _Outcome())
        label = labels.get(key)
        if label is None:
            outcome.unlabelled += 1
        elif label == "agree":
            outcome.agree += 1
        else:
            outcome.false += 1

    orphans = sum(1 for key in labels if key not in alerts)
    for key in misses:
        pr, rule_id, _ = key
        if key in alerts or pr not in selected:
            orphans += 1
            continue
        outcomes.setdefault(rule_id, {}).setdefault(pr, _Outcome()).missed += 1
    if orphans:
        notes.append(f"{orphans} label(s) match no PR or alert of the judged runs and were ignored")
    return _report(
        outcomes,
        len(selected),
        policy,
        min_samples=min_samples,
        complete_truth=False,
        notes=notes,
    )


def load_benchmark(path: Path | str) -> list[tuple[str, frozenset[str], frozenset[str]]]:
    """(case, expected rule ids, actual rule ids) from JSONL.

    Each line: ``{"case": "...", "expected": ["PHR-001"], "actual": []}``.
    """
    cases: list[tuple[str, frozenset[str], frozenset[str]]] = []
    seen: set[str] = set()
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"cannot read benchmark {path}: {exc}") from exc
    for number, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            entry: Any = json.loads(line)
            case = entry["case"]
            sets = [entry["expected"], entry["actual"]]
            if not isinstance(case, str) or not all(isinstance(s, list) for s in sets):
                raise TypeError("case must be a string, expected and actual lists")
            expected, actual = (frozenset(s) for s in sets)
            if unknown := sorted(str(r) for r in (expected | actual) if r not in RULE_CATALOG):
                raise ValueError(f"unknown rule id(s): {', '.join(unknown)}")
        except (ValueError, KeyError, TypeError) as exc:
            raise UsageError(f"{path}:{number}: invalid case: {exc}") from exc
        if case in seen:
            raise UsageError(f"{path}:{number}: duplicate case {case!r}")
        seen.add(case)
        cases.append((case, expected, actual))
    return cases


def calibrate_benchmark(
    cases: Sequence[tuple[str, frozenset[str], frozenset[str]]],
    policy: Policy,
    *,
    min_samples: int = _DEFAULT_MIN_SAMPLES,
) -> CalibrationReport:
    """The same judgement for a corpus whose expected results are the ground truth.

    Note that a corpus has its own share of defective cases, so its alert rates say
    little about a team's PR stream.
    """
    outcomes: dict[str, dict[_PullRequest, _Outcome]] = {}
    for case, expected, actual in cases:
        for rule_id in expected | actual:
            outcomes.setdefault(rule_id, {})["", case] = _Outcome(
                agree=int(rule_id in expected and rule_id in actual),
                false=int(rule_id not in expected),
                missed=int(rule_id not in actual),
            )
    return _report(
        outcomes,
        len(cases),
        policy,
        min_samples=min_samples,
        complete_truth=True,
        notes=["benchmark corpus: per-100 rates reflect its mix of cases, not team PRs"],
    )


# -- longitudinal advisory metrics -------------------------------------------


def _ranks(values: Sequence[float]) -> list[float]:
    order = sorted(range(len(values)), key=values.__getitem__)
    ranks = [0.0] * len(values)
    start = 0
    while start < len(order):
        stop = start
        while stop + 1 < len(order) and values[order[stop + 1]] == values[order[start]]:
            stop += 1
        for position in range(start, stop + 1):
            ranks[order[position]] = (start + stop) / 2 + 1
        start = stop + 1
    return ranks


def spearman(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    """Rank correlation with average ranks for ties; None if either side is constant."""
    if len(xs) != len(ys):
        raise ValueError("sequences differ in length")
    if len(xs) < 2:
        return None
    rx, ry = _ranks(xs), _ranks(ys)
    mean = (len(xs) + 1) / 2
    dx = [r - mean for r in rx]
    dy = [r - mean for r in ry]
    spread = math.sqrt(sum(d * d for d in dx) * sum(d * d for d in dy))
    if spread == 0:
        return None
    return max(-1.0, min(1.0, sum(a * b for a, b in zip(dx, dy, strict=True)) / spread))


@dataclass(frozen=True)
class Correlation:
    metric: str
    outcome: str
    rho: float | None
    """Between the metric's score (higher is better) and the outcome column."""
    samples: int
    status: Literal["measured", "insufficient_data"]


def _read_outcomes(path: Path | str) -> tuple[list[str], list[tuple[str, dict[str, float]]]]:
    try:
        with Path(path).open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            columns = [c for c in reader.fieldnames or [] if c != "commit"]
            if "commit" not in (reader.fieldnames or []) or not columns:
                raise UsageError(f"{path}: needs a 'commit' column and at least one outcome")
            rows = []
            for row in reader:
                values = {}
                for column in columns:
                    if text := (row[column] or "").strip():
                        value = float(text)
                        if not math.isfinite(value):
                            raise ValueError(f"not a finite number: {text}")
                        values[column] = value
                rows.append(((row["commit"] or "").strip().lower(), values))
    except (OSError, ValueError, csv.Error) as exc:
        raise UsageError(f"cannot read outcomes {path}: {exc}") from exc
    return columns, rows


def correlate_outcomes(
    runs: Sequence[RunRecord],
    outcomes: Path | str,
    *,
    metrics: Sequence[str] = ("CHR", "DEP", "GM", "SSD"),
    min_samples: int = 10,
) -> list[Correlation]:
    """Spearman correlation of metric scores with outcomes recorded per commit.

    The CSV has a ``commit`` column (full id or a unique prefix of 7 or more) and one
    numeric column per outcome; empty cells are skipped. The latest tree-wide run of a
    commit supplies the scores.
    """
    scores: dict[str, dict[str, float]] = {}
    for run in runs:
        if run.mode == "PR_DIFF":
            continue
        entry = scores.setdefault(run.head, {})
        for abbr, metric in run.metrics.items():
            if metric.status == MetricStatus.OK.value and metric.score is not None:
                entry[abbr] = metric.score

    columns, rows = _read_outcomes(outcomes)
    matched: list[tuple[dict[str, float], dict[str, float]]] = []
    used: set[str] = set()
    for commit, values in rows:
        hits = [head for head in scores if len(commit) >= 7 and head.startswith(commit)]
        if len(hits) != 1:
            continue
        if hits[0] in used:
            raise UsageError(f"{outcomes}: commit {commit} is listed twice")
        used.add(hits[0])
        matched.append((scores[hits[0]], values))

    result = []
    for abbr in metrics:
        for column in columns:
            pairs = [(s[abbr], v[column]) for s, v in matched if abbr in s and column in v]
            rho = spearman([p[0] for p in pairs], [p[1] for p in pairs])
            enough = len(pairs) >= min_samples and rho is not None
            result.append(
                Correlation(
                    abbr,
                    column,
                    rho,
                    len(pairs),
                    "measured" if enough else "insufficient_data",
                )
            )
    return result
