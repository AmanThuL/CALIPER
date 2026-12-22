"""A self-contained HTML dashboard of the tracking database.

No scripts and no external resources: charts are inline SVG with native tooltips and a
table view each, so the file works offline and in a locked-down browser. Everything that
comes from the database is escaped. Trends use tree-wide runs, because a PR run scores
only its diff; verdicts and triggers use every run.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from html import escape
from pathlib import Path

from caliper.errors import CaliperError
from caliper.history.db import RunRecord, find_regressions
from caliper.schema.v1_1 import MetricStatus, Scope, Verdict

__all__ = ["render_dashboard", "write_dashboard"]

_ADVISORY = "Advisory — Uncalibrated"
_PILLARS = ("P1 Structural", "P2 Agentic drift", "P3 Security", "P4 Integrity")
_TOP_TRIGGERS = 8
_MAX_REGRESSIONS = 15
# A status is always an icon and a word as well as a colour.
_VERDICTS = {
    Verdict.PASS.value: ("good", "✓"),
    Verdict.REVIEW.value: ("warning", "◆"),
    Verdict.INCOMPLETE.value: ("serious", "?"),
    Verdict.BLOCK.value: ("critical", "✕"),
}

_LIGHT = (
    "--page:#f9f9f9;--surface:#ffffff;--ink:#191919;--ink2:#666666;--grid:#e7e7e7;"
    "--axis:#c2c2c2;--ring:rgba(11,11,11,.10);--series:#257de0;--good:#0aac23;"
    "--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;color-scheme:light"
)
_DARK = (
    "--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;"
    "--axis:#474747;--ring:rgba(255,255,255,.10);--series:#338ced;--good:#0aac23;"
    "--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;color-scheme:dark"
)
_CSS = f""":root{{{_LIGHT}}}
@media (prefers-color-scheme:dark){{:root:where(:not([data-theme="light"])){{{_DARK}}}}}
:root[data-theme="dark"]{{{_DARK}}}
*{{box-sizing:border-box}}
body{{margin:0;padding:24px;background:var(--page);color:var(--ink);
 font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:960px;margin:0 auto}}
h1{{font-size:20px;margin:0}} h2{{font-size:15px;margin:0 0 2px}} h3{{font-size:13px;margin:0}}
h1,h2{{overflow-wrap:anywhere}}
p{{margin:0}} .sub{{color:var(--ink2);font-size:13px}}
.badge{{display:inline-block;border:1px solid var(--axis);border-radius:10px;padding:0 8px;
 font-size:12px;color:var(--ink2)}}
.card{{background:var(--surface);border:1px solid var(--ring);border-radius:8px;
 padding:16px;margin-top:16px;overflow-x:auto}}
.tiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;
 margin-top:16px}}
.tiles .card{{margin:0}} .value{{font-size:28px;font-weight:600}}
.multiples{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(360px,100%),1fr));gap:16px;
 margin-top:8px}}
svg{{display:block;width:100%;height:auto;overflow:visible}}
/* A wide chart scrolls in its card rather than shrinking its text out of reach. */
svg.wide{{min-width:680px}}
svg text{{fill:var(--ink2);font-size:11px;font-variant-numeric:tabular-nums}}
.grid{{stroke:var(--grid);stroke-width:1}} .axis{{stroke:var(--axis);stroke-width:1}}
.ref{{stroke:var(--ink2);stroke-width:1.5;stroke-dasharray:6 4}}
.line{{fill:none;stroke:var(--series);stroke-width:2;stroke-linejoin:round;stroke-linecap:round}}
.dot{{fill:var(--series);stroke:var(--surface);stroke-width:2}}
.hit{{fill:transparent}} g.point:hover .dot,g.point:focus .dot{{r:6}}
.bars{{list-style:none;margin:8px 0 0;padding:0}}
.bars li{{display:grid;grid-template-columns:minmax(0,min(40%,240px)) 1fr;gap:10px;align-items:center;
 min-height:28px}} .bars .name{{text-align:right;font-size:12px;overflow-wrap:break-word}}
.track{{display:flex;align-items:center;gap:8px;border-left:1px solid var(--axis);
 align-self:stretch;font-size:11px;color:var(--ink2);padding-right:40px}}
.bar{{height:16px;flex:0 0 auto;border-radius:0 4px 4px 0;background:var(--series)}}
.bars li:hover .bar{{opacity:.8}}
.good{{color:var(--good)}} .warning{{color:var(--warning)}}
.serious{{color:var(--serious)}} .critical{{color:var(--critical)}}
.bar.good,.bar.warning,.bar.serious,.bar.critical{{background:currentColor}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}}
th,td{{text-align:left;padding:4px 12px 4px 0;border-bottom:1px solid var(--grid);
 vertical-align:top;overflow-wrap:break-word}}
th{{color:var(--ink2);font-weight:500}} td{{font-variant-numeric:tabular-nums}}
details{{margin-top:8px}} summary{{color:var(--ink2);font-size:12px;cursor:pointer}}"""


@dataclass(frozen=True)
class _Point:
    when: str
    commit: str
    value: float


def _date(text: str) -> str:
    return text[:10]


def _positions(times: Sequence[str], left: float, right: float) -> list[float]:
    """Proportional to time; evenly spaced if a timestamp cannot be read."""
    try:
        stamps = [datetime.fromisoformat(t).timestamp() for t in times]
    except ValueError:
        stamps = [float(i) for i in range(len(times))]
    span = max(stamps) - min(stamps)
    if span == 0:
        if len(stamps) == 1:
            return [(left + right) / 2]
        stamps = [float(i) for i in range(len(times))]
        span = stamps[-1]
    return [left + (s - min(stamps)) / span * (right - left) for s in stamps]


def _table(head: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Cells are escaped here."""
    header = "".join(f"<th>{escape(h)}</th>" for h in head)
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table>"


def _table_view(head: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    return f"<details><summary>Table view</summary>{_table(head, rows)}</details>"


def _line_chart(
    points: Sequence[_Point],
    *,
    width: int,
    height: int,
    top: float,
    ticks: Sequence[float],
    unit: str,
    label: str,
    reference: tuple[float, str] | None = None,
) -> str:
    left, upper, lower = 34.0, 10.0, height - 22.0
    # A reference line is named beyond its end, clear of the data.
    right = width - (84.0 if reference else 12.0)

    def y(value: float) -> float:
        return lower - min(value, top) / top * (lower - upper)

    wide = ' class="wide"' if width > 600 else ""
    parts = [f'<svg{wide} viewBox="0 0 {width} {height}" role="img" aria-label="{escape(label)}">']
    for tick in ticks:
        style = "axis" if tick == 0 else "grid"
        parts.append(
            f'<line class="{style}" x1="{left}" x2="{right}" y1="{y(tick):.1f}" y2="{y(tick):.1f}"/>'
            f'<text x="{left - 6}" y="{y(tick) + 4:.1f}" text-anchor="end">{tick:g}{unit}</text>'
        )
    if reference:
        value, name = reference
        parts.append(
            f'<line class="ref" x1="{left}" x2="{right}" y1="{y(value):.1f}" y2="{y(value):.1f}"/>'
            f'<text x="{right + 6}" y="{y(value) + 4:.1f}">{escape(name)}</text>'
        )
    xs = _positions([p.when for p in points], left + 8, right - 8)
    path = " ".join(f"{x:.1f},{y(p.value):.1f}" for x, p in zip(xs, points, strict=True))
    parts.append(f'<polyline class="line" points="{path}"/>')
    for x, point in zip(xs, points, strict=True):
        tip = escape(f"{_date(point.when)} · {point.commit[:10]} · {point.value:.2f}{unit}")
        parts.append(
            f'<g class="point" tabindex="0"><title>{tip}</title>'
            f'<circle class="hit" cx="{x:.1f}" cy="{y(point.value):.1f}" r="12"/>'
            f'<circle class="dot" cx="{x:.1f}" cy="{y(point.value):.1f}" r="4"/></g>'
        )
    ends = [(xs[0], points[0], "start")]
    if xs[-1] - xs[0] > 80:
        ends.append((xs[-1], points[-1], "end"))
    for x, point, anchor in ends:
        anchor = anchor if len(points) > 1 else "middle"
        parts.append(
            f'<text x="{x:.1f}" y="{height - 6}" text-anchor="{anchor}">'
            f"{escape(_date(point.when))}</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


def _breakable(name: str) -> str:
    """Escaped, with rule codes wrapping at underscores rather than mid-word."""
    return escape(name).replace("_", "_<wbr>")


def _bars(rows: Sequence[tuple[str, int, str, str]]) -> str:
    """Horizontal bars of (name, count, fill class, tooltip), one baseline, value at the tip.

    HTML rather than SVG so that the labels keep their size on a narrow screen.
    """
    longest = max(count for _, count, _, _ in rows) or 1
    lines = "".join(
        f'<li tabindex="0" title="{escape(tip)}"><span class="name">{_breakable(name)}</span>'
        f'<span class="track"><span class="bar {fill}" style="flex-basis:{100 * count / longest:.1f}%">'
        f"</span><span>{count}</span></span></li>"
        for name, count, fill, tip in rows
    )
    return f'<ul class="bars">{lines}</ul>'


def _card(title: str, subtitle: str, body: str) -> str:
    return (
        f'<section class="card"><h2>{escape(title)}</h2>'
        f'<p class="sub">{escape(subtitle)}</p>{body}</section>'
    )


def _empty(message: str) -> str:
    return f'<p class="sub">{escape(message)}</p>'


def _ratio_points(runs: Sequence[RunRecord]) -> tuple[list[_Point], float | None]:
    points, baseline = [], None
    for run in runs:
        metric = run.metrics.get("CHR")
        if run.mode == Scope.PR_DIFF.value or metric is None:
            continue
        ratio = metric.numbers.get("churn_ratio")
        if metric.status == MetricStatus.OK.value and ratio is not None:
            points.append(_Point(run.commit_time, run.head, 100.0 * ratio))
            baseline = metric.numbers.get("baseline_churn", baseline)
    return points, None if baseline is None else 100.0 * baseline


def _churn_card(runs: Sequence[RunRecord]) -> str:
    points, baseline = _ratio_points(runs)
    title = "14-day churn (CHR)"
    subtitle = "Share of new lines modified or deleted within 14 days, fully observed lines only"
    if not points:
        return _card(title, subtitle, _empty("No longitudinal audit with observed lines yet."))
    highest = max([p.value for p in points] + [baseline or 0.0]) * 1.15 or 1.0
    step = next(s for s in (1, 2, 5, 10, 20, 25, 50) if highest / s <= 5)
    top = step * math.ceil(highest / step)
    chart = _line_chart(
        points,
        width=920,
        height=220,
        top=top,
        ticks=range(0, top + 1, step),
        unit="%",
        label="Churn ratio over time",
        reference=None if baseline is None else (baseline, f"tolerance {baseline:g}%"),
    )
    rows = [[_date(p.when), p.commit[:10], f"{p.value:.2f}%"] for p in points]
    return _card(title, subtitle, chart + _table_view(["Date", "Commit", "Churn"], rows))


def _profile_card(runs: Sequence[RunRecord]) -> str:
    tree = [r for r in runs if r.mode != Scope.PR_DIFF.value]
    title = "Pillar profile over time"
    subtitle = f"0 to 5, higher is better, tree-wide runs. {_ADVISORY}; never affects a verdict."
    series = [(name, [r.pillars[i] for r in tree]) for i, name in enumerate(_PILLARS)]
    series.append((f"Caliper Index ({_ADVISORY})", [r.caliper_index for r in tree]))
    if all(v is None for _, values in series for v in values):
        return _card(title, subtitle, _empty("No tree-wide run with scores yet."))
    panels = []
    for name, values in series:
        points = [
            _Point(r.commit_time, r.head, v)
            for r, v in zip(tree, values, strict=True)
            if v is not None
        ]
        chart = (
            _line_chart(
                points,
                width=420,
                height=150,
                top=5.0,
                ticks=(0, 1, 2, 3, 4, 5),
                unit="",
                label=name,
            )
            if points
            else _empty("not measured in tree-wide runs")
        )
        panels.append(f"<div><h3>{escape(name)}</h3>{chart}</div>")
    rows = [
        [_date(r.commit_time), r.head[:10]]
        + ["–" if v is None else f"{v:.2f}" for v in (*r.pillars, r.caliper_index)]
        for r in tree
    ]
    head = ["Date", "Commit", *_PILLARS, "Index (advisory)"]
    body = f'<div class="multiples">{"".join(panels)}</div>' + _table_view(head, rows)
    return _card(title, subtitle, body)


def _verdict_card(runs: Sequence[RunRecord]) -> str:
    counts = Counter(r.verdict for r in runs)
    rows = [
        (f"{icon} {verdict}", counts[verdict], fill, f"{verdict}: {counts[verdict]} runs")
        for verdict, (fill, icon) in _VERDICTS.items()
    ]
    table = _table_view(["Verdict", "Runs"], [[v, str(counts[v])] for v in _VERDICTS])
    return _card("Verdict mix", f"All {len(runs)} recorded runs", _bars(rows) + table)


def _trigger_card(runs: Sequence[RunRecord]) -> str:
    title, subtitle = "Top triggers", "Runs in which each rule contributed to the verdict"
    hits: Counter[tuple[str, str]] = Counter()
    findings: Counter[tuple[str, str]] = Counter()
    for run in runs:
        for key, count in {(t.rule_id, t.code): t.count for t in run.triggers}.items():
            hits[key] += 1
            findings[key] += count
    if not hits:
        return _card(title, subtitle, _empty("No rule has triggered."))
    ranked = sorted(hits.items(), key=lambda item: (-item[1], item[0]))[:_TOP_TRIGGERS]
    rows = [
        (f"{rule} {code}", n, "bar", f"{rule}: {n} runs, {findings[rule, code]} findings")
        for (rule, code), n in ranked
    ]
    table = _table_view(
        ["Rule", "Code", "Runs", "Findings"],
        [[rule, code, str(n), str(findings[rule, code])] for (rule, code), n in ranked],
    )
    return _card(title, subtitle, _bars(rows) + table)


def _regression_card(runs: Sequence[RunRecord]) -> str:
    title, subtitle = "Regressions", "Between consecutive tree-wide runs, newest first"
    rows = [
        [
            _date(comparison.after.commit_time),
            comparison.after.head[:10],
            item.kind,
            item.subject,
            f"{item.before} → {item.after}",
            "tool or policy changed" if comparison.config_changed else "",
        ]
        for comparison in reversed(find_regressions(runs))
        for item in comparison.regressions
    ]
    if not rows:
        return _card(title, subtitle, _empty("No regression between recorded runs."))
    head = ["Date", "Commit", "Kind", "Subject", "Change", "Note"]
    shown = rows[:_MAX_REGRESSIONS]
    if len(rows) > len(shown):
        subtitle += f" ({len(shown)} of {len(rows)})"
    return _card(title, subtitle, _table(head, shown))


def _tile(name: str, value: str, note: str) -> str:
    return (
        f'<div class="card"><p class="sub">{escape(name)}</p>'
        f'<p class="value">{value}</p><p class="sub">{escape(note)}</p></div>'
    )


def _tiles(runs: Sequence[RunRecord]) -> str:
    latest = runs[-1]
    fill, icon = _VERDICTS.get(latest.verdict, ("serious", "?"))
    verdict = f'<span class="{fill}" aria-hidden="true">{icon}</span> {escape(latest.verdict)}'
    points, baseline = _ratio_points(runs)
    churn = f"{points[-1].value:.1f}%" if points else "–"
    churn_note = (
        f"as of {_date(points[-1].when)}; tolerance {baseline:g}%"
        if points and baseline is not None
        else "not measured"
    )
    indexed = [r for r in runs if r.caliper_index is not None and r.mode != Scope.PR_DIFF.value]
    index = f"{indexed[-1].caliper_index:.2f}" if indexed else "–"
    return (
        '<div class="tiles">'
        + _tile("Latest verdict", verdict, f"{_date(latest.commit_time)} · {latest.head[:10]}")
        + _tile("14-day churn", escape(churn), churn_note)
        + _tile("Caliper Index (0–5)", escape(index), _ADVISORY)
        + _tile("Recorded runs", str(len(runs)), f"since {_date(runs[0].commit_time)}")
        + "</div>"
    )


def render_dashboard(runs: Sequence[RunRecord], *, title: str = "Caliper") -> str:
    """The dashboard of ``runs`` (oldest first, as ``HistoryDB.runs`` returns them)."""
    repos = sorted({r.repo for r in runs})
    sections = []
    for repo in repos:
        own = [r for r in runs if r.repo == repo]
        sections.append(
            (f'<h2 style="margin-top:28px">{escape(repo)}</h2>' if len(repos) > 1 else "")
            + _tiles(own)
            + _churn_card(own)
            + _profile_card(own)
            + _verdict_card(own)
            + _trigger_card(own)
            + _regression_card(own)
        )
    heading = f"{title} — {repos[0]}" if len(repos) == 1 else title
    body = "".join(sections) or _card("No data", "Record a run to see it here.", "")
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(heading)}</title><style>{_CSS}</style></head><body><main>"
        f'<h1>{escape(heading)}</h1><p><span class="badge">{_ADVISORY}</span> '
        '<span class="sub">Scores are uncalibrated design heuristics; verdicts come from '
        "rules alone.</span></p>"
        f"{body}</main></body></html>\n"
    )


def write_dashboard(
    runs: Sequence[RunRecord], destination: Path | str, *, title: str = "Caliper"
) -> Path:
    path = Path(destination)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_dashboard(runs, title=title), encoding="utf-8", errors="replace")
    except OSError as exc:
        raise CaliperError(f"cannot write dashboard {path}: {exc}") from exc
    return path
