"""Self-contained HTML report: no scripts, no external requests, light and dark.

Every value that comes from the report is escaped; a restrictive Content Security Policy
is a second line of defence.
"""

from __future__ import annotations

from html import escape

from caliper.report.common import (
    WOULD_BLOCK,
    by_severity,
    excluded_line,
    gating_groups,
    headline,
    location,
    next_step,
    one_line,
    short_ref,
    unenforced_line,
    unverified_packages,
    visible,
)
from caliper.report.remediation import recipe
from caliper.report.routing import route_review
from caliper.schema.v1_1 import Finding, Report, Severity, Verdict

_MAX_FINDINGS = 2000
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
# Icon and word always accompany the status colour.
_STATUS = {
    Verdict.BLOCK: ("critical", "✕"),
    Verdict.INCOMPLETE: ("serious", "?"),
    Verdict.REVIEW: ("warning", "!"),
    Verdict.PASS: ("good", "✓"),
}
_SEVERITY_STATUS = {
    Severity.BLOCK: ("critical", "✕"),
    Severity.REVIEW: ("warning", "!"),
    Severity.WARNING: ("neutral", "▲"),
    Severity.INFO: ("neutral", "i"),
}

_DARK = """
  color-scheme: dark;
  --page: #0b0b0b; --surface: #191919; --text: #efefef; --muted: #9c9c9c;
  --line: #303030; --ring: rgba(255,255,255,0.10); --fill: #338ced; --track: #0e3d7e;
"""
_CSS = f"""
:root {{
  color-scheme: light;
  --page: #f9f9f9; --surface: #ffffff; --text: #191919; --muted: #666666;
  --line: #e7e7e7; --ring: rgba(11,11,11,0.10); --fill: #257de0; --track: #cce3fd;
  --critical: #dc3c3d; --serious: #f18a59; --warning: #fbb315; --good: #0aac23;
  --neutral: #8a8a8a;
}}
@media (prefers-color-scheme: dark) {{ :root:where(:not([data-theme="light"])) {{{_DARK}}} }}
:root[data-theme="dark"] {{{_DARK}}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--page); color: var(--text); line-height: 1.5;
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }}
main {{ max-width: 960px; margin: 0 auto; padding: 24px 16px 48px; }}
h1 {{ font-size: 20px; margin: 0 0 4px; }}
h2 {{ font-size: 16px; margin: 32px 0 8px; }}
p {{ margin: 8px 0; }}
.muted {{ color: var(--muted); }}
.card {{ background: var(--surface); border: 1px solid var(--ring); border-radius: 8px;
  padding: 16px; margin: 12px 0; }}
.verdict {{ display: flex; gap: 16px; align-items: center; }}
.verdict strong {{ font-size: clamp(30px, 9vw, 48px); line-height: 1.1; }}
.icon {{ display: inline-grid; place-items: center; width: 24px; height: 24px; flex: none;
  border-radius: 50%; font-weight: 700; font-size: 14px; color: #0b0b0b; }}
.verdict .icon {{ width: 48px; height: 48px; font-size: 28px; }}
.critical {{ background: var(--critical); color: #ffffff; }}
.serious {{ background: var(--serious); }}
.warning {{ background: var(--warning); }}
.good {{ background: var(--good); }}
.neutral {{ background: var(--neutral); }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
.tile {{ margin: 0; }}
.tile b {{ display: block; font-size: 28px; }}
.meter {{ display: grid; grid-template-columns: 9em 1fr 7em; gap: 12px; align-items: center;
  margin: 8px 0; }}
.track {{ background: var(--track); height: 12px; border-radius: 0 4px 4px 0; overflow: hidden; }}
.track i {{ display: block; height: 100%; background: var(--fill); border-radius: 0 4px 4px 0; }}
.track.empty {{ background: none; border: 1px dashed var(--line); }}
.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.scroll {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; padding: 6px 12px 6px 0; border-bottom: 1px solid var(--line);
  vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; }}
code, pre {{ font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace;
  overflow-wrap: anywhere; }}
pre {{ white-space: pre-wrap; border-left: 3px solid var(--line); padding-left: 12px; margin: 8px 0; }}
.finding {{ display: flex; gap: 12px; }}
.finding > div {{ min-width: 0; flex: 1; }}
summary {{ cursor: pointer; }}
ul, ol {{ margin: 8px 0; padding-left: 20px; }}
@media (max-width: 560px) {{ .meter {{ grid-template-columns: 1fr; gap: 2px; }}
  .meter .num {{ text-align: left; }} .scroll table {{ min-width: 520px; }} }}
@media print {{ body {{ background: #fff; }} * {{ print-color-adjust: exact; }} }}
"""


def _e(value: object) -> str:
    return escape(visible(str(value)), quote=True)


def _icon(status: tuple[str, str]) -> str:
    colour, glyph = status
    return f'<span class="icon {colour}" aria-hidden="true">{glyph}</span>'


def _code(value: object) -> str:
    return f"<code>{_e(value)}</code>"


def _prose(text: str) -> str:
    """Escaped text whose `quoted` commands are shown as code."""
    parts = text.split("`")
    return "".join(_code(p) if i % 2 else _e(p) for i, p in enumerate(parts))


def _quoted(text: str) -> str:
    """Untrusted text for :func:`_prose`, which gives backquotes a meaning."""
    return "`" + one_line(text).replace("`", "'") + "`"


def _verdict(report: Report) -> str:
    enforcement = report.enforcement
    detail = f"enforcement: {enforcement.mode.value}, exit code {enforcement.exit_code}"
    if enforcement.approved:
        detail += ", approved by a human"
    refs = f"{short_ref(report.base)} to " if report.base else ""
    excluded = excluded_line(report, _code)
    explained = unenforced_line(report)
    return (
        f'<div class="card"><div class="verdict">{_icon(_STATUS[report.verdict])}'
        f"<div><strong>{_e(headline(report))}</strong>"
        f'<div class="muted">{_e(detail)}</div></div></div>'
        f"{f'<p>{_prose(explained)}</p>' if explained else ''}"
        f"<p>{_prose(next_step(report, _quoted))}</p>"
        f"{f'<p>Changed but not analysed (excluded): {excluded}</p>' if excluded else ''}"
        f'<p class="muted">{_e(report.mode.value)} · {_code(refs + short_ref(report.head))} · '
        f"{_e(report.generated_at)}</p></div>"
    )


def _tiles(report: Report) -> str:
    groups = {title: len(found) for title, found in gating_groups(report)}
    softened = groups.get(WOULD_BLOCK, 0)
    tiles = (
        ("Blocking findings", groups.get("Blocking", 0)),
        *([(WOULD_BLOCK, softened)] if softened else []),
        ("Review findings", len(by_severity(report.findings, Severity.REVIEW))),
        ("Warnings and notes", len(by_severity(report.findings, Severity.WARNING, Severity.INFO))),
        ("Files analysed", report.coverage.analysed_files),
        ("Lines of code", report.coverage.sloc),
    )
    cells = "".join(
        f'<div class="card tile"><span class="muted">{name}</span><b>{value:,}</b></div>'
        for name, value in tiles
    )
    return f'<div class="tiles">{cells}</div>'


def _meter(name: str, value: float | None) -> str:
    if value is None:
        bar, label = '<div class="track empty"></div>', "not measured"
    else:
        bar = f'<div class="track"><i style="width:{value * 20:.1f}%"></i></div>'
        label = f"{value:.2f} / 5"
    return (
        f'<div class="meter" title="{name}: {label}"><span>{name}</span>{bar}'
        f'<span class="num">{label}</span></div>'
    )


def _profile(report: Report) -> str:
    profile = report.profile
    meters = "".join(
        _meter(name, value)
        for name, value in (
            ("P1 Structural", profile.p1_struct),
            ("P2 Agentic drift", profile.p2_agentic),
            ("P3 Security", profile.p3_security),
            ("P4 Integrity", profile.p4_integrity),
            ("Caliper index", profile.caliper_index),
        )
    )
    return (
        f"<h2>Quality profile</h2><p class='muted'>{_e(profile.label)}. It never affects the "
        f'verdict.</p><div class="card">{meters}</div>'
    )


def _metrics(report: Report) -> str:
    rows = ""
    for abbr, metric in report.metrics.items():
        score = "–" if metric.score is None else f"{metric.score:.2f}"
        reason = "" if metric.status.value == "ok" else "; ".join(n.message for n in metric.notes)
        values = ", ".join(
            f"{k}={v}" for k, v in sorted(metric.values.items()) if isinstance(v, int | float)
        )
        rows += (
            f"<tr><td>{_e(abbr)}</td><td>{_e(metric.status.value.replace('_', ' '))}</td>"
            f'<td class="num">{score}</td><td class="muted">{_e(reason or values)}</td></tr>'
        )
    return (
        '<h2>Metrics</h2><div class="card scroll"><table><tr><th>Metric</th><th>Status</th>'
        f'<th class="num">Score</th><th>Measured</th></tr>{rows}</table></div>'
    )


def _finding(finding: Finding) -> str:
    where = location(finding)
    head = f"<strong>{_e(finding.rule_id)} {_e(finding.code)}</strong>"
    if where:
        head += f" {_code(where)}"
    body = f"<p>{_e(finding.message)}</p>"
    if finding.value is not None and (
        finding.threshold is not None or not isinstance(finding.value, str)
    ):
        limit = "" if finding.threshold is None else f", limit {finding.threshold}"
        body += f'<p class="muted">Measured {_e(finding.value)}{_e(limit)}</p>'
    if finding.remediation:
        body += f"<p>Hint: {_e(finding.remediation)}</p>"
    snippet = finding.evidence.get("snippet")
    if isinstance(snippet, str) and snippet.strip():
        lines = visible(snippet[:600], newlines=True)
        body += f"<pre>{escape(lines, quote=True)}</pre>"
    info = recipe(finding.rule_id)
    steps = "".join(f"<li>{_e(step)}</li>" for step in info.steps)
    avoid = f"<p>Avoid: {_e(info.avoid)}</p>" if info.avoid else ""
    body += (
        f"<details><summary>How to fix: {_e(info.summary)}</summary><ol>{steps}</ol>"
        f"{avoid}</details>"
    )
    return (
        f'<div class="card finding">{_icon(_SEVERITY_STATUS[finding.severity])}'
        f'<div>{head} <span class="muted">{finding.severity.value}</span>{body}</div></div>'
    )


def _findings(report: Report) -> str:
    out = ""
    shown = 0
    others = by_severity(report.findings, Severity.WARNING, Severity.INFO)
    for title, found in (*gating_groups(report), ("Warnings and notes", others)):
        if found and shown < _MAX_FINDINGS:
            batch = found[: _MAX_FINDINGS - shown]
            shown += len(batch)
            out += f"<h2>{title} ({len(found)})</h2>" + "".join(_finding(f) for f in batch)
    if shown < len(report.findings):
        out += f'<p class="muted">{len(report.findings) - shown} more finding(s) not shown.</p>'
    return out or "<h2>Findings</h2><p>No findings.</p>"


def _incomplete(report: Report) -> str:
    if not report.incomplete:
        return ""
    items = "".join(
        f"<li>{_code(c.engine)} ({c.criticality.value}): {_e(c.detail or c.code)}</li>"
        for c in report.incomplete
    )
    return f'<h2>Analysis that did not complete</h2><div class="card"><ul>{items}</ul></div>'


def _routing(report: Report, codeowners: str | None) -> str:
    routes = route_review(report, codeowners)
    if not routes:
        return ""
    rows = "".join(
        f"<tr><td>{_e(r.role)}</td><td>{_e(', '.join(r.rules))}</td>"
        f"<td>{_e(', '.join(r.owners) or '–')}</td></tr>"
        for r in routes
    )
    return (
        '<h2>Review routing</h2><div class="card scroll"><table><tr><th>Reviewer</th>'
        f"<th>Rules</th><th>Code owners</th></tr>{rows}</table></div>"
    )


def _run_details(report: Report) -> str:
    coverage = report.coverage
    facts = [
        f"{coverage.analysed_files} of {coverage.total_files} files analysed, "
        f"{coverage.excluded_files} excluded"
    ]
    if coverage.unsupported_languages:
        counts = ", ".join(f"{n} {k}" for k, n in sorted(coverage.unsupported_languages.items()))
        facts.append(f"Not analysed (unsupported language): {counts}")
    if coverage.skipped_files:
        facts.append(f"Skipped: {', '.join(coverage.skipped_files[:50])}")
    items = "".join(f"<li>{_e(f)}</li>" for f in facts)
    items += "".join(
        f"<li>{_e(n.code)}: {_e(n.message)} {_code(n.path) if n.path else ''}</li>"
        for n in [*unverified_packages(report), *report.notes][:200]
    )
    rows = "".join(
        f"<tr><td>{_e(e.name)}</td><td>{_e(e.version or '–')}</td><td>{e.status.value}</td>"
        f'<td class="num">{e.duration_ms:,} ms</td><td class="muted">{_e(e.detail)}</td></tr>'
        for e in report.engines
    )
    engines = ""
    if rows:
        engines = (
            '<div class="card scroll"><table><tr><th>Engine</th><th>Version</th><th>Status</th>'
            f'<th class="num">Time</th><th>Detail</th></tr>{rows}</table></div>'
        )
    return f'<h2>Coverage, notes and engines</h2><div class="card"><ul>{items}</ul></div>{engines}'


def render_html(report: Report, *, codeowners: str | None = None) -> str:
    body = "".join(
        (
            _verdict(report),
            _tiles(report),
            _incomplete(report),
            _findings(report),
            _routing(report, codeowners),
            _profile(report),
            _metrics(report),
            _run_details(report),
        )
    )
    footer = f"Caliper {report.tool_version} · report schema {report.schema_version}"
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>Caliper: {report.verdict.value}</title>\n<style>{_CSS}</style>\n</head>\n"
        f"<body><main><h1>Caliper report</h1>{body}"
        f'<p class="muted">{_e(footer)}</p></main></body>\n</html>\n'
    )
