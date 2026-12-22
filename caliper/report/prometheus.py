"""Prometheus textfile-collector exposition of one run.

Scores that were not measured produce no sample. Samples carry no timestamps, as the
textfile collector requires.
"""

from __future__ import annotations

from collections import Counter
from pathlib import PurePosixPath

from caliper.schema.v1_1 import Report, Verdict

_Sample = tuple[dict[str, str], float]


def _label(value: str) -> str:
    value = value.encode("utf-8", "backslashreplace").decode("utf-8")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _number(value: float) -> str:
    return str(int(value)) if value == int(value) else repr(float(value))


def render_prometheus(report: Report) -> str:
    common = {"repo": PurePosixPath(report.repo).name, "mode": report.mode.value}
    lines: list[str] = []

    def gauge(name: str, help_text: str, samples: list[_Sample]) -> None:
        if not samples:
            return
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        for labels, value in samples:
            joined = ",".join(f'{k}="{_label(v)}"' for k, v in {**common, **labels}.items())
            lines.append(f"{name}{{{joined}}} {_number(value)}")

    gauge(
        "caliper_info",
        "Versions that produced the sample.",
        [({"version": report.tool_version, "schema_version": report.schema_version}, 1)],
    )
    gauge(
        "caliper_verdict",
        "1 for the verdict of the last run, 0 for the others.",
        [({"verdict": v.value}, int(v is report.verdict)) for v in Verdict],
    )
    gauge("caliper_exit_code", "Exit code of the last run.", [({}, report.enforcement.exit_code)])
    findings = Counter((f.rule_id, f.severity.value) for f in report.findings)
    gauge(
        "caliper_findings",
        "Findings of the last run by rule.",
        [({"rule_id": r, "severity": s}, n) for (r, s), n in sorted(findings.items())],
    )
    gauge(
        "caliper_metric_score",
        "Advisory 0-5 score of each measured metric.",
        [
            ({"metric": abbr, "pillar": m.pillar.value}, m.score)
            for abbr, m in report.metrics.items()
            if m.score is not None
        ],
    )
    gauge(
        "caliper_metric_status",
        "Status of each metric in the last run.",
        [({"metric": a, "status": m.status.value}, 1) for a, m in report.metrics.items()],
    )
    profile = report.profile
    pillars = (
        ("P1_Struct", profile.p1_struct),
        ("P2_Agentic", profile.p2_agentic),
        ("P3_Security", profile.p3_security),
        ("P4_Integrity", profile.p4_integrity),
    )
    gauge(
        "caliper_pillar_score",
        "Advisory, uncalibrated pillar score.",
        [({"pillar": name}, value) for name, value in pillars if value is not None],
    )
    if profile.caliper_index is not None:
        gauge(
            "caliper_index",
            "Advisory, uncalibrated composite index.",
            [({}, profile.caliper_index)],
        )
    gauge(
        "caliper_engine_ok",
        "0 when the engine failed to run.",
        [({"engine": e.name}, int(not e.status.is_failure)) for e in report.engines],
    )
    gauge(
        "caliper_engine_duration_seconds",
        "Wall time of each engine.",
        [({"engine": e.name}, e.duration_ms / 1000) for e in report.engines],
    )
    causes = Counter((c.engine, c.criticality.value) for c in report.incomplete)
    gauge(
        "caliper_incomplete_causes",
        "Reasons the analysis did not complete.",
        [({"engine": e, "criticality": c}, n) for (e, c), n in sorted(causes.items())],
    )
    coverage = report.coverage
    gauge(
        "caliper_files",
        "Files in scope by treatment.",
        [
            ({"state": "analysed"}, coverage.analysed_files),
            ({"state": "excluded"}, coverage.excluded_files),
            ({"state": "unsupported"}, coverage.unsupported_files),
            ({"state": "skipped"}, len(coverage.skipped_files)),
        ],
    )
    gauge("caliper_sloc", "Source lines analysed.", [({}, coverage.sloc)])
    return "\n".join(lines) + "\n"
