"""The versioned JSON report."""

from __future__ import annotations

from caliper.schema.v1_1 import Report


def render_json(report: Report) -> str:
    return report.to_json() + "\n"
