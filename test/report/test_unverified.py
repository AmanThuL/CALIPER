"""A run that could not check a dependency says so wherever its result is read."""

from __future__ import annotations

import pytest

from caliper.mcp.server import _summary
from caliper.report.html import render_html
from caliper.report.markdown import render_markdown
from caliper.report.text import render_text
from caliper.schema.v1_1 import MetricResult, Note, Pillar, Scope

NOTES = [
    Note(code="API_COVERAGE_REDUCED", message="symbols were not checked"),
    Note(code="MANIFEST_NOT_READ", message="line 3: not a requirement", path="old/reqs.txt"),
    Note(code="PACKAGE_NOT_VERIFIED", message="some-lib (PyPI): HTTP 503", path="reqs.txt"),
]


@pytest.mark.parametrize("render", [render_text, render_markdown, render_html, _summary])
def test_gaps_of_the_package_check_are_shown(make_report, render) -> None:
    phr = MetricResult(
        abbr="PHR", pillar=Pillar.P3_SECURITY, scope=Scope.PR_DIFF, score=5.0, notes=NOTES
    )
    text = render(make_report(metrics={"PHR": phr}))
    assert "some-lib" in text
    assert "HTTP 503" in text
    assert "old/reqs.txt" in text
    clean = render(make_report(metrics={"PHR": phr.model_copy(update={"notes": []})}))
    assert "HTTP 503" not in clean


def test_a_comment_names_only_the_first_of_many_gaps(make_report) -> None:
    many = [
        Note(code="PACKAGE_NOT_VERIFIED", message=f"lib-{n:03} (PyPI): HTTP 503") for n in range(90)
    ]
    phr = MetricResult(
        abbr="PHR", pillar=Pillar.P3_SECURITY, scope=Scope.PR_DIFF, score=5.0, notes=many
    )
    text = render_markdown(make_report(metrics={"PHR": phr}))
    assert "lib-000" in text
    assert "lib-080" not in text
    assert "80 more" in text
