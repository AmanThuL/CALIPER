from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest

from caliper.config.loader import parse_policy
from caliper.config.models import RULE_CATALOG
from caliper.core.metrics import METRIC_PILLARS
from caliper.core.verdict import decide
from caliper.ingest.snapshot import MemorySnapshot
from caliper.report.common import next_step, visible, write_atomic
from caliper.report.html import render_html
from caliper.report.json_out import render_json
from caliper.report.markdown import render_markdown
from caliper.report.prometheus import render_prometheus
from caliper.report.remediation import RECIPES, remediation_payload
from caliper.report.routing import load_codeowners, route_review
from caliper.report.text import render_text
from caliper.schema.v1_1 import Criticality, IncompleteCause, MetricResult, Note, Report, Scope


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend(attrs)


def test_json_round_trips(rich_report):
    text = render_json(rich_report)
    assert Report.from_json(text).to_json() == rich_report.to_json()


def test_html_is_self_contained_and_escaped(rich_report):
    text = render_html(rich_report, codeowners="* @org/all\n")
    parser = _Collector()
    parser.feed(text)
    assert not {"script", "img", "iframe", "link", "a", "object"} & set(parser.tags)
    assert not [n for n, _ in parser.attributes if n.startswith("on") or n in ("src", "href")]
    assert "default-src 'none'" in text
    assert "prefers-color-scheme: dark" in text
    assert "@import" not in text and "url(" not in text
    assert "Advisory — Uncalibrated" in text
    assert "\u202e" not in text and "\x1b" not in text
    assert "&lt;script&gt;" in text


def test_html_of_a_clean_report(make_report):
    text = render_html(make_report())
    assert "PASS" in text and "No findings." in text


def test_prometheus_exposition_is_well_formed(rich_report, make_report):
    sample = re.compile(
        r'^[a-z_]+\{([a-z_]+="(\\.|[^"\\\n])*"(,[a-z_]+="(\\.|[^"\\\n])*")*)?\} -?[0-9.e+-]+$'
    )
    text = render_prometheus(rich_report)
    typed: list[str] = []
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            typed.append(line.split()[2])
        elif not line.startswith("# HELP "):
            assert sample.match(line), line
            assert line.split("{")[0] == typed[-1], "samples of a family must be contiguous"
    assert len(typed) == len(set(typed))
    assert 'caliper_verdict{repo="repo",mode="PR_DIFF",verdict="BLOCK"} 1' in text
    assert 'caliper_verdict{repo="repo",mode="PR_DIFF",verdict="PASS"} 0' in text
    # P3 and P4 had no metric: no sample, not a perfect score.
    assert 'pillar="P3_Security"' not in text
    assert "caliper_pillar_score" in text


def test_text_output_is_short_and_safe_for_a_terminal(rich_report):
    text = render_text(rich_report)
    assert text.startswith("BLOCK  (")
    assert "PHR-001  src/app/client.py:3  package" in text
    assert "Next: " in text and "exit code 1" in text
    assert "\x1b" not in text and "\u202e" not in text
    assert not [line for line in text.splitlines() if line.lstrip().startswith("::")]


def test_text_output_lists_only_a_few_findings_per_rule(make_report, finding):
    findings = [finding("COC-001", "m", path=f"f{n}.py", start_line=1) for n in range(30)]
    text = render_text(make_report(findings))
    assert "COC-001: 25 more" in text and len(text.splitlines()) < 15


@pytest.mark.parametrize("rule_id", sorted(RULE_CATALOG))
def test_every_rule_has_a_recipe(rule_id):
    recipe = RECIPES[rule_id]
    assert recipe.title and recipe.summary and recipe.steps and recipe.category


def test_remediation_payload(rich_report):
    payload = remediation_payload(rich_report)
    assert [i["rule_id"] for i in payload["items"]] == ["PHR-001", "COC-001", "SVD-002"]
    assert payload["items"][0]["recipe"]["steps"]
    assert payload["items"][0]["hint"] == "Use requests"
    assert not payload["truncated"]
    wanted = {f.fingerprint for f in rich_report.findings if f.rule_id == "PRV-001"}
    assert [i["rule_id"] for i in remediation_payload(rich_report, wanted)["items"]] == ["PRV-001"]
    limited = remediation_payload(rich_report, limit=1)
    assert limited["truncated"] and limited["total"] == 3


def test_routing_uses_the_last_matching_codeowners_line(make_report, finding):
    report = make_report(
        [
            finding("SVD-001", path="src/auth/login.py", start_line=1),
            finding("TIR-002", path="test/test_a.py", start_line=1),
            finding("AEI-001", path="src/domain/a.py", start_line=1),
        ]
    )
    owners = "# c\n*.py @all\n/src/auth/ @sec\ntest_*.py @qa\nsrc/domain @arch\n"
    routes = {r.role: r.owners for r in route_review(report, owners)}
    assert routes == {
        "security reviewer": ("@sec",),
        "test owner": ("@qa",),
        "senior architect": ("@arch",),
    }


def test_codeowners_location(make_report):
    snapshot = MemorySnapshot({"docs/CODEOWNERS": "* @d\n", "CODEOWNERS": "* @root\n"})
    assert load_codeowners(snapshot) == "* @root\n"
    assert load_codeowners(None) is None


def test_visible_shows_hidden_characters():
    assert visible("a\u202eb\x1b\nc\u200b") == "a\\u202eb\\u001b c\\u200b"


def test_write_atomic_replaces_a_symlink_instead_of_following_it(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    link = tmp_path / "out" / "report.json"
    link.parent.mkdir()
    link.symlink_to(victim)
    write_atomic(link, "new")
    assert victim.read_text() == "keep"
    assert link.read_text() == "new" and not link.is_symlink()


ENGINE = IncompleteCause(
    engine="registry", code="REGISTRY_UNAVAILABLE", criticality=Criticality.SECURITY
)
UNPARSED = IncompleteCause(
    engine="parser",
    code="PARSE_ERROR",
    criticality=Criticality.SECURITY,
    detail="has a syntax error: a.py:3",
)
HUMAN = "has to review and approve this change"


def test_advice_for_an_unenforced_block_next_to_a_failed_engine(make_report, finding):
    policy = parse_policy("rules: {ARCH-001: {enforced: false}}", "p")
    found = [finding("ARCH-001", path="a.py", start_line=1)]
    decision = decide(found, [ENGINE], policy)
    report = make_report(
        found,
        [ENGINE],
        verdict=decision.verdict,
        enforcement=decision.enforcement,
        triggers=decision.triggers,
    )
    assert (report.verdict, report.enforcement.effective_verdict) == ("BLOCK", "INCOMPLETE")
    advice = next_step(report)
    assert "did not run" in advice and HUMAN in advice
    assert "Continue with the normal merge" not in advice
    for text in (render_text(report), render_markdown(report), render_html(report)):
        assert "Continue with the normal merge" not in text
    assert remediation_payload(report)["next_step"] == advice


@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("causes", [(), (ENGINE,), (UNPARSED,), (ENGINE, UNPARSED)])
@pytest.mark.parametrize("rules", [(), ("COC-001",), ("SVD-005",), ("COC-001", "SVD-005")])
def test_advice_names_every_reason(make_report, finding, rules, causes, approved):
    found = [finding(rule, path="a.py", start_line=1) for rule in rules]
    report = make_report(found, list(causes), approved=approved)
    advice = next_step(report)
    assert ("blocking findings, then" in advice) == ("SVD-005" in rules)
    assert ("did not run" in advice) == (ENGINE in causes)
    assert ("a.py:3" in advice) == (UNPARSED in causes)
    if rules == ("COC-001",):
        assert (HUMAN in advice) != approved
    assert ("normal merge process" in advice) == (not rules and not causes)


@pytest.mark.parametrize("others", [(), ("PHR-001",)])
def test_a_block_that_is_not_enforced_is_explained_everywhere(make_report, finding, others):
    found = [finding(rule, path="a.py", start_line=1) for rule in ("SVD-001", *others)]
    report = make_report(found)
    reason = "SVD-001 would block, but the policy does not enforce it"
    text, markdown, html = render_text(report), render_markdown(report), render_html(report)
    for output in (text, markdown, html):
        assert reason in output
    assert "  REVIEW SVD-001  (would block, not enforced)  a.py:1" in text
    assert "1 would block (not enforced)" in text and "1 would block (not enforced)" in markdown
    assert "### Would block, not enforced\n\n- **SVD-001" in markdown
    assert "<h2>Would block, not enforced (1)</h2>" in html
    if others:
        assert text.startswith("BLOCK  (1 blocking,") and "### Blocking\n\n- **PHR-001" in markdown
    else:
        assert text.startswith("BLOCK, counted as REVIEW  (") and "Blocking" not in markdown
        assert HUMAN in next_step(report)


def test_a_restricted_run_says_so_wherever_the_verdict_is(make_report):
    metrics = {
        "PRV": MetricResult(abbr="PRV", pillar=METRIC_PILLARS["PRV"], scope=Scope.PR_DIFF),
        "TIR": MetricResult.not_run("TIR", METRIC_PILLARS["TIR"], Scope.PR_DIFF, "not selected"),
    }
    report = make_report(metrics=metrics, notes=[Note(code="METRICS_RESTRICTED", message="m")])
    text = render_text(report)
    assert text.splitlines()[0].startswith("PASS for PRV only")
    assert "Only PRV ran" in text and "normal merge process" not in text
    assert "## Caliper verdict: PASS for PRV only" in render_markdown(report)
    assert "PASS for PRV only" in render_html(report)


def test_a_selection_that_ran_nothing_is_no_pass_for_anything(make_report):
    metrics = {"CHR": MetricResult.not_run("CHR", METRIC_PILLARS["CHR"], Scope.PR_DIFF, "no")}
    report = make_report(metrics=metrics, notes=[Note(code="METRICS_RESTRICTED", message="m")])
    text = render_text(report)
    assert text.splitlines()[0].startswith("PASS for no metric ") and "No metric ran." in text


def test_excluded_changes_are_named(make_report):
    names = [f"build/f{n:02}.py" for n in range(17)] + ["dist/`@x`\n<b>.js"]
    notes = [Note(code="EXCLUDED_CHANGE", message="m", path=p) for p in names]
    report = make_report(notes=notes)
    text, markdown, html = render_text(report), render_markdown(report), render_html(report)
    for out in (text, markdown, html):
        assert "build/f00.py" in out and "(+3 more)" in out
    assert markdown.index("build/f00.py") < markdown.index("<details>"), "not in a closed section"
    single = make_report(notes=notes[-1:])
    assert "\n<b>" not in render_text(single)
    assert "``dist/`@x` <b>.js``" in render_markdown(single)
    assert "<b>.js" not in render_html(single)


def test_file_names_in_the_advice_are_quoted(make_report):
    cause = UNPARSED.model_copy(update={"detail": "has a syntax error: `@x` <img src=x>.py:1"})
    report = make_report(causes=[cause])
    assert "``has a syntax error: `@x` <img src=x>.py:1``" in render_markdown(report)
    assert "<img" not in render_html(report)
