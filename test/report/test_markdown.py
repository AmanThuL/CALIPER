from __future__ import annotations

import re

from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.config.loader import load_default_policy
from caliper.core.verdict import decide
from caliper.report.markdown import COMMENT_LIMIT, COMMENT_MARKER, code, escape, render_markdown
from caliper.schema.v1_1 import Coverage, Report, Scope


def _outside_code(text: str) -> str:
    """The parts of a comment GitHub would interpret: no fenced blocks, no code spans."""
    text = re.sub(r"(?ms)^ *(`{3,}).*?^ *\1 *$", "", text)
    return re.sub(r"(?<![`\\])(`+)(?!`).+?(?<!`)\1(?!`)", "", text)


def _assert_inert(text: str) -> None:
    visible = _outside_code(text)
    assert not re.search(r"@\w", visible), "live mention"
    assert "<img" not in visible and "<script" not in visible
    assert not re.search(r"(?<!\\)\]\(", visible), "live link"
    assert "://" not in visible
    assert not re.search(r"(?<![\\\w&])#\d", visible), "live issue reference"
    assert "\u202e" not in text and "\x1b" not in text


def test_verdict_comes_first_then_actions_then_evidence(rich_report):
    text = render_markdown(rich_report)
    assert text.startswith(COMMENT_MARKER + "\n## Caliper verdict: BLOCK\n")
    order = [text.index(h) for h in ("### What to do", "### Blocking", "### Needs review")]
    assert order == sorted(order)
    assert "`src/app/client.py:3`" in text
    assert "import reqeusts_pro" in text
    assert "Advisory — Uncalibrated" in text
    assert "security reviewer" in text
    assert "go" in text and "semgrep" in text


def test_hostile_text_is_neutralised(rich_report):
    text = render_markdown(rich_report)
    _assert_inert(text)
    assert text.count("<details>") == text.count("</details></summary>") + len(
        re.findall(r"(?m)^</details>$", text)
    )


@settings(max_examples=200, deadline=None)
@given(
    st.text(
        alphabet=st.sampled_from([*"a1 @#`<>[]()!\\|*_~$&:/.wgh-\n\r\t", "\u202e"]),
        max_size=60,
    )
)
def test_escaping_holds_for_any_text(text):
    line = f"- prefix {escape(text)} suffix {code(text)} end"
    assert "\n" not in line
    _assert_inert(line)


def test_clean_report_is_short(make_report):
    text = render_markdown(make_report())
    assert "verdict: PASS" in text and "no findings" in text
    assert "### Blocking" not in text


def test_size_limit_keeps_structure(make_report, finding):
    findings = [
        finding(
            "COC-001",
            "x" * 900,
            path=f"src/m{n}.py",
            start_line=1,
            evidence={"snippet": "```\n" + "y" * 900},
        )
        for n in range(400)
    ]
    findings.append(finding("PHR-001", "missing package", path="req.txt", start_line=1))
    text = render_markdown(make_report(findings))
    assert len(text) <= COMMENT_LIMIT
    assert "missing package" in text, "the most severe findings must survive truncation"
    assert "finding(s) not shown" in text
    assert len(re.findall(r"(?m)^ *````", text)) % 2 == 0
    assert text.rstrip().endswith("</sub>")


@given(st.integers(min_value=200, max_value=8000))
def test_any_limit_is_respected(limit):
    policy = load_default_policy()
    findings = [policy.finding("COC-001", "m" * 100, path="a.py", start_line=1)]
    decision = decide(findings, [], policy)
    report = Report(
        mode=Scope.PR_DIFF,
        repo="r",
        head="worktree",
        verdict=decision.verdict,
        enforcement=decision.enforcement,
        triggers=decision.triggers,
        findings=findings,
        coverage=Coverage(),
    )
    assert len(render_markdown(report, limit=limit)) <= limit


def test_codeowners_are_listed_without_mentioning_anyone(rich_report):
    text = render_markdown(rich_report, codeowners="* @org/everyone\nsrc/app/ @org/app\n")
    assert "`@org/app`" in text
    _assert_inert(text)
