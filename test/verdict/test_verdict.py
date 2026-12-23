from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from caliper.config.loader import load_default_policy, parse_policy
from caliper.config.models import RULE_CATALOG
from caliper.core.verdict import PARSE_ERROR, decide
from caliper.schema.v1_1 import (
    Criticality,
    EnforcementMode,
    Finding,
    IncompleteCause,
    Verdict,
)

POLICY = load_default_policy()

findings = st.builds(
    lambda rule_id, path, line: POLICY.finding(rule_id, "m", path=path, start_line=line),
    st.sampled_from(sorted(set(RULE_CATALOG) - {"ENG-001", "PHR-002"})),
    st.sampled_from(["a.py", "b.py", "c.ts"]),
    st.integers(min_value=1, max_value=50),
)
causes = st.builds(
    lambda engine, code, criticality: IncompleteCause(
        engine=engine, code=code, criticality=criticality
    ),
    st.sampled_from(["ruff", "semgrep", "registry"]),
    st.sampled_from(["ENGINE_FAILURE", "REGISTRY_UNAVAILABLE"]),
    st.sampled_from(list(Criticality)),
)
finding_lists = st.lists(findings, max_size=8)
cause_lists = st.lists(causes, max_size=3)


def _finding(rule_id: str, **fields) -> Finding:
    return POLICY.finding(rule_id, "m", **fields)


def _cause(criticality: Criticality = Criticality.SECURITY) -> IncompleteCause:
    return IncompleteCause(engine="semgrep", code="ENGINE_FAILURE", criticality=criticality)


@given(finding_lists, cause_lists)
def test_strict_precedence(found, failed):
    decision = decide(found, failed, POLICY)
    severities = {f.severity.value for f in found}
    if "block" in severities:
        expected = Verdict.BLOCK
    elif failed:
        expected = Verdict.INCOMPLETE
    elif "review" in severities:
        expected = Verdict.REVIEW
    else:
        expected = Verdict.PASS
    assert decision.verdict is expected
    assert decision.verdict is Verdict.highest(t.band for t in decision.triggers)
    # A review or blocking situation can never exit like a pass.
    if any(f.severity.value == "block" and POLICY.rule(f.rule_id).enforced for f in found):
        assert decision.enforcement.exit_code == 1
    if severities & {"block", "review"}:
        assert decision.enforcement.exit_code != 0


@given(finding_lists, cause_lists, st.randoms())
def test_order_does_not_matter(found, failed, random):
    first = decide(found, failed, POLICY)
    shuffled, reordered = list(found), list(failed)
    random.shuffle(shuffled)
    random.shuffle(reordered)
    second = decide(shuffled, reordered, POLICY)
    assert (first.verdict, first.enforcement, first.triggers) == (
        second.verdict,
        second.enforcement,
        second.triggers,
    )


@given(finding_lists, cause_lists, findings)
def test_adding_a_finding_never_lowers_the_verdict(found, failed, extra):
    before = decide(found, failed, POLICY)
    after = decide([*found, extra], failed, POLICY)
    assert after.verdict.rank >= before.verdict.rank
    assert after.enforcement.effective_verdict.rank >= before.enforcement.effective_verdict.rank
    if before.enforcement.exit_code == 1:
        assert after.enforcement.exit_code == 1
    elif before.enforcement.exit_code != 0:
        assert after.enforcement.exit_code != 0


@given(finding_lists, finding_lists, cause_lists)
def test_shadow_always_exits_zero_and_keeps_the_verdict(found, more, failed):
    enforced = decide([*found, *more], failed, POLICY)
    shadow = decide([*found, *more], failed, POLICY, shadow=True)
    assert shadow.verdict is enforced.verdict
    assert shadow.enforcement.exit_code == 0
    assert shadow.enforcement.mode is EnforcementMode.SHADOW


@given(finding_lists, cause_lists)
def test_approval_only_clears_review(found, failed):
    normal = decide(found, failed, POLICY)
    approved = decide(found, failed, POLICY, approved=True)
    assert approved.verdict is normal.verdict
    if normal.enforcement.exit_code in (1, 3):
        assert approved.enforcement.exit_code == normal.enforcement.exit_code
    else:
        assert approved.enforcement.exit_code == 0


def test_exit_codes():
    assert decide([], [], POLICY).enforcement.exit_code == 0
    assert decide([_finding("PHR-001")], [], POLICY).enforcement.exit_code == 1
    assert decide([], [_cause()], POLICY).enforcement.exit_code == 3
    assert decide([_finding("COC-001")], [], POLICY).enforcement.exit_code == 4
    assert decide([_finding("FLOC-001")], [], POLICY).verdict is Verdict.PASS


def test_advisory_failure_is_fail_open_but_keeps_the_verdict():
    decision = decide([], [_cause(Criticality.ADVISORY)], POLICY)
    assert decision.verdict is Verdict.INCOMPLETE
    assert decision.enforcement.effective_verdict is Verdict.INCOMPLETE
    assert decision.enforcement.exit_code == 0


def test_fail_open_incomplete_does_not_hide_a_review():
    found = [_finding("AEI-001")]
    decision = decide(found, [_cause(Criticality.ADVISORY)], POLICY)
    assert decision.verdict is Verdict.INCOMPLETE
    assert decision.enforcement.exit_code == 4


def test_fail_modes_are_configurable():
    policy = parse_policy(
        "enforcement: {incomplete_security: fail_open, incomplete_advisory: fail_closed}", "p"
    )
    assert decide([], [_cause()], policy).enforcement.exit_code == 0
    assert decide([], [_cause(Criticality.ADVISORY)], policy).enforcement.exit_code == 3


def test_unenforced_block_rule_counts_as_review():
    policy = parse_policy("rules: {TIR-001: {band: BLOCK, enforced: false}}", "p")
    decision = decide([policy.finding("TIR-001", "m")], [], policy)
    assert decision.verdict is Verdict.BLOCK
    assert decision.enforcement.effective_verdict is Verdict.REVIEW
    assert decision.enforcement.unenforced_rules == ["TIR-001"]
    assert decision.enforcement.exit_code == 4
    assert not decision.triggers[0].enforced


def test_a_traced_flaw_asks_for_review_and_a_verified_secret_blocks():
    flaw, secret = _finding("SVD-001"), _finding("SVD-005")
    alone = decide([flaw], [], POLICY).enforcement
    assert (alone.effective_verdict, alone.exit_code) == (Verdict.REVIEW, 4)
    assert decide([flaw], [], POLICY, approved=True).enforcement.exit_code == 0
    assert decide([secret], [], POLICY, approved=True).enforcement.exit_code == 1
    both = decide([flaw, secret], [], POLICY).enforcement
    assert (both.exit_code, both.unenforced_rules) == (1, ["SVD-001"])
    enforcing = parse_policy("rules: {SVD-001: {enforced: true}}", "p")
    assert decide([flaw], [], enforcing).enforcement.exit_code == 1


def test_shadow_mode_from_policy():
    policy = parse_policy("enforcement: {mode: shadow}", "p")
    assert decide([policy.finding("PHR-001", "m")], [], policy).enforcement.exit_code == 0


def test_triggers_group_by_rule_and_incomplete_rule():
    found = [_finding("COC-001", path="a.py", start_line=n) for n in (1, 2)]
    registry = IncompleteCause(
        engine="registry", code="REGISTRY_UNAVAILABLE", criticality=Criticality.SECURITY
    )
    decision = decide(found, [registry, _cause()], POLICY)
    by_rule = {t.rule_id: t for t in decision.triggers}
    assert by_rule["COC-001"].count == 2
    assert by_rule["PHR-002"].band is Verdict.INCOMPLETE
    assert "semgrep" in by_rule["ENG-001"].message


def _unparsed(criticality: Criticality = Criticality.SECURITY) -> IncompleteCause:
    return IncompleteCause(engine="parser", code=PARSE_ERROR, criticality=criticality)


def test_approval_answers_for_an_unparsed_file_but_not_for_an_engine():
    alone = decide([], [_unparsed()], POLICY)
    assert alone.enforcement.exit_code == 3 and alone.waived == ()
    approved = decide([_finding("COC-001")], [_unparsed()], POLICY, approved=True)
    assert approved.verdict is Verdict.INCOMPLETE
    assert approved.enforcement.exit_code == 0 and approved.waived == (_unparsed(),)

    engine_too = decide([], [_unparsed(), _cause()], POLICY, approved=True)
    assert engine_too.enforcement.exit_code == 3 and engine_too.waived == ()
    advisory_too = [_unparsed(), _cause(Criticality.ADVISORY)]
    assert decide([], advisory_too, POLICY, approved=True).enforcement.exit_code == 0
    blocked = decide([_finding("SVD-005")], [_unparsed()], POLICY, approved=True)
    assert blocked.enforcement.exit_code == 1
