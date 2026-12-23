from __future__ import annotations

from caliper.core import scoring

from .conftest import Change, of, run


def module(lines: int, symbols: int = 21, stem: str = "f") -> str:
    """``symbols`` public functions padded to ``lines`` lines of code."""
    functions = "".join(f"def {stem}{n}():\n    return {n}\n" for n in range(symbols))
    return functions + "".join(f"_v = {n}\n" for n in range(lines - 2 * symbols))


def test_both_size_and_surface_are_needed(change: Change) -> None:
    head = {"long.py": module(700, symbols=3), "wide.py": module(100, symbols=30, stem="g")}
    result = run(change({"a.py": "x = 1\n"}, head), "GM")
    assert not result.findings
    assert result.score == 5.0


def test_new_god_module(change: Change) -> None:
    result = run(change({"a.py": "x = 1\n"}, {"god.py": module(601)}), "GM")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity, finding.value, finding.threshold) == (
        "GM-001",
        "review",
        601,
        600,
    )
    assert finding.evidence == {"public_symbols": 21, "max_public_symbols": 20}
    assert result.score == scoring.score_gm(601, 601)


def test_module_that_becomes_god(change: Change) -> None:
    result = run(change({"god.py": module(590)}, {"god.py": module(605)}), "GM")
    assert [f.rule_id for f in result.findings] == ["GM-001"]


def test_growth_of_an_existing_god_module(change: Change) -> None:
    for grown, rule in ((149, "GM-002"), (150, "GM-001")):
        ctx = change({"god.py": module(700)}, {"god.py": module(700 + grown)})
        [finding] = run(ctx, "GM").findings
        assert (finding.rule_id, finding.evidence["base_sloc"]) == (rule, 700), grown


def test_renamed_god_module_is_not_new(change: Change) -> None:
    ctx = change({"god.py": module(700)}, {"god.py": None, "core.py": module(701)})
    assert ctx.changes["core.py"].status == "renamed"
    result = run(ctx, "GM")
    assert not of(result, "GM-001")
    assert [f.rule_id for f in result.findings] == ["GM-002"]


def test_tests_are_not_judged(change: Change) -> None:
    result = run(change({"a.py": "x = 1\n"}, {"tests/test_big.py": module(700)}), "GM")
    assert result.score is None


def test_full_scan_and_language_override(full) -> None:
    ctx = full(
        {
            "caliper.policy.yaml": "languages: {python: {gm_max_loc: 800}}\n",
            "big.py": module(700),
            "huge.py": module(900, stem="g"),
        }
    )
    result = run(ctx, "GM")
    assert [(f.rule_id, f.path) for f in result.findings] == [("GM-002", "huge.py")]
    assert result.values["god_module_loc"] == 900
    assert result.values["total_loc"] == 1600


def test_an_empty_all_does_not_hide_the_surface(change: Change) -> None:
    source = "__all__ = []\n" + module(700, symbols=30)
    result = run(change({"a.py": "x = 1\n"}, {"big.py": source}), "GM")
    [finding] = of(result, "GM-001")
    assert "30 public symbols" in finding.message
    private = source.replace("def f", "def _f")
    assert not run(change({"a.py": "x = 1\n"}, {"big.py": private}), "GM").findings


def test_a_long_class_is_no_god_module(change: Change) -> None:
    methods = "".join(f"    def m{n}(self):\n        return {n}\n" for n in range(350))
    head = {"app.py": f"class App:\n{methods}"}
    assert not run(change({"a.py": "x = 1\n"}, head), "GM").findings
