"""Churn against hand-computed histories. Day n is n days after the first commit."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from caliper.history.churn import ChurnResult, ShallowHistory, compute_churn
from caliper.ingest.gitio import GitRepo

START = datetime(2026, 1, 1, 12, tzinfo=UTC)


def day(n: float) -> datetime:
    return START + timedelta(days=n)


def lines(prefix: str, count: int) -> str:
    return "".join(f"{prefix}_{i} = {i}\n" for i in range(count))


def churn(repo: Any, *, window: int = 30, horizon: int = 14, include=None) -> ChurnResult:
    return compute_churn(
        GitRepo(repo.path),
        "HEAD",
        window_days=window,
        horizon_days=horizon,
        include=include or (lambda _: True),
        extensions=[".py"],
    )


def close(repo: Any, at: float) -> None:
    """An empty commit that fixes the end of the window."""
    repo.commit({}, "chore: tick", date=day(at))


def counts(result: ChurnResult) -> tuple[int, int]:
    return result.added, result.reworked


Make = Callable[..., Any]


def test_modification_inside_horizon_is_rework(make_repo: Make) -> None:
    repo = make_repo()
    body = lines("a", 10)
    repo.commit({"a.py": body}, date=day(0))
    repo.commit({"a.py": body.replace("a_2 = 2", "a_2 = 20").replace("a_7 = 7\n", "")}, date=day(5))
    close(repo, 30)
    # 10 original lines and 1 replacement; a_2 and a_7 were reworked.
    assert counts(churn(repo)) == (11, 2)


@pytest.mark.parametrize(("age", "reworked"), [(13.9, 1), (14.0, 1), (14.1, 0)])
def test_horizon_is_inclusive(make_repo: Make, age: float, reworked: int) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 4)}, date=day(0))
    repo.commit({"a.py": lines("a", 3)}, date=day(age))
    close(repo, 20)
    assert counts(churn(repo)) == (4, reworked)


def test_recent_lines_are_censored_not_counted_as_stable(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({"b.py": lines("b", 30)}, date=day(25))
    repo.commit({"b.py": lines("b", 28)}, date=day(26))
    close(repo, 30)
    result = churn(repo)
    assert counts(result) == (10, 0)
    assert (result.censored_added, result.censored_reworked) == (30, 2)
    assert result.censored_share == 0.75


def test_window_excludes_older_lines(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 5)}, date=day(0))
    repo.commit({"b.py": lines("b", 7)}, date=day(40))
    repo.commit({"a.py": None, "b.py": lines("b", 6)}, date=day(45))
    close(repo, 60)
    # Cohort: authored in (60-14-14, 60-14] = day 32..46. a.py predates it.
    assert counts(churn(repo, window=14)) == (7, 1)


def test_revert_reworks_the_reverted_lines(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10)}, date=day(0))
    repo.commit({"a.py": lines("a", 10) + lines("feature", 5)}, date=day(20))
    repo.git(
        "revert",
        "--no-edit",
        "HEAD",
        env={"GIT_AUTHOR_DATE": day(21).isoformat(), "GIT_COMMITTER_DATE": day(21).isoformat()},
    )
    close(repo, 40)
    # a: stable. feature: 5 added, 5 reverted.
    assert counts(churn(repo, window=60)) == (15, 5)


def test_restored_lines_are_new_lines(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 4)}, date=day(0))
    repo.commit({"a.py": ""}, date=day(1))
    repo.commit({"a.py": lines("a", 4)}, date=day(2))
    close(repo, 20)
    assert counts(churn(repo)) == (8, 4)


def test_rename_keeps_line_identity(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 20)}, date=day(0))
    repo.commit(
        {"a.py": None, "pkg/b.py": lines("a", 20).replace("a_3 = 3", "a_3 = 33")}, date=day(1)
    )
    repo.commit({"pkg/b.py": lines("a", 19).replace("a_3 = 3", "a_3 = 33")}, date=day(2))
    close(repo, 20)
    # 20 + 1 replacement; reworked: a_3 once, a_19 once.
    assert counts(churn(repo)) == (21, 2)


FORMATTING_BEFORE = """\
def build(alpha, beta):
    total = alpha + beta
    name = 'x'
    result = call(
        alpha,
        beta,
    )
    mapping = dict(first=alpha, second=beta, third=total)
    return result
"""

FORMATTING_AFTER = """\
def build(alpha,beta):
    if True:
        total   =  alpha + beta
        name = "x"
        result = call(alpha, beta)
        mapping = dict(
            first=alpha,
            second=beta,
            third=total,
        )
        return result
"""


def test_formatting_is_not_rework(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": FORMATTING_BEFORE}, date=day(0))
    repo.commit({"a.py": FORMATTING_AFTER}, date=day(1))
    repo.commit({"a.py": FORMATTING_AFTER.replace("\n", "\r\n")}, date=day(2))
    close(repo, 20)
    # 9 lines, plus the one genuinely new `if True:`.
    assert counts(churn(repo)) == (10, 0)


def test_editing_part_of_a_rewrapped_line_reworks_it(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": "value = build(alpha, beta)\nother = 1\n"}, date=day(0))
    repo.commit({"a.py": "value = build(\n    alpha,\n    beta,\n)\nother = 1\n"}, date=day(1))
    repo.commit({"a.py": "value = build(\n    alpha,\n    gamma,\n)\nother = 1\n"}, date=day(2))
    close(repo, 20)
    # The wrapped lines carry the original line's identity, so it counts as reworked once.
    assert counts(churn(repo)) == (3, 1)


def test_merge_keeps_branch_authorship_and_does_not_double_count(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 10), "b.py": lines("b", 10)}, date=day(0))
    repo.branch("side")
    repo.commit({"a.py": lines("a", 8), "c.py": lines("c", 4)}, date=day(1))
    repo.checkout("main")
    repo.commit({"b.py": lines("b", 9)}, date=day(2))
    repo.git("merge", "-q", "--no-ff", "--no-commit", "side")
    close(repo, 3)
    close(repo, 25)
    # 24 lines authored; a: 2 removed on the branch, b: 1 on main, none by the merge.
    assert counts(churn(repo)) == (24, 3)


def test_conflict_resolution_is_authored_and_reworks_by_the_merge(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": "x = 0\n"}, date=day(0))
    repo.branch("side")
    repo.commit({"a.py": "x = 'side'\n"}, date=day(1))
    repo.checkout("main")
    repo.commit({"a.py": "x = 'main'\n"}, date=day(2))
    with pytest.raises(RuntimeError):
        repo.git("merge", "-q", "side")
    repo.commit({"a.py": "x = 'resolved'\n"}, date=day(3))
    close(repo, 25)
    # x=0 reworked twice (once counted); side and main lines reworked by the merge.
    assert counts(churn(repo)) == (4, 3)


def test_change_discarded_by_a_merge_is_rework(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 3)}, date=day(0))
    repo.branch("side")
    repo.commit({"b.py": lines("b", 5)}, date=day(1))
    repo.checkout("main")
    repo.commit({"c.py": lines("c", 2)}, date=day(2))
    repo.git("merge", "-q", "--no-ff", "--no-commit", "-s", "ours", "side")
    close(repo, 3)
    close(repo, 25)
    assert counts(churn(repo)) == (10, 5)


def test_age_uses_author_date_not_commit_date(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 5)}, date=day(0))
    repo.write("a.py", lines("a", 4))
    repo.git("add", "-A")
    # Authored on day 3, rebased (committed) on day 40.
    env = {"GIT_AUTHOR_DATE": day(3).isoformat(), "GIT_COMMITTER_DATE": day(40).isoformat()}
    repo.git("commit", "-q", "-m", "fix: trim", env=env)
    close(repo, 41)
    assert counts(churn(repo, window=60)) == (5, 1)


def test_excluded_generated_and_binary_files(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit(
        {
            "a.py": lines("a", 3),
            "vendor/v.py": lines("v", 50),
            "gen.py": "# @generated by a tool\n" + lines("g", 50),
            "blob.bin": b"\0\1\2",
            "notes.txt": lines("n", 9),
        },
        date=day(0),
    )
    repo.commit(
        {
            "vendor/v.py": None,
            "gen.py": "# @generated by a tool\n" + lines("h", 50),
            "blob.bin": b"\0\3",
            "notes.txt": None,
        },
        date=day(1),
    )
    close(repo, 20)
    assert counts(churn(repo, include=lambda p: not p.startswith("vendor/"))) == (3, 0)


def test_generated_header_older_than_the_window_is_found_at_head(make_repo: Make) -> None:
    repo = make_repo()
    header = "# Code generated by protoc. DO NOT EDIT.\n" + lines("g", 10)
    repo.commit({"gen.py": header}, date=day(0))
    repo.commit({"gen.py": header + lines("more", 5)}, date=day(100))
    close(repo, 120)
    assert counts(churn(repo)) == (0, 0)


def test_moving_a_file_into_an_excluded_path_is_not_rework(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 8)}, date=day(0))
    repo.commit({"a.py": None, "vendor/a.py": lines("a", 8)}, date=day(1))
    close(repo, 20)
    assert counts(churn(repo, include=lambda p: not p.startswith("vendor/"))) == (8, 0)


def test_awkward_file_names_and_missing_newline(make_repo: Make) -> None:
    repo = make_repo()
    name = 'dir/sp ace "quoted" é.py'
    repo.commit({name: "a = 1\nb = 2"}, date=day(0))
    repo.commit({name: "a = 1\nb = 2\nc = 3"}, date=day(1))
    close(repo, 20)
    assert counts(churn(repo)) == (3, 0)


def test_shallow_clone_is_refused(make_repo: Make, tmp_path) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 3)}, date=day(0))
    repo.commit({"a.py": lines("a", 4)}, date=day(1))
    repo.git("clone", "-q", "--depth", "1", f"file://{repo.path}", str(tmp_path / "shallow"))
    with pytest.raises(ShallowHistory):
        compute_churn(
            GitRepo(tmp_path / "shallow"),
            "HEAD",
            window_days=14,
            horizon_days=14,
            include=lambda _: True,
            extensions=[".py"],
        )


def test_result_is_deterministic(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 9)}, date=day(0))
    repo.commit({"a.py": lines("a", 5)}, date=day(2))
    close(repo, 20)
    assert churn(repo) == churn(repo)


def test_inserted_block_does_not_steal_the_identity_of_the_line_above(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": "def f(a):\n    total = a + 1\n    return total\n"}, date=day(0))
    repo.commit(
        {"a.py": "def f(a):\n    if a:\n        total = a + 1\n        return total\n"}, date=day(1)
    )
    close(repo, 20)
    assert counts(churn(repo)) == (4, 0)


def test_large_reindent_stays_free_of_rework(make_repo: Make) -> None:
    repo = make_repo()
    body = lines("value", 3000)
    repo.commit({"a.py": body}, date=day(0))
    indented = "".join(f"    {line}\n" for line in body.splitlines())
    repo.commit({"a.py": "if True:\n" + indented}, date=day(1))
    close(repo, 20)
    assert counts(churn(repo)) == (3001, 0)


def test_same_line_added_on_both_branches_is_reworked_twice(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": "base = 0\n"}, date=day(0))
    repo.branch("side")
    repo.commit({"a.py": "base = 0\nfix = 1\n"}, date=day(1))
    repo.checkout("main")
    repo.commit({"a.py": "base = 0\nfix = 1\n", "b.py": "other = 2\n"}, date=day(2))
    repo.git("merge", "-q", "--no-ff", "--no-commit", "side")
    close(repo, 3)
    repo.commit({"a.py": "base = 0\n"}, date=day(4))
    close(repo, 25)
    # Both authored copies of `fix` count, and both were removed.
    assert counts(churn(repo)) == (4, 2)


def test_merging_a_branch_older_than_the_window_adds_no_old_lines(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": lines("a", 30)}, date=day(0))
    repo.branch("side")
    repo.commit({"b.py": lines("b", 3)}, date=day(100))
    repo.checkout("main")
    repo.commit({"a.py": lines("a", 25)}, date=day(101))
    repo.git("merge", "-q", "--no-ff", "--no-commit", "side")
    close(repo, 102)
    close(repo, 120)
    assert counts(churn(repo)) == (3, 0)


HANDLER = "".join(
    f"def handler_{n}(request):\n    if request.kind_{n}:\n        return value_{n}\n\n\n"
    for n in range(8)
)


@pytest.mark.parametrize("target", ["b.py", "a.py"])
def test_moving_a_block_inside_one_commit_is_not_rework(make_repo: Make, target: str) -> None:
    repo = make_repo()
    top, rest = lines("top", 12), lines("rest", 12)
    repo.commit({"a.py": HANDLER + top + rest}, date=day(0))
    moved = {"a.py": top + rest, "b.py": HANDLER}
    if target == "a.py":
        moved = {"a.py": top + HANDLER.replace("    ", "  ") + rest}
    repo.commit(moved, date=day(2))
    close(repo, 30)
    assert counts(churn(repo)) == (48, 0)


def test_moved_lines_keep_their_age(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": HANDLER + lines("a", 5)}, date=day(0))
    repo.commit({"a.py": lines("a", 5), "b.py": HANDLER}, date=day(2))
    # Day 15: 15 days after authorship, 13 after the move.
    repo.commit({"b.py": HANDLER.replace("value_3", "other_3")}, date=day(15))
    close(repo, 31)
    assert counts(churn(repo)) == (30, 0)


def test_moving_code_older_than_the_window_authors_nothing(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": HANDLER + lines("a", 5)}, date=day(0))
    repo.commit({"a.py": lines("a", 5), "b.py": HANDLER + "extra = 1\n"}, date=day(60))
    close(repo, 80)
    assert counts(churn(repo)) == (1, 0)


def test_a_move_with_an_edit_reworks_the_edited_line_only(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": HANDLER + lines("a", 30)}, date=day(0))
    edited = HANDLER.replace("return value_3", "return compute(value_3)")
    repo.commit({"a.py": lines("a", 30), "b.py": edited}, date=day(2))
    close(repo, 30)
    assert counts(churn(repo)) == (55, 1)


def test_a_second_copy_is_new_and_a_short_match_is_no_move(make_repo: Make) -> None:
    repo = make_repo()
    repo.commit({"a.py": HANDLER + lines("a", 5) + "return x\n"}, date=day(0))
    repo.commit(
        {"a.py": lines("a", 5), "b.py": HANDLER, "c.py": HANDLER, "d.py": "return x\n"},
        date=day(2),
    )
    close(repo, 30)
    # 30 lines, a copy of 24 and one short line; only the short line was removed.
    assert counts(churn(repo)) == (55, 1)


def test_taking_the_place_of_a_deleted_file_is_a_move(make_repo: Make) -> None:
    """Git reports this as an edit of b.py, so blame would call every line new."""
    repo = make_repo()
    repo.commit({"a.py": lines("a", 12), "b.py": lines("b", 12)}, date=day(0))
    repo.commit({"a.py": None, "b.py": lines("a", 12)}, date=day(2))
    close(repo, 30)
    assert counts(churn(repo)) == (24, 12)
