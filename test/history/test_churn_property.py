"""The line tracker against a slow, independent blame-based reference.

The reference identifies a line by the (commit, file, line) that `git blame` assigns to
it, in every file of every commit. New line contents are unique, so diffs are
unambiguous and both methods must agree exactly.
"""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from caliper.history import churn
from caliper.ingest.gitio import GitRepo

DAY = 86_400
START = datetime(2026, 1, 1, tzinfo=UTC)
FILES = ("a.py", "b.py", "c.py")
_EXAMPLES = itertools.count()


class History:
    def __init__(self, repo) -> None:
        self.repo = repo
        self.clock = 0
        self.fresh = itertools.count()

    def stamp(self, days: int) -> dict[str, str]:
        self.clock += days
        when = (START + timedelta(days=self.clock)).isoformat()
        return {"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}

    def commit(self, days: int, *extra: str) -> None:
        env = self.stamp(days)
        self.repo.git("add", "-A")
        self.repo.git("commit", "-q", "--allow-empty", "-m", "c", *extra, env=env)

    def new(self) -> str:
        return f"v{next(self.fresh)} = 1\n"

    def read(self, name: str) -> list[str]:
        path = self.repo.path / name
        return path.read_text().splitlines(keepends=True) if path.exists() else []

    def edit(self, op: tuple[str, int, int, int]) -> None:
        kind, file, at, size = op
        name = FILES[file]
        body = self.read(name)
        at = at % (len(body) + 1)
        if kind == "insert":
            body[at:at] = [self.new() for _ in range(size)]
        elif kind == "delete":
            del body[at : at + size]
        elif kind == "replace":
            body[at : at + size] = [self.new() for _ in range(size)]
        elif kind == "remove" and body:
            (self.repo.path / name).unlink()
            return
        elif kind == "rename" and body:
            other = FILES[(file + 1) % len(FILES)]
            if not (self.repo.path / other).exists():
                (self.repo.path / name).rename(self.repo.path / other)
            return
        if body:
            self.repo.write(name, "".join(body))


EDITS = st.tuples(
    st.sampled_from(["insert", "insert", "delete", "replace", "remove", "rename"]),
    st.integers(0, len(FILES) - 1),
    st.integers(0, 30),
    st.integers(1, 4),
)
GAP = st.integers(0, 9)
COMMIT = st.tuples(st.just("commit"), GAP, st.lists(EDITS, min_size=1, max_size=3))
MERGE = st.tuples(
    st.just("merge"),
    GAP,
    st.lists(EDITS, min_size=1, max_size=3),
    st.lists(EDITS, min_size=1, max_size=3),
    st.booleans(),
)
STEPS = st.lists(st.one_of(COMMIT, COMMIT, MERGE), min_size=1, max_size=6)


def build(history: History, steps: list) -> None:
    repo = history.repo
    for name in FILES[:2]:
        repo.write(name, "".join(history.new() for _ in range(6)))
    history.commit(0)
    for step in steps:
        if step[0] == "commit":
            for op in step[2]:
                history.edit(op)
            history.commit(step[1])
            continue
        _, gap, side, main, ours = step
        repo.git("checkout", "-q", "-B", "side")
        for op in side:
            history.edit(op)
        history.commit(gap)
        repo.git("checkout", "-q", "main")
        for op in main:
            history.edit(op)
        history.commit(gap)
        env = history.stamp(gap)
        side_wins = "ours" if ours else "theirs"
        try:
            repo.git("merge", "-q", "--no-ff", "-X", side_wins, "-m", "m", "side", env=env)
        except RuntimeError:  # rename and delete conflicts: keep the merged worktree
            repo.git("add", "-A")
            repo.git("commit", "-q", "-m", "m", env=env)


def reference(repo, window: int, horizon: int) -> tuple[int, int, int, int]:
    log = repo.git("log", "--topo-order", "--reverse", "--format=%H|%P|%at").splitlines()
    commits = [line.split("|") for line in log]
    born = {oid: int(at) for oid, _, at in commits}
    end = born[repo.git("rev-parse", "HEAD")]
    ids: dict[str, set[tuple[str, str, str]]] = {}
    text: dict[tuple[str, str, str], str] = {}
    where: dict[str, dict[tuple[str, str, str], str]] = {}  # commit -> line -> file
    # Blame names one origin per line; the same text added on two branches has two.
    twins: dict[tuple[str, str, str], set[tuple[str, str, str]]] = {}
    for oid, parents, _ in commits:
        ids[oid] = set()
        where[oid] = {}
        for name in repo.git("ls-tree", "-r", "--name-only", oid).splitlines():
            blame = repo.git("blame", "--porcelain", "--diff-algorithm=histogram", oid, "--", name)
            origin: dict[str, str] = {}
            current: tuple[str, str] | None = None
            for row in blame.splitlines():
                fields = row.split(" ")
                if len(fields) >= 3 and len(fields[0]) == 40:
                    current = (fields[0], fields[1])
                elif row.startswith("filename ") and current:
                    origin[current[0]] = row[len("filename ") :]
                elif row.startswith("\t") and current:
                    line = (current[0], origin[current[0]], current[1])
                    ids[oid].add(line)
                    text[line] = row[1:]
                    where[oid][line] = name
        inherited = set().union(*(ids[p] for p in parents.split()))
        if len(parents.split()) > 1:
            here = {(where[oid][x], text[x]): x for x in ids[oid] & inherited}
            for parent in parents.split():
                for gone, name in where[parent].items():
                    if gone not in ids[oid] and (kept := here.get((name, text[gone]))):
                        twins.setdefault(kept, set()).add(gone)
        for line in list(ids[oid]):
            for twin in twins.get(line, set()) & inherited:
                ids[oid].add(twin)
                where[oid][twin] = where[oid][line]
    removed: dict[tuple[str, str, str], int] = {}
    for oid, parents, _ in commits:
        parent_ids = [ids[p] for p in parents.split()]
        if not parent_ids:
            continue
        for line in set().union(*parent_ids) - ids[oid]:
            if len(parent_ids) == 1:
                removed[line] = min(born[oid], removed.get(line, born[oid]))
            else:
                removed.setdefault(line, born[oid])
    lines = set().union(*ids.values())
    cohort = [0, 0, 0, 0]
    for line in lines:
        at = born[line[0]]
        if at <= end - (horizon + window) * DAY:
            continue
        censored = 2 if at > end - horizon * DAY else 0
        cohort[censored] += 1
        cohort[censored + 1] += line in removed and removed[line] - at <= horizon * DAY
    return (cohort[0], cohort[1], cohort[2], cohort[3])


@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
@given(steps=STEPS, window=st.integers(1, 40), horizon=st.integers(1, 20))
def test_tracker_matches_blame(make_repo, steps: list, window: int, horizon: int) -> None:
    repo = make_repo(name=f"repo{next(_EXAMPLES)}")
    build(History(repo), steps)
    # Blame does not follow a block that one commit moves, so moves are off here.
    with patch.object(churn, "_MOVE_MIN_CHARS", 10**9):
        result = churn.compute_churn(
            GitRepo(repo.path),
            "HEAD",
            window_days=window,
            horizon_days=horizon,
            include=lambda _: True,
            extensions=[".py"],
        )
    got = (result.added, result.reworked, result.censored_added, result.censored_reworked)
    assert got == reference(repo, window, horizon), repo.git("log", "--graph", "-p", "--all")


LINE = st.sampled_from([b"}", b"", b"alpha_value = 1", b"beta_value  = 2", b"beta_value = 2", b"x"])
RUNS = st.lists(st.lists(LINE, max_size=8), max_size=4)


def unpaired(runs: list[list[bytes]], file: int) -> list[churn._Unpaired]:
    return [
        churn._Unpaired((file, number), number * 100 + i, text)
        for number, run in enumerate(runs)
        for i, text in enumerate(run)
        if text
    ]


@given(old=RUNS, new=RUNS)
def test_a_move_pairs_equal_lines_and_uses_each_once(old: list, new: list) -> None:
    removed, added = unpaired(old, 0), unpaired(new, 1)
    pairs = churn._moves(removed, added)
    assert len({(s.region, s.number) for s, _ in pairs}) == len(pairs)
    assert len({(t.region, t.number) for _, t in pairs}) == len(pairs)
    assert all(s.text.split() == t.text.split() for s, t in pairs)
    # Whatever is taken is long enough to be more than a coincidence.
    letters = sum(sum(chr(c).isalnum() or c == ord("_") for c in t.text) for _, t in pairs)
    assert not pairs or letters >= churn._MOVE_MIN_CHARS


@given(run=st.lists(LINE, min_size=1, max_size=12))
def test_an_unchanged_block_is_recognised_as_a_whole(run: list[bytes]) -> None:
    block = [*run, b"def a_name_long_enough_to_count():"]
    pairs = churn._moves(unpaired([block], 0), unpaired([block], 1))
    assert len(pairs) == sum(1 for text in block if text)
