"""What is kept of file contents between runs: bounded, exact, and never a result."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.ingest.content_cache import _OVERHEAD, ContentCache
from caliper.ingest.context import build_pr_context
from caliper.ingest.gitio import GitRepo


def _cache(entries: int, size: int = 100) -> ContentCache:
    return ContentCache(entries * (size + _OVERHEAD))


@given(st.lists(st.tuples(st.integers(0, 12), st.booleans()), max_size=60))
def test_it_never_exceeds_its_bound_and_never_answers_for_another_key(steps) -> None:
    cache = _cache(4)
    for key, new_run in steps:
        if new_run:
            cache.start_run()
        assert cache.get(key, 100, lambda key=key: f"value of {key}") == f"value of {key}"
        assert len(cache) <= 4
        assert cache.used_bytes == len(cache) * (100 + _OVERHEAD) <= cache.max_bytes


def test_a_new_run_evicts_the_longest_unused_first() -> None:
    cache = _cache(3)
    for key in "abc":
        cache.keep(key, key, 100)
    cache.start_run()
    assert cache.find("a") == "a"
    cache.keep("d", "d", 100)
    assert [cache.find(key) for key in "abcd"] == ["a", None, "c", "d"]


def test_a_run_larger_than_the_bound_keeps_what_it_has() -> None:
    cache = _cache(3)
    cache.start_run()
    for key in "abcde":
        cache.keep(key, key, 100)
    assert [cache.find(key) for key in "abcde"] == ["a", "b", "c", None, None]
    assert cache.is_full
    cache.start_run()
    assert not cache.is_full


def test_a_value_larger_than_the_bound_does_not_empty_the_cache() -> None:
    cache = _cache(2)
    cache.keep("a", "a", 100)
    cache.start_run()
    cache.keep("big", "big", cache.max_bytes)
    assert (cache.find("a"), cache.find("big")) == ("a", None)


def test_a_failure_is_not_remembered_and_false_is() -> None:
    cache = _cache(2)

    def fail() -> bool:
        raise ValueError("no")

    with pytest.raises(ValueError):
        cache.get("a", 1, fail)
    assert cache.get("a", 1, lambda: False) is False
    assert cache.get("a", 1, fail) is False


def test_threads_share_it() -> None:
    cache = _cache(8)
    barrier = threading.Barrier(4)

    def work(seed: int) -> bool:
        barrier.wait()
        for step in range(2000):
            key = (step * (seed + 3)) % 23
            if step % 50 == 0:
                cache.start_run()
            if cache.get(key, 100, lambda key=key: key * 2) != key * 2:
                return False
        return True

    with ThreadPoolExecutor(4) as pool:
        assert all(pool.map(work, range(4)))
    assert cache.used_bytes == len(cache) * (100 + _OVERHEAD) <= cache.max_bytes


def test_a_blob_is_kept_only_under_the_id_of_its_content(make_repo, monkeypatch) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    oid = repo.git("rev-parse", "HEAD:a.py")
    cache = ContentCache()
    git = GitRepo(repo.path, cache)
    # ``cat-file`` hands out a corrupt or forged object without complaint.
    monkeypatch.setattr(git, "_read_object", lambda _oid: b"x = 2\n")
    assert git.read_blob(oid) == b"x = 2\n" and len(cache) == 0
    monkeypatch.undo()
    assert git.read_blob(oid) == b"x = 1\n" and len(cache) == 1
    monkeypatch.setattr(git, "_read_object", lambda _oid: pytest.fail("read again"))
    assert git.read_blob(oid) == b"x = 1\n"


def test_runs_share_a_parsed_file_until_its_content_changes(make_repo) -> None:
    repo = make_repo({"a.py": "def one(): ...\n", "b.py": "x = 1\n"})
    repo.write("b.py", "x = 2\n")
    cache = ContentCache()

    def names() -> list[str]:
        with closing(build_pr_context(repo.path, "HEAD", None, cache=cache)) as ctx:
            module = ctx.head_module("a.py")
            seen.append(module)
            return [f.name for f in module.functions] if module else []

    seen: list[object] = []
    assert names() == names() == ["one"]
    assert seen[0] is seen[1]
    repo.write("a.py", "def two(): ...\n")
    assert names() == ["two"]
    repo.write("a.py", "def one(): ...\n")
    assert names() == ["one"]


def test_a_file_that_cannot_be_parsed_is_reported_by_every_run(make_repo) -> None:
    deep = "x = " + "-" * 60_000 + "1\n"
    repo = make_repo({"deep.py": deep, "b.py": "x = 1\n"})
    repo.write("b.py", "x = 2\n")
    cache = ContentCache()
    notes = []
    for _ in range(2):
        with closing(build_pr_context(repo.path, "HEAD", None, cache=cache)) as ctx:
            assert ctx.head_module("deep.py") is None
            notes.append([n for n in ctx.notes if n.path == "deep.py"])
    assert notes[0] == notes[1] != []
