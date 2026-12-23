"""The decision table: cache, live registry, offline index, and what none can decide."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from caliper.config.loader import load_default_policy
from caliper.registry.bloom import BloomFilter
from caliper.registry.clients import RegistryClient, Status
from caliper.registry.verifier import (
    NEGATIVE_TTL,
    LookupCache,
    Verifier,
    check_names,
    matches_patterns,
)

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def index(
    names, age_days: float = 1, ecosystem: str = "pypi", *, complete: bool = True
) -> dict[str, BloomFilter]:
    built = BloomFilter.build(
        names, ecosystem=ecosystem, snapshot=NOW - timedelta(days=age_days), complete=complete
    )
    return {ecosystem: built}


def verifier(registry=None, filters=None, **options) -> Verifier:
    client = RegistryClient(registry, sleep=lambda _: None) if registry else None
    return Verifier(client=client, filters=filters or {}, now=NOW, **options)


def status(subject: Verifier, name: str, **options) -> Status:
    return subject.verify([("pypi", name)], **options)["pypi", name].status


def test_live_answer_outranks_the_index(registry) -> None:
    registry.add_pypi("newer-than-index")
    subject = verifier(registry, index(["gone-since"]))
    assert status(subject, "newer-than-index") is Status.EXISTS
    assert status(verifier(registry, index(["gone-since"])), "gone-since") is Status.ABSENT


def test_fresh_index_decides_when_the_registry_is_down(registry) -> None:
    registry.down = True
    subject = verifier(registry, index(["known"]))
    assert status(subject, "known") is Status.EXISTS
    assert status(subject, "invented") is Status.ABSENT


def test_a_miss_in_an_incomplete_index_is_not_an_absence() -> None:
    subject = verifier(None, index(["known"], complete=False))
    assert status(subject, "known") is Status.EXISTS
    assert status(subject, "obscure") is Status.UNLISTED


def test_names_that_may_be_private_are_never_sent(registry) -> None:
    registry.add_pypi("internal", "listed")
    keys = [("pypi", "internal"), ("pypi", "listed")]
    subject = verifier(registry, index(["listed"], age_days=9))
    assert {a.status for a in subject.verify(keys, offline_only=keys).values()} == {Status.UNKNOWN}
    subject = verifier(registry, index(["listed"]))
    assert subject.verify(keys, offline_only=keys)["pypi", "listed"].status is Status.EXISTS
    assert registry.requested == []


def test_a_cached_date_without_a_timezone_is_ignored(tmp_path) -> None:
    path = tmp_path / "lookups.json"
    entry = {"status": "exists", "checked": NOW.isoformat(), "published": "2026-05-30T00:00:00"}
    path.write_text(json.dumps({"version": 1, "entries": {"pypi:a": entry}}))
    cache = LookupCache(path, now=NOW, ttl=timedelta(days=7))
    assert cache.get(("pypi", "a")) is None


def test_stale_future_or_missing_index_leaves_the_name_unknown(registry) -> None:
    registry.down = True
    for filters in (index(["a"], age_days=8), index(["a"], age_days=-3), {}):
        assert status(verifier(registry, filters), "invented") is Status.UNKNOWN
    assert (
        "out of date"
        in verifier(None, index(["a"], age_days=8)).verify([("pypi", "b")])["pypi", "b"].detail
    )


def test_offline_first_skips_the_network_for_index_hits_only(registry) -> None:
    subject = verifier(registry, index(["locked"]))
    keys = [("pypi", "locked"), ("pypi", "other")]
    answers = subject.verify(keys, offline_first=keys)
    assert answers["pypi", "locked"].source == "bloom"
    assert answers["pypi", "other"].status is Status.ABSENT
    assert not any(url.endswith("/locked/") for url in registry.requested)


def test_a_registry_that_denies_everything_is_not_believed(registry) -> None:
    registry.status = 404
    assert status(verifier(registry), "requests") is Status.UNKNOWN


def test_an_unresponsive_registry_is_not_asked_forever(registry) -> None:
    registry.down = True
    subject = verifier(registry, max_workers=1)
    subject.verify(("pypi", f"p{i}") for i in range(40))
    assert len(registry.requested) <= 4 * 3


def test_cache_keeps_absence_briefly_and_never_keeps_unknown(registry, tmp_path) -> None:
    path = tmp_path / "lookups.json"

    def cached_at(moment: datetime) -> Verifier:
        cache = LookupCache(path, now=moment, ttl=timedelta(days=7))
        return verifier(registry, cache=cache)

    registry.add_pypi("real")
    keys = [("pypi", "real"), ("pypi", "invented")]
    cached_at(NOW).verify(keys)
    registry.requested.clear()
    later = cached_at(NOW + timedelta(minutes=1)).verify(keys)
    assert {a.source for a in later.values()} == {"cache"}
    assert registry.requested == []
    after = cached_at(NOW + NEGATIVE_TTL + timedelta(seconds=1)).verify(keys)
    assert after["pypi", "real"].source == "cache"
    assert after["pypi", "invented"].source == "live"

    registry.down = True
    cached_at(NOW).verify([("pypi", "unreachable")])
    assert "unreachable" not in path.read_text()


def test_corrupt_cache_is_ignored(registry, tmp_path) -> None:
    path = tmp_path / "lookups.json"
    path.write_text("[" * 10_000)
    cache = LookupCache(path, now=NOW, ttl=timedelta(days=7))
    assert status(verifier(registry, cache=cache), "six") is Status.EXISTS


def test_name_patterns_follow_each_ecosystem_normalisation() -> None:
    assert matches_patterns("acme-core", ["Acme_*"], "pypi")
    assert matches_patterns("@acme/ui", ["@acme/*"], "npm")
    assert not matches_patterns("acmex", ["acme-*"], "pypi")


def test_check_names_reports_facts_for_each_given_name(registry, tmp_path) -> None:
    policy = load_default_policy()
    settings = type(policy.registry).model_validate(
        {
            **policy.registry.model_dump(),
            "cache_dir": str(tmp_path),
            "private_packages": {"pypi": ["corp-*"], "npm": []},
        }
    )
    registry.add_pypi("requests")
    registry.add_pypi("reqeusts", uploaded="2026-05-31T00:00:00Z")
    results = check_names(
        "pypi",
        ["Requests", "reqeusts", "invented-zz", "corp-auth", "../etc"],
        policy.model_copy(update={"registry": settings}),
        transport=registry,
        now=NOW,
    )
    by_name = {r["name"]: r for r in results}
    assert [r["name"] for r in results] == sorted(by_name)
    assert by_name["Requests"]["status"] == "exists"
    assert by_name["invented-zz"]["status"] == "absent"
    assert by_name["corp-auth"]["status"] == "private"
    assert by_name["../etc"]["status"] == "invalid"
    assert by_name["reqeusts"]["new"] is True
    assert by_name["reqeusts"]["typosquat_of"] == "requests"
