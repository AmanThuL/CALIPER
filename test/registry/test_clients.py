"""Which registry answers mean absent, present or unknown."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from caliper.registry.clients import (
    HttpResponse,
    RegistryClient,
    Status,
    TransportError,
    UrllibTransport,
)

RECENT = datetime(2026, 5, 1, tzinfo=UTC)


def client(*responses) -> tuple[RegistryClient, list, list[float]]:
    queue, calls, slept = list(responses), [], []

    def transport(url, headers, timeout, max_bytes):
        calls.append((url, headers))
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    return RegistryClient(transport, sleep=slept.append), calls, slept


def ok(body: str, **fields) -> HttpResponse:
    return HttpResponse(200, body.encode(), **fields)


@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_only_404_means_absent(ecosystem: str) -> None:
    found, calls, _ = client(HttpResponse(404))
    assert found.lookup(ecosystem, "x", recent=RECENT).status is Status.ABSENT
    assert len(calls) == 1


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403),
        HttpResponse(401),
        HttpResponse(429),
        HttpResponse(500),
        TransportError("reset"),
        HttpResponse(200, b"<html>portal</html>"),
        HttpResponse(200, b"[1]"),
        HttpResponse(200, b"{}"),
    ],
)
@pytest.mark.parametrize("ecosystem", ["pypi", "npm"])
def test_anything_else_is_unknown(ecosystem: str, response) -> None:
    found, _, _ = client(response)
    assert found.lookup(ecosystem, "x", recent=RECENT).status is Status.UNKNOWN


def test_transient_failures_are_retried_and_retry_after_is_capped() -> None:
    found, calls, slept = client(
        HttpResponse(429, headers={"retry-after": "900"}),
        TransportError("reset"),
        ok('{"name": "x", "files": [{"upload-time": "2020-01-01T00:00:00Z"}]}'),
    )
    assert found.lookup("pypi", "x", recent=RECENT).status is Status.EXISTS
    assert len(calls) == 3
    assert slept[0] == 5.0


def test_exhausted_budget_stops_before_any_request() -> None:
    found, calls, _ = client(HttpResponse(404))
    answer = found.lookup("pypi", "x", recent=RECENT, deadline=0.0)
    assert answer.status is Status.UNKNOWN
    assert calls == []


def test_requests_carry_nothing_identifying() -> None:
    found, calls, _ = client(HttpResponse(404))
    found.lookup("npm", "@scope/name", recent=RECENT)
    url, headers = calls[0]
    assert url == "https://registry.npmjs.org/@scope%2Fname"
    assert set(headers) == {"User-Agent", "Accept", "Accept-Encoding"}
    assert headers["User-Agent"] == "caliper"


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ('{"name": "x", "files": []}', Status.EMPTY),
        ('{"name": "x", "files": [], "project-status": {"status": "quarantined"}}',
         Status.QUARANTINED),
        ('{"name": "x", "files": [{}]}', Status.EXISTS),
    ],
)  # fmt: skip
def test_pypi_project_states(body: str, status: Status) -> None:
    found, _, _ = client(ok(body))
    assert found.lookup("pypi", "x", recent=RECENT).status is status


def test_pypi_first_upload_dates_the_package() -> None:
    found, _, _ = client(
        ok(
            '{"name": "x", "files": [{"upload-time": "2025-02-02T00:00:00Z"},'
            ' {"upload-time": "2024-01-01T00:00:00Z"}]}'
        )
    )
    published = found.lookup("pypi", "x", recent=RECENT).published
    assert published == datetime(2024, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ('{"name": "x", "dist-tags": {"latest": "0.0.1-security"}, "versions": {"0.0.1-security": '
         "{}}}", Status.REMOVED),
        ('{"name": "x", "time": {"unpublished": {}}}', Status.ABSENT),
        ('{"name": "x", "versions": {"1.0.0": {}}, "modified": "2020-01-01T00:00:00Z"}',
         Status.EXISTS),
    ],
)  # fmt: skip
def test_npm_package_states(body: str, status: Status) -> None:
    found, _, _ = client(ok(body))
    assert found.lookup("npm", "x", recent=RECENT).status is status


def test_recently_modified_npm_package_needs_its_creation_date() -> None:
    found, calls, _ = client(
        ok('{"name": "x", "versions": {"1.0.0": {}}, "modified": "2026-05-30T00:00:00Z"}'),
        ok('{"name": "x", "time": {"created": "2015-01-01T00:00:00Z"}}'),
    )
    answer = found.lookup("npm", "x", recent=RECENT)
    assert answer.published == datetime(2015, 1, 1, tzinfo=UTC)
    assert len(calls) == 2


def test_oversized_metadata_still_proves_existence() -> None:
    found, _, _ = client(HttpResponse(200, b"{", truncated=True))
    assert found.lookup("npm", "x", recent=RECENT).status is Status.EXISTS


def test_a_popular_package_is_not_fetched_whole() -> None:
    body = '{"name": "react", "versions": {"1.0.0": {}}, "modified": "2026-05-30T00:00:00Z"}'
    found, calls, _ = client(ok(body))
    answer = found.lookup("npm", "react", recent=RECENT)
    assert (answer.status, answer.published) == (Status.EXISTS, None)
    assert len(calls) == 1


def test_npm_documents_are_read_in_bounded_pieces() -> None:
    limits = []

    def transport(url, headers, timeout, max_bytes):
        limits.append(max_bytes)
        return ok('{"name": "x", "versions": {"1": {}}, "modified": "2026-05-30T00:00:00Z"}')

    RegistryClient(transport).lookup("npm", "x", recent=RECENT)
    assert len(limits) == 2
    assert limits[0] <= 1 << 20
    assert limits[1] <= 1 << 23


@pytest.mark.parametrize(
    ("response", "missing"),
    [
        (HttpResponse(404, b'{"error":"Scope not found"}'), True),
        (HttpResponse(404, b'{"error":"Not found"}'), False),
        (HttpResponse(404), False),
        (HttpResponse(200, b"{}"), False),
        (HttpResponse(500), False),
        (TransportError("reset"), False),
    ],
)
def test_a_scope_is_missing_only_if_npm_says_so(response, missing: bool) -> None:
    found, calls, _ = client(response)
    assert found.missing_npm_scope("@acme") is missing
    assert calls[0][0] == "https://registry.npmjs.org/-/org/acme/package"


def test_default_transport_refuses_plain_http() -> None:
    with pytest.raises(TransportError, match="https"):
        UrllibTransport()("http://pypi.org/simple/", {}, 1.0, 10)
