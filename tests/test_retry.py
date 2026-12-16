"""Tests for retry logic, backoff, and connection errors."""

import httpx
import pytest
import respx

from agledger import AgledgerClient
from agledger._errors import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    RateLimitError,
)

RECORD_JSON = {
    "id": "rec-123", "orgId": "org-1", "performerAgentId": None, "principalAgentId": "agt-1",
    "type": "notarize-generic-v1", "contractVersion": "1", "platform": "test",
    "status": "CREATED", "criteria": {}, "submissionCount": 0, "maxSubmissions": None,
    "version": 1, "createdAt": "2026-04-27T00:00:00Z", "updatedAt": "2026-04-27T00:00:00Z",
}


@respx.mock
def test_retries_on_429():
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.side_effect = [
        httpx.Response(429, json={"detail": "Rate limited"}, headers={"retry-after": "0"}),
        httpx.Response(200, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    record = client.records.get("rec-123")
    assert record.id == "rec-123"
    assert len(route.calls) == 2


@respx.mock
def test_retries_on_500():
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.side_effect = [
        httpx.Response(500, json={"detail": "Server error"}),
        httpx.Response(200, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    record = client.records.get("rec-123")
    assert record.id == "rec-123"
    assert len(route.calls) == 2


@respx.mock
def test_no_retry_on_400():
    route = respx.post("https://agledger.example.com/v1/records")
    route.mock(return_value=httpx.Response(400, json={"detail": "Bad request"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=2)
    with pytest.raises(APIError):
        client.records.create(type="notarize-generic-v1", criteria={})
    assert len(route.calls) == 1  # No retries


@respx.mock
def test_no_retry_on_404():
    route = respx.get("https://agledger.example.com/v1/records/x")
    route.mock(return_value=httpx.Response(404, json={"detail": "Not found"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=2)
    with pytest.raises(APIError):
        client.records.get("x")
    assert len(route.calls) == 1


@respx.mock
def test_max_retries_exhausted():
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.side_effect = [
        httpx.Response(500, json={"detail": "fail"}),
        httpx.Response(500, json={"detail": "fail"}),
        httpx.Response(500, json={"detail": "fail"}),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=2)
    with pytest.raises(APIError):
        client.records.get("rec-123")
    assert len(route.calls) == 3  # 1 initial + 2 retries


@respx.mock
def test_zero_retries():
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.mock(return_value=httpx.Response(500, json={"detail": "fail"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(APIError):
        client.records.get("rec-123")
    assert len(route.calls) == 1


@respx.mock
def test_connection_error():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        side_effect=httpx.ConnectError("Connection refused")
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(APIConnectionError):
        client.records.get("rec-123")


@respx.mock
def test_timeout_error():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        side_effect=httpx.ReadTimeout("Read timed out")
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(APITimeoutError):
        client.records.get("rec-123")


@respx.mock
def test_204_returns_none():
    respx.delete("https://agledger.example.com/v1/webhooks/wh-1").mock(
        return_value=httpx.Response(204)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.webhooks.delete("wh-1")  # Should not raise


# Regression for the retry-set realignment with TS (2026-05-28): drop 409 from
# the retry set so an IDEMPOTENCY_CONFLICT surfaces immediately. Auto-retrying
# 409s was masking real client errors: same idempotency key + different body.

@respx.mock
def test_no_retry_on_409_conflict():
    """A 409 is structural (idempotency conflict). Must NOT auto-retry;
    retrying would mask the client error and waste API budget."""
    route = respx.post("https://agledger.example.com/v1/records")
    route.mock(return_value=httpx.Response(409, json={"detail": "Idempotency conflict", "error": "IDEMPOTENCY_CONFLICT"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=3)
    with pytest.raises(APIError):
        client.records.create(type="notarize-generic-v1", criteria={})
    assert len(route.calls) == 1


@respx.mock
def test_a_408_the_server_marks_retryable_is_resent(monkeypatch: pytest.MonkeyPatch):
    """REQUEST_BODY_TIMEOUT: the body did not finish arriving and nothing ran."""
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: None)
    route = respx.post("https://agledger.example.com/v1/records")
    route.side_effect = [
        httpx.Response(408, json={"error": "REQUEST_BODY_TIMEOUT", "detail": "x", "retryable": True}),
        httpx.Response(201, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    assert client.records.create(type="notarize-generic-v1", criteria={}).id == "rec-123"
    assert len(route.calls) == 2
    first, second = (c.request.headers["idempotency-key"] for c in route.calls)
    assert first == second


@respx.mock
def test_no_retry_on_a_408_without_the_flag():
    """A proxy's own 408 does not say that nothing ran."""
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.mock(return_value=httpx.Response(408, json={"detail": "Request timeout"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=3)
    with pytest.raises(APIError):
        client.records.get("rec-123")
    assert len(route.calls) == 1


def test_default_retry_aligns_with_ts_sdk():
    """Defaults match TS SDK: 3 retries, 30s ceiling."""
    from agledger._http import _RETRYABLE_STATUSES, DEFAULT_MAX_RETRIES, MAX_BACKOFF

    assert DEFAULT_MAX_RETRIES == 3
    assert MAX_BACKOFF == 30.0
    assert _RETRYABLE_STATUSES == {429, 500, 502, 503, 504}


@respx.mock
def test_retry_after_falls_back_to_the_429_body():
    """A 429 body carries `retryAfterSeconds`. Reading only the header left
    retry_after None behind a proxy that strips it, with the answer in the body."""
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(429, json={"detail": "Rate limited", "retryAfterSeconds": 7})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(RateLimitError) as excinfo:
        client.records.get("rec-123")
    assert excinfo.value.retry_after == 7.0


@respx.mock
def test_retry_after_header_wins_over_the_body():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(
            429,
            json={"detail": "Rate limited", "retryAfterSeconds": 7},
            headers={"retry-after": "3"},
        )
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(RateLimitError) as excinfo:
        client.records.get("rec-123")
    assert excinfo.value.retry_after == 3.0


def test_backoff_waits_out_a_retry_after_longer_than_the_cap():
    """retry-after 60 was clamped to MAX_BACKOFF (30 s), so the retry drew another
    429. The wait is the larger of the step and retry-after, plus up to 25% jitter."""
    from agledger._http import MAX_BACKOFF, _backoff

    for _ in range(50):
        assert 60.0 <= _backoff(0, 60.0) <= 75.0
    for _ in range(50):
        assert MAX_BACKOFF <= _backoff(10, 5.0) <= MAX_BACKOFF * 1.25  # step wins when larger


@respx.mock
def test_retry_sleeps_for_the_full_retry_after(monkeypatch: pytest.MonkeyPatch):
    sleeps: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", sleeps.append)
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.side_effect = [
        httpx.Response(429, json={"detail": "Rate limited"}, headers={"retry-after": "25"}),
        httpx.Response(200, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    client.records.get("rec-123")
    assert len(sleeps) == 1 and 25.0 <= sleeps[0] <= 31.25


@respx.mock
def test_timeout_error_carries_the_idempotency_key_every_attempt_sent():
    route = respx.post("https://agledger.example.com/v1/records").mock(
        side_effect=httpx.ReadTimeout("Read timed out")
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    with pytest.raises(APITimeoutError) as excinfo:
        client.records.create(type="notarize-generic-v1", criteria={})
    sent = {call.request.headers["idempotency-key"] for call in route.calls}
    assert len(route.calls) == 2 and len(sent) == 1
    assert excinfo.value.idempotency_key == sent.pop()


@respx.mock
def test_connection_error_on_a_read_carries_no_key():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        side_effect=httpx.ConnectError("refused")
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(APIConnectionError) as excinfo:
        client.records.get("rec-123")
    assert excinfo.value.idempotency_key is None


@respx.mock
def test_a_503_retry_after_is_waited_out(monkeypatch: pytest.MonkeyPatch):
    """A proxy in front of the Server answers 503 with retry-after: 6. The
    backoff read the header only off RateLimitError, so the retry went out
    after the 0.5s exponential step, inside the window the proxy named."""
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: waits.append(s))
    route = respx.get("https://agledger.example.com/v1/records/rec-123")
    route.side_effect = [
        httpx.Response(503, json={"error": "SERVICE_UNAVAILABLE", "detail": "busy"}, headers={"retry-after": "6"}),
        httpx.Response(200, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    client.records.get("rec-123")
    assert route.call_count == 2
    assert len(waits) == 1
    # At least the 6s the header asked for; jitter adds up to 25% on top.
    assert 6.0 <= waits[0] <= 7.5


@respx.mock
def test_retry_after_is_exposed_on_a_non_429_error():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(
            503, json={"error": "SERVICE_UNAVAILABLE", "detail": "busy"}, headers={"retry-after": "4"}
        )
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=0)
    with pytest.raises(APIError) as excinfo:
        client.records.get("rec-123")
    assert excinfo.value.status == 503
    assert excinfo.value.retry_after == 4.0


_IN_FLIGHT = {
    "error": "CONFLICT",
    "detail": "An earlier request under this Idempotency-Key is still running",
    "reason": "IDEMPOTENCY_KEY_IN_FLIGHT",
    "retryable": True,
    "retryAfterSeconds": 3,
}


@respx.mock
def test_a_retryable_409_is_resent_after_its_retry_after(monkeypatch: pytest.MonkeyPatch):
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: waits.append(s))
    route = respx.post("https://agledger.example.com/v1/records")
    route.side_effect = [
        httpx.Response(409, json=_IN_FLIGHT, headers={"retry-after": "3"}),
        httpx.Response(201, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    record = client.records.create(type="notarize-generic-v1", criteria={})
    assert record.id == "rec-123"
    assert route.call_count == 2
    assert 3.0 <= waits[0] <= 3.75
    # The resend carries the same key, so the Server replays rather than repeats.
    keys = {c.request.headers["idempotency-key"] for c in route.calls}
    assert len(keys) == 1


@respx.mock
def test_a_retryable_409_waits_the_body_seconds_when_no_header(monkeypatch: pytest.MonkeyPatch):
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: waits.append(s))
    route = respx.post("https://agledger.example.com/v1/records")
    route.side_effect = [
        httpx.Response(409, json={**_IN_FLIGHT, "reason": "GATE_PASS_IN_FLIGHT"}),
        httpx.Response(201, json=RECORD_JSON),
    ]
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=1)
    client.records.create(type="notarize-generic-v1", criteria={})
    assert 3.0 <= waits[0] <= 3.75


@respx.mock
def test_a_committed_write_409_raises_at_once_with_its_refresh_url():
    route = respx.post("https://agledger.example.com/v1/records")
    route.mock(
        return_value=httpx.Response(
            409,
            json={
                "error": "CONFLICT",
                "detail": "The first attempt committed",
                "reason": "IDEMPOTENT_WRITE_COMMITTED",
                "retryable": False,
                "refreshUrl": "/v1/records/rec-123",
            },
        )
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key", max_retries=3)
    with pytest.raises(APIError) as excinfo:
        client.records.create(type="notarize-generic-v1", criteria={})
    assert route.call_count == 1
    assert excinfo.value.reason == "IDEMPOTENT_WRITE_COMMITTED"
    assert excinfo.value.refresh_url == "/v1/records/rec-123"
    assert excinfo.value.retryable is False


def test_a_retryable_409_is_resent_only_when_resending_is_safe():
    from agledger._http import _should_retry  # pyright: ignore[reportPrivateUsage]

    retryable = APIError(409, detail="busy", retryable=True)
    committed = APIError(409, detail="done", retryable=False)
    assert _should_retry(409, retryable, "POST", {"Idempotency-Key": "k"})
    assert _should_retry(409, retryable, "GET", {})
    # A write with no Idempotency-Key is not known to be safe to resend.
    assert not _should_retry(409, retryable, "POST", {})
    assert not _should_retry(409, committed, "POST", {"Idempotency-Key": "k"})
    assert not _should_retry(409, APIError(409, detail="x"), "GET", {})


@respx.mock
@pytest.mark.asyncio
async def test_async_a_retryable_409_is_resent(monkeypatch: pytest.MonkeyPatch):
    from agledger import AsyncAgledgerClient

    waits: list[float] = []

    async def fake_sleep(s: float) -> None:
        waits.append(s)

    monkeypatch.setattr("agledger._http.asyncio.sleep", fake_sleep)
    route = respx.post("https://agledger.example.com/v1/records")
    route.side_effect = [
        httpx.Response(409, json=_IN_FLIGHT, headers={"retry-after": "3"}),
        httpx.Response(201, json=RECORD_JSON),
    ]
    async with AsyncAgledgerClient(
        base_url="https://agledger.example.com", api_key="test-key", max_retries=1
    ) as client:
        record = await client.records.create(type="notarize-generic-v1", criteria={})
    assert record.id == "rec-123"
    assert route.call_count == 2
    assert 3.0 <= waits[0] <= 3.75


@respx.mock
@pytest.mark.asyncio
async def test_async_a_committed_write_409_raises_at_once():
    from agledger import AsyncAgledgerClient

    route = respx.post("https://agledger.example.com/v1/records")
    route.mock(
        return_value=httpx.Response(
            409,
            json={
                "error": "CONFLICT",
                "detail": "committed",
                "reason": "IDEMPOTENT_WRITE_COMMITTED",
                "retryable": False,
                "refreshUrl": "/v1/records/rec-123",
            },
        )
    )
    async with AsyncAgledgerClient(
        base_url="https://agledger.example.com", api_key="test-key", max_retries=3
    ) as client:
        with pytest.raises(APIError) as excinfo:
            await client.records.create(type="notarize-generic-v1", criteria={})
    assert route.call_count == 1
    assert excinfo.value.refresh_url == "/v1/records/rec-123"
