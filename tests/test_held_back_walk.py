"""A held-back page of the bulk audit export is not the end of the walk.

``GET /v1/audit-vault/export`` can stop short of entries a long transaction on
the Server has not committed. Such a page carries ``heldBack: true``, may come
back empty with ``hasMore: true``, and hands back the cursor it was sent. The
walk waits ``retryAfterSeconds`` and sends that cursor again."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from agledger import AgledgerClient, AsyncAgledgerClient, StreamHeldBackError

BASE = "https://agledger.example.com"
URL = f"{BASE}/v1/audit-vault/export"


def _entry(n: int) -> dict[str, object]:
    return {"entryType": "RECORD_STATE_CHANGE", "payload": {"n": n}}


def _held(cursor: str, entries: list[dict[str, object]] | None = None, wait: object = 7) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "data": entries or [],
            "hasMore": True,
            "nextCursor": cursor,
            "heldBack": True,
            "holdbackSeconds": 42,
            "retryAfterSeconds": wait,
        },
    )


def _cursor_of(call: object) -> str | None:
    return call.request.url.params.get("cursor")  # type: ignore[attr-defined]


@respx.mock
def test_a_held_back_page_then_an_empty_one_then_the_rest_yields_every_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    route = respx.get(URL)
    route.side_effect = [
        httpx.Response(200, json={"data": [_entry(1)], "hasMore": True, "nextCursor": "c1"}),
        _held("c2", [_entry(2)]),
        _held("c2"),
        httpx.Response(200, json={"data": [_entry(3), _entry(4)], "hasMore": False}),
    ]
    client = AgledgerClient(api_key="k", base_url=BASE)
    entries = list(client.compliance.export_audit_vault_all())
    assert [e["payload"]["n"] for e in entries] == [1, 2, 3, 4]
    assert [_cursor_of(c) for c in route.calls] == [None, "c1", "c2", "c2"]
    assert waits == [7.0, 7.0]


@respx.mock
def test_a_held_back_first_page_with_no_cursor_is_resent_as_it_was(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: None)
    route = respx.get(URL)
    route.side_effect = [
        httpx.Response(200, json={"data": [], "hasMore": True, "heldBack": True, "retryAfterSeconds": 1}),
        httpx.Response(200, json={"data": [_entry(1)], "hasMore": False}),
    ]
    client = AgledgerClient(api_key="k", base_url=BASE)
    assert len(list(client.compliance.export_audit_vault_all())) == 1
    assert [_cursor_of(c) for c in route.calls] == [None, None]


@respx.mock
def test_a_missing_retry_after_waits_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    route = respx.get(URL)
    route.side_effect = [
        httpx.Response(200, json={"data": [], "hasMore": True, "nextCursor": "c1", "heldBack": True}),
        httpx.Response(200, json={"data": [], "hasMore": False}),
    ]
    list(AgledgerClient(api_key="k", base_url=BASE).compliance.export_audit_vault_all())
    assert waits == [5.0]


@respx.mock
def test_a_3600_second_hold_raises_with_the_cursor_to_resume(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    respx.get(URL).side_effect = [
        httpx.Response(200, json={"data": [_entry(1)], "hasMore": True, "nextCursor": "c1"}),
        _held("c9", wait=3600),
    ]
    client = AgledgerClient(api_key="k", base_url=BASE)
    seen: list[object] = []
    with pytest.raises(StreamHeldBackError) as raised:
        seen.extend(client.compliance.export_audit_vault_all())
    assert len(seen) == 1
    assert raised.value.cursor == "c9"
    assert raised.value.retry_after_seconds == 3600
    assert raised.value.items_yielded == 1
    assert "cursor=c9" in str(raised.value)
    assert waits == []


@respx.mock
def test_twenty_one_held_back_pages_in_a_row_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: None)
    respx.get(URL).mock(return_value=_held("c1", wait=1))
    client = AgledgerClient(api_key="k", base_url=BASE)
    with pytest.raises(StreamHeldBackError) as raised:
        list(client.compliance.export_audit_vault_all())
    assert raised.value.held_back_pages == 21
    assert raised.value.cursor == "c1"


@respx.mock
def test_a_page_that_is_not_held_back_resets_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("agledger._http.time.sleep", lambda s: None)
    responses: list[httpx.Response] = [_held("c1", wait=1) for _ in range(15)]
    responses.append(httpx.Response(200, json={"data": [_entry(1)], "hasMore": True, "nextCursor": "c2"}))
    responses.extend(_held("c2", wait=1) for _ in range(15))
    responses.append(httpx.Response(200, json={"data": [_entry(2)], "hasMore": False}))
    respx.get(URL).side_effect = responses
    assert len(list(AgledgerClient(api_key="k", base_url=BASE).compliance.export_audit_vault_all())) == 2


@respx.mock
def test_a_single_page_read_hands_the_held_back_page_over_untouched() -> None:
    respx.get(URL).mock(return_value=_held("c2"))
    page = AgledgerClient(api_key="k", base_url=BASE).compliance.export_audit_vault()
    assert page["heldBack"] is True
    assert page["nextCursor"] == "c2"
    assert json.dumps(page["data"]) == "[]"


@respx.mock
@pytest.mark.asyncio
async def test_async_a_held_back_page_then_an_empty_one_then_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []

    async def fake_sleep(s: float) -> None:
        waits.append(s)

    monkeypatch.setattr("agledger._http.asyncio.sleep", fake_sleep)
    route = respx.get(URL)
    route.side_effect = [
        httpx.Response(200, json={"data": [_entry(1)], "hasMore": True, "nextCursor": "c1"}),
        _held("c2", [_entry(2)]),
        _held("c2"),
        httpx.Response(200, json={"data": [_entry(3)], "hasMore": False}),
    ]
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        entries = [e async for e in client.compliance.export_audit_vault_all()]
    assert [e["payload"]["n"] for e in entries] == [1, 2, 3]
    assert [_cursor_of(c) for c in route.calls] == [None, "c1", "c2", "c2"]
    assert waits == [7.0, 7.0]


@respx.mock
@pytest.mark.asyncio
async def test_async_a_3600_second_hold_raises_with_the_cursor() -> None:
    respx.get(URL).mock(return_value=_held("c9", wait=3600))
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        with pytest.raises(StreamHeldBackError) as raised:
            async for _ in client.compliance.export_audit_vault_all():
                pass
    assert raised.value.cursor == "c9"
    assert raised.value.retry_after_seconds == 3600


@respx.mock
@pytest.mark.asyncio
async def test_async_twenty_one_held_back_pages_in_a_row_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_sleep(s: float) -> None:
        return None

    monkeypatch.setattr("agledger._http.asyncio.sleep", fake_sleep)
    respx.get(URL).mock(return_value=_held("c1", wait=1))
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        with pytest.raises(StreamHeldBackError) as raised:
            async for _ in client.compliance.export_audit_vault_all():
                pass
    assert raised.value.held_back_pages == 21


@respx.mock
def test_each_page_carries_the_instant_the_server_read_it() -> None:
    """exportMetadata.exportDate (Server 4.0.0) comes back as served, on both exports."""
    read_at = "2026-12-04T17:26:00.123Z"
    page = {"data": [], "exportMetadata": {"exportDate": read_at}, "hasMore": False, "nextCursor": None}
    respx.get(URL).mock(return_value=httpx.Response(200, json=page))
    respx.get(f"{BASE}/v1/audit-vault/schema-chain/export").mock(return_value=httpx.Response(200, json=page))
    client = AgledgerClient(api_key="k", base_url=BASE)
    assert client.compliance.export_audit_vault()["exportMetadata"]["exportDate"] == read_at
    assert client.compliance.export_schema_chain()["exportMetadata"]["exportDate"] == read_at
