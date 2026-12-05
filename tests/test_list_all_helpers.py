"""agents.list_all and records.list_all_sub_records walk every page, sync and async."""

from __future__ import annotations

import httpx
import pytest
import respx

from agledger import AgledgerClient, AsyncAgledgerClient, RecordRow
from agledger.types import AgentDirectoryEntry

BASE = "https://agledger.example.com"

RECORD = {
    "id": "rec-1", "orgId": "org-1", "performerAgentId": None, "principalAgentId": "agt-1",
    "type": "notarize-generic-v1", "contractVersion": "1", "platform": "test",
    "status": "ACTIVE", "criteria": {}, "submissionCount": 0, "maxSubmissions": None,
    "version": 1, "createdAt": "2026-04-27T00:00:00Z", "updatedAt": "2026-04-27T00:00:00Z",
}


def _agent(agent_id: str) -> dict[str, object]:
    return {"id": agent_id}


def _pages(first: list[dict[str, object]], second: list[dict[str, object]]) -> list[httpx.Response]:
    return [
        httpx.Response(200, json={"data": first, "hasMore": True, "nextCursor": "cur-2"}),
        httpx.Response(200, json={"data": second, "hasMore": False}),
    ]


@respx.mock
def test_agents_list_all_multi_page_resends_the_flag_with_the_cursor() -> None:
    route = respx.get(f"{BASE}/v1/agents")
    route.side_effect = _pages([_agent("a1"), _agent("a2")], [_agent("a3")])
    client = AgledgerClient(api_key="test-key", base_url=BASE)
    rows = list(client.agents.list_all(limit=2, include_deactivated=True))
    assert all(isinstance(r, AgentDirectoryEntry) for r in rows)
    assert [r.id for r in rows] == ["a1", "a2", "a3"]
    assert [c.request.url.params.get("includeDeactivated") for c in route.calls] == ["true", "true"]
    assert [c.request.url.params.get("cursor") for c in route.calls] == [None, "cur-2"]
    assert route.calls[0].request.url.params.get("limit") == "2"


@pytest.mark.asyncio
@respx.mock
async def test_agents_list_all_async_multi_page() -> None:
    route = respx.get(f"{BASE}/v1/agents")
    route.side_effect = _pages([_agent("a1")], [_agent("a2")])
    client = AsyncAgledgerClient(api_key="test-key", base_url=BASE)
    rows = [r async for r in client.agents.list_all()]
    assert [r.id for r in rows] == ["a1", "a2"]
    assert len(route.calls) == 2


@respx.mock
def test_list_all_sub_records_multi_page() -> None:
    route = respx.get(f"{BASE}/v1/records/rec-0/sub-records")
    route.side_effect = _pages([{**RECORD, "id": "rec-1"}, {**RECORD, "id": "rec-2"}], [{**RECORD, "id": "rec-3"}])
    client = AgledgerClient(api_key="test-key", base_url=BASE)
    rows = list(client.records.list_all_sub_records("rec-0", limit=2))
    assert all(isinstance(r, RecordRow) for r in rows)
    assert [r.id for r in rows] == ["rec-1", "rec-2", "rec-3"]
    assert [c.request.url.params.get("cursor") for c in route.calls] == [None, "cur-2"]
    assert route.calls[0].request.url.params.get("limit") == "2"


@pytest.mark.asyncio
@respx.mock
async def test_list_all_sub_records_async_multi_page() -> None:
    route = respx.get(f"{BASE}/v1/records/rec-0/sub-records")
    route.side_effect = _pages([{**RECORD, "id": "rec-1"}], [{**RECORD, "id": "rec-2"}])
    client = AsyncAgledgerClient(api_key="test-key", base_url=BASE)
    rows = [r async for r in client.records.list_all_sub_records("rec-0")]
    assert [r.id for r in rows] == ["rec-1", "rec-2"]
