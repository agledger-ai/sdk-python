"""Request shapes for the performer decline and response, per-version
retirement, SCITT heads and proofs, ephemeral cert operations, issuer change,
the schema-chain export and the federation operations routes."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx

from agledger import AgledgerClient, AsyncAgledgerClient, FederationPeer, RecordRow

BASE = "https://agledger.example.com"

RECORD = {
    "id": "rec-1", "orgId": "org-1", "performerAgentId": "agt-2", "principalAgentId": "agt-1",
    "type": "notarize-generic-v1", "contractVersion": "1", "platform": "test", "status": "REJECTED",
    "criteria": {}, "submissionCount": 0, "maxSubmissions": None, "version": 2,
    "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-01T00:00:00Z",
    "performerDecline": {"declinedFrom": "ACTIVE", "reason": "cannot", "declinedAt": "2026-12-01T00:00:00Z"},
    "performerResponse": {"response": "CONTESTED", "statement": None, "respondedAt": "2026-12-01T00:00:00Z"},
}
PEER = {
    "peerId": "11111111-1111-4111-8111-111111111111", "peerHubId": "hub-x", "peerUrl": "https://peer.example.com",
    "status": "paused", "createdAt": "2026-12-01T00:00:00Z", "heldLegs": 2,
    "pausedAt": "2026-12-02T00:00:00Z", "pausedBy": {"keyId": "k1", "role": "admin"}, "pauseReason": "maintenance",
    "lastInboundAt": None, "lastInboundKind": None,
}


def _client() -> AgledgerClient:
    return AgledgerClient(api_key="k", base_url=BASE)


def _body(route: respx.Route) -> Any:
    return json.loads(route.calls.last.request.content)


@respx.mock
def test_decline_posts_the_reason_and_reads_performer_decline() -> None:
    route = respx.post(f"{BASE}/v1/records/rec-1/decline").mock(return_value=httpx.Response(200, json=RECORD))
    row = _client().records.decline("rec-1", "cannot")
    assert _body(route) == {"reason": "cannot"}
    assert isinstance(row, RecordRow)
    assert row.performer_decline is not None
    assert row.performer_decline.declined_from == "ACTIVE"


@respx.mock
def test_performer_response_posts_the_kind_and_the_statement_when_given() -> None:
    route = respx.post(f"{BASE}/v1/records/rec-1/performer-response").mock(
        return_value=httpx.Response(200, json=RECORD)
    )
    row = _client().records.performer_response("rec-1", "CONTESTED", "wrong scope")
    assert _body(route) == {"response": "CONTESTED", "statement": "wrong scope"}
    assert row.performer_response is not None
    assert row.performer_response.response == "CONTESTED"
    _client().records.performer_response("rec-1", "ACKNOWLEDGED")
    assert _body(route) == {"response": "ACKNOWLEDGED"}


@respx.mock
def test_search_and_counts_send_shared_with_peer() -> None:
    search = respx.get(f"{BASE}/v1/records/search").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    counts = respx.get(f"{BASE}/v1/records/counts").mock(
        return_value=httpx.Response(200, json={"data": [], "groupBy": ["status"], "groupCount": 0, "truncated": False, "total": 0})
    )
    client = _client()
    client.records.search(shared_with_peer="hub-x")
    client.records.counts(shared_with_peer="hub-x")
    assert search.calls.last.request.url.params["sharedWithPeer"] == "hub-x"
    assert counts.calls.last.request.url.params["sharedWithPeer"] == "hub-x"


@respx.mock
def test_schema_version_retirement_and_manifest_version() -> None:
    off = respx.patch(f"{BASE}/v1/schemas/my-type/versions/3/disable").mock(
        return_value=httpx.Response(200, json={"versionDisabled": True, "activeVersions": [1, 2]})
    )
    on = respx.patch(f"{BASE}/v1/schemas/my-type/versions/3/enable").mock(
        return_value=httpx.Response(200, json={"versionDisabled": False})
    )
    manifest = respx.get(f"{BASE}/v1/schemas/my-type/manifest").mock(
        return_value=httpx.Response(200, json={"manifest": {}, "manifestDigest": "sha256:x"})
    )
    client = _client()
    result = client.schemas.disable_version("my-type", 3, publisher="local", org_id="org-1")
    assert result["versionDisabled"] is True
    assert dict(off.calls.last.request.url.params) == {"publisher": "local", "orgId": "org-1"}
    client.schemas.enable_version("my-type", 3)
    assert on.called
    client.schemas.get_manifest("my-type", version=2)
    assert dict(manifest.calls.last.request.url.params) == {"version": "2"}


@respx.mock
def test_scitt_heads_and_consistency_proof() -> None:
    heads = respx.get(f"{BASE}/v1/scitt/checkpoints").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    proof = respx.get(f"{BASE}/v1/scitt/consistency-proof").mock(
        return_value=httpx.Response(200, json={"first": 1, "second": 4, "consistencyPath": []})
    )
    client = _client()
    client.scitt.list_checkpoints(tree_size=4, limit=10)
    assert dict(heads.calls.last.request.url.params) == {"treeSize": "4", "limit": "10"}
    client.scitt.get_consistency_proof(first=1, second=4)
    assert dict(proof.calls.last.request.url.params) == {"first": "1", "second": "4"}


@respx.mock
def test_schema_chain_export_and_admin_ephemeral_cert_and_issuer_routes() -> None:
    chain = respx.get(f"{BASE}/v1/audit-vault/schema-chain/export").mock(
        return_value=httpx.Response(200, json={"data": [], "exportMetadata": {}})
    )
    certs = respx.get(f"{BASE}/v1/admin/ephemeral-certs").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    revoke = respx.post(f"{BASE}/v1/admin/agents/agt-1/revoke-certs").mock(
        return_value=httpx.Response(200, json={"agentId": "agt-1", "revokedCount": 0, "certIds": []})
    )
    issuer = respx.get(f"{BASE}/v1/admin/issuer").mock(return_value=httpx.Response(200, json={}))
    announce = respx.post(f"{BASE}/v1/admin/issuer/change").mock(return_value=httpx.Response(200, json={}))
    withdraw = respx.post(f"{BASE}/v1/admin/issuer/change/withdraw").mock(
        return_value=httpx.Response(200, json={})
    )
    client = _client()
    client.compliance.export_schema_chain(orgId="org-1", limit=5)
    assert dict(chain.calls.last.request.url.params) == {"orgId": "org-1", "limit": "5"}
    client.admin.list_ephemeral_certs(agentId="agt-1", includeRevoked=True)
    assert dict(certs.calls.last.request.url.params) == {"agentId": "agt-1", "includeRevoked": "true"}
    assert client.admin.revoke_agent_certs("agt-1")["revokedCount"] == 0
    assert _body(revoke) == {}
    client.admin.get_issuer()
    assert issuer.called
    client.admin.announce_issuer_change(issuer="https://new.example.com", note="move")
    assert _body(announce) == {"issuer": "https://new.example.com", "note": "move"}
    client.admin.withdraw_issuer_change()
    assert _body(withdraw) == {}


@respx.mock
def test_federation_operations_routes() -> None:
    entry = respx.get(f"{BASE}/federation/v1/admin/dlq/d1").mock(return_value=httpx.Response(200, json={"id": "d1"}))
    discard = respx.post(f"{BASE}/federation/v1/admin/dlq/d1/discard").mock(
        return_value=httpx.Response(200, json={"discarded": True})
    )
    legs = respx.get(f"{BASE}/federation/v1/admin/legs").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    recs = respx.get(f"{BASE}/federation/v1/admin/peers/hub-x/records").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    pause = respx.post(f"{BASE}/federation/v1/admin/peers/hub-x/pause").mock(
        return_value=httpx.Response(200, json=PEER)
    )
    resume = respx.post(f"{BASE}/federation/v1/admin/peers/hub-x/resume").mock(
        return_value=httpx.Response(200, json={**PEER, "status": "active", "heldLegs": 0})
    )
    resend = respx.post(f"{BASE}/federation/v1/admin/peers/hub-x/resend").mock(
        return_value=httpx.Response(200, json={"data": []})
    )
    client = _client()
    assert client.federation_admin.get_dlq_entry("d1")["id"] == "d1"
    assert entry.called
    client.federation_admin.discard_dlq("d1", reason="stale")
    assert _body(discard) == {"reason": "stale"}
    client.federation_admin.list_legs(peerHubId="hub-x", kind="signal")
    assert dict(legs.calls.last.request.url.params) == {"peerHubId": "hub-x", "kind": "signal"}
    client.federation_admin.list_peer_records("hub-x", status="failed")
    assert dict(recs.calls.last.request.url.params) == {"status": "failed"}
    peer = client.federation_admin.pause_peer("hub-x", reason="maintenance")
    assert isinstance(peer, FederationPeer)
    assert peer.status == "paused" and peer.held_legs == 2 and peer.pause_reason == "maintenance"
    assert _body(pause) == {"reason": "maintenance"}
    assert client.federation_admin.resume_peer("hub-x").status == "active"
    assert _body(resume) == {}
    client.federation_admin.resend_to_peer("hub-x", dryRun=True, recordId="rec-1")
    assert _body(resend) == {"dryRun": True, "recordId": "rec-1"}


@respx.mock
@pytest.mark.asyncio
async def test_async_twins_hit_the_same_routes() -> None:
    decline = respx.post(f"{BASE}/v1/records/rec-1/decline").mock(return_value=httpx.Response(200, json=RECORD))
    proof = respx.get(f"{BASE}/v1/scitt/consistency-proof").mock(
        return_value=httpx.Response(200, json={"consistencyPath": []})
    )
    pause = respx.post(f"{BASE}/federation/v1/admin/peers/hub-x/pause").mock(
        return_value=httpx.Response(200, json=PEER)
    )
    off = respx.patch(f"{BASE}/v1/schemas/my-type/versions/3/disable").mock(
        return_value=httpx.Response(200, json={})
    )
    certs = respx.post(f"{BASE}/v1/admin/agents/agt-1/revoke-certs").mock(
        return_value=httpx.Response(200, json={})
    )
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        await client.records.decline("rec-1", "cannot")
        await client.scitt.get_consistency_proof(first=1, second=2)
        peer = await client.federation_admin.pause_peer("hub-x")
        await client.schemas.disable_version("my-type", 3)
        await client.admin.revoke_agent_certs("agt-1")
    assert decline.called and proof.called and pause.called and off.called and certs.called
    assert peer.held_legs == 2
