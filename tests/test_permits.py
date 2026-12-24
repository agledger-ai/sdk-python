"""Permits: a Record whose criteria is one proposed action, approved before the
action runs and redeemed just before it does; and the gate policy, which says
which requests a gateway holds for one."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx

from agledger import (
    AgledgerClient,
    AsyncAgledgerClient,
    GatePolicyRoute,
    PermitRequester,
    RecordRow,
    UnprocessableError,
    action_digest,
)
from agledger.types import OrgAdminRead

BASE = "https://agledger.example.com"
ID = "01a2a98b-4511-7737-b880-6955d4267fea"
CRITERIA: dict[str, Any] = {
    "action": "payments.refund",
    "target": "order:4711",
    "parameters": {"amountMinor": 12500, "currency": "EUR"},
    "reason": "Goods returned undamaged",
}
DIGEST = "d3cf7dfb9452e16605ace3e6050dc4faf468d308b45cb36040decee28fb56537"
PERMIT: dict[str, Any] = {
    "id": ID,
    "type": "permit-generic-v1",
    "contractVersion": "1",
    "platform": "api",
    "orgId": ID,
    "submissionCount": 0,
    "version": 1,
    "status": "PENDING_APPROVAL",
    "criteria": CRITERIA,
    "actionDigest": DIGEST,
    "requestedBy": {"subject": "user:alice@example.com", "issuer": "https://idp.example.com"},
    "awaitingActor": "approver",
    "nextActions": ["approve", "deny", "revoke"],
    "supersedesRecordId": None,
    "supersededByCount": 0,
    "createdAt": "2026-12-24T19:00:00.000Z",
    "updatedAt": "2026-12-24T19:00:00.000Z",
}
REDEMPTION: dict[str, Any] = {
    "recordId": ID, "actionDigest": DIGEST, "requestId": "u1", "redemptionNumber": 1,
    "redemptionsAllowed": 1, "redemptionsRemaining": 0, "redeemedAt": "2026-12-24T19:30:00.000Z",
    "status": "REDEEMED", "deadline": "2026-12-24T20:00:00.000Z", "replayed": False,
}
ACTOR = {"keyId": ID, "role": "agent", "ownerId": ID, "displayName": "approver", "oidcIss": None, "oidcSub": None,
         "onBehalfOf": {"iss": "https://idp.example.com", "sub": "user:carol"}}
EVIDENCE: dict[str, Any] = {
    "recordId": ID, "type": "permit-generic-v1", "contractVersion": "1", "status": "REDEEMED",
    "overall": "consistent", "actionDigest": DIGEST, "criteria": CRITERIA, "requestedBy": PERMIT["requestedBy"],
    "principalAgentId": ID,
    "request": {"requestedAt": "2026-12-24T19:00:00.000Z", "actor": ACTOR, "deadline": None},
    "decision": {"outcome": "approved", "decidedAt": "2026-12-24T19:10:00.000Z", "actor": ACTOR,
                 "statement": "ok", "deadline": "2026-12-24T20:00:00.000Z", "redemptionsAllowed": 1},
    "redemptions": [{"redemptionNumber": 1, "requestId": "u1", "redeemedAt": "2026-12-24T19:30:00.000Z",
                     "redeemedByKeyId": ID, "chainPosition": 3}],
    "revocation": None, "expiry": None,
    "checks": [{"name": "chain_intact", "passed": True, "detail": "d"}],
    "notChecked": [{"name": "action_performed", "detail": "d"}],
    "nextSteps": [],
}
ROUTE: GatePolicyRoute = {
    "path": {"prefix": "/v1/refunds"}, "type": "permit-http-request-v1", "boundHeaders": ["content-type"],
    "body": "full", "caller": {"subjectHeader": "x-user"},
}


def _client() -> AgledgerClient:
    return AgledgerClient(api_key="k", base_url=BASE, max_retries=0)


def _async_client() -> AsyncAgledgerClient:
    return AsyncAgledgerClient(api_key="k", base_url=BASE, max_retries=0)


def _body(route: respx.Route) -> Any:
    return json.loads(route.calls.last.request.content)


def test_a_permit_row_reads() -> None:
    row = RecordRow.model_validate(PERMIT)
    assert isinstance(row.requested_by, PermitRequester)
    assert row.requested_by.subject == "user:alice@example.com"
    assert (row.status, row.awaiting_actor, row.action_digest) == ("PENDING_APPROVAL", "approver", DIGEST)
    assert row.next_actions == ["approve", "deny", "revoke"]
    assert row.model_dump(by_alias=True, exclude_unset=True) == PERMIT
    # Any other Record names its requester as free text, and a role a later
    # Server adds reads too.
    other = RecordRow.model_validate({**PERMIT, "requestedBy": "alice", "awaitingActor": "someone-new"})
    assert (other.requested_by, other.awaiting_actor) == ("alice", "someone-new")


def test_an_org_read_names_the_agent_that_read() -> None:
    field = OrgAdminRead.model_fields["caller_agent_id"]
    assert (field.alias, field.default) == ("callerAgentId", None)


@respx.mock
def test_create_sends_the_requester_object_with_its_agent_id_in_lowercase() -> None:
    route = respx.post(f"{BASE}/v1/records").mock(return_value=httpx.Response(201, json=PERMIT))
    requester: Any = {"subject": "user:alice", "agentId": ID.upper()}
    _client().records.create(type="permit-generic-v1", criteria=CRITERIA, requested_by=requester)
    assert _body(route)["requestedBy"] == {"subject": "user:alice", "agentId": ID}
    assert requester["agentId"] == ID.upper()


DECISIONS = [("approve", "note"), ("deny", "reason"), ("revoke", "reason")]


@respx.mock
@pytest.mark.parametrize(("name", "field"), DECISIONS)
async def test_a_decision_posts_its_statement_to_its_own_route(name: str, field: str) -> None:
    route = respx.post(f"{BASE}/v1/records/{ID}/{name}").mock(return_value=httpx.Response(200, json=PERMIT))
    records: Any = _client().records
    assert isinstance(getattr(records, name)(ID, "because"), RecordRow)
    assert _body(route) == {field: "because"}
    getattr(records, name)(ID)
    assert _body(route) == {}
    async_records: Any = _async_client().records
    assert isinstance(await getattr(async_records, name)(ID, "because"), RecordRow)
    assert _body(route) == {field: "because"}


@respx.mock
async def test_redeem_sends_the_digest_and_the_request_id() -> None:
    route = respx.post(f"{BASE}/v1/records/{ID}/redeem").mock(return_value=httpx.Response(200, json=REDEMPTION))
    use = _client().records.redeem(ID, action_digest=action_digest(CRITERIA), request_id="u1")
    assert _body(route) == {"actionDigest": DIGEST, "requestId": "u1"}
    assert (use.redemption_number, use.redemptions_remaining, use.status, use.replayed) == (1, 0, "REDEEMED", False)
    assert await _async_client().records.redeem(ID, action_digest=DIGEST, request_id="u1") == use


@respx.mock
async def test_the_evidence_reads() -> None:
    respx.get(f"{BASE}/v1/records/{ID}/permit-evidence").mock(return_value=httpx.Response(200, json=EVIDENCE))
    evidence = _client().records.get_permit_evidence(ID)
    assert evidence.overall == "consistent"
    assert evidence.decision.actor is not None and evidence.decision.actor.on_behalf_of is not None
    assert evidence.decision.actor.on_behalf_of.sub == "user:carol"
    assert evidence.redemptions[0].chain_position == 3
    assert evidence.checks[0].passed
    assert evidence.model_dump(by_alias=True, exclude_unset=True) == EVIDENCE
    assert await _async_client().records.get_permit_evidence(ID) == evidence


@respx.mock
async def test_the_queue_and_the_permits_for_one_action_are_searches() -> None:
    search = respx.get(url__startswith=f"{BASE}/v1/records/search").mock(
        return_value=httpx.Response(200, json={"data": [PERMIT], "hasMore": False})
    )
    counts = respx.get(url__startswith=f"{BASE}/v1/records/counts").mock(
        return_value=httpx.Response(200, json={"data": [], "groupBy": [], "total": 0, "groupCount": 0, "truncated": False})
    )
    expected = {"awaitingActor": "approver", "actionDigest": DIGEST}
    page = _client().records.search(awaiting_actor="approver", action_digest=DIGEST)
    assert page.data[0].awaiting_actor == "approver"
    assert dict(search.calls.last.request.url.params) == expected
    await _async_client().records.search(awaiting_actor="approver", action_digest=DIGEST)
    assert dict(search.calls.last.request.url.params) == expected
    _client().records.counts(awaiting_actor="approver", action_digest=DIGEST)
    assert dict(counts.calls.last.request.url.params) == expected
    await _async_client().records.counts(awaiting_actor="approver", action_digest=DIGEST)
    assert dict(counts.calls.last.request.url.params) == expected


@respx.mock
async def test_the_gate_policy_is_read_and_replaced() -> None:
    url = f"{BASE}/v1/admin/gate/policy"
    route = respx.route(url__startswith=url).mock(return_value=httpx.Response(200, json={"orgId": ID, "routes": [ROUTE]}))
    admin = _client().admin
    policy = admin.get_gate_policy()
    assert (route.calls.last.request.method, str(route.calls.last.request.url)) == ("GET", url)
    admin.set_gate_policy(routes=policy["routes"], org_id=ID)
    request = route.calls.last.request
    assert (request.method, str(request.url), json.loads(request.content)) == ("PUT", f"{url}?orgId={ID}", {"routes": [ROUTE]})
    async_admin = _async_client().admin
    assert (await async_admin.get_gate_policy(org_id=ID))["routes"] == [ROUTE]
    assert str(route.calls.last.request.url) == f"{url}?orgId={ID}"
    await async_admin.set_gate_policy(routes=[])
    assert (str(route.calls.last.request.url), _body(route)) == (url, {"routes": []})


@respx.mock
def test_a_recent_denial_says_how_long_it_holds() -> None:
    respx.post(f"{BASE}/v1/records").mock(return_value=httpx.Response(422, json={
        "type": "about:blank", "title": "Unprocessable", "status": 422, "detail": "denied recently",
        "reason": "permit_denied_recently", "cooldownSeconds": 540, "retryable": False,
    }))
    with pytest.raises(UnprocessableError) as caught:
        _client().records.create(type="permit-generic-v1", criteria=CRITERIA, requested_by={"subject": "a"})
    assert caught.value.cooldown_seconds == 540
    assert caught.value.retryable is False
