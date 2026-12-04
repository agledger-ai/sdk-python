"""Tests for AgledgerClient: resources, auth, context manager, typed kwargs."""

import json

import httpx
import pytest
import respx

import agledger
from agledger import (
    AgledgerClient,
    AgledgerError,
    APIError,
    AsyncAgledgerClient,
    AuthenticationError,
    ConfigurationError,
    RecordRow,
)

RECORD_JSON = {
    "id": "rec-123",
    "orgId": "ent-1",
    "agentId": None,
    "principalAgentId": "agt-principal",
    "type": "notarize-generic-v1",
    "contractVersion": "1",
    "platform": "test",
    "status": "CREATED",
    "criteria": {"item_spec": "widgets"},
    "submissionCount": 0,
    "maxSubmissions": None,
    "version": 1,
    "createdAt": "2026-04-27T00:00:00Z",
    "updatedAt": "2026-04-27T00:00:00Z",
}


@respx.mock
def test_records_create_typed_kwargs():
    respx.post("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.create(
        principal_agent_id="agt-principal",
        type="notarize-generic-v1",
        contract_version="1",
        platform="test",
        criteria={"item_spec": "widgets"},
        max_submissions=3,
    )
    assert isinstance(record, RecordRow)
    assert record.id == "rec-123"
    assert record.status == "CREATED"
    sent = json.loads(respx.calls[0].request.content)
    assert sent["principalAgentId"] == "agt-principal"
    assert sent["type"] == "notarize-generic-v1"
    assert sent["maxSubmissions"] == 3


@respx.mock
def test_records_get():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.get("rec-123")
    assert record.id == "rec-123"
    assert record.type == "notarize-generic-v1"


@respx.mock
def test_records_get_integrity():
    route = respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(
            200,
            json={
                **RECORD_JSON,
                "integrity": {
                    "verified": True,
                    "integrityLevel": "hash_chain_and_signatures",
                    "reason": None,
                    "entries": 3,
                    "projectionChecked": True,
                    "driftFields": [],
                    "contentBinding": {"verified": 0, "unbound": 3},
                    "schemaBinding": "verified",
                },
            },
        )
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.get("rec-123", integrity=True)
    assert "integrity=true" in str(route.calls.last.request.url)
    assert record.integrity is not None
    assert record.integrity.verified is True
    assert record.integrity.integrity_level == "hash_chain_and_signatures"


@respx.mock
def test_records_list_actionable():
    route = respx.get("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json={"data": [RECORD_JSON], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.list(actionable=True)
    assert "actionable=true" in str(route.calls.last.request.url)


@respx.mock
def test_auth_rotate_key_grace_period():
    route = respx.post("https://agledger.example.com/v1/auth/keys/rotate").mock(
        return_value=httpx.Response(200, json={"apiKey": "agl_adm_new", "keyId": "key-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.auth.rotate_key(grace_period_seconds=300)
    assert json.loads(route.calls.last.request.content) == {"gracePeriodSeconds": 300}


@respx.mock
def test_records_list_with_status_filter():
    respx.get("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json={"data": [RECORD_JSON], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.records.list(org_id="ent-1", status="CREATED")
    assert len(page.data) == 1
    assert page.has_more is False
    assert isinstance(page.data[0], RecordRow)


@respx.mock
def test_records_transition():
    activated = {**RECORD_JSON, "status": "ACTIVE"}
    respx.post("https://agledger.example.com/v1/records/rec-123/transition").mock(
        return_value=httpx.Response(200, json=activated)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.transition("rec-123", "activate")
    assert record.status == "ACTIVE"


@respx.mock
def test_records_request_revision():
    revised = {**RECORD_JSON, "status": "REVISION_REQUESTED"}
    respx.post("https://agledger.example.com/v1/records/rec-123/revision").mock(
        return_value=httpx.Response(200, json=revised)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.request_revision("rec-123", "please fix X")
    assert record.status == "REVISION_REQUESTED"


@respx.mock
def test_records_my_verdict_statistics():
    respx.get("https://agledger.example.com/v1/records/me/verdict-statistics").mock(
        return_value=httpx.Response(200, json={
            "agentId": "agt-1",
            "asPrincipal": {"data": [
                {"performerAgentId": "agt-2", "verdictAcceptCount": 5, "verdictRejectCount": 1,
                 "cancelAfterCompletionCount": 0, "firstEventAt": "2026-05-01T00:00:00Z",
                 "lastEventAt": "2026-05-26T00:00:00Z"},
            ], "total": 1},
            "asPerformer": {"data": [], "total": 0},
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    stats = client.records.my_verdict_statistics()
    assert stats.agent_id == "agt-1"
    assert stats.as_principal["total"] == 1
    assert stats.as_principal["data"][0]["verdictAcceptCount"] == 5


@respx.mock
def test_records_list_proposals():
    respx.get("https://agledger.example.com/v1/records/agent/proposals").mock(
        return_value=httpx.Response(200, json={"data": [RECORD_JSON], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.records.list_proposals()
    assert len(page.data) == 1
    assert isinstance(page.data[0], RecordRow)


@respx.mock
def test_records_bulk_create():
    bulk_resp = {
        "results": [{"index": 0, "status": "created", "data": RECORD_JSON}],
        "summary": {"total": 1, "succeeded": 1, "failed": 0},
    }
    respx.post("https://agledger.example.com/v1/records/bulk").mock(
        return_value=httpx.Response(207, json=bulk_resp)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.records.bulk_create([{"type": "notarize-generic-v1", "criteria": {}, "idempotencyKey": "k-1"}])
    assert result.summary.succeeded == 1
    assert result.summary.total == 1
    assert result.results[0].status == "created"
    assert result.results[0].data is not None
    sent = json.loads(respx.calls[0].request.content)
    assert sent["records"][0]["idempotencyKey"] == "k-1"


@respx.mock
def test_records_get_audit_export():
    # Regression: the entry MUST be populated with the real server shape
    # (humanReadableLabel, NOT description). An empty `entries: []` masked the
    # original crash: the model is only exercised when an entry is present.
    export_resp = {
        "exportMetadata": {
            "recordId": "rec-123",
            "orgId": "ent-1",
            "type": "notarize-generic-v1",
            "exportDate": "2026-04-27T00:00:00Z",
            "totalEntries": 1,
            "chainIntegrity": True,
            "exportFormatVersion": "2.0",
            "canonicalization": "RFC8949-CDE",
            "signingPublicKey": None,
        },
        "entries": [
            {
                "chainPosition": 1,
                "createdAt": "2026-04-27T00:00:00Z",
                "recordId": "rec-123",
                "actorId": "key-1",
                "actorRole": "agent",
                "actorOwnerId": "agt-1",
                "actorDisplayName": "Acme Agent",
                "actorOwnerType": "agent",
                "entryType": "RECORD_STATE_CHANGE",
                "humanReadableLabel": "Record state transitioned",
                "payload": {"state": "ACTIVE"},
                "integrity": {"payloadHash": "h", "previousHash": None, "coseSign1": "b64", "signingKeyId": "k", "valid": True},
            }
        ],
    }
    route = respx.get("https://agledger.example.com/v1/records/rec-123/audit-export").mock(
        return_value=httpx.Response(200, json=export_resp)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.records.get_audit_export("rec-123")
    assert result.export_metadata.record_id == "rec-123"
    assert result.export_metadata.canonicalization == "RFC8949-CDE"
    assert result.entries[0].human_readable_label == "Record state transitioned"
    assert result.entries[0].actor_display_name == "Acme Agent"
    assert "format=json" in str(route.calls[0].request.url)


@respx.mock
def test_completion_submit_typed_kwargs():
    completion_json = {
        "id": "rct-1", "recordId": "rec-123", "agentId": "agent-1",
        "evidence": {"delivered": True},
        "createdAt": "2026-04-27T00:00:00Z",
    }
    respx.post("https://agledger.example.com/v1/records/rec-123/completions").mock(
        return_value=httpx.Response(200, json=completion_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    completion = client.completions.submit("rec-123", evidence={"delivered": True})
    assert completion.id == "rct-1"


@respx.mock
def test_auth_header():
    route = respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="agl_agt_test123")
    client.records.get("rec-123")
    assert route.calls[0].request.headers["authorization"] == "Bearer agl_agt_test123"


@respx.mock
def test_user_agent_header():
    route = respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.get("rec-123")
    ua = route.calls[0].request.headers["user-agent"]
    assert ua == f"agledger-python/{agledger.__version__}"


@respx.mock
def test_idempotency_key_on_post():
    route = respx.post("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.create(type="notarize-generic-v1", criteria={})
    assert "idempotency-key" in route.calls[0].request.headers


@respx.mock
def test_no_idempotency_key_on_get():
    route = respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.get("rec-123")
    assert "idempotency-key" not in route.calls[0].request.headers


@respx.mock
def test_no_content_type_on_get():
    route = respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.get("rec-123")
    assert "content-type" not in route.calls[0].request.headers


@respx.mock
def test_context_manager():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    with AgledgerClient(base_url="https://agledger.example.com", api_key="test-key") as client:
        record = client.records.get("rec-123")
        assert record.id == "rec-123"


def test_env_var_fallback(monkeypatch):
    monkeypatch.setenv("AGLEDGER_API_KEY", "agl_agt_from_env")
    client = AgledgerClient(base_url="https://agledger.example.com")
    assert client._http._credential == "agl_agt_from_env"


def test_no_api_key_raises(monkeypatch):
    monkeypatch.delenv("AGLEDGER_API_KEY", raising=False)
    with pytest.raises(AuthenticationError, match="No credential provided"):
        AgledgerClient(base_url="https://agledger.example.com")


def test_populate_by_name():
    """Verify Pydantic models can be constructed with snake_case names."""
    r = RecordRow(
        id="rec-1",
        org_id="ent-1",
        principal_agent_id="agt-1",
        type="notarize-generic-v1",
        contract_version="1",
        platform="test",
        status="CREATED",
        criteria={},
        submission_count=0,
        max_submissions=None,
        version=1,
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    assert r.org_id == "ent-1"
    assert r.type == "notarize-generic-v1"
    assert r.submission_count == 0


def test_has_all_resources():
    """Verify the client wires every resource (sync + async)."""
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    resources = [
        "a2a", "admin", "agents", "audit", "auth", "capabilities", "compliance",
        "discovery", "disputes", "events", "federation", "federation_admin",
        "health", "completions", "records", "references", "drift",
        "schemas", "gate", "verification_keys", "webhooks",
    ]
    for r in resources:
        assert hasattr(client, r), f"Missing resource: {r}"


def test_admin_has_subresources():
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    assert hasattr(client.admin, "records")
    assert hasattr(client.admin, "vault")
    assert hasattr(client.admin.vault, "anchors")
    assert hasattr(client.admin.vault, "scan")
    assert hasattr(client.admin.vault, "signing_keys")


def test_audit_has_org_reads_checkpoints():
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    assert hasattr(client.audit, "org_reads_checkpoints")


# --- Admin provisioning tests ---

@respx.mock
def test_admin_create_org():
    response_json = {"id": "org-1", "name": "Acme Corp"}
    respx.post("https://agledger.example.com/v1/admin/orgs").mock(
        return_value=httpx.Response(200, json=response_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.create_org(name="Acme Corp", display_name="Acme")
    assert result["id"] == "org-1"
    sent = json.loads(respx.calls[0].request.content)
    assert sent["name"] == "Acme Corp"
    assert sent["displayName"] == "Acme"


@respx.mock
def test_admin_create_agent():
    """``name`` is gone from the route body. It was a second identifier beside
    ``displayName``, and the route is ``additionalProperties: false``, so a
    client still sending it gets a 400 rather than an ignored field."""
    response_json = {"id": "agt-1", "displayName": "My Agent", "orgId": "org-1"}
    respx.post("https://agledger.example.com/v1/admin/agents").mock(
        return_value=httpx.Response(200, json=response_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.create_agent(org_id="org-1", display_name="My Agent")
    assert result["id"] == "agt-1"
    sent = json.loads(respx.calls[0].request.content)
    assert sent == {"orgId": "org-1", "displayName": "My Agent"}
    assert "name" not in sent


@respx.mock
def test_admin_create_agent_binds_an_external_identity():
    respx.post("https://agledger.example.com/v1/admin/agents").mock(
        return_value=httpx.Response(200, json={"id": "agt-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.create_agent(
        org_id="org-1",
        display_name="K8s Runner",
        agent_card_url="https://agents.example.com/card.json",
        oidc_iss="https://token.actions.githubusercontent.com",
        oidc_sub="system:serviceaccount:prod:runner",
    )
    sent = json.loads(respx.calls[0].request.content)
    assert sent == {
        "orgId": "org-1",
        "displayName": "K8s Runner",
        "agentCardUrl": "https://agents.example.com/card.json",
        "oidcIss": "https://token.actions.githubusercontent.com",
        "oidcSub": "system:serviceaccount:prod:runner",
    }


@respx.mock
def test_admin_reactivate_agent():
    respx.post("https://agledger.example.com/v1/admin/agents/agt-1/reactivate").mock(
        return_value=httpx.Response(200, json={
            "id": "agt-1", "accountType": "agent",
            "wasDeactivated": True, "deactivatedAt": "2026-09-01T00:00:00Z",
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.reactivate_agent("agt-1", reason="incident resolved")
    assert result["wasDeactivated"] is True
    assert json.loads(respx.calls[0].request.content) == {"reason": "incident resolved"}


@respx.mock
def test_admin_reactivate_org_omits_an_unset_reason():
    respx.post("https://agledger.example.com/v1/admin/orgs/org-1/reactivate").mock(
        return_value=httpx.Response(200, json={
            "id": "org-1", "accountType": "org",
            "wasDeactivated": False, "deactivatedAt": None,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.reactivate_org("org-1")
    # Already active is a no-op, not an error: the operator wanted it on.
    assert result["wasDeactivated"] is False
    assert json.loads(respx.calls[0].request.content) == {}


@pytest.mark.asyncio
@respx.mock
async def test_async_admin_reactivate_agent():
    respx.post("https://agledger.example.com/v1/admin/agents/agt-1/reactivate").mock(
        return_value=httpx.Response(200, json={"id": "agt-1", "wasDeactivated": True})
    )
    async with AsyncAgledgerClient(base_url="https://agledger.example.com", api_key="test-key") as client:
        result = await client.admin.reactivate_agent("agt-1")
    assert result["wasDeactivated"] is True


@respx.mock
def test_admin_update_org_config():
    config = {"enforcement": {"agentApprovalRequired": True}}
    respx.patch("https://agledger.example.com/v1/admin/orgs/org-1/config").mock(
        return_value=httpx.Response(200, json=config)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.update_org_config("org-1", config)
    assert result["enforcement"]["agentApprovalRequired"] is True


@respx.mock
def test_admin_set_capabilities_uses_contract_types_field():
    respx.put("https://agledger.example.com/v1/admin/agents/agt-1/capabilities").mock(
        return_value=httpx.Response(200, json={"agentId": "agt-1", "capabilities": ["notarize-generic-v1"]})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.set_capabilities("agt-1", contract_types=["notarize-generic-v1"])
    sent = json.loads(respx.calls[0].request.content)
    assert "contractTypes" in sent
    assert sent["contractTypes"] == ["notarize-generic-v1"]


@respx.mock
def test_admin_records_list():
    respx.get("https://agledger.example.com/v1/admin/records").mock(
        return_value=httpx.Response(200, json={"data": [RECORD_JSON], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.records.list()
    assert result["data"][0]["id"] == "rec-123"


@respx.mock
def test_admin_records_import():
    respx.post("https://agledger.example.com/v1/admin/records/import").mock(
        return_value=httpx.Response(200, json={"imported": 1, "recordIds": ["rec-imp-1"], "source": "legacy"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.records.import_(
        org_id="ent-1", source="legacy",
        records=[{"principalAgentId": "agt-1", "type": "notarize-generic-v1", "platform": "x", "criteria": {}, "terminalStatus": "FULFILLED", "createdAt": "2026-01-01T00:00:00Z"}],
    )
    assert result["imported"] == 1
    assert result["recordIds"] == ["rec-imp-1"]


@respx.mock
def test_admin_vault_anchors_list():
    respx.get("https://agledger.example.com/v1/admin/vault/anchors").mock(
        return_value=httpx.Response(200, json={"data": []})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.vault.anchors.list(record_id="rec-1")
    assert "recordId=rec-1" in str(respx.calls[0].request.url)


@respx.mock
def test_admin_vault_scan_run():
    respx.post("https://agledger.example.com/v1/admin/vault/scan").mock(
        return_value=httpx.Response(200, json={"jobId": "job-1", "status": "pending", "startedAt": "2026-04-27T00:00:00Z"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.vault.scan.run(record_ids=["rec-1", "rec-2"])
    assert result["jobId"] == "job-1"


@respx.mock
def test_admin_vault_signing_keys_rotate():
    respx.post("https://agledger.example.com/v1/admin/vault/signing-keys/rotate").mock(
        return_value=httpx.Response(200, json={"id": "key-2", "status": "active", "createdAt": "2026-04-27T00:00:00Z"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.vault.signing_keys.rotate()
    assert result["id"] == "key-2"


@respx.mock
def test_audit_org_reads_checkpoint_get():
    respx.get("https://agledger.example.com/v1/audit/org-reads/checkpoints/cp-1").mock(
        return_value=httpx.Response(200, json={
            "id": "cp-1", "orgId": "ent-1", "treeSize": 100,
            "rootHash": "abc", "checkpointAt": "2026-04-27T00:00:00Z", "logId": "log-1",
            "coseSign1Base64": "b64", "signingKeyId": None,
            "witnessSignature": None, "witnessKeyId": None, "witnessCosignedAt": None,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    cp = client.audit.org_reads_checkpoints.get("cp-1")
    assert cp.id == "cp-1"
    assert cp.tree_size == 100


@respx.mock
def test_audit_org_reads_checkpoints_list_carries_the_sweep_posture():
    """An empty checkpoint listing is not evidence that nothing was logged.

    The sweep is time-driven, so ``checkpointing`` is what a caller reads before
    reporting missing checkpoints. It is its own shape, distinct from
    ``get_ops_summary()``'s platform-wide ``vault.anchoring`` block.
    """
    respx.get("https://agledger.example.com/v1/audit/org-reads/checkpoints").mock(
        return_value=httpx.Response(200, json={
            "checkpointing": {
                "cron": "0 */6 * * *",
                "intervalMinutes": 360,
                "nextRunAt": "2026-04-27T06:00:00Z",
                "lastCheckpointAt": None,
                "source": "worker",
            },
            "data": [],
            "total": 0,
            "nextCursor": None,
            "hasMore": False,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.audit.org_reads_checkpoints.list(limit=10)

    assert page.checkpointing.cron == "0 */6 * * *"
    assert page.checkpointing.interval_minutes == 360
    assert page.checkpointing.last_checkpoint_at is None
    assert page.checkpointing.source == "worker"
    assert not hasattr(page.checkpointing, "anchoring_enabled")
    assert page.data == []
    assert page.has_more is False
    assert page.next_cursor is None
    assert page.total == 0


def test_org_reads_checkpointing_takes_a_source_the_sdk_does_not_name():
    """The union is forward-compatible: a newer Server value parses, not raises."""
    from agledger import OrgReadsCheckpointing

    posture = OrgReadsCheckpointing.model_validate({
        "cron": "0 */6 * * *", "intervalMinutes": None, "nextRunAt": None,
        "lastCheckpointAt": None, "source": "some-future-source",
    })
    assert posture.source == "some-future-source"


@respx.mock
def test_audit_org_reads_list_reads():
    respx.get("https://agledger.example.com/v1/audit/org-reads").mock(
        return_value=httpx.Response(200, json={
            "data": [{
                "id": "read-1", "orgId": "org-1", "leafIndex": 0,
                "leafHash": "a" * 64, "recordId": "rec-1", "callerKeyId": "agl_adm_x",
                "filterApplied": "recordId=rec-1", "readContext": "interactive",
                "exportBatchId": None, "readAt": "2026-04-27T00:00:00Z",
            }],
            "total": 1,
            "nextCursor": None,
            "hasMore": False,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.audit.org_reads_checkpoints.list_reads(limit=50, offset=0)

    leaf = page.data[0]
    assert leaf.leaf_index == 0
    assert leaf.leaf_hash == "a" * 64
    assert leaf.caller_key_id == "agl_adm_x"
    assert leaf.read_context == "interactive"
    assert leaf.export_batch_id is None
    assert page.total == 1

    sent = respx.calls[0].request.url.params
    assert sent["limit"] == "50"
    assert sent["offset"] == "0"


@respx.mock
def test_events_list_sends_until():
    respx.get("https://agledger.example.com/v1/events").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.events.list(since="2026-04-01T00:00:00Z", until="2026-04-02T00:00:00Z")

    sent = respx.calls[0].request.url.params
    assert sent["since"] == "2026-04-01T00:00:00Z"
    assert sent["until"] == "2026-04-02T00:00:00Z"


@respx.mock
def test_events_list_all_sends_until():
    respx.get("https://agledger.example.com/v1/events").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    list(client.events.list_all(since="2026-04-01T00:00:00Z", until="2026-04-02T00:00:00Z"))

    assert respx.calls[0].request.url.params["until"] == "2026-04-02T00:00:00Z"


@respx.mock
def test_events_list_sends_record_id_and_event_type_and_no_offset():
    respx.get("https://agledger.example.com/v1/events").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.events.list(
        since="2026-04-01T00:00:00Z",
        record_id="rec-1",
        event_type="record.created",
    )

    sent = respx.calls[0].request.url.params
    assert sent["recordId"] == "rec-1"
    assert sent["eventType"] == "record.created"
    assert "offset" not in sent


@respx.mock
def test_events_list_does_not_send_a_default_order():
    """The spec default is `asc`; sending `desc` unasked silently reversed it."""
    respx.get("https://agledger.example.com/v1/events").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.events.list(since="2026-04-01T00:00:00Z")

    assert "order" not in respx.calls[0].request.url.params


@respx.mock
def test_events_list_all_sends_record_id_and_event_type():
    respx.get("https://agledger.example.com/v1/events").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    list(
        client.events.list_all(
            since="2026-04-01T00:00:00Z", record_id="rec-1", event_type="record.created"
        )
    )

    sent = respx.calls[0].request.url.params
    assert sent["recordId"] == "rec-1"
    assert sent["eventType"] == "record.created"
    assert "order" not in sent


@respx.mock
def test_audit_org_reads_checkpoint_proof_sends_leaf_as_an_integer():
    """`leaf` is an integer index in the spec, matching `OrgAdminRead.leaf_index`."""
    respx.get("https://agledger.example.com/v1/audit/org-reads/checkpoints/cp-1/proof").mock(
        return_value=httpx.Response(200, json={
            "leafIndex": 3, "leafHash": "a" * 64, "treeSize": 10,
            "rootHash": "b" * 64, "path": ["c" * 64],
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    proof = client.audit.org_reads_checkpoints.proof("cp-1", 3)

    assert proof.leaf_index == 3
    assert respx.calls[0].request.url.params["leaf"] == "3"


@respx.mock
def test_audit_org_reads_checkpoint_cosign():
    respx.post("https://agledger.example.com/v1/audit/org-reads/checkpoints/cp-1/cosign").mock(
        return_value=httpx.Response(200, json={
            "id": "cp-1", "orgId": "ent-1", "treeSize": 100,
            "rootHash": "abc", "checkpointAt": "2026-04-27T00:00:00Z", "logId": "log-1",
            "coseSign1Base64": "b64", "signingKeyId": None,
            "witnessSignature": None, "witnessKeyId": None, "witnessCosignedAt": None,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.audit.org_reads_checkpoints.cosign(
        "cp-1", witness_key_id="witness-1", witness_signature="sig-bytes",
    )
    sent = json.loads(respx.calls[0].request.content)
    assert sent["witnessKeyId"] == "witness-1"
    assert sent["witnessSignature"] == "sig-bytes"


@respx.mock
def test_disputes_list():
    respx.get("https://agledger.example.com/v1/disputes").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.disputes.list(status="PENDING_RESOLUTION")
    assert page.data == []
    assert "status=PENDING_RESOLUTION" in str(respx.calls[0].request.url)


@respx.mock
def test_webhooks_list_url_filter():
    respx.get("https://agledger.example.com/v1/webhooks").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.webhooks.list(url="https://example.com/hook")
    assert page.data == []
    request_url = str(respx.calls[0].request.url)
    assert "url=https" in request_url


# --- Async tests ---

@respx.mock
@pytest.mark.asyncio
async def test_async_records_get():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    async with AsyncAgledgerClient(base_url="https://agledger.example.com", api_key="test-key") as client:
        record = await client.records.get("rec-123")
        assert record.id == "rec-123"
        assert isinstance(record, RecordRow)


@respx.mock
@pytest.mark.asyncio
async def test_async_context_manager():
    respx.get("https://agledger.example.com/v1/records/rec-123").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    async with AsyncAgledgerClient(base_url="https://agledger.example.com", api_key="test-key") as client:
        record = await client.records.get("rec-123")
        assert record.id == "rec-123"


# --- Admin API key tests ---

@respx.mock
def test_admin_list_api_keys_sends_camel_case_filters():
    """Every filter but ``role`` is multi-word, and the querystring is
    ``additionalProperties: false``, so a snake_case kwarg reaching the wire
    unconverted is a 400 and not a filter the server quietly ignores. This
    method took ``**params`` until 1.9.0, which made single-owner mode
    unreachable from Python.
    """
    route = respx.get("https://agledger.example.com/v1/admin/api-keys").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False, "total": 0})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.list_api_keys(
        owner_id="own-1",
        org_id="org-1",
        owner_type="agent",
        role="agent",
        is_active=True,
        created_before="2026-08-01T00:00:00Z",
        limit=2,
        cursor="b2Zmc2V0OjE=",
    )

    params = route.calls.last.request.url.params
    assert dict(params) == {
        "ownerId": "own-1",
        "orgId": "org-1",
        "ownerType": "agent",
        "role": "agent",
        "isActive": "true",
        "createdBefore": "2026-08-01T00:00:00Z",
        "limit": "2",
        "cursor": "b2Zmc2V0OjE=",
    }


@respx.mock
def test_admin_list_api_keys_sends_the_expiry_filters():
    """The rotation queue (``expiresBefore``) and the never-expires inventory
    are separate questions: a key with no expiry is NOT matched by
    ``expires_before``, so an install adopting a lifetime cap has to ask for
    both."""
    route = respx.get("https://agledger.example.com/v1/admin/api-keys").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False, "total": 0})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.list_api_keys(expires_before="2026-10-01T00:00:00Z", never_expires=False)
    assert dict(route.calls.last.request.url.params) == {
        "expiresBefore": "2026-10-01T00:00:00Z",
        "neverExpires": "false",
    }


@respx.mock
def test_admin_list_all_api_keys_resends_the_expiry_filters():
    route = respx.get("https://agledger.example.com/v1/admin/api-keys").mock(
        side_effect=[
            httpx.Response(200, json={
                "data": [{"id": "key-1"}], "hasMore": True, "nextCursor": "cur-1",
            }),
            httpx.Response(200, json={"data": [{"id": "key-2"}], "hasMore": False}),
        ]
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    keys = list(client.admin.list_all_api_keys(never_expires=True))
    assert [k["id"] for k in keys] == ["key-1", "key-2"]
    assert dict(route.calls[1].request.url.params) == {
        "neverExpires": "true",
        "cursor": "cur-1",
    }


@respx.mock
def test_admin_list_api_keys_omits_unset_filters():
    route = respx.get("https://agledger.example.com/v1/admin/api-keys").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False, "total": 0})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.list_api_keys(owner_id="own-1")
    assert dict(route.calls.last.request.url.params) == {"ownerId": "own-1"}


@pytest.mark.asyncio
@respx.mock
async def test_async_admin_list_api_keys_sends_camel_case_filters():
    route = respx.get("https://agledger.example.com/v1/admin/api-keys").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False, "total": 0})
    )
    async with AsyncAgledgerClient(base_url="https://agledger.example.com", api_key="test-key") as client:
        await client.admin.list_api_keys(owner_id="own-1", is_active=False)
    assert dict(route.calls.last.request.url.params) == {"ownerId": "own-1", "isActive": "false"}


@respx.mock
def test_admin_toggle_api_key():
    response_json = {"id": "key-1", "isActive": True}
    respx.patch("https://agledger.example.com/v1/admin/api-keys/key-1").mock(
        return_value=httpx.Response(200, json=response_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.toggle_api_key("key-1", is_active=True)
    assert result["isActive"] is True
    sent = json.loads(respx.calls[0].request.content)
    assert sent["isActive"] is True


@respx.mock
def test_admin_get_webhook_health():
    respx.get("https://agledger.example.com/v1/admin/webhooks/health").mock(
        return_value=httpx.Response(200, json={"data": [{"id": "wh-1", "circuitState": "closed"}], "total": 1})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.get_webhook_health()
    assert result["data"][0]["circuitState"] == "closed"


@respx.mock
def test_admin_update_circuit_breaker():
    respx.patch("https://agledger.example.com/v1/admin/webhooks/wh-1/circuit-breaker").mock(
        return_value=httpx.Response(200, json={"id": "wh-1", "circuitState": "open", "consecutiveFailures": 5})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.admin.update_circuit_breaker("wh-1", state="open")
    assert result["circuitState"] == "open"
    sent = json.loads(respx.calls[0].request.content)
    assert sent["state"] == "open"


# --- Webhook get / pause ---

@respx.mock
def test_webhooks_get():
    webhook_json = {
        "id": "wh-1", "url": "https://example.com/hook",
        "eventTypes": ["record.created"],
        "isActive": True, "createdAt": "2026-01-01T00:00:00Z",
    }
    respx.get("https://agledger.example.com/v1/webhooks/wh-1").mock(
        return_value=httpx.Response(200, json=webhook_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    webhook = client.webhooks.get("wh-1")
    assert webhook.id == "wh-1"
    assert webhook.url == "https://example.com/hook"


@respx.mock
def test_webhooks_pause():
    webhook_json = {
        "id": "wh-1", "url": "https://example.com/hook",
        "eventTypes": ["record.created"],
        "isActive": False, "isPaused": True, "createdAt": "2026-01-01T00:00:00Z",
    }
    respx.post("https://agledger.example.com/v1/webhooks/wh-1/pause").mock(
        return_value=httpx.Response(200, json=webhook_json)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    webhook = client.webhooks.pause("wh-1")
    assert webhook.id == "wh-1"
    assert webhook.is_paused is True


# --- Dispute resolution, record rework cap, agent listing ---

_DISPUTE_JSON = {
    "id": "55555555-5555-4555-8555-555555555555",
    "recordId": "rec-123",
    "initiatedByRole": "principal",
    "initiatedById": "agt-principal",
    "grounds": "quality_issue",
    "context": None,
    "status": "RESOLVED",
    "outcome": "OVERTURNED",
    "resolutionRationale": "The completion met the band on re-read.",
    "evidenceWindowClosesAt": None,
    "createdAt": "2026-09-01T00:00:00Z",
    "resolvedAt": "2026-09-02T00:00:00Z",
}


@respx.mock
def test_disputes_resolve_takes_the_dispute_id_in_the_path():
    """The path param is the DISPUTE id, not the record id. Passing a record id
    here reaches a different dispute or a 404, and nothing about the call site
    would look wrong."""
    route = respx.post(
        "https://agledger.example.com/v1/disputes/55555555-5555-4555-8555-555555555555/resolve"
    ).mock(return_value=httpx.Response(200, json=_DISPUTE_JSON))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    dispute = client.disputes.resolve(
        "55555555-5555-4555-8555-555555555555",
        outcome="OVERTURNED",
        rationale="The completion met the band on re-read.",
    )
    assert route.called
    assert json.loads(respx.calls[0].request.content) == {
        "outcome": "OVERTURNED",
        "rationale": "The completion met the band on re-read.",
    }
    assert dispute.status == "RESOLVED"
    assert dispute.outcome == "OVERTURNED"
    assert dispute.resolution_rationale == "The completion met the band on re-read."


@respx.mock
def test_disputes_resolve_omits_an_unset_rationale():
    """The body is additionalProperties: false and rationale has a minLength, so
    a null sent for "not provided" is a 400 rather than an ignored field."""
    respx.post(
        "https://agledger.example.com/v1/disputes/55555555-5555-4555-8555-555555555555/resolve"
    ).mock(return_value=httpx.Response(200, json={**_DISPUTE_JSON, "outcome": "UPHELD"}))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.disputes.resolve("55555555-5555-4555-8555-555555555555", outcome="UPHELD")
    assert json.loads(respx.calls[0].request.content) == {"outcome": "UPHELD"}


@respx.mock
@pytest.mark.asyncio
async def test_async_disputes_resolve():
    respx.post(
        "https://agledger.example.com/v1/disputes/55555555-5555-4555-8555-555555555555/resolve"
    ).mock(return_value=httpx.Response(200, json=_DISPUTE_JSON))
    async with AsyncAgledgerClient(
        base_url="https://agledger.example.com", api_key="test-key"
    ) as client:
        dispute = await client.disputes.resolve(
            "55555555-5555-4555-8555-555555555555", outcome="OVERTURNED"
        )
    assert dispute.outcome == "OVERTURNED"
    assert json.loads(respx.calls[0].request.content) == {"outcome": "OVERTURNED"}


@respx.mock
def test_records_create_sends_max_revisions():
    """maxRevisions is immutable once created, so a keyword that silently did not
    reach the wire would leave the Record on the org default forever."""
    respx.post("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json={**RECORD_JSON, "maxRevisions": 5})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    record = client.records.create(
        type="notarize-generic-v1",
        criteria={"item_spec": "widgets"},
        max_revisions=5,
    )
    assert json.loads(respx.calls[0].request.content)["maxRevisions"] == 5
    assert record.max_revisions == 5


@respx.mock
def test_records_create_omits_max_revisions_when_unset():
    """Omitting the key is how a Record inherits the org default; sending null
    would be a 400 against a typed integer."""
    respx.post("https://agledger.example.com/v1/records").mock(
        return_value=httpx.Response(200, json=RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.create(type="notarize-generic-v1", criteria={"item_spec": "widgets"})
    assert "maxRevisions" not in json.loads(respx.calls[0].request.content)


@respx.mock
def test_agents_list_include_deactivated():
    """The flag is bound into nextCursor, so it belongs on the first call of a
    walk. A row that carries deactivatedAt reads it back."""
    respx.get("https://agledger.example.com/v1/agents").mock(
        return_value=httpx.Response(200, json={
            "data": [{
                "id": "agt-1",
                "orgId": "ent-1",
                "displayName": "retired-bot",
                "createdAt": "2026-01-01T00:00:00Z",
                "deactivatedAt": "2026-08-01T00:00:00Z",
            }],
            "hasMore": False,
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    page = client.agents.list(include_deactivated=True)
    assert "includeDeactivated=true" in str(respx.calls[0].request.url)
    assert page.data[0].deactivated_at == "2026-08-01T00:00:00Z"


@respx.mock
def test_agents_list_omits_include_deactivated_by_default():
    respx.get("https://agledger.example.com/v1/agents").mock(
        return_value=httpx.Response(200, json={"data": [], "hasMore": False})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.agents.list()
    assert "includeDeactivated" not in str(respx.calls[0].request.url)


@respx.mock
def test_compliance_create_assessment_maps_snake_to_camel():
    # create_assessment must accept idiomatic snake_case kwargs and emit
    # the camelCase wire shape (the route has additionalProperties:false).
    assessment_json = {
        "id": "aia-1",
        "recordId": "rec-123",
        "riskLevel": "high",
        "domain": "employment",
        "humanOversight": {"overseer": "alice"},
        "testingResults": {"passed": True},
        "createdAt": "2026-06-02T00:00:00Z",
    }
    respx.post(
        "https://agledger.example.com/v1/records/rec-123/ai-impact-assessment"
    ).mock(return_value=httpx.Response(201, json=assessment_json))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.compliance.create_assessment(
        "rec-123",
        risk_level="high",
        domain="employment",
        human_oversight={"overseer": "alice"},
        testing_results={"passed": True},
    )
    assert result.id == "aia-1"
    assert result.risk_level == "high"
    sent = json.loads(respx.calls[0].request.content)
    assert sent == {
        "riskLevel": "high",
        "domain": "employment",
        "humanOversight": {"overseer": "alice"},
        "testingResults": {"passed": True},
    }


@respx.mock
def test_compliance_create_assessment_omits_optional_fields():
    assessment_json = {
        "id": "aia-2",
        "recordId": "rec-123",
        "riskLevel": "minimal",
        "domain": "education",
        "createdAt": "2026-06-02T00:00:00Z",
    }
    respx.post(
        "https://agledger.example.com/v1/records/rec-123/ai-impact-assessment"
    ).mock(return_value=httpx.Response(201, json=assessment_json))
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.compliance.create_assessment("rec-123", risk_level="minimal", domain="education")
    sent = json.loads(respx.calls[0].request.content)
    assert sent == {"riskLevel": "minimal", "domain": "education"}


@respx.mock
def test_records_batch_get():
    batch_response = {"data": [RECORD_JSON, {**RECORD_JSON, "id": "rec-456"}]}
    respx.post("https://agledger.example.com/v1/records/batch").mock(
        return_value=httpx.Response(200, json=batch_response)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    result = client.records.batch_get(["rec-123", "rec-456"])
    assert len(result["data"]) == 2
    sent = json.loads(respx.calls[0].request.content)
    assert sent["ids"] == ["rec-123", "rec-456"]


def test_records_batch_get_validates_ids():
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    with pytest.raises(ValueError, match="1-100"):
        client.records.batch_get([])


# RateLimitInfo getter parity with TS SDK (audit gap fixed 2026-05-28).

_RECORD_JSON = {
    "id": "rec-1", "orgId": "org-1", "performerAgentId": None,
    "principalAgentId": "agt-1", "type": "notarize-generic-v1",
    "contractVersion": "1", "platform": "test", "status": "CREATED",
    "criteria": {}, "submissionCount": 0, "maxSubmissions": None,
    "version": 1, "createdAt": "2026-04-27T00:00:00Z",
    "updatedAt": "2026-04-27T00:00:00Z",
}


@respx.mock
def test_rate_limit_info_populated_from_headers():
    from agledger import RateLimitInfo

    respx.get("https://agledger.example.com/v1/records/rec-1").mock(
        return_value=httpx.Response(
            200,
            json=_RECORD_JSON,
            headers={
                "x-ratelimit-limit": "1000",
                "x-ratelimit-remaining": "987",
                "x-ratelimit-reset": "42",
            },
        )
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.get("rec-1")
    info = client.rate_limit_info
    assert info is not None
    assert isinstance(info, RateLimitInfo)
    assert info.limit == 1000
    assert info.remaining == 987
    assert info.reset == 42


@respx.mock
def test_rate_limit_info_none_when_headers_absent():
    respx.get("https://agledger.example.com/v1/records/rec-1").mock(
        return_value=httpx.Response(200, json=_RECORD_JSON)
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.records.get("rec-1")
    assert client.rate_limit_info is None


# ---------------------------------------------------------------------------
# base_url is required (parity with the TypeScript SDK)
# ---------------------------------------------------------------------------
class TestBaseUrlRequired:
    """A placeholder host resolved nowhere, so a client built without a base URL
    constructed fine and then failed every call against a host the caller never
    named. The TypeScript SDK removed that default at 1.7.0; these hold the
    Python side to the same contract."""

    def test_omitting_base_url_raises_at_construction(self) -> None:
        with pytest.raises(ConfigurationError, match="base_url is required"):
            AgledgerClient(api_key="test-key")

    def test_async_omitting_base_url_raises_at_construction(self) -> None:
        with pytest.raises(ConfigurationError, match="base_url is required"):
            AsyncAgledgerClient(api_key="test-key")

    def test_empty_base_url_is_not_accepted(self) -> None:
        with pytest.raises(ConfigurationError):
            AgledgerClient(api_key="test-key", base_url="")

    def test_the_error_never_names_a_placeholder_host(self) -> None:
        try:
            AgledgerClient(api_key="test-key")
        except ConfigurationError as err:
            assert "agledger.example.com" not in str(err)
        else:  # pragma: no cover - the call above must raise
            raise AssertionError("expected ConfigurationError")

    def test_configuration_error_is_not_an_api_error(self) -> None:
        # Nothing was sent, so this is not a rejected request. Callers that
        # catch APIError to handle server-side failures must not swallow it.
        assert not issubclass(ConfigurationError, APIError)
        assert issubclass(ConfigurationError, AgledgerError)

    def test_configuration_error_is_exported_from_the_package_root(self) -> None:
        import agledger

        assert agledger.ConfigurationError is ConfigurationError
        assert "ConfigurationError" in agledger.__all__


# --- Agent identity + trusted issuers ---

@respx.mock
def test_agents_update_maps_the_oidc_fields():
    route = respx.patch("https://agledger.example.com/v1/agents/agt-1").mock(
        return_value=httpx.Response(200, json={"id": "agt-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.agents.update(
        "agt-1",
        agent_class="ephemeral",
        agent_card_url="https://agents.example.com/card.json",
        oidc_iss="https://token.actions.githubusercontent.com",
        oidc_sub="system:serviceaccount:prod:runner",
    )
    assert json.loads(route.calls.last.request.content) == {
        "agentClass": "ephemeral",
        "agentCardUrl": "https://agents.example.com/card.json",
        "oidcIss": "https://token.actions.githubusercontent.com",
        "oidcSub": "system:serviceaccount:prod:runner",
    }


@respx.mock
def test_agents_update_sends_an_explicit_none_as_json_null():
    """Null clears these fields, so an explicitly passed None has to reach the
    wire. Omitting the keyword omits the key and leaves the stored value alone:
    the two are different requests."""
    route = respx.patch("https://agledger.example.com/v1/agents/agt-1").mock(
        return_value=httpx.Response(200, json={"id": "agt-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.agents.update("agt-1", oidc_iss=None, oidc_sub=None)
    sent = json.loads(route.calls.last.request.content)
    assert sent == {"oidcIss": None, "oidcSub": None}

    client.agents.update("agt-1", description="just this")
    assert json.loads(route.calls.last.request.content) == {"description": "just this"}


@respx.mock
def test_agents_get_reads_back_the_bound_identity():
    respx.get("https://agledger.example.com/v1/agents/agt-1").mock(
        return_value=httpx.Response(200, json={
            "id": "agt-1", "orgId": "org-1", "displayName": "K8s Runner",
            "agentClass": "ephemeral", "agentCardUrl": None,
            "ownerRef": None, "orgUnit": None, "description": None,
            "oidcIss": "https://token.actions.githubusercontent.com",
            "oidcSub": "system:serviceaccount:prod:runner",
            "references": [], "createdAt": "2026-09-01T00:00:00Z",
        })
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    agent = client.agents.get("agt-1")
    assert agent.oidc_iss == "https://token.actions.githubusercontent.com"
    assert agent.oidc_sub == "system:serviceaccount:prod:runner"


@respx.mock
def test_admin_create_trusted_issuer_sends_the_auto_provision_fields():
    route = respx.post("https://agledger.example.com/v1/admin/trusted-issuers").mock(
        return_value=httpx.Response(201, json={"id": "ti-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.trusted_issuers.create(
        issuer_url="https://token.actions.githubusercontent.com",
        expected_audience="agledger",
        org_id="org-1",
        auto_provision_agents=True,
        auto_provision_scope_profile="agent-performer-only",
        auto_provision_max_agents=50,
    )
    assert json.loads(route.calls.last.request.content) == {
        "issuerUrl": "https://token.actions.githubusercontent.com",
        "expectedAudience": "agledger",
        "orgId": "org-1",
        "autoProvisionAgents": True,
        "autoProvisionScopeProfile": "agent-performer-only",
        "autoProvisionMaxAgents": 50,
    }


@respx.mock
def test_admin_update_trusted_issuer_maps_the_auto_provision_fields():
    route = respx.patch("https://agledger.example.com/v1/admin/trusted-issuers/ti-1").mock(
        return_value=httpx.Response(200, json={"id": "ti-1"})
    )
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")
    client.admin.trusted_issuers.update("ti-1", auto_provision_agents=False)
    assert json.loads(route.calls.last.request.content) == {"autoProvisionAgents": False}


@respx.mock
def test_org_reads_checkpointing_reports_uncovered_leaves() -> None:
    """The sweep block says how many read-log leaves no checkpoint covers yet
    and when the first of them was written; both read None from a Server that
    predates them."""
    url = "https://agledger.example.com/v1/audit/org-reads/checkpoints"
    block = {
        "cron": "0 */6 * * *",
        "intervalMinutes": 360,
        "nextRunAt": "2026-12-04T18:00:00Z",
        "lastCheckpointAt": "2026-12-04T12:00:00Z",
        "source": "worker",
    }
    envelope = {"data": [], "total": 0, "nextCursor": None, "hasMore": False}
    client = AgledgerClient(base_url="https://agledger.example.com", api_key="test-key")

    respx.get(url).mock(return_value=httpx.Response(200, json={
        **envelope,
        "checkpointing": {**block, "uncoveredLeaves": 12, "oldestUncoveredAt": "2026-12-04T12:00:03Z"},
    }))
    sweep = client.audit.org_reads_checkpoints.list().checkpointing
    assert sweep is not None
    assert sweep.uncovered_leaves == 12
    assert sweep.oldest_uncovered_at == "2026-12-04T12:00:03Z"

    respx.get(url).mock(return_value=httpx.Response(200, json={**envelope, "checkpointing": block}))
    older = client.audit.org_reads_checkpoints.list().checkpointing
    assert older is not None
    assert older.uncovered_leaves is None
    assert older.oldest_uncovered_at is None
