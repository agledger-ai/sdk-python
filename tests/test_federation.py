"""Federation resource tests (v0.24.0 surface)."""

import json

import httpx
import respx

from agledger import AgledgerClient

BASE = "https://agledger.example.com"
SCHEMA_REF = {
    "publisher": "local", "type": "terminal-outcome-v1", "version": "1",
    "manifestDigest": "sha256:" + "0" * 64,
}

PEER_STATE = {
    "heldLegs": 0, "pausedAt": None, "pausedBy": None, "pauseReason": None,
    "lastInboundAt": None, "lastInboundKind": None,
}


class TestFederationResource:
    @respx.mock
    def test_peer_handshake_sends_exactly_the_four_body_fields(self):
        """The route is additionalProperties: false, so an extra key is a 400 and
        a missing one is a 400. The body is the whole contract here. The org the
        peering binds to comes from the token, so ``boundOrgId`` is not sent."""
        route = respx.post(f"{BASE}/federation/v1/peer").mock(
            return_value=httpx.Response(
                201,
                json={
                    "peered": True,
                    "peerId": "11111111-1111-4111-8111-111111111111",
                    "peerHubId": "hub-x",
                    "status": "active",
                    "serverSigningPublicKey": "ed25519-pk",
                },
            )
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            result = client.federation.peer_handshake(
                peer_hub_id="33333333-3333-4333-8333-333333333333",
                peer_url="https://peer.example.com",
                signing_public_key="ed25519-pk",
                peering_token="tok-abcdefghijklmno",
            )
        assert json.loads(route.calls[0].request.content) == {
            "peerHubId": "33333333-3333-4333-8333-333333333333",
            "peerUrl": "https://peer.example.com",
            "signingPublicKey": "ed25519-pk",
            "peeringToken": "tok-abcdefghijklmno",
        }
        assert result.peered is True
        # peer_hub_id is the identifier the admin peer paths take; peer_id is
        # the receiver-local row id and resolves nowhere.
        assert result.peer_hub_id == "hub-x"
        assert result.peer_id == "11111111-1111-4111-8111-111111111111"
        assert result.status == "active"
        assert result.server_signing_public_key == "ed25519-pk"
        assert result.server_hub_id is None
        assert result.next_steps is None

    @respx.mock
    def test_submit_state_transition(self):
        route = respx.post(f"{BASE}/federation/v1/state-transitions").mock(
            return_value=httpx.Response(200, json={"accepted": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation.submit_state_transition(
                record_id="rec-1",
                state="FULFILLED",
                type="terminal-outcome-v1",
                idempotency_key="idem-1",
                principal_agent_id="agt-prin",
                performer_agent_id="agt-perf",
                operating_mode="cleartext",
                co_sign_required=True,
                platform_ref="PO-1",
                risk_classification="minimal",
                schema_ref={
                    "publisher": "local", "type": "terminal-outcome-v1", "version": "1",
                    "manifestDigest": "sha256:" + "0" * 64,
                },
                parent_record_id="rec-parent",
                root_record_id="rec-root",
                chain_depth=2,
            )
        assert route.called
        import json
        sent = json.loads(route.calls[0].request.content)
        # Only the API-accepted fields ride the wire (additionalProperties: false).
        assert sent == {
            "recordId": "rec-1", "state": "FULFILLED", "type": "terminal-outcome-v1",
            "idempotencyKey": "idem-1", "principalAgentId": "agt-prin",
            "performerAgentId": "agt-perf", "operatingMode": "cleartext",
            "coSignRequired": True, "platformRef": "PO-1", "riskClassification": "minimal",
            "schemaRef": {
                "publisher": "local", "type": "terminal-outcome-v1", "version": "1",
                "manifestDigest": "sha256:" + "0" * 64,
            },
            "parentRecordId": "rec-parent", "rootRecordId": "rec-root",
            "chainDepth": 2,
        }

    @respx.mock
    def test_relay_signal(self):
        route = respx.post(f"{BASE}/federation/v1/signals").mock(
            return_value=httpx.Response(200, json={"relayed": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation.relay_signal(
                record_id="rec-1",
                recommendation="HOLD",
                outcome_hash="sha256-o",
                valid_until="2026-05-22T00:00:00Z",
                idempotency_key="idem-2",
                outcome="reject",
                schema_ref=SCHEMA_REF,
                reason_code="PRINCIPAL_REJECT",
                failing_rule_ids=["amount.max", "deadline"],
            )
        assert route.called
        import json
        sent = json.loads(route.calls[0].request.content)
        assert sent == {
            "recordId": "rec-1", "recommendation": "HOLD", "outcomeHash": "sha256-o",
            "validUntil": "2026-05-22T00:00:00Z", "idempotencyKey": "idem-2",
            "outcome": "reject", "reasonCode": "PRINCIPAL_REJECT",
            "failingRuleIds": ["amount.max", "deadline"], "schemaRef": SCHEMA_REF,
        }

    @respx.mock
    def test_relay_signal_sends_the_required_nullable_fields_as_null(self):
        """API 2.0 requires ``outcome``, ``reasonCode`` and ``failingRuleIds``
        and lets each be null, so a RELEASE with none of them sends all three as
        null instead of leaving them off, and the body carries no ``reason``."""
        route = respx.post(f"{BASE}/federation/v1/signals").mock(
            return_value=httpx.Response(200, json={"relayed": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation.relay_signal(
                record_id="rec-1", recommendation="RELEASE", outcome=None,
                outcome_hash="h" * 64, valid_until="2026-05-22T00:00:00Z",
                idempotency_key="idem-3", schema_ref=SCHEMA_REF,
                reason_code=None, failing_rule_ids=None,
            )
        import json
        sent = json.loads(route.calls[0].request.content)
        assert (sent["outcome"], sent["reasonCode"], sent["failingRuleIds"]) == (None, None, None)
        assert "reason" not in sent

    @respx.mock
    def test_submit_co_sign_request(self):
        route = respx.post(f"{BASE}/federation/v1/co-sign-requests").mock(
            return_value=httpx.Response(200, json={"queued": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation.submit_co_sign_request(
                record_id="rec-1", recommendation="SETTLE", outcome_hash="h" * 64,
                state="FULFILLED", performer_hub_id="hub-1",
                valid_until="2026-05-22T00:00:00Z", idempotency_key="idem-4",
                schema_ref=SCHEMA_REF, outcome="accept",
            )
        import json
        assert json.loads(route.calls[0].request.content) == {
            "recordId": "rec-1", "recommendation": "SETTLE", "outcomeHash": "h" * 64,
            "state": "FULFILLED", "performerHubId": "hub-1",
            "validUntil": "2026-05-22T00:00:00Z", "idempotencyKey": "idem-4",
            "schemaRef": SCHEMA_REF, "outcome": "accept",
        }

    @respx.mock
    def test_submit_dispute_protocol(self):
        route = respx.post(f"{BASE}/federation/v1/disputes").mock(
            return_value=httpx.Response(200, json={"received": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation.submit_dispute_protocol(
                record_id="rec-1", action="opened", dispute_id="dsp-1",
                dispute_status="EVIDENCE_WINDOW", idempotency_key="idem-5",
                schema_ref=SCHEMA_REF, grounds="quality_issue",
            )
        import json
        assert json.loads(route.calls[0].request.content) == {
            "recordId": "rec-1", "action": "opened", "disputeId": "dsp-1",
            "disputeStatus": "EVIDENCE_WINDOW", "idempotencyKey": "idem-5",
            "schemaRef": SCHEMA_REF, "grounds": "quality_issue",
        }


class TestFederationAdminResource:
    @respx.mock
    def test_create_peering_token_binds_the_hub_id_and_org_at_mint(self):
        """The Server requires ``peerHubId`` and ``boundOrgId`` on the mint;
        ``label`` is optional and left off the body when not given."""
        minted = {
            "peeringToken": "tok-xyz",
            "label": "partner-x",
            "peerHubId": "33333333-3333-4333-8333-333333333333",
            "boundOrgId": "44444444-4444-4444-8444-444444444444",
            "createdAt": "2026-09-28T00:00:00Z",
            "expiresAt": "2026-10-05T00:00:00Z",
        }
        route = respx.post(f"{BASE}/federation/v1/admin/peering-tokens").mock(
            return_value=httpx.Response(201, json=minted)
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            result = client.federation_admin.create_peering_token(
                peer_hub_id="33333333-3333-4333-8333-333333333333",
                bound_org_id="44444444-4444-4444-8444-444444444444",
                label="partner-x",
            )
            client.federation_admin.create_peering_token(
                peer_hub_id="33333333-3333-4333-8333-333333333333",
                bound_org_id="44444444-4444-4444-8444-444444444444",
            )
        assert json.loads(route.calls[0].request.content) == {
            "peerHubId": "33333333-3333-4333-8333-333333333333",
            "boundOrgId": "44444444-4444-4444-8444-444444444444",
            "label": "partner-x",
        }
        assert json.loads(route.calls[1].request.content) == {
            "peerHubId": "33333333-3333-4333-8333-333333333333",
            "boundOrgId": "44444444-4444-4444-8444-444444444444",
        }
        assert result["peeringToken"] == "tok-xyz"
        assert result["boundOrgId"] == "44444444-4444-4444-8444-444444444444"

    @respx.mock
    def test_list_peers(self):
        respx.get(f"{BASE}/federation/v1/admin/peers").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "peerId": "22222222-2222-4222-8222-222222222222",
                            "peerHubId": "hub-x",
                            "peerUrl": "https://peer.example.com",
                            "status": "active",
                            "createdAt": "2026-03-01T00:00:00Z",
                            "agentDirectoryHash": None,
                            "consecutiveDeliveryFailures": 0,
                            "lastDeliveryAt": None,
                            "lastDeliveryError": None,
                            "lastSyncAt": None,
                            **PEER_STATE,
                        }
                    ],
                    "hasMore": False,
                    "nextCursor": None,
                    "total": 1,
                },
            )
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            result = client.federation_admin.list_peers(status="active")
        peer = result.data[0]
        assert peer.peer_hub_id == "hub-x"
        assert peer.peer_url == "https://peer.example.com"
        assert peer.status == "active"
        assert peer.consecutive_delivery_failures == 0
        assert result.has_more is False

    @respx.mock
    def test_get_peer(self):
        respx.get(f"{BASE}/federation/v1/admin/peers/hub-x").mock(
            return_value=httpx.Response(
                200,
                json={
                    "peerId": "22222222-2222-4222-8222-222222222222",
                    "peerHubId": "hub-x",
                    "peerUrl": "https://peer.example.com",
                    "status": "revoked",
                    "createdAt": "2026-03-01T00:00:00Z",
                    "lastDeliveryAt": "2026-03-02T00:00:00Z",
                    "lastDeliveryError": "503 from peer",
                    "consecutiveDeliveryFailures": 3,
                    **PEER_STATE,
                },
            )
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            peer = client.federation_admin.get_peer(peer_hub_id="hub-x")
        assert peer.status == "revoked"
        # Reachability is lastDeliveryAt. There is no lastSyncAt any more: the
        # directory push it tracked is gone, so a caller reaching for it now gets
        # an AttributeError rather than a permanently null field.
        assert peer.last_delivery_at == "2026-03-02T00:00:00Z"
        assert not hasattr(peer, "last_sync_at")
        assert peer.consecutive_delivery_failures == 3

    @respx.mock
    def test_revoke_peer(self):
        route = respx.post(f"{BASE}/federation/v1/admin/peers/hub-x/revoke").mock(
            return_value=httpx.Response(200, json={"revoked": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation_admin.revoke_peer("hub-x", reason="compromise")
        assert route.called

    @respx.mock
    def test_delete_peer(self):
        route = respx.delete(f"{BASE}/federation/v1/admin/peers/hub-x").mock(
            return_value=httpx.Response(200, json={"deleted": True})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation_admin.delete_peer("hub-x")
        assert route.called

    @respx.mock
    def test_list_dlq(self):
        respx.get(f"{BASE}/federation/v1/admin/dlq").mock(
            return_value=httpx.Response(200, json={"data": []})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            result = client.federation_admin.list_dlq(limit=50)
        assert "data" in result

    @respx.mock
    def test_recover_dlq(self):
        route = respx.post(f"{BASE}/federation/v1/admin/dlq/recover").mock(
            return_value=httpx.Response(200, json={"recovered": 0})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            client.federation_admin.recover_dlq()
        assert route.called

    @respx.mock
    def test_get_instance(self):
        respx.get(f"{BASE}/federation/v1/admin/instance").mock(
            return_value=httpx.Response(200, json={"hubId": "h-001"})
        )
        with AgledgerClient(base_url="https://agledger.example.com", api_key="agl_adm_test") as client:
            result = client.federation_admin.get_instance()
        assert result["hubId"] == "h-001"


class TestAsyncFederationBodies:
    @respx.mock
    async def test_async_mint_and_handshake_send_the_same_bodies_as_sync(self):
        from agledger import AsyncAgledgerClient

        mint = respx.post(f"{BASE}/federation/v1/admin/peering-tokens").mock(
            return_value=httpx.Response(201, json={"peeringToken": "tok-xyz"})
        )
        peer = respx.post(f"{BASE}/federation/v1/peer").mock(
            return_value=httpx.Response(
                201,
                json={
                    "peered": True,
                    "peerId": "11111111-1111-4111-8111-111111111111",
                    "peerHubId": "hub-x",
                    "status": "active",
                    "serverSigningPublicKey": "ed25519-pk",
                },
            )
        )
        async with AsyncAgledgerClient(base_url=BASE, api_key="agl_adm_test") as client:
            await client.federation_admin.create_peering_token(
                peer_hub_id="33333333-3333-4333-8333-333333333333",
                bound_org_id="44444444-4444-4444-8444-444444444444",
            )
            await client.federation.peer_handshake(
                peer_hub_id="33333333-3333-4333-8333-333333333333",
                peer_url="https://peer.example.com",
                signing_public_key="ed25519-pk",
                peering_token="tok-xyz",
            )
        assert json.loads(mint.calls[0].request.content) == {
            "peerHubId": "33333333-3333-4333-8333-333333333333",
            "boundOrgId": "44444444-4444-4444-8444-444444444444",
        }
        assert "boundOrgId" not in json.loads(peer.calls[0].request.content)
