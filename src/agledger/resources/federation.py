"""Federation peer-facing surface: used by federated AGLedger instances over the wire."""

from __future__ import annotations

from typing import Any, Literal

from agledger._http import AsyncHttpClient, HttpClient
from agledger.types import (
    DisputeGrounds,
    DisputeProtocolAction,
    EuAiActDomain,
    FederationSettlementSignal,
    FederationVerdict,
    OperatingMode,
    PeerHandshakeResult,
    RiskClassification,
)

FederationSignalReasonCode = Literal[
    "AUTO_FAIL",
    "AUTO_SETTLE",
    "AUTO_SETTLE_WITHIN_TOLERANCE",
    "DISPUTE_OVERTURNED",
    "PRINCIPAL_ACCEPT",
    "PRINCIPAL_REJECT",
]
"""The ``reasonCode`` on a relayed Settlement Signal: one of the causes a Server
stamps on a Settlement Signal. ``AUTO_SETTLE_WITHIN_TOLERANCE`` marks an
auto-settle that cleared only via a non-zero tolerance band. Closed, because the
route validates it as a strict enum; null (None) when the sender recorded no
cause."""


def _handshake_body(
    peer_hub_id: str, peer_url: str, signing_public_key: str, peering_token: str,
) -> dict[str, Any]:
    """The whole ``POST /federation/v1/peer`` body. All four are required and the
    route takes nothing else: the token names the local org the peering binds
    to, so the body names none."""
    return {
        "peerHubId": peer_hub_id,
        "peerUrl": peer_url,
        "signingPublicKey": signing_public_key,
        "peeringToken": peering_token,
    }


def _state_transition_body(
    record_id: str, state: str, type: str, idempotency_key: str,
    schema_ref: dict[str, Any], principal_agent_id: str,
    performer_agent_id: str, operating_mode: OperatingMode,
    co_sign_required: bool | None,
    correlation_id: str | None, project_ref: str | None,
    external_task_id: str | None, platform_ref: str | None,
    risk_classification: RiskClassification | None,
    eu_ai_act_domain: EuAiActDomain | None,
    parent_record_id: str | None, root_record_id: str | None,
    chain_depth: int | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "recordId": record_id,
        "state": state,
        "type": type,
        "idempotencyKey": idempotency_key,
        "schemaRef": schema_ref,
        "principalAgentId": principal_agent_id,
        "performerAgentId": performer_agent_id,
        "operatingMode": operating_mode,
    }
    if co_sign_required is not None: body["coSignRequired"] = co_sign_required
    if correlation_id is not None: body["correlationId"] = correlation_id
    if project_ref is not None: body["projectRef"] = project_ref
    if external_task_id is not None: body["externalTaskId"] = external_task_id
    if platform_ref is not None: body["platformRef"] = platform_ref
    if risk_classification is not None: body["riskClassification"] = risk_classification
    if eu_ai_act_domain is not None: body["euAiActDomain"] = eu_ai_act_domain
    if parent_record_id is not None: body["parentRecordId"] = parent_record_id
    if root_record_id is not None: body["rootRecordId"] = root_record_id
    if chain_depth is not None: body["chainDepth"] = chain_depth
    return body


def _signal_body(
    record_id: str, recommendation: FederationSettlementSignal, outcome_hash: str,
    valid_until: str, idempotency_key: str, outcome: FederationVerdict | None,
    schema_ref: dict[str, Any], reason_code: FederationSignalReasonCode | None,
    failing_rule_ids: list[str] | None, counter_signature: str | None,
) -> dict[str, Any]:
    """``outcome``, ``reasonCode`` and ``failingRuleIds`` are required and
    nullable, so they go out as JSON null rather than being left off."""
    body: dict[str, Any] = {
        "recordId": record_id,
        "recommendation": recommendation,
        "outcome": outcome,
        "outcomeHash": outcome_hash,
        "validUntil": valid_until,
        "idempotencyKey": idempotency_key,
        "schemaRef": schema_ref,
        "reasonCode": reason_code,
        "failingRuleIds": failing_rule_ids,
    }
    if counter_signature is not None: body["counterSignature"] = counter_signature
    return body


def _co_sign_body(
    record_id: str, recommendation: FederationSettlementSignal, outcome_hash: str,
    state: str, performer_hub_id: str, valid_until: str, idempotency_key: str,
    schema_ref: dict[str, Any], outcome: FederationVerdict | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "recordId": record_id,
        "recommendation": recommendation,
        "outcomeHash": outcome_hash,
        "state": state,
        "performerHubId": performer_hub_id,
        "validUntil": valid_until,
        "idempotencyKey": idempotency_key,
        "schemaRef": schema_ref,
    }
    if outcome is not None: body["outcome"] = outcome
    return body


def _co_sign_headers(held_state: Literal["accept"] | None) -> dict[str, str] | None:
    return None if held_state is None else {"x-agledger-co-sign-held-state": held_state}


def _dispute_body(
    record_id: str, action: DisputeProtocolAction, dispute_id: str,
    dispute_status: str, idempotency_key: str, schema_ref: dict[str, Any],
    grounds: DisputeGrounds | None, outcome: str | None,
    initiated_by_role: str | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "recordId": record_id,
        "action": action,
        "disputeId": dispute_id,
        "disputeStatus": dispute_status,
        "idempotencyKey": idempotency_key,
        "schemaRef": schema_ref,
    }
    if grounds is not None: body["grounds"] = grounds
    if outcome is not None: body["outcome"] = outcome
    if initiated_by_role is not None: body["initiatedByRole"] = initiated_by_role
    return body


class FederationResource:
    """Federation peer-facing operations (bearer-token auth)."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def peer_handshake(
        self,
        *,
        peer_hub_id: str,
        peer_url: str,
        signing_public_key: str,
        peering_token: str,
    ) -> PeerHandshakeResult:
        """Establish a peer relationship with another Server.

        The four fields are the whole body: the route is
        ``additionalProperties: false``, so anything else is a 400. It is
        unauthenticated and admits on ``peering_token`` alone, a single-use
        secret the RECEIVING Server's operator mints at
        ``federation_admin.create_peering_token()`` and shares out of band. Send
        it over the peer's real URL and nothing else: this is the one federation
        call that carries no signature to fall back on.

        The token is checked first: an unknown, consumed or expired one is a
        401 before anything else about the request is looked at. The token was
        minted for one hub id and one local org; ``peer_hub_id`` must be that
        hub id (your own ``instanceId``), else 422 with the token left
        unconsumed. The org comes from the token.

        ``signing_public_key`` is your own federation signing key (ML-DSA-87
        or ES384), SPKI-DER base64, which this Server will verify your later messages against. Your
        own is served at ``federation_admin.get_instance()``.

        The ``peer_hub_id`` on the result is the identifier every
        ``/federation/v1/admin/peers/{peerHubId}`` path takes; ``peer_id`` is
        the receiver-local row id and resolves nowhere.
        """
        return PeerHandshakeResult.model_validate(
            self._http.post("/federation/v1/peer", json=_handshake_body(
                peer_hub_id, peer_url, signing_public_key, peering_token,
            ))
        )

    def submit_state_transition(
        self,
        *,
        record_id: str,
        state: str,
        type: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        principal_agent_id: str,
        performer_agent_id: str,
        operating_mode: OperatingMode,
        co_sign_required: bool | None = None,
        correlation_id: str | None = None,
        project_ref: str | None = None,
        external_task_id: str | None = None,
        platform_ref: str | None = None,
        risk_classification: RiskClassification | None = None,
        eu_ai_act_domain: EuAiActDomain | None = None,
        parent_record_id: str | None = None,
        root_record_id: str | None = None,
        chain_depth: int | None = None,
    ) -> dict[str, Any]:
        """Submit a cross-boundary state transition to a peer.

        ``schema_ref`` (``{"publisher", "type", "version", "manifestDigest"}``),
        both agent ids and ``operating_mode`` are required: a record with no
        separate performer sends the principal as ``performer_agent_id``. The
        body is ``additionalProperties: false``."""
        body = _state_transition_body(
            record_id, state, type, idempotency_key, schema_ref, principal_agent_id,
            performer_agent_id, operating_mode, co_sign_required, correlation_id,
            project_ref, external_task_id, platform_ref, risk_classification,
            eu_ai_act_domain, parent_record_id, root_record_id, chain_depth,
        )
        return self._http.post("/federation/v1/state-transitions", json=body)

    def relay_signal(
        self,
        *,
        record_id: str,
        recommendation: FederationSettlementSignal,
        outcome: FederationVerdict | None,
        outcome_hash: str,
        valid_until: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        reason_code: FederationSignalReasonCode | None,
        failing_rule_ids: list[str] | None,
        counter_signature: str | None = None,
    ) -> dict[str, Any]:
        """Relay a Settlement Signal (SETTLE / HOLD / RELEASE) to a counterparty peer.

        ``applied`` on the answer is True when the receiver projected the
        signal, or already held this same one (``reason: "same_state"``), which
        counts as delivered. False comes with ``reason`` ``peer_unbound``,
        ``org_deactivated`` or ``superseded``.

        A receiver that registered the record's type with
        ``coSignRequired: true`` refuses a signal without ``counter_signature``
        with 422, ``retryable: false``, reason ``co_sign_required``.

        ``outcome``, ``reason_code`` and ``failing_rule_ids`` are required and
        nullable: pass None for a RELEASE that binds no verdict, a signal with
        no recorded cause, or a terminal no rule failed, and each goes out as
        JSON null. Free text does not cross the federation wire, so the body
        takes no ``reason``: ``reason_code`` and ``failing_rule_ids`` carry the
        cause.

        ``reason_code`` is one of ``AUTO_FAIL``, ``AUTO_SETTLE``,
        ``AUTO_SETTLE_WITHIN_TOLERANCE``, ``DISPUTE_OVERTURNED``,
        ``PRINCIPAL_ACCEPT`` or ``PRINCIPAL_REJECT``; the Server refuses any
        other value. ``failing_rule_ids`` names the rule ids that failed when a
        gate evaluation produced this HOLD: at most 220 of them, each at most
        100 characters (the registration cap on a fieldMapping ``ruleId``). A
        Server relaying its own signal cuts a longer list or a longer id to
        those bounds. ``counter_signature`` is the counterparty Server's
        signature from ``submit_co_sign_request()`` under its federation key,
        as base64url without padding (6170 characters for ML-DSA-87, 128 for
        ES384); the Server refuses any other form. Sent only when the record's
        Type opted into co-sign."""
        body = _signal_body(
            record_id, recommendation, outcome_hash, valid_until, idempotency_key,
            outcome, schema_ref, reason_code, failing_rule_ids, counter_signature,
        )
        return self._http.post("/federation/v1/signals", json=body)

    def submit_co_sign_request(
        self,
        *,
        record_id: str,
        recommendation: FederationSettlementSignal,
        outcome_hash: str,
        state: str,
        performer_hub_id: str,
        valid_until: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        outcome: FederationVerdict | None = None,
        held_state: Literal["accept"] | None = None,
    ) -> dict[str, Any]:
        """Ask a counterparty Server to counter-sign a Settlement Signal over its
        canonical co-sign payload. ``state`` is the terminal RecordStatus the
        firing Server asserts, which the receiver checks its own record sits at.
        ``schema_ref`` is required.

        The answer is ``{coSigned, counterSignature, serverTimestamp, state,
        stateCompared, nextSteps}``. ``counterSignature`` is under the
        receiver's federation key as base64url without padding: 6170
        characters for ML-DSA-87 (the default), 128 for ES384 (a FIPS-mode
        Server), as the P1363 ``r||s`` with low S. ``state`` is the status it
        covers, the receiver's own; ``stateCompared`` is True when that matched
        the asserted ``state``.

        ``held_state="accept"`` is sent as the ``x-agledger-co-sign-held-state``
        header: it says the sender verifies a counter-signature over the status
        the receiver holds, so a receiver holding the record at a terminal
        status other than the asserted one counter-signs with its own status
        (``stateCompared: False``) instead of refusing the request as a state
        mismatch. The receiver decides that case from its own record; the
        header grants nothing."""
        return self._http.post(
            "/federation/v1/co-sign-requests",
            json=_co_sign_body(
                record_id, recommendation, outcome_hash, state, performer_hub_id,
                valid_until, idempotency_key, schema_ref, outcome,
            ),
            headers=_co_sign_headers(held_state),
        )

    def submit_dispute_protocol(
        self,
        *,
        record_id: str,
        action: DisputeProtocolAction,
        dispute_id: str,
        dispute_status: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        grounds: DisputeGrounds | None = None,
        outcome: Literal["OVERTURNED", "UPHELD", "SPLIT"] | None = None,
        initiated_by_role: str | None = None,
    ) -> dict[str, Any]:
        """Send a dispute-protocol message to a federated counterparty.

        ``action`` is ``opened``, ``resolved`` or ``withdrawn``, and
        ``dispute_status`` the status after it (``EVIDENCE_WINDOW`` on opened,
        ``RESOLVED`` on resolved, ``WITHDRAWN`` on withdrawn). ``schema_ref`` is
        required. There is no tier: the body is ``additionalProperties: false``,
        so a ``tier`` is a 400."""
        return self._http.post(
            "/federation/v1/disputes",
            json=_dispute_body(
                record_id, action, dispute_id, dispute_status, idempotency_key,
                schema_ref, grounds, outcome, initiated_by_role,
            ),
        )


class AsyncFederationResource:
    """Async federation peer-facing operations."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def peer_handshake(
        self,
        *,
        peer_hub_id: str,
        peer_url: str,
        signing_public_key: str,
        peering_token: str,
    ) -> PeerHandshakeResult:
        """Establish a peer relationship with another Server. The four fields are
        the whole body, and the route admits on ``peering_token`` alone: a bad
        token is a 401, a ``peer_hub_id`` other than the one it was minted for a
        422. See :meth:`FederationResource.peer_handshake`."""
        return PeerHandshakeResult.model_validate(
            await self._http.post("/federation/v1/peer", json=_handshake_body(
                peer_hub_id, peer_url, signing_public_key, peering_token,
            ))
        )

    async def submit_state_transition(
        self,
        *,
        record_id: str,
        state: str,
        type: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        principal_agent_id: str,
        performer_agent_id: str,
        operating_mode: OperatingMode,
        co_sign_required: bool | None = None,
        correlation_id: str | None = None,
        project_ref: str | None = None,
        external_task_id: str | None = None,
        platform_ref: str | None = None,
        risk_classification: RiskClassification | None = None,
        eu_ai_act_domain: EuAiActDomain | None = None,
        parent_record_id: str | None = None,
        root_record_id: str | None = None,
        chain_depth: int | None = None,
    ) -> dict[str, Any]:
        body = _state_transition_body(
            record_id, state, type, idempotency_key, schema_ref, principal_agent_id,
            performer_agent_id, operating_mode, co_sign_required, correlation_id,
            project_ref, external_task_id, platform_ref, risk_classification,
            eu_ai_act_domain, parent_record_id, root_record_id, chain_depth,
        )
        return await self._http.post("/federation/v1/state-transitions", json=body)

    async def relay_signal(
        self,
        *,
        record_id: str,
        recommendation: FederationSettlementSignal,
        outcome: FederationVerdict | None,
        outcome_hash: str,
        valid_until: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        reason_code: FederationSignalReasonCode | None,
        failing_rule_ids: list[str] | None,
        counter_signature: str | None = None,
    ) -> dict[str, Any]:
        """See :meth:`FederationResource.relay_signal`: ``reason_code`` is one
        of the six :data:`FederationSignalReasonCode` values or None,
        ``failing_rule_ids`` at most 220 ids of at most 100 characters, and
        ``counter_signature`` the counterparty's signature as
        ``submit_co_sign_request()`` returned it."""
        body = _signal_body(
            record_id, recommendation, outcome_hash, valid_until, idempotency_key,
            outcome, schema_ref, reason_code, failing_rule_ids, counter_signature,
        )
        return await self._http.post("/federation/v1/signals", json=body)

    async def submit_co_sign_request(
        self,
        *,
        record_id: str,
        recommendation: FederationSettlementSignal,
        outcome_hash: str,
        state: str,
        performer_hub_id: str,
        valid_until: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        outcome: FederationVerdict | None = None,
        held_state: Literal["accept"] | None = None,
    ) -> dict[str, Any]:
        """See :meth:`FederationResource.submit_co_sign_request`."""
        return await self._http.post(
            "/federation/v1/co-sign-requests",
            json=_co_sign_body(
                record_id, recommendation, outcome_hash, state, performer_hub_id,
                valid_until, idempotency_key, schema_ref, outcome,
            ),
            headers=_co_sign_headers(held_state),
        )

    async def submit_dispute_protocol(
        self,
        *,
        record_id: str,
        action: DisputeProtocolAction,
        dispute_id: str,
        dispute_status: str,
        idempotency_key: str,
        schema_ref: dict[str, Any],
        grounds: DisputeGrounds | None = None,
        outcome: Literal["OVERTURNED", "UPHELD", "SPLIT"] | None = None,
        initiated_by_role: str | None = None,
    ) -> dict[str, Any]:
        """See :meth:`FederationResource.submit_dispute_protocol`."""
        return await self._http.post(
            "/federation/v1/disputes",
            json=_dispute_body(
                record_id, action, dispute_id, dispute_status, idempotency_key,
                schema_ref, grounds, outcome, initiated_by_role,
            ),
        )
