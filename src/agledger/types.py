"""
AGLedger SDK: Type definitions.
Mirrors the TypeScript SDK types. All models are Pydantic v2.
"""

from __future__ import annotations

from typing import Any, ClassVar, Generic, Literal, NotRequired, TypedDict, TypeVar

from pydantic import BaseModel, ConfigDict, Field
from typing_extensions import TypedDict as _ModelTypedDict

# pydantic reads a TypedDict field only from typing_extensions below Python 3.12.


class NextStepCompact(BaseModel):
    """A suggested next API call as the compact record view serves it: the call
    alone, without the guidance :class:`NextStep` carries."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    action: str
    """What to do next."""
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    """HTTP method."""
    href: str
    """Relative URL template (substitute {id} placeholders)."""


class NextStep(NextStepCompact):
    """A suggested next API call: guides agents through the lifecycle."""

    description: str
    """Why this step matters."""
    after_this: str | None = Field(None, alias="afterThis")
    """Action name expected to follow this one, or None at a terminal step."""
    workflow_label: str | None = Field(None, alias="workflowLabel")
    """Human-readable label for the workflow this step belongs to."""
    workflow_step: int | None = Field(None, alias="workflowStep")
    """1-indexed position of this step within its workflow."""
    workflow_total: int | None = Field(None, alias="workflowTotal")
    """Total number of steps in this step's workflow."""


RecordType = (
    Literal[
        "notarize-generic-v1",
        "principal-gate-generic-v1",
        "terminal-outcome-v1",
        "delegated-workflow-v1",
        "work-context-v1",
    ]
    | str
)
"""Record Type identifier. The API ships NO built-in contract types: your org
owns its entire type namespace and you register your own via POST /v1/schemas.
Every new org is auto-seeded with the five example contracts named above
(``work-context-v1`` holds Agent Work Context checkpoints; use, edit, rename,
or delete any of them); listed only as a discovery hint. Typed as an open
``Literal | str`` since types are arbitrary and an org may have deleted the
samples. The canonical set for an org is GET /v1/schemas."""


RecordStatus = Literal[
    "CREATED",
    "PROPOSED",
    "ACTIVE",
    "PROCESSING",
    "REVISION_REQUESTED",
    "DISPUTED",
    "FULFILLED",
    "FAILED",
    "REMEDIATED",
    "EXPIRED",
    "CANCELLED",
    "REJECTED",
    "RECORDED",
    "PENDING_APPROVAL",
    "APPROVED",
    "REDEEMED",
    "DENIED",
    "REVOKED",
]
"""A Record's status. A permit runs PENDING_APPROVAL, APPROVED, then REDEEMED
after its last use, or ends at DENIED, REVOKED or EXPIRED."""

RecordTransitionAction = Literal["register", "propose", "activate", "cancel"]

RecordNextAction = (
    Literal["register", "propose", "activate", "cancel", "approve", "deny", "revoke", "redeem"] | str
)
"""What a Record's ``next_actions`` can name: the ``/transition`` actions, and
on a permit its own calls (:data:`PermitAction`), each of which is its own
route."""

PermitAction = Literal["approve", "deny", "revoke", "redeem"]
"""A permit's own calls, as a permit's ``next_actions`` names them. Each is its
own route (``records.approve()``, ``deny()``, ``revoke()``, ``redeem()``), not a
``/transition`` action."""

SchemaLifecycle = Literal["notarize", "gated", "permit"] | str
"""What Records of a Type do, the ``lifecycle`` on a schema read: notarize-only,
completion plus verdict, or approval before an action."""

OperatingMode = Literal["cleartext", "encrypted"]
GateMode = Literal["auto", "principal"]
PerformerResponseKind = Literal["ACKNOWLEDGED", "CONTESTED"]
"""What a performer answers to a notarized Record (``performer_response``)."""
RecordSchemaBinding = (
    Literal["not_checked", "not_signed", "schema_ref_drift", "verified"] | str
)
"""Whether a Record's signed ``schemaRef`` still matches the registration it
names: ``verified``; ``not_signed`` (the chain carries no ``schemaRef``);
``not_checked``; or ``schema_ref_drift`` (the registration no longer matches
what was signed)."""
AuditEntryContentBinding = (
    Literal[
        "content_field_drift",
        "content_hash_mismatch",
        "content_row_missing",
        "content_row_record_mismatch",
        "not_checked",
        "unbound",
        "verified",
    ]
    | str
)
"""Per-entry content binding on an audit export: whether the content row (an AI
impact assessment or compliance record) an entry signs a hash of still matches
it. ``unbound``: the entry signs no content hash."""
CheckpointCoverage = (
    Literal["chain_short_of_checkpoint", "no_checkpoint", "tip_covered", "tip_uncovered"] | str
)
"""Whether the newest signed checkpoint covers the tip of a chain
(``checkpointEvidence.coverage``)."""
EphemeralCertRevocationReason = (
    Literal[
        "account_deactivated",
        "agent_certs_revoked",
        "cert_revoked",
        "issuer_certs_revoked",
        "provisioning_prune",
        "signing_key_retired",
    ]
    | str
)
"""Why an ephemeral cert was revoked."""
EphemeralCertStatus = Literal["active", "expired", "revoked"] | str
"""A row of ``admin.list_ephemeral_certs()``: ``active``, ``expired`` or ``revoked``."""
FederationDlqState = (
    Literal["abandoned", "completed", "discarded", "recovered", "requeued", "superseded", "waiting"]
    | str
)
"""Where a federation outbound DLQ entry stands, as ``federation_admin.get_dlq_entry()`` reads it."""
FederationLegReason = (
    Literal[
        "co_sign_peer_terminal_reject",
        "dlq_retention",
        "operator_discarded",
        "peer_holds_terminal",
        "peer_inactive",
        "peer_not_applied",
        "peer_not_found",
        "peer_terminal_reject",
        "retry_exhausted",
        "signal_expired",
        "stale_dispatch",
        "superseded",
        "unrecorded",
    ]
    | str
)
"""Why a federation leg failed for good."""
FederationPeerInboundKind = (
    Literal["co-sign-request", "dispute", "other", "signal", "state-transition"] | str
)
"""The kind of the last message a peer sent this Server."""
FederationResendBasis = Literal["expired_signal", "failed_leg", "missing_leg", "stale_leg"] | str
"""Why ``federation_admin.resend_to_peer()`` considered a record."""
FederationResendOutcome = Literal["pending_recovery", "sent", "skipped", "would_send"] | str
"""What ``federation_admin.resend_to_peer()`` did with one record."""
FederationResendSkipReason = (
    Literal[
        "leg_in_flight",
        "no_local_identity",
        "not_owned",
        "not_published",
        "not_shared",
        "nothing_to_send",
        "org_deactivated_at_publish",
        "peer_not_active",
        "record_not_found",
        "share_off_at_publish",
        "superseded",
        "up_to_date",
    ]
    | str
)
"""Why ``federation_admin.resend_to_peer()`` skipped a record."""
FederationResendEntitledSource = Literal["operator", "peer_history"] | str
"""Where the entitlement window of a resend starts: the operator's ``since``, or the peer's own history."""
BackupStatus = Literal["none", "not_assessed", "ok", "stale", "unread"] | str
"""Backup health on ``admin.get_ops_summary()`` and ``get_system_health()``."""
BackupSource = Literal["compose", "helm_cronjob", "helm_pre_upgrade"] | str
"""Which mechanism wrote the newest database backup."""
VaultCheckpointChain = Literal["record", "schema", "admin"] | str
"""Which chain a vault checkpoint anchors (API v1.3.4). All three are the
same signed-checkpoint construction over a different chain; only ``record`` is
keyed by a real record id. Typed as the open ``Literal | str`` union so a
server-added chain kind is not a break."""
Verdict = Literal["accept", "reject"] | str
"""The principal verdict. Known values: ``accept``, ``reject``. Typed as the
open ``Literal | str`` union for forward compatibility: new API versions
may add verdicts; code generic over ``Verdict`` then composes through
``submit_verdict`` without an extra narrowing step."""
SettlementSignal = Literal["SETTLE", "HOLD", "RELEASE"] | str
"""The Settlement Signal a verdict produces, as ``VerdictResult.recommendation``
carries it. Known values: ``SETTLE``, ``HOLD``, ``RELEASE``. Open with ``| str``
because it is read off a response; the request side, where a peer relays a
signal, takes the closed :data:`FederationSettlementSignal`."""
StructuralValidation = Literal["ACCEPTED", "INVALID", "WARNING"] | str
"""``Completion.structural_validation``: whether the completion body passed its
type's ``completionSchema``. ``WARNING`` is advisory mode, where the errors that
would have rejected it are listed on ``Completion.warnings``. It is synthesized
on read, so the completions listing's ``structuralValidation`` filter accepts
only ``ACCEPTED`` and ``INVALID``. Open with ``| str`` because it is read off a
response."""
EuAiActRiskTier = Literal["unacceptable", "high", "limited", "minimal"]
"""EU AI Act risk tier (Article 5 prohibited -> Annex III high -> Article 50
limited -> minimal). An AI impact assessment always asserts one of these."""
RiskClassification = Literal[
    "unacceptable", "high", "limited", "minimal", "unclassified"
]
"""A Record's risk classification: the canonical tiers plus the ledger's
sentinel value ``unclassified`` (the create-time default, nothing asserted yet)."""
EuAiActDomain = Literal[
    "biometrics",
    "critical_infrastructure",
    "education",
    "employment",
    "essential_services",
    "law_enforcement",
    "migration",
    "justice",
]
"""EU AI Act Annex III high-risk domains. Shared by a Record's ``euAiActDomain``
and an AI impact assessment's ``domain`` so the two surfaces speak one taxonomy."""
ConstraintInheritanceMode = Literal["none", "advisory", "enforced"]

EnforcementMode = Literal["none", "advisory", "enforced"]
"""How an org enforcement rule is applied: skipped, warned on, or blocked on.

Carried by the ``toleranceEnforcement``, ``deadlineEnforcement``,
``schemaValidation``, ``maxSubmissionsMode`` and ``expressionRuleMode`` fields
of the org config's ``enforcement`` block."""

EnforcementSource = Literal["org", "default"]
"""Where a resolved org enforcement value came from: the org's own override or
the Server default. One entry per field in the org config's
``enforcementSource`` block."""

AcceptanceStatus = Literal["PROPOSED", "ACCEPTED", "REJECTED", "BYPASSED"]
"""A Record's proposal status. ``BYPASSED`` is a Record registered or activated
without the performer's acceptance, a normal outcome since the proposal
handshake is optional. Unpinned: the spec types the field as a plain string and
lists the values only in prose."""


RecordStatusFilter = RecordStatus
"""The Record statuses a status FILTER accepts.

Identical to :data:`RecordStatus` here, because this SDK already closes the
response union. The TypeScript SDK keeps its response union open for forward
compatibility and so needs the two names to differ: the querystring is a strict
enum server-side, and API 1.7.0 removed ``PENDING_ARBITRATION``, so a filter
that still typed it sent a guaranteed 400. The name exists in both SDKs so the
two speak the same vocabulary."""


SignedStatementAttestationState = Literal["signed", "pending_batch", "unsigned"] | str
"""What attests the head entry: ``signed`` is its own signature or, with a
``batchId``, a signed batch head; ``pending_batch`` was written under the
batched signing cadence (``vaultSigningCadence: "batched"`` on
``GET /v1/conformance``) and no batch head covers it yet, so only the
database's own controls protect it until one does; ``unsigned`` was written
with no vault key. Open with ``| str`` because it is read off a response."""


class SignedStatementAttestation(BaseModel):
    """How the head entry of a Record's chain is attested."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    state: SignedStatementAttestationState
    batch_id: str | None = Field(None, alias="batchId")
    """The signed batch head that covers the entry, or None when the entry
    carries its own signature, is unsigned, or no head covers it yet."""


class SignedStatement(BaseModel):
    """Inline tamper-evident head of a Record's audit chain (the Signed Statement at chainPosition)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    chain_position: int = Field(alias="chainPosition")
    """Per-Record monotonic chain position of the head Signed Statement (1-indexed)."""
    leaf_hash: str = Field(alias="leafHash")
    """Hex sha256 over the canonical COSE_Sign1 envelope bytes."""
    previous_hash: str | None = Field(None, alias="previousHash")
    """leafHash of the prior entry (null only on chainPosition === 1)."""
    signing_key_id: str | None = Field(None, alias="signingKeyId")
    """Vault signing key id: resolves to a public key at GET /v1/verification-keys."""
    signed_at: str | None = Field(None, alias="signedAt")
    """Signed instant of the head Signed Statement: the CWT ``iat`` claim (second
    precision) sealed in the COSE_Sign1 protected header. THE authoritative
    timestamp for time-anchored contracts (wait windows, notice clocks); the Record's
    ``created_at`` is a millisecond DB clock that only approximates it. Null if the
    envelope fails to decode."""
    signed_checkpoint_ref: str | None = Field(None, alias="signedCheckpointRef")
    """Most recent signed checkpoint covering this position, or null."""
    url: str
    """Relative URL to the COSE_Sign1 attestation stream for this Record."""
    attestation: SignedStatementAttestation | None = None
    """Whether the head entry is signed, waiting for a batch head, or unsigned.
    None from a Server older than 4.0.0."""


class RecordReadCompletion(BaseModel):
    """SCITT-style inclusion-proof completion record for org-admin cross-party reads."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    leaf_index: int = Field(alias="leafIndex")
    leaf_hash: str = Field(alias="leafHash")
    signed_checkpoint_ref: str | None = Field(None, alias="signedCheckpointRef")


class EntityReference(BaseModel):
    """An external entity reference attached to a Record."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    system: str
    ref_type: str = Field(alias="refType")
    ref_id: str = Field(alias="refId")
    display_name: str | None = Field(None, alias="displayName")
    uri: str | None = None
    attributes: dict[str, Any] | None = None
    created_at: str = Field(alias="createdAt")
    created_by: str = Field(alias="createdBy")


SignatureMeaning = Literal["approval", "authorship", "responsibility", "review"]
"""What a verdict signer means by signing: ``records.submit_verdict(...,
signature_meaning=...)``. Closed: the Server refuses any other value."""

FederationLegKind = Literal["dispute", "signal", "state-transition"]
"""The kind of outbound message a federation leg carries."""

FederationLegStatus = Literal["delivered", "failed", "pending"]
"""Delivery state of one federation leg."""

FederationLegErrorReason = Literal[
    "ack_signature_invalid",
    "co_sign_failed",
    "co_sign_rejected",
    "co_sign_signature_invalid",
    "local_config",
    "org_deactivated",
    "peer_http_error",
    "peer_inactive",
    "peer_not_applied",
    "peer_rejected",
    "transport_error",
]
"""Why a leg's last delivery attempt failed (``last_error_reason``).
``ack_signature_invalid``: the peer answered 2xx with a ``serverSignature`` that
is absent or does not verify under the key registered for it, so the answer was
not acted on and the leg retries; peer again when the peer's federation key
changed since the handshake. Fields that carry it add ``| str`` so a reason a newer Server adds parses instead of raising."""

RecordCountGroupBy = Literal[
    "category",
    "createdDay",
    "createdMonth",
    "gateMode",
    "operatingMode",
    "performerAgentId",
    "principalAgentId",
    "status",
    "type",
]
"""A dimension ``records.counts(group_by=...)`` groups by. Closed."""

AuditExportFormat = Literal["cose", "csv", "html", "json", "ndjson"]
"""The ``format`` of ``GET /v1/records/{id}/audit-export``. ``json`` is what
``records.get_audit_export()`` parses; ``html`` is ``records.get_audit_export_html()``."""


class ProducedByInput(TypedDict, total=False):
    """What produced a Record or Completion, as sent on create, bulk create and
    completion submit. Keys are the wire names. Send at least one; unknown keys
    and an empty object are refused. A digest is ``sha256:``, ``sha384:`` or
    ``sha512:`` followed by hex. Length caps: 256 for ``modelId`` and
    ``agentSoftware``, 135 for a digest, 128 for the rest."""

    modelProvider: str
    modelId: str
    modelVersion: str
    agentSoftware: str
    agentSoftwareVersion: str
    promptDigest: str
    configDigest: str


class ProducedBy(BaseModel):
    """What produced a Record or Completion, as the Server serves it back.
    Every field is the caller's own assertion, held and signed as sent."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True, protected_namespaces=()
    )

    model_provider: str | None = Field(None, alias="modelProvider")
    model_id: str | None = Field(None, alias="modelId")
    model_version: str | None = Field(None, alias="modelVersion")
    agent_software: str | None = Field(None, alias="agentSoftware")
    agent_software_version: str | None = Field(None, alias="agentSoftwareVersion")
    prompt_digest: str | None = Field(None, alias="promptDigest")
    config_digest: str | None = Field(None, alias="configDigest")


class PermitRequesterInput(TypedDict):
    """The party a permit is asked for, the ``requested_by`` that
    ``records.create()`` takes on a permit Type. Keyed by the wire (camelCase)
    names."""

    subject: str
    """The requesting party, exactly as the token of the identity provider that
    authenticated it carries ``sub``: the approver check compares it character
    for character. A comma-separated list with an empty member, or one name
    repeated (a header sent twice), is refused with 422
    ``permit_requester_named_twice``."""
    issuer: NotRequired[str]
    """URI of the identity provider ``subject`` is a name in, exactly as its
    token carries ``iss``. Without it, an
    approver carrying this ``subject`` at any issuer is taken to be this party."""
    agentId: NotRequired[str]
    """The AGLedger agent this party is, when it is one. An agent in the
    Record's org."""


class PermitRequester(BaseModel):
    """The party a permit is asked for, as the creating key authenticated it. An
    approver whose identity matches it cannot approve."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    subject: str
    """The requesting party, as the identity provider or gateway that
    authenticated it names it."""
    issuer: str | None = None
    """URI of the identity provider ``subject`` is a name in."""
    agent_id: str | None = Field(None, alias="agentId")
    """The AGLedger agent this party is, when it is one."""


class FederationOrigin(BaseModel):
    """Where a Record received from a peer came from: the sending Server and the
    id that Server uses for it. ``RecordRow.id`` is this Server's own id, which
    differs from ``record_id`` when another row here already held the sent id."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    peer_hub_id: str = Field(alias="peerHubId")
    record_id: str = Field(alias="recordId")


class FederationLeg(BaseModel):
    """One outbound federation message of a Record (one record, one peer, one
    kind) and where its delivery stands."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    peer_hub_id: str = Field(alias="peerHubId")
    kind: FederationLegKind | str
    status: FederationLegStatus | str
    state: str | None = None
    """The Record state a ``state-transition`` leg carries, else ``None``."""
    attempts: int | None = None
    """Delivery attempts made."""
    delivered_at: str | None = Field(None, alias="deliveredAt")
    last_attempted_at: str | None = Field(None, alias="lastAttemptedAt")
    last_error: str | None = Field(None, alias="lastError")
    """Why the last attempt failed: the peer's refusal or the transport error."""
    last_error_reason: FederationLegErrorReason | str | None = Field(
        None, alias="lastErrorReason"
    )


CoSignStatus = Literal["not_required", "pending", "succeeded", "partial", "failed"]
"""State of the co-signature a Record's settlement may require.

``partial`` is the state a multi-party co-sign lands in when some but not all
of the required counter-signatures came back: it is neither done nor failed,
and treating it as either loses the distinction the Server draws. The same
closed set serves ``RecordRow.co_sign_status`` and the ``co_sign_status`` on
the Settlement Signal projected onto the Record; both read ``None`` when
co-signing is not configured.

A named module-level alias so the enum-member parity guard can pin it. It was
written inline at both sites, where nothing checked it, and ``partial`` was
added by the Server without either site naming it."""


class CoSignPeerLeg(BaseModel):
    """One peer's leg of a Settlement Signal co-sign fan-out.

    ``status`` is deliberately narrower than :data:`CoSignStatus`: ``partial``
    is a fan-out outcome no single peer can hold, so it exists only on the
    rollup."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    peer_hub_id: str = Field(alias="peerHubId")
    """The peer this leg was addressed to."""
    status: Literal["not_required", "pending", "succeeded", "failed"]
    """That peer's own co-sign answer.

    ``not_required`` is a leg that was never asked: a single-signature contract
    type, or a peer the lenient peer policy waived because it does not carry the
    co-sign type (that leg anchors a ``FEDERATION_CO_SIGN_WAIVED`` chain entry)."""
    counter_signature: str | None = Field(None, alias="counterSignature")
    """That peer's own counter-signature, made with its federation key and
    verifiable offline against that key (``/.well-known/agledger-federation-keys.json``
    on the peer). None unless its ``status`` is ``succeeded``."""
    attempts: int | None = None
    """Delivery attempts made to this peer."""
    last_attempted_at: str | None = Field(None, alias="lastAttemptedAt")
    last_error: str | None = Field(None, alias="lastError")
    """Why the last attempt failed. None when none has."""
    last_error_reason: FederationLegErrorReason | str | None = Field(
        None, alias="lastErrorReason"
    )


class SettlementSignalSummary(BaseModel):
    """Settlement Signal projected onto a Record: the SETTLE/HOLD/RELEASE
    recommendation bound to the terminal verdict, plus federation delivery state."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    recommendation: Literal["SETTLE", "HOLD", "RELEASE"]
    """The settlement recommendation bound to the terminal verdict."""
    outcome: Literal["accept", "reject"] | None = None
    """Verdict the recommendation binds to (accept ~ SETTLE, reject ~ HOLD), or None."""
    reason_code: str | None = Field(None, alias="reasonCode")
    """Optional machine-readable reason code, or None."""
    failing_rule_ids: list[str] | None = Field(None, alias="failingRuleIds")
    """Rule IDs that failed and drove the recommendation, or None."""
    reason: str | None = None
    """Free-text hint the emitted signal carried, or None. Always None when
    ``source`` is ``inbound``: free text stays on the Server that wrote it and
    does not cross the federation wire."""
    delivered_to_peers: list[str] = Field(alias="deliveredToPeers")
    """Peer Servers the signal was successfully delivered to."""
    pending_to_peers: list[str] = Field(alias="pendingToPeers")
    """Peer Servers the signal is still pending delivery to."""
    failed_to_peers: list[str] = Field(alias="failedToPeers")
    """Peer Servers the signal failed to deliver to."""
    idempotency_key: str | None = Field(alias="idempotencyKey")
    """Idempotency key for the signal, or None."""
    co_sign_status: CoSignStatus | None = Field(None, alias="coSignStatus")
    """Co-signature state of the signal, or None."""
    counter_signature: str | None = Field(None, alias="counterSignature")
    """The counterparty Server's counter-signature on the signal under its
    federation key (ML-DSA-87 by default and ES384 on a FIPS-mode Server, as base64url without padding with ES384 as the P1363 ``r||s``; lowercase hex under the Ed25519 key a Server before 4.0.0 signed with), or None."""
    valid_until: str | None = Field(None, alias="validUntil")
    """ISO 8601 expiry of the signal, or None."""
    outcome_hash: str | None = Field(None, alias="outcomeHash")
    """Hex sha256 binding the signal to the terminal outcome, or None."""
    source: Literal["outbound", "inbound", "local"] | None = None
    """Origin of the signal relative to this Server."""
    received_from: dict[str, Any] | None = Field(None, alias="receivedFrom")
    """Peer the signal was received from (inbound only), or None."""
    co_sign_peers: list[CoSignPeerLeg] | None = Field(None, alias="coSignPeers")
    """The per-peer legs ``co_sign_status`` and ``counter_signature`` roll up,
    sorted by ``peer_hub_id``.

    The only surface that answers WHICH peer did what: the rollup is one word
    over the whole fan-out, and the counter-signature beside it is one peer's
    artifact. It matters most for a waived leg, which sits outside the count on
    every rollup value.

    Read each leg off its own ``status``, never off ``delivered_to_peers`` or
    ``failed_to_peers``: a peer can counter-sign and still fail delivery.
    Present only on ``source == "outbound"``; an empty list when no signal row
    carries co-sign metadata, which is the same condition that leaves
    ``co_sign_status`` None."""


class RecordIntegrity(BaseModel):
    """Tamper-evidence result attached to a Record read with ``integrity=True``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    verified: bool
    """True iff the audit chain re-verifies AND the served row matches what the chain asserts.

    False ⇒ this body may not match the signed evidence; read the audit-export as the source of truth.
    """
    integrity_level: Literal[
        "hash_chain_only",
        "hash_chain_partial_signatures",
        "hash_chain_and_signatures",
        "unverifiable_here",
        "invalid",
    ] = Field(alias="integrityLevel")
    """Strength of the chain verification: whether every entry was signed or only hash-linked.

    ``unverifiable_here`` means the Server's host could not compute an entry's signature
    algorithm (Ed25519 or ML-DSA history on a FIPS host) and nothing else is wrong. It is
    not a tamper signal: verify the export offline on a host that computes the algorithm.
    """
    reason: str | None = None
    """Failure class when ``verified`` is False (e.g. ``record_projection_drift``); None when verified."""
    entries: int
    """Number of audit-chain entries verified."""
    projection_checked: bool = Field(alias="projectionChecked")
    """True when the row-vs-chain projection cross-check ran."""
    drift_fields: list[str] = Field(default_factory=list, alias="driftFields")
    """Record fields that diverged from the chain when ``reason`` is ``record_projection_drift``."""
    compared_fields: list[str] = Field(default_factory=list, alias="comparedFields")
    """Record fields the comparison actually covered, which is not a fixed list.

    ``criteria`` and ``verdict`` are compared only where the chain asserts them,
    so on a record whose chain asserts no outcome (a dispute-overturned one)
    ``verified is True`` is silent about the served ``verdict``. Read this before
    treating a clean ``verified`` as covering the field you care about."""
    content_binding: dict[str, int] = Field(alias="contentBinding")
    """How many chain entries that carry a content row (an AI impact assessment
    or a compliance record) are bound to it by a signed content hash
    (``verified``) and how many are not (``unbound``)."""
    schema_binding: RecordSchemaBinding = Field(alias="schemaBinding")
    """Whether the Record's signed ``schemaRef`` still matches the registration it names."""


RecordFederationStatus = Literal["pending", "delivered", "partial", "failed", "inbound"]
"""``RecordRow.federation_status``: the delivery state of a Record's outbound
federation (``pending``, ``delivered``, ``partial``, ``failed``), or
``inbound`` on a Record received from a peer. Fields that carry it add
``| str`` so a status a newer Server adds parses instead of raising."""


class RecordPerformerResponse(BaseModel):
    """The performer's latest answer to a notarized Record."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    response: PerformerResponseKind
    statement: str | None
    responded_at: str = Field(alias="respondedAt")


class RecordPerformerDecline(BaseModel):
    """A performer's hand-back of a Record (``records.decline()``)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    declined_from: RecordStatus = Field(alias="declinedFrom")
    """The status the Record held when the performer declined it."""
    reason: str | None
    declined_at: str = Field(alias="declinedAt")


class _RecordRowFields(BaseModel):
    """The fields :class:`RecordRow` and :class:`RecordRowCompact` share: all of
    them but ``next_steps``, whose entries the compact view trims."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    """Unique Record ID (UUID)."""
    org_id: str = Field(alias="orgId")
    """Org that owns this Record."""
    performer_agent_id: str | None = Field(None, alias="performerAgentId")
    """Agent assigned as performer, or null if unassigned."""
    performer_response: RecordPerformerResponse | None = Field(
        None, alias="performerResponse"
    )
    """The performer's latest answer to a notarized Record
    (``records.performer_response()``), or None while it has given none."""
    performer_decline: RecordPerformerDecline | None = Field(
        None, alias="performerDecline"
    )
    """Set when the performer handed the Record back (``records.decline()``):
    the status it was declined from, the reason and the instant."""
    principal_agent_id: str | None = Field(None, alias="principalAgentId")
    """Agent ID of the principal."""
    created_by_key_id: str | None = Field(None, alias="createdByKeyId")
    """API key that created this Record."""
    type: str
    """Record Type: a contract type registered for the org (GET /v1/schemas)."""
    contract_version: str | None = Field(None, alias="contractVersion")
    """Type schema version."""
    platform: str
    """Platform where this Record operates."""
    platform_ref: str | None = Field(None, alias="platformRef")
    """External reference ID on the platform."""
    status: RecordStatus | str
    """Current lifecycle status."""
    criteria: dict[str, Any]
    """Acceptance criteria: what the performer must deliver."""
    tolerance: dict[str, Any] | None = None
    """Tolerance bands for numeric criteria."""
    deadline: str | None = None
    """ISO 8601 deadline for completion."""
    operating_mode: OperatingMode | str | None = Field(None, alias="operatingMode")
    """Operating mode: cleartext (default) or encrypted."""
    gate_mode: GateMode | str | None = Field(None, alias="gateMode")
    """Gate mode: auto (auto-settles against the principal's pre-configured predicates) or principal (Server advisory pass, then the principal renders accept/reject). Either way the verdict is the principal's; AGLedger holds the signed decision and never renders it. None on a notarize-only Record and on a permit, which have no gate, and on a Record projected from a federation peer (``federation_origin`` set), whose gate ran on the peer."""
    risk_classification: RiskClassification | str | None = Field(
        None, alias="riskClassification"
    )
    """EU AI Act risk classification."""
    eu_ai_act_domain: str | None = Field(None, alias="euAiActDomain")
    """EU AI Act domain."""
    human_oversight: dict[str, Any] | None = Field(None, alias="humanOversight")
    """Human oversight configuration for EU AI Act compliance."""
    acceptance_status: AcceptanceStatus | str | None = Field(
        None, alias="acceptanceStatus"
    )
    """Performer's response to a proposed Record."""
    acceptance_responded_at: str | None = Field(None, alias="acceptanceRespondedAt")
    """ISO 8601 timestamp when performer responded to proposal."""
    project_ref: str | None = Field(None, alias="projectRef")
    """Project grouping reference for related Records."""
    parent_record_id: str | None = Field(None, alias="parentRecordId")
    """Parent Record ID in a delegation chain. On a Record projected from a
    federation peer it is the parent's id as the peer projected it."""
    root_record_id: str | None = Field(None, alias="rootRecordId")
    """Root Record ID at the top of the delegation chain, read from the
    projection as ``parent_record_id`` is."""
    chain_depth: int | None = Field(None, alias="chainDepth")
    """Depth in the delegation chain (0 = root)."""
    child_record_ids: list[str] | None = Field(None, alias="childRecordIds")
    """IDs of child Records in the delegation chain, OLDEST first by creation
    time. Do not read ``[0]`` as the latest child: for the newest child of a
    type, use ``records.search(parent_record_id=..., type=...)``, which returns
    newest first. Children projected from a federation peer appear here and in
    that search (for an agent key, those the agent is a party to);
    ``records.get_sub_records()`` walks the local parent link alone."""
    supersedes_record_id: str | None = Field(None, alias="supersedesRecordId")
    """The earlier Record this one replaces, asserted by the writer at create and
    immutable thereafter. Orthogonal to delegation: ``parent_record_id`` says
    what this Record is part of, this says which earlier Record it makes stale.
    It sits inside the create-time signature, so an offline verifier
    reconstructs the same lineage the API reports. None on a Record that
    replaces none."""
    superseded_by_count: int | None = Field(None, alias="supersededByCount")
    """How many later Records name this one as their ``supersedesRecordId``. 0
    means this Record is current. Greater than 1 is a FORK: two writers
    superseded the same Record independently, so there are that many current
    heads and no single answer."""
    parent_principal_org_matches_performer: bool | None = Field(
        None, alias="parentPrincipalOrgMatchesPerformer"
    )
    """Delegation-shell indicator. Informational only."""
    last_transition_reason: str | None = Field(None, alias="lastTransitionReason")
    """Reason provided for the last state transition."""
    last_transition_by: str | None = Field(None, alias="lastTransitionBy")
    """Actor who triggered the last state transition."""
    last_verdict_reason: str | None = Field(None, alias="lastVerdictReason")
    """Reason from the most recent verdict or revision request."""
    last_verdict_at: str | None = Field(None, alias="lastVerdictAt")
    """ISO 8601 timestamp of the most recent verdict."""
    submission_count: int = Field(alias="submissionCount")
    """Number of completion submissions so far."""
    max_submissions: int | None = Field(None, alias="maxSubmissions")
    """Maximum allowed submissions, or None for unlimited."""
    revision_count: int | None = Field(None, alias="revisionCount")
    """Number of revisions consumed."""
    max_revisions: int | None = Field(None, alias="maxRevisions")
    """Maximum revisions allowed."""
    dispute_count: int | None = Field(None, alias="disputeCount")
    """Number of disputes opened against this Record."""
    max_disputes: int | None = Field(None, alias="maxDisputes")
    """Maximum disputes allowed."""
    past_deadline: bool | None = Field(None, alias="pastDeadline")
    """True iff a deadline is set AND has passed."""
    version: int
    """Optimistic concurrency version."""
    created_at: str = Field(alias="createdAt")
    """ISO 8601 creation timestamp."""
    updated_at: str = Field(alias="updatedAt")
    """ISO 8601 last update timestamp."""
    activated_at: str | None = Field(None, alias="activatedAt")
    """ISO 8601 timestamp when activated."""
    fulfilled_at: str | None = Field(None, alias="fulfilledAt")
    """ISO 8601 timestamp when fulfilled."""
    next_actions: list[RecordNextAction] | None = Field(None, alias="nextActions")
    """What the caller can do now. On most Records, the action names
    ``/transition`` accepts; on a permit, its own calls (:data:`PermitAction`)."""
    valid_transitions: list[str] | None = Field(None, alias="validTransitions")
    """Valid target statuses from current state."""
    completion_hint: dict[str, Any] | None = Field(None, alias="completionHint")
    """Hint for completion evidence fields."""
    advisory_warnings: list[dict[str, Any]] | None = Field(
        None, alias="advisoryWarnings"
    )
    """Advisory enforcement warnings."""
    publisher: str | None = None
    """Publisher label of the registration this Record binds to. With ``type`` and
    ``contract_version`` it names exactly which schema the Record was validated
    against, which ``type`` alone cannot once two publishers offer the same type.
    Present whether or not ``publisher`` was pinned on create, so a
    single-publisher org reads its one label (usually ``local``).

    ``None`` means the Server never validated this Record against a local
    registration, which leaves exactly one case: federation-received Records,
    where the originator ran the gate against its own registration. Read
    ``None`` as "ask the originator", not as "the schema is missing here".

    Records backfilled through the admin import route are NOT ``None``. Import
    binds the registration it validated against, so a backfilled Record reads
    its publisher label and a ``schema_url`` scoped to it."""
    schema_url: str | None = Field(None, alias="schemaUrl")
    """URL to the Type schema definition. Carries ``?publisher=`` whenever
    ``publisher`` is known, so the link resolves even for a type two publishers
    offer. Follow it verbatim; do not rebuild it from ``type``."""
    verdict_checks: dict[str, Any] | None = Field(None, alias="verdictChecks")
    """Detailed per-rule gate-evaluation results with tolerance bands, or None if the gate has not run."""
    verdict: str | None = Field(None, alias="verdict")
    """Phase 2 gate verdict: accept, reject, or None until the gate evaluation completes."""
    self_principal: bool | None = Field(None, alias="selfPrincipal")
    """True when principal and performer are the same agent (self-principal Record)."""
    constraint_inheritance: ConstraintInheritanceMode | str | None = Field(
        None, alias="constraintInheritance"
    )
    """Constraint inheritance mode from parent."""
    external_task_id: str | None = Field(None, alias="externalTaskId")
    """External task ID from the caller's system."""
    depends_on: list[str] | None = Field(None, alias="dependsOn")
    """Record IDs this Record depends on."""
    enforcement_overrides: dict[str, Any] | None = Field(
        None, alias="enforcementOverrides"
    )
    """Per-field enforcement overrides."""
    metadata: dict[str, Any] | None = None
    """Arbitrary metadata attached to the Record."""
    category: str | None = None
    """Free-form taxonomy of what kind of artifact this Record represents."""
    outcome: str | None = None
    """Optional free-form outcome (success/failure/denied/partial)."""
    correlation_id: str | None = Field(None, alias="correlationId")
    """Optional grouping ID for related Records."""
    requested_by: str | PermitRequester | None = Field(None, alias="requestedBy")
    """Who asked for the work: a free-form identifier on most Records, and on a
    permit the :class:`PermitRequester` the creating key authenticated."""
    action_digest: str | None = Field(None, alias="actionDigest")
    """On a permit, SHA-256 (lowercase hex) of the RFC 8785 canonical form of
    ``criteria``: the one action the approval covers.
    :func:`agledger.action_digest` computes the same value. None on any other
    Record."""
    references: list[EntityReference] | None = None
    """External references attached to this Record (present on single-Record fetch only)."""
    signed_statement: SignedStatement | None = Field(None, alias="signedStatement")
    """Inline tamper-evident head of this Record's audit chain (the Signed Statement at chainPosition)."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """SCITT-style inclusion-proof completion record for cross-party reads."""
    has_children: bool | None = Field(None, alias="hasChildren")
    """True when this Record has child (delegated) Records."""
    latest_completion_id: str | None = Field(None, alias="latestCompletionId")
    """ID of the most recent Completion submitted against this Record, or None."""
    awaiting_actor: Literal["principal", "performer", "system", "approver"] | str | None = Field(
        None, alias="awaitingActor"
    )
    """Which role the Record is currently awaiting, or None when not blocked.
    ``approver`` is a permit waiting for its decision."""
    terminal_reason: str | None = Field(None, alias="terminalReason")
    """Terminal-state reason string, or None while non-terminal. A FULFILLED
    Record projected from a federation peer reads the ``reasonCode`` of the
    SETTLE signal the peer sent, None until that signal arrives. One the peer
    fulfilled by overturning a rejection in a dispute gets a RELEASE instead and
    stays None: read ``settlement_signal.reason_code`` for it."""
    expired_at: str | None = Field(None, alias="expiredAt")
    """ISO 8601 timestamp when the Record expired, or None."""
    imported: bool | None = None
    """True iff the Record was imported from an external system."""
    source: str | None = None
    """Free-form identifier of the originating system, or None."""
    has_dispute: bool | None = Field(None, alias="hasDispute")
    """True when an open dispute exists against this Record."""
    dispute_id: str | None = Field(None, alias="disputeId")
    """ID of the open/most-recent dispute, or None."""
    dispute_status: DisputeStatus | str | None = Field(None, alias="disputeStatus")
    """Lifecycle status of the dispute, or None when none."""
    co_sign_required: bool | None = Field(None, alias="coSignRequired")
    """Whether a co-signature is required before settlement, or None when not configured."""
    co_sign_status: CoSignStatus | None = Field(None, alias="coSignStatus")
    """Co-signature state, or None when co-sign is not configured."""
    counter_signature: str | None = Field(None, alias="counterSignature")
    """The counterparty Server's counter-signature from the most recent
    successful co-sign, under its federation key (ML-DSA-87 by default and ES384 on a FIPS-mode Server, as base64url without padding with ES384 as the P1363 ``r||s``; lowercase hex under the Ed25519 key a Server before 4.0.0 signed with), or None."""
    settlement_signal: SettlementSignalSummary | None = Field(
        None, alias="settlementSignal"
    )
    """Settlement Signal projected onto the Record, or None until a terminal verdict produces one."""
    federation_status: RecordFederationStatus | str | None = Field(
        None, alias="federationStatus"
    )
    """Federation delivery status for this Record's outbound state, ``inbound``
    on a Record received from a peer, or None when not federated. Open with
    ``| str`` so a status a newer Server adds parses instead of raising."""
    shared_to_peers: list[str] | None = Field(None, alias="sharedToPeers")
    """Peer Server IDs this Record has been shared to via federation."""
    share: bool | None = None
    """Whether this Record participates in revenue share, or None when not configured."""
    trace_id: str | None = Field(None, alias="traceId")
    """W3C trace id (32 lowercase hex) of the version-00 ``metadata.traceparent``
    the Record was created with, or None when it carried none."""
    produced_by: ProducedBy | None = Field(None, alias="producedBy")
    """What produced the Record, as asserted at create, or None when not sent."""
    federation_origin: FederationOrigin | None = Field(None, alias="federationOrigin")
    """The sending Server and its id for this Record when it was received from a
    peer. None on a local Record."""
    federation_legs: list[FederationLeg] | None = Field(None, alias="federationLegs")
    """Delivery state of each outbound federation message of this Record."""
    integrity: RecordIntegrity | None = None
    """Tamper-evidence result, present only when read with ``integrity=True``."""


class RecordRow(_RecordRowFields):
    """A Record: a registered commitment between a principal and a performer."""

    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after Record mutations."""


RecordView = Literal["full", "compact"]
"""The ``view`` a record read takes (``records.get()``, ``list()``,
``list_all()`` and ``search()``). ``full`` (the default) is the whole Record;
``compact`` leaves out every top-level field whose value is null and trims
each ``nextSteps`` entry to ``action``, ``method`` and ``href``. The Server
refuses any other value with a 400, so this is closed."""


class RecordRowCompact(_RecordRowFields):
    """A Record as served under ``view="compact"``.

    Every top-level field whose value is null is left out of the body, so an
    absent field reads as None here, the same as a null one; nested objects
    (``criteria``, ``settlement_signal``) are untouched. Each ``next_steps``
    entry carries only ``action``, ``method`` and ``href``: read the Record
    once without ``view`` for the ``description``, ``after_this`` and
    ``workflow_*`` guidance. Meant for an agent loop that re-reads Records it
    has already seen in full."""

    next_steps: list[NextStepCompact] | None = Field(None, alias="nextSteps")
    """Suggested next calls, trimmed to ``action``, ``method`` and ``href``."""


class RecordRowCompactPage(BaseModel):
    """A page of :class:`RecordRowCompact` rows: ``records.list()`` and
    ``records.search()`` under ``view="compact"``. The envelope's own
    ``next_steps`` are trimmed the same way the rows' are."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    data: list[RecordRowCompact]
    has_more: bool = Field(alias="hasMore")
    next_cursor: str | None = Field(None, alias="nextCursor")
    total: int | None = None
    limit: int | None = None
    """Page size the search served. ``records.search()`` only; ``records.list()``
    leaves it None."""
    next_steps: list[NextStepCompact] | None = Field(None, alias="nextSteps")
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")


class RecordCountGroup(BaseModel):
    """One group of :meth:`~agledger.resources.records.RecordsResource.counts`:
    the value of each ``group_by`` dimension the request named, and ``count``.
    A dimension the request did not group by is None; a Record that leaves a
    grouped dimension empty (``category``, ``performer_agent_id``) groups as None."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    count: int
    type: str | None = None
    status: str | None = None
    performer_agent_id: str | None = Field(None, alias="performerAgentId")
    principal_agent_id: str | None = Field(None, alias="principalAgentId")
    category: str | None = None
    gate_mode: str | None = Field(None, alias="gateMode")
    operating_mode: str | None = Field(None, alias="operatingMode")
    created_day: str | None = Field(None, alias="createdDay")
    """``YYYY-MM-DD``, UTC."""
    created_month: str | None = Field(None, alias="createdMonth")
    """``YYYY-MM``, UTC."""


class RecordCounts(BaseModel):
    """Response of ``records.counts()``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    data: list[RecordCountGroup]
    """The largest ``limit`` groups, largest first."""
    group_by: list[RecordCountGroupBy | str] = Field(alias="groupBy")
    """The dimensions each entry is grouped by, in request order."""
    total: int
    """Records matching the filters, across all groups."""
    group_count: int = Field(alias="groupCount")
    """Groups the filters produce, including any past ``limit``."""
    truncated: bool
    """True when ``group_count`` exceeds the groups in ``data``."""


class BulkCreateResultItem(BaseModel):
    """One per-record outcome from POST /v1/records/bulk."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    index: int
    status: Literal["created", "replayed", "error"]
    data: RecordRow | None = None
    error: str | None = None
    error_code: str | None = Field(None, alias="errorCode")
    """Error class of a ``status: "error"`` item, e.g. ``ValidationError``."""
    problem_type: str | None = Field(None, alias="problemType")
    """RFC 9457 problem URI when the failure carries a narrower one than its
    class, e.g. ``/problems/ambiguous-publisher``. Branch on this rather than on
    the ``error`` prose."""
    context: dict[str, Any] | None = None
    """Structured extras from the failure, matching the singleton error body.
    For ``/problems/ambiguous-publisher`` this carries ``publishers`` (the
    candidate labels) and ``recordType``."""
    recovery_hint: str | None = Field(None, alias="recoveryHint")
    """What to do next about this item, when the failure carries a pointer.
    Mirrors the ``recoveryHint`` a singleton caller gets in the RFC 9457 body.
    For ``/problems/idempotency-key-reuse`` the fix is a fresh
    ``idempotencyKey``: resending the same item unchanged fails identically
    until the key expires."""
    constraint_violations: list[dict[str, Any]] | None = Field(
        None, alias="constraintViolations"
    )
    """The bounds the item broke, as a singleton caller gets them in the error
    body: ``field``, ``parentValue`` (the cap, or the parent Record's value for
    an inherited constraint), ``childValue``, ``reason``, and ``tolerance``
    where one applies. Carried for the criteria byte cap, the reference
    attributes byte cap, and constraints inherited from the parent Record."""
    allowed_values: list[str | int | float] | None = Field(None, alias="allowedValues")
    """The values the refused field may take, as a singleton caller gets them
    in the error body. For an unregistered ``type``, the set registered for the
    org."""
    validation_errors: list[dict[str, Any]] | None = Field(None, alias="validationErrors")
    """The singleton 400's rebuild kit, carried on a refused item exactly as
    ``POST /v1/records`` carries it in its error body: what the schema refused.
    With ``schema_url``, ``record_type``, ``required_fields``,
    ``optional_fields`` and ``example_payload``, enough to resend the item
    rebuilt rather than guessed."""
    schema_url: str | None = Field(None, alias="schemaUrl")
    record_type: str | None = Field(None, alias="recordType")
    required_fields: list[str] | None = Field(None, alias="requiredFields")
    optional_fields: list[str] | None = Field(None, alias="optionalFields")
    example_payload: dict[str, Any] | None = Field(None, alias="examplePayload")


class BulkCreateSummary(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    total: int
    succeeded: int
    failed: int
    replayed: int | None = None
    """Items answered as ``replayed`` (also counted in ``succeeded``)."""


class BulkCreateResult(BaseModel):
    """Response envelope from POST /v1/records/bulk."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    results: list[BulkCreateResultItem] = Field(
        default_factory=list[BulkCreateResultItem]
    )
    summary: BulkCreateSummary


class CompletionSettlementSignal(BaseModel):
    """The auto-gate's inline settlement decision on a Completion. A
    leaner projection than ``SettlementSignalSummary`` (no federation delivery
    state), carrying just the gate outcome the caller needs at completion time."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    recommendation: Literal["SETTLE", "HOLD", "RELEASE"]
    """The gate decision in GET /v1/records vocabulary: SETTLE, HOLD, or RELEASE."""
    outcome: Literal["accept", "reject"]
    """Server verdict that drove the recommendation."""
    reason_code: str | None = Field(None, alias="reasonCode")
    """Discriminator code (same as the settlement webhook), e.g. ``AUTO_SETTLE``, or
    ``AUTO_SETTLE_WITHIN_TOLERANCE`` when the gate cleared only via a
    non-zero tolerance band rather than the base criteria threshold. None when not classifiable."""


class Completion(BaseModel):
    """A Completion: structured evidence submitted by a performer."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    """Unique completion ID."""
    record_id: str = Field(alias="recordId")
    """Record this completion is for."""
    agent_id: str | None = Field(alias="agentId")
    """Agent that submitted the completion. None on the completion the Server
    synthesizes for a delegation parent when its children's failure rollup is
    held for the principal's verdict (``rollup_synthesized`` is True); every
    agent-submitted completion carries one."""
    rollup_synthesized: bool | None = Field(None, alias="rollupSynthesized")
    """True on a completion the Server wrote for a delegation parent from its
    children's failure rollup rather than one an agent submitted. A principal
    cannot accept it: reject, then revise and resubmit."""
    evidence: dict[str, Any]
    """Evidence of completion."""
    evidence_hash: str | None = Field(None, alias="evidenceHash")
    """SHA-256 hash of the evidence payload."""
    structural_validation: StructuralValidation | None = Field(
        None, alias="structuralValidation"
    )
    """Structural validation result: ACCEPTED, INVALID, or WARNING."""
    warnings: list[Any] | None = None
    """Validation warnings."""
    record_status: RecordStatus | str | None = Field(None, alias="recordStatus")
    """Record status after completion submission."""
    verdict: Verdict | None = None
    """The auto gate's verdict on this completion, ``accept`` or ``reject``, in
    the same vocabulary as the Record's ``verdict``. Set on the submit response
    when the gate ran inline (auto mode, cleartext), and on an idempotent replay
    of the same ``idempotency_key``. None in principal mode (read the verdict on
    the Record), on encrypted Records, when the gate had not finished by the time the
    response was sent, and on reads of a completion."""
    last_verdict_reason: str | None = Field(None, alias="lastVerdictReason")
    """Reason attached to the most recent verdict, or None."""
    settlement_signal: CompletionSettlementSignal | None = Field(
        None, alias="settlementSignal"
    )
    """The auto-gate's settle/hold/reject decision, surfaced inline so the caller learns the
    outcome at completion time without a follow-up GET. ``structural_validation ==
    'ACCEPTED'`` means only the body parsed; this field carries the gate's decision. None when
    the gate did not render inline (encrypted Records, principal-mode held at PENDING_VERDICT,
    or the inline run was skipped); read ``record_status`` and ``records.get(id)`` in that case."""
    validation_errors: list[Any] | None = Field(None, alias="validationErrors")
    """Schema validation errors, if any."""
    produced_by: ProducedBy | None = Field(None, alias="producedBy")
    """What produced this completion, as asserted at submit, or None when not sent."""
    idempotency_key: str | None = Field(None, alias="idempotencyKey")
    """Client-supplied idempotency key."""
    created_at: str = Field(alias="createdAt")
    """ISO 8601 creation timestamp."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after completion submission."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this response logged,
    present only when an org admin read a Record it is not a party to. Verify
    it against a signed checkpoint with
    ``audit.org_reads_checkpoints.proof(checkpoint_id, leaf_index)``."""


class GateEvaluationResult(BaseModel):
    """Result of an on-demand gate evaluation (POST /v1/records/{id}/evaluate)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    completions: list[dict[str, Any]] = Field(default_factory=list[dict[str, Any]])
    overall_status: str = Field(alias="overallStatus")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after evaluation."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this call logged, when
    an org admin evaluated a Record it is not a party to."""


DisputeStatus = Literal[
    "EVIDENCE_WINDOW",
    "PENDING_RESOLUTION",
    "RESOLVED",
    "WITHDRAWN",
]
"""Lifecycle status of a dispute.

This is the full set the Server serves, and the set every dispute-status filter
validates against. ``EVIDENCE_WINDOW`` takes evidence until the dispute's
``evidence_window_closes_at``; ``PENDING_RESOLUTION`` is that window closed and
the dispute waiting on the record principal to render an outcome through
:meth:`~agledger.resources.disputes.DisputesResource.resolve`; ``RESOLVED`` and
``WITHDRAWN`` are terminal. The Server writes a transient ``OPENED`` inside the
transaction that opens a dispute and never commits a row at it, so it is not
externally observable and is not a member here.

There is no tier ladder: ``TIER_2_REVIEW``, ``ESCALATED`` and
``TIER_3_ARBITRATION`` are not values the Server serves or any filter accepts.
A dispute that would have escalated sits at ``PENDING_RESOLUTION``.

Models widen this to ``DisputeStatus | str`` where the value is read off a
response, so a status added by a newer Server parses rather than raising.
"""

DisputeStatusFilter = DisputeStatus
"""The dispute statuses a status FILTER accepts. See :data:`RecordStatusFilter`."""

DisputeOutcome = Literal["UPHELD", "OVERTURNED"]
"""The rendering a principal sends to
:meth:`~agledger.resources.disputes.DisputesResource.resolve`.

``UPHELD`` leaves the disputed verdict standing and returns the record to
exactly the status it held before the dispute, with no Settlement Signal.
``OVERTURNED`` says the disputed verdict does not stand: a record whose
pre-dispute status was FAILED settles at FULFILLED with the verdict re-rendered
as ``accept``, one already FULFILLED or REMEDIATED is restored to that terminal,
and a RELEASE Settlement Signal follows carrying reason code
``DISPUTE_OVERTURNED``.

The rendering is the caller's. AGLedger holds and serves the signed decision and
never makes it."""

DisputeGrounds = (
    Literal[
        "equivalent_item",
        "fraudulent_completion",
        "record_ambiguity",
        "pricing_dispute",
        "quality_issue",
        "verdict_disagreement",
        "other",
    ]
    | str
)
"""The grounds a dispute is opened on. Opening one is a strict enum on the route,
so another value is a 400; the ``| str`` keeps a ground a newer Server adds
parseable on ``Dispute.grounds``."""

EvidenceType = (
    Literal["screenshot", "external_lookup", "document", "communication", "other"] | str
)
"""The kind of evidence submitted on a dispute. A strict enum on the submit
route; open with ``| str`` so a kind a newer Server adds is not a typing break."""

DisputeProtocolAction = Literal["opened", "resolved", "withdrawn"]
"""The ``action`` of a federation dispute-protocol message, lowercase and past
tense, unlike :data:`DisputeGrounds` and :data:`DisputeStatus`. Closed: the
route declares a strict enum, so anything else is a 400."""


class Dispute(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    record_id: str = Field(alias="recordId")
    initiated_by_role: str = Field(alias="initiatedByRole")
    initiated_by_id: str = Field(alias="initiatedById")
    grounds: DisputeGrounds
    context: str | None = None
    status: DisputeStatus | str
    outcome: str | None = None
    resolution_rationale: str | None = Field(None, alias="resolutionRationale")
    evidence_window_closes_at: str | None = Field(None, alias="evidenceWindowClosesAt")
    created_at: str = Field(alias="createdAt")
    resolved_at: str | None = Field(None, alias="resolvedAt")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after dispute operations."""


class DisputeEvidence(BaseModel):
    """A single piece of evidence submitted on a dispute."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    dispute_id: str = Field(alias="disputeId")
    evidence_type: str = Field(alias="evidenceType")
    payload: dict[str, Any]
    payload_hash: str = Field(alias="payloadHash")
    """Hex sha256 over the canonical evidence payload."""
    submitted_by_id: str = Field(alias="submittedById")
    submitted_by_role: str = Field(alias="submittedByRole")
    created_at: str = Field(alias="createdAt")


class DisputeResponse(BaseModel):
    """Response envelope from GET /v1/records/{id}/dispute: includes both dispute and evidence."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    dispute: Dispute
    evidence: list[DisputeEvidence] = Field(default_factory=list[DisputeEvidence])
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls on the dispute, on the envelope rather than on
    ``dispute``."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this call logged, when
    an org admin read a dispute on a Record it is not a party to."""


WebhookEventType = (
    Literal[
        # Wildcard: subscribe to every event type
        "*",
        # Record lifecycle
        "record.created",
        "record.recorded",
        "record.registered",
        "record.activated",
        "record.completion_submitted",
        "record.completion_invalid",
        "record.gate_complete",
        # Principal-mode record held at PROCESSING awaiting the principal verdict;
        # payload carries the completionId to verdict against plus the Server/rollup
        # advisory result.
        "record.gate_held",
        "record.fulfilled",
        "record.failed",
        "record.expired",
        "record.cancelled",
        # Agent-to-agent
        "record.proposed",
        "record.proposal_accepted",
        "record.proposal_rejected",
        "record.delegated",
        "record.revision_requested",
        # Cascading gate
        "cascading.gate.complete",
        # EU AI Act compliance filings
        "record.ai_impact_assessment_filed",
        "record.compliance_attestation_filed",
        # Settlement & disputes
        "signal.emitted",
        "signal.received",
        "dispute.opened",
        "dispute.resolved",
        "dispute.withdrawn",
        # Federation
        "federation.record.state_changed",
        "federation.settlement.signal",
        "federation.dispute",
        # Federation-projected lifecycle (thin federation payload shape, distinct
        # from the local-shape "record.<state>" events)
        "record.federation_activated",
        "record.federation_fulfilled",
        "record.federation_failed",
        "record.federation_remediated",
        "record.federation_recorded",
        "record.federation_cancelled",
        "record.federation_expired",
        "record.federation_proposal_rejected",
        "record.federation_declined",
        # Performer hands work back, or answers a notarized record
        "record.declined",
        "record.performer_responded",
        # Entity references
        "record.reference_added",
        "agent.reference_added",
        # Permits
        "record.permit_requested",
        "record.permit_approved",
        "record.permit_denied",
        "record.permit_revoked",
        "record.permit_redeemed",
    ]
    | str
)
"""Exactly the set of event types ``webhooks.create()`` can subscribe to: the
``POST /v1/webhooks`` ``eventTypes`` enum plus the ``"*"`` wildcard.

``record.released``, ``dispute.evidence_window_closed`` and the two
``system.*`` types are NOT here: they are persisted-event/replay surface only,
queryable through :data:`EventType` but rejected 400 by ``POST /v1/webhooks``.
Settlement outcomes reach webhooks via ``signal.emitted``/``signal.received``,
not per-variant types."""

EventType = Literal[
    # Record lifecycle
    "record.created",
    "record.recorded",
    "record.registered",
    "record.activated",
    "record.completion_submitted",
    "record.completion_invalid",
    "record.gate_complete",
    "record.gate_held",
    "record.fulfilled",
    "record.failed",
    "record.expired",
    "record.cancelled",
    # Agent-to-agent
    "record.proposed",
    "record.proposal_accepted",
    "record.proposal_rejected",
    "record.delegated",
    "record.revision_requested",
    # Cascading gate
    "cascading.gate.complete",
    # EU AI Act compliance filings
    "record.ai_impact_assessment_filed",
    "record.compliance_attestation_filed",
    # Settlement & disputes
    "signal.emitted",
    "signal.received",
    "record.released",
    "dispute.opened",
    "dispute.evidence_window_closed",
    "dispute.resolved",
    "dispute.withdrawn",
    # Server-internal failures: follow-on work the Server could not start.
    # Queryable here only, and the reason a record can sit at PROCESSING with
    # nothing wrong on the record itself.
    "system.cascading_gate_enqueue_failed",
    "system.verification_enqueue_failed",
    # Federation
    "federation.record.state_changed",
    "federation.settlement.signal",
    "federation.dispute",
    # Federation-projected lifecycle
    "record.federation_activated",
    "record.federation_fulfilled",
    "record.federation_failed",
    "record.federation_remediated",
    "record.federation_recorded",
    "record.federation_cancelled",
    "record.federation_expired",
    "record.federation_proposal_rejected",
    "record.federation_declined",
    # Performer hands work back, or answers a notarized record
    "record.declined",
    "record.performer_responded",
    # Entity references
    "record.reference_added",
    "agent.reference_added",
    # Permits
    "record.permit_requested",
    "record.permit_approved",
    "record.permit_denied",
    "record.permit_revoked",
    "record.permit_redeemed",
]
"""The full ``GET /v1/events`` ``eventType`` query enum: a deliberate superset
of :data:`WebhookEventType`. Types queryable here but not subscribable there
(``record.released``, ``dispute.evidence_window_closed`` and the two
``system.*`` types) are persisted-event/replay surface only. No ``"*"``: that
is a subscription wildcard, not a queryable event type.

The query refuses any other value with a 400 that lists ``allowedValues``.
``record.settled`` is not a query value: ask for ``record.fulfilled``, the
persisted type, or ``signal.emitted`` for every settlement-signal variant."""


WebhookSigningAlg = Literal[
    "hmac", "ed25519", "ecdsa-p256-sha256", "ecdsa-p384-sha384", "ml-dsa-65", "ml-dsa-87"
]
"""How a webhook subscription's deliveries are signed: ``hmac`` with a shared
secret, or RFC 9421 under the Server's active vault key, named for that key's
algorithm. From Server 4.0.0 that key is ML-DSA-87 (``ml-dsa-87``, the
default), ES384 (``ecdsa-p384-sha384``, what a FIPS-mode Server generates) or
ML-DSA-65 (``ml-dsa-65``). ``ed25519`` and ``ecdsa-p256-sha256`` name the keys
a Server before 4.0.0 signed with; a Server from 4.0.0 reports one only on a
subscription created under such a key while it has no vault key loaded. The
create route accepts
only the active key's name (anything else is a 422), so read
``capabilities.signingAlgorithms`` from ``GET /v1/conformance`` rather than
assuming one. Closed: a value outside this set is a 400.
``Webhook.signing_alg`` widens it with ``| str`` because it is read off a
response."""


class Webhook(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    url: str
    event_types: list[str] | None = Field(None, alias="eventTypes")
    record_types: list[str] | None = Field(None, alias="recordTypes")
    """Record-type filter for record-scoped events. ``["*"]`` means all
    record types (wildcard sentinel); any other list means record events are
    delivered ONLY for the listed types (fail-closed). ``None`` = no filter."""
    is_active: bool = Field(alias="isActive")
    is_paused: bool | None = Field(None, alias="isPaused")
    owner_deactivated: bool | None = Field(None, alias="ownerDeactivated")
    """True when the agent or org that owns the subscription was deactivated, which stops its deliveries."""
    format: str = "standard"
    signing_alg: WebhookSigningAlg | str | None = Field(None, alias="signingAlg")
    """Delivery signing scheme: ``hmac`` (shared secret), or RFC 9421 under the
    vault key, named for its algorithm (see :data:`WebhookSigningAlg`).

    Verify RFC 9421 deliveries with ``verify_rfc9421`` from ``agledger.webhooks``.
    """
    secret: str | None = Field(None, repr=False)
    """Only present on creation/rotation of an ``hmac`` subscription (one-time). Absent on an RFC 9421 one."""
    secret_grace_active: bool | None = Field(None, alias="secretGraceActive")
    """Whether a secret grace period is active after rotation."""
    secret_grace_expires_at: str | None = Field(None, alias="secretGraceExpiresAt")
    """When the secret grace period expires (ISO 8601), or None."""
    circuit_state: Literal["closed", "open", "half_open"] | None = Field(
        None, alias="circuitState"
    )
    """Circuit breaker state: closed (healthy), open (stopped), half_open (testing)."""
    consecutive_failures: int | None = Field(None, alias="consecutiveFailures")
    """Number of consecutive delivery failures."""
    last_successful_at: str | None = Field(None, alias="lastSuccessfulAt")
    """Last successful delivery timestamp (ISO 8601), or None."""
    last_failure_at: str | None = Field(None, alias="lastFailureAt")
    """Last failed delivery timestamp (ISO 8601), or None."""
    managed_by: str | None = Field(None, alias="managedBy")
    """``provisioning`` when this subscription is declared in the operator's
    provisioning config, or None when it was created through the API. A
    provisioning-managed subscription is refused on delete with a 409
    (:class:`~agledger.ConflictError`): remove it from the config and reload
    provisioning instead."""
    created_at: str = Field(alias="createdAt")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after webhook creation."""


class VerdictSignature(BaseModel):
    """The signature on a verdict sent with ``signature_meaning``. Every field
    but ``meaning`` comes from the credential, not the request."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    meaning: SignatureMeaning | str
    """What the signer means by signing, as sent."""
    signer_name: str = Field(alias="signerName")
    """The printed name the IdP asserted for the signer."""
    signer_iss: str = Field(alias="signerIss")
    """The IdP that authenticated the signer."""
    signer_sub: str = Field(alias="signerSub")
    """The signer's subject at that IdP. With ``signer_iss``, the identity the
    signature is bound to."""
    signed_at: str = Field(alias="signedAt")
    """Server time of the signature, equal to ``reported_at``."""


class VerdictResult(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    completion_id: str = Field(alias="completionId")
    verdict: Verdict
    recommendation: SettlementSignal
    record_status: RecordStatus | str | None = Field(None, alias="recordStatus")
    """Record status after the verdict settled: FULFILLED (accept) or FAILED (reject),
    same vocabulary as the Record GET. Surfaced inline so the caller learns
    where the Record landed without a follow-up fetch."""
    reporter_type: str = Field(alias="reporterType")
    """The verdict channel: ``principal``, a principal-side verdict rather than
    the Server's. ``reporter_role`` says who on that side rendered it."""
    reporter_role: Literal["principal", "org-admin"] | str | None = Field(
        None, alias="reporterRole"
    )
    """``principal`` when the principal agent rendered the verdict, ``org-admin``
    when an admin key in the Record's org rendered it on the principal's
    behalf."""
    reported_at: str = Field(alias="reportedAt")
    signature: VerdictSignature | None = None
    """The electronic signature this verdict carries, or None when it was sent
    without ``signature_meaning``. Sealed on the OUTCOME_REPORTED chain entry."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls after submitting the verdict."""


class VerdictStatistics(BaseModel):
    """Own verdict-distribution counters from /v1/records/me/verdict-statistics, decomposed by the
    calling agent's structural role on each counterparty pair (asPrincipal / asPerformer)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    agent_id: str = Field(alias="agentId")
    as_principal: dict[str, Any] = Field(default_factory=dict, alias="asPrincipal")
    as_performer: dict[str, Any] = Field(default_factory=dict, alias="asPerformer")


ComplianceRecordType = (
    Literal[
        "workplace_notification",
        "affected_persons",
        "input_data_quality",
        "fundamental_rights_impact_assessment",
    ]
    | str
)
"""The kind of EU AI Act attestation a compliance record holds. The create route
declares these four as a strict enum, so another value is a 400 there; the
``| str`` keeps a kind a newer Server adds parseable on a read."""


class ComplianceRecord(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    record_id: str = Field(alias="recordId")
    org_id: str = Field(alias="orgId")
    record_type: ComplianceRecordType = Field(alias="recordType")
    attestation: dict[str, Any]
    attested_by: str = Field(alias="attestedBy")
    attested_at: str = Field(alias="attestedAt")
    created_at: str = Field(alias="createdAt")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls, on the write that returns this."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this call logged, when
    an org admin read a Record it is not a party to."""


class AuditExportEntry(BaseModel):
    """Per-record audit-vault entry as it lands on the wire."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    chain_position: int | None = Field(None, alias="chainPosition")
    """Per-record monotonic chain position (1-indexed)."""
    created_at: str | None = Field(None, alias="createdAt")
    """Entry timestamp."""
    record_id: str | None = Field(None, alias="recordId")
    actor_id: str | None = Field(None, alias="actorId")
    actor_role: str | None = Field(None, alias="actorRole")
    actor_owner_id: str | None = Field(None, alias="actorOwnerId")
    """Owner id of the API key: org id (admin), agent id (agent), or platform sentinel."""
    actor_display_name: str | None = Field(None, alias="actorDisplayName")
    """Human-readable label for the actor owner. Display PROJECTION: NOT signature-covered."""
    actor_owner_type: str | None = Field(None, alias="actorOwnerType")
    """Owner table discriminator (``agent`` / ``org`` / ``platform``); pairs with ``actor_owner_id``."""
    actor_oidc_iss: str | None = Field(None, alias="actorOidcIss")
    actor_oidc_sub: str | None = Field(None, alias="actorOidcSub")
    actor_oidc_synthesized: bool | None = Field(None, alias="actorOidcSynthesized")
    entry_type: str = Field(alias="entryType")
    human_readable_label: str | None = Field(None, alias="humanReadableLabel")
    """Auditor-readable label for ``entry_type`` (e.g. RECORD_STATE_CHANGE → "Record state
    transitioned"). Display PROJECTION: NOT signature-covered; the canonical machine-readable name
    stays in ``entry_type``. Replaced the pre-launch ``description`` placeholder (Server v0.26.x+)."""
    payload: dict[str, Any]
    evidence: dict[str, Any] | None = None
    """Completion evidence body, present only when the export was fetched with
    ``evidence=True`` AND this is a COMPLETION_SUBMITTED entry. UNSIGNED
    projection: the chain binds it by hash only: recompute SHA-256 over the RFC 8785
    (JCS) canonicalization of this object and compare against ``payload.evidenceHash``.
    Encrypted-mode records inline the stored ciphertext envelope."""
    integrity: dict[str, Any]
    """``payloadHash``, ``previousHash``, ``coseSign1``, ``signingKeyId``,
    ``valid``, and where they apply ``receipt``, ``contentBinding``,
    ``schemaBinding`` and ``batch``: on an entry a signed batch head covers,
    ``{batchId, leafIndex, treeSize, auditPath}``, its inclusion proof under
    the head in ``export_metadata.batch_heads``."""


AuditChainIntegrityReasonCode = (
    Literal[
        "chain_broken_at",
        # The record exists but its chain holds no entries. Every creation
        # path appends an entry in the same transaction as the record, so an
        # empty chain is every entry gone, not a record that was never chained.
        # Reported rather than passed as trivially valid.
        "audit_vault_empty",
        "audit_vault_row_missing_for_checkpoint",
        "checkpoint_hash_mismatch",
        # A checkpoint's own signature did not verify / it names a key the
        # registry cannot resolve / its signed claims do not match the row it
        # covers. The entry chain can be intact while its anchoring is not.
        "checkpoint_signature_invalid",
        "checkpoint_key_unknown",
        "checkpoint_claim_mismatch",
        # A checkpoint signed under a key no signed key statement links to a
        # key the Server trusts from outside its database.
        "checkpoint_key_unanchored",
        # The checkpoint's signature verifies, but the database wrote it before
        # the activatedAt (after the retiredAt) published for its key: the same
        # window rule as key_not_yet_active / key_expired for an entry. A
        # checkpoint a VAULT_DISTRUSTED_KEYS key signed inside what that entry
        # and the trusted retirement account for is no finding and never
        # evidence; the chain is judged against the newest checkpoint that is
        # not one.
        "checkpoint_key_not_yet_active",
        "checkpoint_key_expired",
        # More than 1000 such accounted checkpoints sit above the newest one
        # that is not, so the chain is reported rather than judged.
        "checkpoint_accounted_run_exceeded",
        "payload_drift",
        "oidc_actor_drift",
        "cert_actor_drift",
        # The cert row's expires_at is no longer the instant the entry sealed.
        # Written once at issuance and never rewritten, so a divergence is an
        # out-of-band edit, and widening it is how an entry outside the real
        # window is made to pass the expiry check.
        "cert_window_drift",
        "cert_expired",
        "cert_missing",
        "agent_signature_invalid",
        # API v1.3.2: the vault fails closed on per-entry signature
        # verification: signature did not verify / signing key unresolvable /
        # the key recorded beside the entry differs from the signed kid.
        "signature_invalid",
        "signing_key_unknown",
        "signing_key_drift",
        # Batched signing cadence: an entry written with a batch marker and no
        # signature of its own that no signed batch head covers past the grace
        # period / whose batch leaf names a different entry hash / whose
        # covering batch head does not verify.
        "batch_unattested",
        "batch_leaf_mismatch",
        "batch_head_invalid",
        # The entry is unsigned where the install could not have written it
        # unsigned: after a signed entry in the same chain, or at or after the
        # earliest activatedAt in the key registry. A checkpoint written
        # unsigned from that instant on is checkpoint_unsigned.
        "signature_missing",
        "checkpoint_unsigned",
        # The entry falls outside its signing key's published window, or the
        # key was never published: signed after retiredAt / stamped before
        # activatedAt / resolved to a key absent from /v1/verification-keys.
        # The signature may be good; the key's right to have signed then is not.
        "key_expired",
        "key_not_yet_active",
        "signing_key_unpublished",
        # The registry holds the key, but no signed key statement links it to
        # a key the Server trusts from outside its database (the key it signs
        # with, its predecessor, or a configured trust anchor). A database
        # writer can insert a key row; it cannot produce the statement.
        "signing_key_unanchored",
        # Signed under a COSE algorithm this Server build cannot verify. Not a
        # tamper signal: check minVerifierVersion on the key.
        "unsupported_algorithm",
        # Signed by a key the operator listed as distrusted on the Server before a
        # key the Server trusts retired it. Accounted for (a vault scan lists it
        # under distrustedEntries, not as a break) but never verified.
        "signing_key_distrusted",
        # Every entry verified, and the signing-key material the export carries
        # does not verify as a set, so every offline verifier fails it. A vault
        # scan's keyRegistry block names each finding and its remedy.
        "signing_key_material_invalid",
        # Content bindings: an entry that signs a content hash for a row (an AI
        # impact assessment or compliance record), and a signed schemaRef.
        "content_field_drift",
        "content_hash_mismatch",
        "content_row_missing",
        "content_row_record_mismatch",
        "content_row_unsigned",
        "schema_ref_drift",
        # The row's actor columns do not match the actor the entry signs.
        "actor_drift",
    ]
    | str
)
"""Why a Record's hash chain failed verification: ``chainIntegrityReason`` on
the audit export, top level and under ``exportMetadata``.

Open with ``| str`` because this is read off a response: the Server has added
members here several times, and a closed ``Literal`` made every export
carrying a new one fail to parse rather than surface it. The wire value is
nullable; fields type it ``AuditChainIntegrityReasonCode | None``."""


AuditChainFailureCode = (
    Literal[
        "previous_hash_mismatch",
        "payload_hash_mismatch",
        "checkpoint_anchor_mismatch",
        "audit_vault_truncated",
        "payload_drift",
        "oidc_actor_drift",
        "cert_actor_drift",
        "cert_window_drift",
        "cert_expired",
        "cert_missing",
        "agent_signature_invalid",
        "signature_invalid",
        "signing_key_unknown",
        "signing_key_drift",
        # Batched signing cadence: an entry written with a batch marker and no
        # signature of its own that no signed batch head covers past the grace
        # period / whose batch leaf names a different entry hash / whose
        # covering batch head does not verify.
        "batch_unattested",
        "batch_leaf_mismatch",
        "batch_head_invalid",
        "signature_missing",
        # The entry falls outside its signing key's published window, or the
        # key was never published: signed after retiredAt / stamped before
        # activatedAt / resolved to a key absent from /v1/verification-keys.
        # The signature may be good; the key's right to have signed then is not.
        "key_expired",
        "key_not_yet_active",
        "signing_key_unpublished",
        "signing_key_unanchored",
        "unsupported_algorithm",
        "signing_key_distrusted",
        # Content bindings: an entry that signs a content hash for a row (an AI
        # impact assessment or compliance record), and a signed schemaRef.
        "content_field_drift",
        "content_hash_mismatch",
        "content_row_missing",
        "content_row_record_mismatch",
        "content_row_unsigned",
        "schema_ref_drift",
        # The row's actor columns do not match the actor the entry signs.
        "actor_drift",
    ]
    | str
)
"""The failure mode inside ``chainIntegrityDetail.failure``. Same meanings as
:data:`AuditChainIntegrityReasonCode`, and open for the same reason."""


class AuditChainIntegrityDetail(BaseModel):
    """Localizes a chain-integrity failure. Null on a clean chain."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    broken_at_position: int | None = Field(None, alias="brokenAtPosition")
    broken_at_entry_id: str | None = Field(None, alias="brokenAtEntryId")
    expected_previous_hash: str | None = Field(None, alias="expectedPreviousHash")
    actual_previous_hash: str | None = Field(None, alias="actualPreviousHash")
    expected_payload_hash: str | None = Field(None, alias="expectedPayloadHash")
    actual_payload_hash: str | None = Field(None, alias="actualPayloadHash")
    failure: AuditChainFailureCode | None = None
    content_row_id: str | None = Field(None, alias="contentRowId")
    """On a content-binding failure: the row's id, or None when the row is missing."""
    content_row_kind: Literal["ai_impact_assessment", "compliance_record"] | None = Field(
        None, alias="contentRowKind"
    )
    """On a content-binding failure: which kind of content row the entry names."""
    content_row_record_id: str | None = Field(None, alias="contentRowRecordId")
    """On a content-binding failure: the Record the content row belongs to."""
    drift_fields: list[str] | None = Field(None, alias="driftFields")
    """On ``content_field_drift``: the fields of the row that differ from the signed content."""
    signed_content_hash: str | None = Field(None, alias="signedContentHash")
    """On a content-binding failure: the content hash the entry signs."""
    stored_content_hash: str | None = Field(None, alias="storedContentHash")
    """On a content-binding failure: the hash the stored row hashes to, None when none is stored."""


class AuditSignatureCoverage(BaseModel):
    """Per-entry signature coverage on the export envelope."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    signed: int
    unsigned: int
    total: int
    pending_batch: int | None = Field(None, alias="pendingBatch")
    """Entries written under the batched signing cadence that no signed batch
    head covers yet. None from a Server older than 4.0.0."""


class VaultBatchHead(BaseModel):
    """A signed batch head: one signature over a Merkle root of the entries a
    Server on the batched signing cadence wrote without a signature of their
    own. ``coseSign1`` verifies under the key ``signingKeyId`` names; each
    covered entry carries its ``batch`` inclusion proof under ``integrity``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    signing_key_id: str = Field(alias="signingKeyId")
    cose_sign1: str = Field(alias="coseSign1")
    """Base64 COSE_Sign1 of the batch head."""
    created_at: str = Field(alias="createdAt")


class VaultHistorySealLeaf(BaseModel):
    """One chain's tip as a history seal holds it."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    chain_key: str = Field(alias="chainKey")
    """A record id, the platform-ops sentinel
    ``00000000-0000-0000-0000-000000000000``, or a schema chain's derived key."""
    chain_position: int = Field(alias="chainPosition")
    """The tip's chain position at the retirement."""
    entry_hash: str = Field(alias="entryHash")
    """The tip entry's ``payloadHash``, hex."""


class VaultHistorySeal(BaseModel):
    """A history seal (``GET /v1/audit-vault/history-seals``): one ML-DSA
    signature over an RFC 9162 Merkle root of every chain's tip, written when a
    vault key of another algorithm (Ed25519, ES256 or ES384) is retired by a
    process signing with ML-DSA. One seal per retired key."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    retired_key_id: str = Field(alias="retiredKeyId")
    """The classical key whose retirement wrote this seal."""
    signing_key_id: str = Field(alias="signingKeyId")
    """The ML-DSA key that signed it."""
    tree_size: int = Field(alias="treeSize")
    root_hash: str = Field(alias="rootHash")
    """The Merkle root the signed head carries, hex."""
    cose_sign1: str = Field(alias="coseSign1")
    """Base64 COSE_Sign1 (cty ``application/vnd.agledger.history-seal+cbor``)."""
    created_at: str = Field(alias="createdAt")


class AuditExportHistorySealProof(BaseModel):
    """The exported chain's leaf in a history seal and its inclusion proof."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    leaf: VaultHistorySealLeaf
    leaf_index: int = Field(alias="leafIndex")
    audit_path: list[str] = Field(alias="auditPath")


class AuditExportHistorySeal(VaultHistorySeal):
    """A history seal as an audit export carries it, with the exported chain's
    proof."""

    proof: AuditExportHistorySealProof | None = None
    """The exported chain's leaf and inclusion proof, or None when the seal
    holds no leaf for this chain."""


class VaultHistorySealList(BaseModel):
    """``GET /v1/audit-vault/history-seals``: every seal the Server holds. The
    list is complete, so it has no cursor."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    data: list[VaultHistorySeal]
    total: int


class VaultHistorySealProof(BaseModel):
    """``GET /v1/audit-vault/history-seals/{sealId}/proof``: that one chain's
    tip at the retirement is a leaf of the seal's signed root.

    Check it offline: the leaf data is 56 bytes (the chain key as its 16 uuid
    bytes, ``chain_position`` as an unsigned 64-bit big-endian integer, then
    the 32 bytes of ``entry_hash``); the leaf hash is SHA-256(0x00 || leaf
    data) and interior nodes SHA-256(0x01 || left || right) (RFC 9162 section
    2.1.1). Fold ``audit_path`` with ``leaf_index`` and ``tree_size`` per RFC
    9162 section 2.1.3.2, compare with ``root_hash``, and confirm
    ``root_hash`` is the root the seal's signed head carries. Then confirm the
    chain's entry at ``leaf.chain_position`` hashes to ``leaf.entry_hash``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    seal_id: str = Field(alias="sealId")
    tree_size: int = Field(alias="treeSize")
    leaf_index: int = Field(alias="leafIndex")
    leaf: VaultHistorySealLeaf
    audit_path: list[str] = Field(alias="auditPath")
    root_hash: str = Field(alias="rootHash")


class CheckpointEvidenceCheckpoint(BaseModel):
    """The newest signed checkpoint covering a chain, as an audit export carries it."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    chain_position: int = Field(alias="chainPosition")
    chain_tip_hash: str = Field(alias="chainTipHash")
    signing_key_id: str | None = Field(None, alias="signingKeyId")
    created_at: str = Field(alias="createdAt")
    cose_sign1: str = Field(alias="coseSign1")
    """Base64 COSE_Sign1 of the checkpoint."""
    cose_sign1_sha256: str = Field(alias="coseSign1Sha256")
    envelope_verified: bool = Field(alias="envelopeVerified")
    """Whether the Server verified the checkpoint's envelope when it read it."""
    envelope_finding: str | None = Field(None, alias="envelopeFinding")
    """Why the envelope did not verify, or None when it did."""


class CheckpointEvidenceAnchor(BaseModel):
    """The external anchor of the checkpoint, as an audit export carries it."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    instance_id: str | None = Field(None, alias="instanceId")
    chain_prefix: str | None = Field(None, alias="chainPrefix")
    object_key: str | None = Field(None, alias="objectKey")
    document_version: int = Field(alias="documentVersion")
    pending: bool
    """True while the anchor has not been written yet."""
    pending_since: str | None = Field(None, alias="pendingSince")
    pending_attempts: int = Field(alias="pendingAttempts")


class CheckpointEvidenceCoveredRange(BaseModel):
    """A range of chain positions an acknowledged rewind covers, and its finding."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    lo: int
    hi: int
    finding: str


class CheckpointEvidenceRewind(BaseModel):
    """An acknowledged chain rewind whose findings the chain's coverage depends on."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    entry_id: str = Field(alias="entryId")
    chain_position: int = Field(alias="chainPosition")
    created_at: str = Field(alias="createdAt")
    signing_key_id: str | None = Field(None, alias="signingKeyId")
    cose_sign1: str = Field(alias="coseSign1")
    covered_ranges: list[CheckpointEvidenceCoveredRange] = Field(alias="coveredRanges")


class CheckpointEvidence(BaseModel):
    """The signed checkpoint and external anchor that cover a chain, as read at
    export time, and how far they reach (``exportMetadata.checkpointEvidence``
    on an audit export). ``coverage`` says whether the chain's tip is inside
    the newest checkpoint; ``uncovered_entries`` counts the entries after it."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    version: int
    chain_key: str = Field(alias="chainKey")
    evidence_read_at: str = Field(alias="evidenceReadAt")
    anchors_judged_through_iat: int = Field(alias="anchorsJudgedThroughIat")
    coverage: CheckpointCoverage
    last_entry_position: int | None = Field(None, alias="lastEntryPosition")
    covered_through_position: int | None = Field(None, alias="coveredThroughPosition")
    uncovered_from_position: int | None = Field(None, alias="uncoveredFromPosition")
    uncovered_entries: int = Field(alias="uncoveredEntries")
    checkpoint: CheckpointEvidenceCheckpoint | None = None
    anchor: CheckpointEvidenceAnchor | None = None
    acknowledged_rewinds: list[CheckpointEvidenceRewind] = Field(
        default_factory=list[CheckpointEvidenceRewind], alias="acknowledgedRewinds"
    )


class AuditExportMetadata(BaseModel):
    """Metadata envelope on a record audit export: mirrors TS RecordAuditExport.exportMetadata."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    org_id: str | None = Field(None, alias="orgId")
    type: str
    """Record Type identifier: a contract type registered for the org."""
    operating_mode: Literal["cleartext", "encrypted"] | None = Field(
        None, alias="operatingMode"
    )
    export_date: str = Field(alias="exportDate")
    total_entries: int = Field(alias="totalEntries")
    expected_entries: int | None = Field(None, alias="expectedEntries")
    chain_integrity: bool = Field(alias="chainIntegrity")
    chain_integrity_reason: AuditChainIntegrityReasonCode | None = Field(
        None, alias="chainIntegrityReason"
    )
    chain_integrity_detail: AuditChainIntegrityDetail | None = Field(
        None, alias="chainIntegrityDetail"
    )
    signature_coverage: AuditSignatureCoverage | None = Field(
        None, alias="signatureCoverage"
    )
    integrity_level: (
        Literal[
            "hash_chain_only",
            "hash_chain_partial_signatures",
            "hash_chain_and_signatures",
            "unverifiable_here",
            "invalid",
        ]
        | None
    ) = Field(None, alias="integrityLevel")
    export_format_version: str = Field(alias="exportFormatVersion")
    """`2.0`: the COSE_Sign1 export format."""
    canonicalization: str
    """`RFC8949-CDE`: deterministic CBOR per RFC 8949 §4.2.1."""
    signing_public_key: str | None = Field(None, alias="signingPublicKey")
    signing_public_keys: dict[str, str] | None = Field(None, alias="signingPublicKeys")
    signing_key_windows: dict[str, dict[str, Any]] | None = Field(
        None, alias="signingKeyWindows"
    )
    """keyId to ``{activatedAt, retiredAt}``, plus ``distrustedFrom`` on a key the
    operator distrusted: the input for the offline verifier's temporal
    key-validity check. Entries stay plain dicts, so a window is read with
    ``window.get("distrustedFrom")``."""
    signing_key_statements: dict[str, list[KeyStatement]] | None = Field(
        None, alias="signingKeyStatements"
    )
    """keyId to the signed statements that admit that key. Walk them from a key
    you pinned out of band to decide which keys to trust; the windows above are
    the values they sign. Only anchored keys appear in these maps."""
    anchored_from: str | None = Field(None, alias="anchoredFrom")
    """``sha256:<hex>`` of the SPKI of the key the exporting Server signs with,
    to compare against a pin taken out of band. Never a substitute for one."""
    schema_binding: RecordSchemaBinding | None = Field(None, alias="schemaBinding")
    """Whether the Record's signed ``schemaRef`` still matches the registration it names."""
    schema_ref: dict[str, str] | None = Field(None, alias="schemaRef")
    """The registration the creation entry signs (``publisher``, ``type``,
    ``version``, ``manifestDigest``; a field the Server could not resolve is
    absent), or None when it signs none."""
    checkpoint_evidence: CheckpointEvidence | None = Field(None, alias="checkpointEvidence")
    """The signed checkpoint and external anchor covering this chain, and how
    far they reach."""
    batch_heads: list[VaultBatchHead] | None = Field(None, alias="batchHeads")
    """The signed batch heads that cover this chain's batched entries. Absent
    when none does."""
    history_seals: list[AuditExportHistorySeal] | None = Field(None, alias="historySeals")
    """Every history seal the Server holds, each with this chain's leaf and
    inclusion proof. Present when the Server holds a seal."""


class VaultCheckpoint(BaseModel):
    """A row from GET /v1/audit-vault/checkpoints: signed Merkle anchor."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    #: The uuid this checkpoint is keyed to. Read ``chain`` before treating it
    #: as a record id: only ``chain == "record"`` rows point at a real record.
    #: On ``"schema"`` and ``"admin"`` it is a derived key that resolves to no
    #: record, and fetching it returns 404 by design.
    record_id: str = Field(alias="recordId")
    #: Which chain this row anchors (API v1.3.4). ``record`` is the
    #: per-record chain, ``schema`` an org's schema-registration chain
    #: (record-less), ``admin`` the platform-ops chain. All three are the same
    #: signed-checkpoint construction. None on a Server that predates the field.
    chain: VaultCheckpointChain | None = None
    chain_position: int = Field(alias="chainPosition")
    payload_hash: str = Field(alias="payloadHash")
    cose_sign1: str = Field(alias="coseSign1")
    signing_key_id: str | None = Field(None, alias="signingKeyId")
    created_at: str = Field(alias="createdAt")


class RecordAuditExport(BaseModel):
    """Audit export envelope returned by GET /v1/records/{id}/audit-export."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    export_metadata: AuditExportMetadata = Field(alias="exportMetadata")
    entries: list[AuditExportEntry] = Field(default_factory=list[AuditExportEntry])
    verification_guide: dict[str, Any] | None = Field(None, alias="verificationGuide")
    """How to verify this export offline, step by step. ``unsignedFields``
    names the fields in the export that no signature covers."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this export logged,
    when an org admin exported a Record it is not a party to."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls. The integrity fields the Server also mirrors
    at the top level are read from ``export_metadata``."""


class AuditStreamResult(BaseModel):
    """One page of ``GET /v1/siem/stream``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    events: list[dict[str, Any]] = Field(default_factory=list[dict[str, Any]])
    cursor: str | None = None
    """Resume position after the last row on this page, from the
    ``X-AGLedger-Stream-Cursor`` header, as ``<RFC 3339 instant>_<uuid>``. Send
    it back verbatim as ``cursor=`` to get the next page. ``None`` when the page
    is empty. Never split it: the row id half is what addresses a position
    inside a group of rows sharing one ``created_at``, and feeding the instant
    half back as ``since`` skips every other row in that group."""
    has_more: bool = Field(False, alias="hasMore")
    """Whether this page produced rows. On a cursor walk that is the only honest
    local signal: a short page is not the end of the stream (the Server holds
    rows back while a transaction that stamped them is still open), so page size
    says nothing. A zero-row page means this poll is exhausted; read
    ``holdback_seconds`` before concluding nothing has happened."""
    holdback_seconds: int | None = Field(None, alias="holdbackSeconds")
    """Whole seconds by which this page stops short of now, from the
    ``X-AGLedger-Stream-Holdback-Seconds`` header. ``0`` means the page runs up
    to the present. A large value means an empty page is not evidence that
    nothing has happened: keep the same cursor and keep polling. ``None`` when
    the header is absent."""


class OrgReadsCheckpoint(BaseModel):
    """Org-admin reads checkpoint (SCITT-style signed tree head).

    Wire fields per ``GET /v1/audit/org-reads/checkpoints``: the timestamp
    is ``checkpointAt`` (not ``createdAt``) and the signed envelope is
    ``coseSign1Base64`` (not ``sthBytes``/``signature``)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    org_id: str = Field(alias="orgId")
    tree_size: int = Field(alias="treeSize")
    root_hash: str = Field(alias="rootHash")
    checkpoint_at: str = Field(alias="checkpointAt")
    log_id: str | None = Field(None, alias="logId")
    cose_sign1_base64: str | None = Field(None, alias="coseSign1Base64")
    """Base64 of the canonical COSE_Sign1 (RFC 9052) envelope over the STH."""
    signing_key_id: str | None = Field(None, alias="signingKeyId")
    witness_signature: str | None = Field(None, alias="witnessSignature")
    witness_key_id: str | None = Field(None, alias="witnessKeyId")
    witness_cosigned_at: str | None = Field(None, alias="witnessCosignedAt")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls, on the co-sign response only."""


class OrgReadsInclusionProof(BaseModel):
    """Inclusion-proof response for a leaf within an org-reads checkpoint.

    Wire fields: the audit path array is ``path`` (not ``proof``); there is no
    ``checkpointId`` on the response."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    leaf_index: int = Field(alias="leafIndex")
    leaf_hash: str = Field(alias="leafHash")
    tree_size: int | None = Field(None, alias="treeSize")
    root_hash: str = Field(alias="rootHash")
    path: list[str]


class OrgAdminRead(BaseModel):
    """One leaf of the org read-transparency log, from
    ``GET /v1/audit/org-reads``.

    These rows are what the signed checkpoints cover, and listing them is how an
    empty checkpoint list is told apart from "no qualifying reads have happened
    yet": no rows here means nothing was logged, whereas rows here with no
    checkpoint mean the sweep has not run over them yet."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    org_id: str = Field(alias="orgId")
    record_id: str = Field(alias="recordId")
    caller_key_id: str | None = Field(alias="callerKeyId")
    """API key that performed the read. None when the caller authenticated with
    an OIDC bearer, which has no key: ``caller_oidc`` names it then."""
    caller_oidc: dict[str, str] | None = Field(None, alias="callerOidc")
    """The OIDC identity (``iss``, ``sub``) that performed the read, None for an API-key caller."""
    caller_agent_id: str | None = Field(None, alias="callerAgentId")
    """The agent the reading key belongs to, when an agent read it (a permit's
    approver); None for any other reader."""
    read_at: str = Field(alias="readAt")
    read_context: str = Field(alias="readContext")
    """``interactive``, ``scheduled-job``, or ``export-batch:<uuid>``."""
    filter_applied: str = Field(alias="filterApplied")
    export_batch_id: str | None = Field(alias="exportBatchId")
    leaf_hash: str = Field(alias="leafHash")
    """sha256 hex of the row's COSE_Sign1 bytes: the Merkle leaf the checkpoints
    cover. Verify it with
    ``org_reads_checkpoints.proof(checkpoint_id, leaf_index)``."""
    leaf_index: int = Field(alias="leafIndex")


OrgReadsCheckpointingSource = Literal["worker", "config"] | str
"""``OrgReadsCheckpointing.source``: ``worker`` when the Server read the live
schedule, ``config`` when it fell back to its configured default. A named module-level alias so the enum-parity guard
(``tests/test_enum_parity.py``) can see and pin it. The ``| str`` still
protects a caller against a value a newer Server adds before this SDK names
it."""


class OrgReadsCheckpointing(BaseModel):
    """Checkpoint sweep posture, served alongside the checkpoint listing.

    Read it before reporting missing checkpoints: checkpoints are written
    periodically, so a fresh install returns an empty listing however many
    qualifying reads it has logged.

    Distinct from ``admin.get_ops_summary()``'s ``vault.anchoring`` block, which
    is platform-wide (not per-org) and reports the external-anchoring posture
    (``enabled``, ``bucket``, ``workerEnabled``, ``reconciled``) this object
    does not carry. :class:`VaultCheckpoint` is a checkpoint row, not a
    schedule, and has neither."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    cron: str
    """Schedule the Server runs the sweep on, as a cron expression in UTC."""
    interval_minutes: int | None = Field(alias="intervalMinutes")
    last_checkpoint_at: str | None = Field(alias="lastCheckpointAt")
    """Newest checkpoint in the caller's org; ``None`` until the first sweep
    lands one."""
    next_run_at: str | None = Field(alias="nextRunAt")
    #: Leaves in the caller's org appended after the newest checkpoint. The
    #: next sweep covers them. None on a Server that predates the field.
    uncovered_leaves: int | None = Field(default=None, alias="uncoveredLeaves")
    #: When the first leaf no checkpoint covers was written; None when
    #: ``uncovered_leaves`` is 0. A sweep covers every leaf written before it
    #: runs, so an instant more than two intervals old means sweeps are not
    #: completing. None on a Server that predates the field.
    oldest_uncovered_at: str | None = Field(default=None, alias="oldestUncoveredAt")
    source: OrgReadsCheckpointingSource
    """``worker`` when the Server read the live schedule; ``config`` when it
    fell back to its configured default."""


VaultScanState = (
    Literal["created", "active", "completed", "failed", "cancelled", "retry"] | str
)
"""Job state of a vault integrity scan. ``completed``, ``cancelled`` and
``failed`` are terminal; ``retry`` means an attempt failed and another is
scheduled, so the scan is still unfinished. Open with ``| str`` because the
job queue owns this vocabulary and may extend it: branch on ``completed`` and
``failed`` and treat anything else as still running."""

VaultScanBreakReason = (
    Literal[
        "chain_broken_at",
        "payload_drift",
        "oidc_actor_drift",
        "cert_actor_drift",
        "cert_window_drift",
        "cert_expired",
        "cert_missing",
        "agent_signature_invalid",
        "signature_invalid",
        "signing_key_unknown",
        "signature_missing",
        "signing_key_unpublished",
        "signing_key_unanchored",
        "signing_key_drift",
        "batch_unattested",
        "batch_leaf_mismatch",
        "batch_head_invalid",
        "key_expired",
        "key_not_yet_active",
        "audit_vault_row_missing_for_checkpoint",
        "checkpoint_hash_mismatch",
        "checkpoint_signature_invalid",
        "checkpoint_key_unknown",
        "checkpoint_key_unanchored",
        "checkpoint_unsigned",
        "checkpoint_key_not_yet_active",
        "checkpoint_key_expired",
        "checkpoint_accounted_run_exceeded",
        "checkpoint_claim_mismatch",
        "schema_chain_missing_for_subjects",
        "accounted_checkpoint_only",
        "verification_error",
        "signing_key_distrusted",
        "actor_drift",
    ]
    | str
)
"""Why a record chain or a record-less chain broke in a vault scan. The
meanings match :data:`AuditChainIntegrityReasonCode`;
``schema_chain_missing_for_subjects`` is schema-chain only,
``accounted_checkpoint_only`` is a chain with no entry whose only checkpoints
are ones a ``VAULT_DISTRUSTED_KEYS`` entry accounts for (see
``distrustedCheckpoints``), and ``verification_error`` is a walk that could not
run. Every reason is a break: a chain this host could not check (an entry
under an algorithm it cannot compute) is in ``uncheckedRecords`` or
``globalChains.uncheckedChains`` instead, and ``unsupported_algorithm``
remains a :data:`VaultScanFirstFindingReason`. Open with ``| str`` so a code a
newer Server adds still type-checks."""

VaultScanFirstFindingReason = Literal[
    "key_expired", "key_not_yet_active", "unsupported_algorithm", "signing_key_distrusted"
]
"""The reason on a :class:`VaultScanFirstFinding`: a key-window or
unsupported-algorithm entry, or one a ``VAULT_DISTRUSTED_KEYS`` key signed that
its distrust entry accounts for (``signing_key_distrusted``). None of these
withholds a checkpoint on its own."""

VaultScanWaitingReason = Literal["no_worker_connected", "worker_not_consuming", "worker_stalled"]
"""Why a scan that has not started is not being taken: the ``reason`` on
:class:`VaultScanWaitingOn`."""

OrgReadsBreakReason = (
    Literal[
        "leaf_index_gap",
        "leaf_hash_mismatch",
        "leaf_claim_mismatch",
        "leaf_signature_invalid",
        "leaf_key_unknown",
        "leaf_key_unanchored",
        "leaf_signature_missing",
        "leaf_key_not_yet_active",
        "leaf_key_expired",
        "checkpoint_leaf_count_mismatch",
        "checkpoint_root_mismatch",
        "checkpoint_claim_mismatch",
        "checkpoint_signature_invalid",
        "checkpoint_key_unknown",
        "checkpoint_key_unanchored",
        "checkpoint_unsigned",
        "checkpoint_key_not_yet_active",
        "checkpoint_key_expired",
        "verification_error",
        "leaf_actor_drift",
        "leaf_context_drift",
    ]
    | str
)
"""Why the cross-party read log broke for one org. ``leaf_signature_missing``
and ``checkpoint_unsigned`` are the read-log twins of the vault chain's
``signature_missing`` and ``checkpoint_unsigned``, ``leaf_key_unanchored`` is
the twin of ``signing_key_unanchored``, and the ``*_key_not_yet_active`` /
``*_key_expired`` pairs are a leaf or checkpoint signed outside its key's
signed window, the twins of ``key_not_yet_active`` and ``key_expired``. Open
with ``| str`` so a code a newer Server adds still type-checks."""


class VaultScanFirstFinding(TypedDict):
    """An earlier finding in a chain the scan reports broken further on. The
    ``reason`` and ``brokenAt`` beside it name the break that withholds the
    chain's checkpoint; this names the first entry before it that was outside
    its key's window, under an algorithm the Server cannot verify, or signed by
    a distrusted key its distrust entry accounts for."""

    brokenAt: int
    reason: VaultScanFirstFindingReason


class VaultScanBrokenRecord(TypedDict):
    """A broken record chain from a vault scan."""

    recordId: str
    brokenAt: int
    reason: VaultScanBreakReason
    expectedEntries: NotRequired[int]
    """Set when the reason is checkpoint-related: the chain length the latest
    checkpoint anchors."""
    firstFinding: NotRequired[VaultScanFirstFinding]
    """An earlier key-window, unsupported-algorithm or accounted-for
    distrusted entry in the same chain, when there was one."""


class VaultScanBrokenChain(TypedDict):
    """A broken record-less chain from a full vault scan: the single
    platform-ops chain (``admin``) or one org's schema-registration chain
    (``schema``)."""

    chain: Literal["admin", "schema"]
    orgId: str | None
    """The org whose schema chain broke; None for the platform-ops chain and
    platform-level schema events."""
    brokenAt: int
    reason: VaultScanBreakReason
    firstFinding: NotRequired[VaultScanFirstFinding]
    """An earlier key-window, unsupported-algorithm or accounted-for
    distrusted entry in the same chain, when there was one."""


class HeldBySession(_ModelTypedDict):
    """The database session whose open transaction holds the visibility
    ceiling back, as ``pg_stat_activity`` reports it: a ``pg_dump`` names itself
    in ``applicationName``, a session left open reads ``state: idle in
    transaction``. On a held-back export page (``heldBy``), a compliance export
    and ``GET /v1/admin/system-health``."""

    pid: int
    """The backend's process id on the database server."""
    applicationName: str | None
    """``application_name`` as the session set it; None when it set none."""
    state: str | None
    """``active``, ``idle in transaction``, ``idle in transaction (aborted)``
    or another ``pg_stat_activity.state`` value."""
    backendType: str | None
    """``client backend`` for a session, one running ``VACUUM`` or a dump
    included. Never ``autovacuum worker``."""


class VisibilityCeiling(TypedDict):
    """``visibilityCeiling`` on ``get_system_health()`` and on
    ``get_support_bundle()["health"]``: where bulk reads stop right now. None
    when the database is down or ``pg_stat_activity`` could not be read."""

    holdbackSeconds: int
    """Whole seconds the ceiling stops short of now; ``0`` when nothing is in
    flight."""
    heldBy: HeldBySession | None
    """The session holding the ceiling back; None when ``holdbackSeconds`` is
    ``0``."""


class VaultScanUncheckedRecord(TypedDict):
    """A record chain a vault scan could not check on its host: an entry is
    signed under an algorithm the host cannot compute (Ed25519 or ML-DSA
    history on a FIPS host). Not a finding. Verify it off-host from its audit
    export or a vault dump."""

    recordId: str
    position: int
    """Chain position of the first entry this host cannot check."""


class VaultScanUncheckedChain(TypedDict):
    """A record-less chain a vault scan could not check on its host. Not a
    finding."""

    chain: Literal["admin", "schema"]
    orgId: str | None
    """The org whose schema chain it is; None for the platform-ops chain and
    platform-level schema events."""
    position: int
    """Chain position of the first entry this host cannot check."""


class VaultScanGlobalChains(TypedDict):
    """The record-less chains a full scan walks: the platform-ops chain and
    each org's schema-registration chain. A tamper here folds into
    ``VaultScanResult["healthy"]``. Absent on a ``record_ids``-scoped scan."""

    total: int
    """Record-less chains walked (buckets with at least one entry)."""
    verified: int
    broken: int
    signatureErrors: int
    """Subset of ``broken``, broken on per-entry signature verification."""
    unsupportedAlgorithm: NotRequired[int]
    """Chains holding an entry under an algorithm this host cannot compute. Not
    checked here and not findings; each is listed in ``uncheckedChains``."""
    uncheckedChains: NotRequired[list[VaultScanUncheckedChain]]
    """The chains ``unsupportedAlgorithm`` counts, capped at 100: not checked
    on this host, not findings, and not in ``brokenChains``."""
    brokenChains: list[VaultScanBrokenChain]
    """Capped at 100 entries; ``brokenChainsTruncated`` means more broke. Every
    entry is a break."""
    brokenChainsTruncated: bool
    uncheckedChainsTruncated: NotRequired[bool]
    """True when ``unsupportedAlgorithm`` counts more chains than
    ``uncheckedChains`` lists."""
    distrustedSigned: NotRequired[int]
    """Record-less chains whose only findings are entries a distrusted key
    signed that its distrust entry accounts for. Not in ``verified`` or
    ``broken``; each entry is in the top-level ``distrustedEntries``."""


class VaultScanBrokenOrg(TypedDict):
    """One org whose cross-party read log broke in a vault scan."""

    orgId: str
    reason: OrgReadsBreakReason
    at: int
    """The leaf index or checkpoint tree size the finding localizes to."""


class VaultScanOrgReadsDistrustedEntry(TypedDict, total=False):
    """A read-log leaf or checkpoint a ``VAULT_DISTRUSTED_KEYS`` key signed
    that the database wrote inside what that entry and the retirement a key the
    Server trusts signed for it account for. Listed by a vault scan rather than
    counted as a break, never verified, and never evidence: such a checkpoint's
    root is not compared."""

    orgId: str
    kind: Literal["leaf", "checkpoint"]
    at: int
    """The leaf index, or the checkpoint's tree size."""
    keyId: str


class VaultScanOrgAdminReads(TypedDict, total=False):
    """The cross-party read log walked whole on a full scan: each leaf against
    its hash, signed claim, signature and its key's signed window, and each
    checkpoint against the Merkle root over the leaves it covers, its signed
    claim, signature and its key's signed window. A break here fails
    ``healthy``; what a ``VAULT_DISTRUSTED_KEYS`` entry accounts for is listed
    in ``distrustedEntries`` and does not."""

    orgs: int
    """Orgs with at least one leaf or checkpoint."""
    leaves: int
    checkpoints: int
    broken: int
    """Orgs with at least one finding; one finding is reported per org, the
    first met."""
    unsupportedAlgorithm: int
    """Orgs whose leaves this Server cannot verify. Not in ``broken``."""
    distrustedSigned: int
    """Orgs whose only findings are leaves or checkpoints a
    ``VAULT_DISTRUSTED_KEYS`` entry accounts for. Not in ``broken``; each is in
    ``distrustedEntries``."""
    distrustedEntries: list[VaultScanOrgReadsDistrustedEntry]
    """The read-log leaves and checkpoints such an entry accounts for, as the
    walk met them before its org's first finding (the walk stops an org at its
    first finding), capped at 100; ``distrustedEntriesTotal`` is the full count
    listed. Not folded into ``broken`` or ``healthy``. One such a key signed
    after that retirement is not listed: under a key still anchored it is
    ``leaf_key_expired`` or ``checkpoint_key_expired``, under one the distrust
    entry leaves unanchored it is ``leaf_key_unanchored`` or
    ``checkpoint_key_unanchored``."""
    distrustedEntriesTotal: int
    brokenOrgs: list[VaultScanBrokenOrg]
    """Capped at 100 entries."""
    truncated: bool
    """True when an org held more leaves than one walk reads; its checkpoints
    past that point were not checked."""


class VaultScanCheckpointing(TypedDict, total=False):
    """Checkpoint sweep schedule at the time of a scan. Read it before treating
    an absent checkpoint as a finding. The Server marks none of these required
    on the scan envelope."""

    cron: str
    intervalMinutes: int | None
    nextRunAt: str | None
    source: OrgReadsCheckpointingSource
    anchoringEnabled: bool


VaultScanKeyRegistryFinding = TypedDict(
    "VaultScanKeyRegistryFinding",
    {
        "class": Literal["key_statement_invalid", "key_closure_invalid", "key_window_drift"] | str,
        "keyId": str | None,
        "statementId": str | None,
        "detail": str,
        "standing": bool,
    },
    total=False,
)
"""One finding of the key-trust walk. ``class`` is ``key_statement_invalid`` (a
statement that does not verify or touches no anchored key),
``key_closure_invalid`` (a retired key with no signed retirement, a closure by
an unanchored key, or a ``VAULT_DISTRUSTED_KEYS`` key no trusted key has
retired) or ``key_window_drift`` (a stored registry value that differs from the
value signed for it). A finding about the published key material (a counting
closure, or a trusted key's admission, signed by a key no key surface
publishes) makes every audit export answer ``chainIntegrityReason:
signing_key_material_invalid``; its ``detail`` names the ``VAULT_TRUST_ANCHORS``
pin or ``VAULT_DISTRUSTED_KEYS`` entry that clears it. Declared functionally
because ``class`` is a Python keyword."""


class VaultScanKeyRegistry(TypedDict, total=False):
    """The key-trust walk over the vault key registry and its signed statements,
    run fresh from the scanning process's own key. Any finding fails
    ``healthy``."""

    keys: int
    """Rows in the registry."""
    anchored: int
    """Rows the walk anchors."""
    unanchoredKeyIds: list[str]
    """Rows nothing anchors. Not a finding by itself; every entry signed under
    one is a ``signing_key_unanchored`` break."""
    findings: list[VaultScanKeyRegistryFinding]
    """Each carries ``standing``: True while the key it names has no retirement
    a trusted key signed, so the walk grades entries under it differently from
    this Server today; False is history the operator already closed."""
    distrustedStatements: list[VaultScanKeyRegistryFinding]
    """Statements a ``VAULT_DISTRUSTED_KEYS`` key signed that count for
    nothing and were stored before a key this Server trusts retired it.
    Evidence, not findings, and not folded into ``healthy``; one the key stored
    after that retirement is a finding. Capped at 100."""


class VaultScanDistrustedEntry(TypedDict, total=False):
    """A chain entry, or a vault checkpoint, a distrusted key signed before a
    trusted key retired it, listed by a vault scan as accounted for rather than
    broken. The item of both ``distrustedEntries`` and
    ``distrustedCheckpoints``; on a checkpoint, ``position`` is the chain
    position the checkpoint covers."""

    chain: VaultCheckpointChain
    recordId: str | None
    orgId: str | None
    position: int
    keyId: str


class VaultScanWaitingOn(TypedDict):
    """Why a scan that has not started is not being taken, read as ``GET
    /status`` reads its Workers component. ``workerHolds`` names each connected
    background processor's reason to hold (``key_unanchored``, ``key_retired``,
    ``key_unregistered``, ``signer_unreachable``) under
    ``worker_not_consuming``, and is empty otherwise. ``nextSteps[0]`` names the
    remedy."""

    reason: VaultScanWaitingReason
    workerHolds: list[str]


VaultScanHistorySealFindingClass = (
    Literal[
        "history_seal_invalid",
        "history_seal_mismatch",
        "history_seal_missing_chain",
        "history_seal_exceeded",
    ]
    | str
)
"""What a vault scan found wrong with a history seal: its signed head does not
verify or disagrees with what is stored (``history_seal_invalid``), a sealed
tip is not the entry now at that position (``history_seal_mismatch``), a key
the seal covers signed into a chain it holds no leaf for
(``history_seal_missing_chain``), or such a key signed an entry above the
sealed position (``history_seal_exceeded``). Open with ``| str`` so a code a
newer Server adds still type-checks."""


# Functional form: the wire key ``class`` is a Python keyword.
VaultScanHistorySealFinding = TypedDict(
    "VaultScanHistorySealFinding",
    {"class": VaultScanHistorySealFindingClass, "sealId": str, "chainKey": str | None, "detail": str},
    total=False,
)
"""One history-seal finding from a vault scan: ``class`` is a
:data:`VaultScanHistorySealFindingClass`, ``chainKey`` None when the finding is about
the seal itself."""


class VaultScanHistorySeals(TypedDict, total=False):
    """The history seals a full vault scan checked against the live chains.
    Every finding fails ``healthy``."""

    seals: int
    leaves: int
    counts: dict[str, int]
    """Findings per :data:`VaultScanHistorySealFindingClass`."""
    findings: list[VaultScanHistorySealFinding]


class VaultScanResult(TypedDict):
    """Scan findings, present once ``state == "completed"``."""

    recordsScanned: int
    verified: int
    broken: int
    signatureErrors: int
    unsupportedAlgorithm: NotRequired[int]
    """Record chains this Server cannot verify because the key's algorithm is
    not available to it (Ed25519 history on a FIPS host). Not in ``broken`` and
    not in ``healthy``; each is listed in ``uncheckedRecords``. Verify them
    off-host with the offline verifier."""
    healthy: bool
    """The single field to branch on: true iff nothing broke across record
    chains, record-less chains, chain-less records and the read log, and the
    key-trust walk has no finding. It does not fold in ``unsupportedAlgorithm``,
    nor ``distrustedEntries``, ``distrustedCheckpoints``,
    ``orgAdminReads.distrustedEntries`` and ``keyRegistry.distrustedStatements``
    (what a leaked key signed before a key the Server trusts retired it, which
    the operator's ``VAULT_DISTRUSTED_KEYS`` entry accounts for and which is
    never verified)."""
    recordsMissingChain: int
    missingChainRecords: list[str]
    """Ids behind ``recordsMissingChain``, newest first, capped at 100."""
    brokenRecords: list[VaultScanBrokenRecord]
    """Capped at 100 entries; ``brokenRecordsTruncated`` means more broke.
    Every entry is a break: a chain this host could not check is in
    ``uncheckedRecords`` instead."""
    brokenRecordsTruncated: bool
    uncheckedRecords: NotRequired[list[VaultScanUncheckedRecord]]
    """The record chains ``unsupportedAlgorithm`` counts, capped at 100: an
    entry is signed under an algorithm this host cannot compute, so the chain
    was not checked here. None is a finding. Verify each off-host from its
    audit export or a vault dump."""
    uncheckedRecordsTruncated: NotRequired[bool]
    """True when ``unsupportedAlgorithm`` counts more record chains than
    ``uncheckedRecords`` lists."""
    distrustedSigned: NotRequired[int]
    """Record chains whose only findings are entries a
    ``VAULT_DISTRUSTED_KEYS`` key signed before a key this Server trusts
    retired it (``signing_key_distrusted``). Accounted for, never verified: not
    in ``verified``, ``broken`` or ``healthy``. A chain that also carries any
    other break is in ``broken``."""
    distrustedEntries: NotRequired[list[VaultScanDistrustedEntry]]
    """Every chain entry the scan passed that such a key signed before that
    retirement, capped at 100; ``distrustedEntriesTotal`` is the full count. An
    export of a chain carrying one answers ``chainIntegrity: false`` with
    ``signing_key_distrusted``."""
    distrustedEntriesTotal: NotRequired[int]
    distrustedCheckpoints: NotRequired[list[VaultScanDistrustedEntry]]
    """The vault checkpoints, of a record chain or a record-less one, that the
    scan set aside: each signed by a ``VAULT_DISTRUSTED_KEYS`` key and written
    by the database inside what that entry and the retirement a key the Server
    trusts signed for it account for, and each above the newest checkpoint of
    its chain that is not one. Such a checkpoint below that one is never read,
    and a chain whose checkpoint cross-check reports a finding lists none.
    Capped at 100; ``distrustedCheckpointsTotal`` is the full count set aside.

    Never evidence: each chain is cross-checked against the newest checkpoint
    that is not one, a record export does the same, and none of these moves
    ``verified``, ``broken`` or ``healthy``. More than 1000 of them above that
    checkpoint is a counted finding instead
    (``checkpoint_accounted_run_exceeded``), and a chain with no entry whose
    only checkpoints are such is broken (``accounted_checkpoint_only``). A
    checkpoint such a key signed after that retirement is not listed: under a
    key still anchored it is ``checkpoint_key_expired``, under one the distrust
    entry leaves unanchored it is ``checkpoint_key_unanchored``."""
    distrustedCheckpointsTotal: NotRequired[int]
    globalChains: NotRequired[VaultScanGlobalChains]
    """Present on a full scan; absent on a ``record_ids``-scoped scan."""
    orgAdminReads: NotRequired[VaultScanOrgAdminReads | None]
    """Present on a full scan; None or absent on a ``record_ids``-scoped scan."""
    checkpointing: NotRequired[VaultScanCheckpointing]
    keyRegistry: NotRequired[VaultScanKeyRegistry | None]
    """The key-trust walk. None on a ``record_ids``-scoped scan."""
    historySeals: NotRequired[VaultScanHistorySeals | None]
    """The history seals checked against the live chains. None on a
    ``record_ids``-scoped scan, or when the check did not complete."""
    scannedAt: str


class VaultScanJob(TypedDict):
    """Status of an asynchronous vault integrity scan job
    (``admin.vault.scan.status()``). The wire dict itself, keyed by the
    camelCase wire names."""

    jobId: str
    state: VaultScanState
    startedAt: NotRequired[str | None]
    completedAt: NotRequired[str | None]
    result: NotRequired[VaultScanResult | None]
    """None until ``state == "completed"``."""
    waitingOn: NotRequired[VaultScanWaitingOn | None]
    """Non-null while the scan has not started (``created`` or ``retry``) and
    the attached background processors will not take it. None once one takes
    it, while one is consuming, or when their state cannot be read."""
    failure: NotRequired[str | None]
    """When ``state == "failed"``: why, as the queue recorded it. A scan whose
    background processor died on every attempt says so here. None in every
    other state."""
    nextSteps: NotRequired[list[dict[str, Any]]]


TrustedIssuerAlg = Literal[
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
]
"""A JWT signature algorithm a trusted issuer row may be restricted to: the
asymmetric set the Server accepts. Symmetric (``HS*``) and ``none`` are never
accepted, and anything outside this set is a 400, so this is closed."""

TrustedIssuerAppliesTo = Literal["agent", "principal", "admin", "any"]
"""Who a trusted issuer's tokens may authenticate as."""


class TrustedIssuer(TypedDict):
    """A trusted OIDC issuer (``admin.trusted_issuers.get()``, ``create()`` and
    ``update()``). The wire dict itself, keyed by the camelCase wire names.
    Tokens this issuer mints can be exchanged for ephemeral signing certs at
    ``POST /v1/auth/oidc/cert``."""

    id: str
    orgId: str | None
    """Org the issuer is scoped to; None means platform-wide."""
    issuerUrl: str
    jwksUri: str
    expectedAudience: str
    expectedAzp: str | None
    appliesTo: TrustedIssuerAppliesTo
    claimMapping: dict[str, str]
    allowedAlgs: list[TrustedIssuerAlg] | None
    """The algorithms this row is restricted to; None accepts the whole default
    set."""
    maxCredentialTtlSeconds: int
    autoProvisionAgents: bool
    autoProvisionScopeProfile: AutoProvisionScopeProfile | None
    autoProvisionMaxAgents: int
    jtiSingleUse: bool
    subjectAllowlist: list[str] | None
    jwksLastFetchAt: str | None
    """When the Server last fetched this issuer's JWKS, or None before the
    first fetch."""
    jwksLastFetchOutcome: Literal["ok", "jwks_fetch_failed", "jwks_fetch_blocked"] | str | None
    """How the last JWKS fetch went, or None before the first fetch."""
    jwksLastFetchError: str | None
    """The last fetch's error, or None when it succeeded."""
    jwksLastSuccessAt: str | None
    """When a JWKS fetch last succeeded, or None if none has."""
    label: str | None
    enabled: bool
    managedBy: Literal["provisioning"] | None
    """``provisioning`` when sourced from static config; None when API-managed."""
    createdBy: str | None
    createdAt: str
    updatedBy: str | None
    updatedAt: str
    nextSteps: NotRequired[list[dict[str, Any]]]


class DriftWindow(BaseModel):
    """The two windows a drift reading was computed over.

    The current window is the last ``days`` days; the baseline is the ``days``
    before it, so the two are the same length and adjacent."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    days: int
    current_from: str = Field(alias="currentFrom")
    current_to: str = Field(alias="currentTo")
    baseline_from: str = Field(alias="baselineFrom")
    baseline_to: str = Field(alias="baselineTo")


class DriftBucket(BaseModel):
    """Counts of what an agent did inside one window."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    from_: str = Field(alias="from")
    """Start of the window. Named ``from_`` because ``from`` is a keyword; the
    wire name is ``from``."""
    to: str
    records: int
    """Records created in the window with this agent as the acting party: named
    as performer, or as principal when no performer is named."""
    completions: int
    """Completions this agent submitted in the window that passed structural
    validation. A refused submission is not counted."""
    verdicts: int
    """Gate verdicts rendered in the window on this agent's records: the final
    verdict on each completion, so a principal-gated record counts the
    principal's verdict and not the Server's structural pass before it. A record
    that is revised and resubmitted contributes one per completion. Zero for a
    notarize-only agent, whose records carry no gate."""
    accepted: int
    rejected: int
    overturned: int
    """Disputes resolved OVERTURNED in the window on this agent's records."""
    acceptance_rate: float | None = Field(None, alias="acceptanceRate")
    """``accepted / verdicts``. Null when the window holds no verdict."""
    median_completion_ms: int | None = Field(None, alias="medianCompletionMs")
    """Median milliseconds from record activation to completion submitted, over
    the completions in the window. A resubmission after a revision request
    measures from the original activation, so it carries the whole cycle. Null
    when the window holds no completion."""


class DriftChange(BaseModel):
    """``current`` minus ``baseline``, field by field.

    The sign says the direction; nothing here says whether a direction is good.
    Null where either side is null. There is no ``accepted`` or ``rejected``
    here: the pair is summarized by ``acceptance_rate``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    records: int
    completions: int
    verdicts: int
    overturned: int
    acceptance_rate: float | None = Field(None, alias="acceptanceRate")
    median_completion_ms: int | None = Field(None, alias="medianCompletionMs")


class DriftSeries(BaseModel):
    """One series: the current window, the window before it, and the difference."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    current: DriftBucket
    baseline: DriftBucket
    change: DriftChange


class DriftTypeSeries(DriftSeries):
    """A :class:`DriftSeries` for one contract type."""

    type: str


class AgentDrift(BaseModel):
    """Drift for one agent, overall and per type.

    Everything is computed on read from records, completions, verdicts and
    disputes, by the time each one happened. There is no score, no weighting and
    no threshold: an acceptance rate that moves from 0.8 to 1.0 is as much of a
    change as one that moves to 0.6, and both are for whoever watches the agent
    to look into."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    agent_id: str = Field(alias="agentId")
    window: DriftWindow
    overall: DriftSeries
    by_type: list[DriftTypeSeries] = Field(
        default_factory=list[DriftTypeSeries], alias="byType"
    )
    """One entry per type the agent touched in either window. Always the
    complete set; this listing does not page."""


class FleetDriftRow(DriftSeries):
    """One agent's roll-up row in the org-wide fleet listing."""

    agent_id: str = Field(alias="agentId")
    display_name: str | None = Field(None, alias="displayName")


class AgentHistoryEntry(BaseModel):
    """One record in an agent's history: the per-record feed behind the drift
    counts."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    type: str
    status: RecordStatus | str
    """Record status at the time of the read. The Server types this as the record
    status enum."""
    role: Literal["performer", "principal", "both"]
    """The structural role this agent held on the record: ``performer`` it was
    assigned the work, ``principal`` it registered the work, ``both`` it is on
    both sides. An agent-created notarize record defaults its performer to its
    principal, so ``both`` is the ordinary case. Same vocabulary as ``role`` on
    ``records.list()``, plus ``both`` for the overlap a filter does not name."""
    outcome: str
    """Gate verdict: ``accept``, ``reject``, or ``PENDING`` when none has been
    rendered."""
    created_at: str = Field(alias="createdAt")
    completed_at: str | None = Field(None, alias="completedAt")


class Event(BaseModel):
    """A platform event (from /v1/events)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    type: str
    """Event type (e.g. ``record.created``). Wire field is ``type``, not ``eventType``."""
    record_id: str | None = Field(None, alias="recordId")
    agent_id: str | None = Field(None, alias="agentId")
    data: dict[str, Any] | None = None
    """Event-specific payload. Wire field is ``data``, not ``payload``."""
    created_at: str | None = Field(None, alias="createdAt")


ApiKeyRole = Literal["admin", "agent", "platform"]

KeyOwnerType = Literal["org", "agent", "platform"]
"""The owner kind that holds an API key. Each role takes exactly one: ``admin``
an ``org``, ``agent`` an ``agent``, ``platform`` the ``platform``."""

AutoProvisionScopeProfile = Literal[
    "agent-full", "agent-readonly", "agent-performer-only", "agent-approver", "agent-checker"
]
"""The agent scope profiles a trusted issuer may grant to the agents it creates.

Also the scope ceiling for every cert minted from that issuer: the IdP's mapped
``scopes`` claim intersects this set and can never widen past it. Null on the
wire means no ceiling."""


class AccountProfile(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    api_key_id: str = Field(alias="apiKeyId")
    role: ApiKeyRole | str
    owner_id: str = Field(alias="ownerId")
    """Owner of the key. When ``owner_type == "agent"`` this IS the agent id; when it is ``"org"`` this is the org id. There is no separate ``agentId`` field: ``/v1/auth/me`` returns none."""
    owner_type: str = Field(alias="ownerType")
    scopes: list[str] | None = None
    org_id: str | None = Field(None, alias="orgId")
    name: str | None = None
    created_at: str | None = Field(None, alias="createdAt")
    expires_at: str | None = Field(None, alias="expiresAt")
    """Expiry of this credential, or ``None`` when it does not expire."""
    allowed_ips: list[str] | None = Field(None, alias="allowedIps")
    """IP allowlist enforced on this key, or ``None`` when the key is unrestricted."""
    auth_type: str | None = Field(None, alias="authType")
    """Credential class: ``api_key`` (long-lived ``agl_`` key), ``ephemeral_cert`` (OIDC-bound short-lived signing cert, Mode 2), or ``oidc`` (direct OIDC bearer, Mode 1)."""
    implied_scopes: list[str] | None = Field(None, alias="impliedScopes")
    """Scopes the key holds through the Server's scope implications and not in
    its stored list (``agents:manage`` implies ``agents:self``)."""
    oidc_bearer: dict[str, Any] | None = Field(None, alias="oidcBearer")
    """Present (non-null) only for ``oidc`` sessions: ``adminPrefixes`` (path
    prefixes the bearer is taken on), ``routes`` (the other routes it can call)
    and ``unusableScopes`` (scopes it holds that no route it is taken on requires)."""
    cert: dict[str, Any] | None = None
    """Present (non-null) only for ``ephemeral_cert`` sessions: the bound short-lived signing cert (``id``, ``thumbprint``, ``expiresAt``)."""
    oidc: dict[str, Any] | None = None
    """Present (non-null) for OIDC-bound sessions: the upstream IdP identity
    (``iss``, ``sub``, ``name``). ``name`` is the printed name the IdP asserted
    for the person on an ``ephemeral_cert`` session, which a verdict sent with
    ``signature_meaning`` seals as the signer's name; it is None when the token
    carried none, and always None on an ``oidc`` session."""


T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    """Unified page type for all list endpoints."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    data: list[T]  # type: ignore[type-var]
    has_more: bool = Field(alias="hasMore")
    next_cursor: str | None = Field(None, alias="nextCursor")
    total: int | None = None
    # The two siblings the list envelope names alongside the rows. They arrived
    # as untyped extras before the Server gave the envelope a name.
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")


class EventPage(Page[Event]):
    """``GET /v1/events``: a page of events plus the upper bound the walk
    serves."""

    visible_before: str | None = Field(None, alias="visibleBefore")
    """The exclusive upper bound this walk serves: the earlier of ``until`` and
    the instant below which every event has committed, fixed on the first page.
    Send it as the next window's ``since`` so consecutive windows neither
    overlap nor skip."""


class OrgReadsCheckpointPage(Page[OrgReadsCheckpoint]):
    """``GET /v1/audit/org-reads/checkpoints``: a page of checkpoints plus the
    sweep posture that explains an empty one."""

    checkpointing: OrgReadsCheckpointing


class FleetDriftPage(Page[FleetDriftRow]):
    """``GET /v1/agents/drift``: a page of fleet rows plus the window every row
    on it was computed over.

    The window rides beside the rows rather than on each one, so a walk that
    keeps ``window`` fixed produces comparable pages."""

    window: DriftWindow


class HealthResponse(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    status: str
    version: str | None = None
    timestamp: str


StatusComponentReason = (
    Literal[
        "unreachable",
        "saturated",
        "no_connection",
        "pool_exhausted",
        "shutting_down",
        "error",
        "chain_rewind_detected",
        "database_unavailable",
        "signing_key_unusable",
        "privilege_missing",
        "no_worker_connected",
        "worker_not_consuming",
        "worker_stalled",
        "not_checked",
        "connections_overcommitted",
    ]
    | str
)
"""Why a ``GET /status`` component is not operational: ``StatusComponent.reason``.
Open with ``| str`` because it is read off a response."""


class StatusComponent(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    name: str
    status: str
    latency_ms: float | None = Field(None, alias="latencyMs")
    reason: StatusComponentReason | None = None
    """Why a component is not operational. On the database component at
    ``outage`` it names why the probe did not answer (``pool_exhausted`` is this
    Server's own pool fully taken, ``unreachable`` the database not answering,
    ``saturated`` the database at its connection limit). On the chain-writes
    component at ``degraded`` it is ``chain_rewind_detected``: every chain write
    answers 409 until an operator acknowledges it with
    ``admin.vault.rewind.acknowledge()``; at ``outage`` it is
    ``database_unavailable`` (the database component is at ``outage``) or
    ``signing_key_unusable`` (this process's vault signing key may not sign, so
    every chain write answers 503). On the workers component it is
    ``database_unavailable`` at ``outage``, and at ``degraded``
    ``no_worker_connected`` (no background processor is attached),
    ``worker_not_consuming`` (one is attached but has stopped taking jobs),
    ``worker_stalled`` (one is attached and reports no reason to hold, yet has
    made no progress on queued work for an extended period), ``not_checked``
    (the database could not be asked) or ``error``. ``privilege_missing``: on
    the database component at ``degraded``, the database account the Server
    uses lacks a permission it needs, so every request needing it answers 500;
    on chain writes at ``outage``, the missing permission is on the chain
    store. ``admin.get_system_health()`` names each missing permission; the
    Server's documentation at https://agledger.ai/docs says how an operator
    restores it. None when the component is healthy."""


class StatusResponse(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    status: str
    components: list[StatusComponent] = []
    uptime: float
    timestamp: str


LicenseTier = Literal["developer", "enterprise", "unlicensed"] | str
"""``tier`` on ``admin.get_license()`` and ``admin.reload_license()``.
``unlicensed`` is an install running with no license loaded. Nothing is gated
on it; ``notice`` on the same response says what, if anything, the operator
has to do."""


LicenseValidity = (
    Literal[
        "valid",
        "unlicensed",
        "lapsed",
        "invalid_signature",
        "invalid_format",
        "instance_mismatch",
        "version_too_new",
        "marketplace_unreachable",
        "marketplace_refused",
    ]
    | str
)
"""Outcome of validating the install's license key. ``marketplace_refused`` is
AWS License Manager answering with no entitlement; like every other value,
nothing is gated on it."""


LicenseNoticeKind = Literal["unlicensed", "dev-external", "error"] | str
"""Which license state an operator has to act on: no key installed
(``unlicensed``), a Developer Edition key on an external database
(``dev-external``), or a key that failed validation (``error``)."""


class ConformanceLicense(BaseModel):
    """License state of the install, as ``GET /v1/conformance`` reports it to
    any caller. Nothing is gated on it. The detail is on
    ``admin.get_license()``, which takes a platform key."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    validity: LicenseValidity
    """Outcome of validating the install's license key."""
    notice: LicenseNoticeKind | None = None
    """The state an operator has to act on, or None for a valid in-scope
    license."""
    escalated: bool
    """True once the install is past the escalation age. From then on every
    2xx ``/v1/admin/*`` response also carries it as a ``Warning`` header."""


class ConformanceResponse(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    capabilities: dict[str, Any] | None = None
    """Feature capability flags: which features are wired on this install (e.g.
    ``recordLifecycle``, ``twoPhaseGate``, ``euAiActCompliance``,
    ``agentDrift``, ``oidcWorkloadIdentity``). Open-ended; read defensively.

    Values are NOT all booleans. ``signingAlgorithms`` is a list of the
    algorithms this Server signs with, e.g. ``["ML-DSA-87"]``, and
    ``vaultSigningCadence`` is ``"per-entry"`` or ``"batched"``.
    ``fipsMode`` is true when the Server process runs with the OpenSSL FIPS
    provider active; ``signingAlgorithms`` alone does not say that.
    Under the batched cadence it also carries ``vaultBatchMaxWaitMs`` (the
    longest an entry waits for its batch head, so a Record reading
    ``pending_batch`` reads ``signed`` about that long after it was written),
    ``vaultBatchMaxEntries`` and ``vaultBatchPendingGraceSeconds``.
    ``agentKeyAlgorithms`` lists the algorithms of the agent key an ephemeral
    cert may bind on this Server: ``ES384``, and ``ML-DSA-87`` and
    ``ML-DSA-65`` where its host computes them. ``scittConsistencyProofs`` is
    true when the Server serves RFC 9162 consistency proofs between two tree
    sizes of the per-org SCITT log (``scitt.get_consistency_proof()``). This was typed
    ``dict[str, bool]``, which rejects every real response, and nothing caught it
    because no method returned this model."""
    contract_types: int | None = Field(None, alias="contractTypes")
    """Number of registered contract types in this org."""
    schemas_url: str | None = Field(None, alias="schemasUrl")
    """URL to list all type schemas (criteria + evidence structure)."""
    settlement_signals: list[str] | None = Field(None, alias="settlementSignals")
    """Supported settlement signal types (e.g. SETTLE, HOLD, RELEASE)."""
    limits: dict[str, int | dict[str, int]] | None = None
    """The numeric caps this install enforces, keyed by name:
    ``criteriaMaxBytesDefault``, ``referencesMaxPerRequest``,
    ``referencesMaxPerRecordDefault``, ``referenceAttributesMaxKeys``,
    ``metadataMaxProperties``, ``recordBodyMaxBytes``,
    ``delegationMaxDepthDefault``, ``delegationMaxDepthCeiling``,
    ``cursorMaxLength``, ``paginationLimitMax``, ``searchCursorMaxLength``,
    ``jsonBodyMaxDepth`` (levels of nesting a JSON request body may have; a
    deeper one is a 400) and ``paginationLimitMaxByRoute``, the one value that
    is a mapping: ``"<METHOD> <path>"`` to the ``?limit=`` cap of each listing
    whose cap differs from ``paginationLimitMax``. Several are org-configurable, so read these rather than hardcoding: the
    value here is what THIS Server will accept. The three pagination caps bound
    what a paging client must handle: round-trip ``nextCursor`` verbatim, keep
    ``?limit=`` at or under ``paginationLimitMax`` for portability, and size
    cursor storage to ``searchCursorMaxLength``, the widest token any route
    mints."""
    version: str | None = None
    """AGLedger API version."""
    license: ConformanceLicense | None = None
    """License state of this install. None from a Server older than 1.8.0."""


class AgentCard(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    name: str
    description: str | None = None
    url: str
    capabilities: dict[str, Any] | None = None
    """The A2A capability flags (``streaming``, ``pushNotifications``,
    ``stateTransitionHistory``) and ``extensions``: every capability the Server
    defines rides there as ``{"uri", "description", "required", "params"}``.
    The extension ``https://agledger.ai/a2a/ext/actions/v1`` carries
    ``params.actions`` (each ``{"action", "alias", "summary"}``),
    ``params.restOnly`` (the record verbs SendMessage does not take, each
    ``{"action", "route", "summary"}`` naming the REST route that makes it) and
    ``params.restOnlyCredential``. The extension
    ``https://agledger.ai/a2a/ext/schema-management/v1`` carries
    ``params.operations`` (one ``{"operation", "method", "path", "summary"}``
    per route under ``/v1/schemas``), ``params.dryRun`` (preview before
    registering) and ``params.digestComparison`` (peers compare schemas by
    manifest digest, not name)."""
    skills: list[dict[str, Any]] | None = None


AgentClass = Literal["personal", "system", "team", "ephemeral"]
"""Agent classification: personal (human-owned), system (always-on), team
(shared), ephemeral (per-task)."""


class AgentProfile(BaseModel):
    """Agent identity returned by ``GET /v1/agents/{id}``.

    Wire field is ``displayName`` (not ``name``); there is no ``slug`` or
    ``updatedAt`` on the agent surface. Earlier models required those three and
    crashed every ``agents.get()`` call."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    org_id: str | None = Field(None, alias="orgId")
    display_name: str | None = Field(None, alias="displayName")
    agent_class: AgentClass | str | None = Field(None, alias="agentClass")
    agent_card_url: str | None = Field(None, alias="agentCardUrl")
    owner_ref: str | None = Field(None, alias="ownerRef")
    org_unit: str | None = Field(None, alias="orgUnit")
    description: str | None = None
    oidc_iss: str | None = Field(None, alias="oidcIss")
    """Issuer of the external identity bound to this agent, or null when unbound."""
    oidc_sub: str | None = Field(None, alias="oidcSub")
    """Subject of the external identity bound to this agent, or null when unbound."""
    references: list[dict[str, Any]] | None = None
    created_at: str | None = Field(None, alias="createdAt")
    origin_agent_id: str | None = Field(None, alias="originAgentId")
    """The id the sending Server uses for this agent, on an agent synced from a
    peer; None on a local agent. ``id`` is this Server's own id."""
    origin_peer_hub_id: str | None = Field(None, alias="originPeerHubId")
    """The peer Server a synced agent came from, or None on a local agent."""
    deactivated_at: str | None = Field(None, alias="deactivatedAt")
    """When this agent was deactivated, or ``None`` while it is active. A
    deactivated agent keeps its records and its history; what it loses is the
    ability to act."""


class AgentDirectoryEntry(BaseModel):
    """A row in the org agent directory returned by ``GET /v1/agents``.

    Use this for peer discovery; for full agent identity use ``agents.get(id)``.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    org_id: str | None = Field(None, alias="orgId")
    display_name: str | None = Field(None, alias="displayName")
    agent_card_url: str | None = Field(None, alias="agentCardUrl")
    agent_class: str | None = Field(None, alias="agentClass")
    org_unit: str | None = Field(None, alias="orgUnit")
    description: str | None = None
    created_at: str | None = Field(None, alias="createdAt")
    origin_agent_id: str | None = Field(None, alias="originAgentId")
    """The id the sending Server uses for this agent, on an agent synced from a
    peer; None on a local agent."""
    origin_peer_hub_id: str | None = Field(None, alias="originPeerHubId")
    """The peer Server a synced agent came from, or None on a local agent."""
    deactivated_at: str | None = Field(None, alias="deactivatedAt")
    """When this agent was deactivated, or ``None`` while it is active. Rows with
    a value here appear only when the listing was asked for them with
    ``include_deactivated=True``."""


class GateStatus(BaseModel):
    """Gate status for a Record (GET /v1/records/{id}/gate-status)."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    phase1_status: Literal["pending", "passed", "failed", "not_applicable"] = Field(
        alias="phase1Status"
    )
    """Structural validation phase: the completion shape against the type's
    ``completionSchema``. ``not_applicable`` when the record reached a terminal
    state without a completion, so none is coming: a notarize-only type, a
    parent settled by its children's rollup in auto mode, a record cancelled or
    timed out before evidence landed.

    Agents driving settle/hold should key on ``verdict`` instead."""
    phase2_status: Literal[
        "pending", "in_progress", "passed", "failed", "superseded", "not_applicable"
    ] = Field(alias="phase2Status")
    """Semantic (rules-engine) evaluation phase. In ``principal`` gate mode this
    reflects whichever verdict row is most recent, Server-advisory or
    principal-rendered, so ``verdict`` is the unambiguous accept/reject.

    ``superseded`` means the latest evaluation row is no longer the decision that
    stands: a dispute resolved OVERTURNED re-renders ``verdict`` and writes no
    evaluation row of its own, leaving the failing gate row on the record with
    ``verdict: accept`` and ``recommendation: RELEASE`` beside it."""
    last_evaluated_at: str | None = Field(None, alias="lastEvaluatedAt")
    pending_rules: list[str] | None = Field(None, alias="pendingRules")
    verdict: Literal["accept", "reject"] | None = None
    """The unambiguous gate decision, or None until one is rendered."""
    recommendation: Literal["SETTLE", "HOLD", "RELEASE"] | None = None
    """The Settlement Signal the record last emitted, the same value
    ``records.get(id).settlementSignal.recommendation`` carries. ``RELEASE`` is
    the value that says a dispute overturn released a held settlement rather
    than settling it. None while pending, while the record is DISPUTED, and on a
    federation projection."""
    gate_mode: Literal["auto", "principal"] | None = Field(None, alias="gateMode")
    """Whether the Server renders the verdict or a principal does. None on a
    notarize-only Record, which has no gate, and on a Record projected from a
    federation peer, whose gate ran on the peer."""
    reporter_type: Literal["system", "principal", "accessor"] | None = Field(
        None, alias="reporterType"
    )
    """Who rendered the standing verdict, or None when none has been."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this call logged, when
    an org admin read a Record it is not a party to."""


class WebhookTestResult(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    success: bool
    status_code: int | None = Field(None, alias="statusCode")
    """HTTP status from the endpoint, 0 when the connection failed."""
    body: str | None = None
    """Response body from the endpoint, truncated to 1024 characters."""
    duration_ms: int | None = Field(None, alias="durationMs")
    """Round-trip duration in milliseconds."""
    delivery_id: str | None = Field(None, alias="deliveryId")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")


class AgentCapabilities(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    agent_id: str = Field(alias="agentId")
    capabilities: list[str] = []
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls, on the write that returns this."""


class ComplianceExport(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    export_id: str | None = Field(None, alias="exportId")
    status: str
    created_at: str | None = Field(None, alias="createdAt")
    expires_at: str | None = Field(None, alias="expiresAt")
    download_url: str | None = Field(None, alias="downloadUrl")
    #: Rows in the export. Capped at 10000, newest first. Read ``truncated``
    #: before treating this as the size of the match set.
    record_count: int | None = Field(None, alias="recordCount")
    #: True when the filters matched more than the 10000-row export cap. The
    #: export then holds the newest matching rows, at most 10000: it ends at a
    #: millisecond boundary, so it holds fewer when rows at the cap share a
    #: millisecond. To fetch the rest, create the export again with the same
    #: filters and ``filters.to`` set to ``resume_to``, window by window, until
    #: one comes back with ``truncated`` false. On a download the same answer
    #: rides the ``X-AGLedger-Export-Truncated`` response header, the only
    #: carrier for a ``csv`` download (the body is raw rows, and a notice line
    #: would corrupt the parse). The read of an export returns the stored
    #: answer the create gave. None on a Server that predates the field.
    truncated: bool | None = None
    #: Total rows the filters matched at creation time, before the cap. Equals
    #: ``record_count`` unless ``truncated``. Header twin on a download:
    #: ``X-AGLedger-Export-Total-Records``.
    total_records: int | None = Field(None, alias="totalRecords")
    #: Present only when ``truncated``: the inclusive ``filters.to`` for the
    #: next window, at microsecond precision. Create the next export with the
    #: same filters and ``filters.to`` set to this value, copied verbatim, and it
    #: holds exactly the matching records this one left out, with none
    #: repeated. None when more than 10000 matching records share the
    #: millisecond of the oldest one, which no time window can split: narrow by
    #: ``filters.contractTypes``, ``filters.ref`` or ``filters.recordIds``
    #: instead. On the read of an export it is derived from the export's oldest
    #: ``createdAt``, so it can also be None there when the export did not carry
    #: ``createdAt`` or every row it holds shares one millisecond; the create
    #: response carries it in the first case. None on a Server that predates
    #: the field.
    resume_to: str | None = Field(None, alias="resumeTo")
    #: Present when the window had no ``filters.to``, or one at or past this
    #: instant: the inclusive ``filters.from`` for the next incremental export.
    #: Copy it verbatim and the next export starts with the first record this one
    #: did not read, none repeated and none skipped. The export reads only
    #: records created before this instant, the point below which every record
    #: was already committed; records at or after it are absent, including ones
    #: already committed. Distinct from ``resume_to``, which continues a
    #: truncated export backward in time. None when absent.
    next_from: str | None = Field(None, alias="nextFrom")
    #: Whole seconds by which this export's visibility ceiling stopped short of
    #: the moment it was built, because a transaction open on the Server
    #: database had not committed yet; also the
    #: ``X-AGLedger-Stream-Holdback-Seconds`` header. ``0`` means the export
    #: reads right up to the present. When it is not ``0`` and ``next_from`` is
    #: present, ``next_from`` sits that far in the past and records created
    #: since are in the export that starts at ``next_from``, once the
    #: transaction ends. None on a Server that predates the field.
    holdback_seconds: int | None = Field(None, alias="holdbackSeconds")
    #: The database session whose open transaction held the ceiling back, as
    #: ``pg_stat_activity`` reports it. None when ``holdback_seconds`` is ``0``
    #: and on a Server that predates the field.
    held_by: HeldBySession | None = Field(None, alias="heldBy")
    #: The read-transparency batch this export left: one manifest and one leaf
    #: per exported record on the org whose records were read, under one
    #: ``exportBatchId`` (keys ``exportBatchId``, ``manifestId``,
    #: ``recordCount``, ``queryHash``). Read it back with
    #: ``audit.list_org_reads()``. None on a Server that predates the field.
    bulk_export: dict[str, Any] | None = Field(None, alias="bulkExport")
    #: The format the export was created in (``csv``, ``json`` or ``html``),
    #: which ``download_url`` serves. None on a Server that predates the field.
    format: Literal["csv", "json", "html"] | str | None = None
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")


class AiImpactAssessment(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str | None = None
    record_id: str = Field(alias="recordId")
    risk_level: EuAiActRiskTier | str = Field(alias="riskLevel")
    domain: EuAiActDomain | str
    human_oversight: dict[str, Any] | None = Field(None, alias="humanOversight")
    testing_results: dict[str, Any] | None = Field(None, alias="testingResults")
    created_at: str = Field(alias="createdAt")
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    """Suggested next API calls, on the write that returns this."""
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Inclusion-proof coordinates of the org-admin read this call logged, when
    an org admin read a Record it is not a party to."""


class KeyStatement(BaseModel):
    """One signed statement admitting a vault signing key: one or two base64
    COSE_Sign1 (RFC 9052) over the same deterministic-CBOR payload, protected
    header ``cty`` ``application/vnd.agledger.key-statement+cbor``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    id: str
    """The statement row's id: the tie-break of the write order."""
    kind: Literal["succession", "closure", "genesis"] | str
    """``genesis`` is self-signed, ``succession`` carries the predecessor's
    signature then the key's own, and ``closure`` is signed by another key."""
    created_at: str = Field(alias="createdAt")
    """When the database stored the statement (RFC 3339 UTC, microsecond
    precision). The trust walk orders every statement by ``created_at``, then
    ``id``, never by an instant a statement signs."""
    cose: list[str]
    """Base64 COSE_Sign1, in signing order."""


class VerificationKey(BaseModel):
    """A vault signing public key for independent audit chain verification."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    key_id: str = Field(alias="keyId")
    algorithm: str
    public_key: str = Field(alias="publicKey")
    """Base64-encoded SPKI DER public key."""
    public_key_raw: str | None = Field(None, alias="publicKeyRaw")
    """Base64 of the raw 32-byte public key, for raw-key verifiers (RFC 9421 /
    Standard-Webhooks-style). Present only on an Ed25519 key: a raw key carries
    no algorithm identifier, so an ML-DSA or ECDSA key is published as
    ``public_key`` (SPKI) only."""
    status: str
    activated_at: str | None = Field(None, alias="activatedAt")
    """May be a full ISO timestamp (Server ≥ v0.26.x) or a bare date string
    (older builds). Optional so the model parses either way."""
    retired_at: str | None = Field(None, alias="retiredAt")
    distrusted_from: str | None = Field(None, alias="distrustedFrom")
    """ISO instant from which the operator no longer vouches for what this key
    signs, present only on a key that was distrusted (a compromise cut). A
    verifier treats entries the key signed from this instant as unaccounted
    for, not as proof of tampering."""
    cose_algorithm: int | None = Field(None, alias="coseAlgorithm")
    """The COSE ``alg`` this key signs under: ``-50`` ML-DSA-87, ``-49``
    ML-DSA-65 or ``-35`` ES384, and ``-8`` EdDSA or ``-7`` ES256 on a key from
    a Server before 4.0.0. Authoritative per key. Absent when the Server cannot
    resolve the key's algorithm."""
    min_verifier_version: str | None = Field(None, alias="minVerifierVersion")
    """The lowest verifier release that can check signatures under this key.
    An older verifier reports them as unsupported, not as tampered."""
    statements: list[KeyStatement]
    """The signed statements that admit this key. ``activated_at`` and
    ``retired_at`` are the values they sign. Walk them from a key you pinned out
    of band, never from this document alone, to decide which keys to trust."""


class VerificationKeysResponse(BaseModel):
    """Response from GET /v1/verification-keys."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    data: list[VerificationKey]
    canonicalization: str
    envelope: str | None = None
    """The signed envelope format of each chain entry (COSE_Sign1)."""
    payload_format: str | None = Field(None, alias="payloadFormat")
    """The payload format inside the envelope (an in-toto v1 Statement)."""
    cose_algorithm: int | None = Field(None, alias="coseAlgorithm")
    """COSE ``alg`` of the active signing key."""
    signature_algorithm: str | None = Field(None, alias="signatureAlgorithm")
    signature_input_template: str | None = Field(None, alias="signatureInputTemplate")
    """Template for the canonical signature-input string (v0.25.x)."""
    anchored_from: str | None = Field(alias="anchoredFrom")
    """``sha256:<hex>`` of the SPKI DER of the key the serving process signs
    with, the key this document is anchored from. A convenience to compare
    against a pin you took out of band; it never substitutes for one. None on a
    process that holds no key."""
    key_statement_format: str = Field(alias="keyStatementFormat")
    """Content type of every key statement COSE_Sign1 in ``data[].statements``:
    ``application/vnd.agledger.key-statement+cbor``."""


SchemaVersionStatus = Literal["ACTIVE", "DISABLED"] | str
"""A Type schema version's ``status`` on the schema listing and detail reads.
Disabling a Type is ``schemas.disable()``, not a status write. Open with
``| str`` because it is read off a response."""

SchemaCompatibilityMode = Literal["none", "backward", "forward", "full"] | str
"""How a new version of a Type must relate to the previous one. Lowercase, which
is what every request site declares (register, preview, the import manifest's
``compatibility`` and the version PATCH), each as a strict enum."""

SchemaFieldMappingValueType = Literal[
    "number", "denomination", "string", "boolean", "datetime", "expression"
]
"""``valueType`` of a field mapping in a Type registration's ``fieldMappings``:
how the gate compares the criteria path to the evidence path. ``expression``
takes an ``expression`` string instead. Closed: register and preview declare a
strict enum."""


class SchemaApproval(TypedDict):
    """The ``approval`` block of a schema registration (``schemas.register()``),
    which makes the Type a permit Type: a Record of it is one proposed action
    that waits for an approver, and is then redeemed before the action runs. A
    schema read carries it back, None or absent on any other Type. Keyed by the
    wire (camelCase) names."""

    pendingTtlSeconds: int
    """How long a permit waits for a decision, in seconds."""
    approvedTtlSeconds: int
    """How long an approval lasts, in seconds."""
    maxRedemptions: NotRequired[int]
    """How many uses one approval covers."""


class SchemaVersionUpdate(TypedDict):
    """The body of ``schemas.update_version()``. The route declares
    ``additionalProperties: false`` and takes this one field."""

    compatibilityMode: SchemaCompatibilityMode


FederationVerdict = Literal["accept", "reject"]
"""The principal verdict a peer relays with a Settlement Signal or a co-sign
request. Closed: both routes declare a strict enum."""

FederationSettlementSignal = Literal["SETTLE", "HOLD", "RELEASE"]
"""The Settlement Signal a peer relays or asks to have co-signed. Closed: both
routes declare a strict enum. :data:`SettlementSignal` is the same set read off
a response, open with ``| str``."""


FederationPeerStatus = Literal["active", "paused", "revoked"] | str
"""``FederationPeer.status``. Pinned to a closed enum at every spec site that
serves it, including the ``status`` filter on the peer listing. A
named module-level alias so the enum-parity guard
(``tests/test_enum_parity.py``) can see and pin it. The ``| str`` still
protects a caller against a value a newer Server adds before this SDK names
it.

``suspended`` was a member and is gone. ``paused`` is an operator's hold on
outbound delivery (``federation_admin.pause_peer()``)."""


FederationPeerStatusFilter = Literal["active", "paused", "revoked"]
"""The peer statuses a status FILTER accepts, closed on purpose.

:data:`FederationPeerStatus` keeps its ``| str`` tail so a status a newer Server
adds still parses on a response. A filter is the other direction: the
querystring is a strict enum server-side, so anything else is a 400."""


class FederationPeer(BaseModel):
    """A peered Server, as served by ``GET /federation/v1/admin/peers`` and
    ``GET /federation/v1/admin/peers/{peerHubId}``.

    Federation is peer to peer: there is no hub, and ``peerHubId`` is only the
    name the identity field kept."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    peer_id: str = Field(alias="peerId")
    """Receiver-local row id of the registration. No admin path takes it."""
    peer_hub_id: str = Field(alias="peerHubId")
    """The peer identity every ``/federation/v1/admin/peers/{peerHubId}`` path
    takes, in canonical lowercase. Not ``peer_id``, which resolves nowhere."""
    peer_url: str = Field(alias="peerUrl")
    status: FederationPeerStatus
    created_at: str = Field(alias="createdAt")
    consecutive_delivery_failures: int | None = Field(
        None, alias="consecutiveDeliveryFailures"
    )
    """Failed delivery attempts since the last success, reset to 0 on a 2xx. Not
    purely a reachability count: a peer that answers and rejects the payload
    counts here too, because the message did not get through either way.
    ``last_delivery_error`` says which."""
    last_delivery_at: str | None = Field(None, alias="lastDeliveryAt")
    """When an outbound message last reached this peer with a 2xx. ``None``
    means nothing has been delivered yet, not that the peer is unreachable."""
    last_delivery_error: str | None = Field(None, alias="lastDeliveryError")
    """Why the most recent delivery attempt failed, cleared on the next
    success."""
    signing_public_key: str | None = Field(None, alias="signingPublicKey")
    """The peer's federation public key this Server holds (base64 SPKI DER),
    registered by the handshake: inbound messages verify under it while the row
    is active, and it is the ``wire.senderPublicKey`` a receipt seals. A row
    keeps one key for its life. Sent by a Server 2.2 or later."""
    held_legs: int = Field(alias="heldLegs")
    """Outbound legs held for this peer while it is paused."""
    paused_at: str | None = Field(alias="pausedAt")
    """When an operator paused the peer; None while it is not paused."""
    paused_by: dict[str, str] | None = Field(alias="pausedBy")
    """Who paused the peer: ``keyId`` and ``role``, plus ``oidcIss`` and ``oidcSub`` for an OIDC caller."""
    pause_reason: str | None = Field(alias="pauseReason")
    last_inbound_at: str | None = Field(alias="lastInboundAt")
    """When the peer last sent this Server a message."""
    last_inbound_kind: FederationPeerInboundKind | None = Field(alias="lastInboundKind")


class PeerHandshakeResult(BaseModel):
    """201 from ``POST /federation/v1/peer``: the registration this Server filed
    for the caller, and the keys the caller verifies it with."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    peered: Literal[True]
    """Always true; a refusal is a thrown 4xx, never a ``False`` here."""
    peer_id: str = Field(alias="peerId")
    """Receiver-local row id of the registration. No admin path takes it."""
    peer_hub_id: str = Field(alias="peerHubId")
    """The identity the registration is filed under, in canonical lowercase, and
    the one every ``/federation/v1/admin/peers/{peerHubId}`` path takes."""
    status: str
    """Peer status as created (``active``)."""
    server_signing_public_key: str = Field(alias="serverSigningPublicKey")
    """The receiving Server's federation signing public key (ML-DSA-87 or
    ES384), SPKI-DER base64. Verify
    every federation message it sends you against this."""
    server_hub_id: str | None = Field(None, alias="serverHubId")
    """The receiving Server's own hub id (its ``AGLEDGER_INSTANCE_ID``). Name it
    as ``peer_hub_id`` when you mint the reverse peering token on your Server.
    None when that Server has no UUID instance id, and then it cannot send you
    anything until one is set."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")


# Permits: approval before an action


class PermitRedemption(BaseModel):
    """One use of an approved permit (``records.redeem()``). Perform the action
    on this answer and on nothing else."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    action_digest: str = Field(alias="actionDigest")
    """The digest of the action the approval covers."""
    request_id: str = Field(alias="requestId")
    redemption_number: int = Field(alias="redemptionNumber")
    """Which use of the permit this is, from 1."""
    redemptions_allowed: int = Field(alias="redemptionsAllowed")
    """How many uses the approval allows."""
    redemptions_remaining: int = Field(alias="redemptionsRemaining")
    """How many uses were left after this one."""
    redeemed_at: str = Field(alias="redeemedAt")
    status: RecordStatus | str
    """The permit's status as this redemption left it: REDEEMED after the last
    use, else APPROVED."""
    deadline: str
    """When the approval ends."""
    replayed: bool
    """True when this ``request_id`` had already been redeemed and this is that
    answer again."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")


class PermitEvidenceDelegator(BaseModel):
    """The party a validated ``AGLedger-On-Behalf-Of`` token said a call was
    for."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    iss: str
    sub: str


class PermitEvidenceActor(BaseModel):
    """Who wrote a permit entry, as the chain records it."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    key_id: str = Field(alias="keyId")
    """The API key that called. A sign-in or an ephemeral cert has none and
    carries one fixed id; ``oidc_iss`` and ``oidc_sub`` say who that was."""
    role: str
    """``agent``, ``admin`` or ``platform``."""
    owner_id: str = Field(alias="ownerId")
    """The agent for an agent key, the org for an admin one."""
    display_name: str | None = Field(None, alias="displayName")
    """The owner's name now. Not part of the entry."""
    oidc_iss: str | None = Field(None, alias="oidcIss")
    oidc_sub: str | None = Field(None, alias="oidcSub")
    on_behalf_of: PermitEvidenceDelegator | None = Field(None, alias="onBehalfOf")
    """The party a validated ``AGLedger-On-Behalf-Of`` token said the call was
    for."""


PermitEvidenceCheckName = (
    Literal[
        "chain_intact",
        "record_matches_chain",
        "decider_is_separate",
        "action_digest_consistent",
        "redemptions_within_approval",
        "redemption_numbers_complete",
        "redemptions_match_chain",
        "no_redemption_after_end",
    ]
    | str
)
"""The names of the checks ``GET /v1/records/{id}/permit-evidence`` runs. Open
with ``| str`` because it is read off a response."""


class PermitEvidenceRequest(BaseModel):
    """The creation entry of a permit."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    requested_at: str = Field(alias="requestedAt")
    actor: PermitEvidenceActor
    deadline: str | None = None
    """How long it could wait undecided."""


class PermitEvidenceDecision(BaseModel):
    """What was decided on a permit, by whom and when."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    outcome: Literal["approved", "denied", "none"] | str
    """``none`` when no approver decided it."""
    decided_at: str | None = Field(None, alias="decidedAt")
    actor: PermitEvidenceActor | None = None
    statement: str | None = None
    """The approver's ``note``, or its ``reason`` for a denial."""
    deadline: str | None = None
    """When the approval ends; None unless approved."""
    redemptions_allowed: int | None = Field(None, alias="redemptionsAllowed")
    """How many uses the approval allowed; None unless approved."""


class PermitEvidenceRedemption(BaseModel):
    """One use of a permit, from its chain entry and the stored use."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    redemption_number: int | None = Field(None, alias="redemptionNumber")
    request_id: str | None = Field(None, alias="requestId")
    redeemed_at: str | None = Field(None, alias="redeemedAt")
    redeemed_by_key_id: str | None = Field(None, alias="redeemedByKeyId")
    chain_position: int | None = Field(None, alias="chainPosition")
    """Its PERMIT_REDEEMED entry; None when the chain holds none."""


class PermitEvidenceRevocation(BaseModel):
    """Who withdrew a permit, when and why."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    revoked_at: str = Field(alias="revokedAt")
    actor: PermitEvidenceActor
    reason: str | None = None


class PermitEvidenceExpiry(BaseModel):
    """When a permit ran out of time, and from which status."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    expired_at: str = Field(alias="expiredAt")
    previous_status: str | None = Field(None, alias="previousStatus")


class PermitEvidenceCheck(BaseModel):
    """One check of a permit's evidence, passed or failed."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    name: PermitEvidenceCheckName
    passed: bool
    detail: str


class PermitEvidenceNotChecked(BaseModel):
    """Something a permit's evidence does not establish, and why."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    name: str
    detail: str


class PermitEvidenceReport(BaseModel):
    """The evidence on one permit (``records.get_permit_evidence()``): who asked
    for which exact action, who decided and when, every use, and the checks that
    hold the signed entries, the Record and the stored uses to each other. It
    describes what happened; only a redeem clears an action to run."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="allow", populate_by_name=True
    )

    record_id: str = Field(alias="recordId")
    type: str
    contract_version: str = Field(alias="contractVersion")
    """The Type version the permit is pinned to."""
    status: RecordStatus | str
    overall: Literal["consistent", "inconsistent"] | str
    """``inconsistent`` when any check failed."""
    action_digest: str | None = Field(None, alias="actionDigest")
    criteria: dict[str, Any]
    """The exact action, from the signed creation entry."""
    requested_by: PermitRequester | None = Field(None, alias="requestedBy")
    principal_agent_id: str = Field(alias="principalAgentId")
    """The agent that created the permit."""
    request: PermitEvidenceRequest | None = None
    """The creation entry. None when the chain holds none."""
    decision: PermitEvidenceDecision
    redemptions: list[PermitEvidenceRedemption]
    """Every use, in chain order, then any stored use no entry accounts for."""
    revocation: PermitEvidenceRevocation | None = None
    expiry: PermitEvidenceExpiry | None = None
    checks: list[PermitEvidenceCheck]
    """Every check, passed or failed."""
    not_checked: list[PermitEvidenceNotChecked] = Field(alias="notChecked")
    """What this answer does not establish, and why."""
    next_steps: list[NextStep] | None = Field(None, alias="nextSteps")
    record_read: RecordReadCompletion | None = Field(None, alias="recordRead")
    """Present on a read the Server logs: one by a caller that is not a party to
    the Record."""


# Gate policy: which requests an API gateway holds for approval


class GatePolicyPath(TypedDict, total=False):
    """The path a gate policy route matches: one of ``exact`` or ``prefix``."""

    exact: str
    """This path and no other."""
    prefix: str
    """This path and every path below it."""


class GatePolicyCaller(TypedDict):
    """Where the gateway puts the caller it authenticated, which becomes the
    permit's ``requested_by``."""

    subjectHeader: str
    issuerHeader: NotRequired[str]


class GatePolicyRoute(TypedDict):
    """One route of a gate policy: the requests it matches are held until a
    permit of ``type`` is approved. Keyed by the wire (camelCase) names, so a
    route read from ``admin.get_gate_policy()`` goes back to
    ``admin.set_gate_policy()`` as it is."""

    hosts: NotRequired[list[str]]
    """Exact host names, lowercase, without a port. Omit to match any host."""
    methods: NotRequired[list[str]]
    """HTTP methods, uppercase. Omit to match any method. A route that lists GET
    holds HEAD too."""
    path: GatePolicyPath
    type: str
    """The permit Type the approval is asked for under.
    ``permit-http-request-v1`` is seeded for this."""
    boundHeaders: list[str]
    """Headers whose values are part of the approved action."""
    body: Literal["full", "digest", "none"]
    """How much of the body the action carries: its digest and readable JSON,
    its digest only, or nothing."""
    caller: GatePolicyCaller


class GatePolicy(TypedDict):
    """An org's gate policy (``admin.get_gate_policy()`` and
    ``set_gate_policy()``). The wire dict itself, keyed by the camelCase wire
    names."""

    orgId: str
    routes: list[GatePolicyRoute]
    """In order; the first route that matches a request decides."""
    updatedAt: str | None
    """When the list was last replaced; None when this org never had one."""
    managedBy: Literal["provisioning"] | None
    """``provisioning`` while the provisioning directory declares this list,
    which refuses a replacement with 409."""
    declaredUnapplied: str | None
    """Why the list the provisioning directory last declared was not applied, or
    None."""
    checksRefused: bool
    """True while the org has no list but a declared one that was refused: every
    gate check answers ``gate-unavailable``."""
    nextSteps: NotRequired[list[dict[str, Any]]]
