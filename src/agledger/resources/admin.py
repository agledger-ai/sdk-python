"""Admin resource: org governance, key management, org provisioning,
vault inspection, and platform operations. Requires an ``admin``-role key."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any, Literal, overload

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg
from agledger.types import (
    ApiKeyRole,
    AutoProvisionScopeProfile,
    GatePolicy,
    GatePolicyRoute,
    KeyOwnerType,
    TrustedIssuer,
    TrustedIssuerAlg,
    TrustedIssuerAppliesTo,
    VaultScanJob,
)


class AdminRecordsResource:
    """Admin sub-resource for Records: org-wide listing and historical backfill."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, **params: Any) -> dict[str, Any]:
        """List Records across all orgs (platform admin). Supports filters."""
        return self._http.get_page("/v1/admin/records", params=params)

    def import_(
        self,
        *,
        org_id: str,
        source: str,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Backfill historical Records from an external source. Up to 100 entries per
        batch, atomic per request. Each imported entry lands directly in its declared
        terminal state with backdated timestamps and a ``BACKFILL_IMPORT`` vault entry
        tagged with the given source label.

        Platform-tier: this is a cross-org operator surface, so an org ``admin``
        key is refused with 403 naming ``BACKFILL_IMPORT``. Use a platform key.

        Returns ``{"source", "count", "imported": [...], "nextSteps"}``, where
        each ``imported`` entry is ``{"index", "recordId", "chainPosition"}``
        aligned 1:1 with ``records``, plus ``advisoryWarnings`` when the org let
        that entry past a check it configured as advisory. Set ``"publisher"`` on an item when two
        publishers offer the same type in the org, otherwise the batch is
        refused with 422 naming the offending index.
        """
        return self._http.post(
            "/v1/admin/records/import",
            json={"orgId": org_id, "source": source, "records": records},
        )


class AdminVaultAnchorsResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, *, record_id: str) -> dict[str, Any]:
        """List one Record's vault anchors. ``record_id`` is required: the route
        refuses a call without it.

        Each anchor carries its ``chainPosition``, how many stored ``versions``
        the bucket holds for its key, and ``hidden`` when the bucket holds an
        anchor this database has no entry for."""
        return self._http.get("/v1/admin/vault/anchors", params={"recordId": record_id})

    def verify(
        self, *, record_id: str, chain_position: int | None = None
    ) -> dict[str, Any]:
        """Verify vault trust anchors for a Record. Each result's ``outcome``
        is ``verified``, ``tamper``, ``fork``, ``superseded``, ``hidden``,
        ``no_such_key``, ``deleted`` (the anchor this Server recorded as
        written is gone from the bucket), ``missing_or_hidden``,
        ``empty_body``, ``s3_error``, ``no_checkpoint`` or
        ``anchoring_disabled``."""
        body: dict[str, Any] = {"recordId": record_id}
        if chain_position is not None:
            body["chainPosition"] = chain_position
        return self._http.post("/v1/admin/vault/anchors/verify", json=body)

    def reconcile(
        self, *, max_keys: int | None = None, deadline_ms: int | None = None
    ) -> dict[str, Any]:
        """Walk the anchor bucket against this database.

        The counters cover the whole walk; ``findings`` is a capped sample of
        it, so a short ``findings`` beside a large ``rewound`` is the cap and
        not a disagreement. ``truncated`` says the walk stopped on its key cap
        or its time budget rather than running out of keys.

        ``status`` is ``disabled``, ``ok``, ``incomplete``, ``acknowledged``,
        ``anchors_missing`` or ``findings``. ``anchors_missing``: no anchored
        position is past this database, and anchors this Server recorded as
        written are gone from the bucket; writes are not refused, since the
        database holds those positions. ``missingInBucket`` counts them and
        ``missingAnchors`` names up to 100 (``recordId``, ``chainPosition``,
        ``landedAt``, and ``scittOrgId`` on a SCITT tree-head anchor), vault
        checkpoints first. ``scitt`` counts the SCITT tree-head anchors on
        their own (``scannedKeys``, ``logsInBucket``, ``rewound``,
        ``missingLocally``, ``forked``, ``acknowledged``, ``hidden``,
        ``unverified``, ``missingInBucket``); every one of them is also in the
        totals. A finding on a SCITT anchor carries ``scittOrgId``.
        """
        body: dict[str, Any] = {}
        if max_keys is not None:
            body["maxKeys"] = max_keys
        if deadline_ms is not None:
            body["deadlineMs"] = deadline_ms
        return self._http.post("/v1/admin/vault/anchors/reconcile", json=body)


class AdminVaultScanResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def run(
        self,
        *,
        record_ids: list[str] | None = None,
        record_id: str | None = None,
    ) -> dict[str, Any]:
        """Start a vault integrity scan job."""
        body: dict[str, Any] = {}
        if record_ids is not None:
            body["recordIds"] = record_ids
        if record_id is not None:
            body["recordId"] = record_id
        return self._http.post("/v1/admin/vault/scan", json=body)

    def status(self, job_id: str) -> VaultScanJob:
        """Get the status of a vault scan job.

        Each ``result.brokenRecords[]`` / ``result.globalChains.brokenChains[]``
        row names the break that withholds the chain's checkpoint in
        ``reason``; an earlier key-window or unsupported-algorithm entry the
        walk passed on the way is ``firstFinding`` (``{brokenAt, reason}``).
        ``signature_missing`` is an unsigned entry where the install could not
        have written one and ``checkpoint_unsigned`` an unsigned checkpoint
        written once it signs; ``result.orgAdminReads.brokenOrgs[]`` reports the
        read-log equivalents as ``leaf_signature_missing`` and
        ``checkpoint_unsigned``. An entry, checkpoint or leaf signed under a key
        no signed key statement anchors breaks as ``signing_key_unanchored``,
        ``checkpoint_key_unanchored`` or ``leaf_key_unanchored``; the key-trust
        walk itself is ``result.keyRegistry``."""
        return self._http.get(f"/v1/admin/vault/scan/{seg(job_id)}")

    def list(self) -> dict[str, Any]:
        """List current and recent vault scan jobs (active, last completed, recent)."""
        return self._http.get("/v1/admin/vault/scan")


class AdminVaultSigningKeysResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self) -> dict[str, Any]:
        """List vault signing keys."""
        return self._http.get("/v1/admin/vault/signing-keys")

    def rotate(self) -> dict[str, Any]:
        """Rotate the vault signing key."""
        return self._http.post("/v1/admin/vault/signing-keys/rotate", json={})

    def retire(self, key_id: str, *, force: bool | None = None) -> dict[str, Any]:
        """Retire one signing key by its ``keyId`` (a 16-hex fingerprint, not a
        UUID). Retiring the only key able to sign is refused, so rotate first,
        and call this on a process holding a different, active key.

        ``force`` skips the quiet period, for a key known to be compromised. It
        also retires every key the Server's key-trust walk no longer reaches
        once the forced closure is in place (``unanchoredKeyIds``), and revokes
        every unexpired ephemeral cert the retired key or any of those keys
        minted: ``revokedCertCount`` says how many (always 0 on an unforced
        retirement, whose certs lapse on their own TTL).

        ``alreadyRetired`` is true when the key was retired before this call,
        and ``retiredAt`` is then the original retirement. ``closureDigest`` is
        the SHA-256 of the closure statement the call wrote, or None when it
        wrote none. ``retiredSpkiSha256`` is the value to name the key by in
        ``VAULT_DISTRUSTED_KEYS`` or ``VAULT_TRUST_ANCHORS``.

        ``historySeal`` (``{id, treeSize, rootHash}``) is the history seal the
        retirement wrote: one ML-DSA signature over a Merkle root of every
        chain's tip, written when a key whose algorithm is not ML-DSA is
        retired by a process signing with ML-DSA. None otherwise.
        ``compliance.list_history_seals()`` lists every seal.

        ``historyUnsealedUnder`` is the algorithm this process signs with when
        that is why the retired key has no history seal: neither it nor the
        retired key is ML-DSA (ES384 on a FIPS-mode host), and a seal is an
        ML-DSA signature. None otherwise.
        """
        body: dict[str, Any] = {}
        if force is not None:
            body["force"] = force
        return self._http.post(
            f"/v1/admin/vault/signing-keys/{seg(key_id)}/retire", json=body
        )


class AdminVaultRewindResource:
    """Chain-rewind state. A detected rewind refuses chain writes until an
    operator acknowledges it, which appends a ``RESTORE_EPOCH`` entry."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def get(self) -> dict[str, Any]:
        """Read the chain rewind state. ``blocked`` is true while writes are refused."""
        return self._http.get("/v1/admin/vault/rewind")

    def acknowledge(self, *, note: str | None = None) -> dict[str, Any]:
        """Acknowledge a detected chain rewind and lift the write refusal.

        ``note`` records what was reconciled and by whom, and is written into
        the chain entry this call appends.
        """
        body: dict[str, Any] = {}
        if note is not None:
            body["note"] = note
        return self._http.post("/v1/admin/vault/rewind/acknowledge", json=body)


class AdminVaultResource:
    """Admin sub-resource for vault inspection and signing-key management."""

    def __init__(self, http: HttpClient) -> None:
        self.anchors: AdminVaultAnchorsResource = AdminVaultAnchorsResource(http)
        self.scan: AdminVaultScanResource = AdminVaultScanResource(http)
        self.signing_keys: AdminVaultSigningKeysResource = (
            AdminVaultSigningKeysResource(http)
        )
        self.rewind: AdminVaultRewindResource = AdminVaultRewindResource(http)


def _api_key_filters(
    owner_id: str | None,
    org_id: str | None,
    owner_type: str | None,
    role: str | None,
    is_active: bool | None,
    created_before: str | None,
    expires_before: str | None,
    never_expires: bool | None,
    limit: int | None,
    cursor: str | None,
    last_used_before: str | None = None,
    never_used: bool | None = None,
) -> dict[str, Any]:
    """Build the ``GET /v1/admin/api-keys`` querystring from snake_case kwargs.

    The route is ``additionalProperties: false``, so a snake_case key on the
    wire is a 400 and not a silently ignored filter. This builder converts each
    snake_case kwarg to its camelCase wire name.
    """
    params: dict[str, Any] = {}
    if owner_id is not None:
        params["ownerId"] = owner_id
    if org_id is not None:
        params["orgId"] = org_id
    if owner_type is not None:
        params["ownerType"] = owner_type
    if role is not None:
        params["role"] = role
    if is_active is not None:
        params["isActive"] = is_active
    if created_before is not None:
        params["createdBefore"] = created_before
    if expires_before is not None:
        params["expiresBefore"] = expires_before
    if never_expires is not None:
        params["neverExpires"] = never_expires
    if last_used_before is not None:
        params["lastUsedBefore"] = last_used_before
    if never_used is not None:
        params["neverUsed"] = never_used
    if limit is not None:
        params["limit"] = limit
    if cursor is not None:
        params["cursor"] = cursor
    return params


def _api_key_update_body(params: dict[str, Any]) -> dict[str, Any]:
    """``PATCH /v1/admin/api-keys/{keyId}``: snake_case kwargs to the wire body.

    ``allowed_ips=None`` is kept and sent as null, because null is how the
    route is told to remove the restriction."""
    mapping = {
        "is_active": "isActive",
        "scope_profile": "scopeProfile",
        "allowed_ips": "allowedIps",
    }
    return {mapping.get(k, k): v for k, v in params.items()}


def _bulk_revoke_body(
    key_ids: list[str] | None,
    owner_id: str | None,
    role: str | None,
    created_before: str | None,
    last_used_before: str | None,
    never_used: bool | None,
    reason: str | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if key_ids is not None:
        body["keyIds"] = key_ids
    if owner_id is not None:
        body["ownerId"] = owner_id
    if role is not None:
        body["role"] = role
    if created_before is not None:
        body["createdBefore"] = created_before
    if last_used_before is not None:
        body["lastUsedBefore"] = last_used_before
    if never_used is not None:
        body["neverUsed"] = never_used
    if reason is not None:
        body["reason"] = reason
    return body


def _trusted_issuer_body(params: dict[str, Any]) -> dict[str, Any]:
    """Map snake_case trusted-issuer kwargs to the camelCase wire body.

    A ``None`` value means "leave this field alone" and is dropped, so an
    unpassed keyword and an explicitly passed ``None`` are the same request.
    Three fields (``allowedAlgs``, ``autoProvisionScopeProfile`` and
    ``subjectAllowlist``) also accept a literal null on the wire, which clears
    them, and this builder cannot express that. Send the null through the raw
    request escape hatch::

        client.request(
            "PATCH",
            f"/v1/admin/trusted-issuers/{seg(issuer_id)}",
            json={"autoProvisionScopeProfile": None},
        )
    """
    mapping = {
        "org_id": "orgId",
        "issuer_url": "issuerUrl",
        "jwks_uri": "jwksUri",
        "expected_audience": "expectedAudience",
        "expected_azp": "expectedAzp",
        "applies_to": "appliesTo",
        "claim_mapping": "claimMapping",
        "allowed_algs": "allowedAlgs",
        "max_credential_ttl_seconds": "maxCredentialTtlSeconds",
        "auto_provision_agents": "autoProvisionAgents",
        "auto_provision_scope_profile": "autoProvisionScopeProfile",
        "auto_provision_max_agents": "autoProvisionMaxAgents",
        "jti_single_use": "jtiSingleUse",
        "subject_allowlist": "subjectAllowlist",
        "subject_allowlist_add": "subjectAllowlistAdd",
        "subject_allowlist_remove": "subjectAllowlistRemove",
        "label": "label",
        "enabled": "enabled",
    }
    return {mapping.get(k, k): v for k, v in params.items() if v is not None}


class AdminTrustedIssuersResource:
    """Trusted OIDC issuers: register the IdPs whose tokens may be exchanged
    for ephemeral signing certs via ``POST /v1/auth/oidc/cert``."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, **params: Any) -> dict[str, Any]:
        """List trusted issuers, optionally filtered by org, scope, or enabled state."""
        return self._http.get_page("/v1/admin/trusted-issuers", params=params)

    def create(
        self,
        *,
        issuer_url: str,
        expected_audience: str,
        org_id: str | None = None,
        jwks_uri: str | None = None,
        expected_azp: str | None = None,
        applies_to: TrustedIssuerAppliesTo | None = None,
        claim_mapping: dict[str, str] | None = None,
        allowed_algs: list[TrustedIssuerAlg] | None = None,
        max_credential_ttl_seconds: int | None = None,
        auto_provision_agents: bool | None = None,
        auto_provision_scope_profile: AutoProvisionScopeProfile | None = None,
        auto_provision_max_agents: int | None = None,
        jti_single_use: bool | None = None,
        subject_allowlist: list[str] | None = None,
        label: str | None = None,
        enabled: bool | None = None,
    ) -> TrustedIssuer:
        """Register a trusted OIDC issuer.

        ``auto_provision_agents`` lets the first token exchange from a subject
        this Server has never seen create the agent under this row's org, and
        needs ``org_id`` and ``auto_provision_scope_profile`` set with it. The
        profile is also the scope ceiling for every cert minted from the issuer,
        so clearing the flag stops new agents without lifting the ceiling off
        the ones already created. ``auto_provision_max_agents`` caps how many
        this issuer may create (default 1000).

        ``jti_single_use`` makes an admin OIDC bearer this issuer validates
        good for one request per token id: a second presentation is refused
        with 401. A client using a function-form ``bearer_token`` against such
        an issuer must mint a fresh token on every call, which the SDK allows
        for by calling the function per request and caching nothing.
        ``subject_allowlist`` admits only the listed token subjects (matched
        exactly against ``sub``); None, the default, admits any."""
        body = _trusted_issuer_body(
            {
                "issuer_url": issuer_url,
                "expected_audience": expected_audience,
                "org_id": org_id,
                "jwks_uri": jwks_uri,
                "expected_azp": expected_azp,
                "applies_to": applies_to,
                "claim_mapping": claim_mapping,
                "allowed_algs": allowed_algs,
                "max_credential_ttl_seconds": max_credential_ttl_seconds,
                "auto_provision_agents": auto_provision_agents,
                "auto_provision_scope_profile": auto_provision_scope_profile,
                "auto_provision_max_agents": auto_provision_max_agents,
                "jti_single_use": jti_single_use,
                "subject_allowlist": subject_allowlist,
                "label": label,
                "enabled": enabled,
            }
        )
        return self._http.post("/v1/admin/trusted-issuers", json=body)

    def get(self, issuer_id: str) -> TrustedIssuer:
        """Get a trusted issuer by ID."""
        return self._http.get(f"/v1/admin/trusted-issuers/{seg(issuer_id)}")

    def update(self, issuer_id: str, **params: Any) -> TrustedIssuer:
        """Merge-update a trusted issuer (PATCH semantics).

        Takes the keywords :meth:`create` takes except ``org_id``. A list sent
        here replaces the stored one. To change single subjects instead, send
        ``subject_allowlist_add`` or ``subject_allowlist_remove`` (1 to 1000
        each): the Server applies them to the stored list under a row lock, so
        concurrent edits all land. Adding a subject already listed, or removing
        one that is not, changes nothing. Neither goes with
        ``subject_allowlist``, and a subject goes in one of the two only. A row
        with no list admits every subject and answers 422
        ``current_state="no_subject_allowlist"``; a removal that would empty the
        list answers ``current_state="subject_allowlist_would_be_empty"``. A
        removal binds new tokens: follow it with :meth:`revoke_certs` to bound
        certs already minted."""
        return self._http.patch(
            f"/v1/admin/trusted-issuers/{seg(issuer_id)}",
            json=_trusted_issuer_body(params),
        )

    def delete(self, issuer_id: str) -> dict[str, Any]:
        """Delete a trusted issuer. Returns 409 if live certs still reference it;
        disable it (``update(id, enabled=False)``) and revoke its certs first."""
        return self._http.delete(f"/v1/admin/trusted-issuers/{seg(issuer_id)}")

    def revoke_certs(self, issuer_id: str) -> dict[str, Any]:
        """Revoke every live ephemeral cert issued under this issuer."""
        return self._http.post(
            f"/v1/admin/trusted-issuers/{seg(issuer_id)}/revoke-certs", json={}
        )


class AdminResource:
    """Admin operations: orgs, API keys, records, vault, and trusted issuers."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http
        self.records: AdminRecordsResource = AdminRecordsResource(http)
        self.vault: AdminVaultResource = AdminVaultResource(http)
        self.trusted_issuers: AdminTrustedIssuersResource = AdminTrustedIssuersResource(
            http
        )

    # --- Ops summary + ephemeral certs ---

    def get_ops_summary(self) -> dict[str, Any]:
        """Get a consolidated operations snapshot (license, system, queues,
        federation, vault, webhooks, partitions).

        ``vault`` always carries ``signingKeys``, ``anchoring`` and
        ``orgReadsCheckpoints`` (``cron``, ``lastCheckpointAt``,
        ``workerScheduled``). The last of those is the platform-wide read
        transparency sweep posture; per-org detail is
        ``audit.org_reads_checkpoints.list().checkpointing``, which is a
        different shape.

        ``federation.peers`` counts peers by delivery state; ``federation.legs``
        counts delivery per leg (one record, one peer, one kind): ``retrying``
        (pending after at least one failed attempt, retrying on their own),
        ``failed``, and ``oldestRetryingAt`` (``None`` when none retries). A
        peer reads ``delivering`` again after its next success on any record,
        while a leg that keeps failing stays pending; a record's own legs are
        ``federation_legs`` on ``records.get()``.

        ``backup`` is the newest database backup: ``status`` (a
        :data:`~agledger.types.BackupStatus`; ``stale`` past ``maxAgeHours``),
        ``lastCompletedAt``, ``lastStartedAt``, ``sizeBytes``, ``source`` (a
        :data:`~agledger.types.BackupSource`) and ``ageSeconds``.
        ``secretRotation`` says what still depends on a previous secret after
        an ``API_KEY_SECRET`` or webhook-key rotation:
        ``previousApiKeySecretConfigured``, ``apiKeys`` (``rotationStartedAt``,
        ``active``, ``rehashed``, ``seenSinceRotation``, ``notSeen``) and
        ``webhookSecrets`` (``underCurrentKey``, ``underPreviousKey``,
        ``undecryptable``, ``unchecked``); a count is None when it could not be
        read. ``vault.anchoring`` adds ``pendingAnchors`` and
        ``oldestPendingAnchorAt`` (checkpoints waiting for their anchor),
        ``lastAnchorError``, and ``scittStalledLogs``, ``scittLastFailureAt``
        and ``scittStallAfterFailures`` for SCITT tree-head anchoring.
        ``federation.peers.paused`` counts peers an operator paused and
        ``federation.legs.held`` the legs held for them.
        ``webhooks.ownerDeactivated`` counts subscriptions whose owning agent or
        org was deactivated, which stops their deliveries."""
        return self._http.get("/v1/admin/ops-summary")

    def revoke_ephemeral_cert(self, cert_id: str) -> dict[str, Any]:
        """Revoke a single ephemeral signing cert by ID."""
        return self._http.post(f"/v1/admin/ephemeral-certs/{seg(cert_id)}/revoke", json={})

    def list_ephemeral_certs(self, **params: Any) -> dict[str, Any]:
        """List the ephemeral certs issued by the OIDC exchange, newest first. By
        default only certs that still authenticate; ``includeExpired`` and
        ``includeRevoked`` add the others. Filters: ``agentId``,
        ``trustedIssuerId``; cursor-paged with ``limit`` and ``cursor``. Rows
        carry identifiers and instants only, including who revoked a cert and
        why (``revocationReason``)."""
        return self._http.get_page("/v1/admin/ephemeral-certs", params=params)

    def revoke_agent_certs(self, agent_id: str) -> dict[str, Any]:
        """Revoke every live ephemeral cert of one agent in a single transaction.
        The agent stays active and can exchange a fresh OIDC token at once;
        :meth:`deactivate_agent` refuses that too. An agent with no live cert
        answers ``revokedCount: 0``."""
        return self._http.post(f"/v1/admin/agents/{seg(agent_id)}/revoke-certs", json={})

    def get_issuer(self) -> dict[str, Any]:
        """Read the issuer this Server signs under, as the database recorded it,
        beside the value this process is configured with, any pending change and
        the last completed one. Platform key with ``admin:system``."""
        return self._http.get("/v1/admin/issuer")

    def announce_issuer_change(self, *, issuer: str, note: str | None = None) -> dict[str, Any]:
        """Announce a change of the Server issuer: the named procedure for moving
        to a new ``AGLEDGER_EXTERNAL_URL``. Call it on a Server still running
        under the current issuer; it signs the announcement and records the
        successor as pending. Then restart every process with
        ``AGLEDGER_EXTERNAL_URL`` set to exactly ``issuer``. Nothing else changes
        until that restart. Platform key with ``admin:system``."""
        body: dict[str, Any] = {"issuer": issuer}
        if note is not None:
            body["note"] = note
        return self._http.post("/v1/admin/issuer/change", json=body)

    def withdraw_issuer_change(self, *, note: str | None = None) -> dict[str, Any]:
        """Withdraw a pending issuer change before any process has booted under
        it. Refused with 422 when nothing is pending."""
        body: dict[str, Any] = {}
        if note is not None:
            body["note"] = note
        return self._http.post("/v1/admin/issuer/change/withdraw", json=body)

    # --- Orgs ---

    def list_orgs(self, **params: Any) -> dict[str, Any]:
        """List all orgs on the platform."""
        return self._http.get_page("/v1/admin/orgs", params=params)

    def create_org(
        self,
        *,
        name: str | None = None,
        display_name: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a new org.

        Only on a Server running multi-org: the route is registered only
        there, is absent from the published OpenAPI, and 404s on a
        single-org install, which is the default. Provision orgs there through
        the operator ``provisioning/`` YAML.
        """
        body: dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if display_name is not None:
            body["displayName"] = display_name
        if config is not None:
            body["config"] = config
        return self._http.post("/v1/admin/orgs", json=body)

    def get_gate_policy(self, *, org_id: str | None = None) -> GatePolicy:
        """The org's gate policy: the ordered list of requests an API gateway
        holds for approval when it asks ``/v1/gate/check`` or
        ``/v1/gate/forward-auth`` before forwarding. An org that never wrote one
        holds nothing. A platform key names the org with ``org_id``; an admin
        key is bound to its own."""
        return self._http.get("/v1/admin/gate/policy", params={"orgId": org_id} if org_id is not None else None)

    def set_gate_policy(self, *, routes: list[GatePolicyRoute], org_id: str | None = None) -> GatePolicy:
        """Replace the org's whole gate policy. The first route in list order
        that matches a request decides which permit Type its approval is asked
        under; a request no route matches is allowed with nothing recorded.
        ``routes=[]`` holds nothing. A list the provisioning directory declares
        refuses this with 409 ``PROVISIONING_MANAGED``."""
        return self._http.put(
            "/v1/admin/gate/policy",
            json={"routes": routes},
            params={"orgId": org_id} if org_id is not None else None,
        )

    def get_org_config(self, org_id: str) -> dict[str, Any]:
        """Get an org's configuration.

        ``config`` holds what this org set; it is not what the org runs on. The
        response also carries ``enforcement``, the resolved values actually in
        force, ``enforcementDefaults``, the install-wide floor, and
        ``enforcementSource``, which says per field whether the resolved value
        came from the org (``"org"``) or the default (``"default"``). Read
        ``enforcement`` to answer what applies and ``enforcementSource`` to
        answer who decided it; ``config.enforcement`` answers neither on its own,
        because an unset override is absent there rather than zero.

        ``config.disputes.autoReadjudicate`` is the auto-readjudication window
        (``deadlineGraceSeconds``, ``toleranceExpansion``), null when the org has
        not configured one, and ``config.enforcement.defaultMaxRevisions`` is the
        rework cap new Records inherit.

        The re-check on dispute open runs the inputs the gate ran (the record's
        deadline, the completion's arrival, the org config and the record's
        enforcement modes), with the tolerance alone widened.
        ``toleranceExpansion`` (1 to 3) multiplies every numeric tolerance band
        except ``graceSeconds``; ``deadlineGraceSeconds`` (0 to 86400) is added
        to the record's ``tolerance.graceSeconds`` instead. A rule the gate
        failed has to clear on its own evaluation: one that reads as passing
        only because its enforcement mode became advisory or none after the
        verdict leaves the dispute at the evidence window, with that rule in
        ``failingRuleIds``.
        """
        return self._http.get(f"/v1/admin/orgs/{seg(org_id)}/config")

    def update_org_config(self, org_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Partially update an org's configuration (PATCH semantics).

        Every ``enforcement`` field takes null now, and null means clear the
        override so the field falls back to the install default. That is a
        different request from leaving the key out, which leaves the stored
        override alone, so build the body explicitly rather than dropping Nones.
        ``enforcement.defaultMaxRevisions`` (1 to 20) and ``disputes`` (with its
        ``autoReadjudicate`` block, or null to turn auto-readjudication off) are
        settable here.
        """
        return self._http.patch(f"/v1/admin/orgs/{seg(org_id)}/config", json=config)

    # --- Agents ---

    def list_agents(self, **params: Any) -> dict[str, Any]:
        """List all registered agents on the platform."""
        return self._http.get_page("/v1/admin/agents", params=params)

    def create_agent(
        self,
        *,
        org_id: str,
        display_name: str,
        agent_card_url: str | None = None,
        oidc_iss: str | None = None,
        oidc_sub: str | None = None,
    ) -> dict[str, Any]:
        """Create a new agent.

        ``display_name`` is the agent's name and is unique within the org; the
        route is ``additionalProperties: false`` and accepts no
        separate ``name``, so passing one is a 400 rather than an ignored field.
        A name in use is a :class:`~agledger.ConflictError` whose
        ``existing_id`` is the agent holding it; ``recovery_hint`` says whether
        to use that agent or to send another name.

        Set ``oidc_iss`` and ``oidc_sub`` together to bind the agent to an
        external identity: with both set, ``POST /v1/auth/oidc/cert`` resolves
        this agent from a token carrying that issuer and subject, so the IdP
        needs to know nothing about AGLedger. ``oidc_sub`` is the subject claim
        verbatim as the IdP issues it, and is unique per (org, issuer).
        """
        body: dict[str, Any] = {"orgId": org_id, "displayName": display_name}
        if agent_card_url is not None:
            body["agentCardUrl"] = agent_card_url
        if oidc_iss is not None:
            body["oidcIss"] = oidc_iss
        if oidc_sub is not None:
            body["oidcSub"] = oidc_sub
        return self._http.post("/v1/admin/agents", json=body)

    def set_capabilities(
        self, agent_id: str, *, contract_types: list[str]
    ) -> dict[str, Any]:
        """Set an agent's Type capabilities (PUT, which replaces all).

        Body field is ``contractTypes`` on the wire.
        """
        return self._http.put(
            f"/v1/admin/agents/{seg(agent_id)}/capabilities",
            json={"contractTypes": contract_types},
        )

    def get_fleet_capabilities(self, **params: Any) -> dict[str, Any]:
        """Get capabilities of all agents in the fleet."""
        return self._http.get_page("/v1/admin/agents/capabilities", params=params)

    # --- Deactivate ---

    def deactivate_org(
        self,
        org_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Deactivate an org. Revokes all API keys owned by the org and its
        live ephemeral certs: ``keysRevoked`` and ``certsRevoked`` count them."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return self._http.post(f"/v1/admin/orgs/{seg(org_id)}/deactivate", json=body)

    def deactivate_agent(
        self,
        agent_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Deactivate an agent. Revokes the agent's API keys and live ephemeral
        certs: ``keysRevoked`` and ``certsRevoked`` count them."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return self._http.post(f"/v1/admin/agents/{seg(agent_id)}/deactivate", json=body)

    def reactivate_org(
        self,
        org_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Reactivate a deactivated org.

        Idempotent: an already-active org comes back with
        ``wasDeactivated: false`` rather than an error, so an operator running
        it twice during an incident gets the account on either way.
        Reactivation does NOT restore the API keys deactivation revoked; mint
        replacements. Platform key only, and a provisioning-managed org refuses
        with 409: remove it from the YAML and reload instead."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return self._http.post(f"/v1/admin/orgs/{seg(org_id)}/reactivate", json=body)

    def reactivate_agent(
        self,
        agent_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Reactivate a deactivated agent.

        Idempotent: an already-active agent comes back with
        ``wasDeactivated: false`` rather than an error. Reactivation does NOT
        restore the API keys deactivation revoked; mint replacements. Platform
        key only, and a provisioning-managed agent refuses with 409."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return self._http.post(f"/v1/admin/agents/{seg(agent_id)}/reactivate", json=body)

    # --- API keys ---

    def list_api_keys(
        self,
        *,
        owner_id: str | None = None,
        org_id: str | None = None,
        owner_type: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        created_before: str | None = None,
        expires_before: str | None = None,
        never_expires: bool | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List API keys: one owner's when ``owner_id`` is set, otherwise every
        key on the install (platform keys only).

        Both modes cap at ``limit`` (default 200) and report truncation through
        ``hasMore``, so a key audit that reads ``data`` and stops under-reports
        on a large install. Use :meth:`list_all_api_keys`.

        ``last_used_before`` and ``never_used`` find dormant keys: the first
        matches keys whose last authenticated request landed before an instant
        (never-used keys are not matched), the second keys that have or have
        not ever authenticated. Pair ``never_used=True`` with
        ``created_before`` for keys minted long ago and never used.
        """
        params = _api_key_filters(
            owner_id,
            org_id,
            owner_type,
            role,
            is_active,
            created_before,
            expires_before,
            never_expires,
            limit,
            cursor,
            last_used_before=last_used_before,
            never_used=never_used,
        )
        return self._http.get_page("/v1/admin/api-keys", params=params)

    def list_all_api_keys(
        self,
        *,
        owner_id: str | None = None,
        org_id: str | None = None,
        owner_type: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        created_before: str | None = None,
        expires_before: str | None = None,
        never_expires: bool | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        max_pages: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Auto-paginate through all API keys.

        Resends the filters with each cursor, which the single-owner cursor
        requires: it carries the owner it was minted under, and replaying it
        without the matching ``ownerId`` is a 400 rather than a silent slide
        into the install-wide listing.

        Raises :class:`PaginationLimitError` if the walk hits the runaway guard
        rather than returning a prefix, because a key audit that stops early and
        says nothing under-reports exactly like the first-page read this method
        exists to replace. Pass ``max_pages`` to bound it yourself.
        """
        params = _api_key_filters(
            owner_id,
            org_id,
            owner_type,
            role,
            is_active,
            created_before,
            expires_before,
            never_expires,
            limit,
            cursor,
            last_used_before=last_used_before,
            never_used=never_used,
        )
        yield from self._http.paginate(
            "/v1/admin/api-keys", params=params, max_pages=max_pages
        )

    @overload
    def create_api_key(
        self,
        *,
        role: Literal["admin"],
        owner_id: str,
        owner_type: Literal["org"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    @overload
    def create_api_key(
        self,
        *,
        role: Literal["agent"],
        owner_id: str,
        owner_type: Literal["agent"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    @overload
    def create_api_key(
        self,
        *,
        role: Literal["platform"],
        owner_id: str,
        owner_type: Literal["platform"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    def create_api_key(
        self,
        *,
        role: ApiKeyRole,
        owner_id: str,
        owner_type: KeyOwnerType,
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create an API key.

        The role fixes the owner kind: an ``admin`` key is owned by an org
        (``owner_type="org"``, ``owner_id`` the org id), an ``agent`` key by an
        agent (``"agent"``), a ``platform`` key by the platform
        (``"platform"``). The Server refuses any other pair with a 400 whose
        ``recoveryHint`` lists the valid ones, and the overloads make a
        mismatched pair a type error.

        ``allowed_ips`` restricts where the key may be used from: addresses or
        CIDR blocks, IPv4 or IPv6 (``203.0.113.7``, ``10.0.0.0/8``). A request
        from outside every entry is refused with 403 ``IP_NOT_ALLOWED``. Omit
        ``expires_at`` to take the install default (90 days for admin and
        agent keys, none for platform keys)."""
        body: dict[str, Any] = {
            "role": role,
            "ownerId": owner_id,
            "ownerType": owner_type,
        }
        if label is not None:
            body["label"] = label
        if scopes is not None:
            body["scopes"] = scopes
        if scope_profile is not None:
            body["scopeProfile"] = scope_profile
        if expires_at is not None:
            body["expiresAt"] = expires_at
        if allowed_ips is not None:
            body["allowedIps"] = allowed_ips
        return self._http.post("/v1/admin/api-keys", json=body)

    def update_api_key(self, key_id: str, **params: Any) -> dict[str, Any]:
        """Update an API key's status, scopes or IP allow-list.

        The API accepts ``is_active`` (→ ``isActive``), ``reason``, ``scopes``,
        ``scope_profile`` (→ ``scopeProfile``) and ``allowed_ips``
        (→ ``allowedIps``) here. ``allowed_ips`` replaces the whole list;
        ``None`` or ``[]`` removes the restriction. ``label`` and
        ``expires_at`` are settable only at create time, and the Server refuses
        them on update (``additionalProperties: false``). The response names
        the key ``keyId``, as the create response does.

        Revocation is one-way for an admin key: ``is_active=False`` is allowed
        on any key it reaches, but ``is_active=True`` on a revoked key is a 403
        ``PLATFORM_REQUIRED``. Issue a replacement, or restore it with a
        platform credential."""
        body = _api_key_update_body(params)
        return self._http.patch(f"/v1/admin/api-keys/{seg(key_id)}", json=body)

    def toggle_api_key(self, key_id: str, *, is_active: bool) -> dict[str, Any]:
        """Disable an API key, or re-enable a revoked one. Convenience wrapper
        around update_api_key.

        Only a platform credential can re-enable: under an admin key,
        ``is_active=True`` on a revoked key raises a 403 ``PLATFORM_REQUIRED``
        error, so an admin key issues a replacement instead."""
        return self._http.patch(
            f"/v1/admin/api-keys/{seg(key_id)}", json={"isActive": is_active}
        )

    def bulk_revoke_api_keys(
        self,
        key_ids: list[str] | None = None,
        *,
        owner_id: str | None = None,
        role: str | None = None,
        created_before: str | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Revoke API keys in one call: by id (at most 100), or every key
        matching the filters.

        ``last_used_before`` revokes keys whose last authenticated request
        landed before an instant. ``never_used=True`` revokes keys that have
        never authenticated and needs ``created_before`` beside it, which
        bounds the sweep to keys old enough that never having been used means
        something. ``reason`` goes on the audit trail."""
        body = _bulk_revoke_body(
            key_ids,
            owner_id,
            role,
            created_before,
            last_used_before,
            never_used,
            reason,
        )
        return self._http.post("/v1/admin/api-keys/bulk-revoke", json=body)

    # --- Webhook DLQ ---

    def list_dlq(self, **params: Any) -> dict[str, Any]:
        """List webhook dead-letter queue entries. An entry's
        ``subscriptionActive`` is False when its subscription is deleted,
        disabled or pruned: a retry is then refused, and :meth:`discard_dlq`
        clears it. ``ownerDeactivated`` is True when the subscription's owning
        agent or org was deactivated."""
        return self._http.get_page("/v1/admin/webhook-dlq", params=params)

    def retry_dlq(self, dlq_id: str) -> dict[str, Any]:
        """Retry a single DLQ entry."""
        return self._http.post(f"/v1/admin/webhook-dlq/{seg(dlq_id)}/retry")

    def retry_all_dlq(self) -> dict[str, Any]:
        """Retry all DLQ entries. ``skippedInactive`` counts the entries left
        in place because their subscription is inactive, and
        ``skippedOwnerDeactivated`` those whose subscription's owning agent or
        org is deactivated; discard each with :meth:`discard_dlq`."""
        return self._http.post("/v1/admin/webhook-dlq/retry-all")

    def discard_dlq(self, dlq_id: str) -> dict[str, Any]:
        """Discard a DLQ entry on any subscription without delivering it
        (platform key). This is how an entry whose subscription is inactive is
        cleared. The event itself is kept. Returns ``{discarded, dlqId,
        webhookId, nextSteps}``."""
        return self._http.delete(f"/v1/admin/webhook-dlq/{seg(dlq_id)}")

    def get_webhook_health(self, **params: Any) -> dict[str, Any]:
        """Get health status of all webhooks. A row's ``ownerDeactivated`` is
        True when its owning agent or org was deactivated, which stops its
        deliveries."""
        return self._http.get_page("/v1/admin/webhooks/health", params=params)

    def update_circuit_breaker(self, webhook_id: str, *, state: str) -> dict[str, Any]:
        """Update a webhook's circuit breaker state (closed / open / half_open)."""
        return self._http.patch(
            f"/v1/admin/webhooks/{seg(webhook_id)}/circuit-breaker",
            json={"state": state},
        )

    # --- License ---

    def get_license(self) -> dict[str, Any]:
        """Get license information."""
        return self._http.get("/v1/admin/license")

    def get_license_instance_id(self) -> dict[str, Any]:
        """Get the unique instance ID for this AGLedger installation."""
        return self._http.get("/v1/admin/license/instance-id")

    def reload_license(self) -> dict[str, Any]:
        """Re-read the license from environment/file and re-validate."""
        return self._http.post("/v1/admin/license/reload", json={})

    # --- Provisioning + discovery ---

    def reload_provisioning(self) -> dict[str, Any]:
        """Reload the static-provisioning config from disk. The result counts
        what each section created, updated and pruned; ``gatePolicies`` counts
        the gate policies the provisioning directory declares, one per org."""
        return self._http.post("/v1/admin/provisioning/reload", json={})

    def get_provisioning_status(self) -> dict[str, Any]:
        """Get the current static-provisioning status. ``managed`` counts the
        rows reconciled from the directory by resource (``orgs``, ``agents``,
        ``webhooks``, ``schemas``, ``gatePolicies``, ``trustedIssuers``)."""
        return self._http.get("/v1/admin/provisioning/status")

    def reload_discovery(self) -> dict[str, Any]:
        """Reload the agent discovery cache."""
        return self._http.post("/v1/admin/discovery/reload", json={})

    # --- Support / system health ---

    def get_system_health(self) -> dict[str, Any]:
        """Get system health metrics (platform admin). ``backup`` is the newest
        database backup, as on :meth:`get_ops_summary`. ``visibilityCeiling`` (a
        :class:`~agledger.VisibilityCeiling` or None) names the oldest open
        database transaction that holds bulk reads back."""
        return self._http.get("/v1/admin/system-health")

    def get_support_bundle(self) -> dict[str, Any]:
        """Download a diagnostic support bundle. ``health.backup`` is the newest
        database backup, as on :meth:`get_ops_summary`. ``health.visibilityCeiling``
        is as on :meth:`get_system_health`."""
        return self._http.get("/v1/admin/support-bundle")

    # --- Auth cache ---

    def get_auth_cache_stats(self) -> dict[str, Any]:
        """Get authentication cache statistics."""
        return self._http.get("/v1/admin/auth-cache/stats")

    # --- Rate-limit exemptions ---

    def list_rate_limit_exemptions(self) -> dict[str, Any]:
        """List the owners exempt from rate limiting: ``{"data": [ownerId, ...],
        "total"}``. Check one owner with ``owner_id in result["data"]``; there
        is no per-owner read route."""
        return self._http.get("/v1/admin/rate-limit-exemptions")

    def set_rate_limit_exemption(self, owner_id: str) -> dict[str, Any]:
        """Exempt an owner (agent or org id) from rate limiting. Idempotent.
        Returns ``{"ownerId", "exempt", "nextSteps"}``."""
        return self._http.put(f"/v1/admin/rate-limit-exemptions/{seg(owner_id)}")

    def delete_rate_limit_exemption(self, owner_id: str) -> dict[str, Any]:
        """Remove an owner's rate-limit exemption. Idempotent."""
        return self._http.delete(f"/v1/admin/rate-limit-exemptions/{seg(owner_id)}")


# --- Async resources ---


class AsyncAdminRecordsResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/records", params=params)

    async def import_(
        self,
        *,
        org_id: str,
        source: str,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return await self._http.post(
            "/v1/admin/records/import",
            json={"orgId": org_id, "source": source, "records": records},
        )


class AsyncAdminVaultAnchorsResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self, *, record_id: str) -> dict[str, Any]:
        """List one Record's vault anchors. See the sync twin."""
        return await self._http.get("/v1/admin/vault/anchors", params={"recordId": record_id})

    async def verify(
        self, *, record_id: str, chain_position: int | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"recordId": record_id}
        if chain_position is not None:
            body["chainPosition"] = chain_position
        return await self._http.post("/v1/admin/vault/anchors/verify", json=body)

    async def reconcile(
        self, *, max_keys: int | None = None, deadline_ms: int | None = None
    ) -> dict[str, Any]:
        """Walk the anchor bucket against this database. See the sync twin."""
        body: dict[str, Any] = {}
        if max_keys is not None:
            body["maxKeys"] = max_keys
        if deadline_ms is not None:
            body["deadlineMs"] = deadline_ms
        return await self._http.post("/v1/admin/vault/anchors/reconcile", json=body)


class AsyncAdminVaultScanResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def run(
        self,
        *,
        record_ids: list[str] | None = None,
        record_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if record_ids is not None:
            body["recordIds"] = record_ids
        if record_id is not None:
            body["recordId"] = record_id
        return await self._http.post("/v1/admin/vault/scan", json=body)

    async def status(self, job_id: str) -> VaultScanJob:
        return await self._http.get(f"/v1/admin/vault/scan/{seg(job_id)}")

    async def list(self) -> dict[str, Any]:
        """List current and recent vault scan jobs (active, last completed, recent)."""
        return await self._http.get("/v1/admin/vault/scan")


class AsyncAdminVaultSigningKeysResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/vault/signing-keys")

    async def rotate(self) -> dict[str, Any]:
        return await self._http.post("/v1/admin/vault/signing-keys/rotate", json={})

    async def retire(self, key_id: str, *, force: bool | None = None) -> dict[str, Any]:
        """Retire one signing key by its ``keyId``. See the sync twin."""
        body: dict[str, Any] = {}
        if force is not None:
            body["force"] = force
        return await self._http.post(
            f"/v1/admin/vault/signing-keys/{seg(key_id)}/retire", json=body
        )


class AsyncAdminVaultRewindResource:
    """Chain-rewind state. See :class:`AdminVaultRewindResource`."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def get(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/vault/rewind")

    async def acknowledge(self, *, note: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if note is not None:
            body["note"] = note
        return await self._http.post("/v1/admin/vault/rewind/acknowledge", json=body)


class AsyncAdminVaultResource:
    """Admin sub-resource for vault inspection and signing-key management."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self.anchors: AsyncAdminVaultAnchorsResource = AsyncAdminVaultAnchorsResource(
            http
        )
        self.scan: AsyncAdminVaultScanResource = AsyncAdminVaultScanResource(http)
        self.signing_keys: AsyncAdminVaultSigningKeysResource = (
            AsyncAdminVaultSigningKeysResource(http)
        )
        self.rewind: AsyncAdminVaultRewindResource = AsyncAdminVaultRewindResource(http)


class AsyncAdminTrustedIssuersResource:
    """Trusted OIDC issuers (async): register the IdPs whose tokens may be
    exchanged for ephemeral signing certs via ``POST /v1/auth/oidc/cert``."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self, **params: Any) -> dict[str, Any]:
        """List trusted issuers, optionally filtered by org, scope, or enabled state."""
        return await self._http.get_page("/v1/admin/trusted-issuers", params=params)

    async def create(
        self,
        *,
        issuer_url: str,
        expected_audience: str,
        org_id: str | None = None,
        jwks_uri: str | None = None,
        expected_azp: str | None = None,
        applies_to: TrustedIssuerAppliesTo | None = None,
        claim_mapping: dict[str, str] | None = None,
        allowed_algs: list[TrustedIssuerAlg] | None = None,
        max_credential_ttl_seconds: int | None = None,
        auto_provision_agents: bool | None = None,
        auto_provision_scope_profile: AutoProvisionScopeProfile | None = None,
        auto_provision_max_agents: int | None = None,
        jti_single_use: bool | None = None,
        subject_allowlist: list[str] | None = None,
        label: str | None = None,
        enabled: bool | None = None,
    ) -> TrustedIssuer:
        """Register a trusted OIDC issuer.

        ``auto_provision_agents`` lets the first token exchange from a subject
        this Server has never seen create the agent under this row's org, and
        needs ``org_id`` and ``auto_provision_scope_profile`` set with it. The
        profile is also the scope ceiling for every cert minted from the issuer,
        so clearing the flag stops new agents without lifting the ceiling off
        the ones already created. ``auto_provision_max_agents`` caps how many
        this issuer may create (default 1000).

        ``jti_single_use`` makes an admin OIDC bearer this issuer validates
        good for one request per token id: a second presentation is refused
        with 401. A client using a function-form ``bearer_token`` against such
        an issuer must mint a fresh token on every call, which the SDK allows
        for by calling the function per request and caching nothing.
        ``subject_allowlist`` admits only the listed token subjects (matched
        exactly against ``sub``); None, the default, admits any."""
        body = _trusted_issuer_body(
            {
                "issuer_url": issuer_url,
                "expected_audience": expected_audience,
                "org_id": org_id,
                "jwks_uri": jwks_uri,
                "expected_azp": expected_azp,
                "applies_to": applies_to,
                "claim_mapping": claim_mapping,
                "allowed_algs": allowed_algs,
                "max_credential_ttl_seconds": max_credential_ttl_seconds,
                "auto_provision_agents": auto_provision_agents,
                "auto_provision_scope_profile": auto_provision_scope_profile,
                "auto_provision_max_agents": auto_provision_max_agents,
                "jti_single_use": jti_single_use,
                "subject_allowlist": subject_allowlist,
                "label": label,
                "enabled": enabled,
            }
        )
        return await self._http.post("/v1/admin/trusted-issuers", json=body)

    async def get(self, issuer_id: str) -> TrustedIssuer:
        """Get a trusted issuer by ID."""
        return await self._http.get(f"/v1/admin/trusted-issuers/{seg(issuer_id)}")

    async def update(self, issuer_id: str, **params: Any) -> TrustedIssuer:
        """Merge-update a trusted issuer (PATCH semantics)."""
        return await self._http.patch(
            f"/v1/admin/trusted-issuers/{seg(issuer_id)}",
            json=_trusted_issuer_body(params),
        )

    async def delete(self, issuer_id: str) -> dict[str, Any]:
        """Delete a trusted issuer. Returns 409 if live certs still reference it;
        disable it (``update(id, enabled=False)``) and revoke its certs first."""
        return await self._http.delete(f"/v1/admin/trusted-issuers/{seg(issuer_id)}")

    async def revoke_certs(self, issuer_id: str) -> dict[str, Any]:
        """Revoke every live ephemeral cert issued under this issuer."""
        return await self._http.post(
            f"/v1/admin/trusted-issuers/{seg(issuer_id)}/revoke-certs", json={}
        )


class AsyncAdminResource:
    """Admin operations: orgs, API keys, records, vault, and trusted issuers."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http
        self.records: AsyncAdminRecordsResource = AsyncAdminRecordsResource(http)
        self.vault: AsyncAdminVaultResource = AsyncAdminVaultResource(http)
        self.trusted_issuers: AsyncAdminTrustedIssuersResource = (
            AsyncAdminTrustedIssuersResource(http)
        )

    async def get_ops_summary(self) -> dict[str, Any]:
        """Get a consolidated operations snapshot (license, system, queues,
        federation, vault, webhooks, partitions).

        ``vault`` always carries ``signingKeys``, ``anchoring`` and
        ``orgReadsCheckpoints`` (``cron``, ``lastCheckpointAt``,
        ``workerScheduled``). The last of those is the platform-wide read
        transparency sweep posture; per-org detail is
        ``audit.org_reads_checkpoints.list().checkpointing``, which is a
        different shape. The rest of the body is described on the sync
        :meth:`AdminResource.get_ops_summary`."""
        return await self._http.get("/v1/admin/ops-summary")

    async def revoke_ephemeral_cert(self, cert_id: str) -> dict[str, Any]:
        """Revoke a single ephemeral signing cert by ID."""
        return await self._http.post(
            f"/v1/admin/ephemeral-certs/{seg(cert_id)}/revoke", json={}
        )

    async def list_ephemeral_certs(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/ephemeral-certs", params=params)

    async def revoke_agent_certs(self, agent_id: str) -> dict[str, Any]:
        return await self._http.post(f"/v1/admin/agents/{seg(agent_id)}/revoke-certs", json={})

    async def get_issuer(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/issuer")

    async def announce_issuer_change(self, *, issuer: str, note: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"issuer": issuer}
        if note is not None:
            body["note"] = note
        return await self._http.post("/v1/admin/issuer/change", json=body)

    async def withdraw_issuer_change(self, *, note: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if note is not None:
            body["note"] = note
        return await self._http.post("/v1/admin/issuer/change/withdraw", json=body)

    async def list_orgs(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/orgs", params=params)

    async def create_org(
        self,
        *,
        name: str | None = None,
        display_name: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if display_name is not None:
            body["displayName"] = display_name
        if config is not None:
            body["config"] = config
        return await self._http.post("/v1/admin/orgs", json=body)

    async def get_gate_policy(self, *, org_id: str | None = None) -> GatePolicy:
        """The org's gate policy: the ordered list of requests an API gateway
        holds for approval when it asks ``/v1/gate/check`` or
        ``/v1/gate/forward-auth`` before forwarding. An org that never wrote one
        holds nothing. A platform key names the org with ``org_id``; an admin
        key is bound to its own."""
        return await self._http.get("/v1/admin/gate/policy", params={"orgId": org_id} if org_id is not None else None)

    async def set_gate_policy(self, *, routes: list[GatePolicyRoute], org_id: str | None = None) -> GatePolicy:
        """Replace the org's whole gate policy. The first route in list order
        that matches a request decides which permit Type its approval is asked
        under; a request no route matches is allowed with nothing recorded.
        ``routes=[]`` holds nothing. A list the provisioning directory declares
        refuses this with 409 ``PROVISIONING_MANAGED``."""
        return await self._http.put(
            "/v1/admin/gate/policy",
            json={"routes": routes},
            params={"orgId": org_id} if org_id is not None else None,
        )

    async def get_org_config(self, org_id: str) -> dict[str, Any]:
        """Get an org's configuration, alongside the resolved ``enforcement``
        block, ``enforcementDefaults`` and ``enforcementSource``."""
        return await self._http.get(f"/v1/admin/orgs/{seg(org_id)}/config")

    async def update_org_config(
        self, org_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Partially update an org's configuration (PATCH semantics). A null on an
        ``enforcement`` field clears the override rather than setting zero."""
        return await self._http.patch(f"/v1/admin/orgs/{seg(org_id)}/config", json=config)

    async def list_agents(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/agents", params=params)

    async def create_agent(
        self,
        *,
        org_id: str,
        display_name: str,
        agent_card_url: str | None = None,
        oidc_iss: str | None = None,
        oidc_sub: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"orgId": org_id, "displayName": display_name}
        if agent_card_url is not None:
            body["agentCardUrl"] = agent_card_url
        if oidc_iss is not None:
            body["oidcIss"] = oidc_iss
        if oidc_sub is not None:
            body["oidcSub"] = oidc_sub
        return await self._http.post("/v1/admin/agents", json=body)

    async def set_capabilities(
        self, agent_id: str, *, contract_types: list[str]
    ) -> dict[str, Any]:
        return await self._http.put(
            f"/v1/admin/agents/{seg(agent_id)}/capabilities",
            json={"contractTypes": contract_types},
        )

    async def get_fleet_capabilities(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/agents/capabilities", params=params)

    async def deactivate_org(
        self,
        org_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return await self._http.post(f"/v1/admin/orgs/{seg(org_id)}/deactivate", json=body)

    async def deactivate_agent(
        self,
        agent_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return await self._http.post(
            f"/v1/admin/agents/{seg(agent_id)}/deactivate", json=body
        )

    async def reactivate_org(
        self,
        org_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Reactivate a deactivated org.

        Idempotent: an already-active org comes back with
        ``wasDeactivated: false`` rather than an error, so an operator running
        it twice during an incident gets the account on either way.
        Reactivation does NOT restore the API keys deactivation revoked; mint
        replacements. Platform key only, and a provisioning-managed org refuses
        with 409: remove it from the YAML and reload instead."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return await self._http.post(f"/v1/admin/orgs/{seg(org_id)}/reactivate", json=body)

    async def reactivate_agent(
        self,
        agent_id: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Reactivate a deactivated agent.

        Idempotent: an already-active agent comes back with
        ``wasDeactivated: false`` rather than an error. Reactivation does NOT
        restore the API keys deactivation revoked; mint replacements. Platform
        key only, and a provisioning-managed agent refuses with 409."""
        body: dict[str, Any] = {}
        if reason is not None:
            body["reason"] = reason
        return await self._http.post(
            f"/v1/admin/agents/{seg(agent_id)}/reactivate", json=body
        )

    async def list_api_keys(
        self,
        *,
        owner_id: str | None = None,
        org_id: str | None = None,
        owner_type: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        created_before: str | None = None,
        expires_before: str | None = None,
        never_expires: bool | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List API keys: one owner's when ``owner_id`` is set, otherwise every
        key on the install. See the sync counterpart for the truncation note."""
        params = _api_key_filters(
            owner_id,
            org_id,
            owner_type,
            role,
            is_active,
            created_before,
            expires_before,
            never_expires,
            limit,
            cursor,
            last_used_before=last_used_before,
            never_used=never_used,
        )
        return await self._http.get_page("/v1/admin/api-keys", params=params)

    async def list_all_api_keys(
        self,
        *,
        owner_id: str | None = None,
        org_id: str | None = None,
        owner_type: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        created_before: str | None = None,
        expires_before: str | None = None,
        never_expires: bool | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        max_pages: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Auto-paginate through all API keys, resending the filters with each
        cursor. See the sync counterpart for why the single-owner cursor needs
        them, and why the runaway guard raises."""
        params = _api_key_filters(
            owner_id,
            org_id,
            owner_type,
            role,
            is_active,
            created_before,
            expires_before,
            never_expires,
            limit,
            cursor,
            last_used_before=last_used_before,
            never_used=never_used,
        )
        async for item in self._http.paginate(
            "/v1/admin/api-keys", params=params, max_pages=max_pages
        ):
            yield item

    @overload
    async def create_api_key(
        self,
        *,
        role: Literal["admin"],
        owner_id: str,
        owner_type: Literal["org"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    @overload
    async def create_api_key(
        self,
        *,
        role: Literal["agent"],
        owner_id: str,
        owner_type: Literal["agent"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    @overload
    async def create_api_key(
        self,
        *,
        role: Literal["platform"],
        owner_id: str,
        owner_type: Literal["platform"],
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]: ...

    async def create_api_key(
        self,
        *,
        role: ApiKeyRole,
        owner_id: str,
        owner_type: KeyOwnerType,
        label: str | None = None,
        scopes: list[str] | None = None,
        scope_profile: str | None = None,
        expires_at: str | None = None,
        allowed_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create an API key. Each role takes one owner kind; see the sync counterpart."""
        body: dict[str, Any] = {
            "role": role,
            "ownerId": owner_id,
            "ownerType": owner_type,
        }
        if label is not None:
            body["label"] = label
        if scopes is not None:
            body["scopes"] = scopes
        if scope_profile is not None:
            body["scopeProfile"] = scope_profile
        if expires_at is not None:
            body["expiresAt"] = expires_at
        if allowed_ips is not None:
            body["allowedIps"] = allowed_ips
        return await self._http.post("/v1/admin/api-keys", json=body)

    async def update_api_key(self, key_id: str, **params: Any) -> dict[str, Any]:
        """Update an API key's status, scopes or IP allow-list. See the sync
        counterpart for the fields the route accepts."""
        body = _api_key_update_body(params)
        return await self._http.patch(f"/v1/admin/api-keys/{seg(key_id)}", json=body)

    async def toggle_api_key(self, key_id: str, *, is_active: bool) -> dict[str, Any]:
        """Disable or re-enable an API key. See the sync counterpart: only a
        platform credential can re-enable a revoked key."""
        return await self._http.patch(
            f"/v1/admin/api-keys/{seg(key_id)}", json={"isActive": is_active}
        )

    async def bulk_revoke_api_keys(
        self,
        key_ids: list[str] | None = None,
        *,
        owner_id: str | None = None,
        role: str | None = None,
        created_before: str | None = None,
        last_used_before: str | None = None,
        never_used: bool | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Revoke API keys by id or by filter. See the sync counterpart."""
        body = _bulk_revoke_body(
            key_ids,
            owner_id,
            role,
            created_before,
            last_used_before,
            never_used,
            reason,
        )
        return await self._http.post("/v1/admin/api-keys/bulk-revoke", json=body)

    async def list_dlq(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/webhook-dlq", params=params)

    async def retry_dlq(self, dlq_id: str) -> dict[str, Any]:
        return await self._http.post(f"/v1/admin/webhook-dlq/{seg(dlq_id)}/retry")

    async def retry_all_dlq(self) -> dict[str, Any]:
        return await self._http.post("/v1/admin/webhook-dlq/retry-all")

    async def discard_dlq(self, dlq_id: str) -> dict[str, Any]:
        """Discard a DLQ entry without delivering it. See the sync counterpart."""
        return await self._http.delete(f"/v1/admin/webhook-dlq/{seg(dlq_id)}")

    async def get_webhook_health(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/v1/admin/webhooks/health", params=params)

    async def update_circuit_breaker(
        self, webhook_id: str, *, state: str
    ) -> dict[str, Any]:
        return await self._http.patch(
            f"/v1/admin/webhooks/{seg(webhook_id)}/circuit-breaker",
            json={"state": state},
        )

    async def get_license(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/license")

    async def get_license_instance_id(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/license/instance-id")

    async def reload_license(self) -> dict[str, Any]:
        return await self._http.post("/v1/admin/license/reload", json={})

    async def reload_provisioning(self) -> dict[str, Any]:
        return await self._http.post("/v1/admin/provisioning/reload", json={})

    async def get_provisioning_status(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/provisioning/status")

    async def reload_discovery(self) -> dict[str, Any]:
        return await self._http.post("/v1/admin/discovery/reload", json={})

    async def get_system_health(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/system-health")

    async def get_support_bundle(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/support-bundle")

    async def get_auth_cache_stats(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/auth-cache/stats")

    async def list_rate_limit_exemptions(self) -> dict[str, Any]:
        return await self._http.get("/v1/admin/rate-limit-exemptions")

    async def set_rate_limit_exemption(self, owner_id: str) -> dict[str, Any]:
        return await self._http.put(f"/v1/admin/rate-limit-exemptions/{seg(owner_id)}")

    async def delete_rate_limit_exemption(self, owner_id: str) -> dict[str, Any]:
        return await self._http.delete(f"/v1/admin/rate-limit-exemptions/{seg(owner_id)}")
