"""Records resource: CRUD, lifecycle transitions, delegation, rework loops, audit export."""

from __future__ import annotations

import math
from collections.abc import AsyncIterator, Iterator
from decimal import Decimal
from typing import Any, Literal, overload

from agledger._http import AsyncHttpClient, HttpClient, on_behalf_of_headers
from agledger._paths import seg
from agledger.record_lifecycle import get_valid_transitions
from agledger.types import (
    BulkCreateResult,
    DisputeStatus,
    Page,
    PerformerResponseKind,
    PermitEvidenceReport,
    PermitRedemption,
    PermitRequesterInput,
    ProducedByInput,
    RecordAuditExport,
    RecordCountGroupBy,
    RecordCounts,
    RecordRow,
    RecordRowCompact,
    RecordRowCompactPage,
    RecordView,
    SignatureMeaning,
    VerdictResult,
    VerdictStatistics,
)


def _parse_page(raw: dict[str, Any], view: RecordView | None) -> Page[RecordRow] | RecordRowCompactPage:
    if view == "compact":
        return RecordRowCompactPage.model_validate(raw)
    raw["data"] = [RecordRow.model_validate(m) for m in raw.get("data", [])]
    return Page[RecordRow].model_validate(raw)


def _parse_row(raw: Any, view: RecordView | None) -> RecordRow | RecordRowCompact:
    if view == "compact":
        return RecordRowCompact.model_validate(raw)
    return RecordRow.model_validate(raw)


def _build_list_params(
    org_id: str | None, status: str | None, type: str | None,
    performer_agent_id: str | None, role: str | None, from_: str | None,
    to: str | None, has_dispute: bool | None, dispute_status: DisputeStatus | str | None,
    imported: bool | None, source: str | None, actionable: bool | None,
    limit: int | None, cursor: str | None, view: RecordView | None = None,
) -> dict[str, Any]:
    """Assemble the query params for GET /v1/records, mapping snake_case to the wire names."""
    return {
        key: value
        for key, value in (
            ("orgId", org_id),
            ("status", status),
            ("type", type),
            ("performerAgentId", performer_agent_id),
            ("role", role),
            ("from", from_),
            ("to", to),
            ("hasDispute", has_dispute),
            ("disputeStatus", dispute_status),
            ("imported", imported),
            ("source", source),
            ("actionable", actionable),
            ("limit", limit),
            ("cursor", cursor),
            ("view", view),
        )
        if value is not None
    }


def _bound_value(key: str, value: int | float | str) -> str:
    """A numeric search bound as the plain decimal the Server accepts.

    The wire takes ``-12`` or ``1500.75``, at most 32 characters, and refuses an
    exponent, so ``1e22`` is written out and ``nan``, ``inf`` and booleans are
    refused here rather than sent."""
    if isinstance(value, bool):
        raise ValueError(f"bound for {key!r} must be a number or a decimal string, not a boolean")
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"bound for {key!r} must be finite")
        return format(Decimal(repr(value)), "f")
    return str(value)


def _bounds(bounds: dict[str, int | float | str] | None) -> dict[str, str] | None:
    if bounds is None:
        return None
    return {key: _bound_value(key, value) for key, value in bounds.items()}


def _build_search_params(
    *,
    org_id: str | None, status: str | None, type: str | None, role: str | None,
    performer_agent_id: str | None, category: str | None, project_ref: str | None,
    from_date: str | None, to_date: str | None, external_task_id: str | None,
    parent_record_id: str | None, correlation_id: str | None, updated_after: str | None,
    updated_before: str | None, gate_mode: str | None, operating_mode: str | None,
    superseded: bool | None, supersedes_record_id: str | None,
    action_digest: str | None, awaiting_actor: str | None,
    criteria: dict[str, Any] | None, metadata: dict[str, Any] | None,
    has_dispute: bool | None, dispute_status: DisputeStatus | str | None,
    imported: bool | None, source: str | None, ref_system: str | None,
    ref_type: str | None, ref_id: str | None, trace_id: str | None,
    origin_record_id: str | None, produced_by: dict[str, str] | None,
    shared_with_peer: str | None,
    criteria_gt: dict[str, int | float | str] | None,
    criteria_gte: dict[str, int | float | str] | None,
    criteria_lt: dict[str, int | float | str] | None,
    criteria_lte: dict[str, int | float | str] | None,
    metadata_gt: dict[str, int | float | str] | None,
    metadata_gte: dict[str, int | float | str] | None,
    metadata_lt: dict[str, int | float | str] | None,
    metadata_lte: dict[str, int | float | str] | None,
) -> dict[str, Any]:
    """The filters ``GET /v1/records/search`` and ``GET /v1/records/counts``
    share, as wire parameters. Mappings go out in bracket notation
    (``criteriaGte[amount]=500``) when the HTTP client serializes them."""
    params: dict[str, Any] = {}
    if org_id is not None: params["orgId"] = org_id
    if status is not None: params["status"] = status
    if type is not None: params["type"] = type
    if role is not None: params["role"] = role
    if performer_agent_id is not None: params["performerAgentId"] = performer_agent_id
    if category is not None: params["category"] = category
    if project_ref is not None: params["projectRef"] = project_ref
    if from_date is not None: params["from"] = from_date
    if to_date is not None: params["to"] = to_date
    if external_task_id is not None: params["externalTaskId"] = external_task_id
    if parent_record_id is not None: params["parentRecordId"] = parent_record_id
    if correlation_id is not None: params["correlationId"] = correlation_id
    if updated_after is not None: params["updatedAfter"] = updated_after
    if updated_before is not None: params["updatedBefore"] = updated_before
    if gate_mode is not None: params["gateMode"] = gate_mode
    if operating_mode is not None: params["operatingMode"] = operating_mode
    if superseded is not None: params["superseded"] = superseded
    if supersedes_record_id is not None: params["supersedesRecordId"] = supersedes_record_id
    if action_digest is not None: params["actionDigest"] = action_digest
    if awaiting_actor is not None: params["awaitingActor"] = awaiting_actor
    if criteria is not None: params["criteria"] = criteria
    if metadata is not None: params["metadata"] = metadata
    if has_dispute is not None: params["hasDispute"] = has_dispute
    if dispute_status is not None: params["disputeStatus"] = dispute_status
    if imported is not None: params["imported"] = imported
    if source is not None: params["source"] = source
    if ref_system is not None: params["ref.system"] = ref_system
    if ref_type is not None: params["ref.type"] = ref_type
    if ref_id is not None: params["ref.id"] = ref_id
    if trace_id is not None: params["traceId"] = trace_id
    if origin_record_id is not None: params["originRecordId"] = origin_record_id
    if shared_with_peer is not None: params["sharedWithPeer"] = shared_with_peer
    if produced_by is not None: params["producedBy"] = produced_by
    for name, bound in (
        ("criteriaGt", criteria_gt), ("criteriaGte", criteria_gte),
        ("criteriaLt", criteria_lt), ("criteriaLte", criteria_lte),
        ("metadataGt", metadata_gt), ("metadataGte", metadata_gte),
        ("metadataLt", metadata_lt), ("metadataLte", metadata_lte),
    ):
        converted = _bounds(bound)
        if converted is not None:
            params[name] = converted
    return params


def _group_by_param(group_by: RecordCountGroupBy | list[RecordCountGroupBy] | None) -> str | None:
    """``group_by`` as the comma-joined wire value; the Server takes at most two."""
    if group_by is None:
        return None
    dimensions = [group_by] if isinstance(group_by, str) else list(group_by)
    if not 1 <= len(dimensions) <= 2:
        raise ValueError(f"group_by takes one or two dimensions, got {len(dimensions)}")
    return ",".join(dimensions)


def _page_params(limit: int | None, offset: int | None, cursor: str | None) -> dict[str, Any]:
    """Paging params for a listing that takes all three, dropping the unset ones."""
    return {k: v for k, v in (("limit", limit), ("offset", offset), ("cursor", cursor)) if v is not None}


class RecordsResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def create(
        self,
        *,
        type: str,
        criteria: dict[str, Any],
        publisher: str | None = None,
        principal_agent_id: str | None = None,
        performer_agent_id: str | None = None,
        org_id: str | None = None,
        contract_version: str | None = None,
        platform: str | None = None,
        platform_ref: str | None = None,
        tolerance: dict[str, Any] | None = None,
        deadline: str | None = None,
        max_submissions: int | None = None,
        max_revisions: int | None = None,
        operating_mode: str | None = None,
        gate_mode: str | None = None,
        risk_classification: str | None = None,
        eu_ai_act_domain: str | None = None,
        human_oversight: dict[str, Any] | None = None,
        parent_record_id: str | None = None,
        supersedes_record_id: str | None = None,
        references: list[dict[str, Any]] | None = None,
        share: bool | None = None,
        external_task_id: str | None = None,
        project_ref: str | None = None,
        depends_on: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        outcome: str | None = None,
        correlation_id: str | None = None,
        requested_by: str | PermitRequesterInput | None = None,
        auto_activate: bool | None = None,
        constraint_inheritance: str | None = None,
        enforcement_overrides: dict[str, Any] | None = None,
        produced_by: ProducedByInput | None = None,
        on_behalf_of: str | None = None,
    ) -> RecordRow:
        """Create a Record. Admin keys pass ``principal_agent_id``; agent keys default
        it to the authenticated agent.

        ``publisher`` pins WHICH registration of ``type`` the Record binds to, and
        is only needed when two publishers offer the same type in the org (an
        imported peer manifest alongside a local registration). That case raises
        ``UnprocessableError`` with ``type == "/problems/ambiguous-publisher"``
        and the candidates on ``.publishers``, rather than the Server picking one.
        Re-send pinned to one of those labels.

        ``max_revisions`` caps the rework cycles this Record allows. Omit it to
        inherit the org default (``enforcement.defaultMaxRevisions``, 3 unless
        the org set one). It is immutable once created, and reaching the cap
        refuses the next resubmit with a 422 and leaves the Record where it was,
        so the principal can still render a verdict, cancel or dispute.

        ``on_behalf_of`` is an RFC 8693 delegation token (the token-exchange
        result your IdP issued, as a compact JWS), sent as the
        ``AGLedger-On-Behalf-Of`` header beside your own credential when the
        work is done for a person or another party. The Server validates it
        against a trusted issuer whose ``applies_to`` is ``principal`` or
        ``any`` and seals ``predicate.on_behalf_of`` into the signed chain
        entry.

        ``requested_by`` says who asked for the work: a free-form string on most
        Types. A permit Type requires the object form
        (:class:`~agledger.types.PermitRequesterInput`): the party this key
        authenticated, which is the party that cannot approve.

        ``produced_by`` records what produced the Record: ``modelProvider``,
        ``modelId``, ``modelVersion``, ``agentSoftware``,
        ``agentSoftwareVersion``, ``promptDigest`` and ``configDigest``, keyed
        as on the wire (see :class:`~agledger.types.ProducedByInput`). It sits
        inside the create-time signature, so an offline verifier reads it too.
        """
        body: dict[str, Any] = {"type": type, "criteria": criteria}
        if publisher is not None: body["publisher"] = publisher
        if principal_agent_id is not None: body["principalAgentId"] = principal_agent_id
        if performer_agent_id is not None: body["performerAgentId"] = performer_agent_id
        if org_id is not None: body["orgId"] = org_id
        if contract_version is not None: body["contractVersion"] = contract_version
        if platform is not None: body["platform"] = platform
        if platform_ref is not None: body["platformRef"] = platform_ref
        if tolerance is not None: body["tolerance"] = tolerance
        if deadline is not None: body["deadline"] = deadline
        if max_submissions is not None: body["maxSubmissions"] = max_submissions
        if max_revisions is not None: body["maxRevisions"] = max_revisions
        if operating_mode is not None: body["operatingMode"] = operating_mode
        if gate_mode is not None: body["gateMode"] = gate_mode
        if risk_classification is not None: body["riskClassification"] = risk_classification
        if eu_ai_act_domain is not None: body["euAiActDomain"] = eu_ai_act_domain
        if human_oversight is not None: body["humanOversight"] = human_oversight
        if parent_record_id is not None: body["parentRecordId"] = parent_record_id
        if supersedes_record_id is not None: body["supersedesRecordId"] = supersedes_record_id
        if references is not None: body["references"] = references
        if share is not None: body["share"] = share
        if external_task_id is not None: body["externalTaskId"] = external_task_id
        if project_ref is not None: body["projectRef"] = project_ref
        if depends_on is not None: body["dependsOn"] = depends_on
        if metadata is not None: body["metadata"] = metadata
        if outcome is not None: body["outcome"] = outcome
        if correlation_id is not None: body["correlationId"] = correlation_id
        if requested_by is not None: body["requestedBy"] = requested_by
        if auto_activate is not None: body["autoActivate"] = auto_activate
        if constraint_inheritance is not None: body["constraintInheritance"] = constraint_inheritance
        if enforcement_overrides is not None: body["enforcementOverrides"] = enforcement_overrides
        if produced_by is not None: body["producedBy"] = produced_by
        return RecordRow.model_validate(
            self._http.post("/v1/records", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    @overload
    def get(
        self, record_id: str, *, integrity: bool | None = None, view: Literal["full"] | None = None
    ) -> RecordRow: ...

    @overload
    def get(
        self, record_id: str, *, integrity: bool | None = None, view: Literal["compact"]
    ) -> RecordRowCompact: ...

    def get(
        self, record_id: str, *, integrity: bool | None = None, view: RecordView | None = None
    ) -> RecordRow | RecordRowCompact:
        """Get a Record by ID.

        Pass ``integrity=True`` to re-verify the audit chain and cross-check the
        served row against it; the result is on ``RecordRow.integrity``.

        ``view="compact"`` returns a :class:`RecordRowCompact`, which leaves out
        every top-level null field and trims each ``next_steps`` entry to
        ``action``, ``method`` and ``href``.
        """
        params = {k: v for k, v in (("integrity", integrity), ("view", view)) if v is not None}
        return _parse_row(self._http.get(f"/v1/records/{seg(record_id)}", params=params or None), view)

    @overload
    def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["full"] | None = None,
    ) -> Page[RecordRow]: ...

    @overload
    def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["compact"],
    ) -> RecordRowCompactPage: ...

    def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: RecordView | None = None,
    ) -> Page[RecordRow] | RecordRowCompactPage:
        """List Records with optional filters.

        ``actionable=True`` returns the agent-recovery set: every Record whose next
        action awaits the caller's structural side. Agent keys only.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        ``view="compact"`` returns a :class:`RecordRowCompactPage`, whose rows
        leave out every top-level null field and whose ``next_steps`` entries
        carry only ``action``, ``method`` and ``href``.
        """
        params = _build_list_params(
            org_id, status, type, performer_agent_id, role, from_, to,
            has_dispute, dispute_status, imported, source, actionable, limit, cursor,
            view,
        )
        return _parse_page(self._http.get_page("/v1/records", params=params), view)

    @overload
    def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: Literal["full"] | None = None,
    ) -> Iterator[RecordRow]: ...

    @overload
    def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: Literal["compact"],
    ) -> Iterator[RecordRowCompact]: ...

    def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: RecordView | None = None,
    ) -> Iterator[RecordRow | RecordRowCompact]:
        """Auto-paginate through all Records.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        ``view="compact"`` yields :class:`RecordRowCompact` rows, which leave out
        every top-level field whose value is null and trim each ``next_steps``
        entry to the call.

        ``limit`` sets the page size, so a large listing costs fewer round trips.
        Unbounded, the walk runs to the end of the listing and raises
        :class:`PaginationLimitError` if it hits the runaway guard behind it;
        pass ``max_pages`` to take a bounded prefix on purpose.
        """
        params = _build_list_params(
            org_id, status, type, performer_agent_id, role, from_, to,
            has_dispute, dispute_status, imported, source, actionable, limit, None,
            view,
        )
        for item in self._http.paginate("/v1/records", params=params, max_pages=max_pages):
            yield _parse_row(item, view)

    @overload
    def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["full"] | None = None,
    ) -> Page[RecordRow]: ...

    @overload
    def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["compact"],
    ) -> RecordRowCompactPage: ...

    def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: RecordView | None = None,
    ) -> Page[RecordRow] | RecordRowCompactPage:
        """Search Records with advanced filters.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        There is deliberately no ``principal_agent_id``: no record endpoint accepts
        one, and the search querystring rejects unknown properties, so offering it
        produced a 400. On an admin or platform key the replacement for it is
        ``performer_agent_id``, not ``role``.

        ``view="compact"`` returns a :class:`RecordRowCompactPage`, whose rows
        leave out every top-level null field and whose ``next_steps`` entries
        carry only ``action``, ``method`` and ``href``.

        ``trace_id`` is a W3C trace id (32 lowercase hex), matched against the
        version-00 ``metadata.traceparent`` the Record was created with.
        ``origin_record_id`` finds the Records received from a peer under that
        id, whichever local ``id`` each holds. ``shared_with_peer`` finds the
        Records shared with the peer of that ``peerHubId``, in any delivery state;
        a hub id that names no peer and no leg is a 400. ``produced_by`` filters on up to
        two of its keys, each an exact match: ``produced_by={"modelId": "..."}``.

        ``criteria_gt``, ``criteria_gte``, ``criteria_lt`` and ``criteria_lte``
        (and the ``metadata_*`` twins) bound a top-level numeric value:
        ``criteria_gte={"amount": 500}`` is sent as ``criteriaGte[amount]=500``
        and matches only Records whose ``criteria.amount`` is a JSON number of
        at least 500. Bounds may be ints, floats or decimal strings; a float is
        written as a plain decimal. Combine one lower and one upper bound on a
        key for a window. ``criteria`` equality keys and range keys share five
        slots per request. No index serves a range, so pair it with ``type``, a
        time bound or an equality filter on a large org.

        ``awaiting_actor="approver"`` lists the permits waiting for a decision,
        which is an approver's queue. ``action_digest`` lists the permits for one
        action: the value :func:`agledger.action_digest` computes over its
        ``criteria``.
        """
        params = _build_search_params(
            org_id=org_id, status=status, type=type, role=role, performer_agent_id=performer_agent_id,
            category=category, project_ref=project_ref, from_date=from_date, to_date=to_date,
            external_task_id=external_task_id, parent_record_id=parent_record_id,
            correlation_id=correlation_id, updated_after=updated_after, updated_before=updated_before,
            gate_mode=gate_mode, operating_mode=operating_mode, superseded=superseded,
            supersedes_record_id=supersedes_record_id, action_digest=action_digest,
            awaiting_actor=awaiting_actor, criteria=criteria, metadata=metadata,
            has_dispute=has_dispute, dispute_status=dispute_status, imported=imported, source=source,
            ref_system=ref_system, ref_type=ref_type, ref_id=ref_id, trace_id=trace_id,
            origin_record_id=origin_record_id, shared_with_peer=shared_with_peer, produced_by=produced_by,
            criteria_gt=criteria_gt, criteria_gte=criteria_gte, criteria_lt=criteria_lt,
            criteria_lte=criteria_lte, metadata_gt=metadata_gt, metadata_gte=metadata_gte,
            metadata_lt=metadata_lt, metadata_lte=metadata_lte,
        )
        if sort is not None: params["sort"] = sort
        if order is not None: params["order"] = order
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        if view is not None: params["view"] = view
        return _parse_page(self._http.get_page("/v1/records/search", params=params), view)

    def counts(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        group_by: RecordCountGroupBy | list[RecordCountGroupBy] | None = None,
        limit: int | None = None,
    ) -> RecordCounts:
        """Count the Records ``search()`` would list under the same filters and
        the same key scoping, optionally grouped.

        Every filter ``search()`` takes applies, including ``criteria``, the
        numeric bounds and ``superseded``; there is no ``sort``, ``order``,
        ``cursor`` or ``view``. ``group_by`` is one dimension or a list of up to
        two of ``type``, ``status``, ``performerAgentId``, ``principalAgentId``,
        ``category``, ``gateMode``, ``operatingMode``, ``createdDay`` and
        ``createdMonth`` (sent comma-joined). Groups come largest first;
        ``createdDay`` and ``createdMonth`` bucket in UTC. Omit ``group_by`` for
        one group holding every match (or none when nothing matches).

        ``limit`` (1 to 1000, default 100) caps the groups returned. ``total``
        counts every match and ``group_count`` every group, and ``truncated`` is
        True when some groups were left out. There is no cursor: narrow the
        filters to read the smaller groups.
        """
        params = _build_search_params(
            org_id=org_id, status=status, type=type, role=role, performer_agent_id=performer_agent_id,
            category=category, project_ref=project_ref, from_date=from_date, to_date=to_date,
            external_task_id=external_task_id, parent_record_id=parent_record_id,
            correlation_id=correlation_id, updated_after=updated_after, updated_before=updated_before,
            gate_mode=gate_mode, operating_mode=operating_mode, superseded=superseded,
            supersedes_record_id=supersedes_record_id, action_digest=action_digest,
            awaiting_actor=awaiting_actor, criteria=criteria, metadata=metadata,
            has_dispute=has_dispute, dispute_status=dispute_status, imported=imported, source=source,
            ref_system=ref_system, ref_type=ref_type, ref_id=ref_id, trace_id=trace_id,
            origin_record_id=origin_record_id, shared_with_peer=shared_with_peer, produced_by=produced_by,
            criteria_gt=criteria_gt, criteria_gte=criteria_gte, criteria_lt=criteria_lt,
            criteria_lte=criteria_lte, metadata_gt=metadata_gt, metadata_gte=metadata_gte,
            metadata_lt=metadata_lt, metadata_lte=metadata_lte,
        )
        grouped = _group_by_param(group_by)
        if grouped is not None: params["groupBy"] = grouped
        if limit is not None: params["limit"] = limit
        return RecordCounts.model_validate(self._http.get("/v1/records/counts", params=params))

    def update(self, record_id: str, *, on_behalf_of: str | None = None, **params: Any) -> RecordRow:
        """Update a Record's mutable fields. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        return RecordRow.model_validate(
            self._http.patch(f"/v1/records/{seg(record_id)}", json=params, headers=on_behalf_of_headers(on_behalf_of))
        )

    def transition(
        self, record_id: str, action: str, reason: str | None = None, *, on_behalf_of: str | None = None
    ) -> RecordRow:
        """Transition a Record to a new state. Read ``next_actions`` on the Record
        response for the exact set valid right now. ``on_behalf_of`` is sent as
        the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body: dict[str, Any] = {"action": action}
        if reason:
            body["reason"] = reason
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/transition", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def cancel(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Cancel a Record.

        ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(self._http.post(
                f"/v1/records/{seg(record_id)}/cancel", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def approve(self, record_id: str, note: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Approve a permit: the one action in its ``criteria``. The permit moves
        from PENDING_APPROVAL to APPROVED and its ``deadline`` becomes the end of
        the approval. Needs ``permits:approve`` and an identity to compare: an
        ``agent-approver`` key or an admin sign-in, not a static admin API key.
        The party that created the permit and the party ``requested_by`` names
        are refused (403 ``permit_approver_is_creator`` /
        ``permit_approver_is_requester``). The optional ``note`` (at most 2000
        characters) is signed into the entry. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"note": note} if note else {}
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/approve", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def deny(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Deny a permit waiting for a decision. It ends at DENIED. The optional
        ``reason`` is signed into the entry. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/deny", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def revoke(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Withdraw a pending or approved permit, as an approver or as the agent
        that created it. It ends at REVOKED; uses already made stand.
        ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on
        :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/revoke", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def redeem(
        self, record_id: str, *, action_digest: str, request_id: str, on_behalf_of: str | None = None
    ) -> PermitRedemption:
        """Redeem an approved permit just before performing its action. Only the
        agent that created the permit can, with ``permits:redeem``. Perform the
        action on the answer this returns and on nothing else: a refusal is an
        ``UnprocessableError`` whose ``reason`` says why
        (``permit_not_approved``, ``permit_expired``,
        ``permit_redemptions_exhausted``, ``permit_digest_mismatch``, ...).

        ``action_digest`` is :func:`agledger.action_digest` over the
        ``criteria`` of the action about to run. ``request_id`` names this one
        use, 1 to 128 characters. If the response is lost, send the same
        ``request_id`` again: it returns the first answer with
        ``replayed=True`` and uses nothing. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        return PermitRedemption.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/redeem",
                json={"actionDigest": action_digest, "requestId": request_id},
                headers=on_behalf_of_headers(on_behalf_of),
            )
        )

    def get_permit_evidence(self, record_id: str) -> PermitEvidenceReport:
        """The evidence on one permit: who asked for which action, who decided
        and when, every use, and the checks that hold them together. Needs
        ``audit:read``. :func:`agledger.verify.verify_permit_evidence` runs the
        checks an export can answer offline, over the permit's audit export."""
        return PermitEvidenceReport.model_validate(
            self._http.get(f"/v1/records/{seg(record_id)}/permit-evidence")
        )

    def accept(self, record_id: str, message: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Accept a PROPOSED Record (as performer). The optional ``message``
        explains the acceptance (max 2000 chars; the API also accepts
        ``reason``/``notes`` as wire-level aliases of the same field). ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"message": message} if message else {}
        return RecordRow.model_validate(self._http.post(
                f"/v1/records/{seg(record_id)}/accept", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def reject(self, record_id: str, message: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Reject a PROPOSED Record (as performer). The optional ``message``
        explains the rejection (``reason``/``notes`` are wire-level aliases). ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"message": message} if message else {}
        return RecordRow.model_validate(self._http.post(
                f"/v1/records/{seg(record_id)}/reject", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def decline(self, record_id: str, reason: str, *, on_behalf_of: str | None = None) -> RecordRow:
        """Hand a Record back as its performer: work the performer cannot or will
        not do. Taken at CREATED (once the proposal is accepted or the Record
        registered), at ACTIVE and at REVISION_REQUESTED, including on a Record
        created with ``auto_activate``. The Record moves to REJECTED and reads
        ``performer_decline`` (the status it was declined from, the reason, the
        instant) and ``terminal_reason == "PERFORMER_DECLINE"``. ``reason`` is
        required (max 2000 chars). Backed by ``POST /v1/records/{id}/decline``. ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/decline", json={"reason": reason}, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def performer_response(
        self,
        record_id: str,
        response: PerformerResponseKind,
        statement: str | None = None,
        *,
        on_behalf_of: str | None = None,
    ) -> RecordRow:
        """Answer a notarized Record as the performer it names: ``ACKNOWLEDGED``
        or ``CONTESTED``, with an optional ``statement`` (max 2000 chars). The
        answer is a signed entry on the Record's own chain and
        ``performer_response`` reads the latest. The Record stays RECORDED: this
        is not a state transition, a dispute or a verdict. Backed by
        ``POST /v1/records/{id}/performer-response``. ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body: dict[str, Any] = {"response": response}
        if statement is not None:
            body["statement"] = statement
        return RecordRow.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/performer-response", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def request_revision(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Request revision after principal rejection (rework loop). ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(self._http.post(
                f"/v1/records/{seg(record_id)}/revision", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def get_chain(self, record_id: str, *, max_pages: int | None = None) -> list[RecordRow]:
        """Get the full delegation chain for a Record.

        Walks every page rather than returning the first: the endpoint caps a
        page at 1000 rows, so a longer chain came back truncated with nothing
        on the result saying so. A chain long enough to exhaust the runaway
        guard raises :class:`PaginationLimitError` for the same reason; pass
        ``max_pages`` to lift it, or to take a bounded prefix on purpose."""
        return [
            RecordRow.model_validate(m)
            for m in self._http.paginate(f"/v1/records/{seg(record_id)}/chain", max_pages=max_pages)
        ]

    def get_graph(self, record_id: str) -> dict[str, Any]:
        """Get the delegation graph for a Record."""
        return self._http.get(f"/v1/records/{seg(record_id)}/graph")

    def get_sub_records(
        self,
        record_id: str,
        *,
        limit: int | None = None,
        offset: int | None = None,
        cursor: str | None = None,
    ) -> Page[RecordRow]:
        """Get direct sub-Records of a Record. Page by replaying ``next_cursor``
        as ``cursor``; the listing takes writes, so ``offset`` can skip rows."""
        params = _page_params(limit, offset, cursor)
        raw = self._http.get_page(f"/v1/records/{seg(record_id)}/sub-records", params=params or None)
        raw["data"] = [RecordRow.model_validate(m) for m in raw.get("data", [])]
        return Page[RecordRow].model_validate(raw)

    def list_all_sub_records(
        self,
        record_id: str,
        *,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> Iterator[RecordRow]:
        """Auto-paginate through the direct sub-Records of a Record.

        ``limit`` sets the page size. Raises :class:`PaginationLimitError` if the
        walk hits the runaway guard rather than returning a prefix; pass
        ``max_pages`` to bound it yourself."""
        params = {"limit": limit} if limit is not None else None
        for item in self._http.paginate(f"/v1/records/{seg(record_id)}/sub-records", params=params, max_pages=max_pages):
            yield RecordRow.model_validate(item)

    def delegate(self, record_id: str, **kwargs: Any) -> RecordRow:
        """Delegate a Record by creating a child Record. Uses the unified
        ``POST /v1/records`` endpoint with ``parent_record_id`` set."""
        kwargs["parent_record_id"] = record_id
        return self.create(**kwargs)

    def bulk_create(
        self, records: list[dict[str, Any]], *, on_behalf_of: str | None = None
    ) -> BulkCreateResult:
        """Create multiple Records in a single request. Each item may carry an
        ``idempotencyKey`` for replay-safe high-volume ingest, and a
        ``producedBy`` object (wire keys, as on ``create``). ``on_behalf_of`` is
        sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        return BulkCreateResult.model_validate(
            self._http.post("/v1/records/bulk", json={"records": records}, headers=on_behalf_of_headers(on_behalf_of))
        )

    def batch_get(self, ids: list[str]) -> dict[str, Any]:
        """Fetch up to 100 Records by ID in a single request, in request order.

        Returns ``{"data", "notFound", "recordReads", "nextSteps"}``.
        ``notFound`` lists the ids that returned no Record. ``recordReads`` is
        present when the read was logged on the read-transparency chain (an
        org-admin or platform key): one ``{"recordId", "recordRead"}`` per
        distinct Record returned, ``recordRead`` being the completion
        ``records.get()`` carries for the same read."""
        if not ids or len(ids) > 100:
            raise ValueError(f"batch_get requires 1-100 IDs, got {len(ids)}")
        return self._http.post("/v1/records/batch", json={"ids": ids})

    def list_proposals(self, **kwargs: Any) -> Page[RecordRow]:
        """List Records proposed to the authenticated agent (pending acceptance)."""
        raw = self._http.get_page("/v1/records/agent/proposals", params=kwargs or None)
        raw["data"] = [RecordRow.model_validate(m) for m in raw.get("data", [])]
        return Page[RecordRow].model_validate(raw)

    def submit_verdict(
        self,
        record_id: str,
        *,
        completion_id: str,
        verdict: str,
        checks: dict[str, Any] | None = None,
        notes: str | None = None,
        reason: str | None = None,
        message: str | None = None,
        signature_meaning: SignatureMeaning | None = None,
        on_behalf_of: str | None = None,
    ) -> VerdictResult:
        """Submit the principal verdict (accept or reject) on a Completion.
        ``reason`` and ``message`` are wire aliases of ``notes``; when several
        are sent the Server takes ``notes``, then ``reason``, then ``message``.
        ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on
        ``records.create``.

        ``signature_meaning`` (``authorship``, ``review``, ``approval`` or
        ``responsibility``) signs the verdict as the person behind the
        credential: the result's ``signature`` carries the meaning, the
        signer's printed name, IdP and subject, and the time, and the same
        object is sealed on the OUTCOME_REPORTED chain entry. It is taken only
        on an ephemeral cert from the OIDC exchange (``oidc_cert_credential``).
        On an API key, or with ``on_behalf_of``, the Server answers 422
        ``signature_requires_oidc_identity``; when the IdP token carried no
        name, 422 ``signature_requires_signer_name`` (``auth.get_me().oidc``
        shows the ``name`` it will seal)."""
        body: dict[str, Any] = {"completionId": completion_id, "verdict": verdict}
        if signature_meaning is not None:
            body["signatureMeaning"] = signature_meaning
        if checks is not None:
            body["checks"] = checks
        if notes is not None:
            body["notes"] = notes
        if reason is not None:
            body["reason"] = reason
        if message is not None:
            body["message"] = message
        return VerdictResult.model_validate(
            self._http.post(
                f"/v1/records/{seg(record_id)}/verdict", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    def my_verdict_statistics(self) -> VerdictStatistics:
        """Verdict statistics for the authenticated agent: per (principal, performer)
        pair counters of accept / reject / cancel-after-completion, decomposed into
        asPrincipal and asPerformer. Agent role only."""
        return VerdictStatistics.model_validate(
            self._http.get("/v1/records/me/verdict-statistics")
        )

    def get_audit_export(
        self,
        record_id: str,
        *,
        format: str = "json",
        receipts: bool | None = None,
        evidence: bool | None = None,
    ) -> RecordAuditExport:
        """Export the per-Record, hash-chained audit trail.

        Vault entries carry an ``_actor`` envelope (key id, role, owner id) folded
        into the canonical payload; the hash chain covers it. Set ``receipts=True``
        to opt the SCITT Receipts (Merkle inclusion proofs) into the export: only
        emitted when the Server has a signing key configured. Set ``evidence=True`` to
        inline the completion evidence body at each COMPLETION_SUBMITTED entry:
        an UNSIGNED projection the chain binds by hash via
        ``payload.evidenceHash``. JSON/NDJSON only.

        The result is parsed JSON, so ``format`` must be ``json`` (the default).
        For the ``html`` copy use :meth:`get_audit_export_html`.
        """
        params: dict[str, Any] = {"format": format}
        if receipts is not None:
            params["receipts"] = "true" if receipts else "false"
        if evidence is not None:
            params["evidence"] = "true" if evidence else "false"
        return RecordAuditExport.model_validate(
            self._http.get(f"/v1/records/{seg(record_id)}/audit-export", params=params)
        )

    def get_audit_export_html(
        self,
        record_id: str,
        *,
        receipts: bool | None = None,
        evidence: bool | None = None,
    ) -> str:
        """Export the audit trail as the readable HTML copy, returned as the raw
        page text.

        The page holds the record, the Server's verification result, a table of
        verdict signatures (printed name, meaning, time, IdP identity), the chain
        entry by entry and the signing keys. It runs no script, loads nothing and
        prints to PDF. The complete JSON export is inside it, in the
        ``<script type="application/json" id="agledger-audit-export">`` element,
        so the saved file verifies offline. ``receipts`` and ``evidence`` are as
        on :meth:`get_audit_export`.
        """
        params: dict[str, Any] = {"format": "html"}
        if receipts is not None:
            params["receipts"] = "true" if receipts else "false"
        if evidence is not None:
            params["evidence"] = "true" if evidence else "false"
        raw = self._http.get_bytes(
            f"/v1/records/{seg(record_id)}/audit-export", accept="text/html", params=params
        )
        return raw.decode("utf-8")

    def get_attestation(self, record_id: str) -> bytes:
        """Fetch the canonical COSE_Sign1 envelope stream for a Record's chain.

        Returns ``application/cose-sequence`` bytes: a concatenation of tagged
        COSE_Sign1 messages. Pair with ``agledger.verify`` for cryptographic
        verification.
        """
        return self._http.get_bytes(
            f"/v1/records/{seg(record_id)}/attestation",
            accept="application/cose-sequence",
        )

    def get_attestation_bundle(self, record_id: str) -> dict[str, Any]:
        """Fetch the sigstore-bundle v0.3.2 projection of a Record's chain.

        One bundle per chain entry, for Rekor / in-toto / sigstore-policy-controller
        ingest. NOT cryptographically verifiable end-to-end (the DSSE inner signature
        is byte-incompatible with the canonical COSE_Sign1 signature); use
        ``get_attestation()`` for cryptographic verification.
        """
        return self._http.get(f"/v1/records/{seg(record_id)}/attestation.bundle")

    def create_and_activate(self, **params: Any) -> RecordRow:
        """Create, register, and activate a Record. Three API calls: if a step fails,
        the Record exists in the intermediate state."""
        record = self.create(**params)
        self.transition(record.id, "register")
        return self.transition(record.id, "activate")

    def get_valid_transitions(self, record: RecordRow) -> tuple[str, ...]:
        """The display statuses this Record can reach now: its own
        ``valid_transitions`` as the Server served it, or, on a row read without
        them, what some Record at its status can reach (``GET /lifecycle``). No
        API call."""
        if record.valid_transitions is not None:
            return tuple(record.valid_transitions)
        return get_valid_transitions(record.status)


class AsyncRecordsResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def create(
        self,
        *,
        type: str,
        criteria: dict[str, Any],
        publisher: str | None = None,
        principal_agent_id: str | None = None,
        performer_agent_id: str | None = None,
        org_id: str | None = None,
        contract_version: str | None = None,
        platform: str | None = None,
        platform_ref: str | None = None,
        tolerance: dict[str, Any] | None = None,
        deadline: str | None = None,
        max_submissions: int | None = None,
        max_revisions: int | None = None,
        operating_mode: str | None = None,
        gate_mode: str | None = None,
        risk_classification: str | None = None,
        eu_ai_act_domain: str | None = None,
        human_oversight: dict[str, Any] | None = None,
        parent_record_id: str | None = None,
        supersedes_record_id: str | None = None,
        references: list[dict[str, Any]] | None = None,
        share: bool | None = None,
        external_task_id: str | None = None,
        project_ref: str | None = None,
        depends_on: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        outcome: str | None = None,
        correlation_id: str | None = None,
        requested_by: str | PermitRequesterInput | None = None,
        auto_activate: bool | None = None,
        constraint_inheritance: str | None = None,
        enforcement_overrides: dict[str, Any] | None = None,
        produced_by: ProducedByInput | None = None,
        on_behalf_of: str | None = None,
    ) -> RecordRow:
        """Create a Record. ``max_revisions`` caps the rework cycles it allows;
        omit it to inherit the org default. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header; see the sync counterpart."""
        body: dict[str, Any] = {"type": type, "criteria": criteria}
        if publisher is not None: body["publisher"] = publisher
        if principal_agent_id is not None: body["principalAgentId"] = principal_agent_id
        if performer_agent_id is not None: body["performerAgentId"] = performer_agent_id
        if org_id is not None: body["orgId"] = org_id
        if contract_version is not None: body["contractVersion"] = contract_version
        if platform is not None: body["platform"] = platform
        if platform_ref is not None: body["platformRef"] = platform_ref
        if tolerance is not None: body["tolerance"] = tolerance
        if deadline is not None: body["deadline"] = deadline
        if max_submissions is not None: body["maxSubmissions"] = max_submissions
        if max_revisions is not None: body["maxRevisions"] = max_revisions
        if operating_mode is not None: body["operatingMode"] = operating_mode
        if gate_mode is not None: body["gateMode"] = gate_mode
        if risk_classification is not None: body["riskClassification"] = risk_classification
        if eu_ai_act_domain is not None: body["euAiActDomain"] = eu_ai_act_domain
        if human_oversight is not None: body["humanOversight"] = human_oversight
        if parent_record_id is not None: body["parentRecordId"] = parent_record_id
        if supersedes_record_id is not None: body["supersedesRecordId"] = supersedes_record_id
        if references is not None: body["references"] = references
        if share is not None: body["share"] = share
        if external_task_id is not None: body["externalTaskId"] = external_task_id
        if project_ref is not None: body["projectRef"] = project_ref
        if depends_on is not None: body["dependsOn"] = depends_on
        if metadata is not None: body["metadata"] = metadata
        if outcome is not None: body["outcome"] = outcome
        if correlation_id is not None: body["correlationId"] = correlation_id
        if requested_by is not None: body["requestedBy"] = requested_by
        if auto_activate is not None: body["autoActivate"] = auto_activate
        if constraint_inheritance is not None: body["constraintInheritance"] = constraint_inheritance
        if enforcement_overrides is not None: body["enforcementOverrides"] = enforcement_overrides
        if produced_by is not None: body["producedBy"] = produced_by
        return RecordRow.model_validate(
            await self._http.post("/v1/records", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    @overload
    async def get(
        self, record_id: str, *, integrity: bool | None = None, view: Literal["full"] | None = None
    ) -> RecordRow: ...

    @overload
    async def get(
        self, record_id: str, *, integrity: bool | None = None, view: Literal["compact"]
    ) -> RecordRowCompact: ...

    async def get(
        self, record_id: str, *, integrity: bool | None = None, view: RecordView | None = None
    ) -> RecordRow | RecordRowCompact:
        """Get a Record by ID. Pass ``integrity=True`` to re-verify the chain,
        ``view="compact"`` for a :class:`RecordRowCompact`."""
        params = {k: v for k, v in (("integrity", integrity), ("view", view)) if v is not None}
        return _parse_row(await self._http.get(f"/v1/records/{seg(record_id)}", params=params or None), view)

    @overload
    async def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["full"] | None = None,
    ) -> Page[RecordRow]: ...

    @overload
    async def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["compact"],
    ) -> RecordRowCompactPage: ...

    async def list(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: RecordView | None = None,
    ) -> Page[RecordRow] | RecordRowCompactPage:
        """List Records with optional filters.

        ``actionable=True`` returns the agent-recovery set: every Record whose next
        action awaits the caller's structural side. Agent keys only.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        ``view="compact"`` returns a :class:`RecordRowCompactPage`, whose rows
        leave out every top-level null field and whose ``next_steps`` entries
        carry only ``action``, ``method`` and ``href``.
        """
        params = _build_list_params(
            org_id, status, type, performer_agent_id, role, from_, to,
            has_dispute, dispute_status, imported, source, actionable, limit, cursor,
            view,
        )
        return _parse_page(await self._http.get_page("/v1/records", params=params), view)

    @overload
    def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: Literal["full"] | None = None,
    ) -> AsyncIterator[RecordRow]: ...

    @overload
    def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: Literal["compact"],
    ) -> AsyncIterator[RecordRowCompact]: ...

    async def list_all(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        performer_agent_id: str | None = None,
        role: str | None = None,
        from_: str | None = None,
        to: str | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        actionable: bool | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
        view: RecordView | None = None,
    ) -> AsyncIterator[RecordRow | RecordRowCompact]:
        """Auto-paginate through all Records.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        ``view="compact"`` yields :class:`RecordRowCompact` rows, which leave out
        every top-level field whose value is null and trim each ``next_steps``
        entry to the call.

        ``limit`` sets the page size, so a large listing costs fewer round trips.
        Unbounded, the walk runs to the end of the listing and raises
        :class:`PaginationLimitError` if it hits the runaway guard behind it;
        pass ``max_pages`` to take a bounded prefix on purpose.
        """
        params = _build_list_params(
            org_id, status, type, performer_agent_id, role, from_, to,
            has_dispute, dispute_status, imported, source, actionable, limit, None,
            view,
        )
        async for item in self._http.paginate("/v1/records", params=params, max_pages=max_pages):
            yield _parse_row(item, view)

    @overload
    async def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["full"] | None = None,
    ) -> Page[RecordRow]: ...

    @overload
    async def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: Literal["compact"],
    ) -> RecordRowCompactPage: ...

    async def search(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        sort: str | None = None,
        order: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        view: RecordView | None = None,
    ) -> Page[RecordRow] | RecordRowCompactPage:
        """Search Records with advanced filters.

        ``role='performer'`` / ``role='principal'`` narrows the calling agent's
        auto-scope to one side of the Record. Agent keys only: admin and platform
        keys get a 400. On those keys the equivalent narrowing is
        ``performer_agent_id``.

        There is deliberately no ``principal_agent_id``: no record endpoint accepts
        one, and the search querystring rejects unknown properties, so offering it
        produced a 400. On an admin or platform key the replacement for it is
        ``performer_agent_id``, not ``role``.

        ``view="compact"`` returns a :class:`RecordRowCompactPage`, whose rows
        leave out every top-level null field and whose ``next_steps`` entries
        carry only ``action``, ``method`` and ``href``.
        """
        params = _build_search_params(
            org_id=org_id, status=status, type=type, role=role, performer_agent_id=performer_agent_id,
            category=category, project_ref=project_ref, from_date=from_date, to_date=to_date,
            external_task_id=external_task_id, parent_record_id=parent_record_id,
            correlation_id=correlation_id, updated_after=updated_after, updated_before=updated_before,
            gate_mode=gate_mode, operating_mode=operating_mode, superseded=superseded,
            supersedes_record_id=supersedes_record_id, action_digest=action_digest,
            awaiting_actor=awaiting_actor, criteria=criteria, metadata=metadata,
            has_dispute=has_dispute, dispute_status=dispute_status, imported=imported, source=source,
            ref_system=ref_system, ref_type=ref_type, ref_id=ref_id, trace_id=trace_id,
            origin_record_id=origin_record_id, shared_with_peer=shared_with_peer, produced_by=produced_by,
            criteria_gt=criteria_gt, criteria_gte=criteria_gte, criteria_lt=criteria_lt,
            criteria_lte=criteria_lte, metadata_gt=metadata_gt, metadata_gte=metadata_gte,
            metadata_lt=metadata_lt, metadata_lte=metadata_lte,
        )
        if sort is not None: params["sort"] = sort
        if order is not None: params["order"] = order
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        if view is not None: params["view"] = view
        return _parse_page(await self._http.get_page("/v1/records/search", params=params), view)

    async def counts(
        self,
        *,
        org_id: str | None = None,
        status: str | None = None,
        type: str | None = None,
        role: str | None = None,
        performer_agent_id: str | None = None,
        category: str | None = None,
        project_ref: str | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        external_task_id: str | None = None,
        parent_record_id: str | None = None,
        correlation_id: str | None = None,
        updated_after: str | None = None,
        updated_before: str | None = None,
        gate_mode: str | None = None,
        operating_mode: str | None = None,
        superseded: bool | None = None,
        supersedes_record_id: str | None = None,
        action_digest: str | None = None,
        awaiting_actor: Literal["approver"] | None = None,
        criteria: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        has_dispute: bool | None = None,
        dispute_status: DisputeStatus | str | None = None,
        imported: bool | None = None,
        source: str | None = None,
        ref_system: str | None = None,
        ref_type: str | None = None,
        ref_id: str | None = None,
        trace_id: str | None = None,
        origin_record_id: str | None = None,
        shared_with_peer: str | None = None,
        produced_by: dict[str, str] | None = None,
        criteria_gt: dict[str, int | float | str] | None = None,
        criteria_gte: dict[str, int | float | str] | None = None,
        criteria_lt: dict[str, int | float | str] | None = None,
        criteria_lte: dict[str, int | float | str] | None = None,
        metadata_gt: dict[str, int | float | str] | None = None,
        metadata_gte: dict[str, int | float | str] | None = None,
        metadata_lt: dict[str, int | float | str] | None = None,
        metadata_lte: dict[str, int | float | str] | None = None,
        group_by: RecordCountGroupBy | list[RecordCountGroupBy] | None = None,
        limit: int | None = None,
    ) -> RecordCounts:
        """Count Records, optionally grouped: see the sync ``counts`` docstring."""
        params = _build_search_params(
            org_id=org_id, status=status, type=type, role=role, performer_agent_id=performer_agent_id,
            category=category, project_ref=project_ref, from_date=from_date, to_date=to_date,
            external_task_id=external_task_id, parent_record_id=parent_record_id,
            correlation_id=correlation_id, updated_after=updated_after, updated_before=updated_before,
            gate_mode=gate_mode, operating_mode=operating_mode, superseded=superseded,
            supersedes_record_id=supersedes_record_id, action_digest=action_digest,
            awaiting_actor=awaiting_actor, criteria=criteria, metadata=metadata,
            has_dispute=has_dispute, dispute_status=dispute_status, imported=imported, source=source,
            ref_system=ref_system, ref_type=ref_type, ref_id=ref_id, trace_id=trace_id,
            origin_record_id=origin_record_id, shared_with_peer=shared_with_peer, produced_by=produced_by,
            criteria_gt=criteria_gt, criteria_gte=criteria_gte, criteria_lt=criteria_lt,
            criteria_lte=criteria_lte, metadata_gt=metadata_gt, metadata_gte=metadata_gte,
            metadata_lt=metadata_lt, metadata_lte=metadata_lte,
        )
        grouped = _group_by_param(group_by)
        if grouped is not None: params["groupBy"] = grouped
        if limit is not None: params["limit"] = limit
        return RecordCounts.model_validate(await self._http.get("/v1/records/counts", params=params))

    async def update(self, record_id: str, *, on_behalf_of: str | None = None, **params: Any) -> RecordRow:
        return RecordRow.model_validate(
            await self._http.patch(
                f"/v1/records/{seg(record_id)}", json=params, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def transition(
        self, record_id: str, action: str, reason: str | None = None, *, on_behalf_of: str | None = None
    ) -> RecordRow:
        body: dict[str, Any] = {"action": action}
        if reason: body["reason"] = reason
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/transition", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def cancel(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/cancel", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def approve(self, record_id: str, note: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Approve a permit: the one action in its ``criteria``. The permit moves
        from PENDING_APPROVAL to APPROVED and its ``deadline`` becomes the end of
        the approval. Needs ``permits:approve`` and an identity to compare: an
        ``agent-approver`` key or an admin sign-in, not a static admin API key.
        The party that created the permit and the party ``requested_by`` names
        are refused (403 ``permit_approver_is_creator`` /
        ``permit_approver_is_requester``). The optional ``note`` (at most 2000
        characters) is signed into the entry. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"note": note} if note else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/approve", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def deny(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Deny a permit waiting for a decision. It ends at DENIED. The optional
        ``reason`` is signed into the entry. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/deny", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def revoke(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Withdraw a pending or approved permit, as an approver or as the agent
        that created it. It ends at REVOKED; uses already made stand.
        ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on
        :meth:`create`."""
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/revoke", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def redeem(
        self, record_id: str, *, action_digest: str, request_id: str, on_behalf_of: str | None = None
    ) -> PermitRedemption:
        """Redeem an approved permit just before performing its action. Only the
        agent that created the permit can, with ``permits:redeem``. Perform the
        action on the answer this returns and on nothing else: a refusal is an
        ``UnprocessableError`` whose ``reason`` says why
        (``permit_not_approved``, ``permit_expired``,
        ``permit_redemptions_exhausted``, ``permit_digest_mismatch``, ...).

        ``action_digest`` is :func:`agledger.action_digest` over the
        ``criteria`` of the action about to run. ``request_id`` names this one
        use, 1 to 128 characters. If the response is lost, send the same
        ``request_id`` again: it returns the first answer with
        ``replayed=True`` and uses nothing. ``on_behalf_of`` is sent as the
        ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        return PermitRedemption.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/redeem",
                json={"actionDigest": action_digest, "requestId": request_id},
                headers=on_behalf_of_headers(on_behalf_of),
            )
        )

    async def get_permit_evidence(self, record_id: str) -> PermitEvidenceReport:
        """The evidence on one permit: who asked for which action, who decided
        and when, every use, and the checks that hold them together. Needs
        ``audit:read``. :func:`agledger.verify.verify_permit_evidence` runs the
        checks an export can answer offline, over the permit's audit export."""
        return PermitEvidenceReport.model_validate(
            await self._http.get(f"/v1/records/{seg(record_id)}/permit-evidence")
        )

    async def accept(self, record_id: str, message: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Accept a PROPOSED Record (as performer). The optional ``message``
        explains the acceptance (``reason``/``notes`` are wire-level aliases). ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"message": message} if message else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/accept", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def reject(self, record_id: str, message: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        """Reject a PROPOSED Record (as performer). The optional ``message``
        explains the rejection (``reason``/``notes`` are wire-level aliases). ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on :meth:`create`."""
        body = {"message": message} if message else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/reject", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def decline(self, record_id: str, reason: str, *, on_behalf_of: str | None = None) -> RecordRow:
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/decline", json={"reason": reason}, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def performer_response(
        self,
        record_id: str,
        response: PerformerResponseKind,
        statement: str | None = None,
        *,
        on_behalf_of: str | None = None,
    ) -> RecordRow:
        body: dict[str, Any] = {"response": response}
        if statement is not None:
            body["statement"] = statement
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/performer-response", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def request_revision(self, record_id: str, reason: str | None = None, *, on_behalf_of: str | None = None) -> RecordRow:
        body = {"reason": reason} if reason else {}
        return RecordRow.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/revision", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def get_chain(self, record_id: str, *, max_pages: int | None = None) -> list[RecordRow]:
        return [
            RecordRow.model_validate(m)
            async for m in self._http.paginate(f"/v1/records/{seg(record_id)}/chain", max_pages=max_pages)
        ]

    async def get_graph(self, record_id: str) -> dict[str, Any]:
        return await self._http.get(f"/v1/records/{seg(record_id)}/graph")

    async def get_sub_records(
        self,
        record_id: str,
        *,
        limit: int | None = None,
        offset: int | None = None,
        cursor: str | None = None,
    ) -> Page[RecordRow]:
        params = _page_params(limit, offset, cursor)
        raw = await self._http.get_page(f"/v1/records/{seg(record_id)}/sub-records", params=params or None)
        raw["data"] = [RecordRow.model_validate(m) for m in raw.get("data", [])]
        return Page[RecordRow].model_validate(raw)

    async def list_all_sub_records(
        self,
        record_id: str,
        *,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> AsyncIterator[RecordRow]:
        params = {"limit": limit} if limit is not None else None
        async for item in self._http.paginate(f"/v1/records/{seg(record_id)}/sub-records", params=params, max_pages=max_pages):
            yield RecordRow.model_validate(item)

    async def delegate(self, record_id: str, **kwargs: Any) -> RecordRow:
        kwargs["parent_record_id"] = record_id
        return await self.create(**kwargs)

    async def bulk_create(
        self, records: list[dict[str, Any]], *, on_behalf_of: str | None = None
    ) -> BulkCreateResult:
        return BulkCreateResult.model_validate(
            await self._http.post(
                "/v1/records/bulk", json={"records": records}, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def batch_get(self, ids: list[str]) -> dict[str, Any]:
        """See :meth:`RecordsResource.batch_get`."""
        if not ids or len(ids) > 100:
            raise ValueError(f"batch_get requires 1-100 IDs, got {len(ids)}")
        return await self._http.post("/v1/records/batch", json={"ids": ids})

    async def list_proposals(self, **kwargs: Any) -> Page[RecordRow]:
        raw = await self._http.get_page("/v1/records/agent/proposals", params=kwargs or None)
        raw["data"] = [RecordRow.model_validate(m) for m in raw.get("data", [])]
        return Page[RecordRow].model_validate(raw)

    async def submit_verdict(
        self,
        record_id: str,
        *,
        completion_id: str,
        verdict: str,
        checks: dict[str, Any] | None = None,
        notes: str | None = None,
        reason: str | None = None,
        message: str | None = None,
        signature_meaning: SignatureMeaning | None = None,
        on_behalf_of: str | None = None,
    ) -> VerdictResult:
        """Submit the principal verdict (accept or reject) on a Completion.
        ``reason`` and ``message`` are wire aliases of ``notes``; when several
        are sent the Server takes ``notes``, then ``reason``, then ``message``.
        ``on_behalf_of`` is sent as the ``AGLedger-On-Behalf-Of`` header, as on
        ``records.create``.

        ``signature_meaning`` (``authorship``, ``review``, ``approval`` or
        ``responsibility``) signs the verdict as the person behind the
        credential: the result's ``signature`` carries the meaning, the
        signer's printed name, IdP and subject, and the time, and the same
        object is sealed on the OUTCOME_REPORTED chain entry. It is taken only
        on an ephemeral cert from the OIDC exchange (``oidc_cert_credential``).
        On an API key, or with ``on_behalf_of``, the Server answers 422
        ``signature_requires_oidc_identity``; when the IdP token carried no
        name, 422 ``signature_requires_signer_name`` (``auth.get_me().oidc``
        shows the ``name`` it will seal)."""
        body: dict[str, Any] = {"completionId": completion_id, "verdict": verdict}
        if signature_meaning is not None:
            body["signatureMeaning"] = signature_meaning
        if checks is not None:
            body["checks"] = checks
        if notes is not None:
            body["notes"] = notes
        if reason is not None:
            body["reason"] = reason
        if message is not None:
            body["message"] = message
        return VerdictResult.model_validate(
            await self._http.post(
                f"/v1/records/{seg(record_id)}/verdict", json=body, headers=on_behalf_of_headers(on_behalf_of)
            )
        )

    async def my_verdict_statistics(self) -> VerdictStatistics:
        return VerdictStatistics.model_validate(
            await self._http.get("/v1/records/me/verdict-statistics")
        )

    async def get_audit_export(
        self,
        record_id: str,
        *,
        format: str = "json",
        receipts: bool | None = None,
        evidence: bool | None = None,
    ) -> RecordAuditExport:
        params: dict[str, Any] = {"format": format}
        if receipts is not None:
            params["receipts"] = "true" if receipts else "false"
        if evidence is not None:
            params["evidence"] = "true" if evidence else "false"
        return RecordAuditExport.model_validate(
            await self._http.get(f"/v1/records/{seg(record_id)}/audit-export", params=params)
        )

    async def get_audit_export_html(
        self,
        record_id: str,
        *,
        receipts: bool | None = None,
        evidence: bool | None = None,
    ) -> str:
        """The readable HTML copy of the audit export as text: see the sync docstring."""
        params: dict[str, Any] = {"format": "html"}
        if receipts is not None:
            params["receipts"] = "true" if receipts else "false"
        if evidence is not None:
            params["evidence"] = "true" if evidence else "false"
        raw = await self._http.get_bytes(
            f"/v1/records/{seg(record_id)}/audit-export", accept="text/html", params=params
        )
        return raw.decode("utf-8")

    async def get_attestation(self, record_id: str) -> bytes:
        return await self._http.get_bytes(
            f"/v1/records/{seg(record_id)}/attestation",
            accept="application/cose-sequence",
        )

    async def get_attestation_bundle(self, record_id: str) -> dict[str, Any]:
        return await self._http.get(f"/v1/records/{seg(record_id)}/attestation.bundle")

    async def create_and_activate(self, **params: Any) -> RecordRow:
        record = await self.create(**params)
        await self.transition(record.id, "register")
        return await self.transition(record.id, "activate")

    def get_valid_transitions(self, record: RecordRow) -> tuple[str, ...]:
        if record.valid_transitions is not None:
            return tuple(record.valid_transitions)
        return get_valid_transitions(record.status)
