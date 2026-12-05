"""Compliance, audit, and EU AI Act reporting surface.

The ``stream`` method is backed by the SIEM NDJSON endpoint at ``/v1/siem/stream``.
Per-Record audit export lives on ``client.records.get_audit_export()``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

from agledger._errors import PaginationLimitError
from agledger._http import (
    DEFAULT_MAX_PAGES,
    AsyncHttpClient,
    HttpClient,
    on_behalf_of_headers,
)
from agledger._paths import seg
from agledger.types import (
    AiImpactAssessment,
    AuditStreamResult,
    ComplianceExport,
    ComplianceRecord,
    ComplianceRecordType,
    EuAiActDomain,
    EuAiActRiskTier,
    Page,
    VaultHistorySealList,
    VaultHistorySealProof,
)

_TEXT_ACCEPT = "text/csv, text/html, application/json"


def _walk_params(fn: str, params: dict[str, Any]) -> dict[str, Any]:
    """The query of a page walk: the walk sets ``cursor`` itself and reads
    JSON pages, so neither is the caller's to pass."""
    taken = sorted(k for k in ("cursor", "format") if k in params)
    if taken:
        raise TypeError(
            f"{fn}: {' and '.join(taken)} cannot be passed; the walk sends each page's cursor itself and "
            "reads JSON pages. To read one page at a given cursor, call the single-page method."
        )
    return params

_NO_CURSOR_MESSAGE = (
    "The SIEM stream returned events but no X-AGLedger-Stream-Cursor, so the walk "
    "cannot resume and stopped after {yielded} event(s) with the feed still open. "
    "Returning here would read as the end of the audit trail. A page with rows "
    "always carries a resume position, so retry the same request; if the header "
    "stays absent, bound the walk with 'max_pages' to take a prefix on purpose."
)


class ComplianceResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def export(self, **params: Any) -> ComplianceExport:
        """Start a compliance data export."""
        return ComplianceExport.model_validate(self._http.post("/v1/compliance/export", json=params))

    def get_export_status(self, export_id: str) -> ComplianceExport:
        """Check the status of a compliance export."""
        return ComplianceExport.model_validate(self._http.get(f"/v1/compliance/export/{seg(export_id)}"))

    def download_export(self, export_id: str) -> dict[str, Any]:
        """Download a completed compliance export created with ``format="json"``.

        An export created as ``csv`` or ``html`` is served in that format:
        :meth:`download_export_text` returns it.
        """
        return self._http.get(f"/v1/compliance/export/{seg(export_id)}/download")

    def download_export_text(self, export_id: str) -> str:
        """Download a completed compliance export as the text the Server sent:
        the CSV file or the HTML report for an export created with
        ``format="csv"`` or ``"html"`` (a ``json`` export comes back as its
        JSON text).
        """
        raw = self._http.get_bytes(f"/v1/compliance/export/{seg(export_id)}/download", accept=_TEXT_ACCEPT)
        return raw.decode("utf-8")

    def wait_for_export(
        self,
        export_id: str,
        *,
        poll_interval_s: float = 2.0,
        timeout_s: float = 120.0,
    ) -> ComplianceExport:
        """Poll until a compliance export is ready or timeout. Raises if it times out."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            result = self.get_export_status(export_id)
            if result.status == "ready":
                return result
            time.sleep(poll_interval_s)
        raise TimeoutError(f"Export {export_id} did not complete within {timeout_s}s")

    def create_assessment(
        self,
        record_id: str,
        *,
        risk_level: EuAiActRiskTier | str,
        domain: EuAiActDomain | str,
        human_oversight: dict[str, Any] | None = None,
        testing_results: dict[str, Any] | None = None,
        on_behalf_of: str | None = None,
    ) -> AiImpactAssessment:
        """Create an AI impact assessment for a Record (EU AI Act). ``on_behalf_of``
        is sent as the ``AGLedger-On-Behalf-Of`` header, as on ``records.create``."""
        body: dict[str, Any] = {"riskLevel": risk_level, "domain": domain}
        if human_oversight is not None:
            body["humanOversight"] = human_oversight
        if testing_results is not None:
            body["testingResults"] = testing_results
        return AiImpactAssessment.model_validate(
            self._http.post(f"/v1/records/{seg(record_id)}/ai-impact-assessment", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    def get_assessment(self, record_id: str) -> AiImpactAssessment:
        """Get the AI impact assessment for a Record."""
        return AiImpactAssessment.model_validate(
            self._http.get(f"/v1/records/{seg(record_id)}/ai-impact-assessment")
        )

    def create_record(
        self,
        record_id: str,
        *,
        record_type: ComplianceRecordType,
        attestation: dict[str, Any],
        attested_by: str,
        attested_at: str | None = None,
        on_behalf_of: str | None = None,
    ) -> ComplianceRecord:
        """Create a compliance record (attestation) for a Record. ``on_behalf_of`` is
        sent as the ``AGLedger-On-Behalf-Of`` header, as on ``records.create``."""
        body: dict[str, Any] = {
            "recordType": record_type,
            "attestation": attestation,
            "attestedBy": attested_by,
        }
        if attested_at is not None:
            body["attestedAt"] = attested_at
        return ComplianceRecord.model_validate(
            self._http.post(f"/v1/records/{seg(record_id)}/compliance-records", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    def list_records(self, record_id: str, **params: Any) -> Page[dict[str, Any]]:
        """List compliance records for a Record."""
        return Page[dict[str, Any]].model_validate(
            self._http.get_page(f"/v1/records/{seg(record_id)}/compliance-records", params=params)
        )

    def get_record(self, record_id: str, compliance_record_id: str) -> ComplianceRecord:
        """Get a specific compliance record."""
        return ComplianceRecord.model_validate(
            self._http.get(f"/v1/records/{seg(record_id)}/compliance-records/{seg(compliance_record_id)}")
        )

    def export_audit_vault(self, **params: Any) -> dict[str, Any]:
        """Export one page of the audit vault's record chains (an org admin key);
        a platform key's walk also carries the platform-ops chain.

        A page with ``heldBack: True`` stopped short of entries a long
        transaction on the Server has not committed, and can come back empty
        with ``hasMore: True``. That is not the end: wait ``retryAfterSeconds``
        and send the same ``nextCursor`` again. :meth:`export_audit_vault_all`
        does that for you and raises :class:`~agledger.StreamHeldBackError` when
        the Server holds the stream back too long. A 503
        ``STREAM_WATERMARK_UNAVAILABLE`` served no page: retry the same request.

        Each entry in ``data`` carries ``entryType`` (an open set; from Server
        4.0.0 it includes ``AGENT_CREATED`` and
        ``AGENT_IDENTITY_BINDING_CHANGED``), its ``coseSign1``, and ``batch``
        (``batchId``, ``leafIndex``, ``treeSize``, ``auditPath``) when it was
        signed as a leaf of a batch rather than on its own.
        ``exportMetadata.batchHeads`` lists the signed batch heads those proofs
        lead to. ``exportMetadata.exportDate`` (Server 4.0.0) is when the
        Server read the page (RFC 3339), taken after its entries and their
        batch proofs: an entry served without ``batch`` had no signed head at
        that instant, and :func:`agledger.verify.verify_bulk_export` judges it
        against this time and the 300-second grace. With
        ``format="ndjson"`` the metadata line carries it, and ``hasMore``.

        ``exportMetadata.cursor`` is the ``cursor`` this request sent, verbatim
        (None on the first page of a walk), so a set of page files that starts
        at a null ``cursor`` and ends at a null ``nextCursor`` holds every page.
        It is not signed. ``exportMetadata.acknowledgedRewinds`` lists the
        operator's acknowledgements of lost anchored history for each chain the
        page holds an entry of (the shape of ``CheckpointEvidenceRewind``);
        anchors at the positions they cover differ from the chain by
        declaration, not by tampering. A held-back page also carries
        ``heldBy`` (a :class:`~agledger.HeldBySession` or None), and its
        ``retryAfterSeconds`` runs from 1 to 300 and is None when
        ``holdbackSeconds`` is 0.
        """
        return self._http.get("/v1/audit-vault/export", params=params)

    def export_audit_vault_all(
        self, *, max_pages: int | None = None, **params: Any
    ) -> Iterator[dict[str, Any]]:
        """Auto-paginating walk over :meth:`export_audit_vault`: yields each
        entry. On a held-back page (``heldBack: True``, possibly empty) it waits
        ``retryAfterSeconds`` and resends the same cursor rather than ending the
        walk, and raises :class:`~agledger.StreamHeldBackError` carrying the
        cursor to resume from when the Server asks for more than 300 seconds or
        holds the stream back 20 pages in a row."""
        return self._http.paginate("/v1/audit-vault/export", params=params, max_pages=max_pages)

    def export_audit_vault_pages(
        self, *, max_pages: int | None = None, **params: Any
    ) -> Iterator[dict[str, Any]]:
        """The walk of :meth:`export_audit_vault_all`, a whole page at a time:
        each page as the Server sent it, ``exportMetadata`` (the signing keys
        and key statements the entries verify under) and ``chainMetadata``
        included, and a held-back page yielded before its cursor is resent
        after ``retryAfterSeconds``. Past 300 seconds or 20 held-back pages in
        a row it raises :class:`~agledger.StreamHeldBackError`, carrying the
        cursor to resume from and the session the Server named (``held_by``).
        Collect every page and hand them to
        :func:`agledger.verify.verify_bulk_export`, which verifies each chain
        the walk holds and says whether the walk is complete. ``max_pages``
        stops the walk early on purpose; a page that ends the walk with a
        ``nextCursor`` then reads as an incomplete walk, never a whole one.
        Takes the params of :meth:`export_audit_vault` except ``cursor`` and
        ``format``.

        Example::

            pages = list(client.compliance.export_audit_vault_pages(limit=100))
            result = verify_bulk_export(pages, trust_anchors=[pin])
            print(result.verdict, result.walk.ends_at_null_cursor, len(result.chains))
        """
        return self._http.paginate_pages(
            "/v1/audit-vault/export",
            params=_walk_params("export_audit_vault_pages", params),
            max_pages=max_pages,
        )

    def export_schema_chain(self, **params: Any) -> dict[str, Any]:
        """Export one org's schema-registry chain, paginated: the
        ``SCHEMA_REGISTERED`` and ``SCHEMA_IMPORTED`` Signed Statements its
        registrations wrote and the ``SCHEMA_DIGEST_MISMATCH`` entries for a
        federation import the Server refused. ``serverWide=True`` exports the
        chain of registrations that have no owning org instead. Platform keys
        name ``orgId`` (or ``serverWide``); admin keys may omit it. Other params:
        ``format`` (``json`` or ``ndjson``), ``cursor``, ``limit``.

        ``exportMetadata.exportDate`` (Server 4.0.0) is when the Server read
        the page (RFC 3339), as on :meth:`export_audit_vault`, and
        ``exportMetadata.historySeals`` carries every history seal with this
        chain's proof on a Server with classical key history. Verify a walk of
        the pages with :func:`agledger.verify.verify_schema_chain_export`.

        ``exportMetadata.cursor`` is the ``cursor`` this request sent,
        verbatim; None on the first page of a walk."""
        return self._http.get("/v1/audit-vault/schema-chain/export", params=params)

    def export_schema_chain_pages(
        self, *, max_pages: int | None = None, **params: Any
    ) -> Iterator[dict[str, Any]]:
        """Every page of :meth:`export_schema_chain`, from the first to the one
        whose ``nextCursor`` is None, each as the Server sent it. Hand them to
        :func:`agledger.verify.verify_schema_chain_export`, which verifies the
        chain, holds it to the org id its entries sign, and says whether the
        walk is complete. A held-back page is handled as
        :meth:`export_audit_vault_pages` handles one. Takes the params of
        :meth:`export_schema_chain` except ``cursor`` and ``format``.

        Example::

            pages = list(client.compliance.export_schema_chain_pages(orgId=org_id))
            result = verify_schema_chain_export(pages, trust_anchors=[pin])
            print(result.verdict, result.org_id)
        """
        return self._http.paginate_pages(
            "/v1/audit-vault/schema-chain/export",
            params=_walk_params("export_schema_chain_pages", params),
            max_pages=max_pages,
        )

    def list_vault_checkpoints(
        self,
        *,
        record_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List vault checkpoints for offline integrity verification.

        Filter by ``record_id`` to scope to a single record, or omit to walk
        the global chain.
        """
        params: dict[str, Any] = {}
        if record_id is not None: params["recordId"] = record_id
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        return self._http.get_page("/v1/audit-vault/checkpoints", params=params)

    def list_history_seals(self) -> VaultHistorySealList:
        """List every history seal the Server holds (``GET
        /v1/audit-vault/history-seals``). A seal is written when a vault key
        whose algorithm is not ML-DSA (Ed25519, ES256 or ES384) is retired by a
        process signing with ML-DSA: one ML-DSA signature over an RFC 9162
        Merkle root of every chain's tip, so the entries the retired key or an
        earlier classical key signed stay bound to a post-quantum signature.
        One seal per retired key, so the list is complete and has no cursor.
        An audit export carries the same seals in
        ``export_metadata.history_seals``."""
        return VaultHistorySealList.model_validate(self._http.get("/v1/audit-vault/history-seals"))

    def get_history_seal_proof(self, seal_id: str, *, chain_key: str) -> VaultHistorySealProof:
        """Inclusion proof that one chain's tip at the retirement is a leaf of
        the seal's signed root (``GET
        /v1/audit-vault/history-seals/{sealId}/proof``). ``chain_key`` is a
        record id, the platform-ops sentinel
        ``00000000-0000-0000-0000-000000000000``, or a schema chain's derived
        key. :class:`~agledger.VaultHistorySealProof` says how to check it offline."""
        return VaultHistorySealProof.model_validate(
            self._http.get(
                f"/v1/audit-vault/history-seals/{seg(seal_id)}/proof",
                params={"chainKey": chain_key},
            )
        )

    def stream(
        self,
        *,
        since: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        format: str = "ocsf",
    ) -> AuditStreamResult:
        """Pull audit events as NDJSON for SIEM ingestion. Requires audit:read scope.

        Route mounted at ``/v1/siem/stream``.

        ``since`` starts a walk and ``cursor`` continues one, and they are
        mutually exclusive: pass one or the other, never both. ``cursor`` is the
        previous page's :attr:`AuditStreamResult.cursor`, sent back verbatim.

        Do not poll by advancing ``since`` to the newest event time ingested.
        Rows written in one transaction all carry the same ``created_at``, so a
        time-only boundary cannot address a position inside that group and every
        row sharing the newest instant is skipped. The cursor carries the row id
        alongside the instant and steps through them.
        """
        if since is not None and cursor is not None:
            raise ValueError(
                "stream() takes 'since' or 'cursor', not both: 'since' starts a walk and "
                "'cursor' continues one. Pass the previous page's cursor verbatim to "
                "resume, and drop 'since'."
            )
        if since is None and cursor is None:
            raise ValueError(
                "stream() requires 'since' or 'cursor': 'since' starts a walk and 'cursor' "
                "continues one. Pass 'since' to start a new walk, or the previous page's "
                "cursor verbatim to resume one."
            )
        params: dict[str, Any] = {"format": format}
        if since is not None:
            params["since"] = since
        if cursor is not None:
            params["cursor"] = cursor
        if limit is not None:
            params["limit"] = limit
        result = self._http.get_ndjson("/v1/siem/stream", params=params)
        return AuditStreamResult.model_validate({
            "events": result["data"],
            "cursor": result.get("cursor"),
            "hasMore": len(result["data"]) > 0,
            "holdbackSeconds": result.get("holdbackSeconds"),
        })

    def stream_all(
        self,
        *,
        since: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        format: str = "ocsf",
        max_pages: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Auto-paginating iterator for SIEM streaming.

        Every page after the first resumes from the previous page's cursor,
        verbatim. Nothing is ever derived from it: splitting a cursor to
        reconstruct a ``since`` drops every row that shares the newest
        ``created_at``, which is every other row written in the same
        transaction.

        Unbounded, hitting the runaway guard raises
        :class:`PaginationLimitError`: a SIEM feed that stops early and says
        nothing reads as a quiet window with no events in it. Pass ``max_pages``
        to take a bounded slice on purpose. A page that carries events but no
        cursor raises for the same reason: the walk cannot advance, and that is
        a truncation the caller did not ask for.
        """
        ceiling = DEFAULT_MAX_PAGES if max_pages is None else max_pages
        next_since = since
        next_cursor = cursor
        pages_read = 0
        yielded = 0
        for _ in range(ceiling):
            result = self.stream(
                since=next_since, cursor=next_cursor, limit=limit, format=format
            )
            pages_read += 1
            yield from result.events
            yielded += len(result.events)
            if not result.events:
                return
            if not result.cursor:
                raise PaginationLimitError(
                    "/v1/siem/stream", pages_read, yielded, ceiling,
                    message=_NO_CURSOR_MESSAGE.format(yielded=yielded),
                )
            next_since = None
            next_cursor = result.cursor
        if max_pages is None:
            raise PaginationLimitError("/v1/siem/stream", pages_read, yielded, ceiling)


class AsyncComplianceResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def export(self, **params: Any) -> ComplianceExport:
        return ComplianceExport.model_validate(await self._http.post("/v1/compliance/export", json=params))

    async def get_export_status(self, export_id: str) -> ComplianceExport:
        return ComplianceExport.model_validate(await self._http.get(f"/v1/compliance/export/{seg(export_id)}"))

    async def download_export(self, export_id: str) -> dict[str, Any]:
        return await self._http.get(f"/v1/compliance/export/{seg(export_id)}/download")

    async def download_export_text(self, export_id: str) -> str:
        """The export as text: see the sync docstring."""
        raw = await self._http.get_bytes(f"/v1/compliance/export/{seg(export_id)}/download", accept=_TEXT_ACCEPT)
        return raw.decode("utf-8")

    async def wait_for_export(
        self,
        export_id: str,
        *,
        poll_interval_s: float = 2.0,
        timeout_s: float = 120.0,
    ) -> ComplianceExport:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            result = await self.get_export_status(export_id)
            if result.status == "ready":
                return result
            await asyncio.sleep(poll_interval_s)
        raise TimeoutError(f"Export {export_id} did not complete within {timeout_s}s")

    async def create_assessment(
        self,
        record_id: str,
        *,
        risk_level: EuAiActRiskTier | str,
        domain: EuAiActDomain | str,
        human_oversight: dict[str, Any] | None = None,
        testing_results: dict[str, Any] | None = None,
        on_behalf_of: str | None = None,
    ) -> AiImpactAssessment:
        body: dict[str, Any] = {"riskLevel": risk_level, "domain": domain}
        if human_oversight is not None:
            body["humanOversight"] = human_oversight
        if testing_results is not None:
            body["testingResults"] = testing_results
        return AiImpactAssessment.model_validate(
            await self._http.post(f"/v1/records/{seg(record_id)}/ai-impact-assessment", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    async def get_assessment(self, record_id: str) -> AiImpactAssessment:
        return AiImpactAssessment.model_validate(
            await self._http.get(f"/v1/records/{seg(record_id)}/ai-impact-assessment")
        )

    async def create_record(
        self,
        record_id: str,
        *,
        record_type: ComplianceRecordType,
        attestation: dict[str, Any],
        attested_by: str,
        attested_at: str | None = None,
        on_behalf_of: str | None = None,
    ) -> ComplianceRecord:
        body: dict[str, Any] = {
            "recordType": record_type,
            "attestation": attestation,
            "attestedBy": attested_by,
        }
        if attested_at is not None:
            body["attestedAt"] = attested_at
        return ComplianceRecord.model_validate(
            await self._http.post(f"/v1/records/{seg(record_id)}/compliance-records", json=body, headers=on_behalf_of_headers(on_behalf_of))
        )

    async def list_records(self, record_id: str, **params: Any) -> Page[dict[str, Any]]:
        return Page[dict[str, Any]].model_validate(
            await self._http.get_page(f"/v1/records/{seg(record_id)}/compliance-records", params=params)
        )

    async def get_record(self, record_id: str, compliance_record_id: str) -> ComplianceRecord:
        return ComplianceRecord.model_validate(
            await self._http.get(f"/v1/records/{seg(record_id)}/compliance-records/{seg(compliance_record_id)}")
        )

    async def export_audit_vault(self, **params: Any) -> dict[str, Any]:
        """See the sync ``export_audit_vault`` docstring."""
        return await self._http.get("/v1/audit-vault/export", params=params)

    def export_audit_vault_all(
        self, *, max_pages: int | None = None, **params: Any
    ) -> AsyncIterator[dict[str, Any]]:
        """See the sync ``export_audit_vault_all`` docstring."""
        return self._http.paginate("/v1/audit-vault/export", params=params, max_pages=max_pages)

    def export_audit_vault_pages(
        self, *, max_pages: int | None = None, **params: Any
    ) -> AsyncIterator[dict[str, Any]]:
        """See the sync ``export_audit_vault_pages`` docstring."""
        return self._http.paginate_pages(
            "/v1/audit-vault/export",
            params=_walk_params("export_audit_vault_pages", params),
            max_pages=max_pages,
        )

    async def export_schema_chain(self, **params: Any) -> dict[str, Any]:
        """See the sync ``export_schema_chain`` docstring."""
        return await self._http.get("/v1/audit-vault/schema-chain/export", params=params)

    def export_schema_chain_pages(
        self, *, max_pages: int | None = None, **params: Any
    ) -> AsyncIterator[dict[str, Any]]:
        """See the sync ``export_schema_chain_pages`` docstring."""
        return self._http.paginate_pages(
            "/v1/audit-vault/schema-chain/export",
            params=_walk_params("export_schema_chain_pages", params),
            max_pages=max_pages,
        )

    async def list_vault_checkpoints(
        self,
        *,
        record_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List vault checkpoints for offline integrity verification."""
        params: dict[str, Any] = {}
        if record_id is not None: params["recordId"] = record_id
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        return await self._http.get_page("/v1/audit-vault/checkpoints", params=params)

    async def list_history_seals(self) -> VaultHistorySealList:
        """See the sync ``list_history_seals`` docstring."""
        return VaultHistorySealList.model_validate(await self._http.get("/v1/audit-vault/history-seals"))

    async def get_history_seal_proof(self, seal_id: str, *, chain_key: str) -> VaultHistorySealProof:
        """See the sync ``get_history_seal_proof`` docstring."""
        return VaultHistorySealProof.model_validate(
            await self._http.get(
                f"/v1/audit-vault/history-seals/{seg(seal_id)}/proof",
                params={"chainKey": chain_key},
            )
        )

    async def stream(
        self,
        *,
        since: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        format: str = "ocsf",
    ) -> AuditStreamResult:
        """See the sync counterpart: ``since`` and ``cursor`` are mutually exclusive,
        and one of them is required."""
        if since is not None and cursor is not None:
            raise ValueError(
                "stream() takes 'since' or 'cursor', not both: 'since' starts a walk and "
                "'cursor' continues one. Pass the previous page's cursor verbatim to "
                "resume, and drop 'since'."
            )
        if since is None and cursor is None:
            raise ValueError(
                "stream() requires 'since' or 'cursor': 'since' starts a walk and 'cursor' "
                "continues one. Pass 'since' to start a new walk, or the previous page's "
                "cursor verbatim to resume one."
            )
        params: dict[str, Any] = {"format": format}
        if since is not None:
            params["since"] = since
        if cursor is not None:
            params["cursor"] = cursor
        if limit is not None:
            params["limit"] = limit
        result = await self._http.get_ndjson("/v1/siem/stream", params=params)
        return AuditStreamResult.model_validate({
            "events": result["data"],
            "cursor": result.get("cursor"),
            "hasMore": len(result["data"]) > 0,
            "holdbackSeconds": result.get("holdbackSeconds"),
        })

    async def stream_all(
        self,
        *,
        since: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
        format: str = "ocsf",
        max_pages: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """See the sync counterpart for why the cursor is sent back verbatim and
        why the runaway guard raises."""
        ceiling = DEFAULT_MAX_PAGES if max_pages is None else max_pages
        next_since = since
        next_cursor = cursor
        pages_read = 0
        yielded = 0
        for _ in range(ceiling):
            result = await self.stream(
                since=next_since, cursor=next_cursor, limit=limit, format=format
            )
            pages_read += 1
            for event in result.events:
                yield event
            yielded += len(result.events)
            if not result.events:
                return
            if not result.cursor:
                raise PaginationLimitError(
                    "/v1/siem/stream", pages_read, yielded, ceiling,
                    message=_NO_CURSOR_MESSAGE.format(yielded=yielded),
                )
            next_since = None
            next_cursor = result.cursor
        if max_pages is None:
            raise PaginationLimitError("/v1/siem/stream", pages_read, yielded, ceiling)
