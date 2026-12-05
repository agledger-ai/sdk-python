"""Audit resource: verifiable read-trail surface (SCITT-style org-reads checkpoints)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg
from agledger.types import (
    OrgAdminRead,
    OrgReadsCheckpoint,
    OrgReadsCheckpointPage,
    OrgReadsInclusionProof,
    Page,
    VaultCheckpoint,
)


class OrgReadsCheckpointsResource:
    """Org-admin reads surface: SCITT-style signed tree heads
    (``/v1/audit/org-reads/checkpoints``) over the read-transparency log
    (``/v1/audit/org-reads``). Each cross-party admin read is logged into a
    per-org Merkle log and periodically anchored."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> OrgReadsCheckpointPage:
        """List recent signed checkpoints for the calling org.

        Read ``checkpointing`` before reporting missing checkpoints: checkpoints
        are written periodically, so a fresh install returns an empty ``data`` however
        many qualifying reads it has logged. ``list_reads()`` tells the two
        apart by listing the leaves themselves.
        """
        params: dict[str, Any] = {}
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        return OrgReadsCheckpointPage.model_validate(
            self._http.get("/v1/audit/org-reads/checkpoints", params=params)
        )

    def list_reads(
        self,
        *,
        limit: int | None = None,
        offset: int | None = None,
        cursor: str | None = None,
    ) -> Page[OrgAdminRead]:
        """List the read-transparency log leaves the checkpoints cover, oldest
        first in ``leaf_index`` order (``GET /v1/audit/org-reads``).

        This is what separates "no checkpoint has been written yet" from "no qualifying
        read has happened": an empty checkpoint listing says nothing on its own,
        and an empty listing here means nothing was logged. Verify one leaf with
        ``proof(checkpoint_id, leaf_index)``.
        """
        params: dict[str, Any] = {}
        if limit is not None: params["limit"] = limit
        if offset is not None: params["offset"] = offset
        if cursor is not None: params["cursor"] = cursor
        return Page[OrgAdminRead].model_validate(
            self._http.get_page("/v1/audit/org-reads", params=params)
        )

    def get(self, checkpoint_id: str) -> OrgReadsCheckpoint:
        """Get a single checkpoint by ID."""
        return OrgReadsCheckpoint.model_validate(
            self._http.get(f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}")
        )

    def cosign(
        self,
        checkpoint_id: str,
        *,
        witness_key_id: str,
        witness_signature: str,
    ) -> OrgReadsCheckpoint:
        """Attach a witness cosignature to a checkpoint. The witness's signature
        format/algorithm is the customer's choice; the API stores the bytes verbatim."""
        return OrgReadsCheckpoint.model_validate(
            self._http.post(
                f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}/cosign",
                json={"witnessKeyId": witness_key_id, "witnessSignature": witness_signature},
            )
        )

    def proof(self, checkpoint_id: str, leaf: int) -> OrgReadsInclusionProof:
        """Get the inclusion proof for a leaf within this checkpoint.

        Every proof served reproduces the checkpoint's signed root. A 409 means
        the log is missing a leaf the checkpoint signed, or holds leaf hashes
        that no longer reproduce that root, or holds bytes for the requested leaf
        that no longer hash to its ``leafHash``. Each is tamper evidence, the
        409 is marked ``retryable: false``, and the client raises it at once;
        ``admin.vault.scan`` checks every leaf. A 404 names either the
        checkpoint (``Checkpoint not found``) or a ``leaf`` at or past its
        ``treeSize``, in ``detail``."""
        return OrgReadsInclusionProof.model_validate(
            self._http.get(
                f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}/proof",
                params={"leaf": leaf},
            )
        )


class AsyncOrgReadsCheckpointsResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> OrgReadsCheckpointPage:
        params: dict[str, Any] = {}
        if limit is not None: params["limit"] = limit
        if cursor is not None: params["cursor"] = cursor
        return OrgReadsCheckpointPage.model_validate(
            await self._http.get("/v1/audit/org-reads/checkpoints", params=params)
        )

    async def list_reads(
        self,
        *,
        limit: int | None = None,
        offset: int | None = None,
        cursor: str | None = None,
    ) -> Page[OrgAdminRead]:
        """See the sync counterpart: the leaves the checkpoints cover."""
        params: dict[str, Any] = {}
        if limit is not None: params["limit"] = limit
        if offset is not None: params["offset"] = offset
        if cursor is not None: params["cursor"] = cursor
        return Page[OrgAdminRead].model_validate(
            await self._http.get_page("/v1/audit/org-reads", params=params)
        )

    async def get(self, checkpoint_id: str) -> OrgReadsCheckpoint:
        return OrgReadsCheckpoint.model_validate(
            await self._http.get(f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}")
        )

    async def cosign(
        self,
        checkpoint_id: str,
        *,
        witness_key_id: str,
        witness_signature: str,
    ) -> OrgReadsCheckpoint:
        return OrgReadsCheckpoint.model_validate(
            await self._http.post(
                f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}/cosign",
                json={"witnessKeyId": witness_key_id, "witnessSignature": witness_signature},
            )
        )

    async def proof(self, checkpoint_id: str, leaf: int) -> OrgReadsInclusionProof:
        return OrgReadsInclusionProof.model_validate(
            await self._http.get(
                f"/v1/audit/org-reads/checkpoints/{seg(checkpoint_id)}/proof",
                params={"leaf": leaf},
            )
        )


def _checkpoint_params(record_id: str | None, limit: int | None) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if record_id is not None: params["recordId"] = record_id
    if limit is not None: params["limit"] = limit
    return params


class VaultCheckpointsResource:
    """Vault checkpoint surface: per-record signed Merkle anchors, written
    periodically, that survive removed or rewritten chain entries. Pair with
    ``records.get_audit_export()`` to cross-check the live chain against
    checkpoint anchors offline."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(
        self,
        *,
        record_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if record_id is not None: params["recordId"] = record_id
        if cursor is not None: params["cursor"] = cursor
        if limit is not None: params["limit"] = limit
        raw = self._http.get_page("/v1/audit-vault/checkpoints", params=params)
        raw["data"] = [VaultCheckpoint.model_validate(c) for c in raw.get("data", [])]
        return raw

    def list_pages(
        self,
        *,
        record_id: str | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Every page of :meth:`list`, from the first to the one whose
        ``nextCursor`` is None, each shaped as :meth:`list` returns it. Hand
        them to :func:`agledger.verify.verify_bulk_export` or
        :func:`agledger.verify.verify_schema_chain_export` as ``checkpoints``:
        each signed checkpoint filed under a chain the walk holds is verified
        and held to the entry at its position, and ``chains[].held_to`` says
        whether a signed checkpoint holds the chain's end. ``max_pages`` stops
        the walk early on purpose.

        Example::

            checkpoints = list(client.audit.vault_checkpoints.list_pages())
            result = verify_bulk_export(pages, trust_anchors=[pin], checkpoints=checkpoints)
        """
        for raw in self._http.paginate_pages(
            "/v1/audit-vault/checkpoints", params=_checkpoint_params(record_id, limit), max_pages=max_pages
        ):
            raw["data"] = [VaultCheckpoint.model_validate(c) for c in raw.get("data", [])]
            yield raw


class AsyncVaultCheckpointsResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(
        self,
        *,
        record_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if record_id is not None: params["recordId"] = record_id
        if cursor is not None: params["cursor"] = cursor
        if limit is not None: params["limit"] = limit
        raw = await self._http.get_page("/v1/audit-vault/checkpoints", params=params)
        raw["data"] = [VaultCheckpoint.model_validate(c) for c in raw.get("data", [])]
        return raw

    async def list_pages(
        self,
        *,
        record_id: str | None = None,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """See the sync ``list_pages`` docstring."""
        async for raw in self._http.paginate_pages(
            "/v1/audit-vault/checkpoints", params=_checkpoint_params(record_id, limit), max_pages=max_pages
        ):
            raw["data"] = [VaultCheckpoint.model_validate(c) for c in raw.get("data", [])]
            yield raw


class AuditResource:
    """Audit resource: verifiable read-trail + vault-checkpoint surface.

    - ``org_reads_checkpoints``: SCITT-style cross-party read proofs.
    - ``vault_checkpoints``: per-record signed Merkle anchors, written
      periodically, used to detect removed or rewritten chain entries offline.
    """

    def __init__(self, http: HttpClient) -> None:
        self.org_reads_checkpoints: OrgReadsCheckpointsResource = OrgReadsCheckpointsResource(http)
        self.vault_checkpoints: VaultCheckpointsResource = VaultCheckpointsResource(http)


class AsyncAuditResource:
    """Audit resource: verifiable read-trail + vault-checkpoint surface.

    - ``org_reads_checkpoints``: SCITT-style cross-party read proofs.
    - ``vault_checkpoints``: per-record signed Merkle anchors, written
      periodically, used to detect removed or rewritten chain entries offline.
    """

    def __init__(self, http: AsyncHttpClient) -> None:
        self.org_reads_checkpoints: AsyncOrgReadsCheckpointsResource = AsyncOrgReadsCheckpointsResource(http)
        self.vault_checkpoints: AsyncVaultCheckpointsResource = AsyncVaultCheckpointsResource(http)
