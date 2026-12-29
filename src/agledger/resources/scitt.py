"""SCITT Transparency Service surface (draft-ietf-scitt-scrapi-09).

Customers register Signed Statements (COSE_Sign1) and receive Receipts
(COSE_Sign1 carrying RFC 9162 Merkle inclusion proofs per
draft-ietf-cose-merkle-tree-proofs-18). Reads return Transparent Statements
(Signed Statement + Receipt(s) composed at unprotected label 394). The
Transparency Service's COSE_KeySet is available at ``/.well-known/scitt-keys``
for offline Receipt verification.

Wire types are ``application/cose`` for entries and ``application/cose-key-set``
for keys. 4xx / 5xx return ``application/concise-problem-details+cbor`` (RFC 9290),
which the client decodes with no extra installed: ``title``, ``detail`` and
``type`` on the raised :class:`~agledger.APIError` are the Server's, ``code`` is
``"unknown"`` (these bodies carry no code; branch on ``type``), and
``raw_body`` holds the bytes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg


@dataclass(frozen=True)
class ScittRegistration:
    """What :meth:`ScittEntriesResource.register` returns."""

    receipt: bytes
    """The Receipt: tagged COSE_Sign1 bytes carrying the Merkle inclusion proof."""
    entry_id: str | None
    """The id of the entry created, read from ``Location`` (the id
    :meth:`ScittEntriesResource.get` takes); None when the response carried no
    such header."""
    location: str | None
    """The ``Location`` header as the Server sent it, or None."""


def _registration(receipt: bytes, location: str | None) -> ScittRegistration:
    path = re.sub(r"[?#].*", "", location or "", flags=re.DOTALL)
    segment = next((part for part in reversed(path.split("/")) if part), None)
    return ScittRegistration(
        receipt=receipt, entry_id=None if segment is None else unquote(segment), location=location
    )


def _checkpoint_params(tree_size: int | None, limit: int | None, cursor: str | None) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if tree_size is not None:
        params["treeSize"] = tree_size
    if limit is not None:
        params["limit"] = limit
    if cursor is not None:
        params["cursor"] = cursor
    return params


class ScittEntriesResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def register(self, signed_statement: bytes) -> ScittRegistration:
        """Register a customer-prepared Signed Statement.

        :param signed_statement: Tagged COSE_Sign1 bytes.
        :returns: The Receipt as tagged COSE_Sign1 bytes, with the id of the
            entry the Server created (the last segment of its ``Location``
            header, the id :meth:`get` takes) and that header as sent. Per SCITT
            spec, posting the same bytes twice creates two distinct entries.
        """
        receipt, headers = self._http.post_bytes_response(
            "/v1/scitt/entries",
            body=signed_statement,
            content_type="application/cose",
            accept="application/cose",
        )
        return _registration(receipt, headers.get("location"))

    def get(self, entry_id: str) -> bytes:
        """Read a Transparent Statement (Signed Statement + Receipt(s)) by entry id."""
        return self._http.get_bytes(f"/v1/scitt/entries/{seg(entry_id)}", accept="application/cose")


class ScittKeysResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self) -> bytes:
        """Fetch the Transparency Service's COSE_KeySet (unauthenticated).

        Returned as CBOR bytes: an array of COSE_Key maps, each with ``kid``
        (label 2), ``kty`` (label 1) and ``alg`` (label 3) beside its public
        key: ``kty`` 7 (AKP) and ``pub`` (label -1) for an ML-DSA key, the
        Server's default, or ``kty`` 2 (EC2) with ``crv``/``x``/``y`` for
        ES384. Use the resolved key to verify Receipts offline.
        """
        return self._http.get_bytes(
            "/.well-known/scitt-keys", accept="application/cose-key-set", auth_override="none"
        )

    def get(self, kid: str) -> bytes:
        """Fetch a single COSE_Key by kid (unauthenticated)."""
        return self._http.get_bytes(
            f"/.well-known/scitt-keys/{seg(kid)}", accept="application/cose-key", auth_override="none"
        )


class ScittResource:
    """SCITT/SCRAPI transparency surface: signed-statement entries and keys."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http
        self.entries: ScittEntriesResource = ScittEntriesResource(http)
        self.keys: ScittKeysResource = ScittKeysResource(http)

    def get_configuration(self) -> dict[str, Any]:
        """Fetch the SCRAPI discovery document (``/.well-known/scitt-configuration``,
        unauthenticated): registration/resolution/checkpoint endpoints plus
        supported signature algorithms and registration policies. Returns JSON.
        ``checkpoints_endpoint`` and ``consistency_proof_endpoint`` name the
        routes :meth:`list_checkpoints` and :meth:`get_consistency_proof`
        read."""
        return self._http.get("/.well-known/scitt-configuration", auth_override="none")

    def get_checkpoint(self) -> dict[str, Any]:
        """Fetch the org's signed SCITT log checkpoint (tree head). The signature
        covers a canonical input prefixed by ``logId``. Returns JSON."""
        return self._http.get("/v1/scitt/checkpoint")

    def list_checkpoints(
        self, *, tree_size: int | None = None, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        """List the signed tree heads the org's log has published, oldest first:
        one per tree size each registration reached, plus one per size and key
        that :meth:`get_checkpoint` signed. ``tree_size`` narrows to the heads
        at one size, which is how a monitor fetches the head at a past size to
        check a consistency proof against. Keyset-paged: returns the page
        envelope (``data``, ``hasMore``, ``nextCursor``)."""
        return self._http.get_page("/v1/scitt/checkpoints", params=_checkpoint_params(tree_size, limit, cursor))

    def get_consistency_proof(self, *, first: int, second: int) -> dict[str, Any]:
        """Fetch the RFC 9162 section 2.1.4 consistency proof that the tree of
        size ``first`` is a prefix of the tree of size ``second``, for a monitor
        holding two signed heads. Needs ``0 < first <= second <=`` the current
        tree size. Verify ``consistencyPath`` against the ``rootHex`` of the
        heads you hold (:meth:`list_checkpoints`), not against the roots in the
        response."""
        return self._http.get("/v1/scitt/consistency-proof", params={"first": first, "second": second})


class AsyncScittEntriesResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def register(self, signed_statement: bytes) -> ScittRegistration:
        """See :meth:`ScittEntriesResource.register`."""
        receipt, headers = await self._http.post_bytes_response(
            "/v1/scitt/entries",
            body=signed_statement,
            content_type="application/cose",
            accept="application/cose",
        )
        return _registration(receipt, headers.get("location"))

    async def get(self, entry_id: str) -> bytes:
        return await self._http.get_bytes(f"/v1/scitt/entries/{seg(entry_id)}", accept="application/cose")


class AsyncScittKeysResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self) -> bytes:
        return await self._http.get_bytes(
            "/.well-known/scitt-keys", accept="application/cose-key-set", auth_override="none"
        )

    async def get(self, kid: str) -> bytes:
        return await self._http.get_bytes(
            f"/.well-known/scitt-keys/{seg(kid)}", accept="application/cose-key", auth_override="none"
        )


class AsyncScittResource:
    """SCITT/SCRAPI transparency surface: signed-statement entries and keys."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http
        self.entries: AsyncScittEntriesResource = AsyncScittEntriesResource(http)
        self.keys: AsyncScittKeysResource = AsyncScittKeysResource(http)

    async def get_configuration(self) -> dict[str, Any]:
        """Fetch the SCRAPI discovery document (``/.well-known/scitt-configuration``,
        unauthenticated): registration/resolution/checkpoint endpoints plus
        supported signature algorithms and registration policies. Returns JSON."""
        return await self._http.get("/.well-known/scitt-configuration", auth_override="none")

    async def get_checkpoint(self) -> dict[str, Any]:
        """Fetch the org's signed SCITT log checkpoint (tree head). The signature
        covers a canonical input prefixed by ``logId``. Returns JSON."""
        return await self._http.get("/v1/scitt/checkpoint")

    async def list_checkpoints(
        self, *, tree_size: int | None = None, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        """See the sync ``list_checkpoints`` docstring."""
        return await self._http.get_page(
            "/v1/scitt/checkpoints", params=_checkpoint_params(tree_size, limit, cursor)
        )

    async def get_consistency_proof(self, *, first: int, second: int) -> dict[str, Any]:
        """See the sync ``get_consistency_proof`` docstring."""
        return await self._http.get(
            "/v1/scitt/consistency-proof", params={"first": first, "second": second}
        )
