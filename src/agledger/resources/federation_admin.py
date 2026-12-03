"""Federation admin resource: operator-side management of peer servers + DLQ."""

from __future__ import annotations

from typing import Any

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg
from agledger.types import FederationPeer, Page


def _peering_token_body(peer_hub_id: str, bound_org_id: str, label: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"peerHubId": peer_hub_id, "boundOrgId": bound_org_id}
    if label is not None:
        body["label"] = label
    return body


def _reason(reason: str | None) -> dict[str, Any]:
    return {} if reason is None else {"reason": reason}


class FederationAdminResource:
    """Federation admin operations (API key auth, admin:system scope)."""

    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def create_peering_token(
        self, *, peer_hub_id: str, bound_org_id: str, label: str | None = None
    ) -> dict[str, Any]:
        """Create a single-use peering token, to be shared out of band with the
        operator of the peer Server that will use it in the handshake.

        The token is bound at mint to the one hub id it admits and to the local
        org that peer's records project into; the handshake refuses any other
        hub id and takes the org from the token.

        ``peer_hub_id`` is the initiating Server's ``instanceId`` (its
        ``federation_admin.get_instance()``), which its operator sends you with
        its URL and signing key. A peer already registered under it is a 409.
        ``bound_org_id`` is a local org id; an unknown one is a 404. ``label``
        (up to 255 characters) names the intended peer.

        The result carries ``peeringToken`` (shown once), ``peerHubId`` in
        canonical lowercase, ``boundOrgId``, ``createdAt`` and ``expiresAt``.
        """
        return self._http.post(
            "/federation/v1/admin/peering-tokens",
            json=_peering_token_body(peer_hub_id, bound_org_id, label),
        )

    def list_peers(self, **params: Any) -> Page[FederationPeer]:
        """List all peer Servers known to this instance.

        Filters: ``status`` (``active`` or ``revoked``), ``limit``, ``offset``,
        ``cursor``."""
        return Page[FederationPeer].model_validate(
            self._http.get_page("/federation/v1/admin/peers", params=params)
        )

    def get_peer(self, peer_hub_id: str) -> FederationPeer:
        """Get details for a specific peer Server.

        Takes the ``peer_hub_id`` served on every listing row, not ``peer_id``,
        which is the receiver-local row id and resolves nowhere."""
        return FederationPeer.model_validate(
            self._http.get(f"/federation/v1/admin/peers/{seg(peer_hub_id)}")
        )

    def revoke_peer(self, peer_hub_id: str, *, reason: str) -> dict[str, Any]:
        """Revoke a peer Server (irreversible). Returns ``{"revoked": true}`` and
        the usual ``nextSteps``."""
        return self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/revoke", json={"reason": reason})

    def delete_peer(self, peer_hub_id: str) -> dict[str, Any]:
        """Permanently remove a revoked peer's record."""
        return self._http.delete(f"/federation/v1/admin/peers/{seg(peer_hub_id)}")

    def list_dlq(self, **params: Any) -> dict[str, Any]:
        """List failed outbound federation messages in the dead-letter queue.

        Each item carries ``firstFailedAt`` alongside the latest attempt, so how
        long a message has been stuck is readable without diffing two listings.
        ``attempts``, ``lastAttemptedAt`` and ``lastError`` (at most 500
        characters) are read from the leg's delivery row, and are ``None`` when
        this Server holds no delivery row for the leg the job names. Filter by
        ``peerHubId`` and ``recordId``."""
        return self._http.get_page("/federation/v1/admin/dlq", params=params)

    def recover_dlq(self, **params: Any) -> dict[str, Any]:
        """Recover stuck or failed outbound federation jobs.

        Takes ``limit`` (1 to 500, default 100) and ``dryRun``. The result is
        ``recovered``, ``inspected`` and ``dryRun``: ``inspected`` is the
        eligible jobs examined, capped by ``limit``, so re-run while it equals
        ``limit`` to drain in batches. A dry run touches nothing and returns
        ``recovered: 0``; the number a real call would try to replay is in
        ``inspected``, and ``inspected: 0`` means nothing is eligible. This is
        also the only call that moves a leg the background sweep abandoned at
        its 24-hour horizon, for any leg that first failed within 30 days.
        ``peerHubId`` and ``recordId`` narrow the replay to one peer or record;
        ``superseded`` in the result counts jobs a newer dispatch of the same
        leg replaced."""
        return self._http.post("/federation/v1/admin/dlq/recover", json=params)

    def get_instance(self) -> dict[str, Any]:
        """This instance's federation identity: ``instanceId`` (paste verbatim as
        a peer's ``peerHubId``), ``signingPublicKey``, and ``configured``, which
        is true only when a handshake can complete."""
        return self._http.get("/federation/v1/admin/instance")

    def get_dlq_entry(self, dlq_id: str) -> dict[str, Any]:
        """Read one dead-lettered outbound job by id: its leg's attempts and last
        error, whether it still waits, and once settled what settled it."""
        return self._http.get(f"/federation/v1/admin/dlq/{seg(dlq_id)}")

    def discard_dlq(self, dlq_id: str, *, reason: str | None = None) -> dict[str, Any]:
        """Rule one dead-lettered job out of delivery. The legs it names are given
        up with reason ``operator_discarded``, a signed
        ``FEDERATION_DELIVERY_FAILED`` entry with ``abandoned: true`` goes on the
        record's chain, and the entry leaves the DLQ. ``reason`` is optional (max
        500 characters)."""
        return self._http.post(f"/federation/v1/admin/dlq/{seg(dlq_id)}/discard", json=_reason(reason))

    def list_legs(self, **params: Any) -> dict[str, Any]:
        """List outbound legs that did not reach their peer (one record, one peer,
        one kind), oldest first: legs out of retries, legs the peer refused for
        good, legs dropped with a revoked peer, expired signals and given-up dead
        letters. Filter by ``peerHubId``, ``recordId``, ``kind`` and ``reason``.
        ``total`` is the unfiltered count."""
        return self._http.get_page("/federation/v1/admin/legs", params=params)

    def list_peer_records(self, peer_hub_id: str, **params: Any) -> dict[str, Any]:
        """List what this Server shared with one peer: every leg it wrote for it,
        with its delivery status, oldest first. Filter by ``status``, ``kind``
        and ``recordId``. A record with no leg here was never sent to the peer."""
        return self._http.get_page(
            f"/federation/v1/admin/peers/{seg(peer_hub_id)}/records", params=params
        )

    def pause_peer(self, peer_hub_id: str, *, reason: str | None = None) -> FederationPeer:
        """Hold outbound delivery to an active peer, for maintenance on either
        side. Held legs spend no retries and do not dead-letter. ``reason`` is
        optional (max 500 characters). End it with :meth:`resume_peer`."""
        return FederationPeer.model_validate(
            self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/pause", json=_reason(reason))
        )

    def resume_peer(self, peer_hub_id: str) -> FederationPeer:
        """End a pause. Held legs are delivered within about 300 seconds, each
        record's in its original order. Only a paused peer can be resumed."""
        return FederationPeer.model_validate(
            self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/resume", json={})
        )

    def resend_to_peer(self, peer_hub_id: str, **params: Any) -> dict[str, Any]:
        """Re-send to one active or paused peer what each record it is owed holds
        now and the peer does not: the current status, the latest Settlement
        Signal and the latest dispute. ``dryRun=True`` lists what would be sent.
        Other params: ``recordId``, ``limit``, ``since``; page with ``cursor``."""
        return self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/resend", json=params)


class AsyncFederationAdminResource:
    """Async federation admin operations."""

    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def create_peering_token(
        self, *, peer_hub_id: str, bound_org_id: str, label: str | None = None
    ) -> dict[str, Any]:
        """Create a single-use peering token bound to ``peer_hub_id`` and
        ``bound_org_id``. See :meth:`FederationAdminResource.create_peering_token`."""
        return await self._http.post(
            "/federation/v1/admin/peering-tokens",
            json=_peering_token_body(peer_hub_id, bound_org_id, label),
        )

    async def list_peers(self, **params: Any) -> Page[FederationPeer]:
        return Page[FederationPeer].model_validate(
            await self._http.get_page("/federation/v1/admin/peers", params=params)
        )

    async def get_peer(self, peer_hub_id: str) -> FederationPeer:
        return FederationPeer.model_validate(
            await self._http.get(f"/federation/v1/admin/peers/{seg(peer_hub_id)}")
        )

    async def revoke_peer(self, peer_hub_id: str, *, reason: str) -> dict[str, Any]:
        return await self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/revoke", json={"reason": reason})

    async def delete_peer(self, peer_hub_id: str) -> dict[str, Any]:
        return await self._http.delete(f"/federation/v1/admin/peers/{seg(peer_hub_id)}")

    async def list_dlq(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/federation/v1/admin/dlq", params=params)

    async def recover_dlq(self, **params: Any) -> dict[str, Any]:
        return await self._http.post("/federation/v1/admin/dlq/recover", json=params)

    async def get_instance(self) -> dict[str, Any]:
        return await self._http.get("/federation/v1/admin/instance")

    async def get_dlq_entry(self, dlq_id: str) -> dict[str, Any]:
        return await self._http.get(f"/federation/v1/admin/dlq/{seg(dlq_id)}")

    async def discard_dlq(self, dlq_id: str, *, reason: str | None = None) -> dict[str, Any]:
        return await self._http.post(f"/federation/v1/admin/dlq/{seg(dlq_id)}/discard", json=_reason(reason))

    async def list_legs(self, **params: Any) -> dict[str, Any]:
        return await self._http.get_page("/federation/v1/admin/legs", params=params)

    async def list_peer_records(self, peer_hub_id: str, **params: Any) -> dict[str, Any]:
        return await self._http.get_page(
            f"/federation/v1/admin/peers/{seg(peer_hub_id)}/records", params=params
        )

    async def pause_peer(self, peer_hub_id: str, *, reason: str | None = None) -> FederationPeer:
        return FederationPeer.model_validate(
            await self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/pause", json=_reason(reason))
        )

    async def resume_peer(self, peer_hub_id: str) -> FederationPeer:
        return FederationPeer.model_validate(
            await self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/resume", json={})
        )

    async def resend_to_peer(self, peer_hub_id: str, **params: Any) -> dict[str, Any]:
        return await self._http.post(f"/federation/v1/admin/peers/{seg(peer_hub_id)}/resend", json=params)
