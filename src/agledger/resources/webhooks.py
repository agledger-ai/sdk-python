"""Webhooks resource."""

from __future__ import annotations

from typing import Any

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg
from agledger.types import Page, Webhook, WebhookSigningAlg, WebhookTestResult


class WebhooksResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def create(
        self,
        *,
        url: str,
        event_types: list[str],
        format: str | None = None,
        signing_alg: WebhookSigningAlg | None = None,
        record_types: list[str] | None = None,
    ) -> Webhook:
        """Register a new webhook subscription.

        Set ``signing_alg`` to the active vault key's RFC 9421 name for
        non-repudiable deliveries signed with that key (verify them with
        ``verify_rfc9421`` from ``agledger.webhooks``): ``ml-dsa-87`` on a
        new install's key, ``ecdsa-p384-sha384`` on a FIPS-mode Server's.
        Any other asymmetric name is refused with a 422, so read
        ``capabilities.signingAlgorithms`` on ``GET /v1/conformance`` first.
        Settlement-event subscriptions default to the active key's name when
        the Server has a vault signing key.

        ``record_types`` filters record-scoped events by record type:
        ``["*"]`` means all types; any other list is fail-closed (only
        the listed types are delivered). Omit for no filter.
        """
        body: dict[str, Any] = {"url": url, "eventTypes": event_types}
        if format is not None:
            body["format"] = format
        if signing_alg is not None:
            body["signingAlg"] = signing_alg
        if record_types is not None:
            body["recordTypes"] = record_types
        data = self._http.post("/v1/webhooks", json=body)
        return Webhook.model_validate(data)

    def get(self, webhook_id: str) -> Webhook:
        """Get a single webhook by ID."""
        data = self._http.get(f"/v1/webhooks/{seg(webhook_id)}")
        return Webhook.model_validate(data)

    def update(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        event_types: list[str] | None = None,
        is_paused: bool | None = None,
        record_types: list[str] | None = None,
    ) -> Webhook:
        """Update a webhook subscription. The API accepts only url, eventTypes,
        isPaused and recordTypes here (signing scheme and payload format are
        fixed at create time)."""
        body: dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if event_types is not None:
            body["eventTypes"] = event_types
        if is_paused is not None:
            body["isPaused"] = is_paused
        if record_types is not None:
            body["recordTypes"] = record_types
        data = self._http.patch(f"/v1/webhooks/{seg(webhook_id)}", json=body)
        return Webhook.model_validate(data)

    def list(self, *, url: str | None = None, **params: Any) -> Page[dict[str, Any]]:
        """List webhooks, optionally filtered by exact URL match.

        Example::

            all_hooks = client.webhooks.list()
            filtered = client.webhooks.list(url="https://example.com/webhook")
        """
        if url is not None:
            params["url"] = url
        return Page[dict[str, Any]].model_validate(self._http.get_page("/v1/webhooks", params=params))

    def delete(self, webhook_id: str) -> dict[str, Any]:
        """Deactivate a webhook subscription. Returns ``{webhookId, isActive:
        False, deadLetters, nextSteps}``: its dead-lettered deliveries stay in
        the DLQ, where a retry is now refused, and each keeps system health
        degraded until discarded with :meth:`discard_dlq`. Repeating the delete
        answers the current count."""
        return self._http.delete(f"/v1/webhooks/{seg(webhook_id)}")

    def rotate(self, webhook_id: str) -> Webhook:
        """Rotate webhook signing secret."""
        data = self._http.post(f"/v1/webhooks/{seg(webhook_id)}/rotate")
        return Webhook.model_validate(data)

    def ping(self, webhook_id: str) -> WebhookTestResult:
        """Send a test ping to the webhook URL."""
        return WebhookTestResult.model_validate(self._http.post(f"/v1/webhooks/{seg(webhook_id)}/ping"))

    def pause(self, webhook_id: str) -> Webhook:
        """Pause a webhook (stop delivering events)."""
        data = self._http.post(f"/v1/webhooks/{seg(webhook_id)}/pause")
        return Webhook.model_validate(data)

    def resume(self, webhook_id: str) -> Webhook:
        """Resume a paused webhook."""
        data = self._http.post(f"/v1/webhooks/{seg(webhook_id)}/resume")
        return Webhook.model_validate(data)

    def list_deliveries(self, webhook_id: str, **params: Any) -> Page[dict[str, Any]]:
        """List delivery attempts for a webhook.

        Each item carries ``signatureInput`` and ``idempotencyKey`` (both
        ``None`` when the delivery had none): the RFC 9421 ``Signature-Input``
        the delivery was signed with, and the key a receiver can dedupe on."""
        return Page[dict[str, Any]].model_validate(self._http.get_page(f"/v1/webhooks/{seg(webhook_id)}/deliveries", params=params))

    def list_dlq(self, webhook_id: str, **params: Any) -> Page[dict[str, Any]]:
        """List dead-letter queue entries for a webhook."""
        return Page[dict[str, Any]].model_validate(self._http.get_page(f"/v1/webhooks/{seg(webhook_id)}/dlq", params=params))

    def retry_all_dlq(self, webhook_id: str) -> dict[str, Any]:
        """Retry all DLQ entries for a webhook."""
        return self._http.post(f"/v1/webhooks/{seg(webhook_id)}/dlq/retry-all")

    def retry_dlq(self, webhook_id: str, dlq_id: str) -> dict[str, Any]:
        """Retry a single DLQ entry for a webhook."""
        return self._http.post(f"/v1/webhooks/{seg(webhook_id)}/dlq/{seg(dlq_id)}/retry")

    def discard_dlq(self, webhook_id: str, dlq_id: str) -> dict[str, Any]:
        """Discard a DLQ entry without delivering it. On an inactive
        subscription this is the only way to clear one. The event itself is
        kept: ``events.list()`` and the record still carry it. Returns
        ``{discarded, dlqId, webhookId, nextSteps}``."""
        return self._http.delete(f"/v1/webhooks/{seg(webhook_id)}/dlq/{seg(dlq_id)}")


class AsyncWebhooksResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def create(
        self,
        *,
        url: str,
        event_types: list[str],
        format: str | None = None,
        signing_alg: WebhookSigningAlg | None = None,
        record_types: list[str] | None = None,
    ) -> Webhook:
        """Register a new webhook subscription.

        Set ``signing_alg`` to the active vault key's RFC 9421 name for
        non-repudiable deliveries signed with that key (verify them with
        ``verify_rfc9421`` from ``agledger.webhooks``): ``ml-dsa-87`` on a
        new install's key, ``ecdsa-p384-sha384`` on a FIPS-mode Server's.
        Any other asymmetric name is refused with a 422, so read
        ``capabilities.signingAlgorithms`` on ``GET /v1/conformance`` first.
        Settlement-event subscriptions default to the active key's name when
        the Server has a vault signing key.

        ``record_types`` filters record-scoped events by record type:
        ``["*"]`` means all types; any other list is fail-closed (only
        the listed types are delivered). Omit for no filter.
        """
        body: dict[str, Any] = {"url": url, "eventTypes": event_types}
        if format is not None:
            body["format"] = format
        if signing_alg is not None:
            body["signingAlg"] = signing_alg
        if record_types is not None:
            body["recordTypes"] = record_types
        data = await self._http.post("/v1/webhooks", json=body)
        return Webhook.model_validate(data)

    async def get(self, webhook_id: str) -> Webhook:
        """Get a single webhook by ID."""
        data = await self._http.get(f"/v1/webhooks/{seg(webhook_id)}")
        return Webhook.model_validate(data)

    async def update(
        self,
        webhook_id: str,
        *,
        url: str | None = None,
        event_types: list[str] | None = None,
        is_paused: bool | None = None,
        record_types: list[str] | None = None,
    ) -> Webhook:
        """Update a webhook subscription. The API accepts only url, eventTypes,
        isPaused and recordTypes here (signing scheme and payload format are
        fixed at create time)."""
        body: dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if event_types is not None:
            body["eventTypes"] = event_types
        if is_paused is not None:
            body["isPaused"] = is_paused
        if record_types is not None:
            body["recordTypes"] = record_types
        data = await self._http.patch(f"/v1/webhooks/{seg(webhook_id)}", json=body)
        return Webhook.model_validate(data)

    async def list(self, *, url: str | None = None, **params: Any) -> Page[dict[str, Any]]:
        """List webhooks, optionally filtered by exact URL match."""
        if url is not None:
            params["url"] = url
        return Page[dict[str, Any]].model_validate(await self._http.get_page("/v1/webhooks", params=params))

    async def delete(self, webhook_id: str) -> dict[str, Any]:
        """Deactivate a webhook subscription. See the sync counterpart."""
        return await self._http.delete(f"/v1/webhooks/{seg(webhook_id)}")

    async def rotate(self, webhook_id: str) -> Webhook:
        """Rotate webhook signing secret."""
        data = await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/rotate")
        return Webhook.model_validate(data)

    async def ping(self, webhook_id: str) -> WebhookTestResult:
        """Send a test ping to the webhook URL."""
        return WebhookTestResult.model_validate(await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/ping"))

    async def pause(self, webhook_id: str) -> Webhook:
        """Pause a webhook (stop delivering events)."""
        data = await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/pause")
        return Webhook.model_validate(data)

    async def resume(self, webhook_id: str) -> Webhook:
        """Resume a paused webhook."""
        data = await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/resume")
        return Webhook.model_validate(data)

    async def list_deliveries(self, webhook_id: str, **params: Any) -> Page[dict[str, Any]]:
        """List delivery attempts for a webhook."""
        return Page[dict[str, Any]].model_validate(await self._http.get_page(f"/v1/webhooks/{seg(webhook_id)}/deliveries", params=params))

    async def list_dlq(self, webhook_id: str, **params: Any) -> Page[dict[str, Any]]:
        """List dead-letter queue entries for a webhook."""
        return Page[dict[str, Any]].model_validate(await self._http.get_page(f"/v1/webhooks/{seg(webhook_id)}/dlq", params=params))

    async def retry_all_dlq(self, webhook_id: str) -> dict[str, Any]:
        """Retry all DLQ entries for a webhook."""
        return await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/dlq/retry-all")

    async def retry_dlq(self, webhook_id: str, dlq_id: str) -> dict[str, Any]:
        """Retry a single DLQ entry for a webhook."""
        return await self._http.post(f"/v1/webhooks/{seg(webhook_id)}/dlq/{seg(dlq_id)}/retry")

    async def discard_dlq(self, webhook_id: str, dlq_id: str) -> dict[str, Any]:
        """Discard a DLQ entry without delivering it. See the sync counterpart."""
        return await self._http.delete(f"/v1/webhooks/{seg(webhook_id)}/dlq/{seg(dlq_id)}")
