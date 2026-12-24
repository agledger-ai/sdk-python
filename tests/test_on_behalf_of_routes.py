"""``AGLedger-On-Behalf-Of`` rides exactly the routes the Server validates and
seals it on, and no other typed method can send it.

The Server refuses the header with a 400 on every other authenticated
mutation, so a method that offered ``on_behalf_of`` where the route does not
take it would be a documented option that always fails."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import respx

from agledger import AgledgerClient, AsyncAgledgerClient

BASE = "https://agledger.example.com"
TOKEN = "delegation-token"

# Method on the client -> the route it posts to.
EXPECTED: dict[str, tuple[str, str]] = {
    "records.create": ("POST", "/v1/records"),
    "records.bulk_create": ("POST", "/v1/records/bulk"),
    "records.update": ("PATCH", "/v1/records/r1"),
    "records.transition": ("POST", "/v1/records/r1/transition"),
    "records.cancel": ("POST", "/v1/records/r1/cancel"),
    "records.request_revision": ("POST", "/v1/records/r1/revision"),
    "records.accept": ("POST", "/v1/records/r1/accept"),
    "records.reject": ("POST", "/v1/records/r1/reject"),
    "records.decline": ("POST", "/v1/records/r1/decline"),
    "records.performer_response": ("POST", "/v1/records/r1/performer-response"),
    "records.submit_verdict": ("POST", "/v1/records/r1/verdict"),
    "records.approve": ("POST", "/v1/records/r1/approve"),
    "records.deny": ("POST", "/v1/records/r1/deny"),
    "records.revoke": ("POST", "/v1/records/r1/revoke"),
    "records.redeem": ("POST", "/v1/records/r1/redeem"),
    "references.add_record_references": ("POST", "/v1/records/r1/references"),
    "completions.submit": ("POST", "/v1/records/r1/completions"),
    "disputes.create": ("POST", "/v1/records/r1/dispute"),
    "disputes.submit_evidence": ("POST", "/v1/records/r1/dispute/evidence"),
    "disputes.withdraw": ("POST", "/v1/records/r1/dispute/withdraw"),
    "disputes.resolve": ("POST", "/v1/disputes/d1/resolve"),
    "compliance.create_record": ("POST", "/v1/records/r1/compliance-records"),
    "compliance.create_assessment": ("POST", "/v1/records/r1/ai-impact-assessment"),
    "a2a.dispatch": ("POST", "/a2a"),
    "a2a.call": ("POST", "/a2a"),
    "a2a.cancel_task": ("POST", "/a2a"),
}

CALLS: dict[str, Callable[[Any], Any]] = {
    "records.create": lambda c: c.records.create(type="t", criteria={}, on_behalf_of=TOKEN),
    "records.bulk_create": lambda c: c.records.bulk_create([{"type": "t", "criteria": {}}], on_behalf_of=TOKEN),
    "records.update": lambda c: c.records.update("r1", on_behalf_of=TOKEN, platform_ref="x"),
    "records.transition": lambda c: c.records.transition("r1", "cancel", on_behalf_of=TOKEN),
    "records.cancel": lambda c: c.records.cancel("r1", on_behalf_of=TOKEN),
    "records.request_revision": lambda c: c.records.request_revision("r1", on_behalf_of=TOKEN),
    "records.accept": lambda c: c.records.accept("r1", on_behalf_of=TOKEN),
    "records.reject": lambda c: c.records.reject("r1", on_behalf_of=TOKEN),
    "records.decline": lambda c: c.records.decline("r1", "cannot", on_behalf_of=TOKEN),
    "records.performer_response": lambda c: c.records.performer_response(
        "r1", "ACKNOWLEDGED", on_behalf_of=TOKEN
    ),
    "records.submit_verdict": lambda c: c.records.submit_verdict(
        "r1", completion_id="c1", verdict="accept", on_behalf_of=TOKEN
    ),
    "records.approve": lambda c: c.records.approve("r1", on_behalf_of=TOKEN),
    "records.deny": lambda c: c.records.deny("r1", on_behalf_of=TOKEN),
    "records.revoke": lambda c: c.records.revoke("r1", on_behalf_of=TOKEN),
    "records.redeem": lambda c: c.records.redeem(
        "r1", action_digest="ab" * 32, request_id="u1", on_behalf_of=TOKEN
    ),
    "references.add_record_references": lambda c: c.references.add_record_references(
        "r1", [{"system": "s", "type": "t", "id": "i"}], on_behalf_of=TOKEN
    ),
    "completions.submit": lambda c: c.completions.submit("r1", evidence={}, on_behalf_of=TOKEN),
    "disputes.create": lambda c: c.disputes.create("r1", grounds="other", on_behalf_of=TOKEN),
    "disputes.submit_evidence": lambda c: c.disputes.submit_evidence(
        "r1", evidence_type="document", payload={}, on_behalf_of=TOKEN
    ),
    "disputes.withdraw": lambda c: c.disputes.withdraw("r1", on_behalf_of=TOKEN),
    "disputes.resolve": lambda c: c.disputes.resolve("d1", outcome="UPHELD", on_behalf_of=TOKEN),
    "compliance.create_record": lambda c: c.compliance.create_record(
        "r1", record_type="human_oversight", attestation={}, attested_by="a", on_behalf_of=TOKEN
    ),
    "compliance.create_assessment": lambda c: c.compliance.create_assessment(
        "r1", risk_level="high", domain="education", on_behalf_of=TOKEN
    ),
    "a2a.dispatch": lambda c: c.a2a.dispatch({"jsonrpc": "2.0", "id": 1, "method": "m"}, on_behalf_of=TOKEN),
    "a2a.call": lambda c: c.a2a.call("m", {}, on_behalf_of=TOKEN),
    "a2a.cancel_task": lambda c: c.a2a.cancel_task(task_id="task-1", on_behalf_of=TOKEN),
}


def _methods_taking_on_behalf_of(client: object) -> list[str]:
    found: list[str] = []
    seen: set[int] = set()

    def walk(obj: object, prefix: str) -> None:
        for name in dir(obj):
            if name.startswith("_"):
                continue
            value = getattr(obj, name)
            qualified = f"{prefix}.{name}" if prefix else name
            if inspect.ismethod(value):
                if "on_behalf_of" in inspect.signature(value).parameters:
                    found.append(qualified)
            elif hasattr(value, "_http") and id(value) not in seen:
                seen.add(id(value))
                walk(value, qualified)

    walk(client, "")
    return sorted(found)


def test_the_sync_methods_that_take_on_behalf_of_are_exactly_the_listed_routes() -> None:
    client = AgledgerClient(api_key="k", base_url=BASE)
    assert _methods_taking_on_behalf_of(client) == sorted(EXPECTED)


def test_the_async_methods_that_take_on_behalf_of_are_exactly_the_listed_routes() -> None:
    client = AsyncAgledgerClient(api_key="k", base_url=BASE)
    assert _methods_taking_on_behalf_of(client) == sorted(EXPECTED)


def test_the_call_table_covers_every_listed_method() -> None:
    assert sorted(CALLS) == sorted(EXPECTED)


@respx.mock
@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_listed_method_sends_the_header_to_its_route(name: str) -> None:
    method, path = EXPECTED[name]
    route = respx.route(method=method, url=f"{BASE}{path}").mock(return_value=httpx.Response(200, json={}))
    client = AgledgerClient(api_key="k", base_url=BASE)
    try:
        CALLS[name](client)
    except Exception:
        pass
    assert route.called
    assert route.calls.last.request.headers["AGLedger-On-Behalf-Of"] == TOKEN


@respx.mock
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(EXPECTED))
async def test_each_async_listed_method_sends_the_header_to_its_route(name: str) -> None:
    method, path = EXPECTED[name]
    route = respx.route(method=method, url=f"{BASE}{path}").mock(return_value=httpx.Response(200, json={}))
    client = AsyncAgledgerClient(api_key="k", base_url=BASE)
    try:
        await CALLS[name](client)
    except Exception:
        pass
    assert route.called
    assert route.calls.last.request.headers["AGLedger-On-Behalf-Of"] == TOKEN


@respx.mock
def test_a_listed_method_without_the_option_sends_no_header() -> None:
    route = respx.post(f"{BASE}/v1/records/r1/decline").mock(return_value=httpx.Response(200, json={}))
    try:
        AgledgerClient(api_key="k", base_url=BASE).records.decline("r1", "cannot")
    except Exception:
        pass
    assert "AGLedger-On-Behalf-Of" not in route.calls.last.request.headers
