"""Server 4.0.0 response fields on the bulk export, compliance export, health
and vault scan routes, the 300 second held-back wait, and the org-reads proof
route's terminal 409."""

from __future__ import annotations

from typing import NotRequired, get_origin, get_type_hints

import httpx
import pytest
import respx

from agledger import (
    AgledgerClient,
    ComplianceExport,
    ConflictError,
    HeldBySession,
    NotFoundError,
    StreamHeldBackError,
    VisibilityCeiling,
)
from agledger.types import VaultScanGlobalChains, VaultScanResult

BASE = "https://agledger.example.com"
EXPORT_URL = f"{BASE}/v1/audit-vault/export"
PROOF_URL = f"{BASE}/v1/audit/org-reads/checkpoints/cp-1/proof"
HELD_BY = {"pid": 4242, "applicationName": "pg_dump", "state": "active", "backendType": "client backend"}


def _held(wait: object) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "data": [], "hasMore": True, "nextCursor": "c1", "heldBack": True,
            "holdbackSeconds": 40, "heldBy": HELD_BY, "retryAfterSeconds": wait,
        },
    )


def _client() -> AgledgerClient:
    return AgledgerClient(api_key="k", base_url=BASE, max_retries=3)


def test_compliance_export_parses_holdback_and_held_by() -> None:
    export = ComplianceExport.model_validate(
        {"exportId": "e1", "status": "ready", "holdbackSeconds": 12, "heldBy": HELD_BY}
    )
    assert export.holdback_seconds == 12
    assert export.held_by == HELD_BY
    quiet = ComplianceExport.model_validate(
        {"exportId": "e1", "status": "ready", "holdbackSeconds": 0, "heldBy": None}
    )
    assert quiet.holdback_seconds == 0
    assert quiet.held_by is None
    assert ComplianceExport.model_validate({"status": "ready"}).holdback_seconds is None


def test_held_by_and_visibility_ceiling_types_match_the_spec() -> None:
    assert set(get_type_hints(HeldBySession)) == {"pid", "applicationName", "state", "backendType"}
    assert set(get_type_hints(VisibilityCeiling)) == {"holdbackSeconds", "heldBy"}
    ceiling: VisibilityCeiling = {"holdbackSeconds": 40, "heldBy": HELD_BY}
    assert ceiling["heldBy"] == HELD_BY


def test_scan_truncation_flags_are_optional_booleans() -> None:
    result = get_type_hints(VaultScanResult, include_extras=True)["uncheckedRecordsTruncated"]
    chains = get_type_hints(VaultScanGlobalChains, include_extras=True)["uncheckedChainsTruncated"]
    assert get_origin(result) is NotRequired
    assert get_origin(chains) is NotRequired


@respx.mock
def test_a_300_second_retry_after_is_waited_out(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    respx.get(EXPORT_URL).side_effect = [_held(300), httpx.Response(200, json={"data": [], "hasMore": False})]
    list(_client().compliance.export_audit_vault_all())
    assert waits == [300.0]


@respx.mock
def test_a_301_second_retry_after_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    respx.get(EXPORT_URL).side_effect = [_held(301)]
    with pytest.raises(StreamHeldBackError) as raised:
        list(_client().compliance.export_audit_vault_all())
    assert raised.value.retry_after_seconds == 301
    assert waits == []


@respx.mock
def test_a_zero_retry_after_waits_at_least_a_second(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr("agledger._http.time.sleep", waits.append)
    respx.get(EXPORT_URL).side_effect = [_held(0), httpx.Response(200, json={"data": [], "hasMore": False})]
    list(_client().compliance.export_audit_vault_all())
    assert waits == [1.0]


@respx.mock
def test_the_proof_route_409_is_raised_without_a_retry() -> None:
    route = respx.get(PROOF_URL).mock(
        return_value=httpx.Response(
            409,
            json={"type": "x", "title": "Conflict", "status": 409, "code": "ORG_READS_LOG_TAMPERED",
                  "detail": "the log no longer reproduces the signed root", "retryable": False},
            headers={"content-type": "application/problem+json"},
        )
    )
    with pytest.raises(ConflictError) as raised:
        _client().audit.org_reads_checkpoints.proof("cp-1", 3)
    assert raised.value.retryable is False
    assert len(route.calls) == 1


@respx.mock
@pytest.mark.parametrize("detail", ["Checkpoint not found", "leaf 9 is past treeSize 4: valid leaves are 0 to 3"])
def test_the_proof_route_404s_surface_with_their_own_detail(detail: str) -> None:
    route = respx.get(PROOF_URL).mock(
        return_value=httpx.Response(
            404,
            json={"type": "x", "title": "Not Found", "status": 404, "detail": detail},
            headers={"content-type": "application/problem+json"},
        )
    )
    with pytest.raises(NotFoundError) as raised:
        _client().audit.org_reads_checkpoints.proof("cp-1", 9)
    assert detail in str(raised.value)
    assert len(route.calls) == 1
