"""Server 4.0.0 request and response shapes: the co-sign held state, the
references idempotency key, the SCITT registration's entry id, and the
checkpoint evidence model."""

from __future__ import annotations

import json
from typing import Any, NotRequired, get_args, get_origin, get_type_hints

import httpx
import pytest
import respx

from agledger import (
    AgledgerClient,
    AsyncAgledgerClient,
    AuditExportMetadata,
    CheckpointEvidence,
    ScittRegistration,
)
from agledger.types import (
    CheckpointEvidenceAnchor,
    VaultScanBreakReason,
    VaultScanFirstFindingReason,
    VaultScanGlobalChains,
    VaultScanResult,
    VaultScanUncheckedChain,
    VaultScanUncheckedRecord,
)

BASE = "https://agledger.example.com"
RECEIPT = b"\xd2\x84receipt"

CO_SIGN: dict[str, Any] = {
    "record_id": "rec-1",
    "recommendation": "SETTLE",
    "outcome_hash": "sha256-o",
    "state": "FULFILLED",
    "performer_hub_id": "hub-perf",
    "valid_until": "2026-12-05T00:00:00Z",
    "idempotency_key": "idem-co-sign",
    "schema_ref": {"publisher": "local", "type": "notarize-generic-v1", "version": "1"},
}
CO_SIGN_ANSWER = {
    "coSigned": True, "counterSignature": "A" * 128, "serverTimestamp": "t",
    "state": "REMEDIATED", "stateCompared": False,
}


def _client() -> AgledgerClient:
    return AgledgerClient(api_key="k", base_url=BASE)


@respx.mock
def test_co_sign_sends_the_held_state_header_only_when_asked() -> None:
    route = respx.post(f"{BASE}/federation/v1/co-sign-requests").mock(
        return_value=httpx.Response(200, json=CO_SIGN_ANSWER)
    )
    client = _client()
    client.federation.submit_co_sign_request(**CO_SIGN)
    assert "x-agledger-co-sign-held-state" not in route.calls.last.request.headers

    answer = client.federation.submit_co_sign_request(**CO_SIGN, held_state="accept")
    assert route.calls.last.request.headers["x-agledger-co-sign-held-state"] == "accept"
    assert json.loads(route.calls.last.request.content)["state"] == "FULFILLED"
    assert answer["state"] == "REMEDIATED"
    assert answer["stateCompared"] is False


@respx.mock
async def test_async_co_sign_sends_the_held_state_header() -> None:
    route = respx.post(f"{BASE}/federation/v1/co-sign-requests").mock(
        return_value=httpx.Response(200, json=CO_SIGN_ANSWER)
    )
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        await client.federation.submit_co_sign_request(**CO_SIGN, held_state="accept")
    assert route.calls.last.request.headers["x-agledger-co-sign-held-state"] == "accept"


@respx.mock
def test_add_record_references_sends_the_callers_idempotency_key() -> None:
    route = respx.post(f"{BASE}/v1/records/rec-1/references").mock(
        return_value=httpx.Response(200, json={"references": []})
    )
    refs = [{"system": "jira", "refType": "issue", "refId": "X-1"}]
    client = _client()
    client.references.add_record_references("rec-1", refs, idempotency_key="refs-1")
    assert route.calls.last.request.headers["Idempotency-Key"] == "refs-1"

    client.references.add_record_references("rec-1", refs)
    assert route.calls.last.request.headers["Idempotency-Key"] not in ("", "refs-1")


@respx.mock
async def test_async_add_record_references_sends_the_callers_idempotency_key() -> None:
    route = respx.post(f"{BASE}/v1/records/rec-1/references").mock(
        return_value=httpx.Response(200, json={"references": []})
    )
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        await client.references.add_record_references("rec-1", [], idempotency_key="refs-2")
    assert route.calls.last.request.headers["Idempotency-Key"] == "refs-2"


@pytest.mark.parametrize(
    ("location", "entry_id"),
    [
        ("/v1/scitt/entries/0b5c2a7e-1111-4111-8111-111111111111", "0b5c2a7e-1111-4111-8111-111111111111"),
        ("https://ledger.example.com/v1/scitt/entries/abc/", "abc"),
        ("/v1/scitt/entries/abc?x=1#frag", "abc"),
        ("/v1/scitt/entries/a%2Fb%20c", "a/b c"),
        (None, None),
    ],
)
@respx.mock
def test_register_returns_the_receipt_the_entry_id_and_location(location: str | None, entry_id: str | None) -> None:
    headers = {"content-type": "application/cose"}
    if location is not None:
        headers["location"] = location
    route = respx.post(f"{BASE}/v1/scitt/entries").mock(
        return_value=httpx.Response(201, content=RECEIPT, headers=headers)
    )
    got = _client().scitt.entries.register(b"\xd2statement")
    assert got == ScittRegistration(receipt=RECEIPT, entry_id=entry_id, location=location)
    sent = route.calls.last.request
    assert sent.headers["content-type"] == "application/cose"
    assert sent.headers["accept"] == "application/cose"
    assert sent.content == b"\xd2statement"


@respx.mock
async def test_async_register_returns_the_entry_id() -> None:
    respx.post(f"{BASE}/v1/scitt/entries").mock(
        return_value=httpx.Response(201, content=RECEIPT, headers={"location": "/v1/scitt/entries/e-1"})
    )
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        got = await client.scitt.entries.register(b"\xd2statement")
    assert (got.receipt, got.entry_id, got.location) == (RECEIPT, "e-1", "/v1/scitt/entries/e-1")


def test_a_registration_is_frozen() -> None:
    got = ScittRegistration(receipt=RECEIPT, entry_id="e-1", location="/v1/scitt/entries/e-1")
    with pytest.raises(AttributeError):
        got.entry_id = "other"  # type: ignore[misc]


def test_checkpoint_evidence_parses_into_its_model() -> None:
    evidence = CheckpointEvidence.model_validate(
        {
            "version": 1,
            "chainKey": "rec-1",
            "evidenceReadAt": "2026-12-04T00:00:00Z",
            "anchorsJudgedThroughIat": 1764806400,
            "coverage": "tip_uncovered",
            "lastEntryPosition": 9,
            "coveredThroughPosition": 7,
            "uncoveredFromPosition": 8,
            "uncoveredEntries": 2,
            "checkpoint": {
                "id": "cp-1", "chainPosition": 7, "chainTipHash": "h", "signingKeyId": "k1",
                "createdAt": "2026-12-03T00:00:00Z", "coseSign1": "AA==", "coseSign1Sha256": "s",
                "envelopeVerified": True, "envelopeFinding": None,
            },
            "anchor": {
                "instanceId": "i", "chainPrefix": "p", "objectKey": "o", "documentVersion": 1,
                "pending": False, "pendingSince": None, "pendingAttempts": 0,
            },
            "acknowledgedRewinds": [
                {
                    "entryId": "e-9", "chainPosition": 5, "createdAt": "2026-12-02T00:00:00Z",
                    "signingKeyId": None, "coseSign1": "AA==",
                    "coveredRanges": [{"lo": 3, "hi": 4, "finding": "rewound"}],
                }
            ],
        }
    )
    assert AuditExportMetadata.model_fields["checkpoint_evidence"].annotation == CheckpointEvidence | None
    assert isinstance(evidence.anchor, CheckpointEvidenceAnchor)
    assert evidence.coverage == "tip_uncovered"
    assert evidence.uncovered_entries == 2
    assert evidence.checkpoint is not None and evidence.checkpoint.envelope_verified is True
    assert evidence.anchor.pending is False
    assert evidence.acknowledged_rewinds[0].covered_ranges[0].hi == 4


@respx.mock
def test_a_vault_scan_lists_the_chains_its_host_could_not_check_apart_from_the_breaks() -> None:
    result = {
        "recordsScanned": 2, "verified": 1, "broken": 0, "signatureErrors": 0, "unsupportedAlgorithm": 1,
        "healthy": True, "recordsMissingChain": 0, "missingChainRecords": [], "brokenRecords": [],
        "brokenRecordsTruncated": False, "uncheckedRecords": [{"recordId": "rec-1", "position": 0}],
        "globalChains": {
            "total": 1, "verified": 0, "broken": 0, "signatureErrors": 0, "unsupportedAlgorithm": 1,
            "uncheckedChains": [{"chain": "admin", "orgId": None, "position": 3}],
            "brokenChains": [], "brokenChainsTruncated": False,
        },
    }
    respx.get(f"{BASE}/v1/admin/vault/scan/job-1").mock(
        return_value=httpx.Response(200, json={"jobId": "job-1", "state": "completed", "result": result})
    )
    job = _client().admin.vault.scan.status("job-1")
    scan = job["result"]
    assert scan is not None
    unchecked: list[VaultScanUncheckedRecord] = scan.get("uncheckedRecords", [])
    assert unchecked == [{"recordId": "rec-1", "position": 0}]
    global_chains = scan.get("globalChains")
    assert global_chains is not None
    chains: list[VaultScanUncheckedChain] = global_chains.get("uncheckedChains", [])
    assert chains == [{"chain": "admin", "orgId": None, "position": 3}]


def test_unsupported_algorithm_is_a_first_finding_and_not_a_break() -> None:
    assert "unsupported_algorithm" not in get_args(get_args(VaultScanBreakReason)[0])
    assert "signature_invalid" in get_args(get_args(VaultScanBreakReason)[0])
    assert "unsupported_algorithm" in get_args(VaultScanFirstFindingReason)
    # Required and optional as the spec states them.
    assert get_origin(get_type_hints(VaultScanResult, include_extras=True)["uncheckedRecords"]) is NotRequired
    assert get_origin(get_type_hints(VaultScanGlobalChains, include_extras=True)["uncheckedChains"]) is NotRequired
    for typed in (VaultScanUncheckedRecord, VaultScanUncheckedChain):
        assert all(get_origin(h) is not NotRequired for h in get_type_hints(typed, include_extras=True).values())
    assert set(get_type_hints(VaultScanUncheckedChain)) == {"chain", "orgId", "position"}
