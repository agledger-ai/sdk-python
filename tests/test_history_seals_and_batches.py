"""History-seal routes and the batched-signing fields of Server 4.0.0: request
shapes, and that each new field parses into its model."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from agledger import (
    AgledgerClient,
    AsyncAgledgerClient,
    AuditExportMetadata,
    RecordAuditExport,
    SignedStatement,
    VaultHistorySealList,
    VaultHistorySealProof,
)

BASE = "https://agledger.example.com"
SEAL_ID = "6f1c2b3a-0000-4000-8000-00000000000a"
CHAIN_KEY = "0b7d0c0e-1111-4222-8333-444455556666"
ROOT = "ab" * 32
SEAL: dict[str, Any] = {
    "id": SEAL_ID, "retiredKeyId": "a1b2c3d4e5f60718", "signingKeyId": "0f1e2d3c4b5a6978",
    "treeSize": 3, "rootHash": ROOT, "coseSign1": "0oRYJqI=", "createdAt": "2026-12-01T00:00:00.000Z",
}
PROOF: dict[str, Any] = {
    "sealId": SEAL_ID, "treeSize": 3, "leafIndex": 1,
    "leaf": {"chainKey": CHAIN_KEY, "chainPosition": 7, "entryHash": "cd" * 32},
    "auditPath": ["01" * 32, "02" * 32], "rootHash": ROOT,
}


@respx.mock
def test_list_history_seals_reads_the_complete_list() -> None:
    respx.get(f"{BASE}/v1/audit-vault/history-seals").mock(
        return_value=httpx.Response(200, json={"data": [SEAL], "total": 1})
    )
    seals = AgledgerClient(api_key="k", base_url=BASE).compliance.list_history_seals()
    assert isinstance(seals, VaultHistorySealList)
    assert seals.total == 1
    assert seals.data[0].retired_key_id == "a1b2c3d4e5f60718"
    assert seals.data[0].root_hash == ROOT


@respx.mock
def test_get_history_seal_proof_sends_the_chain_key() -> None:
    route = respx.get(f"{BASE}/v1/audit-vault/history-seals/{SEAL_ID}/proof").mock(
        return_value=httpx.Response(200, json=PROOF)
    )
    proof = AgledgerClient(api_key="k", base_url=BASE).compliance.get_history_seal_proof(SEAL_ID, chain_key=CHAIN_KEY)
    assert route.calls.last.request.url.params["chainKey"] == CHAIN_KEY
    assert isinstance(proof, VaultHistorySealProof)
    assert proof.leaf.chain_position == 7
    assert proof.audit_path == ["01" * 32, "02" * 32]


@respx.mock
async def test_the_async_history_seal_methods_match() -> None:
    respx.get(f"{BASE}/v1/audit-vault/history-seals").mock(
        return_value=httpx.Response(200, json={"data": [SEAL], "total": 1})
    )
    route = respx.get(f"{BASE}/v1/audit-vault/history-seals/{SEAL_ID}/proof").mock(
        return_value=httpx.Response(200, json=PROOF)
    )
    async with AsyncAgledgerClient(api_key="k", base_url=BASE) as client:
        seals = await client.compliance.list_history_seals()
        proof = await client.compliance.get_history_seal_proof(SEAL_ID, chain_key=CHAIN_KEY)
    assert seals.data[0].id == SEAL_ID
    assert proof.root_hash == ROOT
    assert route.calls.last.request.url.params["chainKey"] == CHAIN_KEY


STATEMENT: dict[str, Any] = {
    "chainPosition": 2, "leafHash": "ee" * 32, "previousHash": "dd" * 32, "signingKeyId": None,
    "signedAt": None, "signedCheckpointRef": None, "url": "/v1/records/rec-1/attestation",
}


@pytest.mark.parametrize(
    ("attestation", "state", "batch_id"),
    [
        ({"state": "signed", "batchId": None}, "signed", None),
        ({"state": "signed", "batchId": SEAL_ID}, "signed", SEAL_ID),
        ({"state": "pending_batch", "batchId": None}, "pending_batch", None),
        ({"state": "unsigned", "batchId": None}, "unsigned", None),
    ],
)
def test_signed_statement_reads_its_attestation(attestation: dict[str, Any], state: str, batch_id: str | None) -> None:
    head = SignedStatement.model_validate({**STATEMENT, "attestation": attestation})
    assert head.attestation is not None
    assert head.attestation.state == state
    assert head.attestation.batch_id == batch_id


def test_a_signed_statement_from_an_older_server_has_no_attestation() -> None:
    assert SignedStatement.model_validate(STATEMENT).attestation is None


METADATA: dict[str, Any] = {
    "recordId": "rec-1", "type": "notarize-generic-v1", "exportDate": "2026-12-01T00:00:00.000Z",
    "totalEntries": 2, "chainIntegrity": False, "chainIntegrityReason": "batch_unattested",
    "chainIntegrityDetail": {"brokenAtPosition": 2, "failure": "batch_unattested"},
    "signatureCoverage": {"signed": 1, "unsigned": 0, "pendingBatch": 1, "total": 2},
    "exportFormatVersion": "2.0", "canonicalization": "RFC8949-CDE",
    "batchHeads": [{"id": SEAL_ID, "signingKeyId": "0f1e2d3c4b5a6978", "coseSign1": "0oRA", "createdAt": "2026-12-01T00:00:00.000Z"}],
    "historySeals": [
        {**SEAL, "proof": {"leaf": PROOF["leaf"], "leafIndex": 1, "auditPath": PROOF["auditPath"]}},
        {**SEAL, "id": "6f1c2b3a-0000-4000-8000-00000000000b", "proof": None},
    ],
}


def test_record_export_metadata_reads_batches_and_history_seals() -> None:
    meta = AuditExportMetadata.model_validate(METADATA)
    assert meta.chain_integrity_reason == "batch_unattested"
    assert meta.chain_integrity_detail is not None and meta.chain_integrity_detail.failure == "batch_unattested"
    assert meta.signature_coverage is not None and meta.signature_coverage.pending_batch == 1
    assert meta.batch_heads is not None and meta.batch_heads[0].signing_key_id == "0f1e2d3c4b5a6978"
    assert meta.history_seals is not None
    sealed, unsealed = meta.history_seals
    assert sealed.proof is not None and sealed.proof.leaf.chain_key == CHAIN_KEY
    assert unsealed.proof is None


def test_an_export_entry_keeps_its_batch_proof() -> None:
    batch = {"batchId": SEAL_ID, "leafIndex": 0, "treeSize": 4, "auditPath": ["03" * 32]}
    export = RecordAuditExport.model_validate({
        "exportMetadata": METADATA,
        "entries": [{
            "entryType": "RECORD_CREATED", "payload": {},
            "integrity": {"payloadHash": "ee" * 32, "previousHash": None, "coseSign1": "0oRA",
                          "signingKeyId": "0f1e2d3c4b5a6978", "valid": True, "batch": batch},
        }],
    })
    assert export.entries[0].integrity["batch"] == batch


def test_an_export_from_an_older_server_reads_without_the_new_fields() -> None:
    meta = AuditExportMetadata.model_validate(
        {k: v for k, v in METADATA.items() if k not in ("batchHeads", "historySeals")}
        | {"signatureCoverage": {"signed": 2, "unsigned": 0, "total": 2}}
    )
    assert meta.batch_heads is None and meta.history_seals is None
    assert meta.signature_coverage is not None and meta.signature_coverage.pending_batch is None
