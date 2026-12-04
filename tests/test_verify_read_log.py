"""The read-log readers on the client's typed responses, on the Python forms of
their options, and on the inputs they refuse. Field-for-field agreement with
verify-core is ``test_verify_read_log_parity.py``."""

from __future__ import annotations

import base64
from typing import Any

import pytest

from agledger.types import (
    OrgAdminRead,
    OrgReadsCheckpoint,
    OrgReadsCheckpointPage,
    OrgReadsInclusionProof,
    Page,
    VerificationKeysResponse,
)
from agledger.verify import (
    OrgReadCosignerKey,
    org_read_document_kind,
    suggestion,
    verify_org_read_checkpoint,
    verify_org_read_log,
    verify_org_read_proof,
)

from .read_log_fixtures import REAL, fixed_key, make_log, proof_of


def _pinned() -> dict[str, Any]:
    return {"public_keys": REAL.keys, "trust_anchors": [REAL.pin]}


def test_a_typed_checkpoint_reads_as_its_json() -> None:
    cp = REAL.checkpoints[0]
    typed = OrgReadsCheckpoint.model_validate(cp)
    assert verify_org_read_checkpoint(typed, **_pinned()).to_json() == verify_org_read_checkpoint(cp, **_pinned()).to_json()
    assert verify_org_read_checkpoint(typed, **_pinned()).verdict == "trusted"
    assert org_read_document_kind(typed) == "org-read-checkpoint"


def test_a_typed_checkpoint_missing_a_field_reads_as_the_json_missing_it() -> None:
    cp = {k: v for k, v in REAL.checkpoints[0].items() if k != "logId"}
    typed = OrgReadsCheckpoint.model_validate(cp)
    assert typed.log_id is None
    r = verify_org_read_checkpoint(typed, **_pinned())
    assert r.to_json() == verify_org_read_checkpoint(cp, **_pinned()).to_json()
    assert r.broken_at is not None and r.broken_at.code == "TENANT_CHECKPOINT_CLAIM_MISMATCH"


def test_a_typed_proof_and_listing_row_read_as_their_json() -> None:
    hashes = [e["leafHash"] for e in REAL.entries]
    proof = proof_of(hashes, 1)
    cp = REAL.checkpoints[0]
    typed = verify_org_read_proof(
        OrgReadsInclusionProof.model_validate(proof),
        OrgReadsCheckpoint.model_validate(cp),
        OrgAdminRead.model_validate(REAL.entries[1]),
        **_pinned(),
    )
    assert typed.to_json() == verify_org_read_proof(proof, cp, REAL.entries[1], **_pinned()).to_json()
    assert typed.inclusion == "included"
    assert typed.leaf.source == "entry"
    assert org_read_document_kind(OrgReadsInclusionProof.model_validate(proof)) == "org-read-proof"


def test_a_typed_proof_without_a_tree_size_fails_as_the_json_without_one() -> None:
    hashes = [e["leafHash"] for e in REAL.entries]
    proof = {k: v for k, v in proof_of(hashes, 1).items() if k != "treeSize"}
    r = verify_org_read_proof(OrgReadsInclusionProof.model_validate(proof), REAL.checkpoints[0], None, **_pinned())
    assert r.broken_at is not None and r.broken_at.code == "TENANT_READ_PROOF_INVALID"
    assert "a tree of undefined leaves" in r.broken_at.detail


def test_typed_pages_walk_as_their_json() -> None:
    entries = {"data": REAL.entries, "total": 2, "hasMore": False, "nextCursor": None}
    checkpoints = {"checkpointing": {
            "cron": "*/5 * * * *",
            "intervalMinutes": 5,
            "lastCheckpointAt": REAL.checkpoints[0]["checkpointAt"],
            "nextRunAt": None,
            "source": "worker",
        }, "data": REAL.checkpoints, "hasMore": False}
    typed_entries = Page[OrgAdminRead].model_validate(entries)
    typed_checkpoints = OrgReadsCheckpointPage.model_validate(checkpoints)
    r = verify_org_read_log(typed_entries, [typed_checkpoints], **_pinned())
    assert r.to_json() == verify_org_read_log(entries, [checkpoints], **_pinned()).to_json()
    assert r.verdict == "trusted"
    assert r.held_to.by == "signed_checkpoint"
    assert org_read_document_kind(typed_entries) == "org-read-entries"
    assert org_read_document_kind(typed_checkpoints) == "org-read-checkpoints"


def test_the_typed_verification_keys_response_is_the_keys_document() -> None:
    body = {
        **REAL.keys,
        "canonicalization": "rfc8949-core-deterministic",
        "anchoredFrom": None,
        "data": [
            {
                **k,
                "statements": [
                    {**st, "id": f"00000000-0000-7000-8000-{i:012d}", "createdAt": k["activatedAt"]}
                    for i, st in enumerate(k["statements"])
                ],
            }
            for k in REAL.keys["data"]
        ],
    }
    typed = VerificationKeysResponse.model_validate(body)
    r = verify_org_read_checkpoint(REAL.checkpoints[0], public_keys=typed, trust_anchors=[REAL.pin])
    as_json = verify_org_read_checkpoint(REAL.checkpoints[0], public_keys=body, trust_anchors=[REAL.pin])
    assert r.to_json() == as_json.to_json()
    assert r.verdict == "trusted"


def test_cosigner_keys_take_a_mapping_a_list_of_dicts_or_a_list_of_cosigner_keys() -> None:
    t = make_log(3, fixed_key("Ed25519", "unit"))
    witness = fixed_key("Ed25519", "unit-witness")
    sig = witness.private_key.sign(base64.b64decode(t.checkpoint["coseSign1Base64"]))
    cp = {**t.checkpoint, "witnessKeyId": "w", "witnessSignature": sig.hex(), "witnessCosignedAt": "2026-12-03T09:00:00.000Z"}
    for given in (
        {"w": witness.public_key},
        [{"keyId": "w", "publicKey": witness.public_key}],
        [OrgReadCosignerKey("w", witness.public_key)],
    ):
        r = verify_org_read_checkpoint(cp, public_keys=t.keys, trust_anchors=[t.pin], cosigner_keys=given, require_cosignature=True)
        assert r.verdict == "trusted"
        assert r.checkpoint.cosignature.state == "verified"
        assert r.checkpoint.cosignature.encoding == "hex"


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: verify_org_read_checkpoint({"data": []}), r"^verify_org_read_checkpoint: the checkpoint is not"),
        (lambda: verify_org_read_checkpoint(REAL.checkpoints[0], cosigner_keys={"w": "bm90IGEga2V5"}), r'entry "w" is not a public key'),
        (lambda: verify_org_read_checkpoint(REAL.checkpoints[0], cosigner_keys="w"), r"cosigner_keys must be"),
        (lambda: verify_org_read_checkpoint(REAL.checkpoints[0], require_cosignature="yes"), r"require_cosignature must be a boolean"),  # type: ignore[arg-type]
        (
            lambda: verify_org_read_checkpoint(REAL.checkpoints[0], distrusted_keys=[f"sha256:{'a' * 64}"]),
            r"trust_anchors",
        ),
        (lambda: verify_org_read_proof(REAL.checkpoints[0], REAL.checkpoints[0]), r"^verify_org_read_proof: the proof is not"),
        (lambda: verify_org_read_log("rows", None), r"^verify_org_read_log: entries must be a page"),
        (lambda: verify_org_read_log([{"leafIndex": 0}], None), r"entries\[0\] is not a read-log leaf"),
        (
            lambda: verify_org_read_log(REAL.entries, [{**REAL.checkpoints[0], "orgId": "00000000-0000-0000-0000-000000000009"}]),
            r"of 2 orgs",
        ),
    ],
)
def test_a_malformed_input_or_option_raises_type_error(call: Any, message: str) -> None:
    with pytest.raises(TypeError, match=message):
        call()


def test_the_new_codes_carry_a_next_step() -> None:
    assert "audit path" in suggestion("TENANT_READ_PROOF_INVALID")
    assert "witness" in suggestion("TENANT_CHECKPOINT_COSIGNATURE_INVALID")
