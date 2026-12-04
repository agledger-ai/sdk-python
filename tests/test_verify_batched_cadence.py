"""The batched signing cadence, built here from the Server's format rather than
with the code under test: an entry carries protected-header label -65541 = 1
and an empty signature, and a batch head (a COSE_Sign1 with the batch-head
content type) signs an RFC 9162 root over 56-byte leaves.

Ported case for case from verify-core's ``batched-cadence.test.ts``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cbor2
import pytest

from agledger.verify import (
    BATCH_HEAD_CTY,
    BATCH_LEAF_FORMAT,
    BatchHeadInput,
    BrokenAt,
    SignatureCoverage,
    batch_leaf_bytes,
    is_batched_protected_header,
    judge_batch_head,
    verify_export,
)
from agledger.verify.verify_export import KeyCache, RegisteredKey

from .key_statement_helpers import (
    T0,
    Alg,
    TestKey,
    make_key,
    ms,
    pub,
    sign_statement,
    statement,
)

EXPORT_DIR = Path(__file__).resolve().parents[1] / "testdata" / "conformance" / "export"

COSE_ALG: dict[str, int] = {"Ed25519": -8, "ES256": -7, "ES384": -35, "ML-DSA-65": -49, "ML-DSA-87": -50}


def _load(name: str) -> dict[str, Any]:
    return json.loads((EXPORT_DIR / name).read_text())


def _sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 9162 section 2.1.1 Merkle tree hash over leaf data."""
    if len(leaves) == 1:
        return _sha256(b"\x00", leaves[0])
    k = _split(len(leaves))
    return _sha256(b"\x01", merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def merkle_path(leaves: list[bytes], m: int) -> list[bytes]:
    """RFC 9162 section 2.1.3.1 inclusion path for leaf ``m``, leaf to root."""
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if m < k:
        return [*merkle_path(leaves[:k], m), merkle_root(leaves[k:])]
    return [*merkle_path(leaves[k:], m - k), merkle_root(leaves[:k])]


def leaf_bytes(chain_key: str, position: int, entry_hash: str) -> bytes:
    return bytes.fromhex(chain_key.replace("-", "")) + position.to_bytes(8, "big") + bytes.fromhex(entry_hash)


def sign_head(
    key: TestKey,
    leaves: list[bytes],
    *,
    id: str | None = None,
    cty: str | None = None,
    payload: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    head_id = id or str(uuid.uuid4())
    body = cbor2.dumps(
        payload
        if payload is not None
        else {
            "typ": "batch-head",
            "iss": "https://ledger.example",
            "batch": head_id,
            "treeSize": len(leaves),
            "root": merkle_root(leaves),
            "leaf": BATCH_LEAF_FORMAT,
            "iat": 1796285504,
        },
        canonical=True,
    )
    return {
        "id": head_id,
        "signingKeyId": key.kid,
        "coseSign1": base64.b64encode(sign_statement(body, key, cty=cty or BATCH_HEAD_CTY)).decode(),
        "createdAt": created_at or "2026-12-03T08:11:44.330Z",
    }


@dataclass
class Built:
    exp: dict[str, Any]
    #: Every leaf of the head, in index order; the export's entries are at ``offset`` onward.
    leaves: list[bytes]
    offset: int
    entry_key: TestKey
    head_key: TestKey


def _parts(cose_b64: str) -> list[Any]:
    tagged: Any = cbor2.loads(base64.b64decode(cose_b64))
    return list(tagged.value)


def _envelope(header: dict[int, Any], payload: bytes, signature: bytes) -> bytes:
    return cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps(header, canonical=True), {}, payload, signature]), canonical=True)


def batched(
    entry_key: TestKey | None = None,
    head_key: TestKey | None = None,
    *,
    head_id: str | None = None,
    cty: str | None = None,
    created_at: str | None = None,
) -> Built:
    """valid.json rewritten as a Server on the batched cadence writes it: every
    entry under ``entry_key`` with the marker and an empty signature, one head
    by ``head_key`` over two leaves of another chain and then this chain's
    entries."""
    entry_key = entry_key or make_key("ML-DSA-87")
    head_key = head_key or entry_key
    exp = _load("valid.json")
    record_id: str = exp["exportMetadata"]["recordId"]
    previous: bytes | None = None
    for e in exp["entries"]:
        protected0, _unprotected, payload, _sig = _parts(e["integrity"]["coseSign1"])
        header: dict[int, Any] = cbor2.loads(protected0)
        header[1] = COSE_ALG[entry_key.alg]
        header[4] = bytes.fromhex(entry_key.kid)
        header[-65541] = 1
        header[-65537] = {**header[-65537], 2: previous}
        envelope = _envelope(header, payload, b"")
        digest = _sha256(envelope)
        e["integrity"] = {
            **e["integrity"],
            "coseSign1": base64.b64encode(envelope).decode(),
            "payloadHash": digest.hex(),
            "previousHash": None if previous is None else previous.hex(),
            "signingKeyId": entry_key.kid,
        }
        previous = digest
    other = str(uuid.uuid4())
    offset = 2
    leaves = [
        leaf_bytes(other, 1, "aa" * 32),
        leaf_bytes(other, 2, "bb" * 32),
        *(leaf_bytes(record_id, i + 1, e["integrity"]["payloadHash"]) for i, e in enumerate(exp["entries"])),
    ]
    signed = sign_head(head_key, leaves, id=head_id, cty=cty, created_at=created_at)
    for i, e in enumerate(exp["entries"]):
        e["integrity"]["batch"] = {
            "batchId": signed["id"],
            "leafIndex": offset + i,
            "treeSize": len(leaves),
            "auditPath": [h.hex() for h in merkle_path(leaves, offset + i)],
        }
    m = exp["exportMetadata"]
    del m["checkpointEvidence"]
    m["batchHeads"] = [signed]
    keys = [entry_key] if entry_key is head_key else [entry_key, head_key]
    m["signingPublicKeys"] = {k.kid: k.public_key for k in keys}
    m["signingKeyWindows"] = {k.kid: {"activatedAt": ms(T0), "retiredAt": None} for k in keys}
    m["signingKeyStatements"] = {
        k.kid: [pub(statement("genesis", k, signers=[k], activated_at=T0), "2026-09-01T00:00:00.000100Z")]
        for k in keys
    }
    return Built(exp, leaves, offset, entry_key, head_key)


def pins(b: Built) -> list[str]:
    keys = [b.entry_key] if b.entry_key is b.head_key else [b.entry_key, b.head_key]
    return [f"sha256:{k.digest}" for k in keys]


def _at(broken: BrokenAt | None) -> tuple[int, str] | None:
    return None if broken is None else (broken.position, broken.code)


# --- a batched export verifies through its proofs and head -------------------


@pytest.mark.parametrize("alg", ["ML-DSA-87", "ML-DSA-65", "ES384"])
def test_every_entry_is_signed_through_the_head_and_the_pinned_verdict_is_trusted(alg: Alg) -> None:
    b = batched(make_key(alg))
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.broken_at is None
    assert result.valid is True
    assert result.verdict == "trusted"
    assert result.signature_coverage == SignatureCoverage(
        signed=3, unsigned=0, skipped=0, total=3, pending=0, batched=3
    )
    assert [e.signature for e in result.entries] == ["ok", "ok", "ok"]


def test_takes_a_head_signed_by_another_key_than_the_entries_name() -> None:
    b = batched(make_key("ES384"), make_key("ML-DSA-87"))
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.valid is True
    assert result.signature_coverage.batched == 3


def test_the_marker_is_read_from_the_protected_header_only() -> None:
    b = batched()
    assert is_batched_protected_header(_parts(b.exp["entries"][0]["integrity"]["coseSign1"])[0]) is True
    plain = _parts(_load("valid.json")["entries"][0]["integrity"]["coseSign1"])
    assert is_batched_protected_header(plain[0]) is False
    assert is_batched_protected_header(b"\xff") is False


def test_builds_the_56_byte_leaf_the_server_signs_over() -> None:
    b = batched()
    record_id = b.exp["exportMetadata"]["recordId"]
    payload_hash = b.exp["entries"][1]["integrity"]["payloadHash"]
    assert batch_leaf_bytes(record_id, 2, payload_hash) == b.leaves[b.offset + 1]
    assert batch_leaf_bytes("not-a-uuid", 1, payload_hash) is None
    assert batch_leaf_bytes(record_id, 0, payload_hash) is None
    assert batch_leaf_bytes(record_id, 1, "AB" * 32) is None


# --- an entry no head covers ---------------------------------------------------


def test_is_pending_within_the_grace_of_the_export_being_cut_and_counts_as_unsigned() -> None:
    b = batched()
    del b.exp["entries"][2]["integrity"]["batch"]
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.valid is True
    assert (result.entries[2].valid, result.entries[2].signature) == (True, "pending")
    cov = result.signature_coverage
    assert (cov.signed, cov.batched, cov.pending) == (2, 2, 1)
    # Nothing verified it, so it is not among the verified entries.
    assert (result.total_entries, result.verified_entries) == (3, 2)


def test_an_export_dated_at_the_start_of_year_0000_dates_nothing_the_entry_fails_and_the_call_returns() -> None:
    b = batched()
    del b.exp["entries"][2]["integrity"]["batch"]
    b.exp["exportMetadata"]["exportDate"] = "0000-01-01T00:00:00Z"
    assert _at(verify_export(b.exp).broken_at) == (3, "BATCH_UNATTESTED")


def test_fails_batch_unattested_once_the_export_was_cut_longer_after_it_than_the_grace() -> None:
    b = batched()
    del b.exp["entries"][2]["integrity"]["batch"]
    b.exp["exportMetadata"]["exportDate"] = "2026-12-03T08:16:44.308Z"
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.valid is False
    assert _at(result.broken_at) == (3, "BATCH_UNATTESTED")


def test_fails_batch_unattested_when_the_export_does_not_say_when_it_was_cut() -> None:
    b = batched()
    del b.exp["entries"][0]["integrity"]["batch"]
    del b.exp["exportMetadata"]["exportDate"]
    assert _at(verify_export(b.exp).broken_at) == (1, "BATCH_UNATTESTED")


def test_a_result_whose_every_entry_is_pending_is_not_a_trusted_verdict() -> None:
    b = batched()
    for e in b.exp["entries"]:
        del e["integrity"]["batch"]
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.valid is True
    assert (result.signature_coverage.signed, result.signature_coverage.pending) == (0, 3)
    assert result.verdict == "unanchored"


# --- a proof that does not reach the signed root ------------------------------

MISMATCH = (2, "BATCH_LEAF_MISMATCH")


def broken_after(edit: Callable[[Built], None]) -> tuple[int, str] | None:
    b = batched()
    edit(b)
    result = verify_export(b.exp, trust_anchors=pins(b))
    return None if result.valid else _at(result.broken_at)


def _proof(b: Built) -> dict[str, Any]:
    return b.exp["entries"][1]["integrity"]["batch"]


def test_an_audit_path_node_changed() -> None:
    def edit(b: Built) -> None:
        path: list[str] = _proof(b)["auditPath"]
        path[0] = path[0][:62] + ("01" if path[0].endswith("00") else "00")

    assert broken_after(edit) == MISMATCH


def test_another_entrys_leaf_index() -> None:
    assert broken_after(lambda b: _proof(b).update(leafIndex=b.offset)) == MISMATCH


def test_a_tree_size_the_head_does_not_sign() -> None:
    assert broken_after(lambda b: _proof(b).update(treeSize=4)) == MISMATCH


def test_a_leaf_index_past_the_signed_tree() -> None:
    assert broken_after(lambda b: _proof(b).update(leafIndex=5)) == MISMATCH


def test_a_path_that_is_not_hex_hashes() -> None:
    assert broken_after(lambda b: _proof(b).update(auditPath=["zz"])) == MISMATCH


def test_a_proof_that_is_not_an_object() -> None:
    assert broken_after(lambda b: b.exp["entries"][1]["integrity"].update(batch="head")) == MISMATCH


def test_an_export_filed_under_another_record_id_the_leaf_names_the_chain() -> None:
    b = batched()
    b.exp["exportMetadata"]["recordId"] = str(uuid.uuid4())
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert result.valid is False
    assert result.entries[0].code == "BATCH_LEAF_MISMATCH"


# --- a head that does not hold -------------------------------------------------


def _head_broken(b: Built, detail: str) -> None:
    result = verify_export(b.exp, trust_anchors=pins(b))
    assert not result.valid
    assert _at(result.broken_at) == (1, "BATCH_HEAD_INVALID")
    assert result.broken_at is not None and re.search(detail, result.broken_at.detail or "", re.IGNORECASE)


def test_is_absent_from_the_export() -> None:
    b = batched()
    b.exp["exportMetadata"]["batchHeads"] = []
    _head_broken(b, "does not carry")


def test_carries_a_signature_that_does_not_verify() -> None:
    b = batched()
    head = b.exp["exportMetadata"]["batchHeads"][0]
    data = bytearray(base64.b64decode(head["coseSign1"]))
    data[-1] ^= 0xFF
    head["coseSign1"] = base64.b64encode(bytes(data)).decode()
    _head_broken(b, "signature does not verify")


def test_is_signed_as_a_key_statement_not_as_a_batch_head() -> None:
    b = batched(cty="application/vnd.agledger.key-statement+cbor")
    _head_broken(b, "not signed as a batch head")


def test_signs_another_id_than_it_is_filed_under() -> None:
    b = batched()
    head = b.exp["exportMetadata"]["batchHeads"][0]
    head["id"] = str(uuid.uuid4())
    for e in b.exp["entries"]:
        e["integrity"]["batch"]["batchId"] = head["id"]
    _head_broken(b, "signs the id")


def test_is_filed_under_another_key_than_the_one_it_signs_as() -> None:
    b = batched()
    b.exp["exportMetadata"]["batchHeads"][0]["signingKeyId"] = "00" * 8
    _head_broken(b, "signed kid")


def test_was_written_before_its_key_was_activated() -> None:
    b = batched(created_at="2026-08-01T00:00:00.000Z")
    _head_broken(b, "activat")


def test_is_signed_by_a_key_no_statement_links_to_the_pin() -> None:
    b = batched(make_key("ML-DSA-87"), make_key("ML-DSA-87"))
    result = verify_export(b.exp, trust_anchors=[f"sha256:{b.entry_key.digest}"])
    assert result.valid is False
    assert result.entries[0].code == "BATCH_HEAD_INVALID"
    assert "not linked by any signed key statement" in (result.entries[0].detail or "")


def test_is_listed_twice_with_different_bytes() -> None:
    b = batched()
    heads: list[dict[str, Any]] = b.exp["exportMetadata"]["batchHeads"]
    # ML-DSA signing is randomized, so the second head's bytes differ.
    heads.append(sign_head(b.head_key, b.leaves, id=heads[0]["id"]))
    _head_broken(b, "listed twice")


# --- judge_batch_head on the payload -------------------------------------------

_JUDGE_KEY = make_key("ML-DSA-65")
_JUDGE_KEYS = KeyCache({_JUDGE_KEY.kid: RegisteredKey(spki_base64=_JUDGE_KEY.public_key, source="supplied")})
_JUDGE_LEAVES = [leaf_bytes(str(uuid.uuid4()), 1, "cc" * 32)]


def _base(head_id: str) -> dict[str, Any]:
    return {
        "typ": "batch-head",
        "iss": "https://ledger.example",
        "batch": head_id,
        "treeSize": 1,
        "root": merkle_root(_JUDGE_LEAVES),
        "leaf": BATCH_LEAF_FORMAT,
        "iat": 1,
    }


def test_accepts_the_seven_member_payload_and_reports_the_signed_size_and_root() -> None:
    judged = judge_batch_head(sign_head(_JUDGE_KEY, _JUDGE_LEAVES), _JUDGE_KEYS)
    assert (judged.state, judged.tree_size, judged.root, judged.signing_key_id, judged.key_source) == (
        "ok",
        1,
        merkle_root(_JUDGE_LEAVES).hex(),
        _JUDGE_KEY.kid,
        "supplied",
    )


@pytest.mark.parametrize(
    ("edit"),
    [
        pytest.param(lambda p: p.update(extra=1), id="an eighth member"),
        pytest.param(lambda p: p.update(root=bytes(31)), id="a root that is not 32 bytes"),
        pytest.param(lambda p: p.update(typ="history-seal"), id="another typ"),
        pytest.param(lambda p: p.update(treeSize=1.5), id="a tree size that is not an integer"),
        pytest.param(lambda p: p.update(leaf="sha256"), id="another leaf format"),
    ],
)
def test_refuses(edit: Callable[[dict[str, Any]], None]) -> None:
    head_id = str(uuid.uuid4())
    payload = _base(head_id)
    edit(payload)
    assert judge_batch_head(sign_head(_JUDGE_KEY, _JUDGE_LEAVES, id=head_id, payload=payload), _JUDGE_KEYS).state == "invalid"


def test_binds_a_dump_rows_tree_size_and_root_hash_columns_to_what_the_head_signs() -> None:
    head = sign_head(_JUDGE_KEY, _JUDGE_LEAVES)
    root = merkle_root(_JUDGE_LEAVES).hex()
    assert judge_batch_head({**head, "treeSize": 1, "rootHash": root}, _JUDGE_KEYS).state == "ok"
    assert judge_batch_head({**head, "treeSize": 2, "rootHash": root}, _JUDGE_KEYS).state == "invalid"
    assert judge_batch_head({**head, "treeSize": 1, "rootHash": "dd" * 32}, _JUDGE_KEYS).state == "invalid"
    # The same, through the typed input.
    typed = BatchHeadInput(
        id=head["id"], signing_key_id=head["signingKeyId"], cose_sign1=head["coseSign1"], created_at=head["createdAt"]
    )
    assert judge_batch_head(typed, _JUDGE_KEYS).state == "ok"
    assert judge_batch_head(BatchHeadInput(**{**typed.__dict__, "tree_size": 2}), _JUDGE_KEYS).state == "invalid"


def test_compares_the_registrys_declared_algorithm_without_case_as_for_an_entrys_key() -> None:
    def registry(algorithm: str) -> KeyCache:
        return KeyCache(
            {
                _JUDGE_KEY.kid: RegisteredKey(
                    spki_base64=_JUDGE_KEY.public_key, source="supplied", algorithm=algorithm
                )
            }
        )

    assert judge_batch_head(sign_head(_JUDGE_KEY, _JUDGE_LEAVES), registry("ml-dsa-65")).state == "ok"
    assert judge_batch_head(sign_head(_JUDGE_KEY, _JUDGE_LEAVES), registry("Ed25519")).state == "invalid"


def test_never_raises_on_a_head_that_is_not_one() -> None:
    assert judge_batch_head({}, _JUDGE_KEYS).state == "invalid"
    not_cose = {"id": "x", "signingKeyId": _JUDGE_KEY.kid, "coseSign1": "not base64 cose"}
    assert judge_batch_head(not_cose, _JUDGE_KEYS).state == "invalid"


# --- the marker and the signature agree ----------------------------------------


def rewrite(b: Built, i: int, edit: Callable[[dict[int, Any]], bytes]) -> None:
    """Rewrite entry ``i``'s envelope and relink everything after it."""
    previous: bytes | None = None
    for at, e in enumerate(b.exp["entries"]):
        protected0, _unprotected, payload, sig0 = _parts(e["integrity"]["coseSign1"])
        header: dict[int, Any] = cbor2.loads(protected0)
        signature = edit(header) if at == i else sig0
        header[-65537] = {**header[-65537], 2: previous}
        envelope = _envelope(header, payload, signature)
        digest = _sha256(envelope)
        e["integrity"] = {
            **e["integrity"],
            "coseSign1": base64.b64encode(envelope).decode(),
            "payloadHash": digest.hex(),
            "previousHash": None if previous is None else previous.hex(),
        }
        previous = digest


def test_a_marked_entry_with_a_signature_is_refused() -> None:
    b = batched()
    rewrite(b, 0, lambda _header: bytes(4627))
    result = verify_export(b.exp)
    assert _at(result.broken_at) == (1, "CHAIN_SIGNATURE_INVALID")
    assert result.broken_at is not None and "batch marker" in (result.broken_at.detail or "")


def test_an_unmarked_entry_with_an_empty_signature_is_refused() -> None:
    b = batched()

    def unmark(header: dict[int, Any]) -> bytes:
        del header[-65541]
        return b""

    rewrite(b, 0, unmark)
    assert _at(verify_export(b.exp).broken_at) == (1, "CHAIN_SIGNATURE_INVALID")


def test_a_marked_entry_under_another_algorithms_label_is_alg_mismatch() -> None:
    b = batched()

    def relabel(header: dict[int, Any]) -> bytes:
        header[1] = -8
        return b""

    rewrite(b, 0, relabel)
    assert _at(verify_export(b.exp).broken_at) == (1, "CHAIN_ALG_MISMATCH")


def test_a_marked_entry_whose_key_is_not_in_the_export_is_missing_key_whatever_its_proof_says() -> None:
    b = batched(make_key("ES384"), make_key("ML-DSA-87"))
    b.exp["exportMetadata"]["signingPublicKeys"] = {b.head_key.kid: b.head_key.public_key}
    assert _at(verify_export(b.exp).broken_at) == (1, "CHAIN_SIGNATURE_MISSING_KEY")


def test_a_marked_entry_written_before_its_key_was_activated_fails_on_the_key_window() -> None:
    b = batched()
    b.exp["exportMetadata"]["signingKeyWindows"][b.entry_key.kid] = {
        "activatedAt": "2026-12-04T00:00:00.000Z",
        "retiredAt": None,
    }
    b.exp["exportMetadata"]["signingKeyStatements"] = {}
    assert _at(verify_export(b.exp).broken_at) == (1, "CHAIN_KEY_NOT_YET_ACTIVE")
