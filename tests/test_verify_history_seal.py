"""The history seal, built here from the Server's format rather than with the
code under test: at the retirement of a classical key, an ML-DSA key signs an
RFC 9162 root over one 56-byte leaf per chain (its tip), and the closure of
the retired key names that seal back.

Ported case for case from ``@agledger/verify-core``'s ``history-seal.test.ts``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import cbor2
import pytest

from agledger.verify import HISTORY_SEAL_CTY, pin_predates_detail, verify_export
from agledger.verify.cli import run_cli

from .key_statement_helpers import (
    T0,
    Stored,
    TestKey,
    encode_payload,
    make_key,
    ms,
    next_id,
    pub,
    resigned_under,
    sign_statement,
    statement,
)
from .test_verify_batched_cadence import merkle_path, merkle_root

SUCCEEDED = "2026-12-04T00:00:00.000000Z"
RETIRED = "2026-12-05T00:00:00.000000Z"
LEAF_FORMAT = "chain-key-uuid16.position-u64be.entry-sha256"
VALID = Path(__file__).resolve().parent / "fixtures" / "server-3.0.0" / "export" / "valid.json"


def leaf_bytes(chain_key: str, position: int, entry_hash: str) -> bytes:
    return bytes.fromhex(chain_key.replace("-", "")) + position.to_bytes(8, "big") + bytes.fromhex(entry_hash)


_DEFAULT: Any = object()
_NO_HISTORY: Any = object()


@dataclass
class SealOpts:
    #: The chain position the seal names for this record; default the tip.
    sealed_at: int | None = None
    #: The entry hash the leaf names; default the entry's own.
    leaf_hash: str | None = None
    #: Leave this record's chain out of the tree.
    omit_chain: bool = False
    #: Edit the seal payload before it is signed.
    edit_seal: Callable[[dict[str, Any]], None] | None = None
    #: Sign the seal with this key instead of the ML-DSA successor.
    seal_signer: TestKey | None = None
    #: Edit the closure's ``history`` member before it is signed; None drops it.
    history: Any = _DEFAULT
    cty: str | None = None
    #: Sign the entries under this key instead of the sealed classical key.
    entries_under: TestKey | None = None


@dataclass
class Built:
    exp: dict[str, Any]
    classical: TestKey
    pq: TestKey
    seal_id: str
    extra: dict[str, Any] = field(default_factory=dict[str, Any])


def closure_with_history(subject: TestKey, endorser: TestKey, history: Any) -> Stored:
    """A closure of ``subject`` by ``endorser``, with the ``history`` member
    the retirement of a classical key carries."""
    base = statement("closure", subject, endorser=endorser, signers=[endorser], activated_at=T0, retired_at=RETIRED)
    if history is _NO_HISTORY:
        data = encode_payload(base.payload)
    else:
        data = cbor2.dumps(
            {
                "typ": "closure",
                "iss": base.payload["iss"],
                "subject": {**base.payload["subject"], "spki": base64.b64decode(subject.public_key)},
                "endorser": base.payload["endorser"],
                "iat": base.payload["iat"],
                "forced": False,
                "history": history,
            },
            canonical=True,
        )
    return replace(
        base, id=next_id(), cose=[sign_statement(data, endorser)], digest=hashlib.sha256(data).hexdigest()
    )


def sealed(opts: SealOpts | None = None) -> Built:
    """valid.json as a Server that moved from Ed25519 to ML-DSA holds it: every
    entry under the Ed25519 key, the ML-DSA key succeeding it, then retiring
    it with a closure and a history seal over three chains."""
    o = opts or SealOpts()
    classical = make_key("Ed25519")
    pq = make_key("ML-DSA-65")
    exp = resigned_under(o.entries_under or classical)
    m = exp["exportMetadata"]
    m.pop("checkpointEvidence", None)
    record_id: str = m["recordId"]
    entries = exp["entries"]
    tip = o.sealed_at if o.sealed_at is not None else len(entries)
    leaf_hash = o.leaf_hash or entries[tip - 1]["integrity"]["payloadHash"]
    own = leaf_bytes(record_id, tip, leaf_hash)
    # Leaves in chain-key order; this record's chain sits between two others.
    others = [
        leaf_bytes("00000000-0000-0000-0000-000000000000", 7, "aa" * 32),
        leaf_bytes("ffffffff-ffff-4fff-8fff-ffffffffffff", 2, "bb" * 32),
    ]
    leaves = others if o.omit_chain else [others[0], own, others[1]]
    root = merkle_root(leaves)
    seal_id = str(uuid.uuid4())

    history_member = {"seal": seal_id, "root": root, "treeSize": len(leaves)}
    history = (
        _NO_HISTORY
        if o.history is None
        else history_member
        if o.history is _DEFAULT
        else o.history(history_member)
    )
    closure = closure_with_history(classical, pq, history)
    payload: dict[str, Any] = {
        "typ": "history-seal",
        "iss": "https://ledger.example",
        "seal": seal_id,
        "treeSize": len(leaves),
        "root": root,
        "leaf": LEAF_FORMAT,
        "subject": {
            "kid": classical.kid,
            "spkiSha256": classical.digest,
            "alg": classical.alg,
            "activatedAt": T0,
            "retiredAt": RETIRED,
        },
        "closure": closure.digest,
        "iat": 1796428800,
    }
    if o.edit_seal is not None:
        o.edit_seal(payload)
    signer = o.seal_signer or pq
    cose_sign1 = base64.b64encode(
        sign_statement(cbor2.dumps(payload, canonical=True), signer, cty=o.cty or HISTORY_SEAL_CTY)
    ).decode()

    m["signingPublicKeys"] = {classical.kid: classical.public_key, pq.kid: pq.public_key}
    m["signingKeyWindows"] = {
        classical.kid: {"activatedAt": ms(T0), "retiredAt": ms(RETIRED)},
        pq.kid: {"activatedAt": ms(SUCCEEDED), "retiredAt": None},
    }
    m["signingKeyStatements"] = {
        classical.kid: [
            pub(statement("genesis", classical, signers=[classical], activated_at=T0), "2026-09-01T00:00:00.000100Z"),
            pub(closure, "2026-12-05T00:00:00.000100Z"),
        ],
        pq.kid: [
            pub(
                statement("succession", pq, endorser=classical, signers=[classical, pq], activated_at=SUCCEEDED),
                "2026-12-04T00:00:00.000100Z",
            )
        ],
    }
    m["historySeals"] = [
        {
            "id": seal_id,
            "retiredKeyId": classical.kid,
            "signingKeyId": signer.kid,
            "treeSize": len(leaves),
            "rootHash": root.hex(),
            "coseSign1": cose_sign1,
            "createdAt": "2026-12-05T00:00:00.000200Z",
            "proof": None
            if o.omit_chain
            else {
                "leaf": {"chainKey": record_id, "chainPosition": tip, "entryHash": leaf_hash},
                "leafIndex": 1,
                "auditPath": [h.hex() for h in merkle_path(leaves, 1)],
            },
        }
    ]
    return Built(exp, classical, pq, seal_id)


def verify(b: Built, pin: TestKey | None = None):
    return verify_export(b.exp, trust_anchors=[f"sha256:{(pin or b.pq).digest}"])


# --- entries a classical key signed, held to the history seal ---


def test_a_sealed_chain_verifies_and_reads_trusted_from_the_ml_dsa_pin() -> None:
    result = verify(sealed())
    assert result.broken_at is None
    assert result.valid
    assert result.verdict == "trusted"
    assert result.history_seal.to_json() == {"sealed": 3, "unsealed": 0, "unsealedKeys": []}
    assert result.optional_checks["history_seal"] == "applied"
    assert result.key_trust.findings == []
    assert all(e.history_seal == "sealed" for e in result.entries)


def test_a_walk_pinned_to_the_classical_key_reaches_no_ml_dsa_key_so_it_is_held_to_no_seal() -> None:
    # Another build's key: nothing in this export is anchored by it.
    assert verify(sealed(), sealed().classical).verdict != "trusted"
    b = sealed()
    own = verify(b, b.classical)
    assert own.optional_checks["history_seal"] == "skipped_no_input"
    assert own.history_seal.sealed == 0


def test_a_pin_on_the_classical_key_from_before_the_move_to_ml_dsa_reads_unanchored_and_names_the_key_to_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed()
    both = verify_export(b.exp, trust_anchors=[f"sha256:{b.classical.digest}", f"sha256:{b.pq.digest}"])
    assert both.broken_at is None
    assert both.verdict == "trusted"
    stale = verify(b, b.classical)
    assert stale.key_trust.successor_pins == [f"sha256:{b.pq.digest}"]
    assert stale.valid is False
    assert stale.pin_predates_successors
    assert stale.verdict == "unanchored"
    assert stale.key_trust.to_json()["successorPins"] == [f"sha256:{b.pq.digest}"]

    # The CLI: the not-anchored headline with the stale-pin sentence, exit 3;
    # both pins, exit 0; the JSON report says unanchored and names the key.
    target = tmp_path / "export.json"
    target.write_text(json.dumps(b.exp))
    assert run_cli([str(target), "--trust-anchor", f"sha256:{b.classical.digest}"]) == 3
    out = capsys.readouterr().out
    assert "FAIL" not in out.splitlines()[0]
    assert out.splitlines()[0] == "[NOT ANCHORED] AGLedger offline verification (audit-export)"
    assert pin_predates_detail([f"sha256:{b.pq.digest}"]) in " ".join(line.strip() for line in out.splitlines())
    assert "That key is named by the artifact: confirm it is the Server's pin with its operator before pinning it." in out
    assert f"handed to         : sha256:{b.pq.digest} (ML-DSA" in out
    assert "(each follows from the old pin" in out or "(follows from the old pin, as the headline says" in out
    assert "-> A key is retired" not in out  # no tamper remedy for what the old pin explains
    assert run_cli([str(target), "--trust-anchor", f"sha256:{b.classical.digest}", "--report-format", "json"]) == 3
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "unanchored"
    assert report["valid"] is False
    assert report["keyTrust"]["successorPins"] == [f"sha256:{b.pq.digest}"]
    assert (
        run_cli([
            str(target), "--trust-anchor", f"sha256:{b.classical.digest}", "--trust-anchor", f"sha256:{b.pq.digest}"
        ])
        == 0
    )
    capsys.readouterr()


def test_a_stale_pin_does_not_excuse_anything_else_an_altered_entry_under_it_is_still_failed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed()
    b.exp["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
    result = verify(b, b.classical)
    assert len(result.key_trust.successor_pins) == 1
    assert not result.pin_predates_successors
    assert result.verdict == "failed"
    target = tmp_path / "export.json"
    target.write_text(json.dumps(b.exp))
    assert run_cli([str(target), "--trust-anchor", f"sha256:{b.classical.digest}"]) == 1
    capsys.readouterr()


def test_with_no_trust_anchors_nothing_is_held_to_a_seal() -> None:
    b = sealed(SealOpts(sealed_at=2))
    result = verify_export(b.exp)
    assert result.valid
    assert result.verdict == "unanchored"
    assert result.optional_checks["history_seal"] == "skipped_no_input"


def test_an_entry_above_the_sealed_position_fails_exceeded_and_the_ones_below_hold() -> None:
    result = verify(sealed(SealOpts(sealed_at=2)))
    assert not result.valid
    assert result.verdict == "failed"
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (3, "HISTORY_SEAL_EXCEEDED")
    assert result.history_seal.sealed == 2


def test_a_chain_the_seal_has_no_leaf_for_fails_missing_chain() -> None:
    result = verify(sealed(SealOpts(omit_chain=True)))
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "HISTORY_SEAL_MISSING_CHAIN")


def test_entries_rewritten_under_the_classical_key_fail_the_sealed_tip_is_not_the_entry_carried() -> None:
    # What the holder of a broken classical key can do: re-sign the whole chain. The seal names the original tip.
    b = sealed()

    def forge(_i: int, stmt: dict[str, Any]) -> None:
        stmt["forged"] = True

    b.exp["entries"] = resigned_under(b.classical, forge)["entries"]
    result = verify(b)
    assert not result.valid
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "HISTORY_SEAL_INVALID")
    assert "the entry at that position hashes to" in (result.broken_at.detail or "")


def test_a_leaf_that_names_another_entry_hash_does_not_reach_the_signed_root() -> None:
    b = sealed()
    b.exp["exportMetadata"]["historySeals"][0]["proof"]["leaf"]["entryHash"] = "cc" * 32
    result = verify(b)
    assert result.broken_at is not None and result.broken_at.code == "HISTORY_SEAL_INVALID"


def test_a_seal_past_the_end_of_the_export_has_no_entry_to_compare() -> None:
    b = sealed()
    b.exp["entries"].pop()
    b.exp["exportMetadata"]["totalEntries"] = 2
    result = verify(b)
    assert any(e.code == "HISTORY_SEAL_INVALID" for e in result.entries)


def _seal(b: Built) -> dict[str, Any]:
    return b.exp["exportMetadata"]["historySeals"][0]


def _flip_last_bit(b: Built) -> None:
    raw = bytearray(base64.b64decode(_seal(b)["coseSign1"]))
    raw[-1] ^= 1
    _seal(b)["coseSign1"] = base64.b64encode(bytes(raw)).decode()


def _set(path: list[str], value: Any) -> Callable[[Built], None]:
    def apply(b: Built) -> None:
        target: Any = _seal(b)
        for p in path[:-1]:
            target = target[p]
        target[path[-1]] = value

    return apply


def _audit_path_0(b: Built) -> None:
    _seal(b)["proof"]["auditPath"][0] = "dd" * 32


def _filed_for_pq(b: Built) -> None:
    _seal(b)["retiredKeyId"] = b.pq.kid


@pytest.mark.parametrize(
    "tamper",
    [
        pytest.param(_set(["proof", "leaf", "chainKey"], "ffffffff-ffff-4fff-8fff-ffffffffffff"), id="proof-for-another-chain"),
        pytest.param(_set(["proof", "leafIndex"], 3), id="leaf-index-past-the-tree"),
        pytest.param(_audit_path_0, id="wrong-sibling-hash"),
        pytest.param(_set(["rootHash"], "ee" * 32), id="root-hash-not-the-signed-root"),
        pytest.param(_set(["treeSize"], 4), id="tree-size-not-the-signed-one"),
        pytest.param(_filed_for_pq, id="filed-for-another-key"),
        pytest.param(_flip_last_bit, id="signature-bit-flipped"),
    ],
)
def test_a_tampered_seal_or_proof_is_history_seal_invalid(tamper: Callable[[Built], None]) -> None:
    b = sealed()
    tamper(b)
    result = verify(b)
    assert not result.valid
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "HISTORY_SEAL_INVALID")


def _put(name: str, value: Callable[[], Any]) -> Callable[[dict[str, Any]], None]:
    def apply(p: dict[str, Any]) -> None:
        p[name] = value()

    return apply


def _drop_closure(p: dict[str, Any]) -> None:
    del p["closure"]


@pytest.mark.parametrize(
    "opts",
    [
        pytest.param(SealOpts(cty="application/vnd.agledger.batch-head+cbor"), id="another-content-type"),
        pytest.param(SealOpts(edit_seal=_put("leaf", lambda: "sha256")), id="another-leaf-format"),
        pytest.param(SealOpts(edit_seal=_put("seal", lambda: str(uuid.uuid4()))), id="another-seal-id"),
        pytest.param(SealOpts(edit_seal=_drop_closure), id="no-closure"),
        pytest.param(SealOpts(edit_seal=_put("closure", lambda: "ab" * 32)), id="closure-digest-no-counted-closure-has"),
        pytest.param(SealOpts(edit_seal=_put("extra", lambda: 1)), id="an-extra-member"),
        pytest.param(SealOpts(history=None), id="closure-with-no-history-member"),
        pytest.param(SealOpts(history=lambda h: {**h, "seal": str(uuid.uuid4())}), id="closure-names-another-seal"),
        pytest.param(SealOpts(history=lambda h: {**h, "root": bytes(32)}), id="closure-names-another-root"),
        pytest.param(SealOpts(history=lambda h: {**h, "treeSize": 9}), id="closure-names-another-tree-size"),
    ],
)
def test_a_seal_signed_with_a_wrong_member_is_history_seal_invalid(opts: SealOpts) -> None:
    result = verify(sealed(opts))
    assert not result.valid
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "HISTORY_SEAL_INVALID")


def test_a_seal_that_names_no_closure_decodes_and_says_so() -> None:
    result = verify(sealed(SealOpts(edit_seal=_drop_closure)))
    assert result.broken_at is not None
    assert "names no closure, so nothing ties it to the retirement of" in (result.broken_at.detail or "")


def test_a_seal_a_classical_key_signed_over_itself_seals_nothing() -> None:
    classical_signer = make_key("ES384")
    b = sealed(SealOpts(seal_signer=classical_signer))
    b.exp["exportMetadata"]["signingPublicKeys"][classical_signer.kid] = classical_signer.public_key
    result = verify(b)
    assert result.broken_at is not None and result.broken_at.code == "HISTORY_SEAL_INVALID"


# --- a classical key no seal covers ---


def unretired() -> Built:
    """The transition: the ML-DSA key has succeeded, and the classical key is not retired yet."""
    b = sealed()
    m = b.exp["exportMetadata"]
    m["historySeals"] = []
    m["signingKeyStatements"][b.classical.kid] = [m["signingKeyStatements"][b.classical.kid][0]]
    m["signingKeyWindows"][b.classical.kid] = {"activatedAt": ms(T0), "retiredAt": None}
    return b


def test_an_unsealed_key_reads_valid_never_trusted_and_says_what_seals_it() -> None:
    result = verify(unretired())
    assert result.valid
    assert result.verdict == "unanchored"
    assert result.history_seal.sealed == 0
    assert result.history_seal.unsealed == 3
    assert len(result.history_seal.unsealed_keys) == 1
    assert "Retire it on the Server and take the export again" in result.history_seal.unsealed_keys[0].detail
    assert all(e.valid for e in result.entries)
    assert all(e.history_seal == "unsealed" for e in result.entries)


def test_a_closure_stripped_from_the_export_reads_the_same_as_a_key_not_yet_retired() -> None:
    # Key statements are the holder's word: leaving the closure and the seal out must not read trusted.
    b = sealed()
    m = b.exp["exportMetadata"]
    m["historySeals"] = []
    m["signingKeyStatements"][b.classical.kid] = [m["signingKeyStatements"][b.classical.kid][0]]
    m["signingKeyWindows"][b.classical.kid] = {"activatedAt": ms(T0), "retiredAt": None}
    assert verify(b).verdict == "unanchored"


def test_a_seal_stripped_while_its_closure_stays_is_unsealed_not_trusted() -> None:
    b = sealed()
    b.exp["exportMetadata"]["historySeals"] = []
    result = verify(b)
    assert result.valid
    assert result.verdict == "unanchored"
    assert "no history seal written at or after" in result.history_seal.unsealed_keys[0].detail


# --- a classical key retired before any seal is held to the next seal ---


def with_older_key(opts: SealOpts | None = None) -> Built:
    """Entries under ``old``, which the sealed classical key succeeded and
    retired before the ML-DSA key existed."""
    old = make_key("Ed25519")
    b = sealed(replace(opts or SealOpts(), entries_under=old))
    m = b.exp["exportMetadata"]
    m["signingPublicKeys"][old.kid] = old.public_key
    m["signingKeyWindows"][old.kid] = {"activatedAt": ms(T0), "retiredAt": "2026-12-03T12:00:00.000Z"}
    succ = statement(
        "succession", b.classical, endorser=old, signers=[old, b.classical], activated_at="2026-12-03T10:00:00.000000Z"
    )
    close_old = statement(
        "closure", old, endorser=b.classical, signers=[b.classical], activated_at=T0, retired_at="2026-12-03T12:00:00.000000Z"
    )
    m["signingKeyStatements"][old.kid] = [
        pub(statement("genesis", old, signers=[old], activated_at=T0), "2026-09-01T00:00:00.000050Z"),
        pub(close_old, "2026-12-03T12:00:00.000100Z"),
    ]
    # The sealed classical key is admitted by the older one, not by a genesis.
    m["signingKeyStatements"][b.classical.kid] = [
        pub(succ, "2026-12-03T10:00:00.000100Z"),
        m["signingKeyStatements"][b.classical.kid][1],
    ]
    m["signingKeyWindows"][b.classical.kid] = {"activatedAt": "2026-12-03T10:00:00.000Z", "retiredAt": ms(RETIRED)}
    return b


def test_entries_under_an_older_classical_key_are_sealed_by_the_seal_of_the_key_that_followed_it() -> None:
    result = verify(with_older_key())
    assert result.broken_at is None
    assert result.valid
    assert result.verdict == "trusted"
    assert result.history_seal.to_json() == {"sealed": 3, "unsealed": 0, "unsealedKeys": []}


def test_and_fail_past_the_position_that_seal_names() -> None:
    b = with_older_key(SealOpts(sealed_at=1))
    result = verify(b)
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (2, "HISTORY_SEAL_EXCEEDED")
    assert b.seal_id in (result.broken_at.detail or "")


# --- a Server that signs with a classical key throughout writes no seal and is held to none ---


def test_a_classical_server_reads_trusted_with_no_seal() -> None:
    k = make_key("Ed25519")
    exp = resigned_under(k)
    m = exp["exportMetadata"]
    m.pop("checkpointEvidence", None)
    m["signingPublicKeys"] = {k.kid: k.public_key}
    m["signingKeyWindows"] = {k.kid: {"activatedAt": ms(T0), "retiredAt": None}}
    m["signingKeyStatements"] = {
        k.kid: [pub(statement("genesis", k, signers=[k], activated_at=T0), "2026-09-01T00:00:00.000100Z")]
    }
    result = verify_export(exp, trust_anchors=[f"sha256:{k.digest}"])
    assert result.valid
    assert result.verdict == "trusted"
    assert result.optional_checks["history_seal"] == "skipped_no_input"
    assert len(json.loads(VALID.read_text())["entries"]) == 3


def test_the_export_is_not_edited_by_verification() -> None:
    b = sealed()
    before = copy.deepcopy(b.exp)
    verify(b)
    assert b.exp == before
