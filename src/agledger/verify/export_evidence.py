"""The signed evidence an export carries beside its chain: the record's latest
checkpoint (``exportMetadata.checkpointEvidence.checkpoint``) and, on a
``?receipts=true`` export, one SCITT Receipt per entry (``integrity.receipt``).

A checkpoint is what holds a chain's length: a chain cut from the end still
links and verifies entry by entry, and the counts the export states are
unsigned. The embedded checkpoint is held to the same checks, in the same
order and under the same codes, as a dump's ``vault_checkpoints`` row, with its
key resolved through the same registry (and trust walk) as the entries.
Mirrors ``export-evidence.ts`` in ``@agledger/verify-core``: the codes and the
detail strings are the same.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any, cast

from agledger.verify._base64 import b64decode_lenient
from agledger.verify.anchors import VAULT_CHECKPOINT_PREDICATE_TYPE, place_signed_iat
from agledger.verify.failures import FailureCode
from agledger.verify.verify_dump import (
    _MISSING,  # pyright: ignore[reportPrivateUsage]
    UNSIGNED_KID_SENTINEL,
    _decode_signed_claim,  # pyright: ignore[reportPrivateUsage]
    _same,  # pyright: ignore[reportPrivateUsage]
    _shown,  # pyright: ignore[reportPrivateUsage]
    _SignedClaim,  # pyright: ignore[reportPrivateUsage]
    _uuid_subject_digest,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.verify_export import (
    BrokenAt,
    CheckApplicability,
    CheckpointEvidenceReport,
    KeyCache,
    ReceiptCounts,
    RegisteredKey,
    cbor_whole,
    decode_cose_kid,
    decode_cose_parts,
    distrust_accounts,
    js_text,
    verify_cose_sign1,
    verify_org_read_inclusion,
    written_while_signing,
)


def _bytes_or_empty(value: object) -> bytes:
    return b64decode_lenient(value) if isinstance(value, str) else b""


def _is_safe_positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 2**53 - 1


def _key_verdict(key_id: str, key: RegisteredKey, label: str) -> tuple[FailureCode, str] | None:
    if key.trust == "unanchored":
        return (
            "CHECKPOINT_KEY_UNANCHORED",
            f"{label}: key {key_id} is published with the export, but no signed key statement links it to a trust anchor.",
        )
    if key.trust == "undecided":
        return (
            "CHAIN_UNSUPPORTED_ALGORITHM",
            (
                f"{label}: the signature could NOT BE CHECKED. Key {key_id} is reached only through a key statement "
                "signed under an algorithm this host cannot compute."
            ),
        )
    return None


def _range_member(predicate: Mapping[str, Any], name: str) -> object:
    """``predicate.range?.[name]``: undefined unless range is an object holding it."""
    rng = predicate.get("range")
    if not isinstance(rng, Mapping):
        return _MISSING
    return cast("Mapping[str, Any]", rng).get(name, _MISSING)


def _first_disagreement(fields: list[tuple[str, object, object]]) -> str | None:
    for name, signed, row in fields:
        if not _same(signed, row):
            return f"the signed {name} {_shown(signed)} is not the row's {_shown(row)}"
    return None


def verify_export_checkpoint(
    record_id: object,
    evidence: object,
    entries: Sequence[tuple[object, object]],
    keys: KeyCache,
    signing_since: str | None,
) -> tuple[CheckApplicability, CheckpointEvidenceReport, BrokenAt | None]:
    """Hold the chain to the checkpoint the export embeds. ``entries`` is each
    entry's (chain position, payload hash). Returns the check's applicability,
    the report and the finding, if any. Mirrors verify-core
    ``verifyExportCheckpoint``."""
    absent: tuple[CheckApplicability, CheckpointEvidenceReport, BrokenAt | None] = (
        "skipped_no_input",
        CheckpointEvidenceReport(),
        None,
    )
    if evidence is None:
        return absent

    def fail(position: int, code: FailureCode, detail: str) -> tuple[CheckApplicability, CheckpointEvidenceReport, BrokenAt | None]:
        return "applied", CheckpointEvidenceReport(position=position, state="failed"), BrokenAt(position, code, detail)

    if not isinstance(evidence, Mapping):
        return fail(0, "CHECKPOINT_CLAIM_MISMATCH", "exportMetadata.checkpointEvidence is not an object.")
    ev = cast("Mapping[str, Any]", evidence)
    cp_raw = ev.get("checkpoint")
    if cp_raw is None:
        coverage = ev.get("coverage", _ABSENT)
        if coverage is not _ABSENT and coverage != "no_checkpoint":
            return fail(
                0,
                "CHECKPOINT_ROW_MISSING",
                f"checkpointEvidence states coverage {json.dumps(coverage)} but embeds no checkpoint.",
            )
        return absent
    if not isinstance(cp_raw, Mapping) or not _is_safe_positive_int(cast("Mapping[str, Any]", cp_raw).get("chainPosition")):
        return fail(0, "CHECKPOINT_CLAIM_MISMATCH", "checkpointEvidence.checkpoint carries no positive integer chainPosition.")
    cp = cast("Mapping[str, Any]", cp_raw)
    at = cast("int", cp["chainPosition"])
    label = f"Checkpoint at position {at}"
    if "chainKey" in ev and ev["chainKey"] != record_id:
        return fail(
            at,
            "CHECKPOINT_CLAIM_MISMATCH",
            f"{label}: checkpointEvidence.chainKey {json.dumps(ev['chainKey'])} is not this export's record {js_text(record_id)}.",
        )
    entry = next((e for e in entries if _same(e[0], at)), None)
    if entry is None:
        return fail(
            at,
            "CHECKPOINT_ROW_MISSING",
            f"{label}: the export holds no entry at that position (it holds {len(entries)}), so entries the checkpoint signs were cut.",
        )
    tip_raw = cp.get("chainTipHash")
    tip = tip_raw[len("sha256:") :] if isinstance(tip_raw, str) and tip_raw.startswith("sha256:") else None
    if tip is None or not _same(entry[1], tip):
        return fail(
            at,
            "CHECKPOINT_HASH_MISMATCH",
            f"{label}: chainTipHash {json.dumps(tip_raw)} is not the payloadHash of the entry there.",
        )
    data = _bytes_or_empty(cp.get("coseSign1"))
    if "coseSign1Sha256" in cp and cp["coseSign1Sha256"] != hashlib.sha256(data).hexdigest():
        return fail(at, "CHECKPOINT_CLAIM_MISMATCH", f"{label}: coseSign1Sha256 is not the sha256 of coseSign1.")
    key_id = cp.get("signingKeyId")
    created_at = cp.get("createdAt")
    # Set aside before the claim is read, as the dump does: a row signed by a
    # distrusted key the walk accounts for is never evidence.
    if key_id is not None:
        held = keys.entry(str(key_id))
        if held is not None and distrust_accounts(held, created_at) and verify_cose_sign1(data, held) == "ok":
            return "applied", CheckpointEvidenceReport(position=at, state="accounted"), None
    claim = _decode_signed_claim(data)
    disagreement = (
        "cose_sign1 does not decode as a signed AGLedger claim"
        if claim is None
        else _first_disagreement(
            [
                ("predicateType", claim.predicate_type, VAULT_CHECKPOINT_PREDICATE_TYPE),
                ("position", claim.position, at),
                ("count", claim.predicate.get("count", _MISSING), at),
                ("range.start", _range_member(claim.predicate, "start"), 1),
                ("range.end", _range_member(claim.predicate, "end"), at),
                ("chain_tip_hash", claim.predicate.get("chain_tip_hash"), f"sha256:{tip}"),
                ("subject digest", claim.subject_sha256, _uuid_subject_digest(record_id)),
                ("kid", claim.kid, UNSIGNED_KID_SENTINEL if key_id is None else key_id),
            ]
        )
    )
    if disagreement is not None:
        return fail(at, "CHECKPOINT_CLAIM_MISMATCH", f"{label}: checkpoint claim does not match its row: {disagreement}")
    if key_id is None:
        if written_while_signing(created_at, signing_since):
            return fail(
                at,
                "CHECKPOINT_UNSIGNED",
                f"{label}: checkpoint has no signingKeyId but was written {js_text(created_at)}, at or after the "
                f"earliest signing key activation {js_text(signing_since)}",
            )
        return "applied", CheckpointEvidenceReport(position=at, state="unsigned"), None
    kid = str(key_id)
    key = keys.entry(kid)
    if key is None:
        return fail(
            at,
            "CHAIN_SIGNATURE_MISSING_KEY",
            f'{label}: checkpoint signingKeyId "{kid}" is not among the keys this verification holds.',
        )
    keyed = _key_verdict(kid, key, label)
    if keyed is not None:
        return fail(at, keyed[0], keyed[1])
    outcome = verify_cose_sign1(data, key)
    if outcome != "ok":
        if outcome == "unsupported-key-algorithm":
            return fail(
                at,
                "CHAIN_UNSUPPORTED_ALGORITHM",
                f"{label}: this checkpoint's signature could NOT BE CHECKED: key {kid} commits to an algorithm this host cannot compute.",
            )
        return fail(at, "CHECKPOINT_SIGNATURE_INVALID", f"{label}: checkpoint COSE_Sign1 signature does not verify ({outcome})")
    # Placed by the iat it signs, with the Server's clock-skew allowance at
    # each edge: the row's createdAt is unsigned.
    placed = place_signed_iat(kid, key, cast("_SignedClaim", claim).iat, "Checkpoint")
    if placed.placement in ("inside", "accounted"):
        return "applied", CheckpointEvidenceReport(position=at, state="verified"), None
    if placed.placement == "not-yet-active":
        return fail(at, "CHECKPOINT_KEY_NOT_YET_ACTIVE", f"{label}: {placed.detail}")
    if placed.placement == "expired":
        return fail(at, "CHECKPOINT_KEY_EXPIRED", f"{label}: {placed.detail}")
    return fail(at, "CHAIN_MALFORMED_ENTRY", f"{label}: {placed.detail}")


_ABSENT: Any = object()

_COSE_HEADER_VDP = 396
_VDP_INCLUSION_PROOF_KEY = -1


def _receipt_proof(receipt: bytes) -> tuple[int, int, list[bytes]] | None:
    """(tree size, leaf index, audit path) from a Receipt's unprotected VDP
    (label 396, key -1), or ``None``. Mirrors verify-core
    ``extractReceiptInclusionProof``."""
    if not receipt or receipt[0] != 0xD2:
        return None
    try:
        decoded: object = cbor_whole(receipt[1:])
    except Exception:
        return None
    if not isinstance(decoded, list) or len(cast("list[object]", decoded)) != 4:
        return None
    unprotected = cast("list[object]", decoded)[1]
    if not isinstance(unprotected, Mapping):
        return None
    vdp = cast("Mapping[object, object]", unprotected).get(_COSE_HEADER_VDP)
    if not isinstance(vdp, Mapping):
        return None
    proof = cast("Mapping[object, object]", vdp).get(_VDP_INCLUSION_PROOF_KEY)
    if not isinstance(proof, list) or len(cast("list[object]", proof)) != 3:
        return None
    tree_size, leaf_index, path = cast("list[object]", proof)
    if isinstance(tree_size, bool) or not isinstance(tree_size, int):
        return None
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        return None
    if not isinstance(path, list):
        return None
    segments: list[bytes] = []
    for seg in cast("list[object]", path):
        if not isinstance(seg, bytes):
            return None
        segments.append(seg)
    return tree_size, leaf_index, segments


def _verify_receipt(receipt: bytes, statement: bytes, key: RegisteredKey) -> str:
    """Mirrors verify-core ``verifyReceipt``: ``ok``, ``decode-fail``,
    ``signature-invalid``, ``root-mismatch`` or ``unsupported-algorithm``."""
    parts = decode_cose_parts(receipt)
    if parts is None:
        return "decode-fail"
    outcome = verify_cose_sign1(receipt, key)
    if outcome == "unsupported-key-algorithm":
        return "unsupported-algorithm"
    if outcome != "ok":
        return "signature-invalid"
    proof = _receipt_proof(receipt)
    if proof is None:
        return "decode-fail"
    tree_size, leaf_index, path = proof
    leaf = hashlib.sha256(b"\x00" + statement).hexdigest()
    root = parts[1]
    if len(root) != 32 or any(len(p) != 32 for p in path):
        return "root-mismatch"
    ok = verify_org_read_inclusion(leaf, leaf_index, tree_size, [p.hex() for p in path], root.hex())
    return "ok" if ok else "root-mismatch"


def verify_export_receipts(
    entries: Sequence[tuple[object, object, object]],
    keys: KeyCache,
) -> tuple[CheckApplicability, ReceiptCounts, BrokenAt | None]:
    """Verify every Receipt a ``?receipts=true`` export carries. ``entries``
    is each entry's (chain position, coseSign1, receipt), in export order.
    Mirrors verify-core ``verifyExportReceipts``."""
    carrying = [e for e in entries if e[2] is not None and e[2] is not _ABSENT]
    counts = ReceiptCounts(present=len(carrying))
    if not carrying:
        return "skipped_no_input", counts, None

    def fail(position: object, detail: str, code: FailureCode = "RECEIPT_INVALID") -> tuple[CheckApplicability, ReceiptCounts, BrokenAt | None]:
        return "applied", counts, BrokenAt(cast("int", position), code, detail)

    for position, cose_sign1, receipt_raw in entries:
        at = js_text(position)
        if receipt_raw is None or receipt_raw is _ABSENT:
            return fail(
                position,
                f"Entry {at} carries no receipt while {len(carrying)} other entries of this export do; the Server "
                "issues one for every entry or for none.",
            )
        if not isinstance(receipt_raw, str) or not isinstance(cose_sign1, str):
            return fail(position, f"Entry {at}: receipt is not base64 text.")
        receipt = b64decode_lenient(receipt_raw)
        kid = decode_cose_kid(receipt)
        if kid is None:
            return fail(position, f"Entry {at}: receipt does not decode as a COSE_Sign1 with a kid.")
        key = keys.entry(kid)
        if key is None:
            return fail(
                position,
                f'Entry {at}: receipt kid "{kid}" is not among the keys this verification holds.',
                "CHAIN_SIGNATURE_MISSING_KEY",
            )
        keyed = _key_verdict(kid, key, f"Entry {at} receipt")
        if keyed is not None:
            return fail(position, keyed[1], "RECEIPT_INVALID" if keyed[0] == "CHECKPOINT_KEY_UNANCHORED" else keyed[0])
        proof = _receipt_proof(receipt)
        pos = position if isinstance(position, int) and not isinstance(position, bool) else None
        if proof is None or pos is None or proof[1] != pos - 1 or proof[0] > len(entries) or proof[0] < pos:
            shown_leaf = "none" if proof is None else str(proof[1])
            shown_size = "?" if proof is None else str(proof[0])
            expect_leaf = js_text(pos - 1) if pos is not None else "NaN"
            return fail(
                position,
                f"Entry {at}: receipt names leaf {shown_leaf} of a {shown_size}-leaf tree, not leaf {expect_leaf} "
                f"of this {len(entries)}-entry chain.",
            )
        outcome = _verify_receipt(receipt, b64decode_lenient(cose_sign1), key)
        if outcome == "unsupported-algorithm":
            return fail(
                position,
                f"Entry {at}: this receipt's signature could NOT BE CHECKED: key {kid} commits to an algorithm this host cannot compute.",
                "CHAIN_UNSUPPORTED_ALGORITHM",
            )
        if outcome != "ok":
            return fail(position, f"Entry {at}: receipt does not verify ({outcome}).")
        counts.verified += 1
    return "applied", counts, None


def receipt_of(entry: Mapping[str, Any]) -> object:
    """An export entry's ``integrity.receipt``, or the absent marker."""
    integrity = entry.get("integrity")
    if not isinstance(integrity, Mapping):
        return _ABSENT
    return cast("Mapping[str, Any]", integrity).get("receipt", _ABSENT)
