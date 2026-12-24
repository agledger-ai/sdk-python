"""The cross-party read log as the Server serves it over its API, verified
offline: the signed tree heads of ``GET /v1/audit/org-reads/checkpoints`` and
``GET /v1/audit/org-reads/checkpoints/{id}`` (the cosign response included),
the inclusion proofs of ``GET /v1/audit/org-reads/checkpoints/{id}/proof``,
and the leaves of ``GET /v1/audit/org-reads``.

Each tree head is a COSE_Sign1 envelope over a vault-checkpoint in-toto
Statement: the RFC 9162 Merkle root over leaves [0, treeSize) as subject and
as ``chain_tip_hash``, the tree size as chain position and ``count``, the
range 0 to treeSize - 1, the org as CWT ``sub``, the time as CWT ``iat``, and
the signing key as the protected-header kid. Every one of those is held to the
field the document serves beside it, under the codes a dump's read log is held
to (TENANT_CHECKPOINT_*), and the signature is verified under a key resolved
and walked from the caller's anchors as :func:`~agledger.verify.verify_export`
resolves an export's keys.

A leaf as the API lists it carries its leaf hash and the columns of its row,
not the envelope that hash is taken over, so its columns are bound to nothing
signed: what a listing establishes is the leaf hashes. A leaf as a dump's
``org_admin_reads`` row carries the envelope (``cose_sign1``), and is held to
it as the dump verifier holds it (TENANT_READ_*).

Every input may be the parsed JSON the Server served or the typed response the
client returns for it (``client.audit.org_reads_checkpoints``'s ``get``,
``list``, ``cosign``, ``proof`` and ``list_reads``), read under its wire names
with only the fields the response carried. Mirrors verify-core's
``read-log.ts``: the checks, their order, the details and the result fields.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from pydantic import BaseModel

from agledger.verify._host_refusal import (
    assuming,
    has_computable_anchor,
    holds_with_host_refusals_verified,
    host_refused,
    recording_host_refusals,
)
from agledger.verify.anchors import (
    KEY_WINDOW_CLOCK_SKEW_SECONDS,
    VAULT_CHECKPOINT_PREDICATE_TYPE,
    js_json,
    js_number,
)
from agledger.verify.failures import FailureCode
from agledger.verify.key_statements import (
    DistrustedKey,
    KeyTrustReport,
    Verdict,
    is_unverifiable,
    parse_trust_anchors,
    pin_not_met,
    pin_predates_successors,
    pin_reaches_no_key,
    rfc3339_ms,
    settle_key_trust,
)
from agledger.verify.types import Uncomputable
from agledger.verify.verify_dump import (
    _MISSING,  # pyright: ignore[reportPrivateUsage]
    UNSIGNED_KID_SENTINEL,
    _decode_signed_claim,  # pyright: ignore[reportPrivateUsage]
    _same,  # pyright: ignore[reportPrivateUsage]
    _SignedClaim,  # pyright: ignore[reportPrivateUsage]
    _uuid_subject_digest,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    KeyAlgorithm,
    RegisteredKey,
    SuppliedKeyContext,
    _extract_actor_claim,  # pyright: ignore[reportPrivateUsage]
    _host_computes_key,  # pyright: ignore[reportPrivateUsage]
    _load_der_public_key,  # pyright: ignore[reportPrivateUsage]
    _resolve_key_algorithm,  # pyright: ignore[reportPrivateUsage]
    _runtime_can_compute,  # pyright: ignore[reportPrivateUsage]
    _runtime_refused_key,  # pyright: ignore[reportPrivateUsage]
    _verify_signature_bytes,  # pyright: ignore[reportPrivateUsage]
    _with_consequences,  # pyright: ignore[reportPrivateUsage]
    decode_cose_parts,
    host_runtime_of,
    iso_of_iat,
    org_read_leaf_hash,
    org_read_merkle_root,
    place_in_key_window,
    safe_int,
    strict_eq,
    supplied_key_context,
    uncomputable_algorithms,
    verify_cose_sign1,
    verify_org_read_inclusion,
    written_while_signing,
)

__all__ = [
    "READ_LOG_STAMP_SKEW_SECONDS",
    "OrgReadCheckpointReport",
    "OrgReadCosignatureReport",
    "OrgReadCosignerKey",
    "OrgReadDocumentKind",
    "OrgReadFinding",
    "OrgReadHeldTo",
    "OrgReadLeafReport",
    "OrgReadLeaves",
    "OrgReadListedCheckpoint",
    "VerifyOrgReadCheckpointResult",
    "VerifyOrgReadLogResult",
    "VerifyOrgReadProofResult",
    "org_read_document_kind",
    "read_log_stamp_disagreement",
    "verify_org_read_checkpoint",
    "verify_org_read_log",
    "verify_org_read_proof",
]

#: Which read-log document a value is (see :func:`org_read_document_kind`).
OrgReadDocumentKind = Literal[
    "org-read-checkpoint", "org-read-checkpoints", "org-read-proof", "org-read-entries", "org-read-entry"
]

_UNSUPPORTED: FailureCode = "CHAIN_UNSUPPORTED_ALGORITHM"
_HEX64 = re.compile(r"[0-9a-f]{64}")
#: No previous leaf in the leaves given to link a leaf's claim to.
_NO_LINK: Any = object()


# --- Results ---


@dataclass(frozen=True)
class OrgReadCosignerKey:
    """A witness key: ``public_key`` is SPKI DER, base64, of an Ed25519, ES256,
    ES384 or ML-DSA key; ``key_id`` is matched against a checkpoint's
    ``witnessKeyId`` exactly. Mirrors verify-core ``OrgReadCosignerKey``."""

    key_id: str
    public_key: str


@dataclass(frozen=True)
class OrgReadFinding:
    """A finding, and where it sits: a tree head by its tree size, a leaf by
    its index. Mirrors verify-core ``OrgReadFinding``."""

    code: FailureCode
    detail: str
    tree_size: int | None = None
    leaf_index: int | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "detail": self.detail}
        if self.tree_size is not None:
            out["treeSize"] = self.tree_size
        if self.leaf_index is not None:
            out["leafIndex"] = self.leaf_index
        return out


CosignatureState = Literal["absent", "verified", "no_key", "failed", "not_checked"]


@dataclass(frozen=True)
class OrgReadCosignatureReport:
    """What a witness co-signature showed. ``absent``: the checkpoint carries
    none. ``verified``: it verifies under the key ``cosigner_keys`` gives for
    its ``witnessKeyId``. ``no_key``: no key was given for that id, so it was
    not checked. ``failed``: it does not verify under that key, or was required
    and is missing or unchecked. ``not_checked``: the key's algorithm could not
    be computed here. ``encoding`` is the encoding the signature verified in,
    when it did. Mirrors verify-core ``OrgReadCosignatureReport``."""

    state: CosignatureState
    witness_key_id: str | None
    witness_cosigned_at: str | None
    detail: str
    encoding: Literal["hex", "base64"] | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "state": self.state,
            "witnessKeyId": self.witness_key_id,
            "witnessCosignedAt": self.witness_cosigned_at,
        }
        if self.encoding is not None:
            out["encoding"] = self.encoding
        out["detail"] = self.detail
        return out


CheckpointState = Literal["verified", "unsigned", "failed", "not_checked"]

_NOT_READ = OrgReadCosignatureReport("absent", None, None, "Not read: the tree head failed first.")


@dataclass(frozen=True)
class OrgReadCheckpointReport:
    """What one tree head showed. ``verified``: its claim matches its fields
    and its signature verifies inside its key's window. ``unsigned``: written
    before the install signed, which proves nothing about who wrote it.
    ``failed``: a finding. ``not_checked``: its signature could not be computed
    here. ``signed_iat`` is the signed CWT iat in whole seconds, or None when
    the claim does not decode. Mirrors verify-core ``OrgReadCheckpointReport``."""

    id: str | None
    org_id: str | None
    tree_size: int | None
    root_hash: str | None
    signing_key_id: str | None
    signed_iat: int | float | None
    state: CheckpointState
    cosignature: OrgReadCosignatureReport

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "orgId": self.org_id,
            "treeSize": self.tree_size,
            "rootHash": self.root_hash,
            "signingKeyId": self.signing_key_id,
            "signedIat": self.signed_iat,
            "state": self.state,
            "cosignature": self.cosignature.to_json(),
        }


@dataclass(frozen=True)
class OrgReadListedCheckpoint(OrgReadCheckpointReport):
    """One tree head of a walk, against the leaves the walk holds.
    ``leaves``: ``root_recomputed`` when the walk holds leaves 0 to
    treeSize - 1 and their root is the signed one, ``root_mismatch`` when it is
    not, ``not_comparable`` when the walk does not hold all of those leaves (or
    the tree head failed first). ``source`` names where it was read. Mirrors
    verify-core ``OrgReadListedCheckpoint``."""

    source: str = ""
    leaves: Literal["root_recomputed", "root_mismatch", "not_comparable"] = "not_comparable"
    detail: str = ""

    def to_json(self) -> dict[str, Any]:
        return {**super().to_json(), "source": self.source, "leaves": self.leaves, "detail": self.detail}


@dataclass(frozen=True)
class OrgReadLeafReport:
    """What the leaf a proof was walked for showed. ``source``: ``envelope``
    for a dump row, whose hash was recomputed from its envelope bytes;
    ``entry`` for a row of ``GET /v1/audit/org-reads``, which carries the hash
    and not the envelope; ``proof`` when no leaf was given and the proof's own
    leafHash was walked. ``signature`` is the leaf's own signature when its
    envelope was given: ``failed`` when it was computed and does not verify,
    or verifies outside its key's window; ``not_checked`` when no envelope was
    given, this host cannot compute it, or the leaf failed before it was
    reached (its bytes do not hash to its leaf hash, its claim does not match
    its row, or its key is not given or not anchored). ``fields_bound`` is True
    when the leaf's columns were held to its signed claim. Mirrors verify-core
    ``OrgReadLeafReport``."""

    leaf_index: int | None
    leaf_hash: str | None
    source: Literal["envelope", "entry", "proof"]
    signature: Literal["verified", "unsigned", "failed", "not_checked"]
    fields_bound: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "leafIndex": self.leaf_index,
            "leafHash": self.leaf_hash,
            "source": self.source,
            "signature": self.signature,
            "fieldsBound": self.fields_bound,
        }


@dataclass(frozen=True)
class OrgReadLeaves:
    """The leaves a walk was given: how many it holds (contiguous from the
    first index), the first and last index, whether the first is 0 (what a
    root can be recomputed from), how many carried their envelope (dump rows),
    and how many of those were signed and verified."""

    held: int
    first_index: int | None
    last_index: int | None
    from_zero: bool
    with_envelope: int
    signed: int

    def to_json(self) -> dict[str, Any]:
        return {
            "held": self.held,
            "firstIndex": self.first_index,
            "lastIndex": self.last_index,
            "fromZero": self.from_zero,
            "withEnvelope": self.with_envelope,
            "signed": self.signed,
        }


@dataclass(frozen=True)
class OrgReadHeldTo:
    """How far the leaves are held by something signed: the largest tree head
    whose root was recomputed from them (``signed_checkpoint``), or
    ``listing`` when none was. Leaves above ``tree_size`` are held by the
    listing alone, which is unsigned."""

    by: Literal["signed_checkpoint", "listing"]
    tree_size: int
    checkpoint_id: str | None
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"by": self.by, "treeSize": self.tree_size, "checkpointId": self.checkpoint_id, "detail": self.detail}


@dataclass(frozen=True)
class _ResultBase:
    #: True when nothing failed. Read ``verdict`` rather than this alone.
    valid: bool
    #: ``trusted``, ``unanchored``, ``unverifiable`` or ``failed``, as every
    #: verifier in this package reads them: ``trusted`` only when a signature
    #: verified under a key the caller's ``trust_anchors`` anchor.
    verdict: Verdict
    uncomputable: Uncomputable
    #: The first finding that is not a check this host or build could not compute.
    broken_at: OrgReadFinding | None
    findings: list[OrgReadFinding]
    key_trust: KeyTrustReport

    def _base_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"valid": self.valid, "verdict": self.verdict, "uncomputable": self.uncomputable.to_json()}
        if self.broken_at is not None:
            out["brokenAt"] = self.broken_at.to_json()
        out["findings"] = [f.to_json() for f in self.findings]
        out["keyTrust"] = self.key_trust.to_json()
        return out


@dataclass(frozen=True)
class VerifyOrgReadCheckpointResult(_ResultBase):
    """What :func:`verify_org_read_checkpoint` found. Mirrors verify-core
    ``VerifyOrgReadCheckpointResult``; :meth:`to_json` gives its JSON shape."""

    checkpoint: OrgReadCheckpointReport

    def to_json(self) -> dict[str, Any]:
        return {**self._base_json(), "checkpoint": self.checkpoint.to_json()}


@dataclass(frozen=True)
class VerifyOrgReadProofResult(_ResultBase):
    """What :func:`verify_org_read_proof` found. ``inclusion`` is
    ``included`` when the path walks the leaf hash at its index to the
    checkpoint's signed root. Mirrors verify-core ``VerifyOrgReadProofResult``."""

    checkpoint: OrgReadCheckpointReport
    leaf: OrgReadLeafReport
    inclusion: Literal["included", "failed"]

    def to_json(self) -> dict[str, Any]:
        return {
            **self._base_json(),
            "checkpoint": self.checkpoint.to_json(),
            "leaf": self.leaf.to_json(),
            "inclusion": self.inclusion,
        }


@dataclass(frozen=True)
class VerifyOrgReadLogResult(_ResultBase):
    """What :func:`verify_org_read_log` found. ``fields_bound`` is True only
    when every leaf carried its envelope: a listing's columns are bound to
    nothing signed. Mirrors verify-core ``VerifyOrgReadLogResult``."""

    org_id: str | None
    leaves: OrgReadLeaves
    checkpoints: list[OrgReadListedCheckpoint]
    held_to: OrgReadHeldTo
    fields_bound: bool

    def to_json(self) -> dict[str, Any]:
        return {
            **self._base_json(),
            "orgId": self.org_id,
            "leaves": self.leaves.to_json(),
            "checkpoints": [c.to_json() for c in self.checkpoints],
            "heldTo": self.held_to.to_json(),
            "fieldsBound": self.fields_bound,
        }


# --- JavaScript's view of a value, for details that read as verify-core's ---


def _s(value: object) -> str:
    """``String(value)``."""
    if value is _UNDEFINED or value is _MISSING:
        return "undefined"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return js_number(value)
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return ",".join("" if v is None else _s(v) for v in cast("Sequence[object]", value))
    return "[object Object]"


def _json(value: object) -> str:
    """``JSON.stringify(value)``, where undefined prints as a template literal prints it."""
    if value is _UNDEFINED or value is _MISSING:
        return "undefined"
    return js_json(value)


def _json_or_null(value: object) -> str:
    """``JSON.stringify(value ?? null)``."""
    return "null" if value is _UNDEFINED or value is _MISSING or value is None else js_json(value)


def _get(m: Mapping[str, Any], key: str) -> Any:
    return m[key] if key in m else _UNDEFINED


def _str_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _plain(value: object) -> object:
    """A typed client response read under its wire names, with only the fields
    the response carried; parsed JSON as it is."""
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return _plain(dump(by_alias=True, exclude_unset=True))
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in cast("Mapping[object, object]", value).items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in cast("Sequence[object]", value)]
    return value


# --- Detection ---


def _is_checkpoint(v: object) -> bool:
    if not isinstance(v, Mapping):
        return False
    m = cast("Mapping[str, Any]", v)
    return isinstance(m.get("coseSign1Base64"), str) and "treeSize" in m and "rootHash" in m


def _is_proof(v: object) -> bool:
    if not isinstance(v, Mapping):
        return False
    m = cast("Mapping[str, Any]", v)
    return (
        isinstance(m.get("path"), list)
        and "leafIndex" in m
        and "leafHash" in m
        and "rootHash" in m
        and "coseSign1Base64" not in m
    )


def _is_entry(v: object) -> bool:
    if not isinstance(v, Mapping):
        return False
    m = cast("Mapping[str, Any]", v)
    return "leafIndex" in m and "leafHash" in m and "recordId" in m


def _is_dump_row(v: object) -> bool:
    if not isinstance(v, Mapping):
        return False
    m = cast("Mapping[str, Any]", v)
    return "leaf_index" in m and "leaf_hash" in m and "cose_sign1" in m


def org_read_document_kind(value: object) -> OrgReadDocumentKind | None:
    """Which read-log document a parsed JSON value (or a typed client
    response) is, or None: ``org-read-checkpoint`` (one tree head, or the
    cosign response), ``org-read-checkpoints`` (a page of the checkpoint
    listing), ``org-read-proof``, ``org-read-entries`` (a page of
    ``GET /v1/audit/org-reads``), ``org-read-entry`` (one row of it, or a
    dump's ``org_admin_reads`` row). Mirrors verify-core ``orgReadDocumentKind``."""
    value = _plain(value)
    if _is_checkpoint(value):
        return "org-read-checkpoint"
    if _is_proof(value):
        return "org-read-proof"
    if _is_entry(value) or _is_dump_row(value):
        return "org-read-entry"
    if isinstance(value, Mapping) and isinstance(cast("Mapping[str, Any]", value).get("data"), list):
        m = cast("Mapping[str, Any]", value)
        rows = cast("list[object]", m["data"])
        if "checkpointing" in m and all(_is_checkpoint(r) for r in rows):
            return "org-read-checkpoints"
        if rows and all(_is_checkpoint(r) for r in rows):
            return "org-read-checkpoints"
        if rows and all(_is_entry(r) or _is_dump_row(r) for r in rows):
            return "org-read-entries"
    return None


# --- Shared judging ---


@dataclass(frozen=True)
class _Context:
    keys: SuppliedKeyContext
    cosigners: dict[str, str]
    require_cosignature: bool


def _context_of(
    fn: str,
    public_keys: PublicKeysInput,
    trust_anchors: str | Sequence[str] | None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None,
    cosigner_keys: object,
    require_cosignature: object,
) -> _Context:
    if not isinstance(require_cosignature, bool):
        raise TypeError(f"{fn}: require_cosignature must be a boolean.")
    return _Context(
        supplied_key_context(fn, public_keys, trust_anchors, distrusted_keys),
        _cosigner_registry(fn, cosigner_keys),
        require_cosignature,
    )


def _refused_or(spki: str) -> KeyAlgorithm | Literal["unparseable", "unrecognized"]:
    """The algorithm a key is, a key this host refused to load included."""
    resolved = _resolve_key_algorithm(spki)  # pyright: ignore[reportPrivateUsage]
    if resolved == "unparseable":
        return _runtime_refused_key(spki) or resolved  # pyright: ignore[reportPrivateUsage]
    return resolved


def _cosigner_registry(fn: str, given: object) -> dict[str, str]:
    out: dict[str, str] = {}
    if given is None:
        return out
    entries: list[tuple[object, object]]
    if isinstance(given, Mapping):
        entries = list(cast("Mapping[object, object]", given).items())
    elif isinstance(given, (list, tuple)):
        entries = []
        for e in cast("Sequence[object]", given):
            if isinstance(e, OrgReadCosignerKey):
                entries.append((e.key_id, e.public_key))
            elif isinstance(e, Mapping):
                m = cast("Mapping[str, object]", e)
                entries.append((m.get("keyId", _UNDEFINED), m.get("publicKey", _UNDEFINED)))
            else:
                entries.append((_UNDEFINED, _UNDEFINED))
    else:
        raise TypeError(
            f"{fn}: cosigner_keys must be {{ [witnessKeyId]: base64 SPKI DER }} or [{{ keyId, publicKey }}]."
        )
    for i, (key_id, public_key) in enumerate(entries):
        if not isinstance(key_id, str) or key_id == "" or not isinstance(public_key, str):
            raise TypeError(f"{fn}: cosigner_keys entry {i} is not {{ keyId: string, publicKey: base64 SPKI DER }}.")
        if _refused_or(public_key) == "unparseable":
            raise TypeError(f"{fn}: cosigner_keys entry {js_json(key_id)} is not a public key (SPKI DER, base64).")
        out[key_id] = public_key
    return out


#: How far before the signed iat the time the Server stamps on a read-log row
#: (``read_at``, ``checkpoint_at``) may fall: the same clock skew a key window
#: allows. The Server signs the claim at its own clock and the database stamps
#: the column when it writes the row, after it signed (a batch read signs
#: every leaf before it writes any), so the stamp may run seconds past the
#: iat and is never earlier, beyond the two clocks' skew. Mirrors verify-core
#: ``READ_LOG_STAMP_SKEW_SECONDS``.
READ_LOG_STAMP_SKEW_SECONDS = KEY_WINDOW_CLOCK_SKEW_SECONDS


def read_log_stamp_disagreement(field: str, signed_iat: object, stamped: object) -> str | None:
    """Hold the time the Server stamped on a read-log row (``read_at`` of a
    leaf, ``checkpointAt`` of a tree head) to the claim's signed iat: the
    stamp is not earlier than the iat by more than
    :data:`READ_LOG_STAMP_SKEW_SECONDS`. The reason it is not held, or None.
    The dump verifier holds a dump's rows to the same rule. Mirrors
    verify-core ``readLogStampDisagreement``."""
    ms = rfc3339_ms(stamped) if isinstance(stamped, str) else None
    if ms is None:
        return f"the served {field} {_json_or_null(stamped)} is not an RFC 3339 instant"
    if not _is_safe_integer_number(signed_iat):
        return f"the signed iat {_json_or_null(signed_iat)} is not a whole number of seconds"
    iat = int(cast("float", signed_iat))
    if ms // 1000 >= iat - READ_LOG_STAMP_SKEW_SECONDS:
        return None
    return (
        f"the served {field} {_s(stamped)} is more than {READ_LOG_STAMP_SKEW_SECONDS} seconds before the signed "
        f"iat {iat} ({iso_of_iat(iat)}), and the Server stamps it when it writes the row, after it signs the claim"
    )


def _is_safe_integer_number(value: object) -> bool:
    """``Number.isSafeInteger``, for an int or a float."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return float(value).is_integer() and abs(value) <= 2**53 - 1


def _first_disagreement(fields: Sequence[tuple[str, object, object]]) -> str | None:
    for name, signed, served in fields:
        if not _same(_missing(signed), _missing(served)):
            return f"the signed {name} {_json_or_null(signed)} is not the served {_json_or_null(served)}"
    return None


def _missing(value: object) -> object:
    """One sentinel for undefined, whichever module's it is."""
    return _MISSING if value is _UNDEFINED else value


def _bytes_of(value: object) -> bytes:
    """``Buffer.from(value, 'base64')`` for a string; no bytes otherwise."""
    if not isinstance(value, str):
        return b""
    from agledger.verify.anchors import _b64_bytes  # pyright: ignore[reportPrivateUsage]

    return _b64_bytes(value)


_HEX_TEXT = re.compile(r"[0-9a-fA-F]+")
_B64_TEXT = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")


def _witness_signature_candidates(text: str) -> list[tuple[Literal["hex", "base64"], bytes]]:
    """The signature bytes a witness's text can denote: hex when it reads as
    hex, base64 (either alphabet) when it reads as that."""
    out: list[tuple[Literal["hex", "base64"], bytes]] = []
    t = text.strip()
    if _HEX_TEXT.fullmatch(t) and len(t) % 2 == 0:
        out.append(("hex", bytes.fromhex(t)))
    if _B64_TEXT.fullmatch(t):
        out.append(("base64", _bytes_of(t.replace("-", "+").replace("_", "/"))))
    return out


def _der_to_raw(sig: bytes, half: int) -> bytes | None:
    """An ECDSA signature in DER (SEQUENCE of two INTEGERs) as raw r||s of
    ``half`` bytes each; None when it is not one."""
    b = sig

    def at_(i: int) -> int | None:
        return b[i] if 0 <= i < len(b) else None

    at = 0
    if at_(at) != 0x30:
        return None
    at += 1
    length = at_(at) or 0
    at += 1
    if length & 0x80:
        n = length & 0x7F
        if n != 1:
            return None
        length = at_(at) or 0
        at += 1
    if at + length != len(b):
        return None
    parts: list[bytes] = []
    for _ in range(2):
        if at_(at) != 0x02:
            return None
        at += 1
        ln = at_(at) or 0
        at += 1
        v = b[at : at + ln]
        at += ln
        while len(v) > half and v[0] == 0:
            v = v[1:]
        if len(v) > half:
            return None
        parts.append(bytes(half - len(v)) + v)
    return b"".join(parts) if at == len(b) else None


_ECDSA_HALF = {"ES256": 32, "ES384": 48}


def _verify_witness_bytes(spki: str, key_alg: KeyAlgorithm, message: bytes, signature: bytes) -> bool:
    try:
        public_key: Any = _load_der_public_key(base64.b64decode(spki))  # pyright: ignore[reportPrivateUsage]
    except (ValueError, binascii.Error, TypeError):
        return False
    except Exception:
        return False
    return _verify_signature_bytes(public_key, key_alg, message, signature) == "ok"  # pyright: ignore[reportPrivateUsage]


@dataclass
class _Cosign:
    report: OrgReadCosignatureReport
    finding: str | None = None
    uncomputable_finding: bool = False
    uncomputable: bool = False


def _judge_cosignature(cp: Mapping[str, Any], envelope: bytes, ctx: _Context) -> _Cosign:
    """Judge a witness co-signature: over the checkpoint's COSE_Sign1 bytes,
    under the key the caller gave for its ``witnessKeyId``. A key whose
    algorithm this host or build cannot compute leaves it ``not_checked``,
    never verified and never failed."""
    witness_key_id = _str_or_none(cp.get("witnessKeyId"))
    witness_cosigned_at = _str_or_none(cp.get("witnessCosignedAt"))
    signature = _str_or_none(cp.get("witnessSignature"))

    def report(state: CosignatureState, detail: str, encoding: Literal["hex", "base64"] | None = None) -> OrgReadCosignatureReport:
        return OrgReadCosignatureReport(state, witness_key_id, witness_cosigned_at, detail, encoding)

    def required(r: OrgReadCosignatureReport, why: str) -> _Cosign:
        if ctx.require_cosignature:
            return _Cosign(
                OrgReadCosignatureReport("failed", r.witness_key_id, r.witness_cosigned_at, r.detail, r.encoding),
                f"{why}, and requireCosignature was given.",
            )
        return _Cosign(r)

    if signature is None and witness_key_id is None:
        return required(
            report("absent", "The checkpoint carries no witness co-signature."),
            "The checkpoint carries no witness co-signature",
        )
    if signature is None or witness_key_id is None:
        detail = (
            "The checkpoint carries one of witnessKeyId and witnessSignature without the other; the Server "
            "stores both together."
        )
        return _Cosign(report("failed", detail), detail)
    key = ctx.cosigners.get(witness_key_id)
    if key is None:
        return required(
            report(
                "no_key",
                f"Co-signed by witness key {js_json(witness_key_id)}, which cosignerKeys does not give, so the "
                "co-signature was not checked.",
            ),
            f"The co-signature is under witness key {js_json(witness_key_id)}, which cosignerKeys does not give",
        )
    alg = _refused_or(key)
    computable = isinstance(alg, KeyAlgorithm) and alg.verifiable and _runtime_can_compute(alg)  # pyright: ignore[reportPrivateUsage]
    # Inside the counterfactual rerun a refused check counts as verified.
    assumed = (
        not computable and isinstance(alg, KeyAlgorithm) and alg.verifiable and host_refused(alg.name)
    )
    if not computable and not assumed:
        name = alg.name if isinstance(alg, KeyAlgorithm) else "an algorithm this build does not recognize"
        which = (
            "this host runtime refused to compute"
            if isinstance(alg, KeyAlgorithm) and alg.verifiable
            else "this verifier build cannot compute"
        )
        detail = (
            f"The co-signature under witness key {js_json(witness_key_id)} could NOT BE CHECKED: its key is {name}, "
            f"which {which}. It is neither verified nor refuted."
        )
        # Required, it is a check this host could not compute: never a pass, never tamper.
        return _Cosign(report("not_checked", detail), detail if ctx.require_cosignature else None,
                       ctx.require_cosignature, True)
    key_alg = cast("KeyAlgorithm", alg)
    for encoding, raw in _witness_signature_candidates(signature):
        half = _ECDSA_HALF.get(key_alg.name)
        forms = [raw] if half is None else [f for f in (raw, _der_to_raw(raw, half)) if f is not None]
        if assumed or any(_verify_witness_bytes(key, key_alg, envelope, f) for f in forms):
            return _Cosign(
                report(
                    "verified",
                    f"The co-signature verifies under witness key {js_json(witness_key_id)} ({key_alg.name}) over "
                    "the checkpoint's COSE_Sign1 bytes.",
                    encoding,
                )
            )
    detail = (
        f"The co-signature does not verify under witness key {js_json(witness_key_id)} ({key_alg.name}) over the "
        "checkpoint's COSE_Sign1 bytes, read as hex or base64."
    )
    return _Cosign(report("failed", detail), detail)


@dataclass
class _CheckpointJudgement:
    report: OrgReadCheckpointReport
    finding: OrgReadFinding | None = None
    #: A further finding on the co-signature, after the tree head's own.
    cosign_finding: OrgReadFinding | None = None
    anchored: int = 0
    uncomputable: int = 0
    #: The signed root, when the claim decoded and matched.
    signed_root: str | None = None


def _with_state(r: OrgReadCheckpointReport, state: CheckpointState,
                cosignature: OrgReadCosignatureReport | None = None) -> OrgReadCheckpointReport:
    return OrgReadCheckpointReport(
        r.id, r.org_id, r.tree_size, r.root_hash, r.signing_key_id, r.signed_iat, state,
        cosignature if cosignature is not None else r.cosignature,
    )


def _judge_checkpoint(cp: Mapping[str, Any], ctx: _Context, label: str) -> _CheckpointJudgement:
    """Hold one tree head to its fields and its key, in the order the dump's
    read log is held: its claim against the fields served beside it, then
    unsigned after signing began, the key and the walk's verdict on it, the
    signature, and the key's window at the time served beside it (held to
    the signed iat by :func:`read_log_stamp_disagreement`)."""
    raw_size = cp.get("treeSize")
    size_int = safe_int(raw_size)
    tree_size = size_int if size_int is not None and size_int >= 0 else None
    root_hash = _str_or_none(cp.get("rootHash"))
    signing_key_id = _str_or_none(cp.get("signingKeyId"))
    envelope = _bytes_of(cp.get("coseSign1Base64"))
    claim: _SignedClaim | None = _decode_signed_claim(envelope)
    base = OrgReadCheckpointReport(
        _str_or_none(cp.get("id")),
        _str_or_none(cp.get("orgId")),
        tree_size,
        root_hash,
        signing_key_id,
        claim.iat if claim is not None else None,
        "failed",
        _NOT_READ,
    )
    at = tree_size if tree_size is not None else 0

    def fail(code: FailureCode, detail: str, uncomputable: int = 0) -> _CheckpointJudgement:
        return _CheckpointJudgement(
            _with_state(base, "not_checked" if code == _UNSUPPORTED else "failed"),
            OrgReadFinding(code, f"{label}: {detail}", tree_size=at),
            uncomputable=uncomputable,
        )

    if tree_size is None:
        return fail(
            "TENANT_CHECKPOINT_CLAIM_MISMATCH",
            f"treeSize {_json_or_null(_get(cp, 'treeSize'))} is not a non-negative integer.",
        )
    if root_hash is None or _HEX64.fullmatch(root_hash) is None:
        return fail(
            "TENANT_CHECKPOINT_CLAIM_MISMATCH",
            f"rootHash {_json_or_null(_get(cp, 'rootHash'))} is not 64 lowercase hex characters.",
        )
    if _get(cp, "signingKeyId") is not None and signing_key_id is None:
        return fail("TENANT_CHECKPOINT_CLAIM_MISMATCH", "signingKeyId is neither a key id nor null.")
    if claim is None:
        disagreement: str | None = "coseSign1Base64 does not decode as a signed AGLedger claim"
    else:
        raw_range = claim.predicate.get("range", _MISSING)
        rng = cast("Mapping[str, Any]", raw_range) if isinstance(raw_range, Mapping) else None

        def in_range(k: str) -> object:
            return rng[k] if rng is not None and k in rng else _MISSING

        disagreement = _first_disagreement(
            [
                ("predicateType", claim.predicate_type, VAULT_CHECKPOINT_PREDICATE_TYPE),
                ("position", claim.position, tree_size),
                ("count", claim.predicate.get("count", _MISSING), tree_size),
                ("range.start", in_range("start"), 0),
                ("range.end", in_range("end"), tree_size - 1 if tree_size > 0 else 0),
                ("chain_tip_hash", claim.predicate.get("chain_tip_hash", _MISSING), f"sha256:{root_hash}"),
                ("subject digest", claim.subject_sha256, root_hash),
                ("kid", claim.kid, signing_key_id if signing_key_id is not None else UNSIGNED_KID_SENTINEL),
                ("sub (the log)", claim.sub, _get(cp, "logId")),
                ("sub (the org)", claim.sub, base.org_id),
            ]
        ) or read_log_stamp_disagreement("checkpointAt", claim.iat, cp.get("checkpointAt"))
    if disagreement is not None:
        return fail(
            "TENANT_CHECKPOINT_CLAIM_MISMATCH", f"the tree head's claim does not match its fields: {disagreement}."
        )
    cosign = _judge_cosignature(cp, envelope, ctx)

    def with_cosign(j: _CheckpointJudgement) -> _CheckpointJudgement:
        j.report = _with_state(j.report, j.report.state, cosign.report)
        j.uncomputable += 1 if cosign.uncomputable else 0
        if cosign.finding is not None:
            j.cosign_finding = OrgReadFinding(
                _UNSUPPORTED if cosign.uncomputable_finding else "TENANT_CHECKPOINT_COSIGNATURE_INVALID",
                f"{label}: {cosign.finding}",
                tree_size=tree_size,
            )
        return j

    checkpoint_at = _get(cp, "checkpointAt")
    if signing_key_id is None:
        if written_while_signing(checkpoint_at, ctx.keys.signing_since):
            return fail(
                "TENANT_CHECKPOINT_UNSIGNED",
                f"the tree head has no signingKeyId but was written {_s(checkpoint_at)}, at or after the earliest "
                f"signing key activation {_s(ctx.keys.signing_since)}.",
            )
        return with_cosign(_CheckpointJudgement(_with_state(base, "unsigned"), signed_root=root_hash))
    key: RegisteredKey | None = ctx.keys.keys.entry(signing_key_id)
    if key is None:
        return fail(
            "CHAIN_SIGNATURE_MISSING_KEY",
            f'signingKeyId "{signing_key_id}" is not among the keys given (publicKeys: the '
            "/v1/verification-keys document).",
        )
    if key.trust == "unanchored":
        return fail(
            "TENANT_CHECKPOINT_KEY_UNANCHORED",
            f"key {signing_key_id} is given, but no signed key statement links it to a trust anchor.",
        )
    # In the order the Server's scan and the dump verifier judge a signed row:
    # a signature that fails on its own bytes, then the key's window at the
    # time served beside it, and only then a signature this host could not
    # compute.
    outcome = verify_cose_sign1(envelope, key)
    if outcome not in ("ok", "unsupported-key-algorithm"):
        return fail(
            "TENANT_CHECKPOINT_SIGNATURE_INVALID",
            f"the tree head's COSE_Sign1 signature does not verify under key {signing_key_id} ({outcome}).",
        )
    placed = place_in_key_window(signing_key_id, key, checkpoint_at, "Tree head")
    if placed.placement == "not-yet-active":
        return fail("TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE", placed.detail or "")
    if placed.placement == "expired":
        return fail("TENANT_CHECKPOINT_KEY_EXPIRED", placed.detail or "")
    if placed.placement == "unplaceable":
        return fail("CHAIN_MALFORMED_ENTRY", placed.detail or "")
    if key.trust == "undecided":
        return fail(
            _UNSUPPORTED,
            f"the signature could NOT BE CHECKED. Key {signing_key_id} is reached only through a key statement "
            "signed under an algorithm this host cannot compute.",
            1,
        )
    if outcome == "unsupported-key-algorithm":
        return fail(
            _UNSUPPORTED,
            f"the tree head's signature could NOT BE CHECKED: key {signing_key_id} commits to an algorithm this "
            "host cannot compute.",
            1,
        )
    return with_cosign(_CheckpointJudgement(_with_state(base, "verified"), anchored=1, signed_root=root_hash))


@dataclass(frozen=True)
class _LeafView:
    """A leaf as the walk and the proof read it, whichever document it came from."""

    index: int | None
    hash: str | None
    org_id: str | None
    source: str
    #: The dump row, when the leaf carried its envelope.
    row: Mapping[str, Any] | None
    #: The listing row, when the leaf came from ``GET /v1/audit/org-reads``.
    entry: Mapping[str, Any] | None


def _leaf_view(raw: object, source: str) -> _LeafView:
    if _is_dump_row(raw):
        m = cast("Mapping[str, Any]", raw)
        return _LeafView(
            safe_int(m.get("leaf_index")), _str_or_none(m.get("leaf_hash")), _str_or_none(m.get("org_id")),
            source, m, None,
        )
    if _is_entry(raw):
        m = cast("Mapping[str, Any]", raw)
        return _LeafView(
            safe_int(m.get("leafIndex")), _str_or_none(m.get("leafHash")), _str_or_none(m.get("orgId")),
            source, None, m,
        )
    raise TypeError(
        f"{source} is not a read-log leaf: a row of GET /v1/audit/org-reads ({{ leafIndex, leafHash, recordId, "
        "... }) or of a dump's org_admin_reads ({ leaf_index, leaf_hash, cose_sign1, ... })."
    )


def _signed_reader(claim: _SignedClaim) -> tuple[str | None, str | None]:
    """The person a leaf signs as ``predicate.on_behalf_of.oidc``, as ``(iss, sub)``."""
    on_behalf_of = claim.predicate.get("on_behalf_of")
    oidc = cast("Mapping[str, Any]", on_behalf_of).get("oidc") if isinstance(on_behalf_of, Mapping) else None
    if not isinstance(oidc, Mapping):
        return None, None
    o = cast("Mapping[str, Any]", oidc)
    return _str_or_none(o.get("iss")), _str_or_none(o.get("sub"))


@dataclass
class _LeafJudgement:
    signature: Literal["verified", "unsigned", "failed", "not_checked"]
    finding: OrgReadFinding | None = None
    anchored: int = 0
    uncomputable: int = 0


#: A leaf failed with one of these had its signature computed, and it did not hold.
_SIGNATURE_FAILED: frozenset[FailureCode] = frozenset(
    {"TENANT_READ_SIGNATURE_INVALID", "TENANT_READ_KEY_NOT_YET_ACTIVE", "TENANT_READ_KEY_EXPIRED"}
)


@dataclass
class _MustSign:
    signed_before: bool = False


def _judge_leaf_envelope(leaf: _LeafView, previous_hash: object, ctx: _Context, must_sign: _MustSign) -> _LeafJudgement:
    """Hold a leaf that carries its envelope to it, as the dump's read log is
    held: the leaf hash recomputed from the envelope bytes, the signed claim
    against the row (position, the previous leaf's hash where the walk holds
    it, record, subject digest, and the read's context, filter, export batch,
    reader key, org and time), the signature and its key's window at the row's
    time, and the signed reader against the row's OIDC columns."""
    row = cast("Mapping[str, Any]", leaf.row)
    i = leaf.index if leaf.index is not None else 0
    label = f"{leaf.source} (leaf {i})"

    # ``failed`` only once the signature was computed: a leaf whose bytes,
    # claim or key fail first never reaches it, and its signature is
    # ``not_checked``.
    def fail(code: FailureCode, detail: str, uncomputable: int = 0) -> _LeafJudgement:
        return _LeafJudgement(
            "failed" if code in _SIGNATURE_FAILED else "not_checked",
            OrgReadFinding(code, f"{label}: {detail}", leaf_index=i),
            uncomputable=uncomputable,
        )

    data = _bytes_of(row.get("cose_sign1"))
    if leaf.hash is None or org_read_leaf_hash(data) != leaf.hash:
        return fail(
            "TENANT_READ_LEAF_HASH_MISMATCH",
            "the RFC 9162 leaf hash of cose_sign1, sha256(0x00 || bytes), is not the leaf_hash served beside it.",
        )
    claim = _decode_signed_claim(data)
    parts = decode_cose_parts(data)
    actor = _extract_actor_claim(parts[0]) if parts is not None else None  # pyright: ignore[reportPrivateUsage]
    raw_traces = claim.predicate.get("traces") if claim is not None else None
    traces: Mapping[str, Any] = cast("Mapping[str, Any]", raw_traces) if isinstance(raw_traces, Mapping) else {}
    raw_caller = row.get("caller_key_id")
    caller_key_id = raw_caller.lower() if isinstance(raw_caller, str) else None
    digest = _uuid_subject_digest(caller_key_id) if caller_key_id is not None else None
    reader_key_id = digest[:32] if digest is not None else None
    raw_org = _get(row, "org_id")
    if claim is None:
        disagreement: str | None = "cose_sign1 does not decode as a signed AGLedger claim"
    else:
        fields: list[tuple[str, object, object]] = [("position", claim.position, i + 1)]
        if previous_hash is not _NO_LINK:
            fields.append(("previous_hash", claim.previous_hash, previous_hash))
        export_signed = traces.get("export_batch_id")
        export_row = row.get("export_batch_id")
        fields.extend(
            [
                ("record_id", claim.predicate.get("record_id", _MISSING), _get(row, "record_id")),
                ("subject digest", claim.subject_sha256, _uuid_subject_digest(row.get("record_id"))),
                ("read_context", traces.get("read_context", _MISSING), _get(row, "read_context")),
                ("filter_applied", traces.get("filter_applied", _MISSING), _get(row, "filter_applied")),
                ("export_batch_id", export_signed, export_row),
                ("reader_key_id", claim.predicate.get("reader_key_id", _MISSING), reader_key_id),
                ("actor key_id", actor[0] if actor is not None else _MISSING, caller_key_id),
            ]
        )
        # An agent's leaf signs the agent as its owner, so its org is not in
        # the signed actor; any other reader's owner is the org the log is of.
        if actor is None or actor[1] != "agent":
            fields.append(
                (
                    "actor owner_id (the org)",
                    actor[2] if actor is not None else _MISSING,
                    raw_org.lower() if isinstance(raw_org, str) else raw_org,
                )
            )
        disagreement = _first_disagreement(fields) or read_log_stamp_disagreement(
            "read_at", claim.iat, row.get("read_at")
        )
    if disagreement is not None:
        return fail("TENANT_READ_CLAIM_MISMATCH", f"the leaf's claim does not match its row: {disagreement}.")
    signed = cast("_SignedClaim", claim)
    oidc_given = "actor_oidc_iss" in row or "actor_oidc_sub" in row
    reader_iss, reader_sub = _signed_reader(signed)
    row_iss, row_sub = row.get("actor_oidc_iss"), row.get("actor_oidc_sub")
    oidc = (
        f"row actor_oidc_iss/sub ({_json_or_null(row_iss)}/{_json_or_null(row_sub)}) is not the person the leaf "
        f"signs as predicate.on_behalf_of.oidc ({_s(reader_iss)}/{_s(reader_sub)})."
        if oidc_given and (not strict_eq(row_iss, reader_iss) or not strict_eq(row_sub, reader_sub))
        else None
    )
    kid = signed.kid
    read_at = _get(row, "read_at")
    if kid == UNSIGNED_KID_SENTINEL:
        why = (
            "follows a signed leaf in the leaves given"
            if must_sign.signed_before
            else f"was written {_s(read_at)}, at or after the earliest signing key activation "
            f"{_s(ctx.keys.signing_since)}"
            if written_while_signing(read_at, ctx.keys.signing_since)
            else None
        )
        if why is not None:
            return fail("TENANT_READ_LEAF_UNSIGNED", f"the leaf is unsigned (kid {UNSIGNED_KID_SENTINEL}) but {why}.")
        judged = _LeafJudgement("unsigned")
    else:
        must_sign.signed_before = True
        key = ctx.keys.keys.entry(kid)
        if key is None:
            return fail(
                "CHAIN_SIGNATURE_MISSING_KEY",
                f'leaf kid "{kid}" is not among the keys given (publicKeys: the /v1/verification-keys document).',
            )
        if key.trust == "unanchored":
            return fail(
                "TENANT_READ_KEY_UNANCHORED",
                f"key {kid} is given, but no signed key statement links it to a trust anchor.",
            )
        outcome = verify_cose_sign1(data, key)
        if outcome not in ("ok", "unsupported-key-algorithm"):
            return fail(
                "TENANT_READ_SIGNATURE_INVALID",
                f"the leaf's COSE_Sign1 signature does not verify under key {kid} ({outcome}).",
            )
        placed = place_in_key_window(kid, key, read_at, "Leaf")
        if placed.placement == "not-yet-active":
            return fail("TENANT_READ_KEY_NOT_YET_ACTIVE", placed.detail or "")
        if placed.placement == "expired":
            return fail("TENANT_READ_KEY_EXPIRED", placed.detail or "")
        if placed.placement == "unplaceable":
            return fail("CHAIN_MALFORMED_ENTRY", placed.detail or "")
        if key.trust == "undecided":
            return fail(
                _UNSUPPORTED,
                f"the signature could NOT BE CHECKED. Key {kid} is reached only through a key statement signed "
                "under an algorithm this host cannot compute.",
                1,
            )
        if outcome == "unsupported-key-algorithm":
            return fail(
                _UNSUPPORTED,
                f"the leaf's signature could NOT BE CHECKED: key {kid} commits to an algorithm this host cannot "
                "compute.",
                1,
            )
        judged = _LeafJudgement("verified", anchored=1)
    if oidc is not None:
        return _LeafJudgement(
            judged.signature,
            OrgReadFinding("TENANT_READ_OIDC_MISMATCH", f"{label}: {oidc}", leaf_index=i),
            anchored=0,
            uncomputable=judged.uncomputable,
        )
    return judged


# --- The verdict ---


@dataclass(frozen=True)
class _Settled:
    verdict: Verdict
    uncomputable: Uncomputable
    broken_at: OrgReadFinding | None


class _Rerunnable:
    """What the verdict reads of a rerun: its validity, key trust and break."""

    valid: bool
    key_trust: KeyTrustReport
    broken_at: OrgReadFinding | None


def _conclude(
    valid: bool,
    findings: Sequence[OrgReadFinding],
    uncomputable: int,
    key_trust: KeyTrustReport,
    ctx: _Context,
    trust_anchors: str | Sequence[str] | None,
    again: Callable[[str | Sequence[str] | None, bool], _Rerunnable],
) -> _Settled:
    """The verdict, the could-not-compute accounting and the break to name, as
    :func:`~agledger.verify.verify_export` reaches them: a result that would
    pass had the checks this host refused verified is ``unverifiable``; a
    failed one names its first finding that is not one of those. ``again``
    reruns the same input under other trust anchors, distrusted keys kept or
    dropped."""
    trust = ctx.keys.trust
    count = uncomputable + (trust.statements.unverifiable if trust is not None else 0)
    keys_here = [*ctx.keys.public_keys, *ctx.cosigners.values()]
    algorithms = uncomputable_algorithms(keys_here) if count else []
    anchors = parse_trust_anchors(trust_anchors) if trust_anchors else None
    computable_anchor = has_computable_anchor(anchors, ctx.keys.public_keys, _host_computes_key)  # pyright: ignore[reportPrivateUsage]
    rerun: list[_Rerunnable] = []
    pin_unmet = False

    def passes_unpinned() -> bool:
        return again(None, False).valid

    def as_if_computed() -> bool:
        r = again(trust_anchors, True)
        rerun.append(r)
        return r.valid

    def passes_if_computed() -> bool:
        nonlocal pin_unmet
        if holds_with_host_refusals_verified(as_if_computed, statements=not computable_anchor):
            return True
        pin_unmet = (
            not computable_anchor
            and bool(rerun)
            and pin_reaches_no_key(rerun[0].key_trust)
            and not passes_unpinned()
            and holds_with_host_refusals_verified(passes_unpinned)
        )
        return pin_unmet

    verdict: Verdict
    if assuming():
        verdict = "unanchored" if valid else "failed"
    elif is_unverifiable(valid, Uncomputable(count, algorithms), passes_if_computed):
        verdict = "unverifiable"
    elif valid:
        verdict = "trusted" if key_trust.status == "walked" else "unanchored"
    elif pin_not_met(valid, key_trust, passes_unpinned) or pin_predates_successors(
        key_trust, lambda pins: again(pins, True).valid
    ):
        verdict = "unanchored"
    else:
        verdict = "failed"
    settled = Uncomputable(count, algorithms, host_runtime=host_runtime_of(algorithms))
    if verdict == "unverifiable":
        settled = _with_consequences(
            settled,
            [f.code for f in findings],
            statements_assumed=not computable_anchor,
            anchors=anchors,
            public_keys=ctx.keys.public_keys,
            pin_unmet=pin_unmet,
        )
    first = findings[0] if findings else None
    rerun_break = rerun[0].broken_at if rerun else None
    broken_at = first
    if verdict == "failed" and first is not None and first.code == _UNSUPPORTED:
        broken_at = (
            next((f for f in findings if f.code != _UNSUPPORTED), None)
            or (rerun_break if rerun_break is not None and rerun_break.code != _UNSUPPORTED else None)
            or first
        )
    return _Settled(verdict, settled, broken_at)


def _key_findings(ctx: _Context) -> list[OrgReadFinding]:
    return [OrgReadFinding(cast("FailureCode", f.code), f.detail) for f in ctx.keys.walk_report.findings]


def _as_checkpoint(fn: str, value: object, what: str = "checkpoint") -> Mapping[str, Any]:
    if not _is_checkpoint(value):
        raise TypeError(
            f"{fn}: the {what} is not a read-log checkpoint: GET /v1/audit/org-reads/checkpoints/{{id}} ({{ id, "
            "orgId, treeSize, rootHash, checkpointAt, logId, coseSign1Base64, signingKeyId, witnessSignature, "
            "witnessKeyId, witnessCosignedAt })."
        )
    return cast("Mapping[str, Any]", value)


def _label(cp: Mapping[str, Any]) -> str:
    return f"Checkpoint {_json_or_null(_get(cp, 'id'))} at tree size {_json_or_null(_get(cp, 'treeSize'))}"


PublicKeysInput = Mapping[str, Any] | Sequence[Any] | BaseModel | None
CosignerKeysInput = Mapping[str, str] | Sequence[OrgReadCosignerKey | Mapping[str, Any]] | None


# --- The three readers ---


def verify_org_read_checkpoint(
    checkpoint: Mapping[str, Any] | Any,
    *,
    public_keys: PublicKeysInput = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    cosigner_keys: CosignerKeysInput = None,
    require_cosignature: bool = False,
) -> VerifyOrgReadCheckpointResult:
    """Verify one signed tree head of the read log offline.

    Its envelope must decode, its signed claim must match the fields served
    beside it (tree size, root, org, log, kid, time), its signature must
    verify under the key ``public_keys`` gives for its ``signingKeyId``
    (walked from ``trust_anchors`` when given, ``distrusted_keys`` applied),
    inside that key's window at its ``checkpointAt``, which is not earlier than
    the signed iat beyond the clock skew :data:`READ_LOG_STAMP_SKEW_SECONDS`
    allows. A witness co-signature is verified under
    ``cosigner_keys``.

    :param checkpoint: ``GET /v1/audit/org-reads/checkpoints/{id}``, one row of
        the checkpoint listing, or the ``POST .../cosign`` response, parsed or
        as the client's ``OrgReadsCheckpoint``.
    :param public_keys: The ``GET /v1/verification-keys`` document (as served,
        its ``data``, or the typed response), or ``{keyId: base64 SPKI DER}``,
        as :func:`~agledger.verify.verify_export` takes them. A tree head
        carries no key of its own.
    :param trust_anchors: SPKI digests pinned out of band (``sha256:<hex>``);
        the key statements the supplied keys carry are walked from them.
    :param distrusted_keys: As :func:`~agledger.verify.verify_export`; needs
        ``trust_anchors``.
    :param cosigner_keys: The witness keys, ``{witnessKeyId: base64 SPKI DER}``
        or a list of :class:`OrgReadCosignerKey` (or ``{"keyId",
        "publicKey"}``). Take them from the witness, not from the Server: the
        Server stores whatever it is given as ``witnessKeyId`` and
        ``witnessSignature``. A co-signature under a key given here is
        verified over the checkpoint's COSE_Sign1 bytes, with the signature
        read as hex or base64 (ECDSA as raw r||s or DER).
    :param require_cosignature: Fail a checkpoint that carries no co-signature
        verified under a key in ``cosigner_keys``
        (TENANT_CHECKPOINT_COSIGNATURE_INVALID).
    :raises TypeError: when the input is not a checkpoint document, and on a
        malformed option.
    """
    with recording_host_refusals():
        fn = "verify_org_read_checkpoint"
        ctx = _context_of(fn, public_keys, trust_anchors, distrusted_keys, cosigner_keys, require_cosignature)
        cp = _as_checkpoint(fn, _plain(checkpoint))
        judged = _judge_checkpoint(cp, ctx, _label(cp))
        findings = [
            *([judged.finding] if judged.finding is not None else []),
            *_key_findings(ctx),
            *([judged.cosign_finding] if judged.cosign_finding is not None else []),
        ]
        valid = not findings
        key_trust = settle_key_trust(ctx.keys.walk_report, judged.anchored)

        def again(anchors: str | Sequence[str] | None, keep_distrust: bool) -> _Rerunnable:
            return cast(
                "_Rerunnable",
                verify_org_read_checkpoint(
                    checkpoint,
                    public_keys=public_keys,
                    trust_anchors=anchors,
                    distrusted_keys=distrusted_keys if keep_distrust else None,
                    cosigner_keys=cosigner_keys,
                    require_cosignature=require_cosignature,
                ),
            )

        settled = _conclude(valid, findings, judged.uncomputable, key_trust, ctx, trust_anchors, again)
        return VerifyOrgReadCheckpointResult(
            valid, settled.verdict, settled.uncomputable, settled.broken_at, findings, key_trust, judged.report
        )


def verify_org_read_proof(
    proof: Mapping[str, Any] | Any,
    checkpoint: Mapping[str, Any] | Any,
    leaf: Mapping[str, Any] | Any | None = None,
    *,
    public_keys: PublicKeysInput = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    cosigner_keys: CosignerKeysInput = None,
    require_cosignature: bool = False,
) -> VerifyOrgReadProofResult:
    """Verify an inclusion proof offline: the tree head it is for (as
    :func:`verify_org_read_checkpoint` does), the proof's tree size and root
    against that tree head's, and the RFC 9162 audit path from the leaf hash
    at the leaf's index to the signed root.

    :param proof: ``GET /v1/audit/org-reads/checkpoints/{id}/proof?leaf=<n>``,
        parsed or as the client's ``OrgReadsInclusionProof``.
    :param checkpoint: The tree head the proof is for.
    :param leaf: What the path is walked from. A dump's ``org_admin_reads``
        row carries the envelope: its hash is recomputed from the bytes, and
        its claim and signature are held to its row, so its columns are bound.
        A row of ``GET /v1/audit/org-reads`` (or the client's
        ``OrgAdminRead``) carries the hash alone: the hash is walked, and its
        other columns are bound to nothing signed. Without a leaf, the proof's
        own ``leafHash`` is walked, which establishes only that some leaf with
        that hash sits at that index.

    The options are :func:`verify_org_read_checkpoint`'s.
    """
    with recording_host_refusals():
        fn = "verify_org_read_proof"
        ctx = _context_of(fn, public_keys, trust_anchors, distrusted_keys, cosigner_keys, require_cosignature)
        p_raw = _plain(proof)
        if not _is_proof(p_raw):
            raise TypeError(
                f"{fn}: the proof is not GET /v1/audit/org-reads/checkpoints/{{id}}/proof ({{ leafIndex, leafHash, "
                "treeSize, rootHash, path }})."
            )
        p = cast("Mapping[str, Any]", p_raw)
        cp = _as_checkpoint(fn, _plain(checkpoint))
        view = None if leaf is None else _leaf_view(_plain(leaf), "leaf")
        judged = _judge_checkpoint(cp, ctx, _label(cp))
        findings: list[OrgReadFinding] = [judged.finding] if judged.finding is not None else []
        anchored = judged.anchored
        uncomputable = judged.uncomputable
        index = safe_int(p.get("leafIndex"))

        def proof_fail(detail: str) -> None:
            findings.append(
                OrgReadFinding(
                    "TENANT_READ_PROOF_INVALID", f"Proof for leaf {_s(_get(p, 'leafIndex'))}: {detail}", leaf_index=index
                )
            )

        leaf_report = OrgReadLeafReport(index, _str_or_none(p.get("leafHash")), "proof", "not_checked", False)
        walk_from = leaf_report.leaf_hash
        if view is not None:
            signature: Literal["verified", "unsigned", "failed", "not_checked"] = "not_checked"
            fields_bound = False
            if view.row is not None:
                leaf_judged = _judge_leaf_envelope(view, _NO_LINK, ctx, _MustSign())
                signature = leaf_judged.signature
                anchored += leaf_judged.anchored
                uncomputable += leaf_judged.uncomputable
                if leaf_judged.finding is not None:
                    findings.append(leaf_judged.finding)
                else:
                    fields_bound = True
            leaf_report = OrgReadLeafReport(
                view.index, view.hash, "envelope" if view.row is not None else "entry", signature, fields_bound
            )
            walk_from = view.hash
            if view.org_id is not None and not strict_eq(view.org_id, _get(cp, "orgId")):
                proof_fail(f"the leaf is in org {view.org_id}'s log and the checkpoint is {_s(_get(cp, 'orgId'))}'s.")
            elif view.index != index:
                proof_fail(
                    f"the proof is for leaf {_s(_get(p, 'leafIndex'))} and the leaf given is leaf {_s(view.index)}."
                )
            elif not strict_eq(view.hash, _get(p, "leafHash")):
                proof_fail(f"the proof's leafHash {_json(_get(p, 'leafHash'))} is not the leaf's {_json(view.hash)}.")
        inclusion: Literal["included", "failed"] = "failed"
        p_size, p_root = _get(p, "treeSize"), _get(p, "rootHash")
        cp_size, cp_root = _get(cp, "treeSize"), _get(cp, "rootHash")
        path = p.get("path")
        if not strict_eq(p_size, cp_size) or not strict_eq(p_root, cp_root):
            proof_fail(
                f"the proof is for a tree of {_s(p_size)} leaves with root {_json(p_root)}, and the checkpoint "
                f"signs {_s(cp_size)} leaves with root {_json(cp_root)}."
            )
        elif (
            index is None
            or safe_int(p_size) is None
            or not isinstance(path, list)
            or not all(isinstance(h, str) for h in cast("list[object]", path))
        ):
            proof_fail("leafIndex, treeSize or path is not in the shape the Server serves.")
        elif not isinstance(walk_from, str) or not verify_org_read_inclusion(
            walk_from, index, cast("int", safe_int(p_size)), cast("list[str]", path), cast("str", cp_root)
        ):
            proof_fail(
                f"the audit path does not walk leaf hash {_json(walk_from)} at index {index} to the signed root "
                f"{_s(cp_root)} of the {_s(cp_size)}-leaf tree."
            )
        else:
            inclusion = "included"
        findings.extend(_key_findings(ctx))
        if judged.cosign_finding is not None:
            findings.append(judged.cosign_finding)
        valid = not findings
        key_trust = settle_key_trust(ctx.keys.walk_report, anchored)

        def again(anchors: str | Sequence[str] | None, keep_distrust: bool) -> _Rerunnable:
            return cast(
                "_Rerunnable",
                verify_org_read_proof(
                    proof,
                    checkpoint,
                    leaf,
                    public_keys=public_keys,
                    trust_anchors=anchors,
                    distrusted_keys=distrusted_keys if keep_distrust else None,
                    cosigner_keys=cosigner_keys,
                    require_cosignature=require_cosignature,
                ),
            )

        settled = _conclude(valid, findings, uncomputable, key_trust, ctx, trust_anchors, again)
        return VerifyOrgReadProofResult(
            valid,
            settled.verdict,
            settled.uncomputable,
            settled.broken_at,
            findings,
            key_trust,
            judged.report,
            leaf_report,
            inclusion,
        )


def _rows_of(value: object, what: str, fn: str) -> list[object]:
    """The rows a list of documents carries: pages read as their ``data``, lists flattened."""

    def one(v: object) -> list[object]:
        if isinstance(v, Mapping):
            m = cast("Mapping[str, Any]", v)
            if isinstance(m.get("data"), list) and not _is_checkpoint(m):
                return list(cast("list[object]", m["data"]))
        return [v]

    if isinstance(value, list):
        return [row for v in cast("list[object]", value) for row in one(v)]
    if isinstance(value, Mapping):
        return one(cast("object", value))
    raise TypeError(f"{fn}: {what} must be a page, an array of pages, or an array of rows.")


def verify_org_read_log(
    entries: Mapping[str, Any] | Sequence[Any] | Any | None,
    checkpoints: Mapping[str, Any] | Sequence[Any] | Any | None,
    *,
    public_keys: PublicKeysInput = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    cosigner_keys: CosignerKeysInput = None,
    require_cosignature: bool = False,
) -> VerifyOrgReadLogResult:
    """Verify a walk over the read log offline: the leaves given and the tree
    heads given, all of one org.

    Every tree head is verified as :func:`verify_org_read_checkpoint` verifies
    it, and two at one tree size with different roots fail
    TENANT_CHECKPOINT_FORK. The leaves must be contiguous
    (TENANT_READ_LEAF_INDEX_GAP); two different rows at one index fail
    EXPORT_PAGE_CONFLICT. When the leaves start at index 0, the root over
    leaves [0, treeSize) is recomputed for every tree head whose size they
    reach and held to its signed root (TENANT_CHECKPOINT_ROOT_MISMATCH): that
    establishes the leaf hashes a tree head signs, in order. A tree head above
    the last leaf given, and every tree head when the leaves do not start at
    0, is verified on its own and reported ``not_comparable``. A leaf that
    carries its envelope is held to it as a dump's is, linked to the leaf
    before it; a listing row's other columns are bound to nothing signed.

    :param entries: Pages or rows of ``GET /v1/audit/org-reads`` (the
        client's ``list_reads()`` pages included), or a dump's
        ``org_admin_reads`` rows: a page, a list of pages, or a list of rows.
    :param checkpoints: Pages or rows of ``GET /v1/audit/org-reads/checkpoints``
        (the client's ``list()`` pages included).

    The options are :func:`verify_org_read_checkpoint`'s. ``held_to`` names the
    largest tree head that holds the leaves, and the leaves after it that only
    the listing holds.
    """
    with recording_host_refusals():
        return _verify_org_read_log_run(
            entries, checkpoints, public_keys, trust_anchors, distrusted_keys, cosigner_keys, require_cosignature
        )


def _verify_org_read_log_run(
    entries: object,
    checkpoints: object,
    public_keys: PublicKeysInput,
    trust_anchors: str | Sequence[str] | None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None,
    cosigner_keys: CosignerKeysInput,
    require_cosignature: bool,
) -> VerifyOrgReadLogResult:
    fn = "verify_org_read_log"
    ctx = _context_of(fn, public_keys, trust_anchors, distrusted_keys, cosigner_keys, require_cosignature)
    leaf_rows = [] if entries is None else _rows_of(_plain(entries), "entries", fn)
    cp_rows = [] if checkpoints is None else _rows_of(_plain(checkpoints), "checkpoints", fn)
    leaves = [_leaf_view(r, f"entries[{i}]") for i, r in enumerate(leaf_rows)]
    cps = [_as_checkpoint(fn, r, f"checkpoints[{i}]") for i, r in enumerate(cp_rows)]
    orgs: dict[str, None] = {}
    for o in [*(lv.org_id for lv in leaves), *(c.get("orgId") for c in cps)]:
        if isinstance(o, str):
            orgs[o] = None
    if len(orgs) > 1:
        raise TypeError(
            f"{fn}: the leaves and checkpoints given are of {len(orgs)} orgs ({', '.join(orgs)}); a walk reads one "
            "org's log."
        )
    org_id = next(iter(orgs)) if len(orgs) == 1 else None
    findings: list[OrgReadFinding] = []
    anchored = 0
    uncomputable = 0

    # The leaves, by index, once each.
    by_index: dict[int, _LeafView] = {}
    for lv in leaves:
        if lv.index is None or lv.index < 0:
            findings.append(
                OrgReadFinding("TENANT_READ_LEAF_INDEX_GAP", f"{lv.source}: leafIndex is not a non-negative integer.")
            )
            continue
        prior = by_index.get(lv.index)
        if prior is None:
            by_index[lv.index] = lv
        elif prior.hash != lv.hash or (
            prior.row is not None
            and lv.row is not None
            and not strict_eq(_get(prior.row, "cose_sign1"), _get(lv.row, "cose_sign1"))
        ):
            findings.append(
                OrgReadFinding(
                    "EXPORT_PAGE_CONFLICT",
                    f"{prior.source} and {lv.source} are two different leaves at index {lv.index}: one of the pages "
                    "was edited after the Server served it.",
                    leaf_index=lv.index,
                )
            )
        elif prior.row is None and lv.row is not None:
            by_index[lv.index] = lv
    ordered = sorted(by_index.values(), key=lambda v: cast("int", v.index))
    first_index = ordered[0].index if ordered else None
    last_index = ordered[-1].index if ordered else None
    # Contiguous from the first index given; the held run stops at the first gap.
    run: list[_LeafView] = []
    for lv in ordered:
        expected = cast("int", first_index) + len(run)
        if lv.index != expected:
            findings.append(
                OrgReadFinding(
                    "TENANT_READ_LEAF_INDEX_GAP",
                    f"The leaves given skip from index {expected - 1} to {_s(lv.index)}: leaf {expected} is missing "
                    "from the log, or a page of the listing was left out.",
                    leaf_index=expected,
                )
            )
            break
        run.append(lv)
    must_sign = _MustSign()
    with_envelope = 0
    signed_leaves = 0
    leaf_failed = False
    for k, lv in enumerate(run):
        if lv.hash is None or _HEX64.fullmatch(lv.hash) is None:
            findings.append(
                OrgReadFinding(
                    "TENANT_READ_LEAF_HASH_MISMATCH",
                    f"{lv.source} (leaf {_s(lv.index)}): leafHash {_json(lv.hash)} is not 64 lowercase hex characters.",
                    leaf_index=lv.index,
                )
            )
            leaf_failed = True
            break
        if lv.row is None:
            continue
        with_envelope += 1
        previous_hash: object = None if lv.index == 0 else run[k - 1].hash if k > 0 else _NO_LINK
        judged = _judge_leaf_envelope(lv, previous_hash, ctx, must_sign)
        anchored += judged.anchored
        uncomputable += judged.uncomputable
        if judged.signature == "verified":
            signed_leaves += 1
        if judged.finding is not None:
            findings.append(judged.finding)
            if judged.finding.code != _UNSUPPORTED:
                leaf_failed = True
                break
    from_zero = first_index == 0
    held_hashes = [cast("str", lv.hash) for lv in run] if from_zero and not leaf_failed else None

    # The tree heads. Two at one size with different roots are a fork, read
    # from the fields served before anything else, as the dump reads them.
    roots_by_size: dict[int, tuple[object, str]] = {}
    for i, cp in enumerate(cps):
        size = safe_int(cp.get("treeSize"))
        if size is None:
            continue
        prior_root = roots_by_size.get(size)
        if prior_root is None:
            roots_by_size[size] = (_get(cp, "rootHash"), f"checkpoints[{i}]")
        elif not strict_eq(prior_root[0], _get(cp, "rootHash")):
            findings.append(
                OrgReadFinding(
                    "TENANT_CHECKPOINT_FORK",
                    f"{prior_root[1]} and checkpoints[{i}] both sign tree size {size} with different roots: a Server "
                    "fork or a signing-key compromise.",
                    tree_size=size,
                )
            )
    listed: list[OrgReadListedCheckpoint] = []
    best: tuple[int, str | None] | None = None

    def listed_of(r: OrgReadCheckpointReport, source: str, leaves_state: Any, detail: str) -> OrgReadListedCheckpoint:
        return OrgReadListedCheckpoint(
            r.id, r.org_id, r.tree_size, r.root_hash, r.signing_key_id, r.signed_iat, r.state, r.cosignature,
            source, leaves_state, detail,
        )

    for i, cp in enumerate(cps):
        source = f"checkpoints[{i}]"
        size_int = safe_int(cp.get("treeSize"))
        size = size_int if size_int is not None and size_int >= 0 else None
        label = f"{source} (tree size {_s(_get(cp, 'treeSize'))})"
        # The root over the leaves held, compared before the tree head's claim
        # and key are read, as the Server's scan and the dump order them.
        comparable = held_hashes is not None and size is not None and size <= len(held_hashes)
        recomputed = org_read_merkle_root(held_hashes[:size]) if comparable and held_hashes is not None and size is not None else None
        if comparable and size is not None and not strict_eq(recomputed, _get(cp, "rootHash")):
            detail = (
                f"The root over leaves 0 to {size - 1} given is {_s(recomputed)}, and the tree head serves "
                f"{_json_or_null(_get(cp, 'rootHash'))}."
            )
            findings.append(
                OrgReadFinding(
                    "TENANT_CHECKPOINT_ROOT_MISMATCH",
                    f"{source}: {detail} The leaves served are not the ones the tree head was taken over.",
                    tree_size=size,
                )
            )
            mismatched = _judge_checkpoint(cp, ctx, label)
            listed.append(listed_of(mismatched.report, source, "root_mismatch", detail))
            continue
        judged_cp = _judge_checkpoint(cp, ctx, label)
        anchored += judged_cp.anchored
        uncomputable += judged_cp.uncomputable
        if judged_cp.finding is not None:
            findings.append(judged_cp.finding)
        if judged_cp.cosign_finding is not None:
            findings.append(judged_cp.cosign_finding)
        comparison = "not_comparable"
        if judged_cp.finding is not None or size is None:
            detail = judged_cp.finding.detail if judged_cp.finding is not None else "not a tree head."
        elif comparable:
            comparison = "root_recomputed"
            detail = f"The root over leaves 0 to {size - 1} given is the signed root."
            if judged_cp.report.state == "verified" and (best is None or size > best[0]):
                best = (size, judged_cp.report.id)
        elif held_hashes is None:
            detail = (
                "Not compared: the leaves given failed before a root could be taken over them."
                if from_zero
                else "Not compared: no leaves were given."
                if not leaves
                else f"Not compared: the leaves given start at index {_s(first_index)}, and a root is taken over "
                "leaves from index 0."
            )
        else:
            detail = f"Not compared: the tree head signs {size} leaves and the leaves given hold {len(held_hashes)}."
        listed.append(listed_of(judged_cp.report, source, comparison, detail))
    findings.extend(_key_findings(ctx))
    valid = not findings
    key_trust = settle_key_trust(ctx.keys.walk_report, anchored)

    def again(anchors: str | Sequence[str] | None, keep_distrust: bool) -> _Rerunnable:
        return cast(
            "_Rerunnable",
            verify_org_read_log(
                entries,
                checkpoints,
                public_keys=public_keys,
                trust_anchors=anchors,
                distrusted_keys=distrusted_keys if keep_distrust else None,
                cosigner_keys=cosigner_keys,
                require_cosignature=require_cosignature,
            ),
        )

    settled = _conclude(valid, findings, uncomputable, key_trust, ctx, trust_anchors, again)
    held = len(run)
    if best is not None:
        best_size, best_id = best
        held_to = OrgReadHeldTo(
            "signed_checkpoint",
            best_size,
            best_id,
            f"Leaves 0 to {held - 1} are the ones signed tree head {_s(best_id)} commits to."
            if best_size == held
            else f"Leaves 0 to {best_size - 1} are the ones signed tree head {_s(best_id)} commits to; leaves "
            f"{best_size} to {held - 1} are held by the listing alone.",
        )
    else:
        held_to = OrgReadHeldTo(
            "listing",
            0,
            None,
            "No leaves were given."
            if held == 0
            else "No signed tree head was recomputed from the leaves given: they are held by the listing alone.",
        )
    return VerifyOrgReadLogResult(
        valid,
        settled.verdict,
        settled.uncomputable,
        settled.broken_at,
        findings,
        key_trust,
        org_id,
        OrgReadLeaves(held, first_index, last_index, from_zero, with_envelope, signed_leaves),
        listed,
        held_to,
        held > 0 and with_envelope == held,
    )
