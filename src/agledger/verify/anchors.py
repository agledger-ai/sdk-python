"""Holding a chain to the anchor bucket: the documents the Server writes under
``vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json``, one per
checkpoint it anchors, and the acknowledgements of lost history (signed
RESTORE_EPOCH entries on the platform-ops chain) that account for an anchor
the chain no longer matches.

Only the signed ``coseSign1`` inside a document is evidence. A document is
kept when that envelope verifies as a vault checkpoint of the chain under a
published key, at a signed ``iat`` inside the key's window; every other
object is reported as not comparable and is evidence of nothing. A kept
document at position P is compared with the chain: P above the last entry
is a cut, a signed tip that is not the entry's payloadHash at P is a
rewrite, and two kept documents at one position over different tips are a
fork. Each is accounted for, and is lost history an operator declared, when
an acknowledgement that verifies lists ``{ recordId: chainKey, lo, hi }`` in
its signed ``coveredFindings`` with lo < P <= hi and lo at or below the last
entry, and was signed after the anchor.

Mirrors verify-core ``anchors.ts``."""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from agledger._canonical_json import same_number
from agledger.verify._host_refusal import assuming
from agledger.verify.failures import FailureCode
from agledger.verify.history_seal import PLATFORM_OPS_CHAIN_KEY
from agledger.verify.key_statements import rfc3339_ms
from agledger.verify.verify_dump import (
    UNSIGNED_KID_SENTINEL,
    _decode_signed_claim,  # pyright: ignore[reportPrivateUsage]
    _SignedClaim,  # pyright: ignore[reportPrivateUsage]
    _uuid_subject_digest,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    CheckApplicability,
    KeyCache,
    KeyWindowPlacement,
    RegisteredKey,
    _iso_of_ms,  # pyright: ignore[reportPrivateUsage]
    distrust_accounts,
    place_in_key_window,
    uncomputable_algorithm,
    verify_cose_sign1,
    written_while_signing,
)

__all__ = [
    "ANCHOR_DOCUMENT_VERSION",
    "KEY_WINDOW_CLOCK_SKEW_SECONDS",
    "VAULT_CHECKPOINT_PREDICATE_TYPE",
    "AcknowledgementReport",
    "AcknowledgementVerdict",
    "AnchorChainView",
    "AnchorComparison",
    "AnchorDisagreementCode",
    "AnchorDocumentInput",
    "AnchorFinding",
    "AnchorNotComparableReason",
    "AnchorVerdict",
    "CoveredFinding",
    "HeldInPart",
    "RewindAcknowledgement",
    "anchor_document_chain_key",
    "anchor_object_key_of_path",
    "compare_checkpoint_anchors",
    "place_signed_iat",
    "rewind_acknowledgement_of",
    "unreadable_anchor_verdict",
    "verify_rewind_acknowledgements",
]

#: The ``version`` of the anchor documents a Server writes. Version 1 carried
#: a raw signature and no COSE envelope, and no Server reads it.
ANCHOR_DOCUMENT_VERSION = 2

#: The in-toto ``predicateType`` of a vault checkpoint.
VAULT_CHECKPOINT_PREDICATE_TYPE = "https://agledger.ai/predicates/vault-checkpoint/v1"

#: How far a signed ``iat`` may sit outside its key's window at each edge and
#: still be inside it: the Server's allowance for clock skew between hosts.
KEY_WINDOW_CLOCK_SKEW_SECONDS = 300

AnchorDisagreementCode = Literal["ANCHOR_CHAIN_CUT", "ANCHOR_CHAIN_REWRITTEN", "ANCHOR_FORK"]
"""The disagreements an anchor can show."""

AnchorNotComparableReason = Literal[
    "not_an_anchor_document",
    "unsupported_document_version",
    "scitt_head_document",
    "key_mismatch",
    "not_a_checkpoint",
    "other_chain",
    "unsigned_checkpoint",
    "key_unknown",
    "key_unanchored",
    "key_distrusted",
    "signature_invalid",
    "unsupported_algorithm",
    "outside_key_window",
    "signed_after_read",
    "no_read_time",
    "chain_not_held",
    "chain_held_in_part",
]
"""Why a document was not compared.

- ``not_an_anchor_document``: not the shape the Server writes.
- ``unsupported_document_version``: a version other than 2 (version 1 carried no COSE envelope).
- ``scitt_head_document``: a SCITT tree-head anchor, which commits to an org's SCITT log, not to a chain.
- ``key_mismatch``: its instanceId, recordId or chainPosition do not name the key it was stored under.
- ``not_a_checkpoint``: its envelope does not decode as a vault checkpoint whose count, range and position agree.
- ``other_chain``: a checkpoint of another chain.
- ``unsigned_checkpoint``: the envelope carries the unsigned kid; anyone who can read the tip can make one.
- ``key_unknown``: its kid names no published key.
- ``key_unanchored``: its key is not linked to a trust anchor.
- ``key_distrusted``: signed by a key a distrusted-key entry sets aside at its signed iat.
- ``signature_invalid``: its signature does not verify.
- ``unsupported_algorithm``: this host refused to compute its signature; ``if_verified`` says what it would show.
- ``outside_key_window``: its signed iat is outside its key's window.
- ``signed_after_read``: signed after the read time, so it may cover entries written since.
- ``no_read_time``: above the last entry, and no read time is known to tell a cut from growth.
- ``chain_not_held``: a checkpoint of a chain the artifact does not hold (an org-scoped dump).
"""

_HEX64 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_OBJECT_KEY = re.compile(r"vault-anchors/([^/]+)/([^/]+)/(\d+)\.json")
_MAX_SAFE_INTEGER = 2**53 - 1


# --- JavaScript value semantics the details and comparisons rest on ---


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_integer(value: object) -> bool:
    """``Number.isInteger``."""
    return _is_number(value) and math.isfinite(cast("float", value)) and float(cast("float", value)).is_integer()


def _is_safe_integer(value: object) -> bool:
    """``Number.isSafeInteger``."""
    return _is_integer(value) and abs(cast("float", value)) <= _MAX_SAFE_INTEGER


def _strict_eq(a: object, b: object) -> bool:
    """JavaScript's ``===`` over parsed JSON and CBOR values."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if _is_number(a) and _is_number(b):
        return same_number(cast("float", a), cast("float", b))
    if a is None or b is None:
        return a is b
    if isinstance(a, (Mapping, list, tuple)) or isinstance(b, (Mapping, list, tuple)):
        return a is b
    return type(a) is type(b) and a == b


def _plain(value: object) -> object:
    """A value as ``JSON.stringify`` writes it: an integral float as an
    integer, a non-finite number as null, bytes (which no JSON value holds)
    as an empty object."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return int(value) if value.is_integer() and abs(value) < 1e21 else value
    if isinstance(value, int):
        return value
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in cast("Mapping[object, object]", value).items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in cast("Sequence[object]", value)]
    return {}


def js_json(value: object) -> str:
    """``JSON.stringify(value)``, for a value JSON can hold."""
    return json.dumps(_plain(value), ensure_ascii=False, separators=(",", ":"))


def js_number(value: int | float) -> str:
    """A number as a JavaScript template literal prints it."""
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return repr(value)
    return str(value)


def entry_run(first: int | float, last: int | float, verb: Literal["were", "are"]) -> str:
    """A run of chain positions in prose: ``entry 4 was`` for one position,
    ``entries 4 through 9 were`` for more. ``verb`` is the plural form.
    Mirrors verify-core ``entryRun``."""
    if first == last:
        return f"entry {js_number(first)} {'was' if verb == 'were' else 'is'}"
    return f"entries {js_number(first)} through {js_number(last)} {verb}"


def _is_record(value: object) -> bool:
    return isinstance(value, Mapping)


def _b64_bytes(value: str) -> bytes:
    """``Buffer.from(value, 'base64')``: lenient, never raises."""
    cleaned = re.sub(r"[^A-Za-z0-9+/\-_]", "", value.split("=", 1)[0]).replace("-", "+").replace("_", "/")
    cleaned = cleaned[: len(cleaned) - (len(cleaned) % 4 == 1)]
    try:
        return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4))
    except (binascii.Error, ValueError):
        return b""


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iat_instant(iat: int | float) -> str | None:
    """The ISO instant of a signed ``iat``, or None when it is not a time a Date holds."""
    ms = iat * 1000
    if not math.isfinite(ms) or abs(ms) > 8.64e15:
        return None
    return _iso_of_ms(math.trunc(ms))


# --- inputs and results ---


@dataclass(frozen=True)
class AnchorDocumentInput:
    """One anchor document as read from the bucket or a copy of it."""

    #: Where it was read from (a file path or bucket key), named in every verdict.
    source: str
    #: The parsed JSON. Anything that is not an anchor document is reported as not comparable.
    document: Any
    #: The bucket key it was stored under, when known
    #: (``vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json``). The
    #: document's own instanceId, recordId and chainPosition must name it, as
    #: the Server requires of every object it reads under a key.
    object_key: str | None = None


@dataclass(frozen=True)
class AnchorChainView:
    """The chain an anchor is compared with."""

    #: The uuid the checkpoints sign as subject: the record id, a schema
    #: chain's checkpoint key, or the platform-ops key.
    chain_key: str
    #: ``(chain position, payloadHash)`` of the entries held; at least every
    #: position an anchor names that the chain holds.
    entries: Sequence[tuple[object, object]]
    #: The last chain position held, or None when none is.
    last_entry_position: int | float | None
    #: The latest signed ``iat`` (whole seconds) an anchor may carry and be
    #: judged: an export's ``anchorsJudgedThroughIat``, or a dump's read time
    #: less one second. None when no read time is known: an anchor at or below
    #: the last entry is still judged (the entry at its position was read), and
    #: one above it is reported as not comparable.
    judged_through_iat: int | float | None
    #: Whether ``judged_through_iat`` comes from a read time the caller gave.
    #: A read time the artifact states about itself is unsigned, and moving it
    #: earlier would set aside an anchor that shows a cut, so an anchor above
    #: the last entry held that is set aside on the artifact's own read time
    #: (or with no read time at all) is listed in ``capped``: the verdict
    #: reads at best ``unanchored`` until the caller gives the time it read
    #: the artifact.
    read_time_given: bool = False
    #: ``(chain position, sha256 of coseSign1)`` of the checkpoint envelopes the
    #: artifact carries for this chain, so an anchor holding the same bytes
    #: reads ``same_bytes``.
    checkpoints: Sequence[tuple[object, str]] = ()
    #: Set when the artifact holds a run of the chain rather than the chain
    #: from its first entry to its tip, as a page walk can. An anchor below
    #: its ``first_held`` or above its ``last_held`` (each set only when that
    #: end of the run is not the chain's own) is judged at no position and
    #: reads ``chain_held_in_part``, with ``reason`` saying why the run ends
    #: there. Two anchors of one position over different tips are still a fork.
    held_in_part: HeldInPart | None = None


@dataclass(frozen=True)
class HeldInPart:
    """The run of a chain an artifact holds, when it holds the chain in part."""

    reason: str
    first_held: int | None = None
    last_held: int | None = None


@dataclass(frozen=True)
class CoveredFinding:
    """One ``{ recordId, lo, hi, finding }`` an acknowledgement signs."""

    record_id: str
    lo: int | float
    hi: int | float
    finding: str

    def to_json(self) -> dict[str, Any]:
        return {"recordId": self.record_id, "lo": _plain(self.lo), "hi": _plain(self.hi), "finding": self.finding}


@dataclass(frozen=True)
class RewindAcknowledgement:
    """A RESTORE_EPOCH acknowledgement of lost history, read from its signed
    envelope. ``verified``: its signature verified under an anchored key inside
    that key's window. ``uncomputable``: this host refused the check, so it
    accounts for nothing here and a cut it would cover is could-not-compute."""

    entry_id: str | None
    #: Its position on the platform-ops chain.
    chain_position: int | float
    state: Literal["verified", "uncomputable"]
    #: The signed ``iat``, whole seconds.
    iat: int | float
    #: The signed ``predicate.payload.coveredFindings``.
    covered_findings: tuple[CoveredFinding, ...]
    #: Whether its link in the platform-ops chain was checked (a dump of that
    #: chain), or only its own envelope (an export).
    link_checked: bool


@dataclass
class AnchorVerdict:
    """What one anchor document showed against the chain: ``agree`` (with
    ``how``), ``disagree`` (with ``code``), ``accounted`` (a disagreement an
    acknowledgement that verifies covers, with ``code`` and
    ``acknowledgement``) or ``not_comparable`` (with ``reason``)."""

    kind: Literal["agree", "disagree", "accounted", "not_comparable"]
    source: str
    #: The position the document's signed claim names, or None when none could be read.
    position: int | float | None
    #: The signed ``iat``, or None when none could be read.
    iat: int | float | None
    #: The signed kid, or None when none could be read.
    key_id: str | None
    detail: str
    #: The document's unsigned fields (recordId, chainPosition, payloadHash,
    #: signingKeyId) that say something other than its signed claim. The
    #: signed claim is what was compared; these are listed, never judged.
    unsigned_disagreements: list[str] = field(default_factory=list[str])
    object_key: str | None = None
    how: Literal["same_bytes", "same_tip"] | None = None
    code: AnchorDisagreementCode | None = None
    #: On ``accounted``: ``{"entryId", "chainPosition", "linkChecked"}``.
    acknowledgement: dict[str, Any] | None = None
    #: On ``disagree``: an acknowledgement that would account for it, whose
    #: signature this host refused to compute (``{"entryId", "chainPosition"}``).
    acknowledgement_uncomputable: dict[str, Any] | None = None
    reason: AnchorNotComparableReason | None = None
    #: On ``unsupported_algorithm``: what it would show, were it verified.
    if_verified: str | None = None
    #: On a dump's verdicts: the chain it was compared with, or None.
    chain_key: str | None = None
    #: Whether ``chain_key`` is part of the verdict (a dump's verdicts carry it).
    on_dump: bool = False
    #: Written with ``chainKey`` first (a walk's ``chain_not_held`` verdict).
    chain_key_first: bool = False

    def to_json(self) -> dict[str, Any]:
        if self.chain_key_first:
            # A walk's verdict on a document of a chain it does not hold, in
            # the order verify-core writes that one.
            return {
                "chainKey": self.chain_key,
                "kind": self.kind,
                "reason": self.reason,
                "source": self.source,
                **({"objectKey": self.object_key} if self.object_key is not None else {}),
                "position": _plain(self.position),
                "iat": _plain(self.iat),
                "keyId": self.key_id,
                "unsignedDisagreements": list(self.unsigned_disagreements),
                "detail": self.detail,
            }
        out: dict[str, Any] = {"kind": self.kind}
        if self.kind == "agree":
            out["how"] = self.how
        elif self.kind == "disagree":
            out["code"] = self.code
            if self.acknowledgement_uncomputable is not None:
                out["acknowledgementUncomputable"] = _plain(self.acknowledgement_uncomputable)
        elif self.kind == "accounted":
            out["code"] = self.code
            out["acknowledgement"] = _plain(self.acknowledgement)
        else:
            out["reason"] = self.reason
            if self.if_verified is not None:
                out["ifVerified"] = self.if_verified
        out["source"] = self.source
        if self.object_key is not None:
            out["objectKey"] = self.object_key
        out["position"] = _plain(self.position)
        out["iat"] = _plain(self.iat)
        out["keyId"] = self.key_id
        out["detail"] = self.detail
        out["unsignedDisagreements"] = list(self.unsigned_disagreements)
        if self.on_dump:
            out["chainKey"] = self.chain_key
        return out


@dataclass(frozen=True)
class AnchorFinding:
    """A failure the comparison puts on the result."""

    position: int | float
    code: FailureCode
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"position": _plain(self.position), "code": self.code, "detail": self.detail}


@dataclass
class AnchorCounts:
    agree: int = 0
    disagree: int = 0
    accounted: int = 0
    not_comparable: int = 0

    def to_json(self) -> dict[str, int]:
        return {
            "agree": self.agree,
            "disagree": self.disagree,
            "accounted": self.accounted,
            "notComparable": self.not_comparable,
        }


@dataclass
class AnchorComparison:
    """What :func:`compare_checkpoint_anchors` found."""

    #: ``skipped_no_input`` with no documents, ``applied`` once one was
    #: compared, ``not_checked`` when none could be.
    applicability: CheckApplicability
    chain_key: str
    judged_through_iat: int | float | None
    verdicts: list[AnchorVerdict] = field(default_factory=list[AnchorVerdict])
    counts: AnchorCounts = field(default_factory=AnchorCounts)
    #: The failures: each unaccounted disagreement (ANCHOR_CHAIN_CUT,
    #: ANCHOR_CHAIN_REWRITTEN, ANCHOR_FORK), every ANCHOR_FORK before any cut or
    #: rewrite (the failure order the conformance corpus states: an
    #: acknowledgement that does not verify, which the caller reports first,
    #: then a fork, then a cut or a rewrite), and CHAIN_UNSUPPORTED_ALGORITHM for
    #: each anchor or acknowledgement this host could not compute that the
    #: comparison needed.
    findings: list[AnchorFinding] = field(default_factory=list[AnchorFinding])
    #: One sentence for each anchor whose checkpoint verifies, signs a
    #: position above the last entry held, and was set aside on no read time
    #: or on a read time the caller did not give
    #: (``AnchorChainView.read_time_given``). Such an anchor is either growth
    #: after the read or a cut, and only the caller's read time tells which,
    #: so a result with any reads at best ``unanchored``.
    capped: list[str] = field(default_factory=list[str])

    def to_json(self) -> dict[str, Any]:
        return {
            "applicability": self.applicability,
            "chainKey": self.chain_key,
            "judgedThroughIat": _plain(self.judged_through_iat),
            "verdicts": [v.to_json() for v in self.verdicts],
            "counts": self.counts.to_json(),
            "findings": [f.to_json() for f in self.findings],
            "capped": list(self.capped),
        }


# --- placing a signed iat ---


def place_signed_iat(key_id: str, key: RegisteredKey, iat: int | float, what: str) -> KeyWindowPlacement:
    """Place an envelope in its key's window by its signed ``iat`` (whole
    seconds), allowing :data:`KEY_WINDOW_CLOCK_SKEW_SECONDS` at the activation
    and retirement edges as the Server's offline procedure does. A distrust
    cutoff is held without the allowance: what a distrusted key signed at or
    after it counts for nothing. Mirrors verify-core ``placeSignedIat``."""
    at = _iat_instant(iat)
    if at is None:
        return KeyWindowPlacement(
            "unplaceable",
            f"{what} signs iat {js_number(iat)}, which is not a time, so it cannot be placed inside key {key_id}'s window.",
        )

    def widen(edge: str | None, by: int) -> str | None:
        if not isinstance(edge, str):
            return edge
        ms = rfc3339_ms(edge)
        return edge if ms is None else _iso_of_ms(ms + by * 1000)

    widened = dataclasses.replace(
        key,
        activated_at=widen(key.activated_at, -KEY_WINDOW_CLOCK_SKEW_SECONDS),
        retired_at=widen(key.retired_at, KEY_WINDOW_CLOCK_SKEW_SECONDS),
    )
    placed = place_in_key_window(key_id, widened, at, what)
    if placed.placement == "not-yet-active":
        return KeyWindowPlacement(
            "not-yet-active",
            f"{what} signs iat {at}, more than {KEY_WINDOW_CLOCK_SKEW_SECONDS} seconds before key {key_id} "
            f"was activated ({_js_string(key.activated_at)}).",
        )
    if placed.placement == "expired":
        cutoff = key.distrust_cutoff
        cutoff_ms = rfc3339_ms(cutoff) if isinstance(cutoff, str) else None
        at_ms = rfc3339_ms(at)
        if isinstance(cutoff, str) and cutoff_ms is not None and at_ms is not None and at_ms > cutoff_ms:
            return KeyWindowPlacement(
                "expired",
                f"{what} signs iat {at}, after {cutoff}, the instant distrustedKeys gives for key {key_id}.",
            )
        return KeyWindowPlacement(
            "expired",
            f"{what} signs iat {at}, more than {KEY_WINDOW_CLOCK_SKEW_SECONDS} seconds after key {key_id} "
            f"was retired ({_js_string(key.retired_at)}).",
        )
    return placed


def _js_string(value: object) -> str:
    """``String(value)`` for a window edge: a string, null or undefined."""
    return "null" if value is None else str(value)


def _refused_by_host(key: RegisteredKey) -> bool:
    """Whether this host refused to compute signatures under ``key``: its
    algorithm, or the only statement linking it to an anchor."""
    if key.trust == "undecided":
        return True
    alg = uncomputable_algorithm(key.spki_base64)
    return alg is not None and alg.cause == "host"


# --- reading a document ---


@dataclass(frozen=True)
class _ReadDocument:
    input: AnchorDocumentInput
    claim: _SignedClaim
    data: bytes
    tip: str
    unsigned_disagreements: tuple[str, ...]


@dataclass(frozen=True)
class _Unread:
    reason: AnchorNotComparableReason
    detail: str
    claim: _SignedClaim | None = None


def _read_document(item: AnchorDocumentInput) -> _ReadDocument | _Unread:
    """Read one document as far as no key is needed: its shape, its key, its
    envelope as a vault checkpoint, and the claim's own consistency."""
    raw = item.document
    if not _is_record(raw):
        return _Unread("not_an_anchor_document", "not a JSON object")
    doc = cast("Mapping[str, Any]", raw)
    if _strict_eq(doc.get("kind", _MISSING_VALUE), "scitt-tree-head"):
        return _Unread(
            "scitt_head_document",
            "a SCITT tree-head anchor: it commits to an org's SCITT log at a tree size, not to a chain position",
        )
    version = doc.get("version", _MISSING_VALUE)
    if not _strict_eq(version, ANCHOR_DOCUMENT_VERSION):
        if _strict_eq(version, 1):
            return _Unread(
                "unsupported_document_version",
                "an anchor document of version 1, which carries a raw signature and no COSE_Sign1 envelope; no "
                "current Server reads one",
            )
        shown = js_json(None if version is _MISSING_VALUE else version)
        return _Unread(
            "unsupported_document_version" if _is_integer(version) else "not_an_anchor_document",
            f"version {shown} is not {ANCHOR_DOCUMENT_VERSION}",
        )
    signing_key_id = doc.get("signingKeyId", _MISSING_VALUE)
    shape_ok = (
        isinstance(doc.get("instanceId"), str)
        and isinstance(doc.get("recordId"), str)
        and _is_integer(doc.get("chainPosition"))
        and isinstance(doc.get("payloadHash"), str)
        and isinstance(doc.get("coseSign1"), str)
        and (signing_key_id is None or isinstance(signing_key_id, str))
        and isinstance(doc.get("anchoredAt"), str)
    )
    if not shape_ok:
        return _Unread(
            "not_an_anchor_document",
            "not the anchor document shape { version, instanceId, recordId, chainPosition, payloadHash, "
            "coseSign1, signingKeyId, anchoredAt }",
        )
    if item.object_key is not None:
        m = _OBJECT_KEY.fullmatch(item.object_key)
        if (
            m is None
            or m.group(1) != doc["instanceId"]
            or m.group(2) != doc["recordId"]
            or int(m.group(3)) != doc["chainPosition"]
        ):
            return _Unread(
                "key_mismatch",
                f"its instanceId, recordId and chainPosition do not name the key it was stored under "
                f"({item.object_key}), so it is no anchor of that position",
            )
    data = _b64_bytes(cast("str", doc["coseSign1"]))
    claim = _decode_signed_claim(data)
    if claim is None:
        return _Unread("not_a_checkpoint", "its coseSign1 does not decode as a signed AGLedger claim")
    if claim.predicate_type != VAULT_CHECKPOINT_PREDICATE_TYPE:
        return _Unread(
            "not_a_checkpoint",
            f"its envelope is a {claim.predicate_type} statement, not a vault checkpoint",
            claim,
        )
    p = claim.predicate
    range_raw = p.get("range")
    rng: Mapping[str, Any] = cast("Mapping[str, Any]", range_raw) if _is_record(range_raw) else {}
    tip_raw = p.get("chain_tip_hash", _MISSING_VALUE)
    tip = tip_raw[len("sha256:") :] if isinstance(tip_raw, str) and tip_raw.startswith("sha256:") else ""
    if (
        not _is_safe_integer(claim.position)
        or claim.position < 1
        or not _strict_eq(p.get("count", _MISSING_VALUE), claim.position)
        or not _strict_eq(rng.get("start", _MISSING_VALUE), 1)
        or not _strict_eq(rng.get("end", _MISSING_VALUE), claim.position)
        or _HEX64.fullmatch(tip) is None
    ):
        count = p.get("count")
        return _Unread(
            "not_a_checkpoint",
            f"its signed claim does not name one position: chain position {js_number(claim.position)}, count "
            f"{js_json(count)}, range {js_json(p.get('range'))}, chain_tip_hash "
            f"{js_json(None if tip_raw is _MISSING_VALUE else tip_raw)}",
            claim,
        )
    unsigned: list[str] = []
    record_id = doc["recordId"]
    if isinstance(record_id, str) and record_id.lower() != claim.sub.lower():
        unsigned.append(f"recordId {js_json(record_id)} where the checkpoint signs {claim.sub}")
    if not _strict_eq(doc["chainPosition"], claim.position):
        unsigned.append(
            f"chainPosition {js_number(doc['chainPosition'])} where the checkpoint signs {js_number(claim.position)}"
        )
    if doc["payloadHash"] != tip:
        unsigned.append(f"payloadHash {js_json(doc['payloadHash'])} where the checkpoint signs sha256:{tip}")
    named_kid = UNSIGNED_KID_SENTINEL if signing_key_id is None else signing_key_id
    if named_kid != claim.kid:
        unsigned.append(f"signingKeyId {js_json(signing_key_id)} where the envelope signs kid {claim.kid}")
    return _ReadDocument(item, claim, data, tip, tuple(unsigned))


_MISSING_VALUE: Any = object()


def anchor_document_chain_key(item: AnchorDocumentInput) -> str | None:
    """The chain key an anchor document's checkpoint signs (``cwt.sub``,
    lowercase), or None when the document is not a version 2 anchor document
    whose envelope decodes as a vault checkpoint. For sorting documents by
    chain before :func:`compare_checkpoint_anchors`, which holds each to its
    chain's subject digest."""
    read = _read_document(item)
    return read.claim.sub.lower() if isinstance(read, _ReadDocument) else None


def anchor_document_iat(item: AnchorDocumentInput) -> int | float | None:
    """The signed ``iat`` of an anchor document's checkpoint, or None when it does not read."""
    read = _read_document(item)
    return None if isinstance(read, _Unread) else read.claim.iat


def unreadable_anchor_verdict(item: AnchorDocumentInput) -> AnchorVerdict | None:
    """The verdict on a document that could not be read, for a caller sorting
    documents by chain before the comparison."""
    read = _read_document(item)
    if isinstance(read, _ReadDocument):
        return None
    return AnchorVerdict(
        kind="not_comparable",
        reason=read.reason,
        source=item.source,
        object_key=item.object_key,
        position=read.claim.position if read.claim is not None else None,
        iat=read.claim.iat if read.claim is not None else None,
        key_id=read.claim.kid if read.claim is not None else None,
        detail=f"{item.source}: {read.detail}.",
    )


# --- judging an envelope ---


@dataclass(frozen=True)
class _Judged:
    state: Literal["kept", "refused", "dropped"]
    doc: _ReadDocument
    key_id: str = ""
    reason: AnchorNotComparableReason | None = None
    detail: str = ""


def _judge_envelope(doc: _ReadDocument, keys: KeyCache) -> _Judged:
    claim = doc.claim

    def drop(reason: AnchorNotComparableReason, detail: str) -> _Judged:
        return _Judged("dropped", doc, reason=reason, detail=detail)

    if claim.kid == UNSIGNED_KID_SENTINEL:
        return drop("unsigned_checkpoint", "its checkpoint is unsigned, which anyone who can read the chain tip can make")
    key = keys.entry(claim.kid)
    if key is None:
        return drop("key_unknown", f"its kid {claim.kid} names no published key")
    distrusted = distrust_accounts(key, _iat_instant(claim.iat))
    if key.trust == "unanchored" and not distrusted:
        return drop("key_unanchored", f"key {claim.kid} is not linked by signed key statements to a trust anchor")
    # Signature shape, header alg and the key window need no computation, so
    # they read the same on every host and run before the host is asked.
    outcome = verify_cose_sign1(doc.data, key)
    if outcome not in ("ok", "unsupported-key-algorithm"):
        return drop("signature_invalid", f"its signature does not verify under key {claim.kid} ({outcome})")
    if outcome == "ok" and distrusted:
        return drop(
            "key_distrusted",
            f"key {claim.kid} signed it at or after the instant distrustedKeys gives for that key, so it counts "
            "for nothing",
        )
    placed = place_signed_iat(claim.kid, key, claim.iat, "The checkpoint")
    if placed.placement in ("not-yet-active", "expired", "unplaceable"):
        return drop("outside_key_window", placed.detail or "")
    if _refused_by_host(key) or outcome == "unsupported-key-algorithm":
        return _Judged("refused", doc, key_id=claim.kid)
    return _Judged("kept", doc, key_id=claim.kid)


_Outcome = tuple[Literal["agree", "disagree"], str, str]
"""(kind, ``how`` or ``code``, detail)."""


def _compare_one(doc: _ReadDocument, chain: AnchorChainView, by_position: Mapping[object, object]) -> _Outcome:
    p = doc.claim.position
    last = chain.last_entry_position
    shown_p = js_number(p)
    if last is None or p > last:
        if last is None:
            detail = f"the anchor signs position {shown_p} of a chain of which nothing is held: {entry_run(1, p, 'are')} missing"
        else:
            detail = (
                f"the anchor signs position {shown_p} and the last entry held is {js_number(last)}: "
                f"{entry_run(last + 1, p, 'are')} missing"
            )
        return ("disagree", "ANCHOR_CHAIN_CUT", detail)
    held = by_position.get(_position_key(p), _MISSING_VALUE)
    if held is _MISSING_VALUE:
        return ("disagree", "ANCHOR_CHAIN_CUT", f"the anchor signs position {shown_p} and no entry is held there")
    if not _strict_eq(held, doc.tip):
        return (
            "disagree",
            "ANCHOR_CHAIN_REWRITTEN",
            (
                f"the anchor signs tip sha256:{doc.tip} at position {shown_p} and the entry held there has payloadHash "
                f"{js_json(held)}: the chain was written again at or below position {shown_p}"
            ),
        )
    sha = _sha256_hex(doc.data)
    same = any(_strict_eq(c[0], p) and c[1] == sha for c in chain.checkpoints)
    return (
        "agree",
        "same_bytes" if same else "same_tip",
        f"the anchor holds the same checkpoint envelope the artifact carries at position {shown_p}"
        if same
        else f"the anchor's signed tip at position {shown_p} is the payloadHash of the entry held there",
    )


def _position_key(value: object) -> object:
    """A position as a JavaScript Map key: numbers by value, everything else
    by itself (a boolean is never a number)."""
    if isinstance(value, bool):
        return ("bool", value)
    if _is_number(value):
        f = float(cast("float", value))
        return int(f) if f.is_integer() else f
    return ("other", repr(value))


def _covering_acknowledgement(
    acknowledgements: Sequence[RewindAcknowledgement],
    chain: AnchorChainView,
    position: int | float,
    anchor_iat: int | float,
) -> tuple[RewindAcknowledgement | None, RewindAcknowledgement | None]:
    """The acknowledgement that accounts for a disagreement at ``position``
    signed at ``anchor_iat``, by the Server's rule: a signed finding
    ``{ recordId: chainKey, lo, hi }`` with lo < P <= hi and lo at or below
    the last entry, signed after the anchor (whole seconds, so an anchor in
    the same second is not before it). A verified one first; else one this
    host could not compute. Returns (verified, uncomputable)."""
    last_held = chain.last_entry_position if chain.last_entry_position is not None else 0

    def covers(a: RewindAcknowledgement) -> bool:
        return a.iat > anchor_iat and any(
            f.record_id.lower() == chain.chain_key.lower() and f.lo < position <= f.hi and f.lo <= last_held
            for f in a.covered_findings
        )

    verified = next((a for a in acknowledgements if a.state == "verified" and covers(a)), None)
    if verified is not None:
        return verified, None
    return None, next((a for a in acknowledgements if a.state == "uncomputable" and covers(a)), None)


@dataclass
class _Kept:
    i: int
    doc: _ReadDocument
    outcome: _Outcome


def compare_checkpoint_anchors(
    documents: Sequence[AnchorDocumentInput],
    chain: AnchorChainView,
    keys: KeyCache,
    acknowledgements: Sequence[RewindAcknowledgement] = (),
) -> AnchorComparison:
    """Compare anchor documents with one chain.

    Every document gets one verdict: ``agree``, ``disagree`` (with its code),
    ``accounted`` (a disagreement an acknowledgement that verifies covers) or
    ``not_comparable`` (with the reason). ``findings`` carries each
    unaccounted disagreement, at most one per position and code, and a
    CHAIN_UNSUPPORTED_ALGORITHM for each anchor this host refused to compute
    and each disagreement only an acknowledgement this host refused would
    account for. A refused anchor is never evidence either way: in a run that
    assumes the host's refusals verified it is left out rather than assumed,
    so a disagreement it would show never fails a verdict, and an agreement
    never passes one.

    ``keys`` is the registry the artifact's entries are verified under, after
    the trust walk. ``acknowledgements`` are the ones already judged
    (:func:`verify_rewind_acknowledgements` for an export, the platform-ops
    chain's RESTORE_EPOCH entries for a dump). Mirrors verify-core
    ``compareCheckpointAnchors``."""
    out = AnchorComparison(
        applicability="skipped_no_input" if len(documents) == 0 else "not_checked",
        chain_key=chain.chain_key,
        judged_through_iat=chain.judged_through_iat,
    )
    subject = _uuid_subject_digest(chain.chain_key)
    by_position: dict[object, object] = {}
    for position, payload_hash in chain.entries:
        # An entry whose payloadHash is undefined reads as no entry held there, as a Map lookup does.
        by_position[_position_key(position)] = _MISSING_VALUE if payload_hash is _UNDEFINED else payload_hash

    def base(item: AnchorDocumentInput, claim: _SignedClaim | None, unsigned: Sequence[str]) -> dict[str, Any]:
        return {
            "source": item.source,
            "object_key": item.object_key,
            "position": claim.position if claim is not None else None,
            "iat": claim.iat if claim is not None else None,
            "key_id": claim.kid if claim is not None else None,
            "unsigned_disagreements": list(unsigned),
        }

    verdict_at: list[AnchorVerdict | None] = [None for _ in documents]
    kept: list[_Kept] = []
    agree_placeholder: _Outcome = ("agree", "same_tip", "")

    for i, item in enumerate(documents):
        read = _read_document(item)
        if isinstance(read, _Unread):
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason=read.reason,
                detail=f"{item.source}: {read.detail}.",
                **base(item, read.claim, []),
            )
            continue
        doc = read
        if subject is None or doc.claim.subject_sha256 != subject:
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason="other_chain",
                detail=f"{item.source}: a checkpoint of chain {doc.claim.sub}, not of {chain.chain_key}.",
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            continue
        judged = _judge_envelope(doc, keys)
        if judged.state == "dropped":
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason=judged.reason,
                detail=f"{item.source}: {judged.detail}; it is evidence of nothing.",
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            continue
        p = doc.claim.position
        part = chain.held_in_part
        outside = part is not None and (
            (part.first_held is not None and p < part.first_held) or (part.last_held is not None and p > part.last_held)
        )
        timed = chain.judged_through_iat is not None and doc.claim.iat > chain.judged_through_iat
        untimed = chain.judged_through_iat is None and (
            chain.last_entry_position is None or p > chain.last_entry_position
        )
        outcome = _compare_one(doc, chain, by_position)
        shown_p = js_number(p)
        unchecked = (
            f" Its signature could NOT BE CHECKED on this host (key {judged.key_id}) either."
            if judged.state == "refused"
            else ""
        )
        if outside:
            assert part is not None
            through = (
                part.last_held
                if part.last_held is not None
                else chain.last_entry_position
                if chain.last_entry_position is not None
                else "none"
            )
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason="chain_held_in_part",
                detail=(
                    f"{item.source}: its checkpoint signs position {shown_p}, outside the run of the chain this "
                    f"artifact holds ({part.first_held if part.first_held is not None else 1} to "
                    f"{js_number(through) if not isinstance(through, str) else through}): {part.reason}{unchecked}"
                ),
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            # A verified signed tip for its position still counts for the fork question.
            if judged.state == "kept":
                kept.append(_Kept(i, doc, agree_placeholder))
            continue
        if judged.state == "refused" and not timed and not untimed:
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason="unsupported_algorithm",
                if_verified="agree" if outcome[0] == "agree" else outcome[1],
                detail=(
                    f"{item.source}: the signature of the checkpoint at position {shown_p} could NOT BE CHECKED on "
                    f"this host (key {judged.key_id}), so it is evidence neither way; were it verified, {outcome[2]}."
                ),
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            # Left out of a run that assumes the host's refusals verified: an
            # anchor this host cannot verify never fails a verdict, nor passes one.
            if not assuming():
                out.findings.append(
                    AnchorFinding(
                        p,
                        "CHAIN_UNSUPPORTED_ALGORITHM",
                        f"Anchor {item.source} at position {shown_p}: its checkpoint's signature could NOT BE "
                        f"CHECKED: key {judged.key_id} commits to an algorithm this host cannot compute, or is "
                        "reached only through a key statement this host could not check.",
                    )
                )
            continue
        last_held = chain.last_entry_position
        held_end = "none" if last_held is None else js_number(last_held)
        if timed:
            above_end = last_held is None or p > last_held
            own_word = above_end and not chain.read_time_given
            judged_through = js_number(cast("float", chain.judged_through_iat))
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason="signed_after_read",
                detail=(
                    f"{item.source}: its checkpoint signs position {shown_p}, above the last entry held "
                    f"({held_end}), at iat {js_number(doc.claim.iat)}, after {judged_through}, the latest iat "
                    "judged against the read time the artifact states about itself. That time is unsigned, so "
                    "this anchor is either entries written after the read or a cut, and the verdict reads at "
                    f"best not anchored. Give the time the artifact was read as exportDate to judge it.{unchecked}"
                    if own_word
                    else f"{item.source}: its checkpoint at position {shown_p} was signed at iat "
                    f"{js_number(doc.claim.iat)}, after {judged_through}, the latest iat judged against this "
                    f"read; it may cover entries written since.{unchecked}"
                ),
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            if own_word:
                out.capped.append(
                    f"Anchor {item.source} signs position {shown_p}, above the last entry held ({held_end}), after "
                    "the read time the artifact states about itself, which is unsigned. Give the time the artifact "
                    "was read as exportDate to judge it."
                )
            # A verified signed tip for its position still counts for the fork question.
            if judged.state == "kept":
                kept.append(_Kept(i, doc, agree_placeholder))
            continue
        if untimed:
            verdict_at[i] = AnchorVerdict(
                kind="not_comparable",
                reason="no_read_time",
                detail=(
                    f"{item.source}: its checkpoint signs position {shown_p}, above the last entry held "
                    f"({held_end}), and no read time is known, so entries written after the read cannot be told "
                    "from a cut, and the verdict reads at best not anchored. Give the time the artifact was read "
                    f"as exportDate to judge it.{unchecked}"
                ),
                **base(item, doc.claim, doc.unsigned_disagreements),
            )
            out.capped.append(
                f"Anchor {item.source} signs position {shown_p}, above the last entry held ({held_end}), and no "
                "read time is known. Give the time the artifact was read as exportDate to judge it."
            )
            if judged.state == "kept":
                kept.append(_Kept(i, doc, agree_placeholder))
            continue
        kept.append(_Kept(i, doc, outcome))

    # A fork: two verified documents of one position over different signed
    # tips, whatever their read time, since a position is anchored once.
    tips_at: dict[object, list[str]] = {}
    for k in kept:
        tips = tips_at.setdefault(_position_key(k.doc.claim.position), [])
        if k.doc.tip not in tips:
            tips.append(k.doc.tip)
    reported: set[str] = set()
    for k in kept:
        p = k.doc.claim.position
        tips = tips_at.get(_position_key(p), [])
        forked = len(tips) > 1
        if verdict_at[k.i] is not None and not forked:
            continue
        b = base(k.doc.input, k.doc.claim, k.doc.unsigned_disagreements)
        anchor_iat = k.doc.claim.iat
        if forked:
            code: AnchorDisagreementCode = "ANCHOR_FORK"
            anchor_iat = max(o.doc.claim.iat for o in kept if _strict_eq(o.doc.claim.position, p))
            detail = (
                f"{len(tips)} anchors whose checkpoints verify sign different tips for position {js_number(p)} "
                f"({', '.join(f'sha256:{t}' for t in tips)})"
            )
        elif k.outcome[0] == "agree":
            verdict_at[k.i] = AnchorVerdict(
                kind="agree",
                how=cast("Literal['same_bytes', 'same_tip']", k.outcome[1]),
                detail=f"{k.doc.input.source}: {k.outcome[2]}.",
                **b,
            )
            continue
        else:
            code = cast("AnchorDisagreementCode", k.outcome[1])
            detail = k.outcome[2]
        verified, uncomputable = _covering_acknowledgement(acknowledgements, chain, p, anchor_iat)
        if verified is not None:
            a = verified
            verdict_at[k.i] = AnchorVerdict(
                kind="accounted",
                code=code,
                acknowledgement={
                    "entryId": a.entry_id,
                    "chainPosition": a.chain_position,
                    "linkChecked": a.link_checked,
                },
                detail=(
                    f"{k.doc.input.source}: {detail}; an acknowledgement of lost history accounts for it "
                    f"(RESTORE_EPOCH {a.entry_id if a.entry_id is not None else 'with no id'} at platform-ops position "
                    f"{js_number(a.chain_position)}, signed at iat {js_number(a.iat)}"
                    f"{'' if a.link_checked else '; its link in the platform-ops chain is established only by a dump of that chain'})."
                ),
                **b,
            )
            continue
        key = f"{code}:{js_number(p)}"
        if uncomputable is not None:
            a = uncomputable
            verdict_at[k.i] = AnchorVerdict(
                kind="disagree",
                code=code,
                acknowledgement_uncomputable={"entryId": a.entry_id, "chainPosition": a.chain_position},
                detail=(
                    f"{k.doc.input.source}: {detail}; an acknowledgement this host could NOT CHECK (RESTORE_EPOCH "
                    f"{a.entry_id if a.entry_id is not None else 'with no id'} at platform-ops position "
                    f"{js_number(a.chain_position)}) would account for it."
                ),
                **b,
            )
            if key not in reported:
                reported.add(key)
                out.findings.append(
                    AnchorFinding(
                        p,
                        "CHAIN_UNSUPPORTED_ALGORITHM",
                        f"Anchor at position {js_number(p)}: {detail}, and the acknowledgement that would account "
                        "for it could NOT BE CHECKED on this host.",
                    )
                )
            continue
        verdict_at[k.i] = AnchorVerdict(kind="disagree", code=code, detail=f"{k.doc.input.source}: {detail}.", **b)
        if key not in reported:
            reported.add(key)
            out.findings.append(
                AnchorFinding(
                    p,
                    code,
                    f"Anchor {k.doc.input.source}: {detail}, and no acknowledgement of lost history that verifies "
                    "accounts for it.",
                )
            )

    for v in verdict_at:
        if v is None:
            continue
        out.verdicts.append(v)
        _count(out.counts, v)
    if _compared(out.counts) or any(
        v.kind == "not_comparable" and v.reason == "unsupported_algorithm" for v in out.verdicts
    ):
        out.applicability = "applied"
    # A fork is the first failure wherever it sits: whichever tip the chain
    # holds, one of two signed documents disagrees with it, so a cut or a
    # rewrite read from either document alone follows from the fork. The sort
    # is stable, so each class keeps the order the documents were given in.
    out.findings.sort(key=lambda f: 0 if f.code == "ANCHOR_FORK" else 1)
    return out


def _count(counts: AnchorCounts, v: AnchorVerdict) -> None:
    if v.kind == "agree":
        counts.agree += 1
    elif v.kind == "disagree":
        counts.disagree += 1
    elif v.kind == "accounted":
        counts.accounted += 1
    else:
        counts.not_comparable += 1


def _compared(counts: AnchorCounts) -> bool:
    return counts.agree + counts.disagree + counts.accounted > 0


# --- acknowledgements of lost history ---


def rewind_acknowledgement_of(
    cose_sign1: bytes,
    entry_id: str | None,
    state: Literal["verified", "uncomputable"],
    link_checked: bool,
) -> RewindAcknowledgement | None:
    """The acknowledgement a RESTORE_EPOCH envelope signs, read from the
    signed bytes alone: None when it is not a platform-ops RESTORE_EPOCH whose
    signed payload carries ``coveredFindings`` (a restore marker carries
    none). Its signature and link are the caller's to have checked; ``state``
    and ``link_checked`` say what the caller established. Mirrors
    verify-core ``rewindAcknowledgementOf``."""
    claim = _decode_signed_claim(cose_sign1)
    if claim is None:
        return None
    read = _signed_covered_findings(claim)
    if read is None:
        return None
    return RewindAcknowledgement(entry_id, claim.position, state, claim.iat, tuple(read), link_checked)


def _signed_covered_findings(claim: _SignedClaim) -> list[CoveredFinding] | None:
    """The signed ``coveredFindings`` of a platform-ops RESTORE_EPOCH claim, or
    None when the claim is not one."""
    p = claim.predicate
    if not _strict_eq(p.get("entry_type"), "RESTORE_EPOCH") or not _strict_eq(p.get("record_id"), PLATFORM_OPS_CHAIN_KEY):
        return None
    # A chain entry's subject digests the uuid's text, where a checkpoint's digests its 16 bytes.
    if claim.subject_sha256 != hashlib.sha256(PLATFORM_OPS_CHAIN_KEY.encode()).hexdigest():
        return None
    payload = p.get("payload")
    if not _is_record(payload):
        return None
    covered = cast("Mapping[str, Any]", payload).get("coveredFindings")
    if not isinstance(covered, list):
        return None
    out: list[CoveredFinding] = []
    for f in cast("list[object]", covered):
        if not _is_record(f):
            continue
        fm = cast("Mapping[str, Any]", f)
        record_id, lo, hi, finding = fm.get("recordId"), fm.get("lo"), fm.get("hi"), fm.get("finding", _MISSING_VALUE)
        if isinstance(record_id, str) and _is_number(lo) and _is_number(hi):
            out.append(
                CoveredFinding(
                    record_id,
                    cast("float", lo),
                    cast("float", hi),
                    finding if isinstance(finding, str) else _js_string_of(finding),
                )
            )
    return out


def _js_string_of(value: object) -> str:
    """``String(value)``."""
    if value is _MISSING_VALUE:
        return "undefined"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if _is_number(value):
        return js_number(cast("float", value))
    if isinstance(value, Mapping):
        return "[object Object]"
    if isinstance(value, (list, tuple)):
        return ",".join("" if v is None else _js_string_of(v) for v in cast("Sequence[object]", value))
    return str(value)


@dataclass
class AcknowledgementVerdict:
    """What one listed acknowledgement showed. ``verified``: signed under an
    anchored key inside its window at its signed iat, and its row and unsigned
    copy agree with the envelope. ``accounted``: signed by a key a
    distrusted-key entry sets aside, so it covers nothing. ``unsigned``:
    written before the install began signing; it covers nothing.
    ``uncomputable``: this host refused to compute its signature. ``failed``:
    see the finding."""

    entry_id: str | None
    chain_position: int | float | None
    state: Literal["verified", "accounted", "unsigned", "uncomputable", "failed"]
    #: The signed findings naming this chain, when the envelope could be read.
    covered_findings: list[CoveredFinding]
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "entryId": self.entry_id,
            "chainPosition": _plain(self.chain_position),
            "state": self.state,
            "coveredFindings": [f.to_json() for f in self.covered_findings],
            "detail": self.detail,
        }


@dataclass
class AcknowledgementReport:
    """What the export's acknowledgements showed. ``link_checked`` is always
    False on an export: each envelope is verified on its own, and its link in
    the platform-ops chain (its previousHash the payloadHash before it) is
    established only by a dump of that chain."""

    applicability: CheckApplicability = "skipped_no_input"
    present: int = 0
    verified: int = 0
    items: list[AcknowledgementVerdict] = field(default_factory=list[AcknowledgementVerdict])
    link_checked: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "applicability": self.applicability,
            "present": self.present,
            "verified": self.verified,
            "items": [i.to_json() for i in self.items],
            "linkChecked": self.link_checked,
        }


def page_acknowledgement_copy_disagreement(item: object, page_chain_keys: set[str] | frozenset[str]) -> str | None:
    """Hold a bulk export page's ``acknowledgedRewinds`` item to its envelope,
    as a record export's is: the Server writes its unsigned ``coveredRanges``
    as the signed ``coveredFindings`` that name a chain the page holds rows
    of, each with its ``recordId``, in signed order. The reason they differ,
    or None when they agree or the envelope does not decode (which the
    acknowledgement's own verification reports). Mirrors verify-core
    ``pageAcknowledgementCopyDisagreement``."""
    if not _is_record(item):
        return None
    m = cast("Mapping[str, Any]", item)
    cose = m.get("coseSign1")
    if not isinstance(cose, str):
        return None
    claim = _decode_signed_claim(_b64_bytes(cose))
    signed = None if claim is None else _signed_covered_findings(claim)
    if signed is None:
        return None
    mine = [f.to_json() for f in signed if f.record_id.lower() in page_chain_keys]
    ranges = m.get("coveredRanges")
    if not isinstance(ranges, list):
        return (
            f"it carries no coveredRanges, and its signed coveredFindings for the chains the page holds are "
            f"{js_json(mine)}"
        )
    copy: list[object] = []
    for r in cast("list[object]", ranges):
        if _is_record(r):
            rm = cast("Mapping[str, Any]", r)
            # JSON.stringify leaves out a key whose value is undefined.
            copy.append({k: rm[k] for k in ("recordId", "lo", "hi", "finding") if k in rm})
        else:
            copy.append(r)
    if js_json(copy) == js_json(mine):
        return None
    return (
        f"the unsigned coveredRanges {js_json(copy)} are not the signed coveredFindings for the chains the page "
        f"holds {js_json(mine)}"
    )


def verify_rewind_acknowledgements(
    items: object,
    chain_key: str,
    keys: KeyCache,
    signing_since: str | None,
    supplied: bool = False,
) -> tuple[AcknowledgementReport, list[RewindAcknowledgement], list[AnchorFinding]]:
    """Verify the acknowledgements of lost history an export lists for its
    chain: each envelope decodes as a platform-ops RESTORE_EPOCH at the
    position its row names, under the kid its row names, verifies under an
    anchored key inside that key's window at its signed ``iat``, and its row's
    unsigned ``coveredRanges`` are its signed ``coveredFindings`` for this
    chain. A failure is REWIND_ACKNOWLEDGEMENT_INVALID
    (CHAIN_SIGNATURE_MISSING_KEY for a kid no key answers to), and the
    acknowledgement then covers nothing. One this host refused to compute is
    CHAIN_UNSUPPORTED_ALGORITHM and covers nothing here. ``supplied``: the
    items are ones the caller gave beside the artifact, read from their own
    envelopes alone (every signed covered finding, and no unsigned copy).
    Returns the report,
    the acknowledgements that cover something, and the findings. Mirrors
    verify-core ``verifyRewindAcknowledgements``."""
    listed: list[object] = cast("list[object]", items) if isinstance(items, list) else []
    report = AcknowledgementReport(
        applicability="skipped_no_input" if len(listed) == 0 else "applied", present=len(listed)
    )
    acknowledgements: list[RewindAcknowledgement] = []
    findings: list[AnchorFinding] = []
    if items is not None and items is not _MISSING_VALUE and not isinstance(items, list):
        report.applicability = "applied"
        findings.append(
            AnchorFinding(
                0,
                "REWIND_ACKNOWLEDGEMENT_INVALID",
                "The acknowledgements given are not an array."
                if supplied
                else "checkpointEvidence.acknowledgedRewinds is not an array.",
            )
        )
        return report, acknowledgements, findings
    for index, raw in enumerate(listed):
        item: Mapping[str, Any] = cast("Mapping[str, Any]", raw) if _is_record(raw) else {}
        raw_id = item.get("entryId")
        entry_id = raw_id if isinstance(raw_id, str) else None
        raw_position = item.get("chainPosition")
        position = raw_position if _is_safe_integer(raw_position) else None
        label = f"{'Given acknowledgement' if supplied else 'Acknowledgement'} {index + 1} (RESTORE_EPOCH {entry_id if entry_id is not None else 'with no entryId'})"

        def verdict(
            state: Literal["verified", "accounted", "unsigned", "uncomputable", "failed"],
            detail: str,
            covered: Sequence[CoveredFinding] = (),
            entry_id: str | None = entry_id,
            position: object = position,
        ) -> None:
            report.items.append(
                AcknowledgementVerdict(entry_id, cast("int | None", position), state, list(covered), detail)
            )

        def fail(
            detail: str,
            code: FailureCode = "REWIND_ACKNOWLEDGEMENT_INVALID",
            covered: Sequence[CoveredFinding] = (),
            label: str = label,
        ) -> None:
            verdict("uncomputable" if code == "CHAIN_UNSUPPORTED_ALGORITHM" else "failed", f"{label}: {detail}", covered)
            findings.append(AnchorFinding(0, code, f"{label}: {detail}"))

        signing_key_id = item.get("signingKeyId", _MISSING_VALUE)
        if (
            entry_id is None
            or position is None
            or not isinstance(item.get("coseSign1"), str)
            or (not supplied and not isinstance(item.get("coveredRanges"), list))
            or not (signing_key_id is None or isinstance(signing_key_id, str))
        ):
            fail(
                "the item is not { entryId, chainPosition, createdAt, signingKeyId, coseSign1"
                f"{'' if supplied else ', coveredRanges'} }}."
            )
            continue
        data = _b64_bytes(cast("str", item["coseSign1"]))
        claim = _decode_signed_claim(data)
        signed = None if claim is None else _signed_covered_findings(claim)
        if claim is None or signed is None:
            fail("its coseSign1 does not decode as a signed platform-ops RESTORE_EPOCH carrying coveredFindings.")
            continue
        mine = list(signed) if supplied else [f for f in signed if f.record_id == chain_key]
        named_kid = UNSIGNED_KID_SENTINEL if signing_key_id is None else signing_key_id
        if not _strict_eq(claim.position, position) or claim.kid != named_kid:
            fail(
                f"its row says platform-ops position {js_number(cast('int', position))} and key "
                f"{js_json(signing_key_id)}, and its envelope signs position {js_number(claim.position)} and kid "
                f"{claim.kid}.",
                "REWIND_ACKNOWLEDGEMENT_INVALID",
                mine,
            )
            continue
        # A given acknowledgement's unsigned copy, when it carries one, is the
        # view of the chain it was exported with, not of this one: only the
        # signed coveredFindings are read.
        copy: list[object] = []
        for r in [] if supplied else cast("list[object]", item.get("coveredRanges") or []):
            if _is_record(r):
                rm = cast("Mapping[str, Any]", r)
                copy.append({k: rm.get(k, _MISSING_VALUE) for k in ("lo", "hi", "finding")})
            else:
                copy.append(r)
        signed_copy = [{"lo": f.lo, "hi": f.hi, "finding": f.finding} for f in mine]
        if not supplied and _stringify(copy) != _stringify(signed_copy):
            fail(
                f"the unsigned coveredRanges {_stringify(copy)} are not the signed coveredFindings for this chain "
                f"{_stringify(signed_copy)}.",
                "REWIND_ACKNOWLEDGEMENT_INVALID",
                mine,
            )
            continue
        if signing_key_id is None:
            created_at = item.get("createdAt", _MISSING_VALUE)
            if written_while_signing(None if created_at is _MISSING_VALUE else created_at, signing_since):
                fail(
                    f"it is unsigned and was written {_js_string_of(created_at)}, at or after the install began "
                    f"signing ({_js_string_of(signing_since)}).",
                    "REWIND_ACKNOWLEDGEMENT_INVALID",
                    mine,
                )
            else:
                verdict("unsigned", f"{label}: unsigned, written before the install began signing; it covers nothing here.", mine)
            continue
        kid = signing_key_id
        key = keys.entry(kid)
        if key is None:
            fail(f"its signingKeyId {kid} is not among the keys this verification holds.", "CHAIN_SIGNATURE_MISSING_KEY", mine)
            continue
        distrusted = distrust_accounts(key, _iat_instant(claim.iat))
        if key.trust == "unanchored" and not distrusted:
            fail(f"key {kid} is not linked by signed key statements to a trust anchor.", "REWIND_ACKNOWLEDGEMENT_INVALID", mine)
            continue
        outcome = verify_cose_sign1(data, key)
        if outcome not in ("ok", "unsupported-key-algorithm"):
            fail(f"its signature does not verify under key {kid} ({outcome}).", "REWIND_ACKNOWLEDGEMENT_INVALID", mine)
            continue
        if outcome == "ok" and distrusted:
            verdict(
                "accounted",
                f"{label}: signed by key {kid} at or after the instant distrustedKeys gives for it; it covers nothing.",
                mine,
            )
            continue
        placed = place_signed_iat(kid, key, claim.iat, "The acknowledgement")
        if placed.placement in ("not-yet-active", "expired", "unplaceable"):
            fail(placed.detail or "", "REWIND_ACKNOWLEDGEMENT_INVALID", mine)
            continue
        # A run that assumes this host's refusals verified takes the signature
        # as verified; a key type this build cannot compute stays refused.
        assumed = assuming() and outcome == "ok"
        if not assumed and (outcome == "unsupported-key-algorithm" or _refused_by_host(key)):
            fail(
                f"its signature could NOT BE CHECKED: key {kid} commits to an algorithm this host cannot compute, "
                "or is reached only through a key statement this host could not check. It covers nothing here.",
                "CHAIN_UNSUPPORTED_ALGORITHM",
                mine,
            )
            acknowledgements.append(
                RewindAcknowledgement(entry_id, cast("int", position), "uncomputable", claim.iat, tuple(signed), False)
            )
            continue
        report.verified += 1
        verdict(
            "verified",
            f"{label}: verified under key {kid}; its link in the platform-ops chain is established only by a dump "
            "of that chain.",
            mine,
        )
        acknowledgements.append(
            RewindAcknowledgement(entry_id, cast("int", position), "verified", claim.iat, tuple(signed), False)
        )
    return report, acknowledgements, findings


def _stringify(value: object) -> str:
    """``JSON.stringify`` where a missing member is left out, as JavaScript
    leaves out an undefined property, and an undefined array item is null."""

    def strip(v: object) -> object:
        if isinstance(v, Mapping):
            return {
                str(k): strip(x)
                for k, x in cast("Mapping[object, object]", v).items()
                if x is not _MISSING_VALUE
            }
        if isinstance(v, (list, tuple)):
            return [None if x is _MISSING_VALUE else strip(x) for x in cast("Sequence[object]", v)]
        return v

    return js_json(strip(value))


def anchor_object_key_of_path(relative_path: str) -> str | None:
    """The relative path of a file in a copy of the anchor bucket, as the key
    it was stored under: a path ending
    ``vault-anchors/<instanceId>/<chainKey>/<P>.json`` keeps that tail, and one
    that is exactly ``<instanceId>/<chainKey>/<P>.json`` (a copy of the
    ``vault-anchors/`` prefix) gains the prefix. None for any other path,
    which names no key. Mirrors verify-core ``anchorObjectKeyOfPath``."""
    parts = [p for p in re.split(r"[\\/]+", relative_path) if p not in ("", ".")]
    at = len(parts) - 1 - parts[::-1].index("vault-anchors") if "vault-anchors" in parts else -1
    if at != -1 and len(parts) - at == 4:
        tail: list[str] | None = parts[at + 1 :]
    elif len(parts) == 3:
        tail = parts
    else:
        tail = None
    if tail is None or _UUID.fullmatch(tail[1]) is None or re.fullmatch(r"\d+\.json", tail[2]) is None:
        return None
    return "vault-anchors/" + "/".join(tail)
