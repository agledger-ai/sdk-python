"""Offline verification of a full-vault AGLedger dump (six NDJSON files).

The Python sibling of the TS ``@agledger/verify`` dump verifier. The per-record
(and per-org schema-event) hash-chain walk is delegated to the SAME body the
export verifier uses (``verify_export.verify_entry``), fed the dump-only inputs
the export wire cannot carry: the binding payload, the OIDC-actor columns, the
per-entry write time, and the signing keys' temporal windows. So binding-
integrity, the OIDC-actor cross-check, AND temporal key-validity
(CHAIN_KEY_NOT_YET_ACTIVE / CHAIN_KEY_EXPIRED) all come from the shared walk
for free.

Key anchoring is the key-statement walk (:mod:`agledger.verify.key_statements`).
With ``trust_anchors``, the dump's ``vault_key_statements`` are walked in write
order (``created_at``, then the producer's row order) from the pinned SPKI
digests, and each key in the registry is marked anchored, unanchored or
undecided, an anchored key carrying the window its statements sign. Entries,
vault checkpoints, read-log leaves and read-log tree heads under an unanchored
key fail CHAIN_SIGNING_KEY_UNANCHORED, CHECKPOINT_KEY_UNANCHORED,
TENANT_READ_KEY_UNANCHORED and TENANT_CHECKPOINT_KEY_UNANCHORED, as the
Server's scan grades them. Without anchors no walk runs, the registry rows are
taken as they stand, and a report with no failure has the verdict
``unanchored``: it passes, flagged as not trusted.

What stays LOCAL here is the dump-structural work the per-entry walk does not
model: the vault-checkpoint cross-check against the live chain, and the
org_admin_reads log (RFC 9162 leaf hashes and tree heads, via
``org_read_leaf_hash`` / ``org_read_merkle_root``) with its signed-tree-head and
fork-detection passes. They emit the canonical CHECKPOINT_* / TENANT_* codes.
Each checkpoint, leaf and tree head whose signature verifies is held to its
key's window by the time its row was written, by the rule entries follow; one
a ``distrusted_keys`` entry accounts for is set aside (listed, never evidence),
as the Server's scan does.

Fail-closed posture: an empty vault is CHAIN_EMPTY (never a silent pass); a row
lacking ``cose_sign1`` is a pre-2.0 shape → UNSUPPORTED_FORMAT (not parsed
best-effort). Mirrors ``verifyDump`` in ``@agledger/verify``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from agledger._canonical_json import same_number
from agledger.verify._host_refusal import (
    assuming,
    has_computable_anchor,
    holds_with_host_refusals_verified,
    recording_host_refusals,
)
from agledger.verify.dump_batches import DumpBatches, batch_chain_key
from agledger.verify.dump_history_seals import DumpHistorySeals, seal_standing
from agledger.verify.failures import FailureCode
from agledger.verify.federation_wire import (
    FederationKeyRegistry,
    FederationWireCounts,
    build_federation_key_registry,
)
from agledger.verify.history_seal import HistorySealCheck
from agledger.verify.issuer_continuity import IssuerContinuity
from agledger.verify.key_statements import (
    DistrustedKey,
    KeyTrust,
    KeyTrustReport,
    assert_not_pinned_and_distrusted,
    cbor_plain,
    compute_key_trust,
    instant_ms,
    is_unverifiable,
    key_statement_from_dump_row,
    parse_trust_anchors,
    pin_not_met,
    pin_predates_successors,
    pin_reaches_no_key,
    report_key_trust,
    sealed_verdict,
    settle_key_trust,
    trust_key_from_dump_row,
)
from agledger.verify.loader import load_dump
from agledger.verify.types import (
    AccountedEntry,
    AccountedReadLogEntry,
    Dump,
    DumpRow,
    Failure,
    HistorySealCounts,
    TenantAdminReadsReport,
    UnsealedKey,
    VaultChainsReport,
    Verdict,
    VerifyReport,
    WitnessCosignedCheckpoint,
    chain_of_scope,
)

# The shared verification core lives in verify_export: the per-entry chain walk
# (verify_entry), the key registry (KeyCache / RegisteredKey), and the
# org-read tree / verify_cose_sign1 primitives. Reused here verbatim: the dump
# verifier adds only the dump-structural passes the per-entry walk does not model.
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    DUMP_ROW,
    AgentSignatureCounts,
    CheckApplicability,
    EntryVerificationResult,
    KeyCache,
    RegisteredKey,
    VerdictCap,
    _extract_actor_claim,  # pyright: ignore[reportPrivateUsage]
    _host_computes_key,  # pyright: ignore[reportPrivateUsage]
    _with_consequences,  # pyright: ignore[reportPrivateUsage]
    agent_jwk_thumbprint,
    agent_jwk_to_spki,
    apply_key_trust,
    as_mapping,
    build_agent_key_registry,
    cap_verdict,
    cbor_whole,
    chain_row,
    check_agent_signature,
    check_sealed_federation_wire,
    decode_cose_kid,
    decode_cose_parts,
    decode_cose_predicate,
    describe_unsupported_algorithm,
    distrust_accounts,
    earliest_key_activation,
    iso_of_iat,
    js_text,
    optional_checks_report,
    org_read_leaf_hash,
    org_read_merkle_root,
    place_in_key_window,
    position_key,
    safe_int,
    strict_eq,
    uncomputable_of,
    verify_cose_sign1,
    verify_entry,
    written_while_signing,
)

if TYPE_CHECKING:
    from agledger.verify.anchors import AnchorDocumentInput

#: The kid an unsigned org_admin_reads leaf carries in its protected header:
#: eight zero bytes, the Server's ``UNSIGNED_KID_SENTINEL``.
UNSIGNED_KID_SENTINEL = "0000000000000000"


def _as_int(value: Any) -> int | None:
    """Narrow a dump value to ``int`` for a report field, else ``None``."""
    return value if isinstance(value, int) else None


def _as_str(value: Any) -> str | None:
    """Stringify a present dump value for a report ``scope_id``, else ``None``."""
    return str(value) if value is not None else None


def _checkpoint_signature_outcome(
    cose_sign1_b64: Any, signing_key_id: Any, keys: KeyCache
) -> str:
    """Resolve a checkpoint/STH signing key and verify its COSE_Sign1 signature,
    in the Server's order: a key the registry does not hold, then one nothing
    anchors. A key only a signature this host cannot compute reaches is the
    caller's to read, after the signature's own bytes and the key's window.

    Returns ``"ok"`` (nothing to verify, or verified), ``"missing-key"`` (the
    signing_key_id is not in the dumped registry), ``"unanchored"`` (a walk ran
    and no signed statement links the key to a trust anchor),
    ``"unsupported"`` (the key's algorithm is beyond this build; an upgrade
    signal, never a pass), or ``"invalid"``. Fail-closed on every other non-ok outcome, including an
    all-zero signature on a checkpoint that CLAIMS a signing key: the Server
    never writes a signing_key_id it did not sign with, so ``unsigned`` there
    is tampering. Only None means unsigned; "" must resolve in the registry
    and fail as a missing key rather than silently skip the signature check.
    Shared by the vault-checkpoint and org-reads STH passes.
    """
    if signing_key_id is None:
        return "ok"
    entry = keys.entry(str(signing_key_id))
    if entry is None:
        return "missing-key"
    if entry.trust == "unanchored":
        return "unanchored"
    outcome = verify_cose_sign1(_envelope_bytes(cose_sign1_b64), entry)
    if outcome == "ok":
        return "ok"
    if outcome == "unsupported-key-algorithm":
        return "unsupported"
    return "invalid"


# --- the signed claim inside a checkpoint or read-log envelope ---
#
# Decoded the way the Server decodes it (its decodeCoseSign1ToClaim), so a dump
# is held to the claim checks the Server's own scan applies. An envelope the
# Server would not decode as a claim decodes to None here, and the caller
# reports that as a claim mismatch, as the Server does. Mirrors
# ``@agledger/verify``.

_COSE_HEADER_KID = 4
_COSE_HEADER_CWT_CLAIMS = 15
_CWT_LABEL_ISS = 1
_CWT_LABEL_SUB = 2
_CWT_LABEL_IAT = 6
_AGLEDGER_LABEL_CHAIN = -65537
_AGLEDGER_LABEL_ACTOR = -65539
_PREDICATE_TYPE = re.compile(r"https://agledger\.ai/predicates/(.+)/v1")
#: A value the signed claim or the row does not carry (JavaScript's undefined).
_MISSING: Any = object()


@dataclass(frozen=True)
class _SignedClaim:
    position: int | float
    previous_hash: str | None
    kid: str
    subject_sha256: Any
    predicate: Mapping[str, Any]
    #: The signed CWT ``iss`` (claim 1).
    iss: str = ""
    #: The signed CWT ``sub`` (claim 2): the chain key the envelope is about.
    sub: str = ""
    #: The signed CWT ``iat`` (claim 6), whole seconds.
    iat: int | float = 0
    #: The in-toto Statement's ``predicateType``.
    predicate_type: str = ""


def _is_number(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _decode_signed_claim(envelope: bytes) -> _SignedClaim | None:
    parts = decode_cose_parts(envelope)
    if parts is None:
        return None
    try:
        header: object = cbor_whole(parts[0])
        payload: object = cbor_whole(parts[1])
    except Exception:
        return None
    if not isinstance(header, Mapping) or not isinstance(payload, Mapping):
        return None
    ph = cast("Mapping[object, object]", header)
    pl = cast("Mapping[object, object]", payload)
    if not cbor_plain(ph, text_keys=False) or not cbor_plain(pl, text_keys=True):
        return None
    cwt, chain = ph.get(_COSE_HEADER_CWT_CLAIMS), ph.get(_AGLEDGER_LABEL_CHAIN)
    if not isinstance(cwt, Mapping) or not isinstance(chain, Mapping):
        return None
    cwt_m, chain_m = cast("Mapping[object, object]", cwt), cast("Mapping[object, object]", chain)
    actor = cwt_m.get(_AGLEDGER_LABEL_ACTOR)
    if not isinstance(actor, Mapping):
        return None
    actor_m = cast("Mapping[object, object]", actor)
    kid = ph.get(_COSE_HEADER_KID)
    if not isinstance(kid, bytes):
        return None
    if not isinstance(cwt_m.get(_CWT_LABEL_ISS), str) or not isinstance(cwt_m.get(_CWT_LABEL_SUB), str):
        return None
    if not _is_number(cwt_m.get(_CWT_LABEL_IAT)):
        return None
    position = chain_m.get(1)
    if not _is_number(position):
        return None
    prev = chain_m[2] if 2 in chain_m else _MISSING
    if prev is not None and not isinstance(prev, bytes):
        return None
    if not isinstance(actor_m.get(1), bytes) or not isinstance(actor_m.get(3), bytes):
        return None
    if actor_m.get(2) not in ("admin", "agent", "platform"):
        return None
    predicate_type = pl.get("predicateType")
    if not isinstance(predicate_type, str) or _PREDICATE_TYPE.fullmatch(predicate_type) is None:
        return None
    subject = pl.get("subject")
    if not isinstance(subject, (list, tuple)):
        return None
    subjects = cast("Sequence[object]", subject)
    first = subjects[0] if subjects else None
    digest_map = cast("Mapping[str, object]", first).get("digest") if isinstance(first, Mapping) else None
    digest = cast("Mapping[str, object]", digest_map).get("sha256") if isinstance(digest_map, Mapping) else None
    predicate = pl.get("predicate")
    return _SignedClaim(
        position=cast("int | float", position),
        previous_hash=None if prev is None else prev.hex(),
        kid=kid.hex(),
        subject_sha256=digest.hex() if isinstance(digest, bytes) else _MISSING,
        predicate=cast("Mapping[str, Any]", predicate) if isinstance(predicate, Mapping) else {},
        iss=cast("str", cwt_m.get(_CWT_LABEL_ISS)),
        sub=cast("str", cwt_m.get(_CWT_LABEL_SUB)),
        iat=cast("int | float", cwt_m.get(_CWT_LABEL_IAT)),
        predicate_type=predicate_type,
    )


def _uuid_subject_digest(uuid: object) -> str | None:
    """sha256 of a UUID's 16 bytes, the digest the Server signs as a record's subject."""
    if not isinstance(uuid, str):
        return None
    h = uuid.replace("-", "").lower()
    return hashlib.sha256(bytes.fromhex(h)).hexdigest() if re.fullmatch(r"[0-9a-f]{32}", h) else None


def _same(signed: object, row: object) -> bool:
    """JavaScript's ``===`` over the values a claim and a row carry."""
    if signed is _MISSING or row is _MISSING:
        return signed is row
    if isinstance(signed, bool) or isinstance(row, bool):
        return type(signed) is type(row) and signed == row
    if _is_number(signed) and _is_number(row):
        return same_number(cast("float", signed), cast("float", row))
    if signed is None or row is None:
        return signed is row
    return type(signed) is type(row) and signed == row


def _shown(value: object) -> str:
    return json.dumps(None if value is _MISSING else value)


def _envelope_bytes(cose_sign1: object) -> bytes:
    """The bytes of a row's cose_sign1 column. The Server never writes it null,
    so a row without one was edited: it reads as empty bytes, which no leaf hash
    matches and no claim decodes from, rather than raising out of the walk."""
    if not isinstance(cose_sign1, str):
        return b""
    try:
        return base64.b64decode(cose_sign1)
    except ValueError:
        return b""


def _claim_disagreement(
    cose_sign1: object,
    expect: Callable[[_SignedClaim], list[tuple[str, object, object]]],
    stamp: tuple[str, object] | None = None,
) -> str | None:
    """Why an envelope's signed claim disagrees with its row, or None when it
    agrees. ``stamp`` is a read-log row's ``(field, value)`` time."""
    claim = _decode_signed_claim(_envelope_bytes(cose_sign1))
    if claim is None:
        return "cose_sign1 does not decode as a signed AGLedger claim"
    for name, signed, row in expect(claim):
        if not _same(signed, row):
            return f"the signed {name} {_shown(signed)} is not the row's {_shown(row)}"
    if stamp is None:
        return None
    # A read-log row's time is stamped by the database when it is written,
    # after the claim was signed: held to the signed iat as the read-log
    # readers hold it.
    from agledger.verify.read_log import read_log_stamp_disagreement

    return read_log_stamp_disagreement(stamp[0], claim.iat, stamp[1])


def _read_time_guard(as_of: str | None) -> Callable[[object, Callable[[], str]], None] | None:
    """With a read time (``as_of``), a check that raises ``TypeError`` on a
    row signed after it: the dump was read after that row was signed, so the
    time given is not when it was read. The iat is the whole second, rounded
    down, so a read in that same second still holds. Without one, None."""
    if as_of is None:
        return None
    read_ms = instant_ms(as_of)

    def guard(cose_sign1: object, what: Callable[[], str]) -> None:
        claim = _decode_signed_claim(_envelope_bytes(cose_sign1))
        iat = claim.iat if claim is not None else None
        if (
            not isinstance(iat, (int, float))
            or isinstance(iat, bool)
            or not math.isfinite(iat)
            or read_ms is None
            or iat * 1000 <= read_ms
        ):
            return
        raise TypeError(
            f"verify_dump: as_of {as_of} is earlier than {what()}, signed at iat {js_text(iat)} "
            f"({iso_of_iat(iat)}): the dump was read after that. Give the time the dump was read."
        )

    return guard


def _chain_noun(chain_key: str) -> str:
    """A chain named inside a sentence: ``record <uuid>`` or ``chain schema:<org>``."""
    return f"chain {chain_key}" if chain_key.startswith("schema:") else f"record {chain_key}"


def _kid_column(cp: Mapping[str, Any]) -> Any:
    """The key id a checkpoint row names, or the unsigned sentinel when it
    names none (only a missing or null column, never an empty string)."""
    kid = cp.get("signing_key_id")
    return UNSIGNED_KID_SENTINEL if kid is None else kid


def _row(r: Mapping[str, Any], column: str) -> Any:
    return r[column] if column in r else _MISSING


def _unanchored_message(at: str, what: str, key_id: object) -> str:
    return (
        f'{at}: {what} "{key_id}" is in the dumped key registry, but no signed key statement '
        "links it to a trust anchor, so a row written into the database alone could have put it there"
    )


def _undecided_message(at: str, key_id: object) -> str:
    return (
        f"{at}: the signature could NOT BE CHECKED. Key {key_id} is reached only through a key "
        "statement signed under an algorithm this host cannot compute; verify the dump on a host that can"
    )


def _set_aside_under(keys: KeyCache, key_id: str, written_at: object, cose_sign1: object) -> RegisteredKey | None:
    """The key a signed row is set aside under, when a ``distrusted_keys``
    entry and the retirement a trusted key signed account for it
    (:func:`~agledger.verify.verify_export.distrust_accounts`) and its
    signature verifies under that key; ``None`` otherwise. A row set aside is
    listed, never verified, and never evidence: no hash, root or claim of it is
    read, so the holder of a leaked key cannot use one to raise a finding on an
    intact chain or log. The Server's scan lists the same rows in
    ``distrustedCheckpoints`` and ``orgAdminReads.distrustedEntries``. Mirrors
    ``@agledger/verify``'s ``setAsideUnder``."""
    key = keys.entry(key_id)
    if key is None or not distrust_accounts(key, written_at):
        return None
    return key if verify_cose_sign1(_envelope_bytes(cose_sign1), key) == "ok" else None


def _set_aside_detail(what: str, written_at: object, key_id: str, key: RegisteredKey) -> str:
    """Why a row signed under a distrusted key is set aside, for the report."""
    span = key.distrust_span
    retired = span.retired_at if span is not None and span.retired_at is not None else "its retirement"
    return (
        f"{what} written {js_text(written_at)} is signed by key {key_id}, which distrustedKeys names, before "
        f"{retired}, when a key the walk trusts retired it: the distrust entry accounts for it. Not verified, "
        "and not a failure."
    )


def _key_window_failure(
    key_id: str,
    key: RegisteredKey,
    written_at: object,
    what: str,
    at: str,
    codes: tuple[FailureCode, FailureCode],
) -> tuple[FailureCode, str] | None:
    """Hold a row whose signature verified to its key's signed window, by the
    time the row was written. Runs after the signature check, as the Server orders
    it. A row whose time cannot be read where its key has a window fails
    closed. ``codes`` is the (not yet active, expired) pair; returns
    ``(code, message)`` or ``None``."""
    placed = place_in_key_window(key_id, key, written_at, what)
    # ``accounted``: past the distrust instant with a verifying signature, set
    # aside before this is reached, so nothing is left to report here.
    if placed.placement in ("inside", "accounted"):
        return None
    code: FailureCode = (
        codes[0]
        if placed.placement == "not-yet-active"
        else codes[1]
        if placed.placement == "expired"
        else "CHAIN_MALFORMED_ENTRY"
    )
    return code, f"{at}: {placed.detail}"


#: How many checkpoints a ``distrusted_keys`` entry accounts for may sit above
#: the newest one it does not, before the chain is reported
#: (CHECKPOINT_ACCOUNTED_RUN_EXCEEDED). The Server's bound.
ACCOUNTED_CHECKPOINT_RUN_CAP = 1000


def _build_vault_key_registry(signing_keys: list[DumpRow]) -> KeyCache:
    registry: dict[str, RegisteredKey] = {}
    for k in signing_keys:
        algorithm = k.get("algorithm")
        public_key = k.get("public_key")
        # A row with no key material is no key: what names it fails
        # CHAIN_SIGNATURE_MISSING_KEY, as verify-core's buildKeyRegistry leaves it out.
        if not isinstance(public_key, str) or not public_key:
            continue
        registry[str(k.get("key_id"))] = RegisteredKey(
            spki_base64=public_key,
            source="embedded",
            activated_at=k.get("activated_at"),
            retired_at=k.get("retired_at"),
            # The registry row's DECLARED algorithm; verify_entry cross-checks
            # it against the key material (CHAIN_ALG_MISMATCH on a lie).
            algorithm=str(algorithm) if isinstance(algorithm, str) else None,
        )
    # The dump carries the whole key registry, retired keys included, so the
    # instant the install began signing is its earliest activation.
    return KeyCache(registry, signing_since=earliest_key_activation(signing_keys))


def _chain_key(e: DumpRow) -> str:
    """Group identity for a vault row. Mirrors dump-verifier.ts groupByChain:
    explicit chain_key (v0.23.2+), else record_id, else a per-org schema key.
    """
    ck = e.get("chain_key")
    if ck is not None:
        return js_text(ck)
    rid = e.get("record_id")
    if rid is not None:
        return js_text(rid)
    org_id = as_mapping(e.get("payload")).get("orgId")
    # ?? '__platform__': only None/undefined becomes platform; "" is kept.
    return f"schema:{js_text(org_id) if org_id is not None else '__platform__'}"


def _checkpoint_chain_key(cp: DumpRow) -> str:
    """Group identity for a checkpoint, which is NOT always its record_id.

    A schema chain's checkpoint carries a derived UUIDv8 in record_id (the
    Server needs a non-null uuid for a chain whose rows have none), so joining
    on that column strands the checkpoint and reports CHECKPOINT_ROW_MISSING
    against a healthy vault. Join on the producer's chain_key; fall back to
    record_id for older dumps, which is correct for every chain except schema
    chains.
    """
    ck = cp.get("chain_key")
    if ck is not None:
        return js_text(ck)
    rid = cp.get("record_id")
    # A checkpoint with neither key is malformed; group it under "" so it still
    # surfaces as an orphan rather than silently joining a real chain.
    return js_text(rid) if rid is not None else ""


def _chain_label(chain_key: str) -> str:
    """How a chain is named in failure messages. A per-record key IS a record
    id, so "Record <uuid>" is a lookup an auditor can act on; a schema key is
    not, and labelling it that way sent auditors to /v1/records/{id} for a 404,
    so it is named as the chain it actually is.
    """
    return f"Chain {chain_key}" if chain_key.startswith("schema:") else f"Record {chain_key}"


def _normalize_entry(e: DumpRow, scope_id: str = "", batches: DumpBatches | None = None) -> dict[str, Any]:
    """Adapt a raw vault row into the shape ``verify_entry`` reads, carrying the
    dump-only inputs (binding payload, OIDC-actor columns, write time) and the
    batch proof the dump's leaves give it."""
    return {
        # The raw row: verify_entry reads its columns as @agledger/verify hands
        # them to verify-core, a missing one apart from a null one.
        DUMP_ROW: e,
        "batch": batches.proof_for(scope_id, e.get("chain_position")) if batches is not None else None,
        "chainPosition": e.get("chain_position"),
        "integrity": {
            "payloadHash": e.get("payload_hash"),
            "previousHash": e.get("previous_hash"),
            "coseSign1": e.get("cose_sign1"),
            "signingKeyId": e.get("signing_key_id"),
        },
        "payload": e.get("payload"),
        "entryType": e.get("entry_type"),
        "recordId": e.get("record_id"),
        "createdAt": e.get("created_at"),
        # Always attach for the dump path (TS toNormalizedEntry does too); the
        # all-null/undefined case passes the OIDC check. `synthesized` stays None
        # when the column is absent, preserving the tri-state.
        "actorOidc": {
            "iss": e.get("actor_oidc_iss"),
            "sub": e.get("actor_oidc_sub"),
            "synthesized": e.get("actor_oidc_synthesized"),
        },
        # The actor columns a report displays as "who did this" are
        # signature-covered (CWT_Claims label 15 -> -65539), so they are
        # cross-checked rather than taken on trust. Required in the dump shape,
        # so this check is always applicable on the dump path.
        "actorId": e.get("actor_key_id"),
        "actorRole": e.get("actor_role"),
        "actorOwnerId": e.get("actor_owner_id"),
    }


def _collect_chain_failures(
    scope_id: str,
    normalized: list[dict[str, Any]],
    keys: KeyCache,
    failures: list[Failure],
    agent_keys: Mapping[str, str] | None = None,
    agent_counts: AgentSignatureCounts | None = None,
    agent_check: list[CheckApplicability] | None = None,
    applied: set[str] | None = None,
    accounted: list[AccountedEntry] | None = None,
    federation_keys: FederationKeyRegistry | None = None,
    wire_counts: FederationWireCounts | None = None,
    allow_after_retirement: bool = False,
    batches: DumpBatches | None = None,
    seal_check: HistorySealCheck | None = None,
) -> list[EntryVerificationResult]:
    """Walk one chain group via the shared per-entry body, flatten any invalid
    entry into a Failure, and return each entry's result in chain order.

    The dump passes NO key-policy options (all dump keys are embedded).
    previousHash advances even on a failed entry, matching the export walk and
    verify-core. An entry with no signing key id after one that names a key, or
    written at or after ``keys.signing_since``, fails CHAIN_ENTRY_UNSIGNED."""
    prev_payload_hash: object = None
    signed_before = False
    results: list[EntryVerificationResult] = []
    for i, entry in enumerate(normalized):
        result = verify_entry(
            entry,
            i + 1,
            prev_payload_hash,
            keys,
            None,
            False,
            applied,
            signed_before=signed_before,
            batch_heads=batches.heads if batches is not None else None,
            batch_pending_since=batches.pending_since if batches is not None else None,
            # A batch leaf hashes the chain's uuid, which for a schema chain is
            # not the key its rows are grouped under.
            batch_chain_key=batch_chain_key(scope_id),
        )
        row = chain_row(entry)
        if row.signing_key_id is not None:
            signed_before = True
        if result.valid and result.accounted is None and agent_counts is not None and agent_check is not None:
            result = check_agent_signature(entry, result, agent_keys, agent_counts, agent_check)
        if result.valid and result.accounted is None and wire_counts is not None:
            result = check_sealed_federation_wire(
                entry, result, federation_keys, wire_counts, applied, allow_after_retirement
            )
        if seal_check is not None:
            result = seal_check.check(row.signing_key_id, i + 1, result, applied)
        if result.accounted is not None and accounted is not None:
            chain, record_id, org_id = chain_of_scope(scope_id)
            accounted.append(
                AccountedEntry(
                    chain=chain,
                    record_id=record_id,
                    org_id=org_id,
                    scope_id=scope_id,
                    position=result.position,
                    key_id=js_text(row.signing_key_id) if row.signing_key_id is not None else "",
                    detail=result.accounted,
                )
            )
        if not result.valid and result.code is not None:
            failures.append(
                Failure(
                    code=result.code,
                    message=f"{_chain_label(scope_id)} pos {result.position}: {result.detail}",
                    scope_id=scope_id,
                    position=result.position,
                )
            )
        results.append(result)
        prev_payload_hash = row.payload_hash
    return results


#: The entry type that records a cert's issuance, with its public key signed in.
_CERT_ISSUED = "EPHEMERAL_CERT_ISSUED"


def _harvest_cert_keys(
    rows: list[DumpRow],
    results: list[EntryVerificationResult],
    registry: dict[str, str],
) -> int:
    """Add to ``registry`` the agent cert public keys a verified chain signs,
    and return how many were new.

    Each ``EPHEMERAL_CERT_ISSUED`` entry on the platform-ops chain signs its
    cert's ``publicKeyJwk`` (Servers from 1.8.0 on). Called only for a chain
    that verified with no failure, its checkpoints included, and reads only
    entries whose vault signature checked ``ok``, so every key taken is one the
    Server signed and nobody changed since. The key is read from the signed
    predicate, never the row copy, and filed under its own JWK
    thumbprint, which is how a sealed agent signature names its cert, so a key
    can only ever check the signatures made under it. Mirrors
    ``@agledger/verify``."""
    added = 0
    for row, result in zip(rows, results, strict=False):
        if result.signature != "ok":
            continue
        cose = row.get("cose_sign1")
        predicate = decode_cose_predicate(base64.b64decode(cose)) if isinstance(cose, str) else None
        if predicate is None or predicate.get("entry_type") != _CERT_ISSUED:
            continue
        jwk = as_mapping(predicate.get("payload")).get("publicKeyJwk")
        thumbprint = agent_jwk_thumbprint(jwk)
        spki = agent_jwk_to_spki(jwk)
        if thumbprint is None or spki is None or thumbprint in registry:
            continue
        registry[thumbprint] = spki
        added += 1
    return added


@dataclass(frozen=True)
class _CheckpointSeals:
    """What the checkpoint pass of one chain holds its checkpoints to: the
    dump's seals, this chain's proofs, and where an unsealed key is listed."""

    holder: DumpHistorySeals
    proofs: Mapping[str, Mapping[str, Any] | None]
    unsealed: Callable[[str, str], None]


def _verify_vault_checkpoints(
    by_chain: dict[str, list[DumpRow]],
    checkpoints: list[DumpRow],
    keys: KeyCache,
    failures: list[Failure],
    accounted: list[AccountedEntry],
    seals: _CheckpointSeals | None = None,
) -> bool:
    """Cross-check signed checkpoints against the live chain. A checkpoint
    outlives removed or rewritten chain entries, so a chain shorter than (or
    hash-mismatched with) its anchor is evidence of tampering. A checkpoint a
    ``distrusted_keys`` entry accounts for is set aside into ``accounted``
    before anything about its row or chain is read.

    Returns whether the chain was compared with at least one checkpoint, which
    is what holds its length: one set aside is never compared with anything."""
    set_aside: set[int] = set()
    for cp in checkpoints:
        chain_key = _checkpoint_chain_key(cp)
        label = _chain_label(chain_key)
        position = cp.get("chain_position")
        # Set aside before anything about the row or the chain is read.
        if cp.get("signing_key_id") is not None:
            kid = str(cp.get("signing_key_id"))
            under = _set_aside_under(keys, kid, cp.get("created_at"), cp.get("cose_sign1"))
            if under is not None:
                set_aside.add(id(cp))
                chain, record_id, org_id = chain_of_scope(chain_key)
                accounted.append(
                    AccountedEntry(
                        chain=chain,
                        record_id=record_id,
                        org_id=org_id,
                        scope_id=chain_key,
                        position=cast("int", position),
                        key_id=kid,
                        detail=_set_aside_detail("Checkpoint", cp.get("created_at"), kid, under),
                    )
                )
                continue
        chain = by_chain.get(chain_key, [])
        idx = int(position) - 1 if isinstance(position, int) else -1
        entry = chain[idx] if 0 <= idx < len(chain) else None
        if entry is None:
            failures.append(
                Failure(
                    code="CHECKPOINT_ROW_MISSING",
                    message=(
                        f"{label}: checkpoint at position {position} has no "
                        f"matching audit_vault row (chain length {len(chain)})"
                    ),
                    scope_id=chain_key,
                    position=_as_int(position),
                )
            )
            continue
        if entry.get("payload_hash") != cp.get("payload_hash"):
            failures.append(
                Failure(
                    code="CHECKPOINT_HASH_MISMATCH",
                    message=(
                        f"{label} pos {position}: checkpoint payload_hash does "
                        f"not match audit_vault row"
                    ),
                    scope_id=chain_key,
                    position=_as_int(position),
                )
            )
            continue

        # The claim signed in the checkpoint, held to the row: after the row and hash
        # cross-checks and before anything about the key, as the Server orders it.
        vault_claim = _claim_disagreement(
            cp.get("cose_sign1"),
            lambda c: [
                ("position", c.position, _row(cp, "chain_position")),
                ("chain_tip_hash", c.predicate.get("chain_tip_hash", _MISSING), f"sha256:{cp.get('payload_hash')}"),
                ("subject digest", c.subject_sha256, _uuid_subject_digest(cp.get("record_id"))),
                ("kid", c.kid, _kid_column(cp)),
            ],
        )
        if vault_claim is not None:
            failures.append(
                Failure(
                    code="CHECKPOINT_CLAIM_MISMATCH",
                    message=f"{label} pos {position}: checkpoint claim does not match its row: {vault_claim}",
                    scope_id=chain_key,
                    position=_as_int(position),
                )
            )
            continue

        signing_key_id = cp.get("signing_key_id")
        # An unsigned checkpoint is legitimate only from before the install
        # began signing.
        if signing_key_id is None and written_while_signing(cp.get("created_at"), keys.signing_since):
            failures.append(
                Failure(
                    code="CHECKPOINT_UNSIGNED",
                    message=(
                        f"{label} pos {position}: checkpoint has no signing_key_id but was "
                        f"written {cp.get('created_at')}, at or after the earliest signing "
                        f"key activation {keys.signing_since}"
                    ),
                    scope_id=chain_key,
                    position=_as_int(position),
                )
            )
            continue
        sig = _checkpoint_signature_outcome(cp.get("cose_sign1"), signing_key_id, keys)
        if sig == "missing-key":
            failures.append(
                Failure(
                    code="CHAIN_SIGNATURE_MISSING_KEY",
                    message=(
                        f"{label} pos {position}: checkpoint signing_key_id "
                        f'"{signing_key_id}" not in dumped key registry'
                    ),
                    scope_id=chain_key,
                    position=_as_int(position),
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif sig == "unanchored":
            failures.append(
                Failure(
                    code="CHECKPOINT_KEY_UNANCHORED",
                    message=_unanchored_message(f"{label} pos {position}", "checkpoint signing_key_id", signing_key_id),
                    scope_id=chain_key,
                    position=_as_int(position),
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif sig == "invalid":
            failures.append(
                Failure(
                    code="CHECKPOINT_SIGNATURE_INVALID",
                    message=(
                        f"{label} pos {position}: checkpoint COSE_Sign1 "
                        f"signature does not verify"
                    ),
                    scope_id=chain_key,
                    position=_as_int(position),
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif signing_key_id is not None:
            # The signature's own bytes, then the key's window, and only then
            # that this host could not establish the key or compute the
            # signature: the checks that need no computation run whatever this
            # host computes.
            kid = str(signing_key_id)
            registered = cast("RegisteredKey", keys.entry(kid))
            window = _key_window_failure(
                kid,
                registered,
                cp.get("created_at"),
                "Checkpoint",
                f"{label} pos {position}",
                ("CHECKPOINT_KEY_NOT_YET_ACTIVE", "CHECKPOINT_KEY_EXPIRED"),
            )
            if window is not None:
                failures.append(
                    Failure(
                        code=window[0],
                        message=window[1],
                        scope_id=chain_key,
                        position=_as_int(position),
                        signing_key_id=kid,
                    )
                )
            elif registered.trust == "undecided":
                failures.append(
                    Failure(
                        code="CHAIN_UNSUPPORTED_ALGORITHM",
                        message=_undecided_message(f"{label} pos {position}", signing_key_id),
                        scope_id=chain_key,
                        position=_as_int(position),
                        signing_key_id=kid,
                    )
                )
            elif sig == "unsupported":
                failures.append(
                    Failure(
                        code="CHAIN_UNSUPPORTED_ALGORITHM",
                        message=(
                            f"{label} pos {position}: checkpoint signing key "
                            f"commits to an algorithm this verifier build cannot compute"
                        ),
                        scope_id=chain_key,
                        position=_as_int(position),
                        signing_key_id=kid,
                    )
                )
            elif seals is not None:
                # A checkpoint a classical key signed is held to the history
                # seal covering that key, as an entry is: at or below the
                # sealed position.
                standing = seal_standing(
                    seals.holder.plan,
                    kid,
                    batch_chain_key(chain_key),
                    seals.proofs,
                    cast("int", position),
                    lambda at: as_mapping(chain[at - 1]).get("payload_hash", _UNDEFINED) if 0 < at <= len(chain) else _UNDEFINED,
                    "Checkpoint",
                )
                if standing is not None and standing.state == "unsealed":
                    seals.unsealed(kid, standing.detail or "")
                elif standing is not None and standing.state == "failed":
                    failures.append(
                        Failure(
                            code=cast("FailureCode", standing.code),
                            message=f"{label} pos {position}: {standing.detail}",
                            scope_id=chain_key,
                            position=_as_int(position),
                            signing_key_id=kid,
                        )
                    )
    held = len(checkpoints) > len(set_aside)
    if not set_aside:
        return held

    chain_key = _checkpoint_chain_key(checkpoints[0])
    label = _chain_label(chain_key)
    # The chain is judged
    # against the newest checkpoint not set aside, and a longer run above it
    # than a rotation leaves is rows planted under the leaked key.
    newest_first = sorted(checkpoints, key=lambda c: position_key(c.get("chain_position")))
    newest_first.reverse()
    run = next((i for i, c in enumerate(newest_first) if id(c) not in set_aside), len(newest_first))
    if run > ACCOUNTED_CHECKPOINT_RUN_CAP:
        failures.append(
            Failure(
                code="CHECKPOINT_ACCOUNTED_RUN_EXCEEDED",
                message=(
                    f"{label}: {run} checkpoints a distrustedKeys entry accounts for sit above the newest one it "
                    f"does not, more than the {ACCOUNTED_CHECKPOINT_RUN_CAP} a walk reads"
                ),
                scope_id=chain_key,
                position=_as_int(newest_first[ACCOUNTED_CHECKPOINT_RUN_CAP].get("chain_position")),
            )
        )
        return held
    # Nothing but set-aside checkpoints is left. The Server reports the same
    # for a record chain and the platform-ops chain.
    if (
        not by_chain.get(chain_key)
        and len(set_aside) == len(checkpoints)
        and not chain_key.startswith("schema:")
    ):
        failures.append(
            Failure(
                code="CHECKPOINT_ACCOUNTED_ONLY",
                message=(
                    f"{label}: the dump holds no entry for this chain, and its only checkpoints "
                    f"({len(checkpoints)}) are ones a distrustedKeys entry accounts for, so nothing vouches for the "
                    "chain and nothing explains its absence"
                ),
                scope_id=chain_key,
                position=0,
            )
        )
    return held


def verify_vault_chains(
    entries: list[DumpRow],
    checkpoints: list[DumpRow],
    signing_keys: list[DumpRow],
    keys: KeyCache | None = None,
    *,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    allow_after_retirement: bool = False,
    batches: DumpBatches | None = None,
    history_seals: DumpHistorySeals | None = None,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    as_of: str | None = None,
) -> VaultChainsReport:
    """Verify the audit_vault chains + checkpoint cross-check. Pass a prebuilt
    ``keys`` registry to share it (and its lazy key-DER cache) with the
    org-reads pass; otherwise one is built from ``signing_keys``.

    ``batches`` carries the dump's batch heads and leaves, built with the same
    ``keys``; an entry with the batch marker is verified through them.

    ``history_seals`` carries the dump's history seals and their leaves,
    judged against the same ``keys`` and the walk that anchored them; on a
    walk that reaches an ML-DSA key, every entry a classical key signed is
    held to the seal covering that key.

    ``agent_keys`` are agent cert key JWKs, bare or as
    ``{"publicKeyJwk": {...}}``, as on
    :func:`~agledger.verify.verify_export`; the dump does not carry them. Every
    chain walk re-verifies the sealed agent signatures whose cert thumbprint
    matches one. Anything that is not an agent cert key JWK raises
    ``TypeError``.

    ``anchor_documents`` and ``as_of`` are as on :func:`verify_dump`."""
    from agledger.verify.dump_anchors import DumpAnchors, read_anchor_documents_option

    documents = read_anchor_documents_option(anchor_documents)
    anchors = DumpAnchors(documents, as_of) if documents is not None else None
    read_after_signed = _read_time_guard(as_of)
    if read_after_signed is not None:
        for cp in checkpoints:
            read_after_signed(
                cp.get("cose_sign1"),
                lambda cp=cp: (
                    f"the checkpoint at position {js_text(cp.get('chain_position'))} of "
                    f"{_chain_noun(_checkpoint_chain_key(cp))}"
                ),
            )
    failures: list[Failure] = []
    accounted: list[AccountedEntry] = []
    accounted_checkpoints: list[AccountedEntry] = []
    # Caller keys first, then the cert keys each clean chain signs. A chain can
    # only use keys harvested from chains closed before it; the producer sorts
    # the platform-ops chain (the all-zero record id) first, so on a dump in
    # producer order every record chain sees every cert key. Out of order, a
    # signature simply goes unchecked, never misjudged.
    agent_registry: dict[str, str] = (
        dict(build_agent_key_registry(agent_keys)) if agent_keys is not None else {}
    )
    federation_registry = (
        build_federation_key_registry(federation_keys) if federation_keys is not None else None
    )
    cert_keys_from_chain = 0
    agent_counts = AgentSignatureCounts()
    agent_check: list[CheckApplicability] = ["skipped_no_input"]
    wire_counts = FederationWireCounts()
    applied: set[str] = set()

    # Empty-vault fail-closed: zero vault entries must NOT verify clean.
    if len(entries) == 0:
        failures.append(
            Failure(
                code="CHAIN_EMPTY",
                message=(
                    "audit_vault contains zero entries: empty or truncated vault, "
                    "refusing to report clean."
                ),
            )
        )
        return VaultChainsReport(
            0,
            0,
            len(checkpoints),
            failures,
            optional_checks=optional_checks_report(set(), walked=keys is not None and keys.walked),
            batch_head_count=batches.head_count if batches is not None else 0,
            history_seal_count=history_seals.seal_count if history_seals is not None else 0,
            anchors=anchors.report if anchors is not None else None,
        )

    if keys is None:
        keys = _build_vault_key_registry(signing_keys)
    if batches is None:
        batches = DumpBatches([], [], keys)
    dump_batches = batches
    if history_seals is None:
        history_seals = DumpHistorySeals([], [], keys, None)
    dump_seals = history_seals
    seal_counts = HistorySealCounts()

    def unsealed_key(key_id: str, detail: str) -> None:
        if not any(k.key_id == key_id for k in seal_counts.unsealed_keys):
            seal_counts.unsealed_keys.append(UnsealedKey(key_id, detail))
    checkpoints_by_chain: dict[str, list[DumpRow]] = {}
    for cp in checkpoints:
        checkpoints_by_chain.setdefault(_checkpoint_chain_key(cp), []).append(cp)

    def report(record_count: int, entry_count: int) -> VaultChainsReport:
        return VaultChainsReport(
            record_count=record_count,
            entry_count=entry_count,
            checkpoint_count=len(checkpoints),
            checkpointed_chain_count=checkpointed_chain_count,
            failures=failures,
            accounted=accounted,
            accounted_checkpoints=accounted_checkpoints,
            agent_signatures_present=agent_counts.present,
            agent_signatures_verified=agent_counts.verified,
            federation_wire=wire_counts,
            cert_keys_from_chain=cert_keys_from_chain,
            signed_entries=signed_entries,
            batched_entries=batched_entries,
            pending_entries=pending_entries,
            batch_head_count=dump_batches.head_count,
            sealed_entries=seal_counts.sealed,
            unsealed_entries=seal_counts.unsealed,
            history_seal_count=dump_seals.seal_count,
            unsealed_keys=list(seal_counts.unsealed_keys),
            agent_and_federation_keys=[
                *agent_registry.values(),
                *(k.public_key for listed in (federation_registry or {}).values() for k in listed),
            ],
            optional_checks=optional_checks_report(
                applied | ({"agent_signature"} if agent_check[0] == "applied" else set()),
                walked=keys.walked,
            ),
            anchors=anchors.report if anchors is not None else None,
        )

    # The walk reads the file in producer order (chain_key, then position), as
    # @agledger/verify streams it: a chain is verified when the next row
    # belongs to another chain_key. What was closed before a refused row keeps
    # its findings.
    open_chains: dict[str, list[DumpRow]] = {}
    closed: set[str] = set()
    chain_count = 0
    checkpointed_chain_count = 0
    signed_entries = 0
    batched_entries = 0
    pending_entries = 0

    def close_chain(chain_key: str) -> None:
        nonlocal chain_count, checkpointed_chain_count, cert_keys_from_chain, signed_entries
        nonlocal batched_entries, pending_entries
        rows = open_chains.pop(chain_key, None)
        if rows is None:
            return
        closed.add(chain_key)
        chain_count += 1
        rows.sort(key=lambda r: position_key(r.get("chain_position")))
        failures_before = len(failures)
        normalized = [_normalize_entry(e, chain_key, dump_batches) for e in rows]
        dump_batches.release(chain_key)
        # A seal leaf hashes the chain's uuid, as a batch leaf does.
        seal_proofs = dump_seals.proofs_for(chain_key)
        seal_check = HistorySealCheck(dump_seals.plan, seal_proofs, batch_chain_key(chain_key), normalized, seal_counts)
        dump_seals.release(chain_key)
        results = _collect_chain_failures(
            chain_key,
            normalized,
            keys,
            failures,
            agent_registry,
            agent_counts,
            agent_check,
            applied,
            accounted,
            federation_registry,
            wire_counts,
            allow_after_retirement,
            dump_batches,
            seal_check,
        )
        if anchors is not None:
            anchors.observe_chain(chain_key, rows, results, checkpoints_by_chain.get(chain_key, []))
        signed_entries += sum(1 for r in results if r.signature == "ok")
        batched_entries += sum(1 for r in results if r.signature == "ok" and r.batched is True)
        pending_entries += sum(1 for r in results if r.signature == "pending")
        if _verify_vault_checkpoints(
            {chain_key: rows},
            checkpoints_by_chain.pop(chain_key, []),
            keys,
            failures,
            accounted_checkpoints,
            _CheckpointSeals(dump_seals, seal_proofs, unsealed_key),
        ):
            checkpointed_chain_count += 1
        if len(failures) == failures_before:
            cert_keys_from_chain += _harvest_cert_keys(rows, results, agent_registry)

    issuers = IssuerContinuity()
    previous_chain_key: str | None = None
    for seen, e in enumerate(entries, start=1):
        # Format gate: format 2.0 requires cose_sign1 on every vault row. A row
        # lacking it is a pre-cutover shape, so fail closed rather than parse
        # it; one such row means the dump came from a pre-cutover Server.
        if not e.get("cose_sign1"):
            failures.append(
                Failure(
                    code="UNSUPPORTED_FORMAT",
                    message=(
                        f"audit_vault row {e.get('id')} lacks cose_sign1: pre-2.0 dump "
                        f"shape. This verifier reads exportFormatVersion 2.0 / RFC8949-CDE; "
                        f"re-export from a current AGLedger instance."
                    ),
                    scope_id=_as_str(e.get("record_id")),
                    position=_as_int(e.get("chain_position")),
                )
            )
            return report(0, seen)
        record_id = e.get("record_id")
        chain_key = _chain_key(e)
        if read_after_signed is not None:
            read_after_signed(
                e.get("cose_sign1"),
                lambda e=e, chain_key=chain_key: (
                    f"entry {js_text(e.get('id'))} (position {js_text(e.get('chain_position'))} of "
                    f"{_chain_noun(chain_key)})"
                ),
            )
        issuers.observe(chain_key, e)
        if previous_chain_key is not None and chain_key != previous_chain_key:
            close_chain(previous_chain_key)
        previous_chain_key = chain_key
        if chain_key in closed:
            failures.append(
                Failure(
                    code="UNSUPPORTED_FORMAT",
                    message=(
                        f"audit_vault is not in producer order: rows for chain {chain_key} reappear "
                        f"after the chain was closed (row {e.get('id')}, position {e.get('chain_position')}). "
                        "Chains must be contiguous, as emitted by the shipped dump tool; re-export "
                        "rather than reordering the file."
                    ),
                    scope_id=_as_str(record_id),
                    position=_as_int(e.get("chain_position")),
                )
            )
            return report(chain_count, seen)
        open_chains.setdefault(chain_key, []).append(e)

    for chain_key in list(open_chains):
        close_chain(chain_key)
    # Checkpoints whose chain has no row left at all.
    for orphaned in checkpoints_by_chain.values():
        _verify_vault_checkpoints({}, orphaned, keys, failures, accounted_checkpoints)
    failures.extend(issuers.findings() or [])
    if anchors is not None:
        anchors.finish(keys, failures.append)
    return report(chain_count, len(entries))


def _group_by_org(rows: list[DumpRow]) -> dict[str, list[DumpRow]]:
    by_org: dict[str, list[DumpRow]] = {}
    for r in rows:
        by_org.setdefault(str(r.get("org_id")), []).append(r)
    return by_org


def _detect_checkpoint_forks(
    checkpoints: list[DumpRow], set_aside: Mapping[int, object], failures: list[Failure]
) -> None:
    by_key: dict[str, DumpRow] = {}
    for cp in checkpoints:
        # A tree head set aside is not evidence, of a fork or of anything else.
        if id(cp) in set_aside:
            continue
        key = f"{cp.get('org_id')}:{cp.get('tree_size')}"
        prior = by_key.get(key)
        if prior is not None and prior.get("root_hash") != cp.get("root_hash"):
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_FORK",
                    message=(
                        f"Org {cp.get('org_id')}: two checkpoints at tree_size "
                        f"{cp.get('tree_size')} carry different root_hash "
                        f"({prior.get('id')} vs {cp.get('id')}): Server fork or key compromise"
                    ),
                    scope_id=_as_str(cp.get("org_id")),
                    tree_size=_as_int(cp.get("tree_size")),
                )
            )
        elif prior is None:
            by_key[key] = cp


@dataclass(frozen=True)
class _SetAside:
    """A read-log row set aside under a distrusted key (:func:`_set_aside_under`)."""

    key_id: str
    key: RegisteredKey


@dataclass
class _MustSign:
    """Whether an earlier leaf in this org's log names a real signing key."""

    signed_before: bool = False


def _check_leaf_signature(
    org_id: str,
    leaf: DumpRow,
    envelope: bytes,
    keys: KeyCache,
    must_sign: _MustSign,
) -> Failure | _SetAside | None:
    """Grade one read-log leaf's signature the way the Server does, after its
    index, hash and claim have been checked. Returns the failure, the key the
    leaf is set aside under (:func:`_set_aside_under`), or None when it holds
    up.

    The leaf has no signing-key column, so the envelope's signature-covered kid
    is the only marker it has. The unsigned sentinel kid is reduced coverage
    only before the install began signing and before any signed leaf in the
    org's log. Any other kid names
    a key: it must be in the dumped registry and its signature must verify,
    because otherwise a forger could name any kid and skip the unsigned rule.
    ``must_sign.signed_before`` is set by any leaf naming a real key, whatever
    its own verdict, as the Server's walk does. Mirrors ``@agledger/verify``.
    """
    at = f"Org {org_id} leaf {leaf.get('leaf_index')}"
    leaf_index = _as_int(leaf.get("leaf_index"))
    kid = decode_cose_kid(envelope)
    if kid is None:
        what = (
            "carries no kid"
            if decode_cose_parts(envelope) is not None
            else "does not decode as a COSE_Sign1 envelope"
        )
        return Failure(
            code="TENANT_READ_SIGNATURE_INVALID",
            message=f"{at}: cose_sign1 {what}, so no signature can be attributed to it",
            scope_id=org_id,
            leaf_index=leaf_index,
        )
    if kid == UNSIGNED_KID_SENTINEL:
        why: str | None = None
        if must_sign.signed_before:
            why = "follows a signed leaf in the same org log"
        elif written_while_signing(leaf.get("read_at"), keys.signing_since):
            why = (
                f"was written {leaf.get('read_at')}, at or after the earliest signing key "
                f"activation {keys.signing_since}"
            )
        if why is None:
            return None
        return Failure(
            code="TENANT_READ_LEAF_UNSIGNED",
            message=f"{at}: leaf is unsigned (kid {UNSIGNED_KID_SENTINEL}) but {why}",
            scope_id=org_id,
            leaf_index=leaf_index,
        )
    must_sign.signed_before = True
    under = _set_aside_under(keys, kid, leaf.get("read_at"), leaf.get("cose_sign1"))
    if under is not None:
        return _SetAside(kid, under)
    key = keys.entry(kid)
    if key is None:
        return Failure(
            code="CHAIN_SIGNATURE_MISSING_KEY",
            message=f'{at}: leaf kid "{kid}" not in dumped key registry',
            scope_id=org_id,
            leaf_index=leaf_index,
            signing_key_id=kid,
        )
    if key.trust == "unanchored":
        return Failure(
            code="TENANT_READ_KEY_UNANCHORED",
            message=_unanchored_message(at, "leaf kid", kid),
            scope_id=org_id,
            leaf_index=leaf_index,
            signing_key_id=kid,
        )
    # Fail closed on ANY non-ok outcome; an all-zero signature under a real kid
    # is a wiped signature, as the Server grades it. The signature's own
    # bytes, then the key's window, and only then that this host could not
    # establish the key or compute the signature.
    outcome = verify_cose_sign1(envelope, key)
    if outcome not in ("ok", "unsupported-key-algorithm"):
        return Failure(
            code="TENANT_READ_SIGNATURE_INVALID",
            message=f"{at}: COSE_Sign1 signature does not verify ({outcome})",
            scope_id=org_id,
            leaf_index=leaf_index,
            signing_key_id=kid,
        )
    window = _key_window_failure(
        kid, key, leaf.get("read_at"), "Leaf", at, ("TENANT_READ_KEY_NOT_YET_ACTIVE", "TENANT_READ_KEY_EXPIRED")
    )
    if window is not None:
        return Failure(code=window[0], message=window[1], scope_id=org_id, leaf_index=leaf_index, signing_key_id=kid)
    if key.trust == "undecided":
        return Failure(
            code="CHAIN_UNSUPPORTED_ALGORITHM",
            message=_undecided_message(at, kid),
            scope_id=org_id,
            leaf_index=leaf_index,
            signing_key_id=kid,
        )
    if outcome == "ok":
        return None
    return Failure(
        code="CHAIN_UNSUPPORTED_ALGORITHM",
        message=(
            f"{at}: this leaf's signature could NOT BE CHECKED. "
            f"{describe_unsupported_algorithm(kid, key.spki_base64)}"
        ),
        scope_id=org_id,
        leaf_index=leaf_index,
        signing_key_id=kid,
    )


def _reader_oidc_disagreement(leaf: Mapping[str, Any]) -> str | None:
    """Where a read-log row's ``actor_oidc_iss`` / ``actor_oidc_sub`` differ
    from the person its leaf signs (``predicate.on_behalf_of.oidc``), say how;
    ``None`` when they agree, or when the dump predates the columns. A leaf
    that signs no person matches only a row whose columns are both null.
    Mirrors ``@agledger/verify``'s ``readerOidcDisagreement``."""
    if "actor_oidc_iss" not in leaf and "actor_oidc_sub" not in leaf:
        return None
    claim = _decode_signed_claim(_envelope_bytes(leaf.get("cose_sign1")))
    on_behalf_of = claim.predicate.get("on_behalf_of") if claim is not None else None
    signed_oidc = cast("Mapping[str, Any]", on_behalf_of).get("oidc") if isinstance(on_behalf_of, Mapping) else None
    signed = cast("Mapping[str, Any]", signed_oidc) if isinstance(signed_oidc, Mapping) else None
    signed_iss = signed.get("iss") if signed is not None and isinstance(signed.get("iss"), str) else None
    signed_sub = signed.get("sub") if signed is not None and isinstance(signed.get("sub"), str) else None
    row_iss = leaf.get("actor_oidc_iss")
    row_sub = leaf.get("actor_oidc_sub")
    if strict_eq(row_iss, signed_iss) and strict_eq(row_sub, signed_sub):
        return None

    def shown(v: object) -> str:
        return "null" if v is None else js_text(v)

    return (
        f"row actor_oidc_iss/sub ({shown(row_iss)}/{shown(row_sub)}) is not the person the leaf signs as "
        f"predicate.on_behalf_of.oidc ({shown(signed_iss)}/{shown(signed_sub)})"
    )


def _verify_one_org_admin_reads_log(
    org_id: str,
    leaves: list[DumpRow],
    checkpoints: list[DumpRow],
    keys: KeyCache,
    failures: list[Failure],
    set_aside_heads: Mapping[int, _SetAside],
    accounted: list[AccountedReadLogEntry],
) -> None:
    leaves.sort(key=lambda r: position_key(r.get("leaf_index")))
    must_sign = _MustSign()

    for i, leaf in enumerate(leaves):
        if not strict_eq(leaf["leaf_index"] if "leaf_index" in leaf else None, i):
            failures.append(
                Failure(
                    code="TENANT_READ_LEAF_INDEX_GAP",
                    message=(
                        f"Org {org_id}: expected leaf_index {i}, got "
                        f"{leaf.get('leaf_index')} (id {leaf.get('id')})"
                    ),
                    scope_id=org_id,
                    leaf_index=_as_int(leaf.get("leaf_index")),
                )
            )
            return  # a gap stops the whole org: the log is incomplete
        # leaf_hash is the RFC 9162 leaf hash, sha256(0x00 || cose_sign1).
        envelope = _envelope_bytes(leaf.get("cose_sign1"))
        recomputed = org_read_leaf_hash(envelope)
        if recomputed != leaf.get("leaf_hash"):
            failures.append(
                Failure(
                    code="TENANT_READ_LEAF_HASH_MISMATCH",
                    message=(
                        f"Org {org_id} leaf {leaf.get('leaf_index')}: sha256(0x00 || cose_sign1) "
                        f"does not match stored leaf_hash"
                    ),
                    scope_id=org_id,
                    leaf_index=_as_int(leaf.get("leaf_index")),
                )
            )
            return  # a tampered leaf stops the whole org
        # The claim is what links each
        # leaf to the one before it and to the record it says was read. The
        # row's other columns say who read, under which filter and in which
        # context: each is signed in the leaf, so a row edited to name another
        # key, org or kind of read disagrees with its own envelope.
        previous = None if i == 0 else leaves[i - 1].get("leaf_hash")
        leaf_parts = decode_cose_parts(envelope)
        actor = _extract_actor_claim(leaf_parts[0]) if leaf_parts is not None else None
        raw_caller = leaf.get("caller_key_id")
        caller_key_id = raw_caller.lower() if isinstance(raw_caller, str) else None
        caller_digest = _uuid_subject_digest(caller_key_id) if caller_key_id is not None else None
        reader_key_id = caller_digest[:32] if caller_digest is not None else None

        def leaf_fields(
            c: _SignedClaim,
            *,
            leaf: Mapping[str, Any] = leaf,
            position: int = i + 1,
            previous: object = previous,
            actor: tuple[str, str, str] | None = actor,
            caller_key_id: str | None = caller_key_id,
            reader_key_id: str | None = reader_key_id,
        ) -> list[tuple[str, object, object]]:
            raw_traces = c.predicate.get("traces")
            traces: Mapping[str, Any] = cast("Mapping[str, Any]", raw_traces) if isinstance(raw_traces, Mapping) else {}
            fields: list[tuple[str, object, object]] = [
                ("position", c.position, position),
                ("previous_hash", c.previous_hash, previous),
                ("record_id", c.predicate.get("record_id", _MISSING), _row(leaf, "record_id")),
                ("subject digest", c.subject_sha256, _uuid_subject_digest(leaf.get("record_id"))),
                ("read_context", traces.get("read_context", _MISSING), _row(leaf, "read_context")),
                ("filter_applied", traces.get("filter_applied", _MISSING), _row(leaf, "filter_applied")),
                ("export_batch_id", traces.get("export_batch_id"), leaf.get("export_batch_id")),
                ("reader_key_id", c.predicate.get("reader_key_id", _MISSING), reader_key_id),
                ("actor key_id", actor[0] if actor is not None else _MISSING, caller_key_id),
            ]
            # An agent's leaf signs the agent as its owner, so its org is not
            # in the signed actor; any other reader's owner is the org the log
            # is of.
            if actor is None or actor[1] != "agent":
                raw_org = _row(leaf, "org_id")
                fields.append(
                    (
                        "actor owner_id (the org)",
                        actor[2] if actor is not None else _MISSING,
                        raw_org.lower() if isinstance(raw_org, str) else raw_org,
                    )
                )
            return fields

        leaf_claim = _claim_disagreement(leaf.get("cose_sign1"), leaf_fields, ("read_at", leaf.get("read_at")))
        if leaf_claim is not None:
            failures.append(
                Failure(
                    code="TENANT_READ_CLAIM_MISMATCH",
                    message=f"Org {org_id} leaf {leaf.get('leaf_index')}: leaf claim does not match its row: {leaf_claim}",
                    scope_id=org_id,
                    leaf_index=_as_int(leaf.get("leaf_index")),
                )
            )
            return
        graded = _check_leaf_signature(org_id, leaf, envelope, keys, must_sign)
        if isinstance(graded, _SetAside):
            accounted.append(
                AccountedReadLogEntry(
                    org_id=org_id,
                    kind="leaf",
                    at=i,
                    key_id=graded.key_id,
                    detail=_set_aside_detail("Leaf", leaf.get("read_at"), graded.key_id, graded.key),
                )
            )
        elif graded is not None:
            failures.append(graded)
            return  # one finding per org, the first met in leaf order
        oidc = _reader_oidc_disagreement(leaf)
        if oidc is not None:
            failures.append(
                Failure(
                    code="TENANT_READ_OIDC_MISMATCH",
                    message=f"Org {org_id} leaf {leaf.get('leaf_index')}: {oidc}",
                    scope_id=org_id,
                    leaf_index=_as_int(leaf.get("leaf_index")),
                )
            )
            return

    leaf_hashes = [str(leaf.get("leaf_hash")) for leaf in leaves]

    for cp in checkpoints:
        # Set aside before its leaf count, root or claim is read.
        head = set_aside_heads.get(id(cp))
        if head is not None:
            accounted.append(
                AccountedReadLogEntry(
                    org_id=org_id,
                    kind="checkpoint",
                    at=cast("int", cp.get("tree_size")),
                    key_id=head.key_id,
                    detail=_set_aside_detail("Tree head", cp.get("checkpoint_at"), head.key_id, head.key),
                )
            )
            continue
        raw_tree_size = cp.get("tree_size")
        tree_size = safe_int(raw_tree_size)
        if tree_size is None or tree_size > len(leaf_hashes):
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_LEAF_COUNT_MISMATCH",
                    message=(
                        f"Org {org_id}: checkpoint {cp.get('id')} signs tree_size "
                        f"{js_text(raw_tree_size)} but dump contains only {len(leaf_hashes)} leaves"
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                )
            )
            continue
        root = org_read_merkle_root(leaf_hashes[:tree_size])
        if root is None or root != cp.get("root_hash"):
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_ROOT_MISMATCH",
                    message=(
                        f"Org {org_id}: checkpoint {cp.get('id')} root_hash "
                        f"{str(cp.get('root_hash'))[:16]} does not match recomputed root "
                        f"{(root or 'none')[:16]}"
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                )
            )
            continue

        # The claim signed in the tree head, held to the row: after the
        # leaf-count and root cross-checks and before anything about the key.
        head_claim = _claim_disagreement(
            cp.get("cose_sign1"),
            lambda c: [
                ("position", c.position, tree_size),
                ("chain_tip_hash", c.predicate.get("chain_tip_hash", _MISSING), f"sha256:{cp.get('root_hash')}"),
                ("count", c.predicate.get("count", _MISSING), tree_size),
                ("subject digest", c.subject_sha256, _row(cp, "root_hash")),
                ("kid", c.kid, _kid_column(cp)),
                # The tree head signs the log it is of as CWT ``sub``: the org.
                ("sub (the log)", c.sub, _row(cp, "log_id")),
                ("sub (the org)", c.sub, _row(cp, "org_id")),
            ],
            ("checkpoint_at", cp.get("checkpoint_at")),
        )
        if head_claim is not None:
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_CLAIM_MISMATCH",
                    message=f"Org {org_id}: checkpoint {cp.get('id')} claim does not match its row: {head_claim}",
                    scope_id=org_id,
                    tree_size=tree_size,
                )
            )
            continue

        signing_key_id = cp.get("signing_key_id")
        if signing_key_id is None and written_while_signing(cp.get("checkpoint_at"), keys.signing_since):
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_UNSIGNED",
                    message=(
                        f"Org {org_id}: checkpoint {cp.get('id')} has no signing_key_id but was "
                        f"written {cp.get('checkpoint_at')}, at or after the earliest signing "
                        f"key activation {keys.signing_since}"
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                )
            )
            continue
        sig = _checkpoint_signature_outcome(cp.get("cose_sign1"), signing_key_id, keys)
        if sig == "missing-key":
            failures.append(
                Failure(
                    code="CHAIN_SIGNATURE_MISSING_KEY",
                    message=(
                        f"Org {org_id}: checkpoint {cp.get('id')} signing_key_id "
                        f'"{signing_key_id}" not in dumped key registry'
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif sig == "unanchored":
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_KEY_UNANCHORED",
                    message=_unanchored_message(
                        f"Org {org_id}: checkpoint {cp.get('id')}", "signing_key_id", signing_key_id
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif sig == "invalid":
            failures.append(
                Failure(
                    code="TENANT_CHECKPOINT_SIGNATURE_INVALID",
                    message=(
                        f"Org {org_id}: checkpoint {cp.get('id')} COSE_Sign1 "
                        f"signature does not verify"
                    ),
                    scope_id=org_id,
                    tree_size=tree_size,
                    signing_key_id=_as_str(signing_key_id),
                )
            )
        elif signing_key_id is not None:
            # As at the vault-checkpoint site: bytes, window, then what this
            # host could not establish or compute.
            kid = str(signing_key_id)
            registered = cast("RegisteredKey", keys.entry(kid))
            window = _key_window_failure(
                kid,
                registered,
                cp.get("checkpoint_at"),
                "Tree head",
                f"Org {org_id}: checkpoint {cp.get('id')}",
                ("TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE", "TENANT_CHECKPOINT_KEY_EXPIRED"),
            )
            if window is not None:
                failures.append(
                    Failure(
                        code=window[0],
                        message=window[1],
                        scope_id=org_id,
                        tree_size=tree_size,
                        signing_key_id=kid,
                    )
                )
            elif registered.trust == "undecided":
                failures.append(
                    Failure(
                        code="CHAIN_UNSUPPORTED_ALGORITHM",
                        message=_undecided_message(f"Org {org_id}: checkpoint {cp.get('id')}", signing_key_id),
                        scope_id=org_id,
                        tree_size=tree_size,
                        signing_key_id=kid,
                    )
                )
            elif sig == "unsupported":
                failures.append(
                    Failure(
                        code="CHAIN_UNSUPPORTED_ALGORITHM",
                        message=(
                            f"Org {org_id}: checkpoint {cp.get('id')} signing key commits "
                            f"to an algorithm this verifier build cannot compute"
                        ),
                        scope_id=org_id,
                        tree_size=tree_size,
                        signing_key_id=kid,
                    )
                )


def verify_org_admin_reads_chains(
    reads: list[DumpRow],
    checkpoints: list[DumpRow],
    signing_keys: list[DumpRow],
    keys: KeyCache | None = None,
) -> TenantAdminReadsReport:
    """Verify the org_admin_reads Merkle log + signed tree heads. Pass a prebuilt
    ``keys`` registry to share it with the vault pass; otherwise one is built
    from ``signing_keys``."""
    failures: list[Failure] = []
    accounted: list[AccountedReadLogEntry] = []
    if keys is None:
        keys = _build_vault_key_registry(signing_keys)
    leaves_by_org = _group_by_org(reads)
    checkpoints_by_org = _group_by_org(checkpoints)

    set_aside_heads: dict[int, _SetAside] = {}
    for cp in checkpoints:
        if cp.get("signing_key_id") is None:
            continue
        kid = str(cp.get("signing_key_id"))
        under = _set_aside_under(keys, kid, cp.get("checkpoint_at"), cp.get("cose_sign1"))
        if under is not None:
            set_aside_heads[id(cp)] = _SetAside(kid, under)
    _detect_checkpoint_forks(checkpoints, set_aside_heads, failures)

    # Walk every org with leaves OR checkpoints: a checkpoint over an empty
    # leaf set would otherwise slip through silently.
    # In first-seen order, as @agledger/verify walks them, so the report lists
    # each org's findings in the same order on every run.
    org_ids = list(dict.fromkeys([*leaves_by_org, *checkpoints_by_org]))
    for org_id in org_ids:
        _verify_one_org_admin_reads_log(
            org_id,
            leaves_by_org.get(org_id, []),
            checkpoints_by_org.get(org_id, []),
            keys,
            failures,
            set_aside_heads,
            accounted,
        )

    # Witness cosignatures are reported, not verified: the Server cannot verify
    # customer-chosen witness keys because their algorithm is untyped.
    witness_cosigned = [
        WitnessCosignedCheckpoint(
            checkpoint_id=str(cp.get("id")), witness_key_id=str(cp.get("witness_key_id"))
        )
        for cp in checkpoints
        if cp.get("witness_signature") is not None and cp.get("witness_key_id") is not None
    ]

    return TenantAdminReadsReport(
        org_count=len(org_ids),
        leaf_count=len(reads),
        checkpoint_count=len(checkpoints),
        witness_cosigned_checkpoints=witness_cosigned,
        failures=failures,
        accounted=accounted,
    )


def walk_dump_keys(
    signing_keys: list[DumpRow],
    key_statements: list[DumpRow],
    *,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
) -> tuple[KeyCache, KeyTrustReport]:
    """Build the dump's key registry and, given ``trust_anchors``, run the
    key-statement walk over its statements in write order, marking each key
    anchored, unanchored or undecided. Returns the registry both passes grade
    against and the report of the walk. Raises ``TypeError`` on a malformed
    anchor or distrusted key, on ``distrusted_keys`` without
    ``trust_anchors``, on a key both pinned and distrusted (the Server refuses
    to start with that pair), and on a statement file the walk cannot order (rows with
    and without ``created_at``)."""
    keys, report, _trust = _walk_dump_keys(
        signing_keys, key_statements, trust_anchors=trust_anchors, distrusted_keys=distrusted_keys
    )
    return keys, report


def _walk_dump_keys(
    signing_keys: list[DumpRow],
    key_statements: list[DumpRow],
    *,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
) -> tuple[KeyCache, KeyTrustReport, KeyTrust | None]:
    """Build the dump's key registry and, given ``trust_anchors``, run the
    key-statement walk over its statements in write order, marking each key
    anchored, unanchored or undecided. Returns the registry both passes grade
    against and the report of the walk. Raises ``TypeError`` on a malformed
    anchor or distrusted key, on ``distrusted_keys`` without
    ``trust_anchors``, on a key both pinned and distrusted (the Server refuses
    to start with that pair), and on a statement file the walk cannot order (rows with
    and without ``created_at``)."""
    check_key_options(trust_anchors, distrusted_keys)
    keys = _build_vault_key_registry(signing_keys)
    trust: KeyTrust | None = None
    if trust_anchors is not None and len(trust_anchors) > 0:
        trust = compute_key_trust(
            keys=[trust_key_from_dump_row(k) for k in signing_keys],
            statements=[key_statement_from_dump_row(r) for r in key_statements],
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
        )
        keys = apply_key_trust(keys, trust)
        # The registry's activated_at columns are unsigned: a writer who strips
        # or moves them later would switch the unsigned-row rule off. With a
        # walk, the activations the anchored keys' statements sign count too,
        # and the earliest of all of them stands, so neither source can loosen
        # the rule.
        signed = [{"activatedAt": e.activated_at} for e in trust.by_digest.values() if e.trusted]
        keys = KeyCache(
            dict(keys.items()),
            signing_since=earliest_key_activation([{"activatedAt": keys.signing_since}, *signed]),
            walked=True,
        )
    return keys, report_key_trust(keys.trust_states(), trust, None), trust


def check_key_options(
    trust_anchors: str | Sequence[str] | None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None,
) -> None:
    """Refuse key options the walk cannot apply, before anything is read:
    a malformed anchor or distrusted key, ``distrusted_keys`` without
    ``trust_anchors``, and a pinned key distrusted with no instant (the Server
    refuses to start with that pair). Raises ``TypeError``."""
    has_anchors = trust_anchors is not None and len(trust_anchors) > 0
    if has_anchors:
        parse_trust_anchors(cast("str | Sequence[str]", trust_anchors))
    if distrusted_keys is not None and len(distrusted_keys) > 0:
        if not has_anchors:
            raise TypeError(
                "distrusted_keys act only inside the key-statement walk, which runs from "
                "trust_anchors; pass trust_anchors as well."
            )
        assert_not_pinned_and_distrusted(trust_anchors, distrusted_keys)


def check_anchor_options(anchor_documents: object, as_of: object) -> None:
    """Refuse an ``anchor_documents`` or ``as_of`` the anchor comparison cannot
    read, before anything is read. Raises ``TypeError``."""
    from agledger.verify.dump_anchors import read_anchor_documents_option, read_as_of

    read_anchor_documents_option(anchor_documents)
    read_as_of(as_of)


def verify_dump_dir(
    dump_dir: str,
    *,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    as_of: str | None = None,
) -> VerifyReport:
    """Load the dump in ``dump_dir`` and verify it, as :func:`verify_dump`
    does. The key options are checked before the directory is read, so a
    refused pin or distrust entry raises ``TypeError`` whether or not the
    directory exists, as ``agledger-verify`` and ``@agledger/verify``'s
    ``verifyDumpStreaming`` refuse it. Raises ``DumpLoadError`` when the
    directory cannot be read."""
    check_key_options(trust_anchors, distrusted_keys)
    check_anchor_options(anchor_documents, as_of)
    return verify_dump(
        load_dump(dump_dir),
        agent_keys=agent_keys,
        federation_keys=federation_keys,
        trust_anchors=trust_anchors,
        distrusted_keys=distrusted_keys,
        allow_after_retirement=allow_after_retirement,
        anchor_documents=anchor_documents,
        as_of=as_of,
    )


def verify_dump(
    dump: Dump,
    *,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    as_of: str | None = None,
) -> VerifyReport:
    """Verify a full-vault dump. Runs the key-statement walk (given
    ``trust_anchors``), the vault-chain pass and the org_admin_reads pass, and
    combines their verdicts.

    ``federation_keys``: peer Servers' federation keys by hub id, as on
    :func:`~agledger.verify.verify_export`. Every sealed peer message on the
    vault is held to its body hash and to its entry; one from a listed hub
    also has its signature re-verified under that key. A message signed by a key
    its sender's history had already retired fails unless
    ``allow_after_retirement`` (see :func:`~agledger.verify.verify_export`).

    ``agent_keys``: agent cert key JWKs (ML-DSA-87, ML-DSA-65 or P-384, or
    Ed25519 for a cert issued before Server 4.0.0). Where an entry's signed
    payload carries a Server-validated agent signature whose cert thumbprint
    matches one, it is re-verified offline in every chain walk; one that does
    not verify fails ``CHAIN_AGENT_SIGNATURE_INVALID``. Without them the check
    reports ``skipped_no_input`` and no verdict changes.

    ``trust_anchors``: SPKI digests (``sha256:<64 hex>``, a list or a comma
    list) of vault keys held or taken out of band. The dump's key statements
    are walked from them, and a key they do not reach anchors nothing it
    signed. Nothing in the dump is ever an anchor. Omitted or empty, no walk
    runs and the verdict is ``unanchored``: the report passes when nothing
    failed, flagged as resting on keys nobody pinned.

    ``distrusted_keys``: the same entries the operator sets in the Server's
    ``VAULT_DISTRUSTED_KEYS`` (``sha256:<64 hex>``, optionally ``@<RFC 3339 instant>``). What such a key
    stored from the instant on (with none, from the retirement a trusted key
    signed for it) counts for nothing in the walk. Requires ``trust_anchors``.

    ``anchor_documents``: anchor documents read from the anchor bucket
    (``vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json``), each an
    :class:`~agledger.verify.anchors.AnchorDocumentInput` or a mapping
    ``{"source", "document", "objectKey"?}`` with ``document`` the parsed
    JSON. Each is compared with the chain its checkpoint signs
    (``vault.anchors``), and the platform-ops chain's RESTORE_EPOCH
    acknowledgements account for what they cover. An unaccounted cut, rewrite
    or fork fails ``ANCHOR_CHAIN_CUT``, ``ANCHOR_CHAIN_REWRITTEN`` or
    ``ANCHOR_FORK``.

    ``as_of``: when the dump was read, as an RFC 3339 instant. Anchors signed
    after it are listed and not judged. With none, an anchor above a chain's
    last entry is listed as ``no_read_time``. A time earlier than the signed
    iat of an entry or checkpoint the dump holds raises ``TypeError`` naming
    it. Anything else raises ``TypeError``.
    """
    check_anchor_options(anchor_documents, as_of)
    # The host refusals this run meets are recorded for it alone; the verdict
    # reads them (see agledger.verify._host_refusal).
    with recording_host_refusals():
        return _verify_dump_run(
            dump,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
            anchor_documents=anchor_documents,
            as_of=as_of,
        )


def _verify_dump_run(
    dump: Dump,
    *,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    as_of: str | None = None,
) -> VerifyReport:
    """:func:`verify_dump`, inside the scope that records its host refusals."""
    # Build the signing-key registry once and share it across both passes; they
    # draw from the same keys and the same walk, so this also shares the lazy
    # key-DER cache.
    keys, key_trust, trust = _walk_dump_keys(
        dump.signing_keys, dump.key_statements, trust_anchors=trust_anchors, distrusted_keys=distrusted_keys
    )
    vault = verify_vault_chains(
        dump.vault_entries,
        dump.vault_checkpoints,
        dump.signing_keys,
        keys,
        agent_keys=agent_keys,
        federation_keys=federation_keys,
        allow_after_retirement=allow_after_retirement,
        batches=DumpBatches(dump.batch_heads, dump.batch_leaves, keys),
        history_seals=DumpHistorySeals(dump.history_seals, dump.history_seal_leaves, keys, trust),
        anchor_documents=anchor_documents,
        as_of=as_of,
    )
    org_admin_reads = verify_org_admin_reads_chains(
        dump.org_admin_reads, dump.org_admin_reads_checkpoints, dump.signing_keys, keys
    )
    # Under a walk every key a vault signature verifies against is anchored, so
    # the signed entries are the anchored signatures; with none, the pin proves
    # nothing and a pass is not trusted.
    key_trust = settle_key_trust(key_trust, vault.signed_entries)
    failed = bool(vault.failures or org_admin_reads.failures or key_trust.findings)

    def passes_unpinned() -> bool:
        return verify_dump(
            dump,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            anchor_documents=anchor_documents,
            as_of=as_of,
        ).ok

    def passes_pinned_on(anchors: list[str]) -> bool:
        return verify_dump(
            dump,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            trust_anchors=anchors,
            distrusted_keys=distrusted_keys,
            anchor_documents=anchor_documents,
            as_of=as_of,
        ).ok

    # A pinned dump that fails only because the pin reaches none of its keys,
    # and passes without it, is unanchored (see pin_not_met); so is one whose
    # pin predates the move to ML-DSA and that passes with the keys it handed
    # over to pinned as well (see pin_predates_successors). ``ok`` stays false.
    #
    # Before both, a dump that would pass had exactly the checks this host
    # refused verified is unverifiable (see agledger.verify._host_refusal), and
    # the reruns behind the unanchored readings do not run.
    failure_codes = [
        *(f.code for f in key_trust.findings),
        *(f.code for f in vault.failures),
        *(f.code for f in org_admin_reads.failures),
    ]
    # The vault's keys first, then the agent and federation keys signatures
    # were held to, the cert keys taken from the chain among them.
    uncomputable = uncomputable_of(
        failure_codes,
        [*(k.spki_base64 for _, k in keys.items()), *vault.agent_and_federation_keys],
        trust.statements.unverifiable if trust is not None else 0,
    )
    # The rerun's own report, when it ran: on a failed dump its first break is
    # one the host's refusals do not explain, by construction. A read log stops
    # at its first leaf this host could not check, so the break behind it is
    # reached only there.
    rerun: list[VerifyReport] = []

    def passes_as_if_host_computed() -> bool:
        report = verify_dump(
            dump,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
            anchor_documents=anchor_documents,
            as_of=as_of,
        )
        rerun.append(report)
        return report.ok

    # Under a pin this host can compute, a key is trusted only through
    # signatures this host computed: the rerun assumes no key statement.
    anchors = parse_trust_anchors(trust_anchors) if trust_anchors else None
    anchor_keys = [k.spki_base64 for _, k in keys.items()]
    statements_assumed = not has_computable_anchor(anchors, anchor_keys, _host_computes_key)
    pin_unmet = False

    def passes_if_computed() -> bool:
        nonlocal pin_unmet
        if holds_with_host_refusals_verified(passes_as_if_host_computed, statements=statements_assumed):
            return True
        # A pin that names no key here anchors nothing on any host: unverifiable
        # when the dump would pass without it had the refused checks verified,
        # and does not pass without it on this host as is (that one reads
        # unanchored by pin_not_met, as on any host). See verify_export.
        pin_unmet = (
            statements_assumed
            and bool(rerun)
            and pin_reaches_no_key(rerun[0].key_trust)
            and not passes_unpinned()
            and holds_with_host_refusals_verified(passes_unpinned)
        )
        return pin_unmet

    unverifiable = is_unverifiable(not failed, uncomputable, passes_if_computed)
    if unverifiable:
        uncomputable = _with_consequences(
            uncomputable,
            failure_codes,
            statements_assumed=statements_assumed,
            anchors=anchors,
            public_keys=anchor_keys,
            pin_unmet=pin_unmet,
        )
    not_met = failed and not unverifiable and not assuming() and pin_not_met(not failed, key_trust, passes_unpinned)
    predates = (
        failed
        and not unverifiable
        and not not_met
        and not assuming()
        and pin_predates_successors(key_trust, passes_pinned_on)
    )
    capped = [VerdictCap("read_time_not_given", d) for d in (vault.anchors.capped if vault.anchors is not None else [])]
    verdict: Verdict = (
        ("unverifiable" if unverifiable else "unanchored" if not_met or predates else "failed")
        if failed
        # Rows under a classical key no history seal covers rest on their
        # classical signatures alone: never trusted. A key lands in
        # unsealed_keys through an entry or a checkpoint it signed.
        else sealed_verdict("trusted" if key_trust.status == "walked" else "unanchored", len(vault.unsealed_keys))
    )
    verdict = cap_verdict(verdict, capped)
    # Key-statement findings are never could-not-compute: a statement this host
    # refused is unverifiable, not a finding.
    first_finding = (
        None
        if not key_trust.findings
        else Failure(
            code=key_trust.findings[0].code,
            message=key_trust.findings[0].detail,
            signing_key_id=key_trust.findings[0].key_id,
        )
    )
    def rerun_break() -> Failure | None:
        b = rerun[0].broken_at if rerun else None
        return b if b is not None and b.code != "CHAIN_UNSUPPORTED_ALGORITHM" else None

    broken_at = (
        None
        if not failed
        else (
            vault.first_refutation
            or org_admin_reads.first_refutation
            or first_finding
            or rerun_break()
            or vault.first_failure
            or org_admin_reads.first_failure
        )
        if verdict == "failed"
        else vault.first_failure or org_admin_reads.first_failure or first_finding
    )
    return VerifyReport(
        ok=not failed,
        vault=vault,
        org_admin_reads=org_admin_reads,
        verdict=verdict,
        key_trust=key_trust,
        pin_predates_successors=predates,
        uncomputable=uncomputable,
        broken_at=broken_at,
        capped=capped,
    )


def report_codes(report: VerifyReport) -> list[FailureCode]:
    """Every failure code a report carries: the key-statement findings, then
    the vault and org_admin_reads failures."""
    return [
        *(f.code for f in report.key_trust.findings),
        *(f.code for f in report.vault.failures),
        *(f.code for f in report.org_admin_reads.failures),
    ]
