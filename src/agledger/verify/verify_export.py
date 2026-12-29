"""Offline verification of AGLedger record audit exports.

Format version 2.0: each entry carries a canonical COSE_Sign1
(RFC 9052 §4.4, tag 18) envelope, signed under the vault key's own
algorithm (ML-DSA, ES384, ES256 or Ed25519), over an in-toto v1 Statement payload,
deterministically CBOR-encoded per RFC 8949 §4.2.1. The hash chain links via
sha256 of the COSE_Sign1 envelope bytes; the per-entry signature is the COSE
signature itself.

Verification walks every entry and asserts:
    1. monotonic chain position (1, 2, 3, ...)
    2. sha256(coseSign1 bytes) == stored payloadHash
    3. previousHash links to the prior entry's payloadHash (genesis must be null)
    4. COSE_Sign1 envelope decodes cleanly
    5. Protected-header chain claim (private label -65537) matches the row's
       position + previousHash: catches a row where the envelope and the
       visible columns disagree about chain identity
    6. COSE_Sign1 signature verifies against the signingPublicKey for the
       entry's signingKeyId
    7. An entry with no signingKeyId is reduced coverage only before the
       install began signing: after an entry in the same chain that names a
       key, or written at or after the earliest activatedAt across the key set
       (retired keys included), it is CHAIN_ENTRY_UNSIGNED

This is the export (per-record) path. Beside the always-run checks above, it
runs the input-gated checks whenever the export carries their inputs (Server
>= v0.26.x): binding-integrity on the row ``payload``, the OIDC-actor
cross-check on ``actorOidc*``, and temporal key-validity on
``signingKeyWindows``. The agent-signature re-check runs when the caller passes
``agent_keys``, and key anchoring when the caller passes ``trust_anchors``: the
signed key statements the export carries are walked from them
(:mod:`agledger.verify.key_statements`), and an entry under a key the walk does
not anchor fails CHAIN_SIGNING_KEY_UNANCHORED. ``VerifyExportResult.optional_checks``
says which ran, and ``VerifyExportResult.key_trust`` what the walk concluded.

This is an independent re-implementation of the shared TS verification core
(``@agledger/verify-core``); it emits the SAME canonical SCREAMING_SNAKE
``FailureCode`` taxonomy and the same per-entry/``broken_at`` shape, so the two
languages agree byte-for-byte over the shared conformance corpus
(``testdata/conformance``). Zero Server dependency: the load-bearing property
of an offline auditor.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, cast

from pydantic import BaseModel

from agledger._canonical_json import same_number
from agledger._runtime_crypto import (
    NO_PROVIDER_REMEDY,
    active_openssl_conf,
    cryptography_build,
    declared_key_algorithm,
    no_provider_cause,
    openssl_fips_active,
    runtime_can_compute,
    runtime_computes_nothing,
)
from agledger.verify._host_refusal import (
    anchored_among,
    assuming,
    assuming_here,
    has_computable_anchor,
    holds_with_host_refusals_verified,
    host_refused,
    recording_host_refusals,
)
from agledger.verify.batch import (
    BATCH_PENDING_GRACE_SECONDS,
    BatchHeadRegistry,
    check_batch_proof,
    is_batched_protected_header,
)
from agledger.verify.cbor_strict import check_strict
from agledger.verify.failures import FailureCode
from agledger.verify.federation_wire import (
    FederationKeyRegistry,
    FederationWireCounts,
    build_federation_key_registry,
    canonicalize_json,
    check_federation_wire,
    extract_federation_wire,
)
from agledger.verify.key_statements import (
    DistrustedKey,
    DistrustSpan,
    KeyStatementInput,
    KeyTrust,
    KeyTrustReport,
    KeyTrustState,
    TrustKeyInput,
    Verdict,
    _b64decode,  # pyright: ignore[reportPrivateUsage]
    _statements_from_map,  # pyright: ignore[reportPrivateUsage]
    assert_not_pinned_and_distrusted,
    compute_key_trust,
    instant_ms,
    is_unverifiable,
    key_statements_from_export,
    no_anchor_report,
    parse_trust_anchors,
    pin_not_met,
    pin_predates_successors,
    pin_reaches_no_key,
    report_key_trust,
    rfc3339_ms,
    sealed_verdict,
    settle_key_trust,
    spki_sha256,
)
from agledger.verify.types import (
    AgentSignatureCounts as AgentSignatureCounts,
    HistorySealCounts as HistorySealCounts,
    HostRuntime,
    Uncomputable,
    UncomputableAlgorithm,
)

if TYPE_CHECKING:
    from agledger.verify.anchors import AcknowledgementReport, AnchorDocumentInput
    from agledger.verify.attestation import AttestationReport
    from agledger.verify.export_anchors import (
        CheckpointCoverageReport,
        ExportAnchorsReport,
        ExportAnchorsWalkView,
    )
    from agledger.verify.walk_checkpoints import ListedCheckpointsJudgement

try:
    import cbor2 as _cbor2
except ImportError as _err:  # pragma: no cover
    raise ImportError(
        "The 'cbor2' package is required for COSE_Sign1 audit verification. "
        "Install via: pip install 'agledger[verify]'"
    ) from _err

try:
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ec import (
        ECDSA as _ECDSA,
        SECP256R1 as _SECP256R1,
        SECP384R1 as _SECP384R1,
        EllipticCurvePublicKey as _EllipticCurvePublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey as _Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA44PublicKey as _MLDSA44PublicKey,
        MLDSA65PublicKey as _MLDSA65PublicKey,
        MLDSA87PublicKey as _MLDSA87PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.utils import (
        encode_dss_signature as _encode_dss_signature,
    )
    from cryptography.hazmat.primitives.hashes import (
        SHA256 as _SHA256,
        SHA384 as _SHA384,
    )
    from cryptography.hazmat.primitives.serialization import (
        load_der_public_key as _load_der_public_key,
    )
except ImportError as _err:  # pragma: no cover
    raise ImportError(
        "The 'cryptography' package is required for audit verification. "
        "Install via: pip install 'agledger[verify]'"
    ) from _err


# The canonical ``FailureCode`` taxonomy is defined once in ``failures.py`` and
# imported above; the EXPORT path emits a subset (the dump-only
# CHAIN_OIDC_ACTOR_MISMATCH / CHAIN_KEY_EXPIRED / CHECKPOINT_* / TENANT_* codes
# need inputs the ``/audit-export`` wire lacks), while the dump verifier
# (``verify_dump.py``) reaches the rest. CHAIN_PAYLOAD_BINDING_MISMATCH became
# export-reachable when the export began carrying the row payload (Server ≥
# v0.26.x): see verify_entry.

# Mirrors ``@agledger/verify-core``'s ``SignatureOutcome``:
#   ok / invalid / decode-fail : the signature was checked
#   unsigned                   : kept for parity; an entry that names a key and
#                                carries an all-zero signature now fails
#                                CHAIN_SIGNATURE_INVALID instead
#   skipped                    : chain intact, entry has no signing key and was
#                                written before the install began signing
#   not-checked                : a structural check failed first, so the signature was never reached
# unsupported: the trusted key commits to an algorithm this build cannot
# compute (CHAIN_UNSUPPORTED_ALGORITHM); a failure state, never a benign skip.
# pending: the entry was written under the batched signing cadence and no batch
# head covers it yet, inside the time the Server lets one wait. Nothing signs
# it so far. Not a failure and not a verified signature.
SignatureOutcome = Literal[
    "ok", "invalid", "unsigned", "skipped", "not-checked", "decode-fail", "unsupported", "accounted", "pending"
]

#: The code an accounted-for entry carries (see :class:`EntryVerificationResult`
#: ``accounted``). Not a :data:`FailureCode`: it never fails a verdict. Mirrors
#: verify-core ``ACCOUNTED_ENTRY_CODE``.
ACCOUNTED_ENTRY_CODE: Literal["CHAIN_SIGNED_BY_DISTRUSTED_KEY"] = "CHAIN_SIGNED_BY_DISTRUSTED_KEY"

#: Where a verification key came from: ``supplied`` (the caller passed it, from
#: ``GET /v1/verification-keys``, ``/.well-known/scitt-keys`` or its own
#: records) or ``embedded`` (shipped inside the artifact under verification).
#: Neither says the key is trusted: a key the Server serves comes from its
#: database, which is what a key-registry attacker writes to. Trust comes from
#: walking the signed key statements from ``trust_anchors``. Mirrors
#: ``@agledger/verify-core``'s ``KeySource``.
KeySource = Literal["supplied", "embedded"]

_SUPPORTED_FORMAT_VERSION = "2.0"
_SUPPORTED_CANONICALIZATION = "RFC8949-CDE"
_COSE_SIGN1_TAG = 18
# CBOR major type 6 (tag), value 18, short form: the required leading byte.
_COSE_SIGN1_TAG_PREFIX = 0xD2
_SIG_STRUCTURE_CONTEXT = "Signature1"
_COSE_HEADER_ALG = 1
_COSE_HEADER_KID = 4
_AGLEDGER_LABEL_CHAIN = -65537
_CHAIN_SUBLABEL_POSITION = 1
_CHAIN_SUBLABEL_PREVIOUS_HASH = 2
# The actor identity claim is nested inside CWT_Claims (RFC 9597, label 15)
# rather than sitting at the outer header level: the Server keeps the outer
# level to IANA-known labels plus chain mechanics.
_COSE_HEADER_CWT_CLAIMS = 15
_AGLEDGER_LABEL_ACTOR = -65539
_ACTOR_SUBLABEL_KEY_ID = 1
_ACTOR_SUBLABEL_ROLE = 2
_ACTOR_SUBLABEL_OWNER_ID = 3


def as_mapping(value: Any) -> Mapping[str, Any]:
    """Narrow a decoded value to a ``Mapping`` for safe ``.get()`` access, or an
    empty mapping if it is not one. The single home for the row/payload/integrity
    narrowing the export AND dump walkers both do: one function so the two
    verifiers can never drift in how they coerce a non-mapping field."""
    return cast("Mapping[str, Any]", value) if isinstance(value, Mapping) else {}


_UNDEFINED: Any = object()
"""JavaScript's ``undefined``: a field the source does not carry at all, as
apart from one it carries as null. verify-core tells the two apart where the
dump adapter hands a row's columns through as they are, so this port does too."""

DUMP_ROW = "__dumpRow__"
"""The key under which a dump-normalized entry carries its raw vault row, so the
walk reads the row's columns as ``@agledger/verify`` hands them to verify-core
rather than through the export's defaults."""


def js_text(value: object) -> str:
    """A value as a JavaScript template literal prints it, so a detail reads
    the same as verify-core's."""
    if value is _UNDEFINED:
        return "undefined"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def js_or_null(value: object) -> str:
    """``${value ?? 'null'}``."""
    return "null" if value is None or value is _UNDEFINED else js_text(value)


_MAX_SAFE_INTEGER = 2**53 - 1


def safe_int(value: object) -> int | None:
    """``value`` where JavaScript's ``Number.isSafeInteger`` holds for it, else ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if abs(value) <= _MAX_SAFE_INTEGER else None
    if isinstance(value, float) and value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER:
        return int(value)
    return None


def position_key(value: object) -> float:
    """The order a walk sorts rows in: by an integer column, a row whose value
    is not a safe integer after every one whose is (ties keep input order, as
    a stable sort does). Mirrors verify-core ``positionKey``."""
    n = safe_int(value)
    return float("inf") if n is None else n


def strict_eq(a: object, b: object) -> bool:
    """JavaScript's ``===`` over JSON values: no coercion between types, and two
    objects or arrays equal only when they are the same one."""
    if a is _UNDEFINED or b is _UNDEFINED or a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return same_number(a, b)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return a is b


def _field(m: Mapping[str, Any], key: str) -> Any:
    return m[key] if key in m else _UNDEFINED


def _coalesce(*values: object) -> object:
    """JavaScript's ``a ?? b ?? ...``."""
    for v in values[:-1]:
        if v is not None and v is not _UNDEFINED:
            return v
    return values[-1]


@dataclass(frozen=True)
class _ChainRow:
    """One chain entry as verify-core's ``NormalizedEntry`` carries it, with
    :data:`_UNDEFINED` for a field the source does not carry."""

    chain_position: object
    payload_hash: object
    previous_hash: object
    cose_sign1: object
    signing_key_id: object
    created_at: object
    binding: tuple[object, object, object] | None
    """(record id, entry type, payload) when the binding check has its inputs."""
    extensions_projected: bool
    """True on an export entry, whose payload the Server fills with every
    envelope extension the entry signed; false on a dump row, which holds none."""
    oidc: tuple[object, object, object] | None
    """(iss, sub, synthesized) when the OIDC-actor check has its inputs."""
    attribution: tuple[object, object, object] | None
    """(actorId, actorRole, actorOwnerId) when the attribution check has its inputs."""
    batch: object = None
    """The inclusion proof an export carries for an entry written under the
    batched signing cadence (``integrity.batch``), or the one a dump's leaf
    row gives it; ``None`` when there is none. Read only on an entry whose protected header carries the batch marker."""


def chain_row(entry: Mapping[str, Any]) -> _ChainRow:
    """Read an entry the way verify-core's adapters hand it to the walk: an
    /audit-export entry as ``verifyAuditExport`` maps it, a dump row (one
    carrying :data:`DUMP_ROW`) as ``@agledger/verify`` does."""
    row = entry.get(DUMP_ROW)
    if isinstance(row, Mapping):
        r = cast("Mapping[str, Any]", row)
        return _ChainRow(
            chain_position=_field(r, "chain_position"),
            payload_hash=_field(r, "payload_hash"),
            previous_hash=_field(r, "previous_hash"),
            cose_sign1=_field(r, "cose_sign1"),
            signing_key_id=_field(r, "signing_key_id"),
            created_at=_field(r, "created_at"),
            binding=(_field(r, "record_id"), _field(r, "entry_type"), _field(r, "payload")),
            extensions_projected=False,
            oidc=(r.get("actor_oidc_iss"), r.get("actor_oidc_sub"), _field(r, "actor_oidc_synthesized")),
            attribution=(_field(r, "actor_key_id"), _field(r, "actor_role"), _field(r, "actor_owner_id")),
            batch=entry.get("batch"),
        )
    integrity = as_mapping(entry.get("integrity"))
    synthesized = _field(entry, "actorOidcSynthesized")
    return _ChainRow(
        chain_position=_coalesce(_field(entry, "chainPosition"), _field(entry, "position"), -1),
        payload_hash=_field(integrity, "payloadHash"),
        previous_hash=_field(integrity, "previousHash"),
        cose_sign1=_field(integrity, "coseSign1"),
        signing_key_id=_field(integrity, "signingKeyId"),
        created_at=_field(entry, "createdAt"),
        binding=(
            (entry.get("recordId"), entry["entryType"], entry["payload"])
            if "payload" in entry and "entryType" in entry
            else None
        ),
        extensions_projected=True,
        oidc=(
            (entry.get("actorOidcIss"), entry.get("actorOidcSub"), _UNDEFINED if synthesized is None else synthesized)
            if synthesized is not _UNDEFINED
            else None
        ),
        attribution=(
            (entry.get("actorId"), entry.get("actorRole"), entry.get("actorOwnerId"))
            if "actorId" in entry or "actorRole" in entry or "actorOwnerId" in entry
            else None
        ),
        batch=integrity.get("batch"),
    )


@dataclass
class EntryVerificationResult:
    position: int
    valid: bool
    code: FailureCode | None = None
    detail: str | None = None
    #: Defaults to ``not-checked``: a failure entry that does not explicitly set
    #: ``invalid``/``decode-fail`` short-circuited before the signature check.
    #: Valid entries always set ``ok``/``unsigned``/``skipped`` explicitly.
    signature: SignatureOutcome | None = "not-checked"
    #: Provenance of the key the signature was checked against (``ok``/``invalid``).
    key_source: KeySource | None = None
    #: Set, with ``valid`` True and signature ``accounted``, on a dump entry a
    #: distrusted key signed that its entry and a trusted key's retirement of
    #: it account for: the detail of its ``CHAIN_SIGNED_BY_DISTRUSTED_KEY``.
    accounted: str | None = None
    #: True on an entry signed through a batch head rather than by its own
    #: signature (signature ``ok``), or waiting for one (``pending``).
    batched: bool | None = None
    #: On an entry an Ed25519, ES256 or ES384 key signed, when the walk trusts
    #: an ML-DSA key: ``sealed`` when it sits at or below its chain's leaf in
    #: the history seal covering that key, ``unsealed`` when no seal covers the
    #: key. An unsealed entry is valid and rests on its classical signature alone.
    history_seal: Literal["sealed", "unsealed"] | None = None


@dataclass
class BrokenAt:
    position: int
    code: FailureCode
    detail: str | None = None


@dataclass
class EntryCount:
    """The entry counts an export states. Mirrors ``entryCount`` in
    ``@agledger/verify-core``."""

    #: Position of the record's latest signed checkpoint; ``None`` when the
    #: export names none.
    expected_entries: int | None = None
    #: How many entries the Server wrote into the export; ``None`` when it
    #: does not say.
    stated_entries: int | None = None


@dataclass
class SignatureCoverage:
    """How many entries carried a verified signature (``signed``), none by
    design (``skipped``: written before the install began signing), or none
    yet (``pending``: a batched entry still waiting for its batch head).
    ``batched`` counts the ``signed`` entries that are signed through a batch
    head rather than by a signature of their own. Mirrors
    ``SignatureCoverage`` in ``@agledger/verify-core``."""

    signed: int = 0
    unsigned: int = 0
    skipped: int = 0
    total: int = 0
    pending: int = 0
    batched: int = 0


@dataclass
class KeyProvenance:
    """How many signature checks resolved against supplied vs embedded keys.

    Provenance only: whether a key is trusted is ``key_trust``, which
    ``trust_anchors`` decides.
    """

    supplied: int = 0
    embedded: int = 0


#: Whether an input-gated check ran. Mirrors ``@agledger/verify-core``'s
#: ``CheckApplicability``: ``skipped_no_input`` is never a pass, and
#: ``not_checked`` says the input was given but no entry reached the check
#: (only ``key_anchoring``, whose input is the caller's trust anchors).
CheckApplicability = Literal["applied", "skipped_no_input", "not_checked"]

OPTIONAL_CHECKS = (
    "payload_binding",
    "oidc_actor",
    "actor_attribution",
    "key_temporal",
    "agent_signature",
    "key_anchoring",
    "federation_wire",
    "evidence_binding",
    "history_seal",
)
_NO_OPTIONAL_CHECKS: dict[str, CheckApplicability] = dict.fromkeys(OPTIONAL_CHECKS, "skipped_no_input")


def optional_checks_report(
    applied: set[str],
    walked: bool = False,
    entry_count: CheckApplicability | None = None,
    checkpoint_evidence: CheckApplicability | None = None,
    receipts: CheckApplicability | None = None,
    anchors: CheckApplicability | None = None,
    attestation_bodies: CheckApplicability | None = None,
) -> dict[str, CheckApplicability]:
    """The ``optionalChecks`` map for a set of checks that ran. With ``walked``
    (trust anchors were given), ``key_anchoring`` is ``not_checked`` rather
    than ``skipped_no_input`` when no entry reached it. ``entry_count`` adds the
    export's own ``entry_count`` check (a dump has none)."""
    out: dict[str, CheckApplicability] = {
        name: ("applied" if name in applied else "skipped_no_input") for name in OPTIONAL_CHECKS
    }
    if walked and out["key_anchoring"] == "skipped_no_input":
        out["key_anchoring"] = "not_checked"
    if entry_count is not None:
        out["entry_count"] = entry_count
    if checkpoint_evidence is not None:
        out["checkpoint_evidence"] = checkpoint_evidence
    if receipts is not None:
        out["receipts"] = receipts
    if anchors is not None:
        out["anchors"] = anchors
    if attestation_bodies is not None:
        out["attestation_bodies"] = attestation_bodies
    return out


@dataclass
class EvidenceBindingCounts:
    """Evidence bodies an ``?evidence=true`` export inlines
    (``entries[].evidence`` on COMPLETION_SUBMITTED and DISPUTE_EVIDENCE).

    ``present`` counts entries that passed every other check and carry one;
    ``verified`` those whose body hashes, under RFC 8785 and SHA-256, to the
    signed ``payload.evidenceHash`` or ``payload.payloadHash``;
    ``client_hashed`` those on an encrypted-mode completion
    (``payload.verifiedBy == "client"``), whose signed hash covers a cleartext
    the export does not carry, so the inlined ciphertext cannot be re-bound
    offline; ``failed`` those that did not hash to it, or sit where nothing
    signed binds a body. Mirrors ``evidenceBinding`` in
    ``@agledger/verify-core``."""

    present: int = 0
    verified: int = 0
    client_hashed: int = 0
    failed: int = 0


CheckpointState = Literal["verified", "unsigned", "accounted", "failed", "absent"]


@dataclass
class CheckpointEvidenceReport:
    """What the checkpoint an export embeds showed. ``position`` is the
    position it signs, or ``None`` when the export embeds none. ``state``:
    ``verified`` (signed, its key resolved and its signature verified),
    ``unsigned`` (written before signing began), ``accounted`` (signed by a key
    ``distrusted_keys`` sets aside), ``failed`` or ``absent``. Mirrors
    ``checkpointEvidence`` in ``@agledger/verify-core``."""

    position: int | None = None
    state: CheckpointState = "absent"


@dataclass
class ReceiptCounts:
    """Receipts on a ``?receipts=true`` export: present vs verified. Mirrors
    ``receipts`` in ``@agledger/verify-core``."""

    present: int = 0
    verified: int = 0


VerdictCapReason = Literal["read_time_not_given", "walk_not_read_to_end", "chain_set_undecided"]
"""Why a result that would read ``trusted`` reads ``unanchored``.

- ``read_time_not_given``: an anchor or a listed checkpoint above the last
  entry held was set aside on the artifact's own unsigned read time, or on
  none; the caller's read time (``export_date``) decides it.
- ``walk_not_read_to_end``: an export walk whose pages do not end at a null
  nextCursor, or show a page missing (``walk.incomplete``).
- ``chain_set_undecided``: a listed checkpoint or an anchor of a chain the
  walk holds no entry of could not be placed inside or outside the walk's
  query (``chain_set``)."""


@dataclass(frozen=True)
class VerdictCap:
    """One reason a result reads at best ``unanchored``, with the sentence to show."""

    reason: VerdictCapReason
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"reason": self.reason, "detail": self.detail}


def cap_verdict(verdict: Verdict, caps: Sequence[VerdictCap]) -> Verdict:
    """A verdict held at best ``unanchored`` when any cap applies. Mirrors verify-core ``capVerdict``."""
    return "unanchored" if verdict == "trusted" and len(caps) > 0 else verdict


@dataclass
class VerifyExportResult:
    valid: bool
    total_entries: int
    verified_entries: int
    record_id: str
    entries: list[EntryVerificationResult] = field(default_factory=list[EntryVerificationResult])
    #: The first failure. On a ``failed`` result, the first that is not a
    #: signature check this host or build could not compute (those are summed
    #: up in ``uncomputable``); where nothing else failed, the first of them.
    broken_at: BrokenAt | None = None
    signature_coverage: SignatureCoverage = field(default_factory=SignatureCoverage)
    key_provenance: KeyProvenance = field(default_factory=KeyProvenance)
    agent_signatures: AgentSignatureCounts = field(default_factory=AgentSignatureCounts)
    #: Federation messages sealed on the chain (``payload.wire``) vs re-verified
    #: under a ``federation_keys`` entry for their sender. Every present one is
    #: held to its body hash and to its entry; ``present > verified`` means no
    #: key was supplied for those senders, never that they failed. Mirrors
    #: ``federationWire`` in ``@agledger/verify-core``.
    federation_wire: FederationWireCounts = field(default_factory=FederationWireCounts)
    #: Inlined evidence bodies (``?evidence=true``) vs re-bound to the hash
    #: their entry signs. A body that does not hash to it fails
    #: ``CHAIN_EVIDENCE_BINDING_MISMATCH``. See :class:`EvidenceBindingCounts`.
    evidence_binding: EvidenceBindingCounts = field(default_factory=EvidenceBindingCounts)
    #: How entries an Ed25519, ES256 or ES384 key signed stand against the
    #: export's history seals. ``unsealed`` entries are valid and rest on their
    #: classical signature alone; a result that carries any reads
    #: ``unanchored``, never ``trusted``, and ``unsealed_keys`` says what would
    #: seal each key. Mirrors ``historySeal`` in ``@agledger/verify-core``.
    history_seal: HistorySealCounts = field(default_factory=HistorySealCounts)
    #: ``applied`` only when ``agent_keys`` supplied the cert key for at least
    #: one Server-validated agent signature on the chain. Mirrors
    #: ``optionalChecks.agent_signature`` in ``@agledger/verify-core``.
    agent_signature_check: CheckApplicability = "skipped_no_input"
    #: Which input-gated checks ran on this export: ``payload_binding``,
    #: ``oidc_actor``, ``actor_attribution``, ``key_temporal``,
    #: ``agent_signature``, ``key_anchoring``, ``federation_wire``,
    #: ``evidence_binding``, ``entry_count`` (``applied`` when the chain's
    #: length was held to a stated or supplied count), ``checkpoint_evidence``
    #: (``applied`` when the export embeds a checkpoint and it was verified
    #: against the chain) and ``receipts`` (``applied`` when the export carries
    #: Receipts). Mirrors ``optionalChecks`` in
    #: ``@agledger/verify-core``, so a caller never mistakes "not checked here"
    #: for "checked and passed".
    optional_checks: dict[str, CheckApplicability] = field(
        default_factory=lambda: {
            **_NO_OPTIONAL_CHECKS,
            "entry_count": "skipped_no_input",
            "checkpoint_evidence": "skipped_no_input",
            "receipts": "skipped_no_input",
            "anchors": "skipped_no_input",
            "attestation_bodies": "skipped_no_input",
        }
    )
    #: Whether the keys were anchored, and to what. ``status == "no_anchor"``
    #: means no ``trust_anchors`` were given, and ``"no_anchored_signature"``
    #: that they were but no entry verified under a key they anchor: either way
    #: the verdict rests on nothing pinned, which is not a trusted verdict
    #: whatever ``valid`` says (see :data:`KeyTrustStatus`).
    #: Findings on the key statements themselves (KEY_STATEMENT_INVALID,
    #: KEY_CLOSURE_INVALID, CHAIN_KEY_WINDOW_DRIFT) are listed here and make
    #: ``valid`` false. Mirrors ``keyTrust`` in ``@agledger/verify-core``.
    key_trust: KeyTrustReport = field(default_factory=no_anchor_report)
    #: Row fields the export's ``verificationGuide.unsignedFields`` names as
    #: unsigned display projections (``actorDisplayName``, ``actorOwnerType``,
    #: ``humanReadableLabel``): a PASS does not vouch for them. Empty when the
    #: export carries no such guide. Mirrors ``unsignedProjectionFields`` in
    #: ``@agledger/verify-core``.
    unsigned_projection_fields: list[str] = field(default_factory=list[str])
    #: The entry counts the export states, which the chain is held to. Fewer
    #: entries than ``expected_entries`` (the record's latest checkpoint
    #: position) fails CHECKPOINT_ROW_MISSING, and fewer than
    #: ``stated_entries`` (what the Server wrote) fails CHAIN_POSITION_GAP.
    #: With both ``None`` the entry count is the file's own and is held to
    #: nothing. Mirrors ``entryCount`` in ``@agledger/verify-core``.
    entry_count: EntryCount = field(default_factory=lambda: EntryCount())
    #: The checkpoint ``exportMetadata.checkpointEvidence`` embeds, held to the
    #: chain the way a dump's checkpoint is. ``state == "absent"`` when the
    #: export embeds none, which holds the chain to nothing signed. Mirrors
    #: ``checkpointEvidence`` in ``@agledger/verify-core``.
    checkpoint_evidence: CheckpointEvidenceReport = field(default_factory=lambda: CheckpointEvidenceReport())
    #: Receipts on a ``?receipts=true`` export: present vs verified. Mirrors
    #: ``receipts`` in ``@agledger/verify-core``.
    receipts: ReceiptCounts = field(default_factory=lambda: ReceiptCounts())
    #: How ``checkpointEvidence``'s coverage fields (``lastEntryPosition``,
    #: ``coveredThroughPosition``, ``coverage``, ``uncoveredFromPosition``,
    #: ``uncoveredEntries``) stand against the entries and the embedded
    #: checkpoint: a stated last position above the last entry carried fails
    #: CHAIN_POSITION_GAP, any other disagreement CHECKPOINT_COVERAGE_MISMATCH.
    checkpoint_coverage: CheckpointCoverageReport = field(default_factory=lambda: _empty_coverage())
    #: The acknowledgements of lost history ``checkpointEvidence.acknowledgedRewinds``
    #: lists, each verified from its own envelope.
    acknowledged_rewinds: AcknowledgementReport = field(default_factory=lambda: _empty_acknowledgements())
    #: The supplied anchor documents against the chain (see ``anchor_documents``).
    anchors: ExportAnchorsReport = field(default_factory=lambda: _empty_anchors(""))
    #: The content-bound entries (COMPLIANCE_ATTESTATION, AI_IMPACT_ASSESSMENT)
    #: and each supplied compliance record held to its entry (see ``compliance_records``).
    attestations: AttestationReport = field(default_factory=lambda: _empty_attestations())
    #: Set when a pinned run failed only because the pin reaches none of the
    #: export's keys (see :func:`~agledger.verify.key_statements.pin_not_met`).
    pin_not_met: bool = False
    #: Set when a pinned run failed only because its pin predates the move to
    #: ML-DSA: the same export passes with ``key_trust.successor_pins`` pinned
    #: as well (see
    #: :func:`~agledger.verify.key_statements.pin_predates_successors`).
    #: :func:`~agledger.verify.pin_predates_detail` gives the sentence to show.
    pin_predates_successors: bool = False
    #: The signature checks that could not be computed on this host or by this
    #: build (``CHAIN_UNSUPPORTED_ALGORITHM``, wherever it was reported, and
    #: the key statements the walk could not check), and the algorithms of the
    #: export's keys behind them, each with its cause, on any verdict. Where
    #: the verdict is ``unverifiable``,
    #: :func:`~agledger.verify.unverifiable_detail` gives the sentence to show;
    #: where it is ``failed``, :func:`~agledger.verify.uncomputable_note` gives
    #: the line to show beside ``broken_at``.
    #: Mirrors ``uncomputable`` in ``@agledger/verify-core``.
    uncomputable: Uncomputable = field(default_factory=lambda: Uncomputable())
    #: Set when the export would be valid had the signature checks this host
    #: refused verified (see
    #: :func:`~agledger.verify.key_statements.is_unverifiable`):
    #: the verdict is ``unverifiable`` and ``valid`` stays false.
    unverifiable: bool = False
    #: Set on the result of a chain an export walk holds only in part (see
    #: :func:`~agledger.verify.verify_bulk_export`): the run is not held to
    #: its chain's first entry or its tip, so a verdict that would read
    #: ``trusted`` reads ``unanchored``.
    held_in_part: bool = False
    #: The acknowledgements the caller gave (``acknowledgements``), each
    #: verified from its own envelope.
    supplied_acknowledgements: AcknowledgementReport = field(default_factory=lambda: _empty_acknowledgements())
    #: Each reason the verdict reads at best ``unanchored`` although nothing
    #: failed: see :data:`VerdictCapReason`. Empty when none applies.
    capped: list[VerdictCap] = field(default_factory=list[VerdictCap])

    @property
    def verdict(self) -> Verdict:
        """``trusted``, ``unanchored``, ``unverifiable`` or ``failed``, the word
        every AGLedger verifier prints. Read this rather than ``valid`` alone: a valid result
        with no ``trust_anchors``, or none that anchored a signature, is
        ``unanchored``, which is not a trusted verdict. So is a pinned result
        that failed only because the pin reaches none of the export's keys
        (``pin_not_met``; ``valid`` stays false), as with an export checked
        against another Server's pin, and one whose pin predates the move to
        ML-DSA (``pin_predates_successors``). A result that would be valid had
        the signature checks this host refused verified is ``unverifiable``
        (``valid`` false): nothing was found wrong, and the signatures this
        host refused were not verified."""
        if not self.valid and self.unverifiable:
            return "unverifiable"
        if not self.valid:
            return "unanchored" if self.pin_not_met or self.pin_predates_successors else "failed"
        verdict = sealed_verdict(
            "trusted" if self.key_trust.status == "walked" else "unanchored", self.history_seal.unsealed
        )
        return cap_verdict("unanchored" if self.held_in_part and verdict == "trusted" else verdict, self.capped)


def _empty_coverage() -> CheckpointCoverageReport:
    from agledger.verify.export_anchors import CheckpointCoverageReport

    return CheckpointCoverageReport()


def _empty_acknowledgements() -> AcknowledgementReport:
    from agledger.verify.anchors import AcknowledgementReport

    return AcknowledgementReport()


def _empty_anchors(chain_key: str) -> ExportAnchorsReport:
    from agledger.verify.export_anchors import empty_export_anchors

    return empty_export_anchors(chain_key)


def _empty_attestations() -> AttestationReport:
    from agledger.verify.attestation import AttestationReport

    return AttestationReport()


def _read_anchor_documents_option(value: object) -> list[AnchorDocumentInput] | None:
    """The ``anchor_documents`` option, held to its shape at the boundary:
    each an :class:`~agledger.verify.anchors.AnchorDocumentInput` or a mapping
    ``{"source", "document", "objectKey"?}``."""
    from agledger.verify.anchors import AnchorDocumentInput

    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise TypeError("verify_export: anchor_documents must be a list of { source, document, objectKey? }.")
    out: list[AnchorDocumentInput] = []
    for i, d in enumerate(cast("Sequence[object]", value)):
        if isinstance(d, AnchorDocumentInput):
            if isinstance(d.source, str) and (d.object_key is None or isinstance(d.object_key, str)):  # pyright: ignore[reportUnnecessaryIsInstance]
                out.append(d)
                continue
        elif isinstance(d, Mapping):
            m = cast("Mapping[str, Any]", d)
            object_key = m.get("objectKey")
            if isinstance(m.get("source"), str) and "document" in m and (object_key is None or isinstance(object_key, str)):
                out.append(AnchorDocumentInput(m["source"], m["document"], object_key))
                continue
        raise TypeError(
            f"verify_export: anchor_documents[{i}] is not {{ source: string, document: <parsed JSON>, objectKey?: string }}."
        )
    return out


def audit_vault_export_kind(value: object) -> Literal["bulk", "schema-chain"] | None:
    """Which of the Server's cross-record exports a document is, or None: a
    page of ``GET /v1/audit-vault/export`` (``"bulk"``) or of
    ``GET /v1/audit-vault/schema-chain/export`` (``"schema-chain"``). Both
    carry their entries in ``data`` beside ``chainMetadata``, where a record's
    audit export carries ``entries``. :func:`verify_export` reads a record's
    audit export and refuses these by name. Mirrors verify-core's
    ``auditVaultExportKind``."""
    if not isinstance(value, Mapping):
        return None
    doc = cast("Mapping[str, Any]", value)
    chain_metadata: object = doc.get("chainMetadata")
    if not isinstance(doc.get("data"), list) or not isinstance(chain_metadata, Mapping) or "entries" in doc:
        return None
    meta = cast("Mapping[str, Any]", chain_metadata)
    return "schema-chain" if "chain" in meta or "checkpointKey" in meta else "bulk"


NOT_A_RECORD_EXPORT: Mapping[Literal["bulk", "schema-chain"], str] = MappingProxyType({
    "bulk": (
        "This is a page of GET /v1/audit-vault/export, the export across records, not one record's audit "
        "export, and verify_export reached no verdict on it. Verify the walk, every page from the first to "
        "the one whose nextCursor is null, with verify_bulk_export (agledger-verify reads the page files or "
        "their directory)."
    ),
    "schema-chain": (
        "This is a page of GET /v1/audit-vault/schema-chain/export, a schema-registry chain, not a record's "
        "audit export, and verify_export reached no verdict on it. Verify the walk, every page from the "
        "first to the one whose nextCursor is null, with verify_schema_chain_export (agledger-verify reads "
        "the page files or their directory)."
    ),
})
"""What to verify in place of a cross-record export page, keyed by
:func:`audit_vault_export_kind`. Same sentences as verify-core, with the
Python function names."""


@dataclass(frozen=True)
class ChainSlice:
    """A run of positions inside a longer chain: the first entry is expected at
    ``start_position`` and links to ``previous_hash``, the hash of the entry
    before it, which the artifact does not carry. A run that starts above
    position 1 with a null ``previous_hash`` fails its first entry
    CHAIN_LINK_BROKEN. ``open_end`` says the artifact does not establish the
    chain's tip, so a history seal whose sealed position lies above the last
    entry is not compared with an entry. Mirrors the ``slice`` option of
    verify-core ``verifyChain``."""

    start_position: int
    previous_hash: str | None
    open_end: bool = False


@dataclass(frozen=True)
class ListedCheckpointsReading:
    """Signed checkpoints listed for a chain (``GET /v1/audit-vault/checkpoints``),
    held to its entries; ``report`` receives how far the chain is held, once
    per run, the outer run last."""

    rows: Sequence[tuple[Mapping[str, Any], str]]
    view: Any
    report: Callable[[Any], None]


@dataclass(frozen=True)
class ChainReading:
    """How a cross-record export's reader holds one chain it took from the
    pages: the run of positions the pages carry, and what the entries' signed
    identity is held to in place of the record id. Set by the bulk and
    schema-chain readers on the document they build for each chain, and read
    by every run :func:`verify_export` makes on that document, reruns
    included. Mirrors verify-core's ``ChainReading``."""

    slice: ChainSlice | None = None
    identity: Callable[[Sequence[Mapping[str, Any]]], tuple[str, BrokenAt | None]] | None = None
    anchors: ExportAnchorsWalkView | None = None
    listed_checkpoints: ListedCheckpointsReading | None = None
    #: The read time of the page each entry was served on, by index into
    #: ``entries`` (RFC 3339, or None where nothing dates that page). A batched
    #: entry with no inclusion proof is judged against its own page's read
    #: time, in place of ``exportMetadata.exportDate``.
    entry_read_times: Sequence[str | None] | None = None
    #: Receives the key registry of the outer run (never of a rerun that
    #: assumes the host's refusals verified), for checks the walk makes
    #: outside any one chain.
    keys: Callable[[KeyCache, str | None], None] | None = None


def _batch_pending_since_of(read_at: object) -> str | None:
    """The instant from which a batched entry with no proof, read at
    ``read_at``, is still waiting for its head: ``read_at`` less
    ``BATCH_PENDING_GRACE_SECONDS``. None when ``read_at`` is not an RFC 3339
    instant, or when the grace would carry it before year 0000."""
    cut_at = rfc3339_ms(read_at)
    if cut_at is None:
        return None
    grace_start = cut_at - BATCH_PENDING_GRACE_SECONDS * 1000
    return None if grace_start < _YEAR_ZERO_MS else _iso_of_ms(grace_start)


_READINGS: dict[int, ChainReading] = {}


def verify_export_chain(export_data: Mapping[str, Any], reading: ChainReading, **options: Any) -> VerifyExportResult:
    """:func:`verify_export` on a document built for one chain of a
    cross-record export. Internal to this package."""
    _READINGS[id(export_data)] = reading
    try:
        return verify_export(export_data, **options)
    finally:
        _READINGS.pop(id(export_data), None)


def verify_export(
    export_data: Mapping[str, Any] | BaseModel,
    *,
    public_keys: Mapping[str, str] | Sequence[Any] | BaseModel | None = None,
    require_key_id: str | None = None,
    require_supplied_keys: bool = False,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    expected_entry_count: int | None = None,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    compliance_records: object = None,
    export_date: str | None = None,
    acknowledgements: Sequence[object] | None = None,
) -> VerifyExportResult:
    """Verify a record audit export offline.

    :param export_data: Parsed export. Accepts either a raw ``dict`` (parsed
        JSON) or the typed ``RecordAuditExport`` Pydantic model returned by
        ``client.records.get_audit_export()``.
    :param public_keys: Keys the caller supplies (``GET /v1/verification-keys``,
        ``/.well-known/scitt-keys``, its own records). They override any key
        embedded in the export under the same id. A key the Server serves
        comes from its database, so supplying keys says where they came from,
        not that they are trusted: pin ``trust_anchors`` for that. Accepts
        the result of ``client.verification_keys.list()`` or its ``.data``
        list, or the ``/v1/verification-keys`` body as served (each entry's
        ``statements`` are walked with the export's own), or a compact
        ``{keyId: base64SpkiDer}`` mapping. The wrong shape raises
        ``TypeError`` rather than silently falling back to embedded keys.
    :param require_key_id: If set, every entry must reference this keyId
        (else :data:`CHAIN_KEY_POLICY_VIOLATION`).
    :param require_supplied_keys: Refuse keys embedded in the export: an entry
        whose only key is export-embedded fails
        :data:`CHAIN_KEY_POLICY_VIOLATION`.
    :param federation_keys: Federation keys of the Servers this one peers
        with, keyed by hub id (``{hubId: key}`` or ``[{"hubId", "publicKey"}]``),
        as the peer registered it at handshake: ML-DSA-87 or ES384 as base64
        SPKI DER, or the Ed25519 key of a Server before 4.0.0 (base64 SPKI
        DER, or base64 of the raw 32 bytes). Take them from the peer's operator, not
        from this Server. A receiving Server's FEDERATION_* entries seal the
        peer's message as the peer signed it (``payload.wire``); every sealed
        message is held to its body hash and to its entry, and one from a hub
        listed here also has its signature re-verified under that key, which
        proves what the peer asserted from this export alone. A failure is
        ``CHAIN_FEDERATION_WIRE_INVALID``; ``result.federation_wire`` counts
        present, verified and failed. Anything that is not a federation key
        raises ``TypeError``.
    :param agent_keys: Public keys of agent ephemeral certs, as JWKs
        (``{"kty": "AKP", "alg": "ML-DSA-87", "pub": ...}``,
        ``{"kty": "EC", "crv": "P-384", "x": ..., "y": ...}``, or for a cert
        issued before Server 4.0.0 ``{"kty": "OKP", "crv": "Ed25519", "x": ...}``),
        each bare or as an agent records it (``{"certId": ...,
        "publicKeyJwk": {...}}``, of which only ``publicKeyJwk`` is read):
        the ``publicKeyJwk``
        the agent sent to ``POST /v1/auth/oidc/cert``, which is also the
        ``cnf.jwk`` claim inside the returned ``certJws``, and what
        :attr:`agledger.OidcCertCredential.public_key_jwk` returns. The export
        does not carry them. Where an entry's signed payload carries an
        Server-validated ``predicate.on_behalf_of.agent_signature`` and its
        sealed cert thumbprint matches one of these keys, the signature is
        re-verified offline, proving the cert holder signed that request-body
        hash without taking the Server's word for it. A failure is
        :data:`CHAIN_AGENT_SIGNATURE_INVALID`. A key is matched only through
        the JWK thumbprint the entry signed, so where a key came from does
        not need to be trusted. Anything that is not an agent cert key JWK
        raises ``TypeError``.
    :param trust_anchors: SPKI digests (``sha256:<64 hex>``, as a list or a
        comma list) of vault keys pinned out of band: the installer prints
        one, and the Server's ``signing-key-digest.js`` derives it from a key.
        With at least one, the signed key statements the export carries
        (``exportMetadata.signingKeyStatements``, plus any ``statements`` on
        supplied keys) are walked from these anchors, every key is graded
        anchored or not, an entry signed by a key the walk does not anchor
        fails :data:`CHAIN_SIGNING_KEY_UNANCHORED`, and each anchored key's
        window is the one its statements sign. Without anchors the result says
        so in ``key_trust`` and ``optional_checks["key_anchoring"]``, and every
        key is taken on the word of whoever embedded or supplied it. A
        malformed entry raises ``TypeError``.
    :param distrusted_keys: Keys distrusted from outside the database, in the
        Server's ``VAULT_DISTRUSTED_KEYS`` form (``sha256:<64 hex>``,
        optionally ``@<RFC 3339 instant>``, as a list or a comma list, or
        :class:`~agledger.verify.key_statements.DistrustedKey` values): what
        such a key stored at or after the instant (with none, from the
        retirement a trusted key signed for it, and with neither, ever) counts
        for nothing in the walk. Used only with ``trust_anchors``: given
        without them it raises ``TypeError``, since nothing would apply it, as
        does a key both pinned and distrusted (the Server refuses to start
        with that pair: pin the successor of a key that leaked).
    :param allow_after_retirement: Accept a sealed federation message signed by a
        key its sender's history had already retired (beyond the 300 second
        clock-skew allowance), counted in ``federation_wire.after_retirement``.
        For the short gap while a sender's publisher restarts onto its new key.
        Without it such a message fails :data:`CHAIN_FEDERATION_WIRE_INVALID`,
        since a retired key signing later is also what a leaked key does.
    :param expected_entry_count: The number of entries the record's chain holds,
        obtained out of band (the operator's statement, or your own count when
        you took the export). The counts the export states about itself sit in
        unsigned metadata, which whoever removed entries can also remove; this
        one cannot be edited from the document. An export carrying a different
        number of entries fails :data:`CHAIN_POSITION_GAP`. A value that is not a
        non-negative integer raises ``TypeError``.
    :param anchor_documents: Anchor documents read from the anchor bucket
        (``vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json``), each
        an :class:`~agledger.verify.anchors.AnchorDocumentInput` or a mapping
        ``{"source", "document", "objectKey"?}`` with ``document`` the parsed
        JSON. Each checkpoint a document carries that verifies under the
        export's keys is compared with the chain (``result.anchors``); an
        unaccounted cut, rewrite or fork fails ``ANCHOR_CHAIN_CUT``,
        ``ANCHOR_CHAIN_REWRITTEN`` or ``ANCHOR_FORK``. Anything else raises
        ``TypeError``.
    :param compliance_records: Compliance records as
        ``GET /v1/records/{id}/compliance-records/{complianceRecordId}`` serves
        them: one response, a list, or the list body ``{"data": [...]}``. Each
        is bound by its ``id`` to the COMPLIANCE_ATTESTATION entry that names
        it, and its attestation is held to the signed contentHash
        (``attestation_bodies``). Anything else raises ``TypeError``.
    :param export_date: When the caller read the export (RFC 3339). Anchors
        are judged through it, less one second, in place of the export's own
        ``checkpointEvidence.anchorsJudgedThroughIat``, which is unsigned. An
        anchor whose checkpoint verifies and signs a position above the last
        entry held is set aside as signed after the read only on a read time
        the caller gave: on the export's own word, or with none, it holds the
        verdict at best ``unanchored`` (``capped``). A time earlier than the
        signed ``iat`` of an entry or of the embedded checkpoint the export
        holds raises ``TypeError`` naming the entry: the export was read after
        it was signed. Batched entries with no proof are still dated by
        ``exportMetadata.exportDate``.
    :param acknowledgements: Acknowledgements of lost history the export does
        not carry, each a parsed document: a record export (read at
        ``exportMetadata.checkpointEvidence.acknowledgedRewinds``), a page of
        a bulk export walk under a platform key (the RESTORE_EPOCH rows of its
        platform-ops chain), or ``acknowledgedRewinds`` items. Each is
        verified from its own envelope as the export's own are, and only its
        signed ``coveredFindings`` are read; ``supplied_acknowledgements``
        reports each. One that fails reads REWIND_ACKNOWLEDGEMENT_INVALID and
        covers nothing. A ``GET /v1/admin/vault/rewind`` response carries no
        signed envelope, and it, like any other shape, raises ``TypeError``.
    :returns: A :class:`VerifyExportResult` with per-entry outcomes, a
        signature-coverage discriminator, a key-provenance tally, the agent
        signatures present and verified, and the key-trust report.
    """
    # The host refusals this run meets are recorded for it alone; the verdict
    # reads them (see agledger.verify._host_refusal).
    with recording_host_refusals():
        return _verify_export_run(
            export_data,
            public_keys=public_keys,
            require_key_id=require_key_id,
            require_supplied_keys=require_supplied_keys,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
            allow_after_retirement=allow_after_retirement,
            expected_entry_count=expected_entry_count,
            anchor_documents=anchor_documents,
            compliance_records=compliance_records,
            export_date=export_date,
            acknowledgements=acknowledgements,
        )


def _verify_export_run(
    export_data: Mapping[str, Any] | BaseModel,
    *,
    public_keys: Mapping[str, str] | Sequence[Any] | BaseModel | None = None,
    require_key_id: str | None = None,
    require_supplied_keys: bool = False,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    expected_entry_count: int | None = None,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    compliance_records: object = None,
    export_date: str | None = None,
    acknowledgements: Sequence[object] | None = None,
) -> VerifyExportResult:
    """:func:`verify_export`, inside the scope that records its host refusals."""
    if isinstance(export_data, BaseModel):
        export_data = export_data.model_dump(by_alias=True)

    # Not an export at all is refused; a malformed entry inside one is a
    # failure code on that entry, never a raise. Mirrors verify-core.
    raw_entries: object = export_data.get("entries") if isinstance(export_data, Mapping) else None  # pyright: ignore[reportUnnecessaryIsInstance]
    if (
        not isinstance(export_data, Mapping)  # pyright: ignore[reportUnnecessaryIsInstance]
        or not isinstance(export_data.get("exportMetadata"), Mapping)
        or (raw_entries is not None and not isinstance(raw_entries, list))
    ):
        raise TypeError(
            "Expected an /audit-export document: { exportMetadata: { recordId, ... }, entries: [...] }."
        )
    documents = _read_anchor_documents_option(anchor_documents)
    if export_date is not None and (not isinstance(export_date, str) or rfc3339_ms(export_date) is None):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(
            "verify_export: export_date must be an RFC 3339 instant such as 2026-12-04T10:00:00Z (got "
            f"{json.dumps(export_date, ensure_ascii=False, default=str)})."
        )
    from agledger.verify.acknowledgements import read_acknowledgement_sources

    supplied_sources = read_acknowledgement_sources("verify_export", acknowledgements)
    from agledger.verify.attestation import read_compliance_records

    supplied_records = read_compliance_records(compliance_records) if compliance_records is not None else None
    other_export = audit_vault_export_kind(export_data)
    if other_export is not None:
        raise TypeError(NOT_A_RECORD_EXPORT[other_export])
    if (trust_anchors is None or len(trust_anchors) == 0) and distrusted_keys is not None and len(distrusted_keys) > 0:
        raise TypeError(
            "distrusted_keys act only inside the key-statement walk, which runs from "
            "trust_anchors; pass trust_anchors as well."
        )
    assert_not_pinned_and_distrusted(trust_anchors, distrusted_keys)
    if expected_entry_count is not None and (
        isinstance(expected_entry_count, bool)  # pyright: ignore[reportUnnecessaryIsInstance]
        or not isinstance(expected_entry_count, int)  # pyright: ignore[reportUnnecessaryIsInstance]
        or expected_entry_count < 0
    ):
        raise TypeError(
            f"verify_export: expected_entry_count must be a non-negative integer "
            f"(got {json.dumps(expected_entry_count, default=str)})."
        )
    # Caller-supplied keys are refused before the export is read, so a bad
    # option is reported as such whatever the input holds.
    agent_registry = build_agent_key_registry(agent_keys) if agent_keys is not None else None
    federation_registry = (
        build_federation_key_registry(federation_keys) if federation_keys is not None else None
    )
    meta = as_mapping(export_data.get("exportMetadata"))
    entries: list[Mapping[str, Any]] = [as_mapping(e) for e in cast("list[Any]", raw_entries or [])]
    record_id = str(meta.get("recordId", ""))
    coverage = SignatureCoverage(total=len(entries))

    fmt_version = meta.get("exportFormatVersion")
    if fmt_version != _SUPPORTED_FORMAT_VERSION:
        detail = (
            f"The export states no exportFormatVersion (this verifier reads {_SUPPORTED_FORMAT_VERSION})."
            if fmt_version is None or fmt_version == ""
            else f"Unsupported exportFormatVersion {json.dumps(fmt_version, ensure_ascii=False, default=str)} "
            f"(this verifier reads {_SUPPORTED_FORMAT_VERSION})."
        )
        return _early_failure(record_id, len(entries), detail, coverage)

    canonicalization = meta.get("canonicalization")
    if canonicalization != _SUPPORTED_CANONICALIZATION:
        detail = (
            f"The export states no canonicalization (only {_SUPPORTED_CANONICALIZATION} supported)."
            if canonicalization is None or canonicalization == ""
            else f"Unsupported canonicalization {json.dumps(canonicalization, ensure_ascii=False, default=str)} "
            f"(only {_SUPPORTED_CANONICALIZATION} supported)."
        )
        return _early_failure(record_id, len(entries), detail, coverage)

    supplied = _normalize_supplied_keys(public_keys)
    registry = _build_key_registry(meta, supplied)
    trust: KeyTrust | None = None
    if trust_anchors is not None and len(trust_anchors) > 0:
        trust = compute_key_trust(
            keys=_trust_keys_of(meta, supplied),
            statements=_trust_statements_of(meta, supplied),
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
        )
        registry = apply_key_trust(registry, trust)
        # When the install began signing, for CHAIN_ENTRY_UNSIGNED, is taken
        # from the keys held and the windows the export lists. Those windows
        # are unsigned, and deleting them would move the instant later or clear
        # it, so every activation an anchored key's statements sign is taken as
        # well: the earliest of all of them stands, and neither source can make
        # the rule looser than the other.
        signed = [{"activatedAt": e.activated_at} for e in trust.by_digest.values() if e.trusted]
        registry = KeyCache(
            dict(registry.items()),
            signing_since=earliest_key_activation([{"activatedAt": registry.signing_since}, *signed]),
            walked=True,
        )
    anchored_from = meta.get("anchoredFrom")
    walk_report = report_key_trust(
        registry.trust_states(), trust, anchored_from if isinstance(anchored_from, str) else None
    )

    # Imported here: the module imports this one.
    from agledger.verify.export_evidence import (
        receipt_of,
        verify_export_checkpoint,
        verify_export_receipts,
    )

    checkpoint_check, checkpoint_report, checkpoint_finding = verify_export_checkpoint(
        meta.get("recordId"),
        meta.get("checkpointEvidence"),
        [(chain_row(e).chain_position, chain_row(e).payload_hash) for e in entries],
        registry,
        registry.signing_since,
    )
    receipts_check, receipt_counts, receipts_finding = verify_export_receipts(
        [(chain_row(e).chain_position, chain_row(e).cose_sign1, receipt_of(e)) for e in entries],
        registry,
    )
    # The coverage fields, the acknowledgements of lost history and the
    # anchor bucket, and the bodies content-bound entries sign, each held to
    # the record the export signs.
    from agledger.verify.attestation import AttestationEntryView, verify_attestations
    from agledger.verify.export_anchors import (
        verify_checkpoint_coverage,
        verify_export_anchors,
    )

    reading = _READINGS.get(id(export_data))
    signed_id, id_finding = (
        reading.identity(entries)
        if reading is not None and reading.identity is not None
        else _signed_record_id(meta, entries)
        if entries
        else (record_id if isinstance(meta.get("recordId"), str) else "", None)
    )
    if not assuming() and reading is not None and reading.keys is not None:
        reading.keys(registry, registry.signing_since)
    evidence = meta.get("checkpointEvidence")
    held_rows = [(chain_row(e).chain_position, chain_row(e).payload_hash) for e in entries]
    coverage_report, coverage_finding = verify_checkpoint_coverage(evidence, [p for p, _ in held_rows])
    from agledger.verify.anchors import verify_rewind_acknowledgements

    supplied_report, supplied_acks, supplied_findings = verify_rewind_acknowledgements(
        [item for item, _ in supplied_sources], signed_id, registry, registry.signing_since, True
    )
    caller_read = rfc3339_ms(export_date) if export_date is not None else None
    if caller_read is not None:
        _assert_read_after_signed(caller_read, cast("str", export_date), entries, evidence)
    walk_view = reading.anchors if reading is not None else None
    if walk_view is not None or supplied_acks:
        from agledger.verify.export_anchors import ExportAnchorsWalkView

        base_view = walk_view if walk_view is not None else ExportAnchorsWalkView(judged_through_iat=None)
        walk_view = replace(base_view, acknowledgements=[*base_view.acknowledgements, *supplied_acks])
    anchors_report, rewinds_report, bucket_findings = verify_export_anchors(
        signed_id,
        evidence,
        held_rows,
        documents,
        registry,
        registry.signing_since,
        walk_view,
        caller_read // 1000 - 1 if caller_read is not None else None,
    )
    listed_reading = reading.listed_checkpoints if reading is not None else None
    listed: ListedCheckpointsJudgement | None = None
    if listed_reading is not None:
        from agledger.verify.walk_checkpoints import judge_listed_checkpoints

        listed = judge_listed_checkpoints(
            signed_id, listed_reading.rows, held_rows, registry, registry.signing_since, listed_reading.view
        )
    read_time_finding = _stated_read_time_finding(meta, entries)
    attestation_report, attestation_findings = verify_attestations(
        signed_id,
        [
            AttestationEntryView(chain_row(e).chain_position, chain_row(e).cose_sign1, _content_binding_of(e))
            for e in entries
        ],
        supplied_records,
    )
    # Placed after every earlier export-level finding, so the break a result
    # names on an export without these inputs is unchanged.
    evidence_findings = [
        BrokenAt(position=f.position, code=f.code, detail=f.detail)  # pyright: ignore[reportArgumentType]
        for f in [
            *([coverage_finding] if coverage_finding is not None else []),
            *([read_time_finding] if read_time_finding is not None else []),
            *supplied_findings,
            *bucket_findings,
            *attestation_findings,
            *(listed.findings if listed is not None else []),
        ]
    ]
    evidence_checks: dict[str, Any] = {
        "anchors": anchors_report.applicability,
        "attestation_bodies": attestation_report.applicability,
    }
    evidence_fields: dict[str, Any] = {
        "checkpoint_coverage": coverage_report,
        "acknowledged_rewinds": rewinds_report,
        "anchors": anchors_report,
        "attestations": attestation_report,
        "supplied_acknowledgements": supplied_report,
        "capped": [
            VerdictCap("read_time_not_given", detail)
            for detail in [*anchors_report.capped, *(listed.capped if listed is not None else [])]
        ],
    }

    if len(entries) == 0:
        empty_count, empty_finding, empty_applied = _stated_entry_count(meta, 0, expected_entry_count)
        empty_trust = settle_key_trust(walk_report, 0)
        empty_codes = [
            "CHAIN_EMPTY",
            *(f.code for f in empty_trust.findings),
            *(f.code for f in (checkpoint_finding, empty_finding, receipts_finding) if f is not None),
            *(f.code for f in evidence_findings),
        ]
        return VerifyExportResult(
            valid=False,
            total_entries=0,
            verified_entries=0,
            record_id=record_id if isinstance(meta.get("recordId"), str) else "",
            entries=[],
            broken_at=BrokenAt(position=0, code="CHAIN_EMPTY", detail="No entries to verify."),
            signature_coverage=coverage,
            optional_checks=optional_checks_report(
                set(),
                walked=trust is not None,
                entry_count="applied" if empty_applied else "skipped_no_input",
                checkpoint_evidence=checkpoint_check,
                receipts=receipts_check,
                **evidence_checks,
            ),
            key_trust=empty_trust,
            unsigned_projection_fields=_unsigned_projection_fields(export_data),
            entry_count=empty_count,
            checkpoint_evidence=checkpoint_report,
            receipts=receipt_counts,
            uncomputable=uncomputable_of(
                empty_codes,
                [
                    *(k.spki_base64 for _, k in registry.items()),
                    *(k.public_key for k in _trust_keys_of(meta, supplied)),
                    *(agent_registry or {}).values(),
                    *(k.public_key for keys in (federation_registry or {}).values() for k in keys),
                ],
                trust.statements.unverifiable if trust is not None else 0,
            ),
            **evidence_fields,
        )

    # An entry's ``payload`` and ``entryType`` are what the binding check and
    # the federation-wire check read. Once any entry carries them, or the caller
    # supplied federation keys, an entry without them is a check that cannot run
    # on it, which is a failure and not a skip.
    binding_expected = federation_keys is not None or any(
        "payload" in e or "entryType" in e for e in entries
    )
    unbound_payload = False
    unbound_federation = False

    # Sort by chain position before the walk so a reordered export array still
    # validates the true chain (tampering surfaces through the hash links); a
    # position that is not a safe integer sorts last. Mirrors verify-core's
    # `verifyChain`.
    sorted_entries = sorted(entries, key=lambda e: position_key(chain_row(e).chain_position))

    # Batch heads are verified under the same keys as the entries. An entry
    # with the batch marker and no proof is still waiting for its head only
    # when it was written within the Server's grace of the export being cut;
    # `exportDate` is the export's own word, so it can only excuse the last
    # entries of a chain, which then read `pending` and count as unsigned.
    from agledger.verify.batch_head import build_batch_head_registry

    raw_heads: object = meta.get("batchHeads")
    batch_heads = build_batch_head_registry(
        [cast("Mapping[str, Any]", h) for h in cast("list[object]", raw_heads) if isinstance(h, Mapping)]
        if isinstance(raw_heads, list)
        else [],
        registry,
    )
    batch_pending_since = _batch_pending_since_of(meta.get("exportDate"))
    # On a page walk each entry is judged against the read time of its own page.
    entry_read_times = reading.entry_read_times if reading is not None else None
    own_pending_since: dict[int, str | None] = (
        {
            id(e): _batch_pending_since_of(entry_read_times[i] if i < len(entry_read_times) else None)
            for i, e in enumerate(entries)
        }
        if entry_read_times is not None
        else {}
    )
    batch_chain_key: object = meta["recordId"] if "recordId" in meta else _UNDEFINED

    # History seals: what an ML-DSA key signed over everything the classical
    # keys before it wrote. Judged against the walk; with no walk, or a walk
    # that trusts no ML-DSA key, no entry is held to one.
    from agledger.verify.history_seal import HistorySealCheck, plan_history_seals

    raw_seals: object = meta.get("historySeals")
    seal_rows = (
        [cast("Mapping[str, Any]", r) for r in cast("list[object]", raw_seals) if isinstance(r, Mapping)]
        if isinstance(raw_seals, list)
        else []
    )
    history_seals = plan_history_seals(seal_rows, registry, trust)
    history_seal_proofs: dict[str, Mapping[str, Any] | None] = {}
    for seal_row in seal_rows:
        seal_id: object = seal_row.get("id")
        if not isinstance(seal_id, str):
            continue
        proof: object = seal_row.get("proof")
        history_seal_proofs[seal_id.lower()] = cast("Mapping[str, Any]", proof) if isinstance(proof, Mapping) else None
    seal_counts = HistorySealCounts()
    chain_slice = reading.slice if reading is not None else None
    start = chain_slice.start_position if chain_slice is not None else 1
    if isinstance(start, bool) or not isinstance(start, int) or start < 1 or abs(start) > _MAX_SAFE_INTEGER:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(
            "slice must be { startPosition: a positive integer, previousHash: a string or null, "
            f"openEnd?: a boolean }} (got {json.dumps(_slice_json(chain_slice))})."
        )
    seal_check = HistorySealCheck(
        history_seals,
        history_seal_proofs,
        batch_chain_key,
        sorted_entries,
        seal_counts,
        start=start,
        open_end=chain_slice is not None and chain_slice.open_end,
    )

    entry_results: list[EntryVerificationResult] = []
    provenance = KeyProvenance()
    agent_counts = AgentSignatureCounts()
    agent_check: list[CheckApplicability] = ["skipped_no_input"]
    wire_counts = FederationWireCounts()
    evidence_counts = EvidenceBindingCounts()
    applied: set[str] = set()
    verified = 0
    # Batched entries no head covers yet that passed every other check.
    awaiting_head = 0
    broken_at: BrokenAt | None = None
    prev_payload_hash: object = chain_slice.previous_hash if chain_slice is not None else None
    signed_before = False

    for i, entry in enumerate(sorted_entries):
        result = (
            EntryVerificationResult(
                position=start,
                valid=False,
                code="CHAIN_LINK_BROKEN",
                detail=f"The run starts at position {start} and its first entry names no previous entry: only "
                "position 1 links to nothing.",
            )
            if i == 0 and start > 1 and prev_payload_hash is None
            else verify_entry(
                entry,
                start + i,
                prev_payload_hash,
                registry,
                require_key_id,
                require_supplied_keys,
                applied,
                signed_before=signed_before,
                batch_heads=batch_heads,
                batch_pending_since=own_pending_since.get(id(entry), batch_pending_since)
                if entry_read_times is not None
                else batch_pending_since,
                batch_chain_key=batch_chain_key,
            )
        )
        # As the Server's walk does: any earlier row naming a key, whatever its
        # own verdict, means this chain was already being signed.
        row = chain_row(entry)
        if row.signing_key_id is not None:
            signed_before = True
        if result.valid:
            result = check_agent_signature(entry, result, agent_registry, agent_counts, agent_check)
        if result.valid and row.binding is None and binding_expected:
            unbound_payload = True
            unbound_federation = unbound_federation or federation_keys is not None
            result = EntryVerificationResult(
                position=result.position,
                valid=False,
                code="CHAIN_PAYLOAD_BINDING_MISMATCH",
                detail=_binding_required_detail(entry, entries, federation_keys is not None),
                signature=result.signature,
                key_source=result.key_source,
                batched=result.batched,
            )
        if result.valid:
            result = check_sealed_federation_wire(
                entry, result, federation_registry, wire_counts, applied, allow_after_retirement
            )
        if result.valid:
            result = check_inlined_evidence(entry, result, evidence_counts, applied)
        result = seal_check.check(row.signing_key_id, start + i, result, applied)
        entry_results.append(result)
        if result.valid:
            # A batched entry no head covers yet passed every check but is not
            # verified: it counts toward `valid` and not here.
            if result.signature == "pending":
                awaiting_head += 1
            else:
                verified += 1
        elif broken_at is None and result.code is not None:
            broken_at = BrokenAt(position=result.position, code=result.code, detail=result.detail)
        if result.signature == "ok":
            coverage.signed += 1
            if result.batched is True:
                coverage.batched += 1
            if result.key_source == "supplied":
                provenance.supplied += 1
            elif result.key_source == "embedded":
                provenance.embedded += 1
        elif result.signature == "unsigned":
            coverage.unsigned += 1
        elif result.signature == "skipped":
            coverage.skipped += 1
        elif result.signature == "pending":
            coverage.pending += 1
        prev_payload_hash = row.payload_hash

    # Under a walk every key a signature verifies against is anchored, so the
    # signed entries are the anchored signatures.
    key_trust = settle_key_trust(walk_report, coverage.signed)
    # A finding on the key statements has no chain position; it is reported at
    # position 0, the place for findings that precede the walk.
    if broken_at is None and key_trust.findings:
        first = key_trust.findings[0]
        broken_at = BrokenAt(position=0, code=first.code, detail=first.detail)
    entry_count, count_finding, count_applied = _stated_entry_count(meta, len(sorted_entries), expected_entry_count)
    if broken_at is None:
        broken_at = (
            id_finding
            or checkpoint_finding
            or count_finding
            or receipts_finding
            or next(iter(evidence_findings), None)
        )
    checks = optional_checks_report(
        applied | ({"agent_signature"} if agent_check[0] == "applied" else set()),
        walked=trust is not None,
        entry_count="applied" if count_applied else "skipped_no_input",
        checkpoint_evidence=checkpoint_check,
        receipts=receipts_check,
        **evidence_checks,
    )
    # A check some entry could not take part in is not a check that ran.
    if unbound_payload:
        checks["payload_binding"] = "not_checked"
    if unbound_federation:
        checks["federation_wire"] = "not_checked"

    valid = (
        verified + awaiting_head == len(sorted_entries)
        and not key_trust.findings
        and count_finding is None
        and id_finding is None
        and checkpoint_finding is None
        and receipts_finding is None
        and not evidence_findings
    )

    def passes_unpinned() -> bool:
        return verify_export(
            export_data,
            public_keys=public_keys,
            require_key_id=require_key_id,
            require_supplied_keys=require_supplied_keys,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            expected_entry_count=expected_entry_count,
            anchor_documents=anchor_documents,
            compliance_records=compliance_records,
            export_date=export_date,
            acknowledgements=acknowledgements,
        ).valid

    def passes_pinned_on(anchors: list[str]) -> bool:
        return verify_export(
            export_data,
            public_keys=public_keys,
            require_key_id=require_key_id,
            require_supplied_keys=require_supplied_keys,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            trust_anchors=anchors,
            distrusted_keys=distrusted_keys,
            expected_entry_count=expected_entry_count,
            anchor_documents=anchor_documents,
            compliance_records=compliance_records,
            export_date=export_date,
            acknowledgements=acknowledgements,
        ).valid

    failure_codes = [
        *(e.code for e in entry_results if e.code is not None),
        *(f.code for f in key_trust.findings),
        *(f.code for f in (id_finding, checkpoint_finding, count_finding, receipts_finding) if f is not None),
        *(f.code for f in evidence_findings),
    ]
    uncomputable = uncomputable_of(
        failure_codes,
        [
            *(k.spki_base64 for _, k in registry.items()),
            *(k.public_key for k in _trust_keys_of(meta, supplied)),
            *(agent_registry or {}).values(),
            *(k.public_key for keys in (federation_registry or {}).values() for k in keys),
        ],
        trust.statements.unverifiable if trust is not None else 0,
    )

    # The rerun's own result, when it ran: on a failed result its first break
    # is one the host's refusals do not explain, by construction.
    rerun: list[VerifyExportResult] = []

    def passes_as_if_host_computed() -> bool:
        result = verify_export(
            export_data,
            public_keys=public_keys,
            require_key_id=require_key_id,
            require_supplied_keys=require_supplied_keys,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=allow_after_retirement,
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
            expected_entry_count=expected_entry_count,
            anchor_documents=anchor_documents,
            compliance_records=compliance_records,
            export_date=export_date,
            acknowledgements=acknowledgements,
        )
        rerun.append(result)
        return result.valid

    # The could-not-compute rule comes first: unverifiable when the same input
    # and options would be valid had exactly the checks this host refused
    # verified (see agledger.verify._host_refusal). The reruns behind the
    # unanchored readings run only when it does not hold, and never inside
    # that rerun, which reads only ``valid``.
    # Under a pin this host can compute, a key is trusted only through
    # signatures this host computed: the rerun assumes no key statement.
    anchors = parse_trust_anchors(trust_anchors) if trust_anchors else None
    anchor_keys = [*(k.spki_base64 for _, k in registry.items()), *(k.public_key for k in _trust_keys_of(meta, supplied))]
    statements_assumed = not has_computable_anchor(anchors, anchor_keys, _host_computes_key)
    pin_unmet = False

    def passes_if_computed() -> bool:
        nonlocal pin_unmet
        if holds_with_host_refusals_verified(passes_as_if_host_computed, statements=statements_assumed):
            return True
        # A pin that names no key here anchors nothing on any host. Where
        # every check computes, that reads unanchored when the input passes
        # without the pin (see pin_not_met); where this host refused checks,
        # it reads unverifiable when the input would pass without the pin had
        # those checks verified. Nothing was refuted either way. An input
        # that passes on this host without the pin is unanchored by
        # pin_not_met below, as on any host; this reading is for the one that
        # does not.
        pin_unmet = (
            statements_assumed
            and bool(rerun)
            and pin_reaches_no_key(rerun[0].key_trust)
            and not passes_unpinned()
            and holds_with_host_refusals_verified(passes_unpinned)
        )
        return pin_unmet

    unverifiable = is_unverifiable(valid, uncomputable, passes_if_computed)
    not_met = not unverifiable and not assuming() and pin_not_met(valid, key_trust, passes_unpinned)
    predates = (
        not valid
        and not unverifiable
        and not not_met
        and not assuming()
        and pin_predates_successors(key_trust, passes_pinned_on)
    )
    if unverifiable:
        uncomputable = _with_consequences(
            uncomputable,
            failure_codes,
            statements_assumed=statements_assumed,
            anchors=anchors,
            public_keys=anchor_keys,
            pin_unmet=pin_unmet,
        )
    # On a failed result the break named is the first one that is not a check
    # this host or build could not compute; those are summed up in
    # ``uncomputable``. Where this run found none, the rerun's first break
    # names what failed with the refused checks assumed; where neither did (a
    # key of a type this build cannot compute, which the input alone asserts),
    # the first of them stands.
    # After every rerun above, so the outer run's report is the last one given.
    if listed is not None and listed_reading is not None:
        listed_reading.report(listed.held_to)
    if not valid and not unverifiable and not not_met and not predates and broken_at is not None and (
        broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"
    ):
        rerun_break = rerun[0].broken_at if rerun else None
        broken_at = (
            _first_refutation(
                entry_results,
                key_trust,
                (id_finding, checkpoint_finding, count_finding, receipts_finding, *evidence_findings),
            )
            or (rerun_break if rerun_break is not None and rerun_break.code != "CHAIN_UNSUPPORTED_ALGORITHM" else None)
            or broken_at
        )
    return VerifyExportResult(
        valid=valid,
        total_entries=len(sorted_entries),
        verified_entries=verified,
        record_id=signed_id,
        entries=entry_results,
        broken_at=broken_at,
        signature_coverage=coverage,
        key_provenance=provenance,
        agent_signatures=agent_counts,
        federation_wire=wire_counts,
        evidence_binding=evidence_counts,
        history_seal=seal_counts,
        agent_signature_check=agent_check[0],
        optional_checks=checks,
        key_trust=key_trust,
        unsigned_projection_fields=_unsigned_projection_fields(export_data),
        entry_count=entry_count,
        checkpoint_evidence=checkpoint_report,
        receipts=receipt_counts,
        pin_not_met=not_met,
        pin_predates_successors=predates,
        uncomputable=uncomputable,
        unverifiable=unverifiable,
        **evidence_fields,
    )


def _slice_json(chain_slice: ChainSlice | None) -> object:
    if chain_slice is None:
        return None
    return {
        "startPosition": chain_slice.start_position,
        "previousHash": chain_slice.previous_hash,
        "openEnd": chain_slice.open_end,
    }


def _content_binding_of(entry: Mapping[str, Any]) -> object:
    """An entry's ``integrity.contentBinding``: the Server's own answer, unsigned."""
    integrity = entry.get("integrity")
    return cast("Mapping[str, Any]", integrity).get("contentBinding") if isinstance(integrity, Mapping) else None


def _first_refutation(
    entries: Sequence[EntryVerificationResult],
    key_trust: KeyTrustReport,
    others: Sequence[BrokenAt | None],
) -> BrokenAt | None:
    """The first failure that is not a signature check this host or build
    could not compute: the first such entry, else the first such key-statement
    finding (at position 0), else the first such export-level finding. None
    when every failure is one of those. Mirrors verify-core
    ``firstRefutation``."""
    unsupported = "CHAIN_UNSUPPORTED_ALGORITHM"
    entry = next((e for e in entries if not e.valid and e.code is not None and e.code != unsupported), None)
    if entry is not None and entry.code is not None:
        return BrokenAt(position=entry.position, code=entry.code, detail=entry.detail)
    # A key-statement finding is never a could-not-compute: the walk leaves a
    # statement it could not check undecided instead.
    finding = next(iter(key_trust.findings), None)
    if finding is not None:
        return BrokenAt(position=0, code=finding.code, detail=finding.detail)
    return next((f for f in others if f is not None and f.code != unsupported), None)


def _binding_required_detail(
    entry: Mapping[str, Any], entries: Sequence[Mapping[str, Any]], federation_keys_given: bool
) -> str:
    missing = " and ".join(name for name in ("payload", "entryType") if name not in entry)
    why = (
        "federationKeys were supplied"
        if federation_keys_given and not any("payload" in e or "entryType" in e for e in entries)
        else "other entries of this export carry it"
    )
    return (
        f"The entry carries no {missing}, which the binding and federation-wire checks read: {why}, "
        "so an entry without it cannot be checked."
    )


def _stated_entry_count(
    meta: Mapping[str, Any], held: int, supplied: int | None = None
) -> tuple[EntryCount, BrokenAt | None, bool]:
    """Hold the chain's length to the counts the export states and to the one
    the caller supplied. A chain that was cut from the end still links and
    verifies entry by entry, so its length is the only thing that shows the
    cut: against the latest checkpoint position (a chain shorter than its
    checkpoint lost rows below it) and against the number of entries the Server
    wrote. A count that is present and is not a non-negative integer is refused
    rather than skipped. The last item is whether any count was held. Mirrors
    verify-core ``statedEntryCount``."""

    def read(name: str) -> int | Literal["malformed"] | None:
        value = meta.get(name)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "malformed"
        if isinstance(value, float):
            if not value.is_integer():
                return "malformed"
            value = int(value)
        return value if value >= 0 else "malformed"

    expected = read("expectedEntries")
    stated = read("totalEntries")
    count = EntryCount(
        expected_entries=None if expected == "malformed" else expected,
        stated_entries=None if stated == "malformed" else stated,
    )
    for name, value in (("expectedEntries", expected), ("totalEntries", stated)):
        if value == "malformed":
            shown = json.dumps(meta.get(name), separators=(",", ":"))
            return count, BrokenAt(
                position=0,
                code="UNSUPPORTED_FORMAT",
                detail=(
                    f"exportMetadata.{name} is {shown}, not a non-negative integer or null, "
                    "so the chain's length cannot be held to it."
                ),
            ), True
    if supplied is not None and held != supplied:
        noun = "entry" if held == 1 else "entries"
        return count, BrokenAt(
            position=min(held, supplied) + 1,
            code="CHAIN_POSITION_GAP",
            detail=(
                f"The export carries {held} {noun} and expectedEntryCount, supplied by the caller, is "
                f"{supplied}: {'entries were removed from the end' if held < supplied else 'entries were added past the end'}"
                " of the chain."
            ),
        ), True
    if count.expected_entries is not None and held < count.expected_entries:
        noun = "entry" if held == 1 else "entries"
        return count, BrokenAt(
            position=count.expected_entries,
            code="CHECKPOINT_ROW_MISSING",
            detail=(
                f"The export states a signed checkpoint at position {count.expected_entries} "
                f"and carries {held} {noun}: the chain was cut below its checkpoint."
            ),
        ), True
    if count.stated_entries is not None and held < count.stated_entries:
        return count, BrokenAt(
            position=held + 1,
            code="CHAIN_POSITION_GAP",
            detail=(
                f"The export states {count.stated_entries} entries and carries {held}: "
                "entries were removed from the end after the Server wrote it."
            ),
        ), True
    return count, None, supplied is not None or count.expected_entries is not None or count.stated_entries is not None


def _signed_record_id(meta: Mapping[str, Any], entries: Sequence[Mapping[str, Any]]) -> tuple[str, BrokenAt | None]:
    """The record id the export is about, taken from what it signs. The id in
    ``exportMetadata`` is unsigned, so it is held to the id each entry's signed
    predicate names and to the entry's own ``recordId`` column: any
    disagreement, among the entries or with the metadata, fails
    CHAIN_PAYLOAD_BINDING_MISMATCH, and the id reported is the signed one,
    never the metadata's. Mirrors verify-core ``signedRecordId``."""
    seen: list[tuple[str, int, str]] = []
    for i, raw in enumerate(entries):
        chain_position = raw.get("chainPosition")
        position_field = raw.get("position")
        if isinstance(chain_position, (int, float)) and not isinstance(chain_position, bool):
            position = int(chain_position)
        elif isinstance(position_field, (int, float)) and not isinstance(position_field, bool):
            position = int(position_field)
        else:
            position = i + 1
        column = raw.get("recordId")
        if isinstance(column, str):
            seen.append((column, position, "its recordId column"))
        cose = as_mapping(raw.get("integrity")).get("coseSign1")
        if not isinstance(cose, str):
            continue
        parts = _decode_cose_sign1(_b64decode(cose))
        predicate = _decode_predicate(parts[1]) if parts is not None else None
        signed = predicate.get("record_id") if predicate is not None else None
        if isinstance(signed, str):
            seen.append((signed, position, "its signed predicate"))
    stated = meta.get("recordId")
    stated_id = stated if isinstance(stated, str) else ""
    if not seen:
        return stated_id, None
    first = next((s for s in seen if s[2] == "its signed predicate"), seen[0])
    other = next((s for s in seen if s[0].lower() != first[0].lower()), None)
    if other is None and stated_id.lower() == first[0].lower():
        return first[0], None
    if other is not None:
        detail = (
            f"The entries of this export name different records: {first[0]} ({first[2]}) and "
            f"{other[0]} ({other[2]})."
        )
    else:
        shown = "undefined" if "recordId" not in meta else json.dumps(stated, ensure_ascii=False, separators=(",", ":"))
        detail = (
            f"The entries of this export are about record {first[0]} ({first[2]}) and "
            f"exportMetadata.recordId says {shown}: the unsigned metadata was edited."
        )
    return first[0], BrokenAt(position=(other or first)[1], code="CHAIN_PAYLOAD_BINDING_MISMATCH", detail=detail)


def _unsigned_projection_fields(export: Mapping[str, Any]) -> list[str]:
    """The export's ``verificationGuide.unsignedFields``, as verify-core reads it."""
    guide: object = export.get("verificationGuide")
    fields: object = cast("Mapping[str, object]", guide).get("unsignedFields") if isinstance(guide, Mapping) else None
    return [str(f) for f in cast("list[object]", fields)] if isinstance(fields, list) else []


#: The Server's margin under a read time: ``anchorsJudgedThroughIat`` is the
#: whole second of ``evidenceReadAt`` less this.
_ANCHOR_JUDGE_MARGIN_SECONDS = 1


def _signed_times(entries: Sequence[Mapping[str, Any]], evidence: object) -> list[tuple[str, int, int | float]]:
    """``(what, position, iat)`` of each entry and of the embedded checkpoint
    whose envelope decodes, in position order."""
    from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]

    out: list[tuple[str, int, int | float]] = []
    for e in entries:
        row = chain_row(e)
        position = safe_int(row.chain_position)
        if not isinstance(row.cose_sign1, str) or position is None:
            continue
        claim = _decode_signed_claim(_b64_or_empty(row.cose_sign1))
        if claim is not None and _finite(claim.iat):
            out.append((f"the entry at position {position}", position, claim.iat))
    ev = cast("Mapping[str, Any]", evidence) if isinstance(evidence, Mapping) else None
    cp_raw = ev.get("checkpoint") if ev is not None else None
    cp = cast("Mapping[str, Any]", cp_raw) if isinstance(cp_raw, Mapping) else None
    cp_at = safe_int(cp.get("chainPosition")) if cp is not None else None
    if cp is not None and isinstance(cp.get("coseSign1"), str) and cp_at is not None:
        claim = _decode_signed_claim(_b64_or_empty(cp["coseSign1"]))
        if claim is not None and _finite(claim.iat):
            out.append((f"the embedded checkpoint at position {cp_at}", cp_at, claim.iat))
    return sorted(out, key=lambda t: t[1])


def _finite(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) != float("inf")


def _b64_or_empty(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
    except (binascii.Error, ValueError):
        return b""


def iso_of_iat(iat: int | float) -> str:
    """A signed ``iat`` as JavaScript's ``toISOString`` writes it, or the
    number itself when it is outside what a JavaScript date holds."""
    ms = iat * 1000
    if not _finite(ms) or abs(ms) > 8.64e15:
        return js_text(iat)
    return _iso_of_ms(int(ms))


def _assert_read_after_signed(
    read_ms: int, given: str, entries: Sequence[Mapping[str, Any]], evidence: object
) -> None:
    """Raise ``TypeError`` when the caller's read time is earlier than the
    signed iat of an entry or of the embedded checkpoint: what the export
    holds was signed after it, so it is not when the export was read. The iat
    is the whole second, rounded down, so a read in that same second still
    holds."""
    late = next((t for t in _signed_times(entries, evidence) if t[2] * 1000 > read_ms), None)
    if late is not None:
        raise TypeError(
            f"verify_export: export_date {given} is earlier than {late[0]}, signed at iat {js_text(late[2])} "
            f"({iso_of_iat(late[2])}): the export was read after that. Give the time the export was read."
        )


def _stated_read_time_finding(meta: Mapping[str, Any], entries: Sequence[Mapping[str, Any]]) -> BrokenAt | None:
    """Hold the read times the export states about itself to the signed iat of
    what it holds: ``exportMetadata.exportDate`` against every entry and the
    embedded checkpoint; ``checkpointEvidence.evidenceReadAt`` and
    ``anchorsJudgedThroughIat`` against the entries up to the block's
    ``lastEntryPosition`` (the ones it read) and its checkpoint. A stated time
    earlier than one of them is EXPORT_READ_TIME_INVALID at that entry."""
    evidence = meta.get("checkpointEvidence")
    times = _signed_times(entries, evidence)
    if not times:
        return None
    ev = cast("Mapping[str, Any]", evidence) if isinstance(evidence, Mapping) else None
    last_read_raw = safe_int(ev.get("lastEntryPosition")) if ev is not None else None
    last_read: float = last_read_raw if last_read_raw is not None else float("inf")
    checks: list[tuple[str, int | float, bool]] = []
    export_ms = rfc3339_ms(meta.get("exportDate")) if isinstance(meta.get("exportDate"), str) else None
    if export_ms is not None:
        checks.append((f"exportMetadata.exportDate {meta['exportDate']}", export_ms // 1000, True))
    read_at_raw = ev.get("evidenceReadAt") if ev is not None else None
    read_at = rfc3339_ms(read_at_raw) if isinstance(read_at_raw, str) else None
    if read_at is not None:
        checks.append((f"checkpointEvidence.evidenceReadAt {read_at_raw}", read_at // 1000, False))
    judged = ev.get("anchorsJudgedThroughIat") if ev is not None else None
    if safe_int(judged) is not None:
        checks.append(
            (f"checkpointEvidence.anchorsJudgedThroughIat {judged}", cast("int", judged) + _ANCHOR_JUDGE_MARGIN_SECONDS, False)
        )
    for field_text, latest_iat, every in checks:
        late = next((t for t in times if (every or t[1] <= last_read) and t[2] > latest_iat), None)
        if late is not None:
            return BrokenAt(
                position=late[1],
                code="EXPORT_READ_TIME_INVALID",
                detail=f"The export states {field_text}, and {late[0]} is signed at iat {js_text(late[2])} "
                f"({iso_of_iat(late[2])}), later: the stated read time was moved earlier than the read, which can "
                "set aside an anchor that shows a cut.",
            )
    return None


def _early_failure(
    record_id: str,
    total: int,
    detail: str,
    coverage: SignatureCoverage,
) -> VerifyExportResult:
    return VerifyExportResult(
        valid=False,
        total_entries=total,
        verified_entries=0,
        record_id=record_id,
        entries=[
            # No signature state: the walk never started, as verify-core reports it.
            EntryVerificationResult(
                position=0,
                valid=False,
                code="UNSUPPORTED_FORMAT",
                detail=detail,
                signature=None,
            )
        ],
        broken_at=BrokenAt(position=0, code="UNSUPPORTED_FORMAT", detail=detail),
        signature_coverage=coverage,
        anchors=_empty_anchors(record_id),
    )


@dataclass
class RegisteredKey:
    spki_base64: str
    source: KeySource
    #: Temporal-validity window (dump path only). ``None`` on the export path,
    #: where the wire carries no key windows: the temporal check then no-ops.
    activated_at: str | None = None
    retired_at: str | None = None
    #: The instant from which ``distrusted_keys`` (``VAULT_DISTRUSTED_KEYS`` on
    #: the Server) voids what this key signs, set by :func:`apply_key_trust`
    #: when it ends the window before ``retired_at``. Entries written after it
    #: fail CHAIN_KEY_EXPIRED worded as past the distrust cutoff: the key was
    #: not retired there.
    distrust_cutoff: str | None = None
    #: Algorithm the key registry DECLARES for this key (the Server's
    #: ``vault_signing_keys.algorithm`` column), when the input carries it.
    #: Cross-checked against the algorithm the SPKI key material actually
    #: commits to; a divergence fails CHAIN_ALG_MISMATCH. The declared string
    #: never selects the verification code path.
    algorithm: str | None = None
    #: The key-statement walk's verdict on this key (see :func:`apply_key_trust`).
    #: ``None`` when no walk ran (no ``trust_anchors``), and the result then
    #: reports ``optional_checks["key_anchoring"] == "skipped_no_input"``.
    trust: KeyTrustState | None = None
    #: Set by :func:`apply_key_trust` on a walk over a dump, for a key
    #: ``distrusted_keys`` names (see :class:`DistrustSpan`). An entry it signed
    #: outside its trust (unanchored, or written at or after the cutoff),
    #: written before the span's retirement and whose signature verifies under
    #: it, is accounted for: ``CHAIN_SIGNED_BY_DISTRUSTED_KEY``, never a failure.
    #: Mirrors verify-core ``VerificationKey.distrustSpan``.
    distrust_span: DistrustSpan | None = None


@dataclass(frozen=True)
class KeyAlgorithm:
    """What a verification key's SPKI AlgorithmIdentifier says about how its
    signatures must be checked. Derived from the TRUSTED key material, never
    from the protected header (attacker-controlled at dispatch time): the
    header's alg is asserted EQUAL to the key's expectation, it never selects
    the code path. The table is restricted to asymmetric signature algorithms
    by construction, so a COSE MAC label can never bind the public key as a
    MAC key. Mirrors verify-core primitives.ts KEY_ALGORITHMS."""

    name: str
    cose_algs: tuple[int, ...]
    signature_length: int
    verifiable: bool


# COSE alg code points per key type. Both the original and the RFC 9864
# fully-specified registrations are accepted where assigned, so a producer
# moving from -8 (EdDSA) to -19 (Ed25519) does not read as tampering.
_ED25519_ALG = KeyAlgorithm("Ed25519", (-8, -19), 64, True)
_EC_KEY_ALGORITHMS: dict[str, KeyAlgorithm] = {
    "secp256r1": KeyAlgorithm("ES256", (-7, -9), 64, True),
    # ES384 keeps the one label the Server writes, -35: dispatch is bound to
    # the key, so the RFC 9864 ESP384 label (-51) is not accepted.
    "secp384r1": KeyAlgorithm("ES384", (-35,), 96, True),
    "secp521r1": KeyAlgorithm("ES512", (-36,), 132, False),
    "secp256k1": KeyAlgorithm("ES256K", (-47,), 64, False),
}
# ML-DSA (FIPS 204), pure, empty context, COSE labels from
# draft-ietf-cose-dilithium; the signature is over the Sig_structure itself.
_ML_DSA_KEY_ALGORITHMS: tuple[tuple[type, KeyAlgorithm], ...] = (
    (_MLDSA44PublicKey, KeyAlgorithm("ML-DSA-44", (-48,), 2420, True)),
    (_MLDSA65PublicKey, KeyAlgorithm("ML-DSA-65", (-49,), 3309, True)),
    (_MLDSA87PublicKey, KeyAlgorithm("ML-DSA-87", (-50,), 4627, True)),
)
_ML_DSA_TYPES = (_MLDSA44PublicKey, _MLDSA65PublicKey, _MLDSA87PublicKey)
_ALGORITHMS_BY_NAME: dict[str, KeyAlgorithm] = {
    _ED25519_ALG.name: _ED25519_ALG,
    **{alg.name: alg for _, alg in _ML_DSA_KEY_ALGORITHMS},
}

#: A loaded verification key of a type this build can verify.
_PublicKey = (
    _Ed25519PublicKey | _EllipticCurvePublicKey | _MLDSA44PublicKey | _MLDSA65PublicKey | _MLDSA87PublicKey
)

_KEY_ALG_CACHE: dict[str, KeyAlgorithm | Literal["unparseable", "unrecognized"]] = {}
_KEY_ALG_CACHE_MAX = 256


def _resolve_key_algorithm(
    spki_base64: str,
) -> KeyAlgorithm | Literal["unparseable", "unrecognized"]:
    """Resolve the algorithm a base64 SPKI DER public key commits to.

    ``"unrecognized"`` is a well-formed key of a type outside the table (RSA,
    X25519, an unregistered curve): surfaces as CHAIN_UNSUPPORTED_ALGORITHM,
    never as a forgery. ``"unparseable"`` means the bytes are not a public key.

    Inside the counterfactual rerun (see agledger.verify._host_refusal), a key
    this host refused to load resolves to the algorithm its bytes declare
    (Ed25519 or ML-DSA, by OID). Never cached: the cache holds only what the
    host itself answered. Mirrors verify-core ``resolveKeyAlgorithm``.
    """
    resolved = _resolve_on_host(spki_base64)
    if resolved == "unparseable" and assuming_here():
        return _runtime_refused_key(spki_base64) or resolved
    return resolved


def _host_computes_key(spki_base64: str) -> bool:
    """Whether this host computes the algorithm of a key, by its own answer."""
    key_alg = _resolve_on_host(spki_base64)
    return isinstance(key_alg, KeyAlgorithm) and key_alg.verifiable and _runtime_can_compute(key_alg)


def _resolve_on_host(
    spki_base64: str,
) -> KeyAlgorithm | Literal["unparseable", "unrecognized"]:
    """:func:`_resolve_key_algorithm` as this host answers it, cached."""
    cached = _KEY_ALG_CACHE.get(spki_base64)
    if cached is not None:
        return cached
    resolved: KeyAlgorithm | Literal["unparseable", "unrecognized"]
    try:
        loaded = _load_der_public_key(base64.b64decode(spki_base64))
    except Exception:
        loaded = None
    if loaded is None:
        resolved = "unparseable"
    elif isinstance(loaded, _Ed25519PublicKey):
        resolved = _ED25519_ALG
    elif isinstance(loaded, _EllipticCurvePublicKey):
        resolved = _EC_KEY_ALGORITHMS.get(loaded.curve.name, "unrecognized")
    else:
        resolved = _ml_dsa_algorithm_of(loaded) or "unrecognized"
    if len(_KEY_ALG_CACHE) >= _KEY_ALG_CACHE_MAX:
        _KEY_ALG_CACHE.clear()
    _KEY_ALG_CACHE[spki_base64] = resolved
    return resolved


# --- runtime algorithm capability (mirror verify-core runtimeCanCompute) ---


def _runtime_can_compute(key_alg: KeyAlgorithm) -> bool:
    """Whether the host runtime can actually compute ``key_alg``.

    The table's ``verifiable`` says what this BUILD implements, which is only
    half of whether a signature can be checked; see
    :mod:`agledger._runtime_crypto` for the other half and why it fails closed.
    """
    return runtime_can_compute(key_alg.name)


def _ml_dsa_algorithm_of(public_key: object) -> KeyAlgorithm | None:
    """The ML-DSA table entry a loaded key is an instance of, else None."""
    return next((alg for cls, alg in _ML_DSA_KEY_ALGORITHMS if isinstance(public_key, cls)), None)


def _runtime_refused_key(spki_base64: str) -> KeyAlgorithm | None:
    """The narrow case where a key that would not LOAD must not read as tamper:
    the bytes declare Ed25519 or ML-DSA by OID and this host cannot compute it.
    Returns that algorithm, else None.

    Judged from the OID rather than from capability alone, so genuinely tampered
    key material still reads as tamper on every host, and both verifiers agree
    on garbage bytes. On a host that CAN compute Ed25519 this is always False.
    """
    try:
        raw = base64.b64decode(spki_base64)
    except Exception:
        raw = b""
    declared = _ALGORITHMS_BY_NAME.get(declared_key_algorithm(raw) or "")
    if declared is None or _runtime_can_compute(declared):
        return None
    return declared


def _describe_unsupported_algorithm(key_id: str, spki_base64: str) -> str:
    """Detail line for CHAIN_UNSUPPORTED_ALGORITHM. Separates the two causes
    that share the code, because the remedies differ: upgrade the verifier,
    versus re-run somewhere the algorithm is permitted. Mirrors verify-core
    ``describeUnsupportedAlgorithm``.
    """
    key_alg = _resolve_key_algorithm(spki_base64)
    if not isinstance(key_alg, KeyAlgorithm):
        # On the host this sentence exists for, the key never loaded, so there
        # is no algorithm to resolve and the generic text below would tell an
        # auditor to upgrade a verifier build that is not the problem. Answer
        # from the OID instead, the same way the outcome above was decided.
        refused = _runtime_refused_key(spki_base64)
        if refused is not None:
            return _describe_runtime_refusal(key_id, refused)
        return (
            f"Key {key_id} commits to an algorithm this verifier build cannot "
            f"compute. The chain is NOT verified; upgrade the verifier."
        )
    if not key_alg.verifiable:
        return (
            f"Key {key_id} commits to {key_alg.name}, which this verifier build "
            f"cannot compute. The chain is NOT verified; upgrade the verifier."
        )
    return _describe_runtime_refusal(key_id, key_alg)


def _describe_runtime_refusal(key_id: str, key_alg: KeyAlgorithm) -> str:
    """The host-refused-this-algorithm sentence, shared by both ways of
    reaching it: a key that resolved, and a key this host would not load.
    The cause names an algorithm only when that algorithm is what was
    refused: a build that computes nothing is named as the cause instead."""
    nothing = runtime_computes_nothing()
    cause = _refusal_reason(key_alg.name)
    if cause is None and key_alg.name.startswith("ML-DSA-"):
        cause = "most likely because this 'cryptography' build predates ML-DSA support; upgrade cryptography"
    clause = f", because {cause}" if nothing else f" ({cause})" if cause is not None else ""
    remedy = NO_PROVIDER_REMEDY if nothing else "Re-run the verification on a host without that restriction."
    return (
        f"Key {key_id} commits to {key_alg.name}, which this verifier build "
        f"supports but this HOST RUNTIME refused to compute{clause}. This is "
        f"NOT tamper evidence: the signature was never checked, so the chain is "
        f"neither verified nor refuted. {remedy}"
    )


def _refusal_reason(name: str) -> str | None:
    """Why this host refused ``name``, as a clause, when that is known: a
    build that computes nothing at all, an active FIPS provider and EdDSA, or
    a FIPS provider and ML-DSA. None otherwise. Asked in that order, so a
    refusal is never put down to one algorithm when every algorithm is
    refused."""
    if runtime_computes_nothing():
        return no_provider_cause()
    if name == "Ed25519" and _openssl_fips_active():
        return "the OpenSSL FIPS provider is active, and it carries no EdDSA"
    if name.startswith("ML-DSA-") and _openssl_fips_active():
        return "the OpenSSL FIPS provider active on this host did not compute it"
    return None


def _openssl_fips_active() -> bool:
    """Best-effort FIPS detection, used only to explain a refusal, never to
    gate one."""
    return openssl_fips_active()


def _runtime_refusal_cause(name: str) -> str:
    """Why the host refused ``name``, as the clause that ends the refusal
    sentence. Mirrors verify-core, with this package's runtime named: the
    ``cryptography`` build and the OpenSSL it uses, and the state verify-core
    cannot reach (Node.js exits at startup without a usable provider), a build
    that computes nothing."""
    # The FIPS clause names a missing EdDSA implementation, so it belongs only
    # to EdDSA: a FIPS provider computes ECDSA P-256 and P-384.
    if runtime_computes_nothing():
        return f" because {no_provider_cause()}."
    if name == "Ed25519" and _openssl_fips_active():
        return " because the OpenSSL FIPS provider is active, and it carries no EdDSA."
    if name.startswith("ML-DSA-") and _openssl_fips_active():
        return " because the OpenSSL FIPS provider active on this host did not compute it."
    if name.startswith("ML-DSA-"):
        return (
            ", most likely because this cryptography build, or the OpenSSL it uses, predates ML-DSA "
            "support (upgrade cryptography)."
        )
    return "."


def host_runtime_of(algorithms: Sequence[UncomputableAlgorithm]) -> HostRuntime | None:
    """The :class:`~agledger.verify.types.HostRuntime` behind ``algorithms``
    when one of them is host-refused and this ``cryptography`` build computes
    nothing at all here; None otherwise."""
    if not any(a.cause == "host" for a in algorithms) or not runtime_computes_nothing():
        return None
    library, openssl = cryptography_build()
    return HostRuntime("no-usable-provider", library, openssl, active_openssl_conf())


def uncomputable_algorithm(spki_base64: str) -> UncomputableAlgorithm | None:
    """The :class:`~agledger.verify.types.UncomputableAlgorithm` of a key,
    given its SPKI DER base64, or None when this build and this host can both
    compute it, or when the bytes are not a public key at all (which is tamper
    class, not a gap). Mirrors verify-core ``uncomputableAlgorithm``."""
    key_alg = _resolve_key_algorithm(spki_base64)
    if not isinstance(key_alg, KeyAlgorithm):
        refused = _runtime_refused_key(spki_base64)
        if refused is not None:
            return UncomputableAlgorithm(refused.name, "host")
        return UncomputableAlgorithm(None, "build") if key_alg == "unrecognized" else None
    if not key_alg.verifiable:
        return UncomputableAlgorithm(key_alg.name, "build")
    return None if _runtime_can_compute(key_alg) else UncomputableAlgorithm(key_alg.name, "host")


def uncomputable_algorithms(public_keys: Iterable[str]) -> list[UncomputableAlgorithm]:
    """The algorithms among ``public_keys`` (SPKI DER base64) this host or
    build cannot compute, each once, in the order first met. Mirrors
    verify-core ``uncomputableAlgorithms``."""
    seen: dict[tuple[str, str], UncomputableAlgorithm] = {}
    for spki in public_keys:
        found = uncomputable_algorithm(spki)
        if found is not None:
            seen.setdefault((found.cause, found.algorithm or ""), found)
    return list(seen.values())


def uncomputable_of(
    failure_codes: Sequence[str], public_keys: Iterable[str], unverifiable_statements: int = 0
) -> Uncomputable:
    """A result's :class:`~agledger.verify.types.Uncomputable`: how many
    signature checks could not be computed (its ``CHAIN_UNSUPPORTED_ALGORITHM``
    failures, and the key statements the walk could not check, which are not
    failures of their own), and, when any were, the algorithms of its keys
    behind them."""
    count = sum(1 for c in failure_codes if c == "CHAIN_UNSUPPORTED_ALGORITHM") + unverifiable_statements
    algorithms = uncomputable_algorithms(public_keys) if count else []
    return Uncomputable(count, algorithms, host_runtime=host_runtime_of(algorithms))


def _with_consequences(
    uncomputable: Uncomputable,
    failure_codes: Sequence[str],
    *,
    statements_assumed: bool,
    anchors: Sequence[str] | None,
    public_keys: Sequence[str],
    pin_unmet: bool = False,
) -> Uncomputable:
    """``uncomputable`` on an unverifiable result: the distinct other codes
    are consequences of the checks this host refused, and it says what the
    rerun behind it assumed, with the algorithms of the anchors given when it
    assumed the key statements too, and ``pin_unmet`` when the pins given
    name no key here."""
    codes = list(dict.fromkeys(c for c in failure_codes if c != "CHAIN_UNSUPPORTED_ALGORITHM"))
    if not statements_assumed:
        return replace(uncomputable, consequences=codes, assumed="data")
    algorithms: dict[str, None] = {}
    for spki in anchored_among(anchors, public_keys):
        key_alg = _host_algorithm_of(spki)
        if key_alg is not None:
            algorithms[key_alg.name] = None
    return replace(
        uncomputable,
        consequences=codes,
        assumed="data-and-key-statements",
        anchor_algorithms=list(algorithms),
        pin_unmet=pin_unmet,
    )


def _host_algorithm_of(spki_base64: str) -> KeyAlgorithm | None:
    """The algorithm a key is as this host reads it: a key it refused to load
    is the algorithm its bytes declare."""
    key_alg = _resolve_on_host(spki_base64)
    if isinstance(key_alg, KeyAlgorithm):
        return key_alg
    return _runtime_refused_key(spki_base64) if key_alg == "unparseable" else None


def _list_of(items: Sequence[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return f"{', '.join(items[:-1])} and {items[-1]}"


def uncomputable_note(uncomputable: Uncomputable) -> str:
    """The line a ``failed`` result shows for the signature checks it could
    not compute, beside the failure it names: how many, under which
    algorithms, and that they were not checked here. Empty when there were
    none. A ``failed`` result has a real failure, so this line never says
    nothing was found wrong. Mirrors verify-core ``uncomputableNote``."""
    count, algorithms = uncomputable.count, uncomputable.algorithms
    if count == 0:
        return ""
    names = [a.algorithm or "an algorithm this build does not recognize" for a in algorithms]
    under = f" under {_list_of(names)}" if algorithms else ""
    host = any(a.cause == "host" for a in algorithms)
    build = any(a.cause == "build" for a in algorithms)
    where = (
        "on this host or by this verifier build" if host and build else "by this verifier build" if build else "on this host"
    )
    runtime = uncomputable.host_runtime
    why = (
        f" They were not computed because {no_provider_cause(runtime.library, runtime.openssl, runtime.openssl_conf)}."
        if runtime is not None and host
        else ""
    )
    return (
        f"Beside that, {count} signature check{'' if count == 1 else 's'}{under} could not be computed {where} "
        f"(CHAIN_UNSUPPORTED_ALGORITHM): not checked here, so neither verified nor refuted.{why}"
    )


def unverifiable_detail(uncomputable: Uncomputable) -> str:
    """What to tell the holder of a result whose verdict is ``unverifiable``:
    how many signature checks could not be computed and under which
    algorithms, that the refused signatures were never checked and it is not a
    pass, and the remedy
    for each cause. With ``assumed`` ``data-and-key-statements`` (no pin this
    host computes) it names the pin given, or that none was, says the other
    findings rest on key statements this host could not check, and names the
    two ways out; otherwise it says nothing was found wrong. Built from the
    same claims as the ``CHAIN_UNSUPPORTED_ALGORITHM`` detail lines. Show it
    only where the verdict is ``unverifiable``.
    Mirrors verify-core ``unverifiableDetail``, with this package's
    runtime named where verify-core names Node.js."""
    count, algorithms = uncomputable.count, uncomputable.algorithms

    def name(a: UncomputableAlgorithm) -> str:
        return a.algorithm or "an algorithm this build does not recognize"

    host = [a for a in algorithms if a.cause == "host"]
    build = [a for a in algorithms if a.cause == "build"]
    where = (
        "on this host or by this verifier build"
        if host and build
        else "by this verifier build"
        if build
        else "on this host"
        if host
        else "on this host or by this verifier build"
    )
    under = f" under {_list_of([name(a) for a in algorithms])}" if algorithms else ""
    parts = [f"{count} signature check{'' if count == 1 else 's'}{under} could not be computed {where}."]
    runtime = uncomputable.host_runtime if host else None
    if runtime is not None:
        # One cause for every host-refused algorithm: the build computes
        # nothing, so no algorithm is named as the reason.
        names = [name(a) for a in host]
        parts.append(
            f"This verifier build supports {_list_of(names)}, but this HOST RUNTIME refused to compute "
            f"{'it' if len(names) == 1 else 'any of them'}, because "
            f"{no_provider_cause(runtime.library, runtime.openssl, runtime.openssl_conf)}."
        )
    else:
        parts.extend(
            f"This verifier build supports {name(a)}, but this HOST RUNTIME refused to compute it"
            f"{_runtime_refusal_cause(name(a))}"
            for a in host
        )
    if build:
        parts.append(f"This verifier build cannot compute {_list_of([name(a) for a in build])}.")
    refused = _list_of([name(a) for a in host]) or "the algorithm"
    if uncomputable.assumed == "data-and-key-statements":
        # No anchor this host computes: the keys here rest on key statements
        # this host could not check, so the result reads the same for a forgery.
        anchors = uncomputable.anchor_algorithms
        parts.append(
            f"The trust anchor given is {_list_of([f'an {a} key' for a in anchors])}, which this host cannot use: "
            "the key statements that would link the keys here to it could not be checked, so no key was "
            "established on this host."
            if anchors
            else "The trust anchor given names no key in this input, so it anchored nothing, and no key was "
            "established on this host."
            if uncomputable.pin_unmet
            else "No trust anchor this host can use was given, so no key was established on this host."
        )
        if uncomputable.consequences:
            parts.append(
                f"The other findings listed ({_list_of(uncomputable.consequences)}) rest on key statements this "
                "host could not check."
            )
        parts.append(
            "No signature here was verified under an established key: the record is neither verified nor "
            "refuted, and this is not a pass."
        )
        parts.append(
            NO_PROVIDER_REMEDY
            if runtime is not None
            else "To verify it, pin the Server's current key of an algorithm this host computes (confirm it with "
            f"the Server's operator), or re-run the verification on a host whose runtime computes {refused}; the "
            "input is portable and the verification is offline."
        )
        if build:
            parts.append("Upgrade the verifier to a build that computes it, and verify again.")
        return " ".join(parts)
    if uncomputable.consequences:
        parts.append(
            f"The other findings listed ({_list_of(uncomputable.consequences)}) follow from those checks: with "
            "them verified, nothing fails. They are listed, and they are not evidence of tampering."
        )
    anchored = (
        " Every key a signature here was checked under was trusted through signatures this host computed; only "
        "signatures over data were left unchecked."
        if uncomputable.assumed == "data"
        else ""
    )
    parts.append(
        "Nothing was found wrong, and the signatures this host refused were never checked, so the chain is "
        f"neither verified nor refuted.{anchored} This is NOT tamper evidence, and it is not a pass."
    )
    if runtime is not None:
        parts.append(NO_PROVIDER_REMEDY)
    elif host:
        parts.append(
            f"Re-run the verification on a host whose runtime computes {refused}; "
            "the input is portable and the verification is offline."
        )
    if build:
        parts.append("Upgrade the verifier to a build that computes it, and verify again.")
    if not algorithms:
        parts.append(
            "Re-run the verification on a host whose runtime computes the algorithm, or upgrade the verifier or "
            "cryptography."
        )
    return " ".join(parts)


@dataclass(frozen=True)
class _SuppliedKey:
    """One caller-supplied key, with the activation window it brought, if any."""

    spki_base64: str
    activated_at: str | None = None
    retired_at: str | None = None
    #: The caller supplied a window for this key (an ``activatedAt`` string, or
    #: a ``retiredAt`` that is a string or an explicit null). Such a window
    #: outranks the export's ``signingKeyWindows`` entry for the key.
    carries_window: bool = False
    #: The key's signed statements, as ``/v1/verification-keys`` lists them
    #: (entries of the list form only). Walked with the export's own when
    #: ``trust_anchors`` is given. ``None`` when the entry carries none.
    statements: list[object] | None = None


def _refuse_a_malformed_window(i: int, key_id: str, item: object, fn: str = "verify_export") -> None:
    """Raise ``TypeError`` naming the key when a supplied ``activatedAt`` or
    ``retiredAt`` is given and is not an RFC 3339 instant: a window the caller
    supplies is held to RFC 3339, as ``distrusted_keys`` is, since one that is
    not would be read by a lenient parser or not at all. Mirrors verify-core's
    ``normalizeSuppliedKeys``."""
    for edge, snake in (("activatedAt", "activated_at"), ("retiredAt", "retired_at")):
        if isinstance(item, Mapping):
            m = cast("Mapping[str, Any]", item)
            value: object = m[edge] if edge in m else m.get(snake)
        else:
            value = getattr(item, edge, None)
            if value is None:
                value = getattr(item, snake, None)
        if value is not None and rfc3339_ms(value) is None:
            raise TypeError(
                f"{fn}: public_keys[{i}] (key {key_id}) has {edge} {json.dumps(value, default=repr)}, "
                "which is not an RFC 3339 instant (2026-09-01T00:00:00.000Z: a T, an offset or Z, a real "
                "calendar date)."
            )


def _supplied_window(item: object) -> tuple[str | None, str | None, bool]:
    """The ``(activated_at, retired_at, carries_window)`` a caller-supplied key
    entry brings, read the way verify-core reads ``activatedAt`` /
    ``retiredAt`` off a supplied key: an activation counts only as a
    string, a retirement as a string or an explicit null."""
    activated: object
    retired: object
    retired_given: bool
    if isinstance(item, Mapping):
        m = cast("Mapping[str, Any]", item)
        activated = m["activatedAt"] if "activatedAt" in m else m.get("activated_at")
        retired_given = "retiredAt" in m or "retired_at" in m
        retired = m["retiredAt"] if "retiredAt" in m else m.get("retired_at")
    else:
        activated = getattr(item, "activatedAt", None)
        if activated is None:
            activated = getattr(item, "activated_at", None)
        retired = getattr(item, "retiredAt", None)
        if retired is None:
            retired = getattr(item, "retired_at", None)
        # A pydantic model (VerificationKey) says which fields the wire carried.
        fields_set: object = getattr(item, "model_fields_set", None)
        if isinstance(fields_set, (set, frozenset)):
            names = cast("set[str]", fields_set)
            retired_given = "retired_at" in names or "retiredAt" in names
        else:
            retired_given = retired is not None
    activated_at = activated if isinstance(activated, str) else None
    retired_ok = retired is None or isinstance(retired, str)
    retired_at = retired if isinstance(retired, str) else None
    carries = activated_at is not None or (retired_given and retired_ok)
    return activated_at, retired_at, carries


def _normalize_supplied_keys(
    public_keys: Mapping[str, Any] | Sequence[Any] | BaseModel | None,
    fn: str = "verify_export",
) -> dict[str, _SuppliedKey] | None:
    """Normalize ``public_keys`` into ``{keyId: key}``, or raise ``TypeError``
    at the boundary if the shape is wrong.

    Fail-closed by design: a key argument that silently falls back to
    embedded keys would lie about which keys the verdict rests on.

    Accepts:
      - ``Mapping[str, str]``: compact ``{keyId: base64SpkiDer}`` form, which
        carries no activation window
      - ``Sequence`` of ``{keyId, publicKey}`` entries (the ``.data`` list from
        ``client.verification_keys.list()``, ``VerificationKey`` pydantic models,
        or raw dicts of that shape). An entry's ``activatedAt`` / ``retiredAt``
        ride along as that key's window.
    """
    if public_keys is None:
        return None
    # The /v1/verification-keys body, as served or as the typed response: its data.
    if isinstance(public_keys, BaseModel) and isinstance(getattr(public_keys, "data", None), list):
        public_keys = cast("list[Any]", getattr(public_keys, "data"))
    elif isinstance(public_keys, Mapping) and isinstance(public_keys.get("data"), list):
        public_keys = cast("list[Any]", public_keys["data"])

    if isinstance(public_keys, Mapping):
        out: dict[str, _SuppliedKey] = {}
        for k, v in public_keys.items():
            if not isinstance(v, str):
                raise TypeError(
                    f"{fn}: public_keys[{k!r}] is not a base64 string "
                    f"(got {type(v).__name__}). If you passed the .data list from "
                    f"client.verification_keys.list(), pass it as the list: not "
                    f"a dict built from it."
                )
            out[str(k)] = _SuppliedKey(spki_base64=v)
        return out

    if isinstance(public_keys, (str, bytes, bytearray)):
        raise TypeError(
            f"{fn}: public_keys must be a {{keyId: base64SpkiDer}} mapping "
            f"or a sequence of {{keyId, publicKey}} entries (got {type(public_keys).__name__})."
        )

    try:
        items = list(public_keys)
    except TypeError as e:
        raise TypeError(
            f"{fn}: public_keys must be a mapping or a sequence "
            f"(got {type(public_keys).__name__})."
        ) from e

    out = {}
    for i, item in enumerate(items):
        # Dual-spelling lookup: prefer camelCase (the wire shape), then fall
        # back to snake_case (Pydantic attribute style). Use explicit `in` /
        # `is not None` rather than `or`: `or` would treat an empty-string
        # `keyId` as missing and silently substitute `key_id`, masking the
        # upstream bug. TS sibling reads only camelCase; this branch exists
        # only because Python's `verification_keys.list()` returns Pydantic
        # models that expose attributes under snake_case.
        if isinstance(item, Mapping):
            m = cast("Mapping[str, Any]", item)
            key_id = m["keyId"] if "keyId" in m else m.get("key_id")
            material = m["publicKey"] if "publicKey" in m else m.get("public_key")
        else:
            key_id = getattr(item, "keyId", None)
            if key_id is None:
                key_id = getattr(item, "key_id", None)
            material = getattr(item, "publicKey", None)
            if material is None:
                material = getattr(item, "public_key", None)
        if not isinstance(key_id, str) or not isinstance(material, str):
            raise TypeError(
                f"{fn}: public_keys[{i}] is missing required fields "
                f"(keyId, publicKey): got keyId={type(key_id).__name__}, "
                f"publicKey={type(material).__name__}. Expected the SDK "
                f"VerificationKey shape; publicKey must be SPKI DER base64."
            )
        if key_id == "" or material == "":
            raise TypeError(
                f"{fn}: public_keys[{i}] has empty-string keyId or "
                f"publicKey (keyId={key_id!r}, publicKey-len={len(material)}). "
                f"Empty fields are a structural error; fix the upstream "
                f"serializer rather than pass the empty value through."
            )
        _refuse_a_malformed_window(i, key_id, cast(object, item), fn)
        activated_at, retired_at, carries = _supplied_window(cast(object, item))
        if isinstance(item, Mapping):
            statements: object = cast("Mapping[str, Any]", item).get("statements")
        else:
            statements = getattr(item, "statements", None)
        out[key_id] = _SuppliedKey(
            spki_base64=material,
            activated_at=activated_at,
            retired_at=retired_at,
            carries_window=carries,
            statements=list(cast("Sequence[object]", statements)) if isinstance(statements, (list, tuple)) else None,
        )
    return out


def _build_key_registry(
    meta: Mapping[str, Any],
    overrides: Mapping[str, _SuppliedKey] | None,
) -> KeyCache:
    """Build the keyId → key registry, tagging each key's provenance.

    Embedded keys come from the export's ``signingPublicKeys``; supplied keys
    come from the caller and OVERRIDE embedded keys of the same id.
    """
    keys: dict[str, RegisteredKey] = {}
    embedded = meta.get("signingPublicKeys")
    if isinstance(embedded, Mapping):
        for k, v in cast("Mapping[Any, Any]", embedded).items():
            # A key with no key material (a nulled value) is no key: its
            # entries fail CHAIN_SIGNATURE_MISSING_KEY, as verify-core's
            # buildKeyRegistry leaves it out.
            if isinstance(v, str) and v:
                keys[str(k)] = RegisteredKey(spki_base64=v, source="embedded")
    caller_windowed: set[str] = set()
    if overrides:
        for k, key in overrides.items():
            keys[str(k)] = RegisteredKey(
                spki_base64=key.spki_base64,
                source="supplied",
                activated_at=key.activated_at,
                retired_at=key.retired_at,
            )
            if key.carries_window:
                caller_windowed.add(str(k))
    # Activation/retirement windows from exportMetadata (Server >= v0.26.x)
    # enable the temporal key-validity check on the export path. A supplied
    # key that brought its own window keeps it: the export is the untrusted
    # side, and letting it overwrite the caller's window would let a
    # compromised export hide a retirement. A supplied key without one takes
    # the export's, as verify-core does. With trust_anchors, an anchored key's
    # window is the one its statements sign, whichever of these it carried.
    windows = meta.get("signingKeyWindows")
    window_only: list[Mapping[str, Any]] = []
    if isinstance(windows, Mapping):
        for k, w in cast("Mapping[Any, Any]", windows).items():
            if not isinstance(w, Mapping):
                continue
            window = cast("Mapping[str, Any]", w)
            key = keys.get(str(k))
            if key is None:
                window_only.append(window)
                continue
            if str(k) in caller_windowed:
                continue
            activated, retired = window.get("activatedAt"), window.get("retiredAt")
            key.activated_at = activated if isinstance(activated, str) else None
            key.retired_at = retired if isinstance(retired, str) else None
    # When the install began signing, for CHAIN_ENTRY_UNSIGNED. The Server reads
    # it as min(activated_at) over its whole key registry, retired keys
    # included, and ``signingKeyWindows`` publishes that whole registry, so the
    # instant is taken over every key held here plus every window the export
    # lists for a key it carries no public key for.
    signing_since = earliest_key_activation(
        [*({"activatedAt": key.activated_at} for key in keys.values()), *window_only]
    )
    return KeyCache(keys, signing_since=signing_since)


def _trust_keys_of(meta: Mapping[str, Any], supplied: Mapping[str, _SuppliedKey] | None) -> list[TrustKeyInput]:
    """The keys the walk reads: the export's own, with the windows it lists as
    the columns the drift check holds against the signed values, and the
    supplied keys as key material only (the caller's catalogue is not the
    artifact)."""
    out: list[TrustKeyInput] = []
    embedded = as_mapping(meta.get("signingPublicKeys"))
    windows = as_mapping(meta.get("signingKeyWindows"))
    for key_id, public_key in embedded.items():
        window = windows.get(key_id)
        if isinstance(window, Mapping):
            w = cast("Mapping[str, Any]", window)
            active = "retiredAt" in w and w["retiredAt"] is None
            since = w.get("distrustedFrom")
            out.append(
                TrustKeyInput(
                    key_id=str(key_id),
                    public_key=public_key if isinstance(public_key, str) else "",
                    activated_at=w.get("activatedAt"),
                    retired_at=w.get("retiredAt"),
                    status="active" if active else "retired",
                    distrusted_from=since if isinstance(since, str) else None,
                )
            )
        else:
            out.append(TrustKeyInput(key_id=str(key_id), public_key=public_key if isinstance(public_key, str) else ""))
    for key_id, key in (supplied or {}).items():
        out.append(TrustKeyInput(key_id=key_id, public_key=key.spki_base64))
    return out


def _trust_statements_of(
    meta: Mapping[str, Any], supplied: Mapping[str, _SuppliedKey] | None
) -> list[KeyStatementInput]:
    """The export's key statements, plus any a supplied key carries (a
    ``/v1/verification-keys`` ``data`` entry). A statement both carry is one
    row, which the walk reads once by its id and write time. When one source
    publishes write order and the other does not (an export and a key document
    from Servers on either side of that change), a statement without a write
    time that the other source carries with one is dropped as the same row; if
    any other remains, the walk falls back to the signed order for all of them,
    which ``key_trust.order`` reports. Mirrors verify-core ``trustStatementsOf``."""
    raw = meta.get("signingKeyStatements")
    own = key_statements_from_export(cast("Mapping[str, Any]", raw) if raw is not None else None)
    if supplied is None:
        return own
    by_key = [(key_id, key.statements) for key_id, key in supplied.items() if key.statements is not None]
    every = [*own, *_statements_from_map(by_key, "signingKeyStatements", "supplied:")]
    timed = [st for st in every if st.created_at is not None]
    if not timed or len(timed) == len(every):
        return every

    def bytes_of(st: KeyStatementInput) -> str:
        return "|".join(c if isinstance(c, str) else base64.b64encode(c).decode() for c in st.cose)

    timed_bytes = {bytes_of(st) for st in timed}
    rest = [st for st in every if st.created_at is not None or bytes_of(st) not in timed_bytes]
    if all(st.created_at is not None for st in rest):
        return rest
    return [replace(st, created_at=None) for st in every]


def apply_key_trust(keys: KeyCache, trust: KeyTrust) -> KeyCache:
    """Mark every key of a registry with the walk's verdict, and give each
    anchored key the window its statements sign in place of whatever window it
    carried, as the Server grades entries. An anchored key no statement dates
    carries no edge on that side. A key is anchored only when its key id is the
    fingerprint of its own SPKI: a row filed under another key's id names that
    key's entries, and is anchored to nothing. Mirrors verify-core
    ``applyKeyTrust``."""
    out: dict[str, RegisteredKey] = {}
    for key_id, key in keys.items():
        digest = spki_sha256(key.spki_base64) if isinstance(key.spki_base64, str) else ""  # pyright: ignore[reportUnnecessaryIsInstance]
        bound = key_id == digest[:16]
        anchored = bound and digest in trust.trusted
        state: KeyTrustState = (
            "anchored" if anchored else "undecided" if bound and digest in trust.undecided else "unanchored"
        )
        signed = trust.by_digest.get(digest)
        span = trust.distrust_spans.get(digest) if bound and trust.source == "dump" else None
        marked = replace(key, distrust_span=span) if span is not None else key
        if anchored and signed is not None:
            out[key_id] = replace(
                marked,
                trust=state,
                activated_at=signed.activated_at,
                retired_at=signed.retired_at,
                distrust_cutoff=signed.distrust_cutoff,
            )
        else:
            out[key_id] = replace(marked, trust=state)
    return KeyCache(out, signing_since=keys.signing_since, walked=True)


@dataclass(frozen=True)
class SuppliedKeyContext:
    """The keys a document that carries none of its own is verified under:
    what :func:`supplied_key_context` returns. Mirrors verify-core
    ``SuppliedKeyContext``."""

    #: The supplied keys, marked with the walk's verdict when trust anchors were given.
    keys: KeyCache
    trust: KeyTrust | None
    #: The earliest activation among the supplied keys and the keys the walk trusts.
    signing_since: str | None
    #: The walk's report, before it is settled against the signatures that verified.
    walk_report: KeyTrustReport
    #: The SPKI of every supplied key, for the could-not-compute accounting.
    public_keys: list[str]


def supplied_key_context(
    fn: str,
    public_keys: Mapping[str, Any] | Sequence[Any] | BaseModel | None,
    trust_anchors: str | Sequence[str] | None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None,
) -> SuppliedKeyContext:
    """Resolve ``public_keys``, ``trust_anchors`` and ``distrusted_keys``
    exactly as :func:`verify_export` does for an export that embeds no key of
    its own: the same shapes accepted (the ``/v1/verification-keys`` body
    included), the same ``TypeError`` at the boundary (named for ``fn``), the
    same walk from the anchors over the statements the supplied keys carry.
    Internal: the read-log readers verify documents that carry no keys with
    it. Mirrors verify-core ``suppliedKeyContext``."""
    if (trust_anchors is None or len(trust_anchors) == 0) and distrusted_keys is not None and len(distrusted_keys) > 0:
        raise TypeError(
            f"{fn}: distrusted_keys act only inside the key-statement walk, which runs from "
            "trust_anchors; pass trust_anchors as well."
        )
    assert_not_pinned_and_distrusted(trust_anchors, distrusted_keys)
    supplied = _normalize_supplied_keys(public_keys, fn)
    bare: dict[str, Any] = {}
    registry = _build_key_registry(bare, supplied)
    trust: KeyTrust | None = None
    if trust_anchors is not None and len(trust_anchors) > 0:
        trust = compute_key_trust(
            keys=_trust_keys_of(bare, supplied),
            statements=_trust_statements_of(bare, supplied),
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
        )
        registry = apply_key_trust(registry, trust)
        signed = [{"activatedAt": e.activated_at} for e in trust.by_digest.values() if e.trusted]
        registry = KeyCache(
            dict(registry.items()),
            signing_since=earliest_key_activation([{"activatedAt": registry.signing_since}, *signed]),
            walked=True,
        )
    return SuppliedKeyContext(
        keys=registry,
        trust=trust,
        signing_since=registry.signing_since,
        walk_report=report_key_trust(registry.trust_states(), trust, None),
        public_keys=[key.spki_base64 for key in (supplied or {}).values()],
    )


class KeyCache:
    """Registry of verification keys, with a lazy key-object cache.

    Large exports (10k+ entries) would otherwise re-decode the same key on
    every signature check. Carries each key's provenance (embedded vs
    supplied) for the result tally and the ``require_supplied_keys`` policy,
    and, once :func:`apply_key_trust` marked it, the walk's verdict on each key.
    """

    def __init__(
        self,
        registry: Mapping[str, RegisteredKey],
        *,
        signing_since: str | None = None,
        walked: bool = False,
    ) -> None:
        self._registry = dict(registry)
        #: Whether the key statements were walked from trust anchors (every key
        #: then carries a verdict), so an anchoring check no entry reached is
        #: ``not_checked`` rather than ``skipped_no_input``.
        self.walked = walked
        self._cache: dict[str, _PublicKey] = {}
        #: When the install began signing: the earliest ``activated_at`` across
        #: its whole signing key set, retired keys included, as the ISO string
        #: it was given in. An entry or checkpoint with no signing key id
        #: written at or after it is a break. ``None`` when no key carries a
        #: usable activation time, so only the signed-before half of the
        #: unsigned-entry rule applies.
        if signing_since is not None and _instant_ms(signing_since) is None:
            # Refused rather than read as "no activation time", which would
            # silently switch the time half of the rule off.
            raise TypeError(
                f"signing_since must be an RFC 3339 instant or None (got {signing_since!r})."
            )
        self.signing_since: str | None = signing_since

    def items(self) -> list[tuple[str, RegisteredKey]]:
        """Every registered key, by key id."""
        return list(self._registry.items())

    def trust_states(self) -> dict[str, KeyTrustState | None]:
        """Each key id's :data:`KeyTrustState`, ``None`` where no walk ran."""
        return {key_id: key.trust for key_id, key in self._registry.items()}

    def entry(self, key_id: str) -> RegisteredKey | None:
        """Registry membership: the raw registered key, or ``None`` if absent
        (CHAIN_SIGNATURE_MISSING_KEY at the call sites)."""
        return self._registry.get(key_id)

    def source(self, key_id: str) -> KeySource | None:
        entry = self._registry.get(key_id)
        return entry.source if entry is not None else None

    def window(self, key_id: str) -> tuple[str | None, str | None]:
        """The key's ``(activated_at, retired_at)`` temporal window, or
        ``(None, None)`` if unknown. An edge that is not a string is no edge."""
        entry = self._registry.get(key_id)
        if entry is None:
            return (None, None)
        activated: object = entry.activated_at
        retired: object = entry.retired_at
        return (
            activated if isinstance(activated, str) else None,
            retired if isinstance(retired, str) else None,
        )

    def public_key(self, key_id: str) -> _PublicKey | None:
        """The loaded key object (Ed25519, EC or ML-DSA), or ``None`` when the
        registered key is absent, unparseable, or of another type. Callers
        must have classified the key via :func:`_resolve_key_algorithm` first;
        this is only the loader/cache for the verifiable case."""
        if key_id in self._cache:
            return self._cache[key_id]
        entry = self._registry.get(key_id)
        if entry is None:
            return None
        try:
            loaded = _load_der_public_key(base64.b64decode(entry.spki_base64))
        except Exception:
            return None
        if not isinstance(
            loaded,
            (
        _Ed25519PublicKey,
        _EllipticCurvePublicKey,
        _MLDSA44PublicKey,
        _MLDSA65PublicKey,
        _MLDSA87PublicKey,
    ),
        ):
            return None
        self._cache[key_id] = loaded
        return loaded


def verify_entry(
    entry: Mapping[str, Any],
    expected_position: int,
    expected_prev_hash: object,
    keys: KeyCache,
    require_key_id: str | None,
    require_supplied_keys: bool,
    applied_checks: set[str] | None = None,
    *,
    signed_before: bool = False,
    batch_heads: BatchHeadRegistry | None = None,
    batch_pending_since: str | None = None,
    batch_chain_key: object = None,
) -> EntryVerificationResult:
    """Verify one chain entry. ``applied_checks``, when given, collects the
    input-gated checks that ran on it (``payload_binding``, ``oidc_actor``,
    ``actor_attribution``, ``key_temporal``, ``key_anchoring``), so a caller
    can report "not checked" apart from "passed".

    ``entry`` is an /audit-export entry, or a dump row normalized by the dump
    verifier; both are read through :func:`chain_row` exactly as verify-core's
    adapters read them. ``signed_before`` says an earlier entry in the same
    chain names a signing key; with ``keys.signing_since`` it decides whether
    an entry with no signing key id is reduced coverage or CHAIN_ENTRY_UNSIGNED.
    Malformed row data is a failure code on the entry, never a raise.

    An entry carrying the batch marker is verified through its inclusion proof
    and the head it names in ``batch_heads`` (see
    :func:`~agledger.verify.batch_head.build_batch_head_registry`), with the
    leaf built from ``batch_chain_key`` (the record id on a record chain).
    ``batch_pending_since`` is the instant from which a batched entry with no
    inclusion proof is still inside the time the Server lets it wait for a
    head: the instant the artifact was cut, less
    :data:`~agledger.verify.batch.BATCH_PENDING_GRACE_SECONDS`. An unattested
    entry written at or after it is ``pending``; one written before it, or
    when it is ``None``, fails BATCH_UNATTESTED. Raises ``TypeError`` when it
    is a string that does not parse."""
    if batch_pending_since is not None and instant_ms(batch_pending_since) is None:
        raise TypeError(
            f"batchPendingSince must be an RFC 3339 instant or null (got {json.dumps(batch_pending_since)})."
        )
    batch_context = _BatchContext(batch_heads if batch_heads is not None else {}, batch_pending_since, batch_chain_key)
    row = chain_row(entry)
    raw_position = row.chain_position
    int_position = safe_int(raw_position)
    reported_position = int_position if int_position is not None else -1

    if int_position is None or int_position != expected_position:
        return EntryVerificationResult(
            position=reported_position,
            valid=False,
            code="CHAIN_POSITION_GAP",
            detail=f"Expected chainPosition {expected_position}, got {js_text(raw_position)}.",
        )
    position = expected_position

    payload_hash = row.payload_hash
    previous_hash = row.previous_hash
    cose_sign1_b64 = row.cose_sign1
    signing_key_id = row.signing_key_id

    if not isinstance(cose_sign1_b64, str) or not isinstance(payload_hash, str) or not cose_sign1_b64 or not payload_hash:
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_MALFORMED_ENTRY",
            detail="Entry is missing coseSign1 or payloadHash, or carries one that is not a string.",
        )

    envelope = _b64decode(cose_sign1_b64)
    recomputed = hashlib.sha256(envelope).hexdigest()
    if recomputed != payload_hash:
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_HASH_MISMATCH",
            detail=(
                f"sha256(cose_sign1) {recomputed[:16]}... does not match stored "
                f"payloadHash {payload_hash[:16]}..."
            ),
        )

    # Genesis (position 1) must link to null; any later mismatch is a broken link.
    expected_prev = None if expected_position == 1 else expected_prev_hash
    if not strict_eq(previous_hash, expected_prev):
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_GENESIS_INVALID" if expected_position == 1 else "CHAIN_LINK_BROKEN",
            detail=f"Expected previousHash={js_or_null(expected_prev)}, got {js_or_null(previous_hash)}.",
        )

    parts = _decode_cose_sign1(envelope)
    if parts is None:
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_COSE_DECODE_FAILED",
            detail="COSE_Sign1 envelope failed to decode.",
            signature="decode-fail",
        )

    # The signed chain claim against the verifier's own expected position and
    # previous hash, not the row columns.
    chain_claim = _extract_chain_claim(parts[0])
    if (
        chain_claim is None
        or chain_claim[0] != expected_position
        or not strict_eq(chain_claim[1], expected_prev)
    ):
        envelope_pos = chain_claim[0] if chain_claim else "null"
        envelope_prev = js_or_null(chain_claim[1]) if chain_claim else "null"
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_COSE_HEADER_MISMATCH",
            detail=(
                f"Signed protected-header chain claim (position={envelope_pos}, "
                f"prev={envelope_prev}) diverges from row columns "
                f"(position={js_text(raw_position)}, prev={js_or_null(previous_hash)})."
            ),
        )

    # Actor attribution: the row's actorId / actorRole / actorOwnerId columns
    # are the projection a report displays as "who did this", and the export's
    # own guide names them as the trustworthy attribution while listing only
    # actorDisplayName / actorOwnerType / humanReadableLabel as unsigned. They
    # are signature-covered at CWT_Claims label 15 -> private label -65539, so
    # a rewritten column re-attributes the action to another actor and must not
    # verify. Compare each column that is not null against the signed claim,
    # and skip only when the envelope carries no claim (an older Server).
    if row.attribution is not None:
        actor_claim = _extract_actor_claim(parts[0])
        if actor_claim is not None:
            if applied_checks is not None:
                applied_checks.add("actor_attribution")
            signed_key_id, signed_role, signed_owner_id = actor_claim
            row_actor_id, row_actor_role, row_actor_owner_id = row.attribution
            mismatches: list[str] = []
            if row_actor_id is not None and not strict_eq(row_actor_id, signed_key_id):
                mismatches.append(f"actorId={js_text(row_actor_id)} vs signed {signed_key_id}")
            if row_actor_owner_id is not None and not strict_eq(row_actor_owner_id, signed_owner_id):
                mismatches.append(f"actorOwnerId={js_text(row_actor_owner_id)} vs signed {signed_owner_id}")
            if row_actor_role is not None and not strict_eq(row_actor_role, signed_role):
                mismatches.append(f"actorRole={js_text(row_actor_role)} vs signed {signed_role}")
            if mismatches:
                return EntryVerificationResult(
                    position=position,
                    valid=False,
                    code="CHAIN_ACTOR_ATTRIBUTION_MISMATCH",
                    detail=(
                        "Row actor columns diverge from the signature-covered "
                        f"actor claim ({'; '.join(mismatches)})."
                    ),
                )

    # Binding-integrity (verificationGuide step 4): re-decode the predicate
    # signed inside coseSign1 and deep-equal it against the predicate rebuilt
    # from the row columns. A row payload that is not an object rebuilds to
    # nothing and fails. Binding-integrity and the OIDC-actor cross-check both
    # read the signed predicate, so it is decoded once here.
    run_binding = row.binding is not None
    run_oidc = row.oidc is not None
    predicate = _decode_predicate(parts[1]) if (run_binding or run_oidc) else None

    if row.binding is not None:
        if applied_checks is not None:
            applied_checks.add("payload_binding")
        binding_record_id, binding_entry_type, row_payload = row.binding
        rebuilt = _build_predicate_for_row(binding_record_id, binding_entry_type, row_payload)
        decoded = _strip_envelope_extensions(predicate) if predicate is not None else None
        if (
            predicate is None
            or decoded is None
            or rebuilt is None
            or not deep_equal(rebuilt, decoded)
            or not envelope_extensions_match(
                cast("Mapping[str, Any]", row_payload), predicate, row.extensions_projected
            )
        ):
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_PAYLOAD_BINDING_MISMATCH",
                detail=(
                    "Denormalised row payload does not match the canonical "
                    "projection of the signed predicate."
                ),
            )

    # OIDC-actor cross-check (verificationGuide step 5): the denormalised actor
    # OIDC columns against the identity signed in predicate.on_behalf_of.oidc.
    # Mirrors verify-core chain.ts checkOidcActor.
    if row.oidc is not None:
        if applied_checks is not None:
            applied_checks.add("oidc_actor")
        oidc_failure = _check_oidc_actor(row.oidc, predicate, position)
        if oidc_failure is not None:
            return oidc_failure

    created_at = row.created_at

    # Signature (last, so a null-key row still ran every structural check above).
    # Only a true None is the Server's unsigned-mode marker. Any other value,
    # including the empty string no Server emits, must resolve in the registry
    # and fails CHAIN_SIGNATURE_MISSING_KEY below: a truthiness shortcut here
    # would let a tampered signingKeyId:"" row skip its signature check.
    if signing_key_id is None:
        # The Server applies the same rule. An unsigned entry is reduced
        # coverage only where the install had not yet begun to sign: before any
        # signed entry in this chain, and before the earliest key activation.
        # Anywhere else no process of the install could have written it; it is
        # what a writer holding no key leaves on the tip, or a signed row whose
        # key id was nulled. Checked ahead of the caller's key policy because
        # it is evidence about the chain itself, whatever policy the run
        # applies.
        if signed_before:
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_ENTRY_UNSIGNED",
                detail="Entry has no signingKeyId but follows a signed entry in the same chain.",
            )
        # The Server times every entry. Without a time the walk can read, an
        # unsigned entry cannot be placed before signing began, so it is not
        # early history: it fails closed.
        if keys.signing_since is not None and rfc3339_ms(created_at) is None:
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_MALFORMED_ENTRY",
                detail=(
                    "Entry has no signingKeyId and no parseable createdAt, so it cannot be "
                    f"placed before the earliest signing key activation {keys.signing_since}."
                ),
            )
        if written_while_signing(created_at, keys.signing_since):
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_ENTRY_UNSIGNED",
                detail=(
                    f"Entry has no signingKeyId but was written {js_text(created_at)}, at or after "
                    f"the earliest signing key activation {keys.signing_since}."
                ),
            )
        # Fail closed under a key policy: a high-assurance run that requires a
        # specific key (or supplied keys) must NOT accept an unsigned/null-key
        # entry as valid; otherwise an attacker forges an entry, nulls its
        # signingKeyId, and slips past the policy the auditor explicitly set.
        if require_key_id or require_supplied_keys:
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_KEY_POLICY_VIOLATION",
                detail=(
                    "Entry has no signingKeyId but this run requires a signed "
                    "entry (require_key_id / require_supplied_keys)."
                ),
            )
        return EntryVerificationResult(position=position, valid=True, signature="skipped")

    if require_key_id and not strict_eq(signing_key_id, require_key_id):
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_KEY_POLICY_VIOLATION",
            detail=(
                f"Entry signingKeyId={js_text(signing_key_id)} does not match required "
                f"key id {require_key_id}."
            ),
        )

    registered = keys.entry(signing_key_id) if isinstance(signing_key_id, str) else None
    if registered is None or not isinstance(signing_key_id, str):
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_SIGNATURE_MISSING_KEY",
            detail=f"No public key available for signingKeyId={js_text(signing_key_id)}.",
        )

    key_source = registered.source
    if require_supplied_keys and key_source != "supplied":
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_KEY_POLICY_VIOLATION",
            detail=(
                f"Key {signing_key_id} is embedded in the artifact; this run "
                f"requires supplied keys."
            ),
        )

    # Signed-kid binding, ahead of every
    # question about the key, as the Server orders it. The row's signingKeyId
    # column selected the key above, but the column is a convenience
    # copy; the kid at protected-header label 4 is signature-covered. A
    # divergence means the column was rewritten after signing.
    signed_kid = _extract_kid(parts[0])
    if signed_kid is not None and signed_kid != signing_key_id:
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_SIGNING_KEY_DRIFT",
            detail=(
                f"Row signingKeyId={signing_key_id} does not match the "
                f"signature-covered kid {signed_kid} in the protected header."
            ),
        )

    # Key anchoring. Runs when a
    # key-statement walk marked the registry. A key nothing signed links to a
    # pinned anchor is one anything with write access to the Server's database
    # can register, so an entry under it is a forgery until shown otherwise,
    # whatever its signature says.
    if registered.trust is not None:
        if applied_checks is not None:
            applied_checks.add("key_anchoring")
        if registered.trust == "unanchored":
            # A key the auditor distrusts, retired by a key the walk trusts: an
            # entry it signed before that retirement is accounted for, never
            # verified. Only one whose signature verifies under the key, and
            # whose key material the registry does not lie about: anything else
            # under its id is bytes the database's writer wrote.
            span = registered.distrust_span
            written_ms = rfc3339_ms(created_at) if isinstance(created_at, str) else None

            # A batched entry carries no signature of its own: the head that
            # covers it is what has to hold.
            def holds() -> bool:
                if not is_batched_protected_header(parts[0]):
                    return _verify_cose_signature(parts, registered, keys, signing_key_id) == "ok"
                judged = _judge_batched_entry(row, position, parts, registered, signing_key_id, batch_context)
                return judged.state in ("ok", "accounted")

            if (
                written_ms is not None
                and _before_trusted_retirement(span, written_ms)
                and not _declared_algorithm_lies(registered)
                and holds()
            ):
                return _accounted_result(
                    position,
                    f"Entry written {created_at} is signed by key {signing_key_id}, which distrustedKeys names and no "
                    f"signed key statement links to a pinned trust anchor, before {cast('DistrustSpan', span).retired_at}, "
                    "when a key the walk trusts retired it: the distrust entry accounts for it. Not verified, and not a "
                    "failure.",
                )
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_SIGNING_KEY_UNANCHORED",
                detail=(
                    f"Key {signing_key_id} is not linked by any signed key statement "
                    f"to a pinned trust anchor."
                ),
            )
    # A key linked to a pin only through a statement this host could not check.
    # The checks that need no computation (the registry's own consistency, the
    # window, the signature's shape) still run first, so a failure they find is
    # named whatever this host can compute; only an entry that passes them reads
    # as could-not-compute.
    undecided = (
        EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_UNSUPPORTED_ALGORITHM",
            detail=(
                f"Key {signing_key_id} is linked to a pinned anchor only through a key "
                f"statement signed under an algorithm this host cannot compute, and "
                f"{_unsupported_algorithm_clause(signing_key_id, registered.spki_base64)}"
            ),
            signature="unsupported",
        )
        if registered.trust == "undecided"
        else None
    )

    # Registry self-consistency: when the input declares an algorithm for this
    # key (vault_signing_keys.algorithm), it must agree with what the SPKI key
    # material commits to. A registry row that lies about its own key is the
    # signature of a mis-registered key or a rewritten registry.
    if _declared_algorithm_lies(registered):
        key_alg = _resolve_key_algorithm(registered.spki_base64)
        if isinstance(key_alg, KeyAlgorithm) and registered.algorithm is not None:
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_ALG_MISMATCH",
                detail=(
                    f"Key registry declares algorithm={registered.algorithm} for key "
                    f"{signing_key_id}, but the key material is {key_alg.name}."
                ),
            )

    # Temporal key-validity, whenever the key carries a window, and only here,
    # AFTER the key has resolved, because it reads the key's window. The Server
    # times every entry, so an entry with no time the walk can read cannot be
    # placed inside the window, and fails closed rather than skipping it.
    # Mirrors verify-core chain.ts temporalKeyFailure.
    accounted_past_cutoff: str | None = None
    activated_at, retired_at = keys.window(signing_key_id)
    registered_key = keys.entry(signing_key_id)
    distrust_cutoff = registered_key.distrust_cutoff if registered_key is not None else None
    if activated_at is not None or retired_at is not None or distrust_cutoff is not None:
        if applied_checks is not None:
            applied_checks.add("key_temporal")
        # A window edge that is not RFC 3339 cannot place anything either, and
        # the check fails closed on it rather than skipping that edge.
        for edge, value in (
            ("activatedAt", activated_at),
            ("retiredAt", retired_at),
            ("distrustCutoff", distrust_cutoff),
        ):
            if isinstance(value, str) and rfc3339_ms(value) is None:
                return EntryVerificationResult(
                    position=position,
                    valid=False,
                    code="CHAIN_MALFORMED_ENTRY",
                    detail=(
                        f"Key {signing_key_id}'s {edge} {json.dumps(value)} is not an RFC 3339 instant, "
                        "so the entry cannot be placed inside its window."
                    ),
                )
        if not isinstance(created_at, str) or rfc3339_ms(created_at) is None:
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_MALFORMED_ENTRY",
                detail=(
                    f"Entry has no parseable createdAt, so it cannot be placed inside key "
                    f"{signing_key_id}'s window."
                ),
            )
        temporal = _temporal_key_failure(
            created_at, signing_key_id, activated_at, retired_at, distrust_cutoff
        )
        if temporal is not None:
            temporal_code, temporal_detail = temporal
            # Past the instant the auditor's distrust entry gives, and before a
            # key the walk trusts retired the key: accounted for, never
            # verified. The signature below still has to verify.
            span = registered.distrust_span
            written = rfc3339_ms(created_at)
            if (
                temporal_code == "CHAIN_KEY_EXPIRED"
                and span is not None
                and written is not None
                and _past_distrust_cutoff(span, written)
            ):
                accounted_past_cutoff = (
                    f"Entry written {created_at} is signed by key {signing_key_id} at or after {span.cutoff}, the "
                    f"instant distrustedKeys gives for it, and before {span.retired_at}, when a key the walk trusts "
                    "retired it: the distrust entry accounts for it. Not verified, and not a failure."
                )
            else:
                return EntryVerificationResult(
                    position=position,
                    valid=False,
                    code=temporal_code,
                    detail=temporal_detail,
                )

    # The batched cadence: the marker in the protected header says the entry is
    # signed through a batch head. An entry without the marker is held to its
    # own signature below, where an empty one fails CHAIN_SIGNATURE_INVALID.
    if undecided is not None and is_batched_protected_header(parts[0]):
        return undecided
    if is_batched_protected_header(parts[0]):
        judged = _judge_batched_entry(row, position, parts, registered, signing_key_id, batch_context)
        if judged.result is not None:
            return judged.result
        if judged.state == "pending":
            return EntryVerificationResult(position=position, valid=True, signature="pending", batched=True)
        if accounted_past_cutoff is not None:
            return _accounted_result(position, accounted_past_cutoff)
        if judged.state == "accounted":
            return _accounted_result(
                position,
                f"Entry written {_js_or(created_at, '')} under key {signing_key_id} is covered by a batch head the "
                f"distrust entry accounts for: {judged.detail} Not verified, and not a failure.",
            )
        return EntryVerificationResult(
            position=position,
            valid=True,
            signature="ok",
            key_source=judged.key_source if judged.key_source is not None else key_source,
            batched=True,
        )

    outcome = _verify_cose_signature(parts, registered, keys, signing_key_id)
    # Under an undecided key only a failure that needed no computation stands
    # on its own (a malformed envelope, the all-zero sentinel, a wrong length,
    # a header alg the key cannot produce); anything else, a signature a rerun
    # assumes included, is the could-not-compute reading.
    if undecided is not None and outcome not in ("unsigned", "alg-mismatch", "invalid"):
        return undecided
    if outcome == "unsigned":
        # An all-zero signature slot on an entry that CLAIMS a signing key. The
        # Server writes a key id only beside a signature it made with that key,
        # and fails this shape `signature_invalid`, so it is a forged or wiped
        # signature, never an unsigned entry. (A genuinely unsigned entry
        # carries a null signingKeyId and is graded above.)
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_SIGNATURE_INVALID",
            detail=f"Entry claims signingKeyId={signing_key_id} but carries an all-zero signature.",
            signature="invalid",
        )
    if outcome == "ok":
        if accounted_past_cutoff is not None:
            return _accounted_result(position, accounted_past_cutoff)
        return EntryVerificationResult(
            position=position, valid=True, signature="ok", key_source=key_source
        )
    if outcome == "alg-mismatch":
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_ALG_MISMATCH",
            detail=(
                f"Protected-header alg (label 1) is absent or is not an algorithm "
                f"key {signing_key_id} can produce. Tamper class: a rewritten alg "
                f"must read as forgery, never as an upgrade notice."
            ),
            signature="invalid",
        )
    if outcome == "unsupported-key-algorithm":
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_UNSUPPORTED_ALGORITHM",
            detail=_describe_unsupported_algorithm(
                str(signing_key_id), registered.spki_base64
            ),
            signature="unsupported",
        )
    return EntryVerificationResult(
        position=position,
        valid=False,
        code="CHAIN_SIGNATURE_INVALID",
        detail=f"COSE_Sign1 signature did not verify against key {signing_key_id}.",
        signature="invalid",
    )


@dataclass(frozen=True)
class _BatchContext:
    """What :func:`verify_entry` reads to judge a batched entry."""

    heads: BatchHeadRegistry
    pending_since: str | None
    #: The chain key a batch leaf names for this entry's chain: the record id
    #: on a record chain.
    chain_key: object


@dataclass(frozen=True)
class _BatchedEntryJudgement:
    state: Literal["ok", "accounted", "pending", "failed"]
    #: Set when ``state`` is ``failed``.
    result: EntryVerificationResult | None = None
    #: The head's detail, when ``state`` is ``accounted``.
    detail: str = ""
    key_source: KeySource | None = None


def _js_or(value: object, fallback: str) -> str:
    """``${value ?? fallback}``."""
    return fallback if value is None or value is _UNDEFINED else js_text(value)


def _judge_batched_entry(
    row: _ChainRow,
    position: int,
    parts: tuple[bytes, bytes, bytes],
    key: RegisteredKey,
    key_id: str,
    context: _BatchContext,
) -> _BatchedEntryJudgement:
    """Judge an entry that carries the batch marker: its envelope (the
    writer's ``alg``, an empty signature), then its inclusion proof and the
    head it names. The caller has already resolved, anchored and placed the
    entry's own key. Mirrors verify-core ``judgeBatchedEntry``."""

    def failed(code: FailureCode, detail: str, signature: SignatureOutcome = "not-checked") -> _BatchedEntryJudgement:
        return _BatchedEntryJudgement(
            "failed",
            EntryVerificationResult(position=position, valid=False, code=code, detail=detail, signature=signature),
        )

    # Nothing is computed under the entry's own key here (its head is), so a
    # key this host refused to load is read as the algorithm its bytes declare.
    key_alg = _resolve_key_algorithm(key.spki_base64)
    if key_alg == "unparseable":
        key_alg = _runtime_refused_key(key.spki_base64) or key_alg
    if not isinstance(key_alg, KeyAlgorithm):
        if key_alg == "unrecognized":
            return failed(
                "CHAIN_UNSUPPORTED_ALGORITHM", _describe_unsupported_algorithm(key_id, key.spki_base64), "unsupported"
            )
        return failed(
            "CHAIN_SIGNATURE_INVALID", f"Key {key_id} is not a public key, so nothing can be read under it.", "invalid"
        )
    protected_bstr, _payload_bstr, signature = parts
    header_alg = _extract_header_alg(protected_bstr)
    if header_alg is None or header_alg not in key_alg.cose_algs:
        return failed(
            "CHAIN_ALG_MISMATCH",
            f"Protected-header alg (label 1) is absent or is not an algorithm key {key_id} can produce. Tamper "
            "class: a rewritten alg must read as forgery, never as an upgrade notice.",
            "invalid",
        )
    if len(signature) != 0:
        return failed(
            "CHAIN_SIGNATURE_INVALID",
            f"Entry carries the batch marker and a signature of {len(signature)} bytes; a batched entry's "
            "signature is empty.",
            "invalid",
        )
    proof = row.batch
    if proof is None or proof is _UNDEFINED:
        written = rfc3339_ms(row.created_at)
        since = instant_ms(context.pending_since) if context.pending_since is not None else None
        if since is not None and written is not None and written >= since:
            return _BatchedEntryJudgement("pending")
        return failed(
            "BATCH_UNATTESTED",
            "Entry carries the batch marker and no inclusion proof, and nothing dates when this artifact was cut, "
            "so it cannot be read as still waiting for its batch head."
            if context.pending_since is None
            else f"Entry carries the batch marker and no inclusion proof, and was written "
            f"{_js_or(row.created_at, '(no createdAt)')}, before {context.pending_since}: longer before the artifact was cut than an entry waits for its "
            "batch head.",
        )
    batch_id: object = cast("Mapping[str, object]", proof).get("batchId") if isinstance(proof, Mapping) else None
    if not isinstance(proof, Mapping) or not isinstance(batch_id, str):
        return failed("BATCH_LEAF_MISMATCH", "The entry's batch proof is not { batchId, leafIndex, treeSize, auditPath }.")
    head = context.heads.get(batch_id.lower())
    if head is None:
        return failed("BATCH_HEAD_INVALID", f"Entry names batch head {batch_id}, which the artifact does not carry.")
    if head.state == "unsupported":
        return failed("CHAIN_UNSUPPORTED_ALGORITHM", head.detail, "unsupported")
    if head.state == "invalid":
        return failed("BATCH_HEAD_INVALID", head.detail)
    wrong = check_batch_proof(
        context.chain_key, position, cast("str", row.payload_hash), cast("Mapping[str, Any]", proof), head
    )
    if wrong is not None:
        return failed("BATCH_LEAF_MISMATCH", wrong)
    if head.state == "accounted":
        return _BatchedEntryJudgement("accounted", detail=head.detail)
    return _BatchedEntryJudgement("ok", key_source=head.key_source)


# --- Binding-integrity primitives (mirror the primitives in @agledger/verify-core) ---

# Keys the Server lifts out of the row payload into dedicated predicate fields
# (state_transition / traces) or treats as envelope siblings: excluded from the
# passthrough so the rebuilt predicate matches what was signed.
_RECORD_STATE_RESERVED_KEYS = frozenset(
    {"from", "to", "state_transition", "traces", "on_behalf_of", "traceparent"}
)
_SCHEMA_EVENT_OUTCOMES = {
    "SCHEMA_REGISTERED": "REGISTERED",
    "SCHEMA_IMPORTED": "IMPORTED",
    "SCHEMA_DIGEST_MISMATCH": "DIGEST_MISMATCH",
}


def _decode_predicate(payload_bstr: bytes) -> dict[str, Any] | None:
    """Decode the in-toto v1 Statement CBOR and return its ``predicate`` body."""
    try:
        stmt = cbor_whole(payload_bstr)
    except Exception:
        return None
    if not isinstance(stmt, dict):
        return None
    predicate = cast("dict[str, Any]", stmt).get("predicate")
    if not isinstance(predicate, dict):
        return None
    return cast("dict[str, Any]", predicate)


_ABSENT = object()


def deep_equal(a: object, b: object) -> bool:
    """Structural equality with JSON types kept apart, as verify-core's
    ``deepEqual`` compares. Python's ``==`` would let ``True`` equal ``1`` and
    a list equal nothing a CBOR decoder hands back as a tuple, so a row that
    rewrote a boolean as a number would still bind."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return same_number(a, b)  # one JSON number type
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        am, bm = cast("Mapping[Any, Any]", a), cast("Mapping[Any, Any]", b)
        return am.keys() == bm.keys() and all(deep_equal(am[k], bm[k]) for k in am)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        al, bl = cast("Sequence[Any]", a), cast("Sequence[Any]", b)
        return len(al) == len(bl) and all(deep_equal(x, y) for x, y in zip(al, bl, strict=True))
    if a is None or b is None:
        return a is b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
        return bytes(a) == bytes(b)
    return False


_TRACEPARENT = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


def envelope_extensions_match(
    row_payload: Mapping[str, Any], signed_predicate: Mapping[str, Any], projected: bool = False
) -> bool:
    """Whether the envelope extensions a row's payload carries are the ones the
    entry signed. Mirrors verify-core ``envelopeExtensionsMatch``.

    When a writer puts ``on_behalf_of`` (an object) or ``traceparent`` (a W3C
    v00 string; any other value is dropped) at the top level of the row
    payload, the Server lifts it into ``predicate.on_behalf_of`` /
    ``predicate.traceparent``, so a row copy must equal the signed value. The
    row copy is what a reader of an export or dump sees, and
    :func:`_strip_envelope_extensions` takes both sides out of the predicate
    comparison, so without this check a rewritten or added row copy would
    still verify.

    Anything else under those keys is ignored, as the Server ignores it: it
    lifts only an object ``on_behalf_of`` and a v00 ``traceparent``, so a
    genuine older row holding another shape signed nothing for it.

    ``projected`` says whether the payload is one the Server fills from the
    signed predicate. An export entry's is: the Server writes every
    ``on_behalf_of`` and v00 ``traceparent`` the entry signed into it,
    including an ``on_behalf_of`` built from the request's authentication, so
    a signed one the payload lacks was deleted after export. A vault row's
    payload never holds them, so on a dump a row without them is not a
    mismatch, and the identity is held to the row's actor columns by the
    OIDC-actor check instead."""
    obo: object = row_payload.get("on_behalf_of")
    row_obo = cast("Mapping[str, Any]", obo) if isinstance(obo, Mapping) else None
    if row_obo is not None and not deep_equal(row_obo, signed_predicate.get("on_behalf_of", _ABSENT)):
        return False
    if projected and isinstance(signed_predicate.get("on_behalf_of"), Mapping) and row_obo is None:
        return False
    tp: object = row_payload.get("traceparent")
    row_tp = tp if isinstance(tp, str) and _TRACEPARENT.match(tp) else None
    if row_tp is not None and row_tp != signed_predicate.get("traceparent"):
        return False
    signed_tp: object = signed_predicate.get("traceparent")
    signed_valid = isinstance(signed_tp, str) and _TRACEPARENT.match(signed_tp) is not None
    return not (projected and signed_valid and row_tp is None)


def _strip_envelope_extensions(predicate: dict[str, Any]) -> dict[str, Any]:
    """Drop the envelope-sibling claims that live at the predicate root but are
    not part of the row-derived projection."""
    return {k: v for k, v in predicate.items() if k not in ("on_behalf_of", "traceparent")}


# --- agent signature (mirror verify-core chain.ts checkAgentSignature) ---

#: Domain-separation prefix the Server applies before verifying an agent's
#: ``X-Agent-Signature`` at intake: the agent signs the UTF-8 bytes of this
#: prefix followed by the lowercase hex sha256 of the raw request body (the hex
#: string, not the digest bytes).
AGENT_SIGNATURE_CONTEXT = "agledger.agent.sig.v1\n"

_BASE64URL_32_BYTES = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CONTENT_HASH = re.compile(r"^sha256:([0-9a-f]{64})$")
_STANDARD_BASE64_64_BYTES = re.compile(r"^[A-Za-z0-9+/]{86}(==)?$")


def ed25519_jwk_thumbprint(jwk: object) -> str | None:
    """RFC 7638 thumbprint of an Ed25519 JWK in the Server's ``sha256:<hex>``
    form, or ``None`` when the value is not an Ed25519 public-key JWK. The
    members are hashed in the RFC's lexicographic order (``crv``, ``kty``,
    ``x``), which is what the Server's thumbprint function produces for an OKP
    key."""
    if not isinstance(jwk, Mapping):
        return None
    fields = cast("Mapping[str, Any]", jwk)
    kty, crv, x = fields.get("kty"), fields.get("crv"), fields.get("x")
    if kty != "OKP" or crv != "Ed25519" or not isinstance(x, str) or not _BASE64URL_32_BYTES.match(x):
        return None
    try:
        raw = base64.urlsafe_b64decode(x + "=")
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 32:
        return None
    canonical = json.dumps({"crv": crv, "kty": kty, "x": x}, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def ed25519_jwk_to_spki(jwk: object) -> str | None:
    """SPKI DER (base64) for an Ed25519 JWK, or ``None`` when it is not one."""
    if ed25519_jwk_thumbprint(jwk) is None:
        return None
    x = cast("Mapping[str, str]", jwk)["x"]
    return base64.b64encode(_ED25519_SPKI_PREFIX + base64.urlsafe_b64decode(x + "=")).decode()


#: SPKI DER prefix of an uncompressed P-384 point: SEQUENCE { SEQUENCE {
#: id-ecPublicKey, secp384r1 }, BIT STRING { 04 || x || y } }.
_P384_SPKI_PREFIX = bytes.fromhex("3076301006072a8648ce3d020106052b8104002203620004")
_P384_COORDINATE_BYTES = 48
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
#: The raw-key SPKI prefix and total SPKI length of each ML-DSA set an agent
#: cert key can be.
_AGENT_ML_DSA_SPKI: dict[str, tuple[bytes, int]] = {
    "ML-DSA-65": (bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1974),
    "ML-DSA-87": (bytes.fromhex("30820a32300b060960864801650304031303820a2100"), 2614),
}


def _base64url_member(value: object, length: int) -> bytes | None:
    """The bytes of a base64url member in its one spelling at ``length`` bytes, else ``None``."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == length and base64.urlsafe_b64encode(raw).decode().rstrip("=") == value else None


def _read_agent_jwk(jwk: object) -> tuple[dict[str, str], bytes] | None:
    """An agent JWK read into the members its thumbprint hashes, in hashing
    order, and its SPKI DER; ``None`` when it is not an agent cert key."""
    if not isinstance(jwk, Mapping):
        return None
    m = cast("Mapping[str, Any]", jwk)
    kty, crv, alg, x, y, pub = (m.get(k) for k in ("kty", "crv", "alg", "x", "y", "pub"))
    if kty == "OKP":
        spki = ed25519_jwk_to_spki(m)
        return None if spki is None else ({"crv": "Ed25519", "kty": kty, "x": cast("str", x)}, base64.b64decode(spki))
    if kty == "AKP":
        if alg not in _AGENT_ML_DSA_SPKI:
            return None
        prefix, length = _AGENT_ML_DSA_SPKI[cast("str", alg)]
        raw = _base64url_member(pub, length - len(prefix))
        return None if raw is None else ({"alg": cast("str", alg), "kty": kty, "pub": cast("str", pub)}, prefix + raw)
    if kty == "EC":
        if crv != "P-384":
            return None
        x_bytes = _base64url_member(x, _P384_COORDINATE_BYTES)
        y_bytes = _base64url_member(y, _P384_COORDINATE_BYTES)
        if x_bytes is None or y_bytes is None:
            return None
        members = {"crv": crv, "kty": kty, "x": cast("str", x), "y": cast("str", y)}
        return members, _P384_SPKI_PREFIX + x_bytes + y_bytes
    return None


def agent_jwk_thumbprint(jwk: object) -> str | None:
    """JWK thumbprint of an agent cert key in the Server's ``sha256:<hex>``
    form, or ``None`` when the value is not one. A cert key is an AKP JWK
    (RFC 9964) for ML-DSA-87 or ML-DSA-65, a P-384 EC JWK, or the Ed25519 OKP
    JWK of a cert a Server before 4.0.0 issued. The members hashed are the
    required ones in lexicographic order: ``alg``, ``kty``, ``pub`` for an AKP
    key, ``crv``, ``kty``, ``x``, ``y`` for P-384 and ``crv``, ``kty``, ``x``
    for Ed25519 (RFC 7638). Other members (``use``, ``kid``) are not hashed."""
    read = _read_agent_jwk(jwk)
    if read is None:
        return None
    canonical = json.dumps(read[0], separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def agent_jwk_to_spki(jwk: object) -> str | None:
    """SPKI DER (base64) for an agent cert key, or ``None`` when the value is not one."""
    read = _read_agent_jwk(jwk)
    return None if read is None else base64.b64encode(read[1]).decode()


#: The ``agent_signature.alg`` label the Server seals for a cert key of each algorithm.
_AGENT_SIGNATURE_ALG: dict[str, str] = {
    "ML-DSA-87": "ML-DSA-87",
    "ML-DSA-65": "ML-DSA-65",
    "ES384": "ES384",
    "Ed25519": "EdDSA",
}

_AGENT_JWK_SHAPES = (
    'Expected { kty: "AKP", alg: "ML-DSA-87" | "ML-DSA-65", pub }, { kty: "EC", crv: "P-384", x, y }, or for '
    'a cert issued before Server 4.0.0 { kty: "OKP", crv: "Ed25519", x }, each member base64url.'
)


def agent_key_algorithm(spki_base64: str) -> KeyAlgorithm | None:
    """The algorithm an agent cert key signs with, or ``None`` when the key is
    not an agent key. Read from the key's structure first, so an ML-DSA or
    Ed25519 key reads as itself on a host that cannot load it."""
    try:
        raw = base64.b64decode(spki_base64)
    except (binascii.Error, ValueError):
        raw = b""
    declared = _ALGORITHMS_BY_NAME.get(declared_key_algorithm(raw) or "")
    alg = declared if declared is not None else _resolve_key_algorithm(spki_base64)
    return alg if isinstance(alg, KeyAlgorithm) and alg.name in _AGENT_SIGNATURE_ALG else None


def verify_spki_signature(spki_base64: str, message: bytes, signature: bytes) -> bool:
    """Whether ``signature`` verifies over ``message`` under a base64 SPKI DER
    key, by the algorithm the key material commits to. Mirrors verify-core
    ``verifySignatureBytes``."""
    alg = _resolve_key_algorithm(spki_base64)
    if not isinstance(alg, KeyAlgorithm) or not alg.verifiable:
        return False
    try:
        key: Any = _load_der_public_key(base64.b64decode(spki_base64))
        return _verify_signature_bytes(key, alg, message, signature) == "ok"
    except Exception:
        return False


def build_agent_key_registry(jwks: object) -> dict[str, str]:
    """Index agent cert keys (base64 SPKI DER) by the thumbprint an entry seals
    as ``predicate.on_behalf_of.cert.thumbprint``. Each key is a JWK, bare or
    as an agent records it (``{"certId": ..., "publicKeyJwk": {...}}``, of
    which only ``publicKeyJwk`` is read). A key supplied for the wrong cert
    matches nothing and is never checked against an entry. Raises
    ``TypeError`` on anything that is not an agent cert key JWK (see
    :func:`agent_jwk_thumbprint`)."""
    if isinstance(jwks, (str, bytes)) or not isinstance(jwks, Sequence):
        raise TypeError(f"agent_keys must be a list of agent cert key JWKs. {_AGENT_JWK_SHAPES}")
    registry: dict[str, str] = {}
    for i, given in enumerate(cast("Sequence[object]", jwks)):
        # An entry of the keys file an agent keeps: the JWK under ``publicKeyJwk``.
        jwk: object = given
        if isinstance(given, Mapping):
            entry = cast("Mapping[str, object]", given)
            if "publicKeyJwk" in entry:
                jwk = entry["publicKeyJwk"]
        thumbprint = agent_jwk_thumbprint(jwk)
        spki = agent_jwk_to_spki(jwk)
        if thumbprint is None or spki is None:
            raise TypeError(
                f"agent_keys[{i}] is not an agent cert key JWK. {_AGENT_JWK_SHAPES} It is the publicKeyJwk sent "
                "at cert exchange (also the cnf.jwk claim inside the certJws), bare or as { publicKeyJwk: {...} }."
            )
        registry[thumbprint] = spki
    return registry


AgentSignatureOutcome = Literal["ok", "invalid", "malformed", "unsupported"]


def verify_agent_signature(
    spki_base64: str, alg: object, content_hash: object, signature: object
) -> AgentSignatureOutcome:
    """Verify a sealed agent signature against the cert's key (base64 SPKI
    DER). The algorithm is the key's own: ML-DSA-87 or ML-DSA-65 (pure, empty
    context), ES384 (the 96-byte ``r||s``, either S half), or Ed25519 on an
    entry sealed before Server 4.0.0.

    ``invalid``: well formed, and does not verify under this key, or the
    sealed ``alg`` names another algorithm than the key's. ``malformed`` is a
    shape the Server never writes (an ``alg`` it does not seal, a content hash
    not ``sha256:<hex64>``, a signature that is not standard base64 at the
    algorithm's length), which nothing can verify. ``unsupported`` means this
    host cannot compute the key's algorithm: NOT verified and NOT tamper
    evidence. What an ``ok`` proves: the holder of the cert's private key
    signed that content hash. The export carries the hash, not the request
    body."""
    if not isinstance(alg, str) or alg not in _AGENT_SIGNATURE_ALG.values():
        return "malformed"
    if not isinstance(content_hash, str):
        return "malformed"
    match = _CONTENT_HASH.match(content_hash)
    if match is None:
        return "malformed"
    key_alg = agent_key_algorithm(spki_base64)
    if key_alg is None:
        return "malformed"
    # The label is checked against the key, never used to choose the algorithm.
    if _AGENT_SIGNATURE_ALG[key_alg.name] != alg:
        return "invalid"
    if not isinstance(signature, str):
        return "malformed"
    if key_alg.name == "Ed25519":
        # Ed25519 signatures were sealed with or without padding; the rest are padded.
        if not _STANDARD_BASE64_64_BYTES.match(signature):
            return "malformed"
        signature_bytes = base64.b64decode(signature + "=" * (-len(signature) % 4))
    else:
        try:
            signature_bytes = base64.b64decode(signature, validate=True)
        except (binascii.Error, ValueError):
            return "malformed"
        if base64.b64encode(signature_bytes).decode() != signature:
            return "malformed"
    if len(signature_bytes) != key_alg.signature_length:
        return "malformed"
    if not any(signature_bytes):
        return "invalid"
    if not _runtime_can_compute(key_alg):
        return "ok" if host_refused(key_alg.name) else "unsupported"
    message = f"{AGENT_SIGNATURE_CONTEXT}{match.group(1)}".encode()
    return "ok" if verify_spki_signature(spki_base64, message, signature_bytes) else "invalid"


def _agent_signature_label_differs(spki_base64: str, alg: object) -> bool:
    """Whether a sealed ``alg`` names another algorithm than the cert key's own."""
    key_alg = agent_key_algorithm(spki_base64)
    return key_alg is not None and alg != _AGENT_SIGNATURE_ALG[key_alg.name]


def check_sealed_federation_wire(
    entry: Mapping[str, Any],
    result: EntryVerificationResult,
    federation_keys: FederationKeyRegistry | None,
    counts: FederationWireCounts,
    applied: set[str] | None,
    allow_after_retirement: bool = False,
) -> EntryVerificationResult:
    """The sealed federation message on an entry that already passed every
    other check (so its row payload is what the receiver signed): its body
    hash, its agreement with the entry, and, under a supplied key for the
    sending hub, its signature. Mirrors verify-core's
    ``checkSealedFederationWire``."""
    row = chain_row(entry)
    if row.binding is None:
        return result
    record_id, entry_type, payload = row.binding
    if not isinstance(payload, Mapping):
        return result
    wire = extract_federation_wire(cast("Mapping[str, Any]", payload))
    if wire is None:
        return result
    if applied is not None:
        applied.add("federation_wire")
    if wire == "malformed":
        return EntryVerificationResult(
            position=result.position,
            valid=False,
            code="CHAIN_FEDERATION_WIRE_INVALID",
            detail=(
                "payload.wire is present but is not a sealed federation message (an object with "
                "scheme, senderHubId, senderPublicKey, recipientHubId, method, path, bodyHash, "
                "timestamp, nonce, signature and an object body)."
            ),
            signature=result.signature,
            key_source=result.key_source,
            batched=result.batched,
        )
    counts.present += 1
    outcome = check_federation_wire(
        entry_type,
        record_id if isinstance(record_id, str) else None,
        cast("Mapping[str, Any]", payload),
        wire,
        federation_keys,
        allow_after_retirement=allow_after_retirement,
    )
    if outcome.outcome == "ok":
        if outcome.signature_checked:
            counts.verified += 1
        if outcome.after_retirement:
            counts.after_retirement += 1
        return result
    if outcome.outcome == "unchecked":
        return result
    counts.failed += 1
    return EntryVerificationResult(
        position=result.position,
        valid=False,
        code="CHAIN_UNSUPPORTED_ALGORITHM" if outcome.outcome == "unsupported" else "CHAIN_FEDERATION_WIRE_INVALID",
        detail=outcome.detail,
        signature=result.signature,
        key_source=result.key_source,
        batched=result.batched,
    )


#: The payload field each entry type signs an inlined evidence body's hash under.
_EVIDENCE_HASH_FIELD = {"COMPLETION_SUBMITTED": "evidenceHash", "DISPUTE_EVIDENCE": "payloadHash"}
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _json_kind(value: object) -> str:
    """How verify-core's message names a value that is not an object."""
    if isinstance(value, list):
        return "an array"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return type(value).__name__


def check_inlined_evidence(
    entry: Mapping[str, Any],
    result: EntryVerificationResult,
    counts: EvidenceBindingCounts,
    applied: set[str] | None,
) -> EntryVerificationResult:
    """Re-bind an inlined evidence body to the hash its entry signs, on an
    export entry that already passed every other check (so its payload is
    what the Server signed): SHA-256 hex over the RFC 8785 form of the body
    against ``payload.evidenceHash`` (completion) or ``payload.payloadHash``
    (dispute evidence). An encrypted-mode completion signs a hash its
    submitter computed over the cleartext, and the export inlines the
    ciphertext, so it is counted and left unbound. A null ``evidence`` is no
    body. Mirrors verify-core's ``checkInlinedEvidence``."""
    if DUMP_ROW in entry or entry.get("evidence") is None:
        return result
    body: object = entry["evidence"]
    if applied is not None:
        applied.add("evidence_binding")
    counts.present += 1

    def failed(detail: str) -> EntryVerificationResult:
        counts.failed += 1
        return EntryVerificationResult(
            position=result.position,
            valid=False,
            code="CHAIN_EVIDENCE_BINDING_MISMATCH",
            detail=detail,
            signature=result.signature,
            key_source=result.key_source,
            batched=result.batched,
        )

    row = chain_row(entry)
    if row.binding is None or not isinstance(row.binding[2], Mapping):
        return failed(
            "The entry inlines an evidence body but carries no payload, so no signed hash binds the body to the chain."
        )
    _record_id, entry_type, raw_payload = row.binding
    payload = cast("Mapping[str, Any]", raw_payload)
    hash_field = _EVIDENCE_HASH_FIELD.get(str(entry_type))
    if hash_field is None:
        return failed(
            f"A {entry_type} entry inlines an evidence body. The Server inlines evidence only on "
            "COMPLETION_SUBMITTED and DISPUTE_EVIDENCE entries, and nothing this entry signs binds a body."
        )
    if not isinstance(body, Mapping):
        return failed(
            f"The inlined evidence is {_json_kind(body)}, not the JSON object the entry's payload.{hash_field} "
            "was computed over."
        )
    signed = payload.get(hash_field)
    if not isinstance(signed, str) or not _HEX64.match(signed):
        return failed(f"The entry inlines an evidence body but signs no payload.{hash_field} to bind it to.")
    if entry_type == "COMPLETION_SUBMITTED" and payload.get("verifiedBy") == "client":
        counts.client_hashed += 1
        return result
    digest = hashlib.sha256(canonicalize_json(cast("Mapping[str, Any]", body)).encode("utf-8")).hexdigest()
    if digest != signed.lower():
        return failed(
            f"The inlined evidence body hashes to {digest} under RFC 8785 and SHA-256, and the entry signs "
            f"payload.{hash_field} {signed.lower()}: the body was edited after export, or is not the one submitted."
        )
    counts.verified += 1
    return result


def check_agent_signature(
    entry: Mapping[str, Any],
    result: EntryVerificationResult,
    agent_keys: Mapping[str, str] | None,
    counts: AgentSignatureCounts,
    applied: list[CheckApplicability],
) -> EntryVerificationResult:
    """Offline re-check of a sealed agent signature, on an entry that already
    passed every other check (so its payload is the Server's signed bytes).

    Runs only on a Server-validated identity (``on_behalf_of.validated`` is
    true). On a caller-asserted one, entries written before the Server sealed
    these fields itself carry them as caller passthrough, and the marker that
    tells the two apart is a column neither the export nor the dump publishes,
    so a failure there could not be told from a claim nobody ever checked."""
    cose = as_mapping(entry.get("integrity")).get("coseSign1")
    if not isinstance(cose, str):
        return result
    parts = _decode_cose_sign1(base64.b64decode(cose))
    if parts is None:
        return result
    predicate = _decode_predicate(parts[1])
    obo = as_mapping(predicate.get("on_behalf_of") if predicate else None)
    sealed = obo.get("agent_signature")
    if sealed is None:
        return result
    counts.present += 1
    cert = as_mapping(obo.get("cert"))
    thumbprint = cert.get("thumbprint")
    if obo.get("validated") is not True or agent_keys is None or not isinstance(thumbprint, str):
        return result
    public_key = agent_keys.get(thumbprint)
    if public_key is None:
        return result

    applied[0] = "applied"
    claim = as_mapping(sealed)
    outcome = verify_agent_signature(
        public_key, claim.get("alg"), claim.get("content_hash"), claim.get("signature")
    )
    if outcome == "ok":
        counts.verified += 1
        return result
    cert_id = cert.get("id")
    label = cert_id if isinstance(cert_id, str) else thumbprint
    key_alg = agent_key_algorithm(public_key)
    if outcome == "unsupported":
        name = key_alg.name if key_alg is not None else "the cert key's algorithm"
        reason = _refusal_reason(name)
        fips = f" ({reason})" if reason is not None else ""
        return EntryVerificationResult(
            position=result.position,
            valid=False,
            code="CHAIN_UNSUPPORTED_ALGORITHM",
            detail=(
                f"Agent signature for cert {label} could not be checked: this host cannot compute {name}{fips}. "
                "Not verified, and not tamper evidence."
            ),
            # Failed on the agent signature, the entry no longer counts toward
            # key provenance, as verify-core tallies it.
            signature=result.signature,
            key_source=result.key_source,
            batched=result.batched,
        )
    sealed_alg = claim.get("alg")
    differs = (
        f": it is sealed as {js_text(sealed_alg)}, and that key is "
        f"{key_alg.name if key_alg is not None else 'another algorithm'}"
        if _agent_signature_label_differs(public_key, sealed_alg)
        else ""
    )
    detail = (
        f"Sealed agent_signature for cert {label} has a shape nothing can verify (alg must be ML-DSA-87, "
        "ML-DSA-65, ES384 or EdDSA, content_hash sha256:<hex64>, signature standard base64 at the "
        "algorithm's length)."
        if outcome == "malformed"
        else f"Sealed agent_signature for cert {label} does not verify under the supplied "
        f"key with thumbprint {thumbprint}{differs}."
    )
    return EntryVerificationResult(
        position=result.position,
        valid=False,
        code="CHAIN_AGENT_SIGNATURE_INVALID",
        detail=detail,
        signature=result.signature,
        key_source=result.key_source,
        batched=result.batched,
    )


# --- OIDC-actor primitive (mirror verify-core chain.ts checkOidcActor) ---


def _check_oidc_actor(
    actor_oidc: tuple[object, object, object],
    predicate: Mapping[str, Any] | None,
    position: int,
) -> EntryVerificationResult | None:
    """Cross-check the denormalised actor OIDC columns ``(iss, sub,
    synthesized)`` against the identity signed in ``predicate.on_behalf_of.oidc``
    (the predicate is the already-decoded, UNSTRIPPED in-toto Statement
    predicate). Returns a failure result or ``None`` (pass). Mirrors
    verify-core chain.ts checkOidcActor: ``synthesized`` is true, false, null
    or :data:`_UNDEFINED`, and a column holding anything but null counts as
    populated, whatever its type."""
    row_iss, row_sub, synthesized = actor_oidc

    # synthesized=true (or undefined with populated columns): the row columns
    # MUST equal the identity signed in predicate.on_behalf_of.oidc.
    if synthesized is True or (
        synthesized is _UNDEFINED and (row_iss is not None or row_sub is not None)
    ):
        obo = predicate.get("on_behalf_of") if isinstance(predicate, Mapping) else None
        if synthesized is True and not _is_actor_on_behalf_of(obo):
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_OIDC_ACTOR_MISMATCH",
                detail=(
                    "actor_oidc_synthesized=true but the signed predicate.on_behalf_of is a caller's assertion or a "
                    "delegation, not the actor's own identity."
                    if isinstance(obo, Mapping)
                    else "actor_oidc_synthesized=true but the entry signs no predicate.on_behalf_of."
                ),
            )
        signed_oidc = cast("Mapping[str, Any]", obo).get("oidc") if isinstance(obo, Mapping) else None
        signed_iss_raw = (
            cast("Mapping[str, Any]", signed_oidc).get("iss")
            if isinstance(signed_oidc, Mapping)
            else None
        )
        signed_iss = signed_iss_raw if isinstance(signed_iss_raw, str) else None
        signed_sub_raw = (
            cast("Mapping[str, Any]", signed_oidc).get("sub")
            if isinstance(signed_oidc, Mapping)
            else None
        )
        signed_sub = signed_sub_raw if isinstance(signed_sub_raw, str) else None
        if not strict_eq(row_iss, signed_iss) or not strict_eq(row_sub, signed_sub):
            return EntryVerificationResult(
                position=position,
                valid=False,
                code="CHAIN_OIDC_ACTOR_MISMATCH",
                detail=(
                    f"Row actor OIDC iss/sub ({js_or_null(row_iss)}/{js_or_null(row_sub)}) "
                    f"diverges from signed predicate.on_behalf_of.oidc "
                    f"({js_or_null(signed_iss)}/{js_or_null(signed_sub)})."
                ),
            )
        return None

    # synthesized=false: Server writers leave the columns null. Any populated
    # state is a DB-level CHECK-constraint bypass.
    if synthesized is False and (row_iss is not None or row_sub is not None):
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_OIDC_ACTOR_MISMATCH",
            detail=(
                f"actor_oidc_synthesized=false but iss/sub populated "
                f"({js_or_null(row_iss)}/{js_or_null(row_sub)})."
            ),
        )
    # The flag is held to the signed bytes too, so clearing it together with
    # the pair does not pass.
    if synthesized is False and _is_actor_on_behalf_of(
        predicate.get("on_behalf_of") if isinstance(predicate, Mapping) else None
    ):
        return EntryVerificationResult(
            position=position,
            valid=False,
            code="CHAIN_OIDC_ACTOR_MISMATCH",
            detail=(
                "actor_oidc_synthesized=false but the signed predicate.on_behalf_of is the actor's own identity "
                "(not asserted, no delegation binding)."
            ),
        )
    return None


def _is_actor_on_behalf_of(obo: object) -> bool:
    """Whether a signed ``on_behalf_of`` is the actor's own identity, the one
    shape the Server writes with ``actor_oidc_synthesized`` set. A caller's
    assertion carries ``provenance: "asserted"`` and a validated delegation
    carries its ``binding``."""
    if not isinstance(obo, Mapping):
        return False
    signed = cast("Mapping[str, Any]", obo)
    return signed.get("provenance") != "asserted" and "binding" not in signed


def _build_predicate_for_row(
    record_id: object, entry_type: object, payload: object
) -> dict[str, Any] | None:
    """Re-project ``(record_id, entry_type, payload)`` into the predicate body
    using the same logic the Server applies at write time. Returns ``None`` when
    the payload is structurally insufficient or is not an object at all (a
    nulled or retyped column): the caller reads that as a binding mismatch
    rather than crashing on attacker-zeroed payloads."""
    if not isinstance(payload, Mapping):
        return None
    row_payload = dict(cast("Mapping[str, Any]", payload))
    if isinstance(entry_type, str) and entry_type in _SCHEMA_EVENT_OUTCOMES:
        return _build_schema_event_predicate(entry_type, row_payload)
    if not isinstance(record_id, str):
        return None
    return _build_record_state_predicate(record_id, entry_type, row_payload)


def _build_record_state_predicate(
    record_id: str, entry_type: object, payload: dict[str, Any]
) -> dict[str, Any]:
    transition = _extract_state_transition(payload)
    passthrough = {k: v for k, v in payload.items() if k not in _RECORD_STATE_RESERVED_KEYS}
    predicate: dict[str, Any] = {"record_id": record_id, "entry_type": entry_type}
    if transition is not None:
        predicate["state_transition"] = transition
    if passthrough:
        predicate["payload"] = passthrough
    traces = payload.get("traces")
    if isinstance(traces, Mapping):
        predicate["traces"] = dict(cast("Mapping[str, Any]", traces))
    return predicate


def _extract_state_transition(payload: dict[str, Any]) -> dict[str, Any] | None:
    explicit = payload.get("state_transition")
    if isinstance(explicit, Mapping):
        em = cast("Mapping[str, Any]", explicit)
        if isinstance(em.get("to"), str):
            frm = em.get("from")
            return {"from": frm if isinstance(frm, str) else None, "to": em["to"]}
    to = payload.get("to")
    if isinstance(to, str):
        frm = payload.get("from")
        return {"from": frm if isinstance(frm, str) else None, "to": to}
    return None


def _build_schema_event_predicate(
    entry_type: str, payload: dict[str, Any]
) -> dict[str, Any] | None:
    org_id = payload.get("orgId")
    schema_type = payload.get("type") or payload.get("schemaType") or payload.get("schema_type")
    raw_version = (
        payload.get("version") or payload.get("schemaVersion") or payload.get("schema_version")
    )
    schema_version = str(raw_version) if isinstance(raw_version, (int, float)) else raw_version
    manifest_digest = payload.get("manifestDigest") or payload.get("manifest_digest")
    source = payload.get("source")
    if not isinstance(schema_type, str):
        return None
    if not isinstance(schema_version, str):
        return None
    if not isinstance(manifest_digest, str):
        return None
    predicate: dict[str, Any] = {
        "org_id": org_id if isinstance(org_id, str) else None,
        "schema_type": schema_type,
        "schema_version": schema_version,
        "manifest_digest": manifest_digest,
        "outcome": _SCHEMA_EVENT_OUTCOMES[entry_type],
    }
    if isinstance(source, str):
        predicate["source"] = source
    return predicate


# --- COSE_Sign1 primitives ---


def _decode_cose_sign1(envelope: bytes) -> tuple[bytes, bytes, bytes] | None:
    """Decode a tagged COSE_Sign1 envelope into (protected_bstr, payload_bstr, signature).

    Returns ``None`` on any structural failure.

    Tag 18 is required (short-form ``0xd2``, matching the Server's encoder).
    The Server rejects untagged envelopes: producer and offline verifier must
    agree on what a COSE_Sign1 is, so gate on the leading byte the same way.
    """
    if len(envelope) == 0 or envelope[0] != _COSE_SIGN1_TAG_PREFIX:
        return None
    try:
        decoded = cbor_whole(envelope)
    except Exception:
        return None
    # Tagged COSE_Sign1: unwrap CBORTag with tag=18
    if isinstance(decoded, _cbor2.CBORTag):
        if decoded.tag != _COSE_SIGN1_TAG:
            return None
        decoded = decoded.value
    # cbor2 decodes CBOR arrays as tuples; accept both for safety.
    if not isinstance(decoded, (list, tuple)):
        return None
    seq = cast("Sequence[Any]", decoded)
    if len(seq) != 4:
        return None
    protected_bstr, _unprotected, payload_bstr, signature = seq
    if not isinstance(protected_bstr, (bytes, bytearray)):
        return None
    if not isinstance(payload_bstr, (bytes, bytearray)):
        return None
    if not isinstance(signature, (bytes, bytearray)):
        return None
    return bytes(protected_bstr), bytes(payload_bstr), bytes(signature)


def _extract_chain_claim(protected_bstr: bytes) -> tuple[int, str | None] | None:
    """Extract the AGLedger chain-mechanics claim (label -65537) from the COSE
    protected header. Returns ``(position, previous_hash_hex_or_None)`` or
    ``None`` on any structural failure.
    """
    try:
        header_obj: Any = cbor_whole(protected_bstr) if protected_bstr else {}
    except Exception:
        return None
    if not isinstance(header_obj, dict):
        return None
    chain = cast("Mapping[Any, Any]", header_obj).get(_AGLEDGER_LABEL_CHAIN)
    if not isinstance(chain, dict):
        return None
    chain_map = cast("Mapping[Any, Any]", chain)
    position = chain_map.get(_CHAIN_SUBLABEL_POSITION)
    prev = chain_map.get(_CHAIN_SUBLABEL_PREVIOUS_HASH)
    # bool is a subclass of int in Python; reject it so a CBOR boolean position
    # cannot pass as 1/0 (TS rejects a non-number/bigint position here too).
    if isinstance(position, bool) or not isinstance(position, int) or position < 1:
        return None
    if prev is None:
        return position, None
    if not isinstance(prev, (bytes, bytearray)):
        return None
    return position, bytes(prev).hex()


def _bytes_to_uuid(raw: bytes) -> str | None:
    """16 raw bytes to canonical lowercase-hyphenated UUID; ``None`` otherwise."""
    if len(raw) != 16:
        return None
    hexed = raw.hex()
    return f"{hexed[:8]}-{hexed[8:12]}-{hexed[12:16]}-{hexed[16:20]}-{hexed[20:]}"


def _extract_actor_claim(protected_bstr: bytes) -> tuple[str, str, str] | None:
    """Extract the actor identity claim (label -65539, nested in CWT_Claims at
    label 15) from the COSE protected header. Returns
    ``(key_id, role, owner_id)`` with both ids in canonical UUID form, or
    ``None`` on any structural failure, so an envelope that never carried the
    claim is skipped rather than failed.
    """
    try:
        header_obj: Any = cbor_whole(protected_bstr) if protected_bstr else {}
    except Exception:
        return None
    if not isinstance(header_obj, dict):
        return None
    cwt = cast("Mapping[Any, Any]", header_obj).get(_COSE_HEADER_CWT_CLAIMS)
    if not isinstance(cwt, dict):
        return None
    actor = cast("Mapping[Any, Any]", cwt).get(_AGLEDGER_LABEL_ACTOR)
    if not isinstance(actor, dict):
        return None
    actor_map = cast("Mapping[Any, Any]", actor)
    key_id_raw = actor_map.get(_ACTOR_SUBLABEL_KEY_ID)
    role = actor_map.get(_ACTOR_SUBLABEL_ROLE)
    owner_id_raw = actor_map.get(_ACTOR_SUBLABEL_OWNER_ID)
    if not isinstance(key_id_raw, (bytes, bytearray)):
        return None
    if not isinstance(owner_id_raw, (bytes, bytearray)):
        return None
    if not isinstance(role, str):
        return None
    key_id = _bytes_to_uuid(bytes(key_id_raw))
    owner_id = _bytes_to_uuid(bytes(owner_id_raw))
    if key_id is None or owner_id is None:
        return None
    return key_id, role, owner_id


def _extract_header_alg(protected_bstr: bytes) -> int | None:
    """Decode the protected header's ``alg`` (label 1); ``None`` when absent
    or not an integer. A bool is rejected (it is an int subclass in Python)."""
    try:
        header_obj: Any = cbor_whole(protected_bstr) if protected_bstr else {}
    except Exception:
        return None
    if not isinstance(header_obj, dict):
        return None
    alg = cast("Mapping[Any, Any]", header_obj).get(_COSE_HEADER_ALG)
    if isinstance(alg, bool) or not isinstance(alg, int):
        return None
    return alg


def cbor_whole(data: bytes) -> Any:
    """Decode exactly one CBOR item spanning all of ``data``, in the strict form
    signed bytes take (see :mod:`agledger.verify.cbor_strict`). Raises on anything
    else."""
    check_strict(data)
    obj: Any = _cbor2.CBORDecoder(io.BytesIO(data)).decode()
    return obj


def decode_cose_parts(envelope: bytes) -> tuple[bytes, bytes, bytes] | None:
    """A tagged COSE_Sign1 envelope as ``(protected, payload, signature)``, or
    ``None`` when it does not decode as one."""
    return _decode_cose_sign1(envelope)


def decode_cose_predicate(envelope: bytes) -> dict[str, Any] | None:
    """The in-toto predicate signed inside a COSE_Sign1 envelope, or ``None``
    when the envelope or its payload does not decode."""
    parts = _decode_cose_sign1(envelope)
    return _decode_predicate(parts[1]) if parts is not None else None


def describe_unsupported_algorithm(key_id: str, spki_base64: str) -> str:
    """Why a key's signatures could not be checked here: this build does not
    implement its algorithm, or this host refused to compute it."""
    return _describe_unsupported_algorithm(key_id, spki_base64)


def _unsupported_algorithm_clause(key_id: str, spki_base64: str) -> str:
    """:func:`describe_unsupported_algorithm` as a clause, without its leading
    "Key <id> " (verify-core's ``describeUnsupportedAlgorithm`` form)."""
    text = _describe_unsupported_algorithm(key_id, spki_base64)
    prefix = f"Key {key_id} "
    return text.removeprefix(prefix)


def decode_cose_kid(envelope: bytes) -> str | None:
    """The signature-covered ``kid`` of a tagged COSE_Sign1 envelope, as
    lowercase hex, or ``None`` when the envelope or its protected header does
    not decode. The org_admin_reads pass reads it to tell an unsigned leaf
    (the all-zero sentinel kid) from a signed one."""
    parts = _decode_cose_sign1(envelope)
    return _extract_kid(parts[0]) if parts is not None else None


def _extract_kid(protected_bstr: bytes) -> str | None:
    """Extract the signature-covered ``kid`` (protected header label 4) as
    lowercase hex, matching the key id shape the Server's key registry uses.
    ``None`` when absent or malformed. The caller cross-checks it against the
    row's ``signingKeyId`` column: the column is a convenience copy,
    the kid is signed."""
    try:
        header_obj: Any = cbor_whole(protected_bstr) if protected_bstr else {}
    except Exception:
        return None
    if not isinstance(header_obj, dict):
        return None
    kid = cast("Mapping[Any, Any]", header_obj).get(_COSE_HEADER_KID)
    if not isinstance(kid, (bytes, bytearray)):
        return None
    return bytes(kid).hex()


def _signature_precheck(key_alg: KeyAlgorithm, signature: bytes) -> Literal["unsigned", "invalid"] | None:
    """The checks a signature under an algorithm this build supports takes
    that need no algorithm computed, run before the host is asked whether it
    computes the algorithm: a signature of another length than the
    algorithm's is ``invalid`` on every host, and the all-zero signature of
    the right length is ``unsigned``, for the caller's unsigned rules to
    classify. None when the signature takes the computation. Mirrors
    verify-core."""
    if len(signature) != key_alg.signature_length:
        return "invalid"
    if not any(signature):
        return "unsigned"
    return None


CoseVerifyOutcome = Literal[
    "ok", "invalid", "unsigned", "decode-fail", "alg-mismatch", "unsupported-key-algorithm"
]


def _verify_cose_signature(
    parts: tuple[bytes, bytes, bytes],
    key: RegisteredKey,
    loader: KeyCache | None = None,
    key_id: str | None = None,
) -> Literal["ok", "invalid", "unsigned", "alg-mismatch", "unsupported-key-algorithm"]:
    """Verify the COSE_Sign1 signature over Sig_structure, with dispatch bound
    to the TRUSTED key (mirrors verify-core ``verifyCoseSign1``).

    At this point the signature has not been checked, so the header ``alg`` is
    attacker-controlled input: it is asserted equal to what the key material
    commits to and never selects the code path. The all-zero unsigned sentinel
    is checked only AFTER algorithm resolution, at the key's expected signature
    length. ``Sig_structure = ["Signature1", protected_bstr, h'' (empty
    external_aad), payload_bstr]`` per RFC 9052 §4.4, deterministically
    CBOR-encoded per RFC 8949 §4.2.1.
    """
    protected_bstr, payload_bstr, signature = parts

    key_alg = _resolve_key_algorithm(key.spki_base64)
    # A key that does not parse can verify nothing; report 'invalid' rather
    # than misreporting garbage bytes as an algorithm gap.
    #
    # One exception, and it is deliberately narrow: bytes that DECLARE
    # themselves an Ed25519 key (by OID) on a host that cannot compute EdDSA.
    # `cryptography` refuses such a key at load on some builds, so "did not
    # parse" there means "this host will not touch it", not "someone forged
    # it". Judged from the OID rather than from capability alone, so genuinely
    # tampered key material still reads as tamper on every host, and both
    # verifiers agree on garbage bytes.
    refused_at_load = False
    if key_alg == "unparseable":
        refused = _runtime_refused_key(key.spki_base64)
        if refused is None:
            return "invalid"
        key_alg, refused_at_load = refused, True
    if key_alg == "unrecognized":
        return "unsupported-key-algorithm"

    header_alg = _extract_header_alg(protected_bstr)
    if header_alg is None or header_alg not in key_alg.cose_algs:
        return "alg-mismatch"
    # Two independent reasons the signature cannot be checked: this build does
    # not implement the algorithm, or the host runtime refuses to compute it.
    # Both must read as "not verified", never "did not verify".
    if not key_alg.verifiable:
        return "unsupported-key-algorithm"
    # What needs no algorithm computed is read first, on every host.
    precheck = _signature_precheck(key_alg, signature)
    if precheck is not None:
        return precheck
    if refused_at_load or not _runtime_can_compute(key_alg):
        # Inside the counterfactual rerun a refused check counts as verified.
        return "ok" if host_refused(key_alg.name) else "unsupported-key-algorithm"

    if loader is not None and key_id is not None:
        public_key = loader.public_key(key_id)
    else:
        try:
            loaded = _load_der_public_key(base64.b64decode(key.spki_base64))
        except Exception:
            loaded = None
        public_key = (
            loaded
            if isinstance(
                loaded,
                (
                _Ed25519PublicKey,
                _EllipticCurvePublicKey,
                _MLDSA44PublicKey,
                _MLDSA65PublicKey,
                _MLDSA87PublicKey,
            ),
            )
            else None
        )
    if public_key is None:
        return "invalid"

    sig_structure: list[Any] = [
        _SIG_STRUCTURE_CONTEXT,
        protected_bstr,
        b"",
        payload_bstr,
    ]
    to_be_signed = _cbor2.dumps(sig_structure, canonical=True)
    return _verify_signature_bytes(public_key, key_alg, to_be_signed, signature)


def _verify_signature_bytes(
    public_key: _PublicKey,
    key_alg: KeyAlgorithm,
    to_be_signed: bytes,
    signature: bytes,
) -> Literal["ok", "invalid"]:
    """Verify raw signature bytes under the algorithm the key commits to.

    ES256 and ES384 mirror the Server's ``verifyWithAlgorithm``: the wire
    carries raw ``r||s`` (COSE / ieee-p1363, 64 or 96 bytes), which
    ``cryptography`` expects DER-encoded, so the two halves are re-encoded via
    ``encode_dss_signature``. The Server emits low-S but, like the Server's
    verifier, high-S is accepted: ECDSA malleability changes the envelope
    bytes, which the hash-link layer already pins. Any key/algorithm pairing
    outside the table reads ``invalid`` (the callers gate ``verifiable``
    upstream, so this is unreachable except through a refactor bug, and it
    must fail closed).
    """
    try:
        if isinstance(public_key, _Ed25519PublicKey) and key_alg.name == "Ed25519":
            public_key.verify(signature, to_be_signed)
            return "ok"
        if (
            isinstance(public_key, _EllipticCurvePublicKey)
            and key_alg.name == "ES256"
            and isinstance(public_key.curve, _SECP256R1)
        ):
            if len(signature) != 64:
                return "invalid"
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            public_key.verify(
                _encode_dss_signature(r, s), to_be_signed, _ECDSA(_SHA256())
            )
            return "ok"
        if (
            isinstance(public_key, _EllipticCurvePublicKey)
            and key_alg.name == "ES384"
            and isinstance(public_key.curve, _SECP384R1)
        ):
            if len(signature) != 96:
                return "invalid"
            r = int.from_bytes(signature[:48], "big")
            s = int.from_bytes(signature[48:], "big")
            public_key.verify(
                _encode_dss_signature(r, s), to_be_signed, _ECDSA(_SHA384())
            )
            return "ok"
        ml_dsa = _ml_dsa_algorithm_of(public_key)
        if ml_dsa is not None and ml_dsa.name == key_alg.name and isinstance(public_key, _ML_DSA_TYPES):
            public_key.verify(signature, to_be_signed)
            return "ok"
        return "invalid"
    except _InvalidSignature:
        return "invalid"
    except Exception:
        return "invalid"


def verify_cose_sign1(envelope: bytes, key: RegisteredKey) -> CoseVerifyOutcome:
    """Decode a tagged COSE_Sign1 envelope and verify its signature in one
    call, dispatch bound to the trusted ``key``. Mirrors verify-core
    ``verifyCoseSign1``. Used by the dump verifier for checkpoint + STH
    signatures."""
    parts = _decode_cose_sign1(envelope)
    if parts is None:
        return "decode-fail"
    return _verify_cose_signature(parts, key)


# --- temporal key-validity (mirror verify-core chain.ts temporalKeyFailure) ---


def _instant_ms(value: object) -> int | None:
    """An RFC 3339 instant as integer milliseconds since the epoch, strict as
    verify-core's ``instantMs`` is: a ``T``, an offset or ``Z``, a real
    calendar date. ``None`` for anything else: the caller reads that as "cannot
    place this row", never as a failure."""
    return rfc3339_ms(value)


def earliest_key_activation(keys: Iterable[Mapping[str, Any]]) -> str | None:
    """The earliest ``activatedAt`` (or ``activated_at``) among ``keys``, as
    the ISO string it was given in, or ``None`` when no key carries a
    parseable one.

    This is the instant from which the Server treats every chain entry and
    checkpoint as required to be signed; pass every key the verifier knows,
    retired ones included, since the Server reads it as ``min(activated_at)``
    over its whole key registry. Mirrors verify-core ``earliestKeyActivation``.
    """
    earliest: tuple[int, str] | None = None
    for key in keys:
        raw = key["activatedAt"] if "activatedAt" in key else key.get("activated_at")
        at = _instant_ms(raw)
        if at is None or not isinstance(raw, str):
            continue
        if earliest is None or at < earliest[0]:
            earliest = (at, raw)
    return earliest[1] if earliest is not None else None


def written_while_signing(written_at: object, signing_since: object) -> bool:
    """Whether a row with no signing key id, written at ``written_at``, falls
    inside the era in which the install signs everything: at or after
    ``signing_since`` (see :func:`earliest_key_activation`). The rule for an
    unsigned checkpoint or read-log row, and the time half of the rule for an
    unsigned chain entry.

    ``False`` when ``signing_since`` is absent or unparseable: with no instant
    from which the install signs, nothing has to be signed. ``True`` when
    ``signing_since`` is known and ``written_at`` is missing or unparseable:
    the Server times every row, so a row with no readable time was edited, and
    it cannot be placed before signing began. It fails closed rather than
    reading as early history. Mirrors verify-core ``writtenWhileSigning``."""
    since = _instant_ms(signing_since)
    if since is None:
        return False
    written = rfc3339_ms(written_at)
    if written is None:
        return True
    return written >= since


#: 0000-01-01T00:00:00Z, the earliest instant an RFC 3339 string can spell.
_YEAR_ZERO_MS = -62_167_219_200_000


def _iso_of_ms(ms: int) -> str:
    """Milliseconds since the epoch as JavaScript's ``Date.prototype.toISOString``
    writes them: four-digit years from 0000 to 9999, a sign and six digits
    outside that range."""
    days, rest = divmod(ms, 86_400_000)
    # Howard Hinnant's civil_from_days, the inverse of key_statements' _days_from_civil.
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (month <= 2)
    shown_year = f"{year:04d}" if 0 <= year <= 9999 else f"{'-' if year < 0 else '+'}{abs(year):06d}"
    hours, rest = divmod(rest, 3_600_000)
    minutes, rest = divmod(rest, 60_000)
    seconds, millis = divmod(rest, 1000)
    return f"{shown_year}-{month:02d}-{day:02d}T{hours:02d}:{minutes:02d}:{seconds:02d}.{millis:03d}Z"


def _accounted_result(position: int, detail: str) -> EntryVerificationResult:
    return EntryVerificationResult(position=position, valid=True, signature="accounted", accounted=detail)


def _declared_algorithm_lies(key: RegisteredKey) -> bool:
    """The registry declares an algorithm for the key that its key material does not commit to."""
    if key.algorithm is None:
        return False
    key_alg = _resolve_key_algorithm(key.spki_base64)
    return isinstance(key_alg, KeyAlgorithm) and key_alg.name.lower() != key.algorithm.lower()


def _temporal_key_failure(
    created_at: str,
    key_id: str,
    activated_at: str | None,
    retired_at: str | None,
    distrust_cutoff: str | None = None,
    what: str = "Entry",
) -> tuple[Literal["CHAIN_KEY_NOT_YET_ACTIVE", "CHAIN_KEY_EXPIRED"], str] | None:
    """Return ``(code, detail)`` if ``created_at`` falls outside the key's
    activated..retired window, else ``None``. Bounds are inclusive: an entry
    written exactly at activation or retirement is valid (strict ``<`` / ``>``
    comparisons). Unparseable timestamps are skipped (no failure), mirroring TS.
    ``what`` names the artifact in the detail ("Entry", "Checkpoint", "Leaf").

    The two directions carry different codes: reporting "expired"
    for a key that had not started yet sent consumers to investigate rotation
    when the real condition is a backdated entry or clock skew.
    """
    written = rfc3339_ms(created_at)
    if written is None:
        return None
    if activated_at:
        activated = _instant_ms(activated_at)
        if activated is not None and written < activated:
            return (
                "CHAIN_KEY_NOT_YET_ACTIVE",
                f"{what} written {created_at} predates key {key_id} activation {activated_at}.",
            )
    if distrust_cutoff:
        cutoff = _instant_ms(distrust_cutoff)
        if cutoff is not None and written > cutoff:
            return (
                "CHAIN_KEY_EXPIRED",
                (
                    f"{what} written {created_at} postdates {distrust_cutoff}, the instant distrustedKeys "
                    f"(VAULT_DISTRUSTED_KEYS on the Server) gives for key {key_id}; the key was not retired then."
                ),
            )
    if retired_at:
        retired = _instant_ms(retired_at)
        if retired is not None and written > retired:
            return (
                "CHAIN_KEY_EXPIRED",
                f"{what} written {created_at} postdates key {key_id} retirement {retired_at}.",
            )
    return None


def _before_trusted_retirement(span: DistrustSpan | None, written: int) -> bool:
    """Whether a write at ``written`` ms comes before the retirement a key the
    walk trusts signed for a distrusted key (``span.retired_at``)."""
    bound = instant_ms(span.retired_at) if span is not None and span.retired_at is not None else None
    return bound is not None and written < bound


def _past_distrust_cutoff(span: DistrustSpan, written: int) -> bool:
    """Whether a write at ``written`` ms falls at or after the instant a
    ``distrusted_keys`` entry gives for its key and before the trusted
    retirement: the span the entry and that retirement account for."""
    cutoff = instant_ms(span.cutoff) if span.cutoff is not None else None
    return cutoff is not None and written >= cutoff and _before_trusted_retirement(span, written)


#: The kinds :func:`place_in_key_window` reports. Mirrors verify-core
#: ``KeyWindowPlacement['placement']``.
KeyWindowPlacementKind = Literal["inside", "accounted", "not-yet-active", "expired", "unplaceable"]


@dataclass(frozen=True)
class KeyWindowPlacement:
    """Where a signed artifact other than a chain entry falls against the
    window of the key that signed it. ``inside``: the key's window covers its
    write time, or the key carries no window. ``accounted``: it was written at
    or after the instant ``distrusted_keys`` gives for the key and before a key
    the walk trusts retired it. ``not-yet-active`` and ``expired``: outside the
    window. ``unplaceable``: the write time or a window edge is not an RFC 3339
    instant, so the artifact cannot be placed and the caller fails closed.
    ``detail`` is set for the last three. Mirrors verify-core
    ``KeyWindowPlacement``."""

    placement: KeyWindowPlacementKind
    detail: str | None = None


def place_in_key_window(key_id: str, key: RegisteredKey, written_at: object, what: str) -> KeyWindowPlacement:
    """Place a vault checkpoint, a read-log leaf or a read-log tree head in the
    signed window of key ``key_id``, by the time its row was written. The rule
    is the one chain entries are held to (CHAIN_KEY_NOT_YET_ACTIVE,
    CHAIN_KEY_EXPIRED): each edge is checked only when the key carries it, at
    millisecond precision, and an artifact written exactly at the key's
    retirement is inside. ``what`` names the artifact in the detail
    ("Checkpoint", "Leaf").

    The caller verifies the signature first: the Server reports a signature
    that does not verify ahead of a window finding. Mirrors verify-core
    ``placeInKeyWindow``."""
    edges: tuple[tuple[str, object], ...] = (
        ("activatedAt", key.activated_at),
        ("retiredAt", key.retired_at),
        ("distrustCutoff", key.distrust_cutoff),
    )
    if not any(isinstance(value, str) for _, value in edges):
        return KeyWindowPlacement("inside")
    for edge, value in edges:
        if isinstance(value, str) and rfc3339_ms(value) is None:
            return KeyWindowPlacement(
                "unplaceable",
                f"Key {key_id}'s {edge} {json.dumps(value)} is not an RFC 3339 instant, so the "
                f"{what.lower()} cannot be placed inside its window.",
            )
    written = rfc3339_ms(written_at)
    if not isinstance(written_at, str) or written is None:
        return KeyWindowPlacement(
            "unplaceable", f"{what} has no parseable write time, so it cannot be placed inside key {key_id}'s window."
        )

    def carried(value: object) -> str | None:
        return value if isinstance(value, str) else None

    temporal = _temporal_key_failure(
        written_at, key_id, carried(key.activated_at), carried(key.retired_at), carried(key.distrust_cutoff), what
    )
    if temporal is None:
        return KeyWindowPlacement("inside")
    code, detail = temporal
    span = key.distrust_span
    if code == "CHAIN_KEY_EXPIRED" and span is not None and _past_distrust_cutoff(span, written):
        return KeyWindowPlacement("accounted")
    return KeyWindowPlacement("expired" if code == "CHAIN_KEY_EXPIRED" else "not-yet-active", detail)


def distrust_accounts(key: RegisteredKey, written_at: object) -> bool:
    """Whether a ``distrusted_keys`` entry and the retirement a trusted key
    signed account for an artifact signed under ``key`` and written at
    ``written_at``: the key is unanchored only because of the entry, or
    anchored and the artifact written at or after the entry's instant, and in
    both cases the artifact was written before that retirement. The same
    condition lists a chain entry as CHAIN_SIGNED_BY_DISTRUSTED_KEY.

    Such an artifact is listed, never verified, and never evidence for or
    against anything else. The caller still verifies its signature under the
    key before setting it aside: anything else under the key's id is bytes
    whoever writes to the database wrote. Mirrors verify-core
    ``distrustAccounts``."""
    if key.trust == "undecided" or _declared_algorithm_lies(key):
        return False
    if key.trust == "unanchored":
        written = rfc3339_ms(written_at)
        return isinstance(written_at, str) and written is not None and _before_trusted_retirement(
            key.distrust_span, written
        )
    return place_in_key_window("", key, written_at, "Artifact").placement == "accounted"


# --- org_admin_reads Merkle tree (mirror verify-core primitives.ts, RFC 9162 section 2.1) ---
#
# The org_admin_reads log is the RFC 9162 section 2.1 SHA-256 tree SCITT
# Receipts use. Its rows store and serve each hash as lowercase hex, so these
# are hex forms of the byte functions: every hex string is decoded to the 32
# bytes it denotes before hashing, never hashed as text.

_HEX_32_BYTES = re.compile(r"[0-9a-f]{64}")


def _hex_to_bytes(value: object) -> bytes | None:
    return bytes.fromhex(value) if isinstance(value, str) and _HEX_32_BYTES.fullmatch(value) else None


def _rfc9162_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _is_safe_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 2**53 - 1


def org_read_leaf_hash(cose_sign1: bytes) -> str:
    """A read-log leaf's ``leaf_hash``: hex(SHA-256(0x00 || cose_sign1)), the
    RFC 9162 leaf hash of the leaf's COSE_Sign1 bytes. It is also the next leaf
    claim's signed ``previous_hash``. Mirrors verify-core ``orgReadLeafHash``."""
    return hashlib.sha256(b"\x00" + cose_sign1).hexdigest()


def _split_point(n: int) -> int:
    """Largest power of two strictly below n (n >= 2), the RFC 9162 section 2.1.1 split point."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root_of(leaves: Sequence[bytes], lo: int, hi: int) -> bytes:
    if hi - lo == 1:
        return leaves[lo]
    k = _split_point(hi - lo)
    return _rfc9162_node(_root_of(leaves, lo, lo + k), _root_of(leaves, lo + k, hi))


def org_read_merkle_root(leaf_hashes: Sequence[str]) -> str | None:
    """RFC 9162 section 2.1.1 Merkle Tree Hash over leaf hashes already
    computed with :func:`org_read_leaf_hash`, as hex. The empty tree is
    SHA-256(""). A leaf hash that is not 64 lowercase hex characters cannot be
    a stored ``leaf_hash``, so the result is ``None`` rather than a root over
    bytes nobody wrote. Mirrors verify-core ``orgReadMerkleRoot``."""
    if len(leaf_hashes) == 0:
        return hashlib.sha256(b"").hexdigest()
    leaves: list[bytes] = []
    for h in leaf_hashes:
        b = _hex_to_bytes(h)
        if b is None:
            return None
        leaves.append(b)
    return _root_of(leaves, 0, len(leaves)).hex()


def verify_org_read_inclusion(
    leaf_hash: str,
    leaf_index: int,
    tree_size: int,
    path: Sequence[str],
    expected_root: str,
) -> bool:
    """Verify an org_admin_reads inclusion proof (``GET
    /v1/audit/org-reads/checkpoints/{id}/proof``): the RFC 9162 section
    2.1.3.2 audit-path walk over hex values. A one-leaf tree has an empty
    path. ``False`` on any value that is not 64 lowercase hex characters.
    Mirrors verify-core ``verifyOrgReadInclusion``."""
    leaf = _hex_to_bytes(leaf_hash)
    root = _hex_to_bytes(expected_root)
    if leaf is None or root is None:
        return False
    nodes: list[bytes] = []
    for p in path:
        b = _hex_to_bytes(p)
        if b is None:
            return False
        nodes.append(b)
    # Only a safe integer names a leaf or a size: the walk halves them, and a
    # fraction or a value past 2^53 would walk some other tree in a verifier
    # holding JSON numbers as doubles.
    if not _is_safe_integer(leaf_index) or not _is_safe_integer(tree_size):
        return False
    if leaf_index < 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        return len(nodes) == 0 and leaf == root
    fn = leaf_index
    sn = tree_size - 1
    r = leaf
    i = 0
    while i < len(nodes):
        if sn == 0:
            return False
        node = nodes[i]
        if fn & 1 == 1 or fn == sn:
            r = _rfc9162_node(node, r)
            while fn & 1 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _rfc9162_node(r, node)
        fn >>= 1
        sn >>= 1
        i += 1
        if sn == 0:
            break
    if sn != 0 or i != len(nodes):
        return False
    return r == root
