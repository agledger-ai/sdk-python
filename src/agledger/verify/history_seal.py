"""The history seal: what an ML-DSA key signs over everything written under
the keys before it.

When a Server retires an Ed25519, ES256 or ES384 vault key from a process that
signs with ML-DSA, it writes one seal: an RFC 9162 Merkle root over one leaf per
chain, each leaf the chain's tip at that moment, in the 56-byte form the
batched cadence uses (:data:`~agledger.verify.batch.BATCH_LEAF_FORMAT`). The
retirement waits out every write under the retired key first, so nothing that
key signs can land above a sealed tip.

The seal is one COSE_Sign1 in the key-statement envelope: protected header
``{1: alg, 3: cty, 4: kid}`` with ``cty`` = :data:`HISTORY_SEAL_CTY`, signed
over the RFC 9052 ``Sig_structure`` with an empty external_aad. Its payload is
a deterministic-CBOR map:

    typ       ``history-seal``
    iss       the Server's issuer URL (informational)
    seal      the seal's id (a uuid string)
    treeSize  how many leaves the root covers
    root      bstr of 32 bytes
    leaf      the leaf format
    subject   ``{kid, spkiSha256, alg, activatedAt, retiredAt}``: the retired key
    closure   hex SHA-256 of the closure payload the same retirement signed
    iat       epoch seconds, informational

The seal and that closure name each other: the closure carries
``history: {seal, root, treeSize}``, and both are signed by one key.

What a verifier does with it, on a walk that trusts an ML-DSA key: every entry
signed by a classical key must sit at or below its chain's leaf in the seal
that covers that key, and the chain's entry at the sealed position must be the
one the leaf names. A classical signature alone then proves nothing; the
ML-DSA-signed root does. The seal that covers a key is its own, or, for a key
retired before any seal was written, the first seal written after its
retirement (every seal covers every chain's tip). A classical key no seal
covers is reported as unsealed.

A walk that trusts no ML-DSA key (an install that signs with ES384 throughout,
or a verification with no ``trust_anchors``) writes no seal and is held to
none.

Mirrors ``history-seal.ts`` in ``@agledger/verify-core``: the same checks, in
the same order, with the same detail strings.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal, cast

import cbor2

from agledger.verify._host_refusal import host_refused
from agledger.verify.batch import (
    BATCH_LEAF_FORMAT,
    _json_shown,  # pyright: ignore[reportPrivateUsage]
    _safe_integer,  # pyright: ignore[reportPrivateUsage]
    batch_leaf_bytes,
)
from agledger.verify.failures import FailureCode
from agledger.verify.key_statements import (
    _ABSENT,  # pyright: ignore[reportPrivateUsage]
    _STATEMENT_COSE_ALG,  # pyright: ignore[reportPrivateUsage]
    KeyTrust,
    _decode_sign1,  # pyright: ignore[reportPrivateUsage]
    _get,  # pyright: ignore[reportPrivateUsage]
    _loads_whole,  # pyright: ignore[reportPrivateUsage]
    _sig_structure,  # pyright: ignore[reportPrivateUsage]
    cbor_plain,
    instant_ms,
    is_post_quantum_key,
    spki_sha256,
)
from agledger.verify.types import HistorySealCounts, UnsealedKey
from agledger.verify.verify_export import (
    EntryVerificationResult,
    KeyAlgorithm,
    KeyCache,
    _resolve_key_algorithm,  # pyright: ignore[reportPrivateUsage]
    _runtime_can_compute,  # pyright: ignore[reportPrivateUsage]
    _runtime_refused_key,  # pyright: ignore[reportPrivateUsage]
    _signature_precheck,  # pyright: ignore[reportPrivateUsage]
    _unsupported_algorithm_clause,  # pyright: ignore[reportPrivateUsage]
    chain_row,
    js_text,
    place_in_key_window,
    verify_org_read_inclusion,
    verify_spki_signature,
)

__all__ = [
    "HISTORY_SEAL_CTY",
    "PLATFORM_OPS_CHAIN_KEY",
    "HistorySealCheck",
    "HistorySealCover",
    "HistorySealInput",
    "HistorySealLeaf",
    "HistorySealPlan",
    "HistorySealVerdict",
    "judge_history_seal",
    "plan_history_seals",
    "resolve_history_seal_leaf",
]

#: COSE content type (header label 3) of a signed history seal.
HISTORY_SEAL_CTY = "application/vnd.agledger.history-seal+cbor"

#: The chain key the platform-ops chain's leaf carries.
PLATFORM_OPS_CHAIN_KEY = "00000000-0000-0000-0000-000000000000"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX16 = re.compile(r"[0-9a-f]{16}")
_INSTANT_US = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_MAX_SAFE_INTEGER = 2**53 - 1


@dataclass(frozen=True)
class HistorySealInput:
    """A history seal as an artifact carries it. :func:`judge_history_seal`
    also takes an export's ``exportMetadata.historySeals[]`` mapping
    (``{id, retiredKeyId, signingKeyId, treeSize, rootHash, coseSign1,
    createdAt}``) as it is."""

    id: str
    #: The key whose retirement wrote the seal.
    retired_key_id: str
    signing_key_id: str
    #: The signed seal, base64 or bytes.
    cose_sign1: str | bytes
    #: When the Server stored the seal: what its key's window is held to.
    created_at: str | None = None
    #: The ``treeSize`` beside the seal, bound to the signed one when given.
    tree_size: int | None = None
    #: The ``rootHash`` beside the seal (lowercase hex), bound to the signed root when given.
    root_hash: str | None = None


#: What :class:`HistorySealVerdict` ``state`` can be.
HistorySealState = Literal["ok", "unsupported", "invalid"]


@dataclass(frozen=True)
class HistorySealVerdict:
    """What the verifier concluded about one history seal.

    - ``ok``: it decodes, is bound to its closure and verifies under an
      anchored ML-DSA key.
    - ``unsupported``: this host cannot compute its key's algorithm.
    - ``invalid``: anything else.
    """

    id: str
    state: HistorySealState
    detail: str
    #: The retired key the seal names, or the key it is filed for when its payload does not decode.
    subject_key_id: str | None
    #: The retirement the seal signs for that key.
    subject_retired_at: str | None
    tree_size: int | None
    #: The signed root, lowercase hex.
    root: str | None
    signing_key_id: str | None


@dataclass(frozen=True)
class _Subject:
    kid: str
    spki_sha256: str
    alg: str
    activated_at: str
    retired_at: str


@dataclass(frozen=True)
class _HistorySealPayload:
    seal: str
    tree_size: int
    root: str
    leaf: str
    subject: _Subject
    closure: str | None


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_history_seal_payload(data: bytes) -> _HistorySealPayload | None:
    """The payload, or ``None`` when the bytes are not the canonical encoding of a seal."""
    try:
        raw: Any = _loads_whole(data)
        if not cbor_plain(raw, text_keys=True):
            return None
        if cbor2.dumps(raw, canonical=True) != data:
            return None
    except Exception:
        return None
    if not isinstance(raw, Mapping):
        return None
    r = cast("Mapping[str, object]", raw)
    typ, iss, seal, tree_size, root, leaf, subject, closure, iat = (
        _get(r, name) for name in ("typ", "iss", "seal", "treeSize", "root", "leaf", "subject", "closure", "iat")
    )
    if (
        typ != "history-seal"
        or not isinstance(iss, str)
        or not isinstance(seal, str)
        or not _is_int(tree_size)
        or not 0 <= cast("int", tree_size) <= _MAX_SAFE_INTEGER
        or not isinstance(root, bytes)
        or len(root) != 32
        or not isinstance(leaf, str)
        or not _is_int(iat)
        or abs(cast("int", iat)) > _MAX_SAFE_INTEGER
        or (closure is not _ABSENT and (not isinstance(closure, str) or _HEX64.fullmatch(closure) is None))
        or len(r) != (8 if closure is _ABSENT else 9)
    ):
        return None
    if not isinstance(subject, Mapping):
        return None
    s = cast("Mapping[str, object]", subject)
    kid, digest, alg, activated_at, retired_at = (
        _get(s, name) for name in ("kid", "spkiSha256", "alg", "activatedAt", "retiredAt")
    )
    if (
        not isinstance(kid, str)
        or _HEX16.fullmatch(kid) is None
        or not isinstance(digest, str)
        or _HEX64.fullmatch(digest) is None
        or digest[:16] != kid
        or not isinstance(alg, str)
        or not isinstance(activated_at, str)
        or _INSTANT_US.fullmatch(activated_at) is None
        or not isinstance(retired_at, str)
        or _INSTANT_US.fullmatch(retired_at) is None
        or len(s) != 5
    ):
        return None
    return _HistorySealPayload(
        seal=seal,
        tree_size=cast("int", tree_size),
        root=root.hex(),
        leaf=leaf,
        subject=_Subject(kid=kid, spki_sha256=digest, alg=alg, activated_at=activated_at, retired_at=retired_at),
        closure=None if closure is _ABSENT else cast("str", closure),
    )


def _seal_fields(seal: object) -> tuple[object, object, object, object, object, object, object]:
    """``(id, retiredKeyId, signingKeyId, coseSign1, createdAt, treeSize,
    rootHash)``, with ``_ABSENT`` for a member the seal does not carry."""
    if isinstance(seal, HistorySealInput):
        return (
            seal.id,
            seal.retired_key_id,
            seal.signing_key_id,
            seal.cose_sign1,
            seal.created_at,
            _ABSENT if seal.tree_size is None else seal.tree_size,
            _ABSENT if seal.root_hash is None else seal.root_hash,
        )
    if isinstance(seal, Mapping):
        m = cast("Mapping[str, object]", seal)
        names = ("id", "retiredKeyId", "signingKeyId", "coseSign1", "createdAt", "treeSize", "rootHash")
        a, b, c, d, e, f, g = (m[n] if n in m else _ABSENT for n in names)
        return a, b, c, d, e, f, g
    return _ABSENT, _ABSENT, _ABSENT, _ABSENT, _ABSENT, _ABSENT, _ABSENT


def _js_string(value: object) -> str:
    """``String(value)`` for the JSON scalars a seal or proof carries."""
    if value is _ABSENT:
        return "undefined"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    if isinstance(value, Mapping):
        return "[object Object]"
    if isinstance(value, (list, tuple)):
        return ",".join("" if v is None else _js_string(v) for v in cast("Sequence[object]", value))
    return str(value)


def _spki_digest(spki_base64: str) -> str | None:
    try:
        return spki_sha256(spki_base64)
    except Exception:
        return None


def judge_history_seal(seal: HistorySealInput | Mapping[str, Any], keys: KeyCache, trust: KeyTrust) -> HistorySealVerdict:
    """Judge one history seal against the keys the artifact's entries are
    verified with (after key trust is applied) and the walk that anchored
    them. Never raises on a malformed seal: it is ``invalid``, with the
    reason."""
    raw_id, retired_key_id, raw_signing_key_id, cose_sign1, created_at, side_tree_size, side_root_hash = (
        _seal_fields(seal)
    )
    seal_id = raw_id if isinstance(raw_id, str) else ""
    signing_key_id = raw_signing_key_id if isinstance(raw_signing_key_id, str) else None

    def verdict(
        state: HistorySealState, detail: str, payload: _HistorySealPayload | None = None
    ) -> HistorySealVerdict:
        return HistorySealVerdict(
            id=seal_id,
            state=state,
            detail=detail,
            # A seal that does not decode still counts against the key it is filed for.
            subject_key_id=payload.subject.kid
            if payload is not None
            else retired_key_id
            if isinstance(retired_key_id, str)
            else None,
            subject_retired_at=payload.subject.retired_at if payload is not None else None,
            tree_size=payload.tree_size if payload is not None else None,
            root=payload.root if payload is not None else None,
            signing_key_id=signing_key_id,
        )

    if seal_id == "" or signing_key_id is None:
        return verdict("invalid", "The history seal carries no id or no signingKeyId.")
    sign1 = _decode_sign1(cose_sign1)
    if sign1 is None:
        return verdict("invalid", f"History seal {seal_id} does not decode as a tagged COSE_Sign1.")
    if sign1.cty != HISTORY_SEAL_CTY:
        return verdict(
            "invalid",
            f"History seal {seal_id} is not signed as a history seal (content type {_json_shown(sign1.cty)}).",
        )
    payload = _decode_history_seal_payload(sign1.payload_bstr)
    if payload is None:
        return verdict("invalid", f"History seal {seal_id}'s payload does not decode as a history seal.")

    def bad(detail: str) -> HistorySealVerdict:
        return verdict("invalid", detail, payload)

    subject_kid = payload.subject.kid
    if sign1.kid != signing_key_id:
        return bad(
            f"History seal {seal_id} is filed under key {signing_key_id} and its signed kid is "
            f"{sign1.kid if sign1.kid is not None else 'absent'}."
        )
    if payload.seal.lower() != seal_id.lower():
        return bad(f"History seal {seal_id} signs the id {payload.seal}.")
    if payload.leaf != BATCH_LEAF_FORMAT:
        return bad(
            f"History seal {seal_id} names the leaf format {_json_shown(payload.leaf)}; this verifier reads "
            f"{BATCH_LEAF_FORMAT}."
        )
    if not isinstance(retired_key_id, str) or retired_key_id != subject_kid:
        return bad(
            f"History seal {seal_id} is filed for key {_js_string(retired_key_id)} and signs the retirement of "
            f"{subject_kid}."
        )
    if side_tree_size is not _ABSENT and not (
        isinstance(side_tree_size, (int, float))
        and not isinstance(side_tree_size, bool)
        and side_tree_size == payload.tree_size
    ):
        return bad(
            f"History seal {seal_id}'s treeSize is {_js_string(side_tree_size)} beside it and "
            f"{payload.tree_size} signed."
        )
    if side_root_hash is not _ABSENT and (
        not isinstance(side_root_hash, str) or side_root_hash.lower() != payload.root
    ):
        return bad(f"History seal {seal_id}'s rootHash differs from the root it signs.")

    # The retired key: the one the artifact holds under that id, and a classical one.
    subject = keys.entry(subject_kid)
    if subject is not None and _spki_digest(subject.spki_base64) != payload.subject.spki_sha256:
        return bad(
            f"History seal {seal_id} names key {subject_kid} with another fingerprint than the key this "
            f"artifact carries under that id."
        )
    if payload.subject.alg.startswith("ML-DSA") or (subject is not None and is_post_quantum_key(subject.spki_base64)):
        return bad(
            f"History seal {seal_id} seals {subject_kid}, an ML-DSA key; a seal covers what an Ed25519, "
            f"ES256 or ES384 key signed."
        )

    # The closure the same retirement signed, bound both ways and signed by the same key.
    if payload.closure is None:
        return bad(f"History seal {seal_id} names no closure, so nothing ties it to the retirement of {subject_kid}.")
    closure = next(
        (c for c in trust.closures.get(payload.subject.spki_sha256, []) if c.digest == payload.closure), None
    )
    if closure is None:
        return bad(
            f"History seal {seal_id} names a closure of {subject_kid} (payload digest {payload.closure[:16]}...) "
            f"that is not among the closures of that key this walk counts."
        )
    if (
        closure.history is None
        or closure.history.seal.lower() != seal_id.lower()
        or closure.history.root != payload.root
        or closure.history.tree_size != payload.tree_size
    ):
        return bad(
            f"History seal {seal_id} names a closure of {subject_kid} that does not name this seal, its root and "
            f"its tree size back."
        )
    if closure.endorser_key_id != signing_key_id:
        return bad(
            f"History seal {seal_id} is signed by {signing_key_id}, and the closure it names is signed by "
            f"{closure.endorser_key_id}; one retirement signs both with one key."
        )
    if closure.retired_at != payload.subject.retired_at:
        return bad(
            f"History seal {seal_id} dates {subject_kid}'s retirement {payload.subject.retired_at}, and the "
            f"closure it names dates it {closure.retired_at}."
        )

    key = keys.entry(signing_key_id)
    if key is None:
        return bad(f"No public key is available for history seal {seal_id}'s signing key {signing_key_id}.")
    # An ML-DSA key this host refused to load is a host refusal, as it is for
    # an entry's key, not a key of another type.
    algorithm = _resolve_key_algorithm(key.spki_base64)
    if algorithm == "unparseable":
        algorithm = _runtime_refused_key(key.spki_base64) or algorithm
    if not isinstance(algorithm, KeyAlgorithm) or not algorithm.name.startswith("ML-DSA"):
        return bad(
            f"History seal {seal_id} is signed by {signing_key_id}, which is not an ML-DSA key; only an ML-DSA "
            f"signature seals what classical keys signed."
        )
    # Checks that need no computation run before this host's capability or the
    # key's undecided trust is asked, so they read the same on every host.
    if algorithm.verifiable:
        if sign1.alg is None or sign1.alg != _STATEMENT_COSE_ALG.get(algorithm.name):
            return bad(
                f"History seal {seal_id}'s protected-header alg is not the one key {signing_key_id} "
                f"({algorithm.name}) signs under."
            )
        if _signature_precheck(algorithm, sign1.signature) is not None:
            return bad(
                f"History seal {seal_id}'s signature is not a signature under key {signing_key_id} "
                f"({algorithm.name}): all zero, or not {algorithm.signature_length} bytes."
            )
    # Inside the counterfactual rerun a check this host refused counts as
    # verified (see agledger.verify._host_refusal); everything else still runs.
    assumed = algorithm.verifiable and not _runtime_can_compute(algorithm) and host_refused(algorithm.name)
    if key.trust == "undecided" or not algorithm.verifiable or (not _runtime_can_compute(algorithm) and not assumed):
        return verdict(
            "unsupported",
            f"History seal {seal_id}'s key {signing_key_id} "
            f"{_unsupported_algorithm_clause(signing_key_id, key.spki_base64)}",
            payload,
        )
    if key.trust != "anchored":
        return bad(
            f"History seal {seal_id}'s key {signing_key_id} is not linked by any signed key statement to a pinned "
            f"trust anchor."
        )
    written_at: object = None if created_at is _ABSENT else created_at
    placed = place_in_key_window(signing_key_id, key, written_at, f"History seal {seal_id}")
    if placed.placement != "inside":
        return bad(
            placed.detail
            if placed.detail is not None
            else f"History seal {seal_id} was written outside key {signing_key_id}'s window."
        )
    if not assumed and not verify_spki_signature(
        key.spki_base64, _sig_structure(sign1.protected_bstr, sign1.payload_bstr), sign1.signature
    ):
        return bad(f"History seal {seal_id}'s signature does not verify under key {signing_key_id}.")
    return verdict(
        "ok",
        f"History seal {seal_id} verifies under key {signing_key_id} and seals what {subject_kid} signed until "
        f"{payload.subject.retired_at}.",
        payload,
    )


@dataclass(frozen=True)
class HistorySealCover:
    """How the seals of an artifact cover one classical signing key.

    - ``sealed``: ``seal`` covers it.
    - ``invalid``: its own seal does not hold (``detail`` says why).
    - ``unsupported``: its own seal's key is one this host cannot compute.
    - ``unsealed``: no seal covers it (``detail`` says what would seal it).
    """

    state: Literal["sealed", "invalid", "unsupported", "unsealed"]
    seal: HistorySealVerdict | None = None
    detail: str | None = None


class HistorySealPlan:
    """The seals of one artifact, judged, and which seal covers which key."""

    seals: dict[str, HistorySealVerdict]
    """Every seal the artifact carries, judged, by id (lowercase)."""

    def __init__(self, seals: dict[str, HistorySealVerdict], keys: KeyCache, applies: bool) -> None:
        self.seals = seals
        self._keys = keys
        self._applies = applies
        # Seals that hold, earliest retirement first: the order a key with no
        # seal of its own is matched against.
        self._holding = sorted(
            (v for v in seals.values() if v.state == "ok" and v.subject_retired_at is not None),
            key=lambda v: instant_ms(v.subject_retired_at) or 0,
        )
        self._cache: dict[str, HistorySealCover | None] = {}

    def cover_of(self, key_id: str) -> HistorySealCover | None:
        """How a signing key's entries are covered, or ``None`` when the key is
        held to no seal: an ML-DSA key, an unknown key, or any key on a walk
        that trusts no ML-DSA key."""
        if key_id not in self._cache:
            self._cache[key_id] = self._decide(key_id)
        return self._cache[key_id]

    def _decide(self, key_id: str) -> HistorySealCover | None:
        key = self._keys.entry(key_id)
        if not self._applies or key is None or key.trust != "anchored":
            return None
        algorithm = _resolve_key_algorithm(key.spki_base64)
        if not isinstance(algorithm, KeyAlgorithm) or is_post_quantum_key(key.spki_base64):
            return None
        own = [v for v in self.seals.values() if v.subject_key_id == key_id]
        own_ok = next((v for v in own if v.state == "ok"), None)
        if own_ok is not None:
            return HistorySealCover("sealed", seal=own_ok)
        own_bad = next((v for v in own if v.state == "invalid"), own[0] if own else None)
        if own_bad is not None:
            return HistorySealCover(
                "unsupported" if own_bad.state == "unsupported" else "invalid", detail=own_bad.detail
            )
        retired_at: object = key.retired_at
        if not isinstance(retired_at, str) or retired_at == "":
            return HistorySealCover(
                "unsealed",
                detail=(
                    f"Key {key_id} ({algorithm.name}) has no retirement signed by an ML-DSA key and no history "
                    f"seal. Until it is retired from a process that signs with ML-DSA, what it signed rests on its "
                    f"{algorithm.name} signatures alone. Retire it on the Server and take the export again."
                ),
            )
        retired = instant_ms(retired_at)
        later = (
            None
            if retired is None
            else next((v for v in self._holding if (instant_ms(v.subject_retired_at) or 0) >= retired), None)
        )
        if later is not None:
            return HistorySealCover("sealed", seal=later)
        return HistorySealCover(
            "unsealed",
            detail=(
                f"Key {key_id} ({algorithm.name}) was retired {retired_at}, and this artifact carries no history "
                f"seal written at or after that. What it signed rests on its {algorithm.name} signatures alone."
            ),
        )


def plan_history_seals(
    seals: Iterable[HistorySealInput | Mapping[str, Any]], keys: KeyCache, trust: KeyTrust | None
) -> HistorySealPlan:
    """Judge the seals an artifact carries and decide which one covers each
    classical key. ``trust`` is the key walk; ``None`` (no ``trust_anchors``)
    holds no key to any seal. A seal listed twice under one id with different
    bytes is ``invalid``."""
    judged: dict[str, HistorySealVerdict] = {}
    bytes_of: dict[str, str] = {}
    if trust is not None:
        for seal in seals:
            v = judge_history_seal(seal, keys, trust)
            seal_id = v.id.lower()
            raw = _seal_fields(seal)[3]
            shown = (
                raw
                if isinstance(raw, str)
                else base64.b64encode(bytes(raw)).decode()
                if isinstance(raw, (bytes, bytearray))
                else ""
            )
            if seal_id in judged and bytes_of.get(seal_id) != shown:
                judged[seal_id] = replace(
                    v, state="invalid", detail=f"History seal {v.id} is listed twice with different bytes."
                )
            elif seal_id not in judged:
                judged[seal_id] = v
                bytes_of[seal_id] = shown
    applies = trust is not None and any(
        k.trust == "anchored" and is_post_quantum_key(k.spki_base64) for _, k in keys.items()
    )
    return HistorySealPlan(judged, keys, applies)


@dataclass(frozen=True)
class HistorySealLeaf:
    """One chain's leaf in one seal: ``ok`` once its proof reaches the signed
    root (with the position and entry hash it names), ``missing`` when the
    artifact carries no proof for the chain, ``invalid`` with ``detail``."""

    state: Literal["ok", "missing", "invalid"]
    chain_position: int | None = None
    entry_hash: str | None = None
    detail: str | None = None


def resolve_history_seal_leaf(
    seal: HistorySealVerdict, chain_key: str, proof: Mapping[str, Any] | None
) -> HistorySealLeaf:
    """Resolve a chain's leaf in a seal whose verdict is ``ok``: the proof
    (``{leaf: {chainKey, chainPosition, entryHash}, leafIndex, auditPath}``)
    must be for this chain and reach the signed root. ``proof`` is ``None``
    when the artifact carries none for this chain (the seal has no leaf for
    it)."""
    if proof is None:
        return HistorySealLeaf("missing")

    def bad(detail: str) -> HistorySealLeaf:
        return HistorySealLeaf("invalid", detail=detail)

    leaf: object = proof.get("leaf", _ABSENT) if isinstance(proof, Mapping) else _ABSENT  # pyright: ignore[reportUnnecessaryIsInstance]
    if not isinstance(proof, Mapping) or not isinstance(leaf, (Mapping, list)):  # pyright: ignore[reportUnnecessaryIsInstance]
        return bad(f"History seal {seal.id}'s proof is not {{ leaf, leafIndex, auditPath }}.")
    lm: Mapping[str, object] = cast("Mapping[str, object]", leaf) if isinstance(leaf, Mapping) else {}
    named: object = lm.get("chainKey", _ABSENT)
    chain_position: object = lm.get("chainPosition", _ABSENT)
    entry_hash: object = lm.get("entryHash", _ABSENT)
    if not isinstance(named, str) or named.lower() != chain_key.lower():
        return bad(f"History seal {seal.id}'s proof is for chain {_js_string(named)}, not this chain ({chain_key}).")
    position = (
        _safe_integer(chain_position)
        if isinstance(chain_position, (int, float)) and not isinstance(chain_position, bool)
        else None
    )
    leaf_bytes = (
        batch_leaf_bytes(named.lower(), chain_position, entry_hash)
        if position is not None and isinstance(entry_hash, str)
        else None
    )
    if leaf_bytes is None or position is None or not isinstance(entry_hash, str):
        return bad(
            f"History seal {seal.id}'s leaf for this chain is not a chain key, a position and a 64-character "
            f"lowercase hex entry hash."
        )
    if seal.tree_size is None or seal.root is None:
        return bad(f"History seal {seal.id} carries no signed tree size or root.")
    raw_index: object = proof.get("leafIndex", _ABSENT)
    leaf_index = _safe_integer(raw_index) if raw_index is not _ABSENT else None
    if leaf_index is None or leaf_index < 0 or leaf_index >= seal.tree_size:
        return bad(
            f"History seal {seal.id}'s proof names leaf {_js_string(raw_index)}, outside the {seal.tree_size} "
            f"leaves it signs."
        )
    hashes: object = proof.get("auditPath", _ABSENT)
    if not isinstance(hashes, list) or not all(
        isinstance(h, str) and _HEX64.fullmatch(h) is not None for h in cast("list[object]", hashes)
    ):
        return bad(f"History seal {seal.id}'s auditPath is not an array of 64-character lowercase hex hashes.")
    leaf_hash = hashlib.sha256(b"\x00" + leaf_bytes).hexdigest()
    if not verify_org_read_inclusion(leaf_hash, leaf_index, seal.tree_size, cast("list[str]", hashes), seal.root):
        return bad(f"History seal {seal.id}'s proof does not reach the root it signs from this chain's leaf.")
    return HistorySealLeaf("ok", chain_position=position, entry_hash=entry_hash)


class HistorySealCheck:
    """The per-entry seal check of one chain walk: after every other check an
    entry passed, an entry a classical key signed is held to the seal covering
    that key. This chain's leaf in each seal is resolved once: the proof must
    reach the signed root, and the entry this chain holds at the sealed
    position must be the one the leaf names. That second half is what binds
    the entries below the tip, through the hash chain, to the ML-DSA-signed
    root. Mirrors the ``historySeals`` and ``historySealProofs`` options of
    verify-core ``verifyChain``."""

    def __init__(
        self,
        plan: HistorySealPlan,
        proofs: Mapping[str, Mapping[str, Any] | None],
        chain_key: object,
        entries: Sequence[Mapping[str, Any]],
        counts: HistorySealCounts,
        start: int = 1,
        open_end: bool = False,
    ) -> None:
        self._plan = plan
        self._start = start
        self._open_end = open_end
        self._proofs = proofs
        self._chain_key = chain_key if isinstance(chain_key, str) else js_text(chain_key)
        self._entries = entries
        self._counts = counts
        self._leaves: dict[str, HistorySealLeaf] = {}

    def _leaf_of(self, seal: HistorySealVerdict) -> HistorySealLeaf:
        seal_id = seal.id.lower()
        known = self._leaves.get(seal_id)
        if known is not None:
            return known
        leaf = resolve_history_seal_leaf(seal, self._chain_key, self._proofs.get(seal_id))
        # A sealed tip below a run that starts above position 1, or above the
        # last entry of a run whose tip is not established, is outside the run:
        # there is nothing here to compare it with, and the caller reads such a
        # run as a slice of its chain.
        at = leaf.chain_position
        outside = (
            leaf.state == "ok"
            and at is not None
            and (at < self._start or (self._open_end and at - self._start >= len(self._entries)))
        )
        if leaf.state == "ok" and not outside:
            at = cast("int", leaf.chain_position)
            entry_hash = cast("str", leaf.entry_hash)
            if at - self._start >= len(self._entries):
                leaf = HistorySealLeaf(
                    "invalid",
                    detail=f"History seal {seal.id} seals this chain at position {at}, and the artifact carries "
                    f"{len(self._entries)} entries: the sealed entry is not here to compare.",
                )
            else:
                tip_hash = chain_row(self._entries[at - self._start]).payload_hash
                if not isinstance(tip_hash, str) or tip_hash != entry_hash:
                    leaf = HistorySealLeaf(
                        "invalid",
                        detail=f"History seal {seal.id} seals this chain at position {at} with entry hash "
                        f"{entry_hash[:16]}..., and the entry at that position hashes to {js_text(tip_hash)[:16]}...",
                    )
        self._leaves[seal_id] = leaf
        return leaf

    def check(
        self, signing_key_id: object, position: int, result: EntryVerificationResult, applied: set[str] | None
    ) -> EntryVerificationResult:
        """``result`` held to the seal covering ``signing_key_id``; unchanged
        when the entry already failed, is accounted for, or its key is held to
        no seal. ``position`` is where the walk expects the entry."""
        if not result.valid or result.accounted is not None or not isinstance(signing_key_id, str):
            return result
        cover = self._plan.cover_of(signing_key_id)
        if cover is None:
            return result
        if applied is not None:
            applied.add("history_seal")

        def failed(code: FailureCode, detail: str) -> EntryVerificationResult:
            return EntryVerificationResult(
                position=result.position,
                valid=False,
                code=code,
                detail=detail,
                signature=result.signature,
                key_source=result.key_source,
                batched=True if result.batched is True else None,
            )

        if cover.state == "unsealed":
            self._counts.unsealed += 1
            if not any(k.key_id == signing_key_id for k in self._counts.unsealed_keys):
                self._counts.unsealed_keys.append(UnsealedKey(signing_key_id, cover.detail or ""))
            return replace(result, history_seal="unsealed")
        if cover.state == "unsupported":
            return failed("CHAIN_UNSUPPORTED_ALGORITHM", cover.detail or "")
        if cover.state == "invalid":
            return failed("HISTORY_SEAL_INVALID", cover.detail or "")
        seal = cast("HistorySealVerdict", cover.seal)
        leaf = self._leaf_of(seal)
        if leaf.state == "missing":
            return failed(
                "HISTORY_SEAL_MISSING_CHAIN",
                f"Entry is signed by key {signing_key_id}, and history seal {seal.id}, which covers that key, has "
                f"no leaf for this chain.",
            )
        if leaf.state == "invalid":
            return failed("HISTORY_SEAL_INVALID", leaf.detail or "")
        sealed_at = cast("int", leaf.chain_position)
        if position > sealed_at:
            return failed(
                "HISTORY_SEAL_EXCEEDED",
                f"Entry at position {position} is signed by key {signing_key_id}, and history seal {seal.id}, "
                f"which covers that key, sealed this chain at position {sealed_at}.",
            )
        self._counts.sealed += 1
        return replace(result, history_seal="sealed")
