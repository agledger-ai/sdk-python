"""Verifying a signed batch head (see :mod:`agledger.verify.batch` for the cadence).

A head is one COSE_Sign1 under a vault key, in the key-statement envelope:
protected header ``{1: alg, 3: cty, 4: kid}`` with ``cty`` =
:data:`~agledger.verify.batch.BATCH_HEAD_CTY`, signed over the RFC 9052
``Sig_structure`` with an empty external_aad. Its payload is a
deterministic-CBOR map of exactly seven members:

    typ       ``batch-head``
    iss       the Server's issuer URL (informational)
    batch     the head's id (a uuid string)
    treeSize  how many leaves the root covers
    root      bstr of 32 bytes: the RFC 9162 root over the leaves in index order
    leaf      the leaf format, :data:`~agledger.verify.batch.BATCH_LEAF_FORMAT`
    iat       epoch seconds, informational

The head's key can differ from the key the entries it covers name. It is
resolved, anchored and held to its window like an entry's key, at the head's
own write time.

Mirrors ``batch-head.ts`` in ``@agledger/verify-core``: the same checks, in the
same order, with the same detail strings.
"""

from __future__ import annotations

import base64
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any, cast

import cbor2

from agledger.verify._host_refusal import host_refused
from agledger.verify.batch import (
    BATCH_HEAD_CTY,
    BATCH_LEAF_FORMAT,
    BatchHeadRegistry,
    BatchHeadState,
    BatchHeadVerdict,
    _json_shown,  # pyright: ignore[reportPrivateUsage]
    _shown,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.key_statements import (
    _STATEMENT_COSE_ALG,  # pyright: ignore[reportPrivateUsage]
    _decode_sign1,  # pyright: ignore[reportPrivateUsage]
    _get,  # pyright: ignore[reportPrivateUsage]
    _loads_whole,  # pyright: ignore[reportPrivateUsage]
    _sig_structure,  # pyright: ignore[reportPrivateUsage]
    cbor_plain,
)
from agledger.verify.verify_export import (
    KeyAlgorithm,
    KeyCache,
    _resolve_key_algorithm,  # pyright: ignore[reportPrivateUsage]
    _runtime_can_compute,  # pyright: ignore[reportPrivateUsage]
    _runtime_refused_key,  # pyright: ignore[reportPrivateUsage]
    _signature_precheck,  # pyright: ignore[reportPrivateUsage]
    _unsupported_algorithm_clause,  # pyright: ignore[reportPrivateUsage]
    _verify_signature_bytes,  # pyright: ignore[reportPrivateUsage]
    distrust_accounts,
    place_in_key_window,
)

_MAX_SAFE_INTEGER = 2**53 - 1
_ABSENT: Any = object()


@dataclass(frozen=True)
class BatchHeadInput:
    """A batch head as an artifact carries it. :func:`judge_batch_head` also
    takes an export's ``exportMetadata.batchHeads[]`` mapping
    (``{id, signingKeyId, coseSign1, createdAt}``) as it is."""

    #: The head's id: an export's ``batchHeads[].id``, a dump row's ``id``.
    id: str
    signing_key_id: str
    #: The signed head, base64 or bytes.
    cose_sign1: str | bytes
    #: When the Server stored the head: what its key's window is held to.
    created_at: str | None = None
    #: A dump row's ``tree_size`` column, bound to the signed ``treeSize`` when given.
    tree_size: int | None = None
    #: A dump row's ``root_hash`` column (lowercase hex), bound to the signed ``root`` when given.
    root_hash: str | None = None


@dataclass(frozen=True)
class _BatchHeadPayload:
    batch: str
    tree_size: int
    root: str
    leaf: str


def _decode_batch_head_payload(data: bytes) -> _BatchHeadPayload | None:
    """The payload, or ``None`` when the bytes are not the canonical encoding of a head."""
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
    typ, iss, batch, tree_size, root, leaf, iat = (
        _get(r, name) for name in ("typ", "iss", "batch", "treeSize", "root", "leaf", "iat")
    )
    if (
        typ != "batch-head"
        or not isinstance(iss, str)
        or not isinstance(batch, str)
        or not isinstance(tree_size, int)
        or isinstance(tree_size, bool)
        or tree_size < 0
        or tree_size > _MAX_SAFE_INTEGER
        or not isinstance(root, bytes)
        or len(root) != 32
        or not isinstance(leaf, str)
        or not isinstance(iat, int)
        or isinstance(iat, bool)
        or abs(iat) > _MAX_SAFE_INTEGER
        or len(r) != 7
    ):
        return None
    return _BatchHeadPayload(batch=batch, tree_size=tree_size, root=root.hex(), leaf=leaf)


def _head_fields(head: object) -> tuple[object, object, object, object, object, object]:
    """``(id, signingKeyId, coseSign1, createdAt, treeSize, rootHash)``, with
    ``_ABSENT`` for a member the head does not carry."""
    if isinstance(head, BatchHeadInput):
        return (
            head.id,
            head.signing_key_id,
            head.cose_sign1,
            head.created_at,
            _ABSENT if head.tree_size is None else head.tree_size,
            _ABSENT if head.root_hash is None else head.root_hash,
        )
    if isinstance(head, Mapping):
        m = cast("Mapping[str, object]", head)
        names = ("id", "signingKeyId", "coseSign1", "createdAt", "treeSize", "rootHash")
        a, b, c, d, e, f = (m[n] if n in m else _ABSENT for n in names)
        return a, b, c, d, e, f
    return _ABSENT, _ABSENT, _ABSENT, _ABSENT, _ABSENT, _ABSENT


def judge_batch_head(head: BatchHeadInput | Mapping[str, Any], keys: KeyCache) -> BatchHeadVerdict:
    """Judge one batch head against the keys the artifact's entries are
    verified with (after key trust is applied, when a walk ran). Never raises
    on a malformed head: it is ``invalid``, with the reason."""
    raw_id, raw_key_id, cose_sign1, created_at, column_tree_size, column_root_hash = _head_fields(head)
    head_id = raw_id if isinstance(raw_id, str) else ""
    signing_key_id = raw_key_id if isinstance(raw_key_id, str) else None
    written_at: object = None if created_at is _ABSENT else created_at

    def verdict(state: BatchHeadState, detail: str, payload: _BatchHeadPayload | None = None) -> BatchHeadVerdict:
        return BatchHeadVerdict(
            id=head_id,
            state=state,
            detail=detail,
            tree_size=payload.tree_size if payload is not None else None,
            root=payload.root if payload is not None else None,
            signing_key_id=signing_key_id,
        )

    if head_id == "" or signing_key_id is None:
        return verdict("invalid", "The batch head carries no id or no signingKeyId.")
    sign1 = _decode_sign1(cose_sign1)
    if sign1 is None:
        return verdict("invalid", f"Batch head {head_id} does not decode as a tagged COSE_Sign1.")
    if sign1.cty != BATCH_HEAD_CTY:
        return verdict(
            "invalid", f"Batch head {head_id} is not signed as a batch head (content type {_json_shown(sign1.cty)})."
        )
    payload = _decode_batch_head_payload(sign1.payload_bstr)
    if payload is None:
        return verdict("invalid", f"Batch head {head_id}'s payload does not decode as a batch head.")
    if sign1.kid != signing_key_id:
        return verdict(
            "invalid",
            f"Batch head {head_id} is filed under key {signing_key_id} and its signed kid is "
            f"{sign1.kid if sign1.kid is not None else 'absent'}.",
            payload,
        )
    if payload.batch.lower() != head_id.lower():
        return verdict("invalid", f"Batch head {head_id} signs the id {payload.batch}.", payload)
    if payload.leaf != BATCH_LEAF_FORMAT:
        return verdict(
            "invalid",
            f"Batch head {head_id} names the leaf format {_json_shown(payload.leaf)}; this verifier reads "
            f"{BATCH_LEAF_FORMAT}.",
            payload,
        )
    if column_tree_size is not _ABSENT and not (
        isinstance(column_tree_size, (int, float))
        and not isinstance(column_tree_size, bool)
        and column_tree_size == payload.tree_size
    ):
        return verdict(
            "invalid",
            f"Batch head {head_id}'s tree_size column is {_shown(column_tree_size)} and it signs {payload.tree_size}.",
            payload,
        )
    if column_root_hash is not _ABSENT and (
        not isinstance(column_root_hash, str) or column_root_hash.lower() != payload.root
    ):
        return verdict("invalid", f"Batch head {head_id}'s root_hash column differs from the root it signs.", payload)

    key = keys.entry(signing_key_id)
    if key is None:
        return verdict(
            "invalid", f"No public key is available for batch head {head_id}'s signing key {signing_key_id}.", payload
        )

    def with_key(state: BatchHeadState, detail: str) -> BatchHeadVerdict:
        return replace(verdict(state, detail, payload), key_source=key.source)

    # A key whose bytes declare Ed25519 or ML-DSA and that this host refused to
    # load is a host refusal, as it is for an entry's key, not a malformed key.
    algorithm = _resolve_key_algorithm(key.spki_base64)
    if algorithm == "unparseable":
        algorithm = _runtime_refused_key(key.spki_base64) or algorithm
    if not isinstance(algorithm, KeyAlgorithm):
        return with_key(
            "unsupported" if algorithm == "unrecognized" else "invalid",
            f"Batch head {head_id}'s key {signing_key_id} "
            f"{_unsupported_algorithm_clause(signing_key_id, key.spki_base64)}",
        )
    # Names compare without case, as they do for an entry's key.
    if key.algorithm is not None and key.algorithm.lower() != algorithm.name.lower():
        return with_key(
            "invalid",
            f"The key registry declares algorithm={key.algorithm} for key {signing_key_id}, but the key material "
            f"is {algorithm.name}.",
        )
    # Before the alg label: a key this build cannot compute is not verified,
    # and that is not tamper evidence, whatever label its head carries.
    if not algorithm.verifiable:
        return with_key(
            "unsupported",
            f"Batch head {head_id}'s key {signing_key_id} "
            f"{_unsupported_algorithm_clause(signing_key_id, key.spki_base64)}",
        )
    # Checks that need no computation run before this host's capability or the
    # key's undecided trust is asked, so they read the same on every host.
    expected_alg = _STATEMENT_COSE_ALG.get(algorithm.name)
    if sign1.alg is None or expected_alg is None or sign1.alg != expected_alg:
        return with_key(
            "invalid",
            f"Batch head {head_id}'s protected-header alg is not the one key {signing_key_id} "
            f"({algorithm.name}) signs under.",
        )
    if _signature_precheck(algorithm, sign1.signature) is not None:
        return with_key(
            "invalid",
            f"Batch head {head_id}'s signature is not a signature under key {signing_key_id} ({algorithm.name}): "
            f"all zero, or not {algorithm.signature_length} bytes.",
        )
    if key.trust == "undecided":
        return with_key(
            "unsupported",
            f"Batch head {head_id}'s key {signing_key_id} is linked to a pinned anchor only through a key statement "
            f"signed under an algorithm this host cannot compute, and "
            f"{_unsupported_algorithm_clause(signing_key_id, key.spki_base64)}",
        )
    # Inside the counterfactual rerun a check this host refused counts as
    # verified (see agledger.verify._host_refusal); everything else still runs.
    assumed = not _runtime_can_compute(algorithm) and host_refused(algorithm.name)
    if not _runtime_can_compute(algorithm) and not assumed:
        return with_key(
            "unsupported",
            f"Batch head {head_id}'s key {signing_key_id} "
            f"{_unsupported_algorithm_clause(signing_key_id, key.spki_base64)}",
        )
    # The distrust entry accounts for a head its key signed before a trusted
    # key retired it; the signature below still has to verify.
    accounted = distrust_accounts(key, written_at)
    if not accounted:
        if key.trust == "unanchored":
            return with_key(
                "invalid",
                f"Batch head {head_id}'s key {signing_key_id} is not linked by any signed key statement to a "
                f"pinned trust anchor.",
            )
        placed = place_in_key_window(signing_key_id, key, written_at, f"Batch head {head_id}")
        # `accounted` is what `distrust_accounts` answered above, so it cannot
        # be reached here; it is refused rather than read as inside the window.
        if placed.placement != "inside":
            return with_key(
                "invalid",
                placed.detail
                if placed.detail is not None
                else f"Batch head {head_id} was written outside key {signing_key_id}'s window.",
            )
    public_key = None if assumed else keys.public_key(signing_key_id)
    if not assumed and (
        public_key is None
        or _verify_signature_bytes(
            public_key, algorithm, _sig_structure(sign1.protected_bstr, sign1.payload_bstr), sign1.signature
        )
        != "ok"
    ):
        return with_key("invalid", f"Batch head {head_id}'s signature does not verify under key {signing_key_id}.")
    if accounted:
        return with_key(
            "accounted",
            f"Batch head {head_id} verifies under key {signing_key_id}, which distrustedKeys names, and was "
            f"written in the span that entry and the key's trusted retirement account for. It attests nothing.",
        )
    return with_key("ok", f"Batch head {head_id} verifies under key {signing_key_id}.")


def build_batch_head_registry(
    heads: Iterable[BatchHeadInput | Mapping[str, Any]], keys: KeyCache
) -> BatchHeadRegistry:
    """Judge every head an artifact carries and index them by id (lowercase).
    A head listed twice under one id with different bytes is ``invalid``:
    nothing says which one the entries mean."""
    out: dict[str, BatchHeadVerdict] = {}
    bytes_of: dict[str, str] = {}
    for head in heads:
        judged = judge_batch_head(head, keys)
        head_id = judged.id.lower()
        raw = _head_fields(head)[2]
        shown = (
            raw
            if isinstance(raw, str)
            else base64.b64encode(bytes(raw)).decode()
            if isinstance(raw, (bytes, bytearray))
            else ""
        )
        if head_id in out and bytes_of.get(head_id) != shown:
            out[head_id] = replace(
                judged, state="invalid", detail=f"Batch head {judged.id} is listed twice with different bytes."
            )
            continue
        if head_id not in out:
            out[head_id] = judged
            bytes_of[head_id] = shown
    return out
