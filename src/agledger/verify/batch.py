"""The batched signing cadence: an entry that carries no signature of its own
and is attested by a signed batch head.

A Server on the batched cadence writes a record-chain or schema-chain entry
hash-chained as always, with the batch marker in its protected header (label
:data:`BATCH_MARKER_LABEL`, value 1) and an empty signature. The marker is
inside the protected header, so the entry's ``payloadHash`` covers it. A batch
head then signs an RFC 9162 Merkle root over the leaves of the entries it
covers. An entry is verified by its leaf, an inclusion proof from that leaf to
the head's root, and the head's signature (see
:func:`agledger.verify.batch_head.judge_batch_head`). The platform-ops chain
is never batched.

A leaf is 56 bytes (:data:`BATCH_LEAF_FORMAT`): the chain key's 16 uuid bytes,
the entry's chain position as a big-endian u64, and the entry's
``payloadHash`` as 32 bytes. The chain key of a record chain is the record id.

Mirrors ``batch.ts`` in ``@agledger/verify-core``: the same checks, in the
same order, with the same detail strings.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast

import cbor2

from agledger.verify.cbor_strict import check_strict

if TYPE_CHECKING:
    from agledger.verify.verify_export import KeySource

#: Protected-header label of the batch marker. Its value is 1.
BATCH_MARKER_LABEL = -65541
#: Content type of a batch head's COSE_Sign1 (protected header label 3).
BATCH_HEAD_CTY = "application/vnd.agledger.batch-head+cbor"
#: The leaf format a batch head names in its signed payload.
BATCH_LEAF_FORMAT = "chain-key-uuid16.position-u64be.entry-sha256"
#: How long the Server lets a batched entry wait for its head before its scan
#: reports it. An entry no head covers yet is pending inside this, and
#: BATCH_UNATTESTED past it.
BATCH_PENDING_GRACE_SECONDS = 300

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_SAFE_INTEGER = 2**53 - 1


def is_batched_protected_header(protected_bstr: bytes) -> bool:
    """Whether a protected header carries the batch marker; ``False`` on any
    structural failure."""
    try:
        check_strict(protected_bstr)
        header: object = cbor2.CBORDecoder(io.BytesIO(protected_bstr)).decode()
    except Exception:
        return False
    if not isinstance(header, Mapping):
        return False
    marker: object = cast("Mapping[object, object]", header).get(BATCH_MARKER_LABEL)
    return isinstance(marker, (int, float)) and not isinstance(marker, bool) and marker == 1


def _safe_integer(value: object) -> int | None:
    """``value`` where JavaScript's ``Number.isSafeInteger`` holds for it."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if abs(value) <= _MAX_SAFE_INTEGER else None
    if isinstance(value, float) and value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER:
        return int(value)
    return None


def batch_leaf_bytes(chain_key: object, chain_position: object, entry_hash: object) -> bytes | None:
    """The 56 leaf bytes for one entry, or ``None`` when the chain key is not a
    uuid, the position is not a positive safe integer, or the hash is not 64
    lowercase hex characters."""
    if not isinstance(chain_key, str) or _UUID.fullmatch(chain_key) is None:
        return None
    position = _safe_integer(chain_position)
    if position is None or position < 1:
        return None
    if not isinstance(entry_hash, str) or _HEX64.fullmatch(entry_hash) is None:
        return None
    return bytes.fromhex(chain_key.replace("-", "")) + position.to_bytes(8, "big") + bytes.fromhex(entry_hash)


@dataclass(frozen=True)
class BatchProofInput:
    """The inclusion proof an artifact carries for one batched entry: an
    export's ``entries[].integrity.batch``, or a dump's
    ``vault_batch_leaves.ndjson`` row. :func:`check_batch_proof` also takes the
    export's own ``{batchId, leafIndex, treeSize, auditPath}`` mapping."""

    #: The head that covers the entry.
    batch_id: str
    leaf_index: int
    tree_size: int
    #: Lowercase hex node hashes, leaf to root.
    audit_path: Sequence[str]
    #: The entry hash the artifact's leaf row names (a dump's ``entry_hash``).
    #: An export carries none: the leaf is derived from the entry itself.
    entry_hash: str | None = None


#: What :class:`BatchHeadVerdict` ``state`` can be.
BatchHeadState = Literal["ok", "accounted", "unsupported", "invalid"]


@dataclass(frozen=True)
class BatchHeadVerdict:
    """What the verifier concluded about one batch head (see
    :func:`agledger.verify.batch_head.judge_batch_head`).

    - ``ok``: the head's signature verifies under a key the walk accepts,
      inside that key's window at the head's write time, and its signed
      payload is a head for the id it is filed under.
    - ``accounted``: it verifies in every respect under a key
      ``distrusted_keys`` names, written in the span that entry and the trusted
      retirement of the key account for. It attests nothing; the entries it
      covers are listed.
    - ``unsupported``: its key commits to an algorithm this host cannot
      compute. Not verified, and not tamper evidence.
    - ``invalid``: anything else.
    """

    id: str
    state: BatchHeadState
    detail: str
    #: The signed tree size; ``None`` when the payload did not decode.
    tree_size: int | None
    #: The signed root (lowercase hex); ``None`` when the payload did not decode.
    root: str | None
    signing_key_id: str | None
    key_source: KeySource | None = None


#: Batch heads by id (lowercase), as the chain walk reads them.
BatchHeadRegistry = Mapping[str, BatchHeadVerdict]

_ABSENT: Any = object()


def _shown(value: object) -> str:
    """``String(value)`` for the JSON values a proof carries."""
    if value is _ABSENT:
        return "undefined"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _json_shown(value: object) -> str:
    """``JSON.stringify(value)`` for a JSON value; ``undefined`` for anything
    else (a member the source does not carry)."""
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return "undefined"


def _proof_fields(proof: BatchProofInput | Mapping[str, Any]) -> tuple[object, object, object, object]:
    """``(leafIndex, treeSize, auditPath, entryHash)``, with ``_ABSENT`` for a
    member the proof does not carry."""
    if isinstance(proof, BatchProofInput):
        return (
            proof.leaf_index,
            proof.tree_size,
            proof.audit_path,
            _ABSENT if proof.entry_hash is None else proof.entry_hash,
        )
    return (
        proof.get("leafIndex", _ABSENT),
        proof.get("treeSize", _ABSENT),
        proof.get("auditPath", _ABSENT),
        proof.get("entryHash", _ABSENT),
    )


def check_batch_proof(
    chain_key: object,
    chain_position: int,
    payload_hash: str,
    proof: BatchProofInput | Mapping[str, Any],
    head: BatchHeadVerdict,
) -> str | None:
    """Check one entry's inclusion proof against a head whose verdict is
    ``ok`` or ``accounted``. Returns ``None`` when the proof reaches the signed
    root from the entry's own leaf, else what is wrong with it."""
    if head.tree_size is None or head.root is None:
        return f"Batch head {head.id} carries no signed tree size or root."
    raw_index, raw_size, hashes, entry_hash = _proof_fields(proof)
    if entry_hash is not _ABSENT and entry_hash != payload_hash:
        return (
            f"The batch leaf for this entry names entry hash {_shown(entry_hash)[:16]}..., "
            f"and the entry's payloadHash is {payload_hash[:16]}..."
        )
    leaf = batch_leaf_bytes(chain_key, chain_position, payload_hash)
    if leaf is None:
        return f"No batch leaf can be built for chain key {_json_shown(chain_key)} at position {chain_position}."
    leaf_index = _safe_integer(raw_index)
    tree_size = _safe_integer(raw_size)
    if leaf_index is None or tree_size is None or leaf_index < 0:
        return "The batch proof carries a leafIndex or treeSize that is not a non-negative integer."
    if tree_size != head.tree_size:
        return f"The batch proof is for a tree of {tree_size} leaves, and head {head.id} signs {head.tree_size}."
    if leaf_index >= head.tree_size:
        return f"The batch proof names leaf {leaf_index}, past the {head.tree_size} leaves head {head.id} signs."
    if not isinstance(hashes, (list, tuple)) or not all(
        isinstance(h, str) and _HEX64.fullmatch(h) is not None for h in cast("Sequence[object]", hashes)
    ):
        return "The batch proof's auditPath is not an array of 64-character lowercase hex hashes."
    # Imported here: verify_export imports this module.
    from agledger.verify.verify_export import verify_org_read_inclusion

    leaf_hash = hashlib.sha256(b"\x00" + leaf).hexdigest()
    path = [cast("str", h) for h in cast("Sequence[object]", hashes)]
    if not verify_org_read_inclusion(leaf_hash, leaf_index, tree_size, path, head.root):
        return (
            f"The batch proof does not reach the root head {head.id} signs from this entry's leaf "
            f"(chain key, position {chain_position}, payloadHash)."
        )
    return None
