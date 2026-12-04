"""The batched signing cadence in a dump: ``vault_batch_heads.ndjson`` (the
signed heads) and ``vault_batch_leaves.ndjson`` (one row per batched entry in
the dump's scope, with its RFC 9162 inclusion path). An entry that carries the
batch marker has an empty signature and is verified through its leaf and the
head the leaf names; :func:`~agledger.verify.verify_export.verify_entry` does
that, and this module hands it the two files. Mirrors ``@agledger/verify``
``batches.ts``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from agledger.verify.batch import (
    BATCH_PENDING_GRACE_SECONDS,
    BatchHeadRegistry,
    _safe_integer,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.batch_head import build_batch_head_registry
from agledger.verify.key_statements import rfc3339_ms
from agledger.verify.types import DumpRow
from agledger.verify.verify_export import (
    KeyCache,
    _iso_of_ms,  # pyright: ignore[reportPrivateUsage]
    js_text,
)

__all__ = ["DumpBatches", "batch_chain_key"]

_SCHEMA_CHAIN_PREFIX = "schema:"
_SCHEMA_CHECKPOINT_NAMESPACE = "agledger:schema-chain-checkpoint:v1"
_HEX64 = re.compile(r"[0-9a-f]{64}")
#: 0000-01-01T00:00:00Z, the earliest instant an RFC 3339 string can spell.
_YEAR_ZERO_MS = -62_167_219_200_000

#: A head row's columns, as the head input names them.
_HEAD_COLUMNS = (
    ("id", "id"),
    ("signing_key_id", "signingKeyId"),
    ("cose_sign1", "coseSign1"),
    ("created_at", "createdAt"),
    ("tree_size", "treeSize"),
    ("root_hash", "rootHash"),
)


def batch_chain_key(dump_chain_key: str) -> str:
    """The uuid a chain's batch leaves hash, from the chain key the dump groups
    its entries under. A record chain's key is its record id. A schema chain is
    grouped under ``schema:<orgId>`` and hashed under the uuid the Server
    derives from that org id, the same one its checkpoints are filed under."""
    if not dump_chain_key.startswith(_SCHEMA_CHAIN_PREFIX):
        return dump_chain_key
    org_id = dump_chain_key[len(_SCHEMA_CHAIN_PREFIX) :]
    raw = bytearray(hashlib.sha256(f"{_SCHEMA_CHECKPOINT_NAMESPACE}|{org_id}".encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x80
    raw[8] = (raw[8] & 0x3F) | 0x80
    h = raw.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


@dataclass(frozen=True)
class _HeldLeaf:
    """A leaf row held small: the path as bytes, or ``None`` when the row's
    path is not hex hashes."""

    batch_id: str
    leaf_index: object
    entry_hash: str
    path: bytes | None


class DumpBatches:
    """The dump's batch heads, judged once, and its leaves by chain. Leaves are
    held until their chain is walked and released after, so the peak is the
    leaves file in a compact form, not the rows as parsed."""

    heads: BatchHeadRegistry
    """Every head by id (lowercase), with what the verifier concluded about it."""
    head_count: int
    """Rows in ``vault_batch_heads.ndjson``."""
    pending_since: str | None
    """The instant from which a batched entry with no leaf reads as waiting for
    its head: 300 seconds before the newest head the dump carries that holds.
    The Server covers an entry within that time, so an older entry no head
    covers was left out. ``None`` when the dump carries no head that holds: an
    entry with the marker and no leaf then fails."""

    def __init__(self, heads: Iterable[DumpRow], leaves: Iterable[DumpRow], keys: KeyCache) -> None:
        head_rows = [cast("Mapping[str, Any]", h) for h in heads]
        self.head_count = len(head_rows)
        self.heads = build_batch_head_registry(
            [{name: h[column] for column, name in _HEAD_COLUMNS if column in h} for h in head_rows],
            keys,
        )
        self._tree_sizes: dict[str, int] = {}
        self._leaves: dict[str, dict[int, _HeldLeaf]] = {}
        newest: int | None = None
        for h in head_rows:
            raw_id = h.get("id")
            head_id = raw_id.lower() if isinstance(raw_id, str) else ""
            tree_size = _safe_integer(h.get("tree_size"))
            if tree_size is not None:
                self._tree_sizes[head_id] = tree_size
            verdict = self.heads.get(head_id)
            at = rfc3339_ms(h.get("created_at"))
            if verdict is not None and verdict.state in ("ok", "accounted") and at is not None:
                if newest is None or at > newest:
                    newest = at
        # A head dated so early that the grace starts before year 0000 dates nothing.
        grace_start = None if newest is None else newest - BATCH_PENDING_GRACE_SECONDS * 1000
        self.pending_since = None if grace_start is None or grace_start < _YEAR_ZERO_MS else _iso_of_ms(grace_start)
        for leaf in leaves:
            if not isinstance(leaf, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
                continue
            chain_key = leaf.get("chain_key")
            position = _safe_integer(leaf.get("chain_position"))
            if not isinstance(chain_key, str) or position is None:
                continue
            held = self._leaves.setdefault(chain_key.lower(), {})
            # The Server stores one leaf per entry. Where a dump lists two, the
            # first stands; it has to verify like any other.
            if position not in held:
                path: object = leaf.get("audit_path")
                hashes = cast("list[object]", path) if isinstance(path, list) else None
                held[position] = _HeldLeaf(
                    batch_id=js_text(leaf.get("batch_id")),
                    leaf_index=leaf.get("leaf_index"),
                    entry_hash=js_text(leaf.get("entry_hash")),
                    path=bytes.fromhex("".join(cast("list[str]", hashes)))
                    if hashes is not None and all(isinstance(x, str) and _HEX64.fullmatch(x) for x in hashes)
                    else None,
                )

    def proof_for(self, dump_chain_key: str, position: object) -> dict[str, Any] | None:
        """The inclusion proof the dump carries for one entry, in the shape an
        export's ``integrity.batch`` takes, or ``None`` when it lists no leaf
        for it."""
        at = _safe_integer(position)
        held = self._leaves.get(batch_chain_key(dump_chain_key).lower())
        leaf = held.get(at) if held is not None and at is not None else None
        if leaf is None:
            return None
        # Not hex hashes: verify_entry refuses the proof and says so.
        audit_path = (
            [""]
            if leaf.path is None
            else [leaf.path[i : i + 32].hex() for i in range(0, len(leaf.path), 32)]
        )
        return {
            "batchId": leaf.batch_id,
            "leafIndex": leaf.leaf_index,
            "treeSize": self._tree_sizes.get(leaf.batch_id.lower(), 0),
            "auditPath": audit_path,
            "entryHash": leaf.entry_hash,
        }

    def release(self, dump_chain_key: str) -> None:
        """Drop a chain's leaves once it has been walked."""
        self._leaves.pop(batch_chain_key(dump_chain_key).lower(), None)
