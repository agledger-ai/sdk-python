"""The history seal in a dump: ``vault_history_seals.ndjson`` (one row per
seal) and ``vault_history_seal_leaves.ndjson`` (one row per in-scope chain
leaf, with its RFC 9162 inclusion path). When a Server retires an Ed25519,
ES256 or ES384 vault key from a process that signs with ML-DSA, it writes one
seal: an ML-DSA signature over a Merkle root with one leaf per chain, each that
chain's tip at the retirement. On a walk that reaches an ML-DSA key, every
entry a classical key signed is held to the seal covering that key;
:class:`~agledger.verify.history_seal.HistorySealCheck` does that, and this
module hands it the two files.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, cast

from agledger.verify.dump_batches import batch_chain_key
from agledger.verify.failures import FailureCode
from agledger.verify.history_seal import (
    _ABSENT,  # pyright: ignore[reportPrivateUsage]
    HistorySealLeaf,
    HistorySealPlan,
    HistorySealVerdict,
    plan_history_seals,
    resolve_history_seal_leaf,
)
from agledger.verify.key_statements import KeyTrust
from agledger.verify.types import DumpRow
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    KeyCache,
    js_text,
)

__all__ = ["DumpHistorySeals", "SealStanding", "seal_standing"]

_HEX64 = re.compile(r"[0-9a-f]{64}")

#: A seal row's columns, as the seal input names them.
_SEAL_COLUMNS = (
    ("id", "id"),
    ("retired_key_id", "retiredKeyId"),
    ("signing_key_id", "signingKeyId"),
    ("cose_sign1", "coseSign1"),
    ("created_at", "createdAt"),
    ("tree_size", "treeSize"),
    ("root_hash", "rootHash"),
)


@dataclass(frozen=True)
class _HeldLeaf:
    """A leaf row held small: the path as bytes, or ``None`` when the row's
    path is not hex hashes."""

    chain_key: str
    chain_position: object
    entry_hash: str
    leaf_index: object
    path: bytes | None


class DumpHistorySeals:
    """The dump's history seals, judged once against the key walk, and their
    leaves by chain. Leaves are held until their chain is walked and released
    after, as batch leaves are. With no walk (``trust`` ``None``), nothing is
    held to a seal, so no leaf is kept."""

    plan: HistorySealPlan
    """Every seal judged, and which seal covers which classical key."""
    seal_count: int
    """Rows in ``vault_history_seals.ndjson``."""

    def __init__(
        self, seals: Iterable[DumpRow], leaves: Iterable[DumpRow], keys: KeyCache, trust: KeyTrust | None
    ) -> None:
        seal_rows = [cast("Mapping[str, Any]", s) for s in seals]
        self.seal_count = len(seal_rows)
        self.plan = plan_history_seals(
            [
                {name: s[column] for column, name in _SEAL_COLUMNS if column in s}
                for s in seal_rows
                if isinstance(s, Mapping)  # pyright: ignore[reportUnnecessaryIsInstance]
            ],
            keys,
            trust,
        )
        self._leaves: dict[str, dict[str, _HeldLeaf]] = {}
        if trust is None:
            return
        for leaf in leaves:
            if not isinstance(leaf, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
                continue
            chain_key = leaf.get("chain_key")
            seal_id = leaf.get("seal_id")
            if not isinstance(chain_key, str) or not isinstance(seal_id, str):
                continue
            held = self._leaves.setdefault(chain_key.lower(), {})
            # The Server writes one leaf per chain per seal. Where a dump lists
            # two, the first stands; it has to verify like any other.
            if seal_id.lower() not in held:
                path: object = leaf.get("audit_path")
                hashes = cast("list[object]", path) if isinstance(path, list) else None
                held[seal_id.lower()] = _HeldLeaf(
                    chain_key=chain_key,
                    chain_position=leaf.get("chain_position"),
                    entry_hash=js_text(leaf["entry_hash"] if "entry_hash" in leaf else _UNDEFINED),
                    leaf_index=leaf["leaf_index"] if "leaf_index" in leaf else _ABSENT,
                    path=bytes.fromhex("".join(cast("list[str]", hashes)))
                    if hashes is not None and all(isinstance(x, str) and _HEX64.fullmatch(x) for x in hashes)
                    else None,
                )

    def proofs_for(self, dump_chain_key: str) -> dict[str, Mapping[str, Any] | None]:
        """One chain's inclusion proof in each seal that has a leaf for it, by
        seal id (lowercase), in the shape an export's ``historySeals[].proof``
        takes."""
        out: dict[str, Mapping[str, Any] | None] = {}
        for seal_id, leaf in self._leaves.get(batch_chain_key(dump_chain_key).lower(), {}).items():
            # Not hex hashes: the leaf check refuses the proof and says so.
            audit_path = (
                [""] if leaf.path is None else [leaf.path[i : i + 32].hex() for i in range(0, len(leaf.path), 32)]
            )
            out[seal_id] = {
                "leaf": {
                    "chainKey": leaf.chain_key,
                    "chainPosition": leaf.chain_position,
                    "entryHash": leaf.entry_hash,
                },
                "leafIndex": leaf.leaf_index,
                "auditPath": audit_path,
            }
        return out

    def release(self, dump_chain_key: str) -> None:
        """Drop a chain's leaves once it has been walked."""
        self._leaves.pop(batch_chain_key(dump_chain_key).lower(), None)


@dataclass(frozen=True)
class SealStanding:
    """Where a row a classical key signed stands against the seal covering
    that key: ``sealed``, ``unsealed`` (``detail`` says what would seal the
    key) or ``failed`` (``code`` and ``detail``)."""

    state: Literal["sealed", "unsealed", "failed"]
    code: FailureCode | None = None
    detail: str | None = None


def seal_standing(
    plan: HistorySealPlan,
    key_id: str,
    chain_key: str,
    proofs: Mapping[str, Mapping[str, Any] | None],
    position: int,
    tip_hash_at: Callable[[int], object],
    what: str,
) -> SealStanding | None:
    """Where a row a classical key signed at ``position`` stands against the
    seal covering that key, for a row the chain walk does not hold itself (a
    vault checkpoint). ``tip_hash_at`` returns the hash of the chain's entry at
    a position, or ``_UNDEFINED`` when the dump holds none there. ``None`` when
    the key is held to no seal; otherwise worded as an entry's is."""
    cover = plan.cover_of(key_id)
    if cover is None:
        return None
    if cover.state == "unsealed":
        return SealStanding("unsealed", detail=cover.detail)
    if cover.state == "unsupported":
        return SealStanding("failed", "CHAIN_UNSUPPORTED_ALGORITHM", cover.detail)
    if cover.state == "invalid":
        return SealStanding("failed", "HISTORY_SEAL_INVALID", cover.detail)
    seal = cast("HistorySealVerdict", cover.seal)
    leaf = resolve_history_seal_leaf(seal, chain_key, proofs.get(seal.id.lower()))
    if leaf.state == "ok":
        at = cast("int", leaf.chain_position)
        entry_hash = cast("str", leaf.entry_hash)
        tip = tip_hash_at(at)
        if tip is _UNDEFINED:
            leaf = HistorySealLeaf(
                "invalid",
                detail=f"History seal {seal.id} seals this chain at position {at}, and the dump holds no entry there "
                "to compare.",
            )
        elif tip != entry_hash:
            leaf = HistorySealLeaf(
                "invalid",
                detail=f"History seal {seal.id} seals this chain at position {at} with entry hash "
                f"{entry_hash[:16]}..., and the entry at that position hashes to {js_text(tip)[:16]}...",
            )
    if leaf.state == "missing":
        return SealStanding(
            "failed",
            "HISTORY_SEAL_MISSING_CHAIN",
            f"{what} is signed by key {key_id}, and history seal {seal.id}, which covers that key, has no leaf for "
            "this chain.",
        )
    if leaf.state == "invalid":
        return SealStanding("failed", "HISTORY_SEAL_INVALID", leaf.detail)
    sealed_at = cast("int", leaf.chain_position)
    if position > sealed_at:
        return SealStanding(
            "failed",
            "HISTORY_SEAL_EXCEEDED",
            f"{what} at position {position} is signed by key {key_id}, and history seal {seal.id}, which covers "
            f"that key, sealed this chain at position {sealed_at}.",
        )
    return SealStanding("sealed")
