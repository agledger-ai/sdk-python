"""A dump held to the anchor bucket: each anchor document compared with the
chain it signs, and the dump's own acknowledgements of lost history (the
RESTORE_EPOCH entries of its platform-ops chain whose signatures and links the
walk verified) accounting for what they cover.

A dump carries no read time. With ``as_of``, anchors signed after it are
listed and not judged, as an export's ``anchorsJudgedThroughIat`` does; with
none, an anchor at or below a chain's last entry is judged (that entry was in
the dump) and one above it is listed as ``no_read_time``.

Mirrors ``@agledger/verify``'s ``dump-anchors.ts``."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from agledger.verify._base64 import b64decode_lenient
from agledger.verify.anchors import (
    AnchorChainView,
    AnchorCounts,
    AnchorDocumentInput,
    AnchorVerdict,
    RewindAcknowledgement,
    _is_safe_integer,  # pyright: ignore[reportPrivateUsage]
    _plain,  # pyright: ignore[reportPrivateUsage]
    _position_key,  # pyright: ignore[reportPrivateUsage]
    anchor_document_chain_key,
    compare_checkpoint_anchors,
    rewind_acknowledgement_of,
    unreadable_anchor_verdict,
)
from agledger.verify.dump_batches import batch_chain_key
from agledger.verify.history_seal import PLATFORM_OPS_CHAIN_KEY
from agledger.verify.key_statements import instant_ms
from agledger.verify.types import Failure
from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]
from agledger.verify.verify_export import (
    CheckApplicability,
    EntryVerificationResult,
    KeyCache,
)

__all__ = ["DumpAnchors", "DumpAnchorsReport", "read_anchor_documents_option", "read_as_of"]

DumpRow = Mapping[str, Any]


@dataclass(frozen=True)
class DumpAcknowledgement:
    """A RESTORE_EPOCH acknowledgement the platform-ops chain holds."""

    entry_id: str | None
    chain_position: int | float
    state: Literal["verified", "uncomputable"]
    iat: int | float

    def to_json(self) -> dict[str, Any]:
        return {
            "entryId": self.entry_id,
            "chainPosition": _plain(self.chain_position),
            "state": self.state,
            "iat": _plain(self.iat),
        }


@dataclass
class DumpAnchorsReport:
    """What the anchor comparison found on a dump."""

    #: ``skipped_no_input`` with no documents, ``applied`` once one was
    #: compared, ``not_checked`` when none could be.
    applicability: CheckApplicability
    #: The read time given (``as_of``), or None.
    as_of: str | None
    #: The latest signed iat judged: one second before ``as_of``, or None with none.
    judged_through_iat: int | None
    #: False on a dump with no platform-ops chain, which an org-scoped dump
    #: leaves out: its acknowledgements of lost history are then out of reach,
    #: and anchors of chains outside the dump read ``chain_not_held``.
    platform_ops_held: bool = False
    #: RESTORE_EPOCH acknowledgements the platform-ops chain holds, each
    #: verified with its link by the walk.
    acknowledgements: list[DumpAcknowledgement] = field(default_factory=list[DumpAcknowledgement])
    #: Each verdict carries the chain it was compared with (``chain_key``).
    verdicts: list[AnchorVerdict] = field(default_factory=list[AnchorVerdict])
    counts: AnchorCounts = field(default_factory=AnchorCounts)
    #: One sentence for each anchor that verifies and signs a position above
    #: the last entry the dump holds of its chain while no read time was given
    #: (``as_of``): entries written after the dump cannot be told from a cut,
    #: so the dump's verdict reads at best ``unanchored`` (``VerifyReport.capped``).
    capped: list[str] = field(default_factory=list[str])

    def to_json(self) -> dict[str, Any]:
        return {
            "applicability": self.applicability,
            "asOf": self.as_of,
            "judgedThroughIat": self.judged_through_iat,
            "platformOpsHeld": self.platform_ops_held,
            "acknowledgements": [a.to_json() for a in self.acknowledgements],
            "verdicts": [v.to_json() for v in self.verdicts],
            "counts": self.counts.to_json(),
            "capped": list(self.capped),
        }


def read_as_of(as_of: object) -> int | None:
    """The latest signed iat a dump read at ``as_of`` judges: one second
    before it. Raises ``TypeError`` on an ``as_of`` that is not an RFC 3339
    instant."""
    if as_of is None:
        return None
    ms = instant_ms(as_of) if isinstance(as_of, str) else None
    if ms is None:
        raise TypeError(f"as_of must be an RFC 3339 instant (got {json.dumps(as_of, default=str)}).")
    return math.floor(ms / 1000) - 1


def read_anchor_documents_option(value: object) -> list[AnchorDocumentInput] | None:
    """The ``anchor_documents`` option, held to its shape: each an
    :class:`~agledger.verify.anchors.AnchorDocumentInput` or a mapping
    ``{"source", "document", "objectKey"?}``. Raises ``TypeError``."""
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise TypeError("anchor_documents must be a list of { source, document, objectKey? }.")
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
            f"anchor_documents[{i}] is not {{ source: string, document: <parsed JSON>, objectKey?: string }}."
        )
    return out


@dataclass
class _HeldChain:
    dump_chain_key: str
    entries: list[tuple[object, object]]
    last_entry_position: int | float | None
    checkpoints: list[tuple[object, str]]


class DumpAnchors:
    """The anchor documents given for a dump, sorted by the chain each signs,
    compared once every chain is closed."""

    def __init__(self, documents: Sequence[AnchorDocumentInput], as_of: str | None) -> None:
        judged = read_as_of(as_of)
        self.report: DumpAnchorsReport = DumpAnchorsReport(
            applicability="skipped_no_input" if len(documents) == 0 else "not_checked",
            as_of=as_of,
            judged_through_iat=judged,
        )
        self._by_chain: dict[str, list[AnchorDocumentInput]] = {}
        self._positions: dict[str, set[object]] = {}
        self._unreadable: list[AnchorVerdict] = []
        self._held: dict[str, _HeldChain] = {}
        self._acks: list[RewindAcknowledgement] = []
        self._platform_ops_held = False
        for d in documents:
            chain_key = anchor_document_chain_key(d)
            if chain_key is None:
                v = unreadable_anchor_verdict(d)
                if v is not None:
                    self._unreadable.append(v)
                continue
            self._by_chain.setdefault(chain_key, []).append(d)
            doc = cast("Mapping[str, Any]", d.document)
            claim = _decode_signed_claim(b64decode_lenient(cast("str", doc["coseSign1"])))
            if claim is not None:
                self._positions.setdefault(chain_key, set()).add(_key(claim.position))

    def observe_chain(
        self,
        dump_chain_key: str,
        rows: Sequence[DumpRow],
        results: Sequence[EntryVerificationResult],
        checkpoints: Sequence[DumpRow],
    ) -> None:
        """Take what the comparison needs from one closed chain: the
        platform-ops chain's acknowledgements, and for a chain some document
        signs, the entries at the positions the documents name, its last
        position and its checkpoint envelopes."""
        if dump_chain_key == PLATFORM_OPS_CHAIN_KEY:
            self._platform_ops_held = True
            outcome: dict[object, EntryVerificationResult] = {}
            for r in results:
                outcome.setdefault(_key(r.position), r)
            for row in rows:
                if row.get("entry_type") != "RESTORE_EPOCH" or row.get("signing_key_id") is None:
                    continue
                r = outcome.get(_key(row.get("chain_position")))
                if r is None:
                    continue
                state: Literal["verified", "uncomputable"] | None = (
                    "verified"
                    if r.valid and r.signature == "ok"
                    else "uncomputable"
                    if r.code == "CHAIN_UNSUPPORTED_ALGORITHM"
                    else None
                )
                if state is None:
                    continue
                entry_id = row.get("id")
                ack = rewind_acknowledgement_of(
                    b64decode_lenient(_js_string(row.get("cose_sign1"))),
                    entry_id if isinstance(entry_id, str) else None if entry_id is None else str(entry_id),
                    state,
                    True,
                )
                if ack is not None:
                    self._acks.append(ack)
        uuid = batch_chain_key(dump_chain_key).lower()
        wanted = self._positions.get(uuid)
        if uuid not in self._by_chain:
            return
        positions = [r.get("chain_position") for r in rows if _is_safe_integer(r.get("chain_position"))]
        self._held[uuid] = _HeldChain(
            dump_chain_key=dump_chain_key,
            entries=[
                (r.get("chain_position"), r.get("payload_hash"))
                for r in rows
                if wanted is not None and _key(r.get("chain_position")) in wanted
            ],
            last_entry_position=max(cast("list[int]", positions)) if positions else None,
            checkpoints=[
                (c.get("chain_position"), hashlib.sha256(b64decode_lenient(cast("str", c.get("cose_sign1")))).hexdigest())
                for c in checkpoints
                if isinstance(c.get("cose_sign1"), str) and _is_safe_integer(c.get("chain_position"))
            ],
        )

    def finish(self, keys: KeyCache, push: Callable[[Failure], None]) -> None:
        """Compare every document once every chain is closed, and push the failures."""
        r = self.report
        r.platform_ops_held = self._platform_ops_held
        r.acknowledgements = [DumpAcknowledgement(a.entry_id, a.chain_position, a.state, a.iat) for a in self._acks]
        for v in self._unreadable:
            v.on_dump = True
            v.chain_key = None
            r.verdicts.append(v)
        for uuid, docs in self._by_chain.items():
            chain = self._held.get(uuid)
            if chain is None and not self._platform_ops_held:
                for d in docs:
                    r.verdicts.append(
                        AnchorVerdict(
                            kind="not_comparable",
                            reason="chain_not_held",
                            source=d.source,
                            object_key=d.object_key,
                            position=None,
                            iat=None,
                            key_id=None,
                            detail=(
                                f"{d.source}: a checkpoint of chain {uuid}, which this dump does not hold. The dump "
                                "has no platform-ops chain, so it is an org-scoped dump of another org's chains or a "
                                "part of the vault; compare it with a full dump."
                            ),
                            chain_key=uuid,
                            on_dump=True,
                        )
                    )
                continue
            comparison = compare_checkpoint_anchors(
                docs,
                AnchorChainView(
                    chain_key=uuid,
                    entries=chain.entries if chain is not None else [],
                    last_entry_position=chain.last_entry_position if chain is not None else None,
                    judged_through_iat=r.judged_through_iat,
                    read_time_given=r.as_of is not None,
                    checkpoints=chain.checkpoints if chain is not None else [],
                ),
                keys,
                self._acks,
            )
            r.capped.extend(comparison.capped)
            label = uuid if chain is None else chain.dump_chain_key
            for v in comparison.verdicts:
                v.on_dump = True
                v.chain_key = label
                r.verdicts.append(v)
            for f in comparison.findings:
                push(
                    Failure(
                        code=f.code,
                        message=f.detail,
                        scope_id=label,
                        position=cast("int", f.position),
                    )
                )
        for v in r.verdicts:
            if v.kind == "agree":
                r.counts.agree += 1
            elif v.kind == "disagree":
                r.counts.disagree += 1
            elif v.kind == "accounted":
                r.counts.accounted += 1
            else:
                r.counts.not_comparable += 1
        if r.counts.agree + r.counts.disagree + r.counts.accounted > 0 or any(
            v.kind == "not_comparable" and v.reason == "unsupported_algorithm" for v in r.verdicts
        ):
            r.applicability = "applied"


def _key(value: object) -> object:
    """A chain position as a JavaScript Set or Map key."""
    return _position_key(value)


def _js_string(value: object) -> str:
    """``String(value)`` for a cose_sign1 column."""
    if value is None:
        return "null"
    return value if isinstance(value, str) else str(value)
