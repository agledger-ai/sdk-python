"""The signed checkpoints ``GET /v1/audit-vault/checkpoints`` lists, held to the
chains a page walk holds.

A page walk carries no checkpoint, so the last position it holds of a chain is
held there by the page content alone. Each listed checkpoint is a
Server-signed vault checkpoint over one chain: its signed claim names the
chain (by subject), a position, the count and range 1 to that position, and
the payloadHash of the entry there. A listed checkpoint whose envelope
verifies, at a position the walk holds with that payloadHash, holds the chain
to that position: entries 1 through it are the chain's, linked to the signed
tip. One at the last position the walk holds holds the chain's end there.
Mirrors verify-core's ``walk-checkpoints.ts``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from agledger.verify.anchors import entry_run, js_json
from agledger.verify.failures import FailureCode
from agledger.verify.verify_export import js_text, safe_int

if TYPE_CHECKING:
    from agledger.verify.verify_export import KeyCache

__all__ = [
    "ChainHeldTo",
    "HeldCheckpoint",
    "ListedCheckpointFinding",
    "ListedCheckpointOutcome",
    "ListedCheckpointView",
    "judge_listed_checkpoints",
    "listed_envelope_shas",
]

_HEX64 = re.compile(r"[0-9a-f]{64}")

ListedCheckpointOutcomeKind = Literal["agrees", "disagrees", "unchecked", "not_comparable", "not_evidence"]


@dataclass(frozen=True)
class ListedCheckpointOutcome:
    """What one listed checkpoint showed against the chain the walk holds.
    ``agrees``: its envelope verifies and the entry the walk holds at its
    position has the payloadHash it signs. ``disagrees``: a failure on the
    chain (its envelope fails, or the walk's entries disagree with it).
    ``unchecked``: its signature is under an algorithm this host cannot
    compute, so it neither agrees nor disagrees (the chain reads
    ``unverifiable``). ``not_comparable``: it verifies and signs a position outside what the walk
    holds or can judge. ``not_evidence``: unsigned, signed by a key a
    distrusted-key entry sets aside, or not a checkpoint row."""

    id: str | None
    position: int | None
    #: Where it was read: the input's index and the row's.
    source: str
    outcome: ListedCheckpointOutcomeKind
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "position": self.position,
            "source": self.source,
            "outcome": self.outcome,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class HeldCheckpoint:
    """The highest listed checkpoint that agrees with the walk."""

    id: str | None
    position: int
    source: str

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "position": self.position, "source": self.source}


@dataclass(frozen=True)
class ChainHeldTo:
    """How far a chain the walk holds is held, and by what: ``position`` is the
    last position the walk holds of the chain; ``by`` is ``signed_checkpoint``
    when a listed checkpoint that verifies signs the entry there, and
    ``page_content`` when the pages alone hold it."""

    position: int
    by: Literal["page_content", "signed_checkpoint"]
    checkpoint: HeldCheckpoint | None
    #: Every listed checkpoint filed under the chain, in the order given.
    checkpoints: Sequence[ListedCheckpointOutcome]
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "by": self.by,
            "checkpoint": self.checkpoint.to_json() if self.checkpoint is not None else None,
            "checkpoints": [c.to_json() for c in self.checkpoints],
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ListedCheckpointView:
    """The run of the chain the walk holds, and what is known of its end."""

    first_held: int
    last_held: int
    #: The walk establishes the chain's tip (a walk read to its end, with no ``to`` bound).
    tip_established: bool
    #: The latest signed iat judged (the walk's read time less one second), or None.
    judged_through_iat: int | None
    #: Whether ``judged_through_iat`` comes from a read time the caller gave. A
    #: checkpoint above the last position held that is set aside on the pages'
    #: own unsigned read time, or on none, holds the verdict at best
    #: ``unanchored`` (``capped``).
    read_time_given: bool = False


@dataclass(frozen=True)
class ListedCheckpointFinding:
    position: int
    code: FailureCode
    detail: str


@dataclass
class ListedCheckpointsJudgement:
    held_to: ChainHeldTo
    findings: list[ListedCheckpointFinding] = field(default_factory=list[ListedCheckpointFinding])
    #: One sentence for each checkpoint above the last position held that was
    #: set aside on no read time, or on one the caller did not give.
    capped: list[str] = field(default_factory=list[str])


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
    except (binascii.Error, ValueError):
        return b""


def held_by_pages(last_position: int) -> ChainHeldTo:
    """How far a chain is held when no listed checkpoint was given for it."""
    return ChainHeldTo(
        last_position, "page_content", None, (), f"Held to position {last_position} by the page content."
    )


def judge_listed_checkpoints(
    chain_key: str,
    listed: Sequence[tuple[Mapping[str, Any], str]],
    entries: Sequence[tuple[object, object]],
    keys: KeyCache,
    signing_since: str | None,
    view: ListedCheckpointView,
) -> ListedCheckpointsJudgement:
    """Hold the listed checkpoints filed under one chain to the entries the
    walk holds of it. Each is verified as the checkpoint a record export
    embeds is (its claim against its row, unsigned-after-signing, its key and
    the trust walk, its signature, the key window at its signed iat), then
    compared with the entry at its position. ``entries`` is each entry's
    (chain position, payload hash)."""
    from agledger.verify.export_evidence import verify_export_checkpoint
    from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]

    findings: list[ListedCheckpointFinding] = []
    capped: list[str] = []
    outcomes: list[ListedCheckpointOutcome] = []
    by_position: dict[object, object] = dict(entries)
    best: HeldCheckpoint | None = None
    for row, source in listed:
        raw_id: object = row.get("id")
        row_id = raw_id if isinstance(raw_id, str) else None
        pos = safe_int(row.get("chainPosition"))
        p = pos if pos is not None and pos >= 1 else None

        def out(outcome: ListedCheckpointOutcomeKind, detail: str, *, _id: str | None = row_id, _p: int | None = p,
                _source: str = source) -> None:
            outcomes.append(ListedCheckpointOutcome(_id, _p, _source, outcome, f"{_source}: {detail}"))

        raw_tip: object = row.get("payloadHash")
        tip = raw_tip.lower() if isinstance(raw_tip, str) else ""
        cose: object = row.get("coseSign1")
        if p is None or _HEX64.fullmatch(tip) is None or not isinstance(cose, str):
            out(
                "not_evidence",
                "not a checkpoint row { id, recordId, chainPosition, payloadHash, coseSign1, signingKeyId, createdAt }.",
            )
            continue
        created: object = row.get("createdAt")
        cp: dict[str, Any] = {
            **({"id": row_id} if row_id is not None else {}),
            "chainPosition": p,
            "chainTipHash": f"sha256:{tip}",
            "signingKeyId": row.get("signingKeyId"),
            "createdAt": created if isinstance(created, str) else "",
            "coseSign1": cose,
        }
        # The envelope on its own: the entry it is checked against is the one it names.
        _check, report, finding = verify_export_checkpoint(
            chain_key, {"checkpoint": cp}, [(p, tip)], keys, signing_since
        )
        if finding is not None:
            findings.append(
                ListedCheckpointFinding(p, finding.code, f"Listed checkpoint {source}: {finding.detail}")  # pyright: ignore[reportArgumentType]
            )
            out("unchecked" if finding.code == "CHAIN_UNSUPPORTED_ALGORITHM" else "disagrees", finding.detail or "")
            continue
        if report.state == "unsigned":
            out(
                "not_evidence",
                f"the checkpoint at position {p} is unsigned (written before signing began), which anyone who can "
                "read the chain tip can make.",
            )
            continue
        if report.state != "verified":
            out(
                "not_evidence",
                f"the checkpoint at position {p} is signed by a key distrustedKeys sets aside at its write time, so "
                "it counts for nothing.",
            )
            continue
        if p < view.first_held:
            out(
                "not_comparable",
                f"the checkpoint signs position {p}, below position {view.first_held}, the first the walk holds of "
                "this chain.",
            )
            continue
        if p <= view.last_held:
            if p not in by_position:
                detail = f"the checkpoint signs position {p} and the walk holds no entry there."
                findings.append(ListedCheckpointFinding(p, "CHECKPOINT_ROW_MISSING", f"Listed checkpoint {source}: {detail}"))
                out("disagrees", detail)
            elif by_position[p] != tip:
                detail = (
                    f"the checkpoint signs tip sha256:{tip} at position {p}, and the entry the walk holds there has "
                    f"payloadHash {js_json(by_position[p])}: the chain was written again at "
                    f"or below position {p}."
                )
                findings.append(
                    ListedCheckpointFinding(p, "CHECKPOINT_HASH_MISMATCH", f"Listed checkpoint {source}: {detail}")
                )
                out("disagrees", detail)
            else:
                out("agrees", f"the checkpoint signs position {p} with the payloadHash of the entry the walk holds there.")
                if best is None or p > best.position:
                    best = HeldCheckpoint(row_id, p, source)
            continue
        # Above the last position held.
        claim = _decode_signed_claim(_b64(cose))
        iat = claim.iat if claim is not None else None
        if not view.tip_established:
            out(
                "not_comparable",
                f"the checkpoint signs position {p}, above position {view.last_held}, the last the walk holds of "
                "this chain; the walk holds the chain in part, so entries above it are not in the walk.",
            )
        elif view.judged_through_iat is None:
            out(
                "not_comparable",
                f"the checkpoint signs position {p}, above position {view.last_held}, the last the walk holds, and "
                "no read time is known, so entries written after the walk cannot be told from a cut, and the "
                "verdict reads at best not anchored. Give the time the last page was read as exportDate to judge it.",
            )
            capped.append(
                f"Listed checkpoint {source} signs position {p}, above position {view.last_held}, the last the walk "
                f"holds of chain {chain_key}, and no read time is known. Give the time the last page was read as "
                "exportDate to judge it."
            )
        elif iat is None or iat > view.judged_through_iat:
            if view.read_time_given:
                out(
                    "not_comparable",
                    f"the checkpoint signs position {p} at iat {js_text(iat)}, after {view.judged_through_iat}, the "
                    "latest iat judged against the walk; it may cover entries written since.",
                )
            else:
                out(
                    "not_comparable",
                    f"the checkpoint signs position {p}, above position {view.last_held}, the last the walk holds, "
                    f"at iat {js_text(iat)}, after {view.judged_through_iat}, the latest iat judged against the read "
                    "time the pages state, which is unsigned: it is either entries written after the walk or a cut, "
                    "and the verdict reads at best not anchored. Give the time the last page was read as exportDate "
                    "to judge it.",
                )
                capped.append(
                    f"Listed checkpoint {source} signs position {p}, above position {view.last_held}, the last the "
                    f"walk holds of chain {chain_key}, after the read time the pages state, which is unsigned. Give "
                    "the time the last page was read as exportDate to judge it."
                )
        else:
            detail = (
                f"the checkpoint signs position {p} at iat {js_text(iat)}, before the walk was read, and the last "
                f"entry the walk holds is at {view.last_held}: {entry_run(view.last_held + 1, p, 'were')} cut."
            )
            findings.append(
                ListedCheckpointFinding(view.last_held + 1, "CHECKPOINT_ROW_MISSING", f"Listed checkpoint {source}: {detail}")
            )
            out("disagrees", detail)
    at_tip = best is not None and best.position == view.last_held
    if at_tip:
        detail = (
            f"Held to position {view.last_held} by signed checkpoint {best.source if best is not None else ''}"
            f"{f': the chain is whole through position {view.last_held}' if view.first_held == 1 else ''}."
        )
    elif best is not None:
        detail = (
            f"Held to position {best.position} by signed checkpoint {best.source}, and from there to position "
            f"{view.last_held} by the page content."
        )
    else:
        detail = f"Held to position {view.last_held} by the page content."
    held_to = ChainHeldTo(
        view.last_held, "signed_checkpoint" if at_tip else "page_content", best, tuple(outcomes), detail
    )
    return ListedCheckpointsJudgement(held_to, findings, capped)


def listed_envelope_shas(listed: Sequence[tuple[Mapping[str, Any], str]]) -> list[tuple[int, str]]:
    """The sha256 of each listed envelope, for the anchor comparison's ``same_bytes``."""
    out: list[tuple[int, str]] = []
    for row, _source in listed:
        cose: object = row.get("coseSign1")
        pos = safe_int(row.get("chainPosition"))
        if isinstance(cose, str) and pos is not None:
            out.append((pos, hashlib.sha256(_b64(cose)).hexdigest()))
    return out
