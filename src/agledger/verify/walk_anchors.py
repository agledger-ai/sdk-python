"""Anchor documents and listed checkpoints held to a page walk: the inputs
sorted by the chain they sign, the judged-through time a walk's read time
gives, the acknowledgements of lost history a walk's platform-ops chain holds,
and the walk-wide anchor report.

Each chain the walk holds is compared with its own documents as a record
export's chain is, with three differences a walk brings. Its read time is the
caller's (``export_date``, the time the last page was read; an anchor signed
after it less one second is not judged), or, with none, the rule a dump
follows: an anchor at or below the last entry held is judged and one above it
is not. A chain the walk holds in part is judged only at the positions it
holds. And the acknowledgements come from the walk's own platform-ops chain,
when the walk holds it whole. Mirrors verify-core's ``walk-anchors.ts``.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal, cast

from agledger.verify.anchors import (
    AnchorDocumentInput,
    AnchorVerdict,
    RewindAcknowledgement,
    anchor_document_chain_key,
    rewind_acknowledgement_of,
    unreadable_anchor_verdict,
)
from agledger.verify.key_statements import rfc3339_ms
from agledger.verify.verify_export import CheckApplicability, safe_int

if TYPE_CHECKING:
    from agledger.verify.verify_export import VerifyExportResult

__all__ = [
    "AcknowledgementItem",
    "WalkAcknowledgements",
    "WalkAnchorCounts",
    "WalkAnchorsReport",
]


@dataclass(frozen=True)
class AcknowledgementItem:
    """One acknowledgement of lost history a walk reads."""

    entry_id: str | None
    chain_position: int | float
    state: Literal["verified", "uncomputable"]
    iat: int | float

    def to_json(self) -> dict[str, Any]:
        return {"entryId": self.entry_id, "chainPosition": self.chain_position, "state": self.state, "iat": self.iat}


@dataclass(frozen=True)
class WalkAcknowledgements:
    """Where a walk's acknowledgements of lost history came from.
    ``platform-ops-chain``: the RESTORE_EPOCH entries of the platform-ops chain
    the walk holds whole (a walk under a platform key), each verified with its
    link. ``checkpoint-evidence``: the schema chain's
    ``checkpointEvidence.acknowledgedRewinds``. ``given``: only those the
    caller gave (``acknowledgements``), each verified from its own envelope.
    ``pages``: those a bulk walk's pages carry
    (``exportMetadata.acknowledgedRewinds``, Server 4.0.0), with any given,
    each verified from its own envelope. The first two add those carried or
    given to their own. ``none``: no acknowledgement is in reach, so none
    accounts for a disagreement."""

    source: Literal["platform-ops-chain", "checkpoint-evidence", "pages", "given", "none"]
    detail: str
    items: Sequence[AcknowledgementItem] = ()

    def to_json(self) -> dict[str, Any]:
        return {"source": self.source, "detail": self.detail, "items": [i.to_json() for i in self.items]}


@dataclass
class WalkAnchorCounts:
    agree: int = 0
    disagree: int = 0
    accounted: int = 0
    not_comparable: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "agree": self.agree,
            "disagree": self.disagree,
            "accounted": self.accounted,
            "notComparable": self.not_comparable,
        }


@dataclass
class WalkAnchorsReport:
    """The anchor documents against the chains of a walk.

    ``applicability``: ``skipped_no_input`` with no documents, ``applied``
    once one was compared, ``not_checked`` when none could be.
    ``judged_through_iat``: the latest signed iat judged on a chain read by
    the walk's read time (``read_time.export_date`` less one second), or None
    when no page was dated. A schema chain whose checkpoint block was applied
    is judged by the block's own ``anchorsJudgedThroughIat``.
    ``judged_through_source``: where it came from: ``pages``, a page's own
    ``exportMetadata.exportDate``; ``exportDate``, the caller's option;
    ``checkpointEvidence``, the schema chain's checkpoint block (its
    ``anchorsJudgedThroughIat``, or its ``evidenceReadAt`` on pages that state
    no read time). ``verdicts``: every
    document's verdict, each with the chain it was compared with
    (``chain_key``, None for one no chain could be read from)."""

    applicability: CheckApplicability
    judged_through_iat: int | None
    judged_through_source: Literal["pages", "exportDate", "checkpointEvidence"] | None
    acknowledgements: WalkAcknowledgements
    verdicts: list[AnchorVerdict] = field(default_factory=list[AnchorVerdict])
    counts: WalkAnchorCounts = field(default_factory=WalkAnchorCounts)

    def to_json(self) -> dict[str, Any]:
        return {
            "applicability": self.applicability,
            "judgedThroughIat": self.judged_through_iat,
            "judgedThroughSource": self.judged_through_source,
            "acknowledgements": self.acknowledgements.to_json(),
            "verdicts": [v.to_json() for v in self.verdicts],
            "counts": self.counts.to_json(),
        }


def judged_through_of(export_date: str | None) -> int | None:
    """The latest signed iat judged against a walk read at ``export_date``: its
    whole second less one, or None."""
    if not isinstance(export_date, str):
        return None
    ms = rfc3339_ms(export_date)
    return None if ms is None else ms // 1000 - 1


def judged_through_source_of(
    source: Literal["pages", "option", "checkpoint_evidence"] | None,
) -> Literal["pages", "exportDate", "checkpointEvidence"] | None:
    """The ``judged_through_source`` a page read-time source gives."""
    if source == "pages":
        return "pages"
    if source == "option":
        return "exportDate"
    return "checkpointEvidence" if source == "checkpoint_evidence" else None


def read_walk_anchor_documents(fn: str, value: object) -> list[AnchorDocumentInput] | None:
    """The ``anchor_documents`` option: each an
    :class:`~agledger.verify.anchors.AnchorDocumentInput` or a mapping
    ``{"source", "document", "objectKey"?}``. Anything else raises ``TypeError``."""
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{fn}: anchor_documents must be a list of {{ source, document, objectKey? }}.")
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
            f"{fn}: anchor_documents[{i}] is not {{ source: string, document: <parsed JSON>, objectKey?: string }}."
        )
    return out


def group_anchor_documents(
    documents: Sequence[AnchorDocumentInput] | None,
) -> tuple[dict[str, list[AnchorDocumentInput]], list[AnchorVerdict]]:
    """The documents by the chain key their checkpoint signs, and the verdicts
    on those that name none."""
    by_chain: dict[str, list[AnchorDocumentInput]] = {}
    unreadable: list[AnchorVerdict] = []
    for d in documents or ():
        chain_key = anchor_document_chain_key(d)
        if chain_key is None:
            v = unreadable_anchor_verdict(d)
            if v is not None:
                unreadable.append(v)
            continue
        by_chain.setdefault(chain_key, []).append(d)
    return by_chain, unreadable


def read_checkpoint_pages(fn: str, value: object) -> dict[str, list[tuple[Mapping[str, Any], str]]] | None:
    """Raise ``TypeError`` on a ``checkpoints`` option that is not a list of
    ``GET /v1/audit-vault/checkpoints`` pages; return their rows by the chain
    they are filed under, each named by page and row. A row may be the raw
    JSON object or the ``VaultCheckpoint`` that
    ``client.audit.vault_checkpoints.list()`` returns, read under its wire
    names."""
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise TypeError(
            f"{fn}: checkpoints must be a list of GET /v1/audit-vault/checkpoints pages ({{ data: [...] }})."
        )
    out: dict[str, list[tuple[Mapping[str, Any], str]]] = {}
    for i, page in enumerate(cast("Sequence[object]", value)):
        data: object = cast("Mapping[str, Any]", page).get("data") if isinstance(page, Mapping) else None
        if not isinstance(data, list):
            raise TypeError(
                f"{fn}: checkpoints[{i}] is not a GET /v1/audit-vault/checkpoints page ({{ data: [...] }})."
            )
        for j, row in enumerate(cast("list[object]", data)):
            dump = getattr(row, "model_dump", None)
            if callable(dump):
                row = dump(by_alias=True)
            if not isinstance(row, Mapping):
                raise TypeError(f"{fn}: checkpoints[{i}].data[{j}] is not an object.")
            r = cast("Mapping[str, Any]", row)
            record_id: object = r.get("recordId")
            key = record_id.lower() if isinstance(record_id, str) else ""
            row_id: object = r.get("id")
            source = f"checkpoints[{i}].data[{j}]{f' ({row_id})' if isinstance(row_id, str) else ''}"
            out.setdefault(key, []).append((r, source))
    return out


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
    except (binascii.Error, ValueError):
        return b""


def platform_ops_acknowledgements(
    rows: Sequence[Mapping[str, Any]], result: VerifyExportResult
) -> list[RewindAcknowledgement]:
    """The acknowledgements a platform-ops chain the walk holds whole carries:
    each RESTORE_EPOCH entry that verified with its link (``verified``), or
    whose signature this host refused (``uncomputable``)."""
    outcome = {r.position: r for r in result.entries}
    out: list[RewindAcknowledgement] = []
    for row in rows:
        cose: object = row.get("coseSign1")
        position = safe_int(row.get("chainPosition"))
        if (
            row.get("entryType") != "RESTORE_EPOCH"
            or row.get("signingKeyId") is None
            or not isinstance(cose, str)
            or position is None
        ):
            continue
        r = outcome.get(position)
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
        row_id: object = row.get("id")
        ack = rewind_acknowledgement_of(_b64(cose), row_id if isinstance(row_id, str) else None, state, True)
        if ack is not None:
            out.append(ack)
    return out


def chain_not_held_verdict(chain_key: str, d: AnchorDocumentInput, what: str) -> AnchorVerdict:
    """The verdict on a document of a chain the walk does not hold."""
    return AnchorVerdict(
        kind="not_comparable",
        reason="chain_not_held",
        source=d.source,
        object_key=d.object_key,
        position=None,
        iat=None,
        key_id=None,
        unsigned_disagreements=[],
        detail=f"{d.source}: a checkpoint of chain {chain_key}, which this walk does not hold. {what}",
        chain_key=chain_key,
        chain_key_first=True,
    )


def walk_verdict(v: AnchorVerdict, chain_key: str | None) -> AnchorVerdict:
    """A chain's verdict as the walk reports it, with the chain it was compared with."""
    return replace(v, chain_key=chain_key, on_dump=True)


def walk_anchors_report(
    *,
    given: bool,
    judged_through_iat: int | None,
    judged_through_source: Literal["pages", "exportDate", "checkpointEvidence"] | None,
    acknowledgements: WalkAcknowledgements,
    verdicts: list[AnchorVerdict],
) -> WalkAnchorsReport:
    """Put the walk's anchor report together from each chain's comparison and
    the documents no chain took."""
    counts = WalkAnchorCounts()
    for v in verdicts:
        if v.kind == "agree":
            counts.agree += 1
        elif v.kind == "disagree":
            counts.disagree += 1
        elif v.kind == "accounted":
            counts.accounted += 1
        else:
            counts.not_comparable += 1
    applied = counts.agree + counts.disagree + counts.accounted > 0 or any(
        v.kind == "not_comparable" and v.reason == "unsupported_algorithm" for v in verdicts
    )
    return WalkAnchorsReport(
        applicability="skipped_no_input" if not given else "applied" if applied else "not_checked",
        judged_through_iat=judged_through_iat,
        judged_through_source=judged_through_source,
        acknowledgements=acknowledgements,
        verdicts=verdicts,
        counts=counts,
    )
