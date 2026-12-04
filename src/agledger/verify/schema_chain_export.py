"""Verify a walk of the schema-chain export,
``GET /v1/audit-vault/schema-chain/export``: every page of one org's
schema-registry chain (or the Server-wide one), from the first to the one
whose ``nextCursor`` is null.

The chain is signed, linked and batched as a record chain is, under the
checkpoint key derived from its org id, so it is verified as a record export
of its entries is, with that key as the chain id. Two things are held beside
that: each entry is a schema-registry entry (entry type, predicate type,
signed outcome, subject) of the org the chain belongs to, by the org id each
entry signs, and the stated ``checkpointKey`` is the one derived from the
stated org id. One page's checkpoint block is taken whole (the first page's,
read with the chain's length the walk is held to).

A walk that does not start at position 1, or does not reach its end, is a
slice: its entries are verified, it is held to no count or checkpoint outside
the positions it holds, and its verdict reads at best ``unanchored``. Mirrors
verify-core's ``schema-chain-export.ts``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from agledger.verify.anchors import (
    AnchorDocumentInput,
    AnchorVerdict,
    HeldInPart,
    js_json,
)
from agledger.verify.export_anchors import ExportAnchorsWalkView
from agledger.verify.export_pages import (
    ChainReadTime,
    ExportChainResult,
    ExportWalkFinding,
    ExportWalkInput,
    ExportWalkReport,
    ExportWalkResult,
    PageReadTime,
    WalkParts,
    assert_export_date,
    cap_slice,
    decode_cursor,
    entry_of_row,
    latest_read_time,
    merge_page_metadata,
    page_read_times,
    position_of,
    position_range,
    read_pages,
    read_times_note,
    walk_result,
)
from agledger.verify.key_statements import DistrustedKey, cbor_plain, rfc3339_ms
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    BrokenAt,
    ChainReading,
    ChainSlice,
    ListedCheckpointsReading,
    VerifyExportResult,
    cbor_whole,
    decode_cose_parts,
    deep_equal,
    js_text,
    safe_int,
    verify_export_chain,
)
from agledger.verify.walk_anchors import (
    WalkAcknowledgements,
    chain_not_held_verdict,
    group_anchor_documents,
    judged_through_of,
    judged_through_source_of,
    read_checkpoint_pages,
    read_walk_anchor_documents,
    walk_anchors_report,
    walk_verdict,
)
from agledger.verify.walk_checkpoints import (
    ChainHeldTo,
    ListedCheckpointView,
    held_by_pages,
    listed_envelope_shas,
)

__all__ = [
    "SchemaChainServerStatement",
    "VerifySchemaChainExportResult",
    "schema_checkpoint_key",
    "verify_schema_chain_export",
]

_FN = "verify_schema_chain_export"

_SCHEMA_CHECKPOINT_NAMESPACE = "agledger:schema-chain-checkpoint:v1"

_SCHEMA_EVENT_PREDICATE = "https://agledger.ai/predicates/schema-event/v1"

_OUTCOME: Mapping[str, str] = {
    "SCHEMA_REGISTERED": "REGISTERED",
    "SCHEMA_IMPORTED": "IMPORTED",
    "SCHEMA_DIGEST_MISMATCH": "DIGEST_MISMATCH",
}


def schema_checkpoint_key(org_id: str | None) -> str:
    """The uuid a schema chain's checkpoints, batch leaves and history-seal
    leaves are filed under, derived from the org id (None for the Server-wide
    chain): the first 16 bytes of
    sha256(``agledger:schema-chain-checkpoint:v1|<org id or __platform__>``),
    with the version nibble 8 and the RFC 4122 variant. Mirrors verify-core
    ``schemaCheckpointKey``."""
    digest = bytearray(
        hashlib.sha256(f"{_SCHEMA_CHECKPOINT_NAMESPACE}|{org_id if org_id is not None else '__platform__'}".encode()).digest()[:16]
    )
    digest[6] = (digest[6] & 0x0F) | 0x80
    digest[8] = (digest[8] & 0x3F) | 0x80
    h = digest.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


@dataclass(frozen=True)
class SchemaChainServerStatement:
    """What the Server stated on the walk's first page about the whole chain
    (``chainIntegrity``, ``chainIntegrityReason``, ``brokenAtPosition``), and
    the chain length the walk began at (``total``). Unsigned, and no part of
    the verdict; None where the first page states none."""

    chain_integrity: bool | None
    chain_integrity_reason: str | None
    broken_at_position: int | float | None
    total: int | float | None

    def to_json(self) -> dict[str, Any]:
        return {
            "chainIntegrity": self.chain_integrity,
            "chainIntegrityReason": self.chain_integrity_reason,
            "brokenAtPosition": self.broken_at_position,
            "total": self.total,
        }


@dataclass
class VerifySchemaChainExportResult(ExportWalkResult):
    """The result of :func:`verify_schema_chain_export`. ``org_id``: the org the
    chain belongs to, the org id its entries sign (``org_id_source``
    ``signed``), None for the Server-wide chain; on a walk whose entries sign
    none, the one ``chainMetadata.orgId`` states. ``checkpoint_key``: the
    checkpoint key derived from ``org_id``, the chain id its checkpoints,
    batch leaves and history-seal leaves carry."""

    org_id: str | None
    org_id_source: Literal["signed", "stated"]
    checkpoint_key: str
    server_statement: SchemaChainServerStatement
    kind: Literal["schema-chain"] = "schema-chain"

    def to_json(self, result_json: Callable[[VerifyExportResult], Any]) -> dict[str, Any]:
        """The result in verify-core's JSON shape, each chain's result written by ``result_json``."""
        return {
            "kind": self.kind,
            **self._base_json(result_json),
            "orgId": self.org_id,
            "orgIdSource": self.org_id_source,
            "checkpointKey": self.checkpoint_key,
            "serverStatement": self.server_statement.to_json(),
        }


def _get(m: object, key: str) -> object:
    return cast("Mapping[str, Any]", m).get(key, _UNDEFINED) if isinstance(m, Mapping) else _UNDEFINED


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _label(org: str | None) -> str:
    return "the Server-wide registrations" if org is None else f"org {org}"


def verify_schema_chain_export(
    pages: ExportWalkInput,
    *,
    public_keys: Mapping[str, str] | Sequence[Any] | None = None,
    require_key_id: str | None = None,
    require_supplied_keys: bool = False,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    expected_entry_count: int | None = None,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    checkpoints: Sequence[Mapping[str, Any]] | None = None,
    export_date: str | None = None,
) -> VerifySchemaChainExportResult:
    """Verify a walk of the schema-chain export offline.

    :param pages: The walk in page order: parsed JSON pages, or the NDJSON
        text of each page, or one string holding the NDJSON of every page. A
        single page is read as a walk of one.
    :param expected_entry_count: Holds the chain's length as on a record
        export; on a walk read as a slice it holds nothing, and
        ``walk.notes`` says so.
    :param anchor_documents: Anchor documents from the Server's anchor
        bucket, compared with the chain as on a record export. On a walk that
        applies the first page's ``checkpointEvidence``, anchors are judged
        through its ``anchorsJudgedThroughIat`` and its
        ``acknowledgedRewinds`` account for what they cover; otherwise through
        the walk's read time (``read_time.export_date``, the latest page read
        time) less one second, with no
        acknowledgement in reach. On a slice, an anchor outside the run the
        walk holds reads ``chain_held_in_part``. A document of another chain
        reads ``chain_not_held``.
    :param checkpoints: Pages of ``GET /v1/audit-vault/checkpoints``; the rows
        filed under the chain's checkpoint key are held to it as
        :func:`~agledger.verify.verify_bulk_export` describes.
    :param export_date: When the last page of the walk was read (RFC 3339),
        for pages that state no read time (a Server before 4.0.0). A page
        that states its own ``exportMetadata.exportDate`` is read at it, and
        this option dates only the pages that state none. A page that states
        none, with no ``export_date``, is dated by the latest
        ``checkpointEvidence.evidenceReadAt`` the pages state.

    The key options are :func:`~agledger.verify.verify_export`'s.

    Raises ``TypeError`` when the input is not schema-chain export pages (a
    bulk export page names :func:`~agledger.verify.verify_bulk_export`), when
    its pages name different chains, and on a malformed option. A malformed
    entry is a failure on the chain, never a raise.
    """
    assert_export_date(_FN, export_date)
    documents_given = read_walk_anchor_documents(_FN, anchor_documents)
    listed = read_checkpoint_pages(_FN, checkpoints)
    read = read_pages(pages, "schema-chain", _FN)
    if not read:
        raise TypeError(f"{_FN}: the input holds no page.")
    first = read[0]
    first_cm = cast("Mapping[str, Any]", first["chainMetadata"])
    stated_org_raw: object = first_cm.get("orgId")
    stated_org_id = stated_org_raw if isinstance(stated_org_raw, str) else None
    for i, page in enumerate(read):
        raw_org: object = cast("Mapping[str, Any]", page["chainMetadata"]).get("orgId")
        org_id = raw_org if isinstance(raw_org, str) else None
        if (org_id or "").lower() != (stated_org_id or "").lower():
            raise TypeError(
                f"{_FN}: page {i + 1} is of the schema chain of {_label(org_id)}, and page 1 of "
                f"{_label(stated_org_id)}: verify each chain's walk on its own."
            )
    merged = merge_page_metadata(read)
    findings: list[ExportWalkFinding] = list(merged.findings)
    incomplete: list[str] = []
    notes: list[str] = []

    derived_stated = schema_checkpoint_key(stated_org_id)
    for i, page in enumerate(read):
        stated: object = cast("Mapping[str, Any]", page["chainMetadata"]).get("checkpointKey")
        if not isinstance(stated, str) or stated.lower() != derived_stated:
            findings.append(
                ExportWalkFinding(
                    "CHAIN_PAYLOAD_BINDING_MISMATCH",
                    i + 1,
                    f"Page {i + 1} states checkpointKey {js_json(stated)}, and the key derived from its orgId "
                    f"{js_json(stated_org_id)} is {derived_stated}: the unsigned metadata was edited.",
                )
            )

    # The rows, each once, in walk order.
    rows: list[Mapping[str, Any]] = []
    row_page: list[int] = []
    by_id: dict[str, tuple[Mapping[str, Any], int]] = {}
    by_position: dict[int, Mapping[str, Any]] = {}
    # The offset the walk's first page was read at: the position before its
    # first row, so a walk begun past the first page is held to its own start.
    first_rows = cast("list[Mapping[str, Any]]", first["data"])
    first_at = position_of(first_rows[0]) if first_rows else None
    held = first_at - 1 if first_at is not None and first_at >= 1 else 0
    raw_total: object = first.get("total")
    walk_total = cast("int | float", raw_total) if _is_number(raw_total) else None
    chain_scope = stated_org_id if stated_org_id is not None else "server-wide"
    for i, page in enumerate(read):
        n = i + 1
        for row in cast("list[Mapping[str, Any]]", page["data"]):
            held += 1
            raw_id: object = row.get("id")
            row_id = raw_id.lower() if isinstance(raw_id, str) else None
            if row_id is not None:
                seen = by_id.get(row_id)
                if seen is not None:
                    if deep_equal(seen[0], row):
                        incomplete.append(
                            f"Entry {raw_id} is on page {seen[1]} and on page {n}: the pages overlap, so they are "
                            "not one walk."
                        )
                    else:
                        findings.append(
                            ExportWalkFinding(
                                "EXPORT_PAGE_CONFLICT",
                                n,
                                f"Entry {raw_id} on page {n} differs from the entry with that id on page {seen[1]}.",
                            )
                        )
                    continue
                by_id[row_id] = (row, n)
            pos = position_of(row)
            if pos is not None:
                other = by_position.get(pos)
                if other is not None:
                    findings.append(
                        ExportWalkFinding(
                            "EXPORT_PAGE_CONFLICT",
                            n,
                            f"The chain holds two different entries at position {js_text(row.get('chainPosition'))}: "
                            f"{js_text(other.get('id', _UNDEFINED))} and {js_text(row.get('id', _UNDEFINED))}.",
                        )
                    )
                    continue
                by_position[pos] = row
            rows.append(row)
            row_page.append(i)

        last = i == len(read) - 1
        next_cursor: object = page.get("nextCursor", _UNDEFINED)
        has_more: object = page.get("hasMore", _UNDEFINED)
        ends = next_cursor is None and has_more is not True
        if (has_more is True and next_cursor is None) or (has_more is False and next_cursor is not None):
            incomplete.append(
                f"Page {n} states hasMore {js_text(has_more)} with nextCursor "
                f"{'null' if next_cursor is None else 'set'}; the Server sets nextCursor exactly when more entries "
                "follow."
            )
        if not last and ends:
            more = len(read) - n
            incomplete.append(
                f"Page {n} ends the walk (nextCursor null), and {more} more page{'' if more == 1 else 's'} "
                f"follow{'s' if more == 1 else ''} it: they are not one walk."
            )
        if last and not ends:
            incomplete.append(
                "The last page has a nextCursor: more entries follow it. Request the pages that follow and verify "
                "the whole walk."
            )
        page_total: object = page.get("total")
        if walk_total is not None and _is_number(page_total) and page_total != walk_total:
            incomplete.append(
                f"Page {n} states the walk began with {js_text(page_total)} entries, and page 1 "
                f"{js_text(walk_total)}: the pages are not one walk."
            )
        if isinstance(next_cursor, str):
            cursor = decode_cursor(next_cursor)
            offset: object = cursor.get("offset") if cursor is not None else None
            if cursor is None or not _is_number(offset):
                notes.append(
                    f"Page {n}'s nextCursor does not decode as the Server's offset cursor, so it was not compared "
                    f"with the entries read through page {n}."
                )
            else:
                if offset != held:
                    incomplete.append(
                        f"Page {n}'s nextCursor resumes at offset {js_text(offset)}, and the pages through page {n} "
                        f"end at offset {held}: the pages are not one walk."
                    )
                scope_named = cursor.get("_schemaChain", _UNDEFINED)
                if scope_named is not _UNDEFINED and scope_named != chain_scope:
                    incomplete.append(
                        f"Page {n}'s nextCursor belongs to the walk of {js_json(scope_named)}, not of "
                        f"{js_json(chain_scope)}."
                    )

    rng = position_range(rows)
    start = rng[0] if rng is not None else 1
    # Any reason but a late start leaves the chain's tip unestablished.
    tip_open = len(incomplete) > 0
    if start > 1:
        incomplete.append(
            f"The walk starts at position {start}, not at the chain's first entry: the pages before it are not here."
        )
    complete = not incomplete

    # The org the entries sign, which the chain is filed under.
    signed_org: object = next((o for o in (_signed_org_of(r) for r in rows) if o is not _UNDEFINED), _UNDEFINED)
    org_id = cast("str | None", signed_org) if signed_org is not _UNDEFINED else stated_org_id
    checkpoint_key = schema_checkpoint_key(org_id)

    page_reads = [
        t
        for t in (_get(_get(p["chainMetadata"], "checkpointEvidence"), "evidenceReadAt") for p in read)
        if isinstance(t, str) and rfc3339_ms(t) is not None
    ]
    latest_read: str | None = None
    for t in page_reads:
        if latest_read is None or cast("int", rfc3339_ms(t)) > cast("int", rfc3339_ms(latest_read)):
            latest_read = t
    read_times = page_read_times(
        read, export_date, notes, PageReadTime(latest_read, "checkpoint_evidence") if latest_read is not None else None
    )
    read_times_note(export_date, read_times, notes)
    walk_read = latest_read_time(read_times)
    read_at = walk_read.export_date
    row_read_times = [read_times[n] for n in row_page]

    chain_options: dict[str, Any] = {
        "public_keys": public_keys,
        "require_key_id": require_key_id,
        "require_supplied_keys": require_supplied_keys,
        "agent_keys": agent_keys,
        "federation_keys": federation_keys,
        "trust_anchors": trust_anchors,
        "distrusted_keys": distrusted_keys,
        "allow_after_retirement": allow_after_retirement,
    }
    count_option: dict[str, Any] = {"expected_entry_count": expected_entry_count} if expected_entry_count is not None else {}
    chains: list[ExportChainResult] = []
    by_chain, unreadable = group_anchor_documents(documents_given)
    walk_judged = judged_through_of(read_at)
    verdicts: list[AnchorVerdict] = [walk_verdict(v, None) for v in unreadable]
    judged_through_iat = walk_judged
    judged_through_source: Literal["pages", "exportDate", "checkpointEvidence"] | None = (
        None if walk_judged is None else judged_through_source_of(walk_read.latest_source)
    )
    acknowledgements = WalkAcknowledgements(
        "none",
        "The walk applies no checkpointEvidence block, so no acknowledgement of lost history is in reach and none "
        "accounts for a disagreement.",
    )
    if rows:
        is_slice = not complete
        cm = first_cm
        # A slice is held to the checkpoint block only when it holds both the
        # checkpoint's position and the tip the block was read at.
        block: object = cm.get("checkpointEvidence", _UNDEFINED)
        checkpoint_at = _get(_get(block, "checkpoint"), "chainPosition")
        tip_at = _get(block, "lastEntryPosition")
        evidence_held = (
            _is_number(checkpoint_at)
            and rng is not None
            and cast("float", checkpoint_at) >= rng[0]
            and (not _is_number(tip_at) or cast("float", tip_at) <= rng[1])
        )
        if is_slice and not evidence_held and block is not _UNDEFINED and block is not None:
            notes.append(
                "chainMetadata.checkpointEvidence was not applied: the walk holds a slice of the chain that does not "
                "reach both the checkpoint's position and the tip the block was read at."
            )
        if is_slice and count_option:
            count_option = {}
            notes.append("expectedEntryCount was not applied: the walk holds a slice of the chain, not the whole chain.")
        meta: dict[str, Any] = {
            **merged.meta,
            "recordId": checkpoint_key,
        }
        # The first page's block, taken whole: read before that page read the
        # whole chain, so the chain at the walk's start holds its position.
        if is_slice:
            if evidence_held:
                meta["checkpointEvidence"] = block
        else:
            if block is not _UNDEFINED:
                meta["checkpointEvidence"] = block
            if "expectedEntries" in cm:
                meta["expectedEntries"] = cm["expectedEntries"]
            if walk_total is not None:
                meta["totalEntries"] = walk_total
        doc: dict[str, Any] = {
            "exportMetadata": meta,
            "entries": [entry_of_row(r) for r in rows],
            "verificationGuide": {"unsignedFields": list(merged.unsigned_fields)},
        }
        start_row = by_position.get(start)
        start_hash: object = start_row.get("previousHash") if start_row is not None else None
        start_link = start_hash if isinstance(start_hash, str) else None
        first_held = rng[0] if rng is not None else 0
        last_held = rng[1] if rng is not None else 0
        slice_reason: str | None = None
        if is_slice:
            parts: list[str] = []
            if start > 1:
                missing = "position 1 is" if start == 2 else f"positions 1 to {start - 1} are"
                parts.append(
                    f"The walk holds positions {start} to {rng[1] if rng is not None else start}; {missing} not in it."
                )
            if tip_open:
                parts.append(
                    "The walk is not established as complete (see walk.incomplete), so the chain's tip is not "
                    "established."
                )
            slice_reason = " ".join(parts)
        evidence: object = meta.get("checkpointEvidence")
        stated_judged = _get(evidence, "anchorsJudgedThroughIat")
        block_judged = safe_int(stated_judged) if isinstance(evidence, Mapping) else None
        if block_judged is not None:
            judged_through_iat = block_judged
            judged_through_source = "checkpointEvidence"
        if isinstance(evidence, Mapping):
            acknowledgements = WalkAcknowledgements(
                "checkpoint-evidence",
                "The acknowledgements of lost history are the ones the applied checkpointEvidence block lists; "
                "chains[0].result.acknowledgedRewinds reports each.",
            )
        rows_listed = listed.get(checkpoint_key, []) if listed is not None else []
        held_to: list[ChainHeldTo] = [held_by_pages(last_held)]
        org_for_identity = stated_org_id
        reading = ChainReading(
            slice=ChainSlice(start, start_link if start > 1 else None, tip_open) if is_slice else None,
            entry_read_times=[t.export_date for t in row_read_times],
            identity=lambda lst: _schema_chain_identity(checkpoint_key, org_for_identity, lst),
            anchors=ExportAnchorsWalkView(
                judged_through_iat=walk_judged,
                held_in_part=HeldInPart(
                    slice_reason,
                    first_held if start > 1 else None,
                    last_held if tip_open else None,
                )
                if slice_reason is not None
                else None,
                checkpoints=listed_envelope_shas(rows_listed),
            ),
            listed_checkpoints=ListedCheckpointsReading(
                rows_listed,
                ListedCheckpointView(
                    first_held, last_held, not tip_open, block_judged if block_judged is not None else walk_judged
                ),
                lambda h: held_to.__setitem__(0, h),
            )
            if rows_listed
            else None,
        )
        docs = by_chain.get(checkpoint_key)
        result = verify_export_chain(
            doc,
            reading,
            **chain_options,
            **count_option,
            **({"anchor_documents": docs} if docs is not None else {}),
        )
        verdicts.extend(walk_verdict(v, checkpoint_key) for v in result.anchors.verdicts)
        # A run from position 1 that reaches a signed checkpoint is whole through it.
        whole = not is_slice or (start == 1 and held_to[0].by == "signed_checkpoint")
        chains.append(
            ExportChainResult(
                chain_key=checkpoint_key,
                chain="schema",
                first_position=first_held,
                last_position=last_held,
                extent="whole" if whole else "slice",
                held_to=held_to[0],
                result=result if whole else cap_slice(result),
                slice_reason=slice_reason if not whole else None,
            )
        )
    else:
        # Options are refused the same way whether or not the walk holds an entry.
        verify_export_chain(
            {
                "exportMetadata": {
                    "recordId": checkpoint_key,
                    "exportFormatVersion": "2.0",
                    "canonicalization": "RFC8949-CDE",
                },
                "entries": [],
            },
            ChainReading(),
            **chain_options,
            **count_option,
        )

    for chain_key, docs in by_chain.items():
        if chain_key == checkpoint_key and rows:
            continue
        what = "The walk holds no entry of it." if chain_key == checkpoint_key else "A schema-chain walk holds one chain."
        verdicts.extend(chain_not_held_verdict(chain_key, d, what) for d in docs)
    if listed is not None:
        other_count = sum(len(lst) for key, lst in listed.items() if key != checkpoint_key or not rows)
        if other_count > 0:
            notes.append(
                f"{other_count} listed checkpoint{' is' if other_count == 1 else 's are'} filed under chains the "
                f"walk holds no entry of, and {'was' if other_count == 1 else 'were'} not compared."
            )

    base = walk_result(
        WalkParts(
            chains=chains,
            findings=findings,
            walk=ExportWalkReport(len(read), len(rows), complete, incomplete, notes),
            export_date=read_at,
            read_source=walk_read.source,
            chain_read_times=[
                ChainReadTime(c.chain_key, t.export_date, t.source)
                for c in chains
                for t in [latest_read_time(row_read_times)]
            ],
            anchors=walk_anchors_report(
                given=len(documents_given or []) > 0,
                judged_through_iat=judged_through_iat,
                judged_through_source=judged_through_source,
                acknowledgements=acknowledgements,
                verdicts=verdicts,
            ),
            unsigned_fields=merged.unsigned_fields,
        )
    )
    integrity: object = first_cm.get("chainIntegrity")
    reason: object = first_cm.get("chainIntegrityReason")
    broken: object = first_cm.get("brokenAtPosition")
    return VerifySchemaChainExportResult(
        **{f: getattr(base, f) for f in base.__dataclass_fields__},
        org_id=org_id,
        org_id_source="signed" if signed_org is not _UNDEFINED else "stated",
        checkpoint_key=checkpoint_key,
        server_statement=SchemaChainServerStatement(
            integrity if isinstance(integrity, bool) else None,
            reason if isinstance(reason, str) else None,
            cast("int | float", broken) if _is_number(broken) else None,
            walk_total,
        ),
    )


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=False)
    except (binascii.Error, ValueError):
        return b""


def _signed_statement(cose_sign1: object) -> Mapping[str, Any] | None:
    """An entry's signed in-toto Statement, or None when the envelope does not decode."""
    if not isinstance(cose_sign1, str):
        return None
    parts = decode_cose_parts(_b64(cose_sign1))
    if parts is None:
        return None
    try:
        statement: object = cbor_whole(parts[1])
    except Exception:
        return None
    if not isinstance(statement, Mapping) or not cbor_plain(cast("Mapping[object, object]", statement), text_keys=True):
        return None
    return cast("Mapping[str, Any]", statement)


def _signed_org_of(row: Mapping[str, Any]) -> object:
    """The org id an entry signs (``predicate.org_id``, a string or None), or
    ``_UNDEFINED`` when it signs none."""
    statement = _signed_statement(row.get("coseSign1"))
    predicate = statement.get("predicate") if statement is not None else None
    if not isinstance(predicate, Mapping) or "org_id" not in predicate:
        return _UNDEFINED
    org: object = cast("Mapping[str, Any]", predicate)["org_id"]
    return org if isinstance(org, str) or org is None else _UNDEFINED


def _same(a: str | None, b: str | None) -> bool:
    return b is None if a is None else b is not None and a.lower() == b.lower()


def _schema_label(org: str | None) -> str:
    return "no org (the Server-wide chain)" if org is None else f"org {org}"


def _schema_chain_identity(
    checkpoint_key: str, stated_org_id: str | None, entries: Sequence[Mapping[str, Any]]
) -> tuple[str, BrokenAt | None]:
    """The schema chain's entries held to being its entries: no record id, a
    schema-registry entry type whose outcome the entry signs, the schema-event
    predicate and subject, and the org the chain belongs to, by the org id
    each entry signs. The first disagreement is
    CHAIN_PAYLOAD_BINDING_MISMATCH at its entry's position."""
    chain_org: tuple[str | None, int | float] | None = None
    for raw in entries:
        chain_position: object = raw.get("chainPosition")
        position = cast("int | float", chain_position) if _is_number(chain_position) else 0

        def fail(detail: str, _position: int | float = position) -> tuple[str, BrokenAt | None]:
            return checkpoint_key, BrokenAt(
                position=cast("int", _position), code="CHAIN_PAYLOAD_BINDING_MISMATCH", detail=detail
            )

        record_id: object = raw.get("recordId")
        if record_id is not None:
            return fail(f"The entry names record {js_json(record_id)}; a schema-chain entry is on no record.")
        entry_type: object = raw.get("entryType")
        outcome = _OUTCOME.get(entry_type) if isinstance(entry_type, str) else None
        if outcome is None:
            return fail(
                f"The entry is a {js_json(entry_type)} entry; a schema chain holds SCHEMA_REGISTERED, "
                "SCHEMA_IMPORTED and SCHEMA_DIGEST_MISMATCH entries only."
            )
        statement = _signed_statement(_get(raw.get("integrity"), "coseSign1"))
        # An envelope that does not decode fails the chain walk by itself.
        if statement is None:
            continue
        predicate: object = statement.get("predicate")
        if (
            statement.get("predicateType") != _SCHEMA_EVENT_PREDICATE
            or not isinstance(predicate, Mapping)
            or "record_id" in predicate
            or "org_id" not in predicate
        ):
            return fail(
                f"The entry signs a {js_json(statement.get('predicateType'))} statement, not a schema-registry "
                f"event ({_SCHEMA_EVENT_PREDICATE})."
            )
        pred = cast("Mapping[str, Any]", predicate)
        if pred.get("outcome", _UNDEFINED) != outcome or isinstance(pred.get("outcome"), bool):
            return fail(
                f"The entry is a {entry_type} entry and signs outcome {js_json(pred.get('outcome'))}, where "
                f"{entry_type} signs {outcome}."
            )
        org: object = pred["org_id"]
        if org is not None and not isinstance(org, str):
            return fail(f"The entry signs org_id {js_json(org)}, which is not an org id or null.")
        subject: object = statement.get("subject")
        s0 = (
            cast("Mapping[str, Any]", cast("list[object]", subject)[0])
            if isinstance(subject, list) and subject and isinstance(cast("list[object]", subject)[0], Mapping)
            else None
        )
        digest_map: object = s0.get("digest") if s0 is not None else None
        digest: object = cast("Mapping[str, Any]", digest_map).get("sha256") if isinstance(digest_map, Mapping) else None
        named = f"{js_text(pred.get('schema_type', _UNDEFINED))}:{js_text(pred.get('schema_version', _UNDEFINED))}"
        expected = hashlib.sha256(named.encode("utf-8")).hexdigest()
        if s0 is None or s0.get("name") != "schema_artifact" or not isinstance(digest, bytes) or digest.hex() != expected:
            return fail(f"The entry's signed subject is not the schema_artifact digest of {named}.")
        if chain_org is None:
            chain_org = (org, position)
        elif not _same(chain_org[0], org):
            return fail(
                f"The entry signs {_schema_label(org)}, and the entry at position {js_text(chain_org[1])} signs "
                f"{_schema_label(chain_org[0])}: the chain holds two orgs' registrations."
            )
        if not _same(org, stated_org_id):
            return fail(
                f"The entry signs {_schema_label(org)}, and chainMetadata.orgId states "
                f"{_schema_label(stated_org_id)}: the unsigned metadata was edited, or the entry is another chain's."
            )
    return checkpoint_key, None
