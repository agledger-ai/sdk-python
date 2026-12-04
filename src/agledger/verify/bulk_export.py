"""Verify a walk of the bulk export, ``GET /v1/audit-vault/export``: every page
of one query, from the first to the one whose ``nextCursor`` is null.

A page carries a slice of the vault in insertion order, the record chains
interleaved, so one page usually ends inside several chains. The walk is the
unit: its rows are grouped by ``recordId``, each group is put in chain order
and verified as a record export of those entries is (keys and their trust
walk, signatures, links, signed claims, batch proofs, the payload binding with
``on_behalf_of`` and ``traceparent`` restored from the envelope, and the
signed record id), with the key material of every page merged.

A chain the walk holds from position 1, in a walk read to its end, gets the
record export's verdict. One that starts above position 1 (a ``from`` filter,
or a walk begun past its first page), or whose tip the walk does not establish
(a walk that stops before its end), is a slice: its entries and the links
between them are verified, the first entry's link to the entry before it is
taken from the row, and the verdict reads at best ``unanchored``. A query with
a ``to`` bound ends every chain at that instant, so its chains are slices too.
The bound is read from the walk's cursors, or from the page's ``queryHash``
(the hash of the query's filter) on a walk of one page, which carries no
cursor; a walk whose pages establish neither holds every chain as a slice. A
missing position inside the run is CHAIN_POSITION_GAP, as on a record export.

Every chain is verified through the last position the walk holds of it, held
there by the page content, or by a listed signed checkpoint of that position
(``checkpoints``). A slice from position 1 whose last position such a
checkpoint signs is whole through it. Mirrors verify-core's
``bulk-export.ts``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from agledger.verify.anchors import (
    AnchorDocumentInput,
    AnchorVerdict,
    HeldInPart,
    RewindAcknowledgement,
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
from agledger.verify.history_seal import PLATFORM_OPS_CHAIN_KEY
from agledger.verify.key_statements import DistrustedKey
from agledger.verify.verify_export import (
    BrokenAt,
    ChainReading,
    ChainSlice,
    ListedCheckpointsReading,
    VerifyExportResult,
    _signed_record_id,  # pyright: ignore[reportPrivateUsage]
    deep_equal,
    js_text,
    verify_export_chain,
)
from agledger.verify.walk_anchors import (
    AcknowledgementItem,
    WalkAcknowledgements,
    chain_not_held_verdict,
    group_anchor_documents,
    judged_through_of,
    judged_through_source_of,
    platform_ops_acknowledgements,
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

__all__ = ["BulkQueryFilter", "BulkWalkQuery", "VerifyBulkExportResult", "verify_bulk_export"]

_FN = "verify_bulk_export"

#: The keyset position before every entry: the cursor an empty first page returns.
_UUIDV7_ORIGIN = "00000000-0000-7000-8000-000000000000"

_SCHEMA_ENTRY_TYPES = frozenset({"SCHEMA_REGISTERED", "SCHEMA_IMPORTED", "SCHEMA_DIGEST_MISMATCH"})

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)

#: The bulk export's largest page.
_MAX_LIMIT = 500


@dataclass(frozen=True)
class BulkQueryFilter:
    """The filter a bulk walk was served under."""

    from_: str | None
    to: str | None
    record_id: str | None
    agent_id: str | None
    limit: int | None

    def to_json(self) -> dict[str, Any]:
        return {
            "from": self.from_,
            "to": self.to,
            "recordId": self.record_id,
            "agentId": self.agent_id,
            "limit": self.limit,
        }


@dataclass(frozen=True)
class BulkWalkQuery:
    """The query a bulk walk was served under, as far as the pages establish
    it. ``established``: the pages establish the query's time bounds.
    ``source``: ``query_hash`` (a page's ``bulkExport.queryHash`` or
    ``bulkExports[].queryHash`` is the hash of this filter) or ``cursor`` (the
    walk's cursors carry its scope); None when neither establishes it. A
    ``to`` bound ends every chain at an instant rather than at its tip, so a
    chain's tip is established only on a walk whose query is."""

    established: bool
    source: Literal["query_hash", "cursor"] | None
    filter: BulkQueryFilter | None
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "established": self.established,
            "source": self.source,
            "filter": self.filter.to_json() if self.filter is not None else None,
            "detail": self.detail,
        }


@dataclass
class VerifyBulkExportResult(ExportWalkResult):
    """The result of :func:`verify_bulk_export`. ``server_statement_hash_chain_valid``:
    what the Server stated about each page, in page order (its check of the
    links between rows of one record that sit next to each other on the page,
    ``chainMetadata.hashChainValid``; None where a page states none).
    Unsigned, and no part of the verdict. JSON ``serverStatement.hashChainValid``."""

    server_statement_hash_chain_valid: list[bool | None]
    query: BulkWalkQuery
    kind: Literal["bulk"] = "bulk"

    def to_json(self, result_json: Callable[[VerifyExportResult], Any]) -> dict[str, Any]:
        """The result in verify-core's JSON shape, each chain's result written by ``result_json``."""
        return {
            "kind": self.kind,
            **self._base_json(result_json),
            "serverStatement": {"hashChainValid": list(self.server_statement_hash_chain_valid)},
            "query": self.query.to_json(),
        }


@dataclass
class _Plan:
    chain_key: str
    rows: list[Mapping[str, Any]]
    first: int
    last: int
    tip_open: bool
    slice_reason: str | None
    doc: dict[str, Any]
    slice: ChainSlice | None

    @property
    def record_id(self) -> str:
        return cast("str", self.doc["exportMetadata"]["recordId"])


def verify_bulk_export(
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
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    checkpoints: Sequence[Mapping[str, Any]] | None = None,
    export_date: str | None = None,
    **unknown: object,
) -> VerifyBulkExportResult:
    """Verify a walk of the bulk export offline.

    :param pages: The walk in page order: parsed JSON pages, or the NDJSON
        text of each page (``?format=ndjson``), or one string holding the
        NDJSON of every page one after another. A single page is read as a
        walk of one.
    :param anchor_documents: Anchor documents from the Server's anchor bucket
        (see :func:`~agledger.verify.verify_export`). Each is compared with the
        chain its checkpoint signs, when the walk holds that chain, judged
        through the walk's read time (``read_time.export_date``, the latest
        page read time) less one second: an anchor signed after it is listed
        and not judged. With no read time, an anchor at or below the last
        entry the walk holds of its chain is judged and one above it is
        listed. On a chain the walk holds in part, an anchor outside the run
        it holds reads ``chain_held_in_part``. Acknowledgements of lost history
        are the RESTORE_EPOCH entries of the platform-ops chain, when the walk
        holds that chain whole (a walk under a platform key); otherwise none is
        in reach.
    :param checkpoints: Pages of ``GET /v1/audit-vault/checkpoints``. Each
        listed checkpoint filed under a chain the walk holds is verified
        (claim, key, signature, key window) and held to the entry at its
        position; one at the last position the walk holds holds the chain's
        end there (``chains[].held_to``). A disagreement fails the chain:
        CHECKPOINT_HASH_MISMATCH, or CHECKPOINT_ROW_MISSING for one signed
        before ``export_date`` above the last entry of a chain whose tip the
        walk establishes.
    :param export_date: When the last page of the walk was read (RFC 3339),
        for pages that state no read time (a Server before 4.0.0). A page
        that states its own ``exportMetadata.exportDate`` (on NDJSON, the
        metadata line's ``exportDate``) is read at it, and this option dates
        only the pages that state none. A batched entry that carries no
        inclusion proof is read as waiting for its batch head when it was
        written within ``BATCH_PENDING_GRACE_SECONDS`` before its page's read
        time, and fails BATCH_UNATTESTED when written earlier. An entry on a
        page no read time dates fails BATCH_UNATTESTED, as on a record export
        that states no read time, and ``read_time.undated`` lists it.

    The key options are :func:`~agledger.verify.verify_export`'s.

    Raises ``TypeError`` when the input holds no page or is not bulk export
    pages (a page of the schema-chain export names
    :func:`~agledger.verify.verify_schema_chain_export`), on a malformed
    option, and on ``expected_entry_count``, which holds one chain and a walk
    holds many. A malformed entry inside a well-formed page is a failure on
    its chain, never a raise.
    """
    if "expected_entry_count" in unknown:
        raise TypeError(
            f"{_FN}: expected_entry_count holds one chain's length, and a bulk walk holds many. Hold a record's "
            "chain to a count with its GET /v1/records/{id}/audit-export document and verify_export."
        )
    if unknown:
        raise TypeError(f"{_FN}: unknown option {next(iter(unknown))}.")
    assert_export_date(_FN, export_date)
    documents_given = read_walk_anchor_documents(_FN, anchor_documents)
    listed = read_checkpoint_pages(_FN, checkpoints)
    read = read_pages(pages, "bulk", _FN)
    if not read:
        raise TypeError(f"{_FN}: the input holds no page.")
    merged = merge_page_metadata(read)
    findings: list[ExportWalkFinding] = list(merged.findings)
    incomplete: list[str] = []
    notes: list[str] = []

    # The rows, each once, by chain in the order the walk first reaches it.
    by_id: dict[str, tuple[Mapping[str, Any], int]] = {}
    # The page each row kept was served on (0-based), for its read time.
    row_page: dict[int, int] = {}
    groups: dict[str, dict[int | str, Mapping[str, Any]]] = {}
    last_id: str | None = None
    cursor_scope: tuple[int, str] | None = None
    # An upper time bound on the query (its ``to``, which every cursor of the
    # walk carries) ends each chain at an instant rather than at its tip.
    up_to: str | None = None
    for i, page in enumerate(read):
        n = i + 1
        out_of_order = False
        for j, row in enumerate(cast("list[Mapping[str, Any]]", page["data"])):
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
                if last_id is not None and row_id <= last_id:
                    out_of_order = True
                last_id = row_id
            record_id: object = row.get("recordId")
            if not isinstance(record_id, str) or record_id == "":
                findings.append(
                    ExportWalkFinding(
                        "CHAIN_MALFORMED_ENTRY",
                        n,
                        f"Page {n} data[{j}]{'' if row_id is None else f' (entry {raw_id})'} carries no recordId, "
                        "so it is on no record chain.",
                    )
                )
                continue
            group = groups.setdefault(record_id.lower(), {})
            pos = position_of(row)
            at: int | str = pos if pos is not None else f"row {n}:{j}"
            other = group.get(at)
            if other is not None:
                findings.append(
                    ExportWalkFinding(
                        "EXPORT_PAGE_CONFLICT",
                        n,
                        f"Record {record_id} holds two different entries at position {at}: "
                        f"{js_text(other.get('id', _undefined()))} and {js_text(row.get('id', _undefined()))}.",
                    )
                )
                continue
            group[at] = row
            row_page[id(row)] = i
        if out_of_order:
            incomplete.append(
                f"The entries through page {n} are not in the order the Server serves them (ascending entry id): "
                "the pages are out of order or not from one walk."
            )

        last = i == len(read) - 1
        next_cursor: object = page.get("nextCursor", _undefined())
        has_more: object = page.get("hasMore", _undefined())
        held_back = page.get("heldBack") is True
        ends = next_cursor is None and has_more is not True and not held_back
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
            retry: object = page.get("retryAfterSeconds")
            incomplete.append(
                "The last page was held back: entries were written above the Server's visibility ceiling and were "
                "not yet readable. Request its nextCursor again"
                f"{f' after {js_text(retry)} seconds' if _is_number(retry) else ''} and add the pages that follow."
                if held_back
                else "The last page has a nextCursor: more entries follow it. Request the pages that follow and "
                "verify the whole walk."
            )
        if isinstance(next_cursor, str):
            cursor = decode_cursor(next_cursor)
            after: object = cursor.get("after_id") if cursor is not None else None
            if cursor is None or not isinstance(after, str):
                notes.append(
                    f"Page {n}'s nextCursor does not decode as the Server's keyset cursor, so it was not compared "
                    "with the page's last entry."
                )
            else:
                expected = last_id if last_id is not None else _UUIDV7_ORIGIN
                if after.lower() != expected:
                    incomplete.append(
                        f"Page {n}'s nextCursor resumes after entry {after}, and the last entry read through page "
                        f"{n} is {expected}: the pages are not one walk."
                    )
                rest = {k: v for k, v in cursor.items() if k != "after_id"}
                if isinstance(rest.get("to"), str):
                    up_to = cast("str", rest["to"])
                scope = _js_stringify([[k, rest[k]] for k in sorted(rest)])
                if cursor_scope is None:
                    cursor_scope = (n, scope)
                elif cursor_scope[1] != scope:
                    incomplete.append(
                        f"Page {n}'s nextCursor was issued for another query than page {cursor_scope[0]}'s: the "
                        "pages are not one walk."
                    )
    complete = not incomplete
    entries = sum(len(g) for g in groups.values())
    read_times = page_read_times(read, export_date, notes)
    walk_read = latest_read_time(read_times)
    read_times_note(export_date, read_times, notes)

    def row_read_times(rows: Sequence[Mapping[str, Any]]) -> list[PageReadTime]:
        out: list[PageReadTime] = []
        for r in rows:
            at = row_page.get(id(r))
            out.append(read_times[at] if at is not None else PageReadTime(None, None))
        return out

    query = _walk_query(read, groups)
    if query.filter is not None and query.filter.to is not None:
        up_to = query.filter.to

    # Each chain's run and what the walk establishes about its ends.
    plans: list[_Plan] = []
    for chain_key, group in groups.items():
        rows = list(group.values())
        rng = position_range(rows)
        start = rng[0] if rng is not None else 1
        tip = (
            "The walk is not established as complete (see walk.incomplete), so the chain's tip is not established."
            if not complete
            else f"The query reads entries written up to {up_to} (its to filter), so the chain's tip is not "
            "established."
            if up_to is not None
            else "The pages do not establish the query (see query), and a to bound ends every chain at an instant, "
            "so the chain's tip is not established."
            if not query.established
            else None
        )
        if start > 1:
            missing = "position 1 is" if start == 2 else f"positions 1 to {start - 1} are"
            slice_reason: str | None = (
                f"The walk holds positions {start} to {rng[1] if rng is not None else start} of this chain; "
                f"{missing} not in it (a from filter, or a walk begun past its first page)."
                f"{'' if tip is None else f' {tip}'}"
            )
        else:
            slice_reason = tip
        start_row = next((r for r in rows if position_of(r) == start and not isinstance(r.get("chainPosition"), bool)), None)
        start_hash: object = start_row.get("previousHash") if start_row is not None else None
        first_record: object = rows[0].get("recordId") if rows else None
        meta: dict[str, Any] = {
            **merged.meta,
            "recordId": first_record if first_record is not None else chain_key,
        }
        plans.append(
            _Plan(
                chain_key=chain_key,
                rows=rows,
                first=rng[0] if rng is not None else 0,
                last=rng[1] if rng is not None else 0,
                tip_open=tip is not None,
                slice_reason=slice_reason,
                doc={
                    "exportMetadata": meta,
                    "entries": [entry_of_row(r) for r in rows],
                    "verificationGuide": {"unsignedFields": list(merged.unsigned_fields)},
                },
                slice=ChainSlice(
                    start,
                    start_hash if start > 1 and isinstance(start_hash, str) else None,
                    tip is not None,
                )
                if start > 1 or tip is not None
                else None,
            )
        )

    by_chain, unreadable = group_anchor_documents(documents_given)
    judged_through_iat = judged_through_of(walk_read.export_date)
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

    def verify_plan(plan: _Plan, acknowledgements: Sequence[RewindAcknowledgement]) -> tuple[VerifyExportResult, ChainHeldTo]:
        docs = by_chain.get(plan.chain_key)
        rows_listed = listed.get(plan.chain_key, []) if listed is not None else []
        held: list[ChainHeldTo] = [held_by_pages(plan.last)]
        reading = ChainReading(
            slice=plan.slice,
            entry_read_times=[t.export_date for t in row_read_times(plan.rows)],
            identity=lambda lst: _record_chain_identity(plan.record_id, lst),
            anchors=ExportAnchorsWalkView(
                judged_through_iat=judged_through_iat,
                held_in_part=HeldInPart(
                    plan.slice_reason,
                    plan.first if plan.first > 1 else None,
                    plan.last if plan.tip_open else None,
                )
                if plan.slice_reason is not None
                else None,
                acknowledgements=tuple(acknowledgements),
                checkpoints=listed_envelope_shas(rows_listed),
            ),
            listed_checkpoints=ListedCheckpointsReading(
                rows_listed,
                ListedCheckpointView(plan.first, plan.last, not plan.tip_open, judged_through_iat),
                lambda h: held.__setitem__(0, h),
            )
            if rows_listed
            else None,
        )
        result = verify_export_chain(
            plan.doc, reading, **chain_options, **({"anchor_documents": docs} if docs is not None else {})
        )
        return result, held[0]

    # The platform-ops chain first: a walk that holds it whole holds the
    # acknowledgements of lost history every other chain's anchors are read with.
    results: dict[str, tuple[VerifyExportResult, ChainHeldTo]] = {}
    acknowledgements: list[RewindAcknowledgement] = []
    ops = next((p for p in plans if p.chain_key == PLATFORM_OPS_CHAIN_KEY), None)
    if ops is None:
        ack_source = WalkAcknowledgements(
            "none",
            "The walk holds no platform-ops chain (a walk under an org admin key leaves it out), so no "
            "acknowledgement of lost history is in reach and none accounts for a disagreement.",
        )
    else:
        first_run = verify_plan(ops, [])
        whole = ops.first == 1 and (not ops.tip_open or first_run[1].by == "signed_checkpoint")
        if not whole:
            ack_source = WalkAcknowledgements(
                "none",
                f"The walk holds the platform-ops chain in part (positions {ops.first} to {ops.last}), so its "
                "acknowledgements of lost history are not established and none accounts for a disagreement.",
            )
            results[ops.chain_key] = first_run
        else:
            acknowledgements = platform_ops_acknowledgements(ops.rows, first_run[0])
            ack_source = WalkAcknowledgements(
                "platform-ops-chain",
                f"The walk holds the platform-ops chain whole (positions 1 to {ops.last}); its RESTORE_EPOCH entries "
                "that verified with their links are the acknowledgements of lost history "
                f"({len(acknowledgements)}).",
                tuple(AcknowledgementItem(a.entry_id, a.chain_position, a.state, a.iat) for a in acknowledgements),
            )
            results[ops.chain_key] = (
                verify_plan(ops, acknowledgements)
                if ops.chain_key in by_chain and acknowledgements
                else first_run
            )

    chains: list[ExportChainResult] = []
    verdicts: list[AnchorVerdict] = [walk_verdict(v, None) for v in unreadable]
    for plan in plans:
        result, held_to = results.get(plan.chain_key) or verify_plan(plan, acknowledgements)
        # A run from position 1 that reaches a signed checkpoint is whole through it.
        whole_through = plan.first == 1 and plan.tip_open and held_to.by == "signed_checkpoint"
        reason = None if whole_through else plan.slice_reason
        verdicts.extend(walk_verdict(v, plan.record_id) for v in result.anchors.verdicts)
        chains.append(
            ExportChainResult(
                chain_key=plan.record_id,
                chain="platform-ops" if plan.chain_key == PLATFORM_OPS_CHAIN_KEY else "record",
                first_position=plan.first,
                last_position=plan.last,
                extent="whole" if reason is None else "slice",
                held_to=held_to,
                result=result if reason is None else cap_slice(result),
                slice_reason=reason,
            )
        )
    for chain_key, docs in by_chain.items():
        if chain_key in groups:
            continue
        what = (
            "The walk holds no platform-ops chain, so it is a walk of one org's chains or of part of the vault."
            if ops is None
            else "The walk read no entry of it."
        )
        verdicts.extend(chain_not_held_verdict(chain_key, d, what) for d in docs)
    if listed is not None:
        other_count = sum(len(lst) for key, lst in listed.items() if key not in groups)
        if other_count > 0:
            notes.append(
                f"{other_count} listed checkpoint{' is' if other_count == 1 else 's are'} filed under chains the "
                f"walk holds no entry of, and {'was' if other_count == 1 else 'were'} not compared."
            )
    # Options are refused the same way whether or not the walk holds an entry.
    if not chains:
        verify_export_chain(
            {
                "exportMetadata": {
                    "recordId": _UUIDV7_ORIGIN,
                    "exportFormatVersion": "2.0",
                    "canonicalization": "RFC8949-CDE",
                },
                "entries": [],
            },
            ChainReading(),
            **chain_options,
        )

    base = walk_result(
        WalkParts(
            chains=chains,
            findings=findings,
            walk=ExportWalkReport(len(read), entries, complete, incomplete, notes),
            export_date=walk_read.export_date,
            read_source=walk_read.source,
            chain_read_times=[
                ChainReadTime(cast("str", plan.doc["exportMetadata"]["recordId"]), t.export_date, t.source)
                for plan in plans
                for t in [latest_read_time(row_read_times(plan.rows))]
            ],
            anchors=walk_anchors_report(
                given=len(documents_given or []) > 0,
                judged_through_iat=judged_through_iat,
                judged_through_source=None
                if judged_through_iat is None
                else judged_through_source_of(walk_read.latest_source),
                acknowledgements=ack_source,
                verdicts=verdicts,
            ),
            unsigned_fields=merged.unsigned_fields,
        )
    )
    return VerifyBulkExportResult(
        **{f: getattr(base, f) for f in base.__dataclass_fields__},
        server_statement_hash_chain_valid=[
            hv if isinstance(hv := cast("Mapping[str, Any]", p["chainMetadata"]).get("hashChainValid"), bool) else None
            for p in read
        ],
        query=query,
    )


def _undefined() -> object:
    from agledger.verify.verify_export import _UNDEFINED  # pyright: ignore[reportPrivateUsage]

    return _UNDEFINED


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _js_stringify(value: object) -> str:
    """``JSON.stringify`` of parsed JSON."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _filter_hash(agent_id: str | None, cursor: str | None, from_: str | None, limit: int, record_id: str | None,
                 to: str | None) -> str:
    """The RFC 8785 form of the filter a bulk page's read-transparency manifest hashes."""
    ordered = {"agentId": agent_id, "cursor": cursor, "from": from_, "limit": limit, "recordId": record_id, "to": to}
    return hashlib.sha256(_js_stringify(ordered).encode("utf-8")).hexdigest()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _walk_query(pages: Sequence[Mapping[str, Any]], groups: Mapping[str, object]) -> BulkWalkQuery:
    """The query the pages were served under. A page logged as a read carries
    the hash of its filter (``queryHash``); the filter is found by hashing the
    ones the pages make possible: the scope the walk's cursors carry, or, on a
    walk whose cursors carry none, no time bound with no record or agent
    filter, the one record every row is on, or an agent some row names, each
    at every page size. A query a filter outside these was served under (a
    time bound on a walk of one page) is not established."""
    scope: Mapping[str, Any] | None = None
    for page in pages:
        cursor = decode_cursor(page.get("nextCursor"))
        if cursor is not None and isinstance(cursor.get("after_id"), str):
            scope = cursor
            break
    scopes: list[tuple[str | None, str | None, str | None, str | None]] = []
    if scope is not None:
        scopes.append((_text(scope.get("from")), _text(scope.get("to")), _text(scope.get("recordId")), _text(scope.get("agentId"))))
    else:
        all_rows = [r for p in pages for r in cast("list[Mapping[str, Any]]", p["data"])]
        records: list[str | None] = [None, *([_text(all_rows[0].get("recordId"))] if all_rows else [])] if len(groups) == 1 else [None]
        agents: dict[str, None] = {}
        for r in all_rows:
            owner: object = r.get("actorOwnerId")
            if isinstance(owner, str) and _UUID.fullmatch(owner) is not None:
                agents[owner] = None
        scopes.extend((None, None, record_id, agent_id) for record_id in records for agent_id in [None, *agents])
    for i, page in enumerate(pages):
        hashes: set[str] = set()
        logged: object = page.get("bulkExport")
        if isinstance(logged, Mapping) and isinstance(h := cast("Mapping[str, Any]", logged).get("queryHash"), str):
            hashes.add(h)
        many: object = page.get("bulkExports")
        for b in cast("list[object]", many) if isinstance(many, list) else []:
            if isinstance(b, Mapping) and isinstance(h := cast("Mapping[str, Any]", b).get("queryHash"), str):
                hashes.add(h)
        if not hashes:
            continue
        cursor_text = None if i == 0 else _text(pages[i - 1].get("nextCursor"))
        for from_, to, record_id, agent_id in scopes:
            for limit in range(1, _MAX_LIMIT + 1):
                if _filter_hash(agent_id, cursor_text, from_, limit, record_id, to) not in hashes:
                    continue
                return BulkWalkQuery(
                    True,
                    "query_hash",
                    BulkQueryFilter(from_, to, record_id, agent_id, limit),
                    f"Page {i + 1}'s queryHash is the hash of this filter"
                    f"{': the query has no to bound' if to is None else f': the query reads entries written before {to}'}.",
                )
    if scope is not None:
        from_, to, record_id, agent_id = scopes[0]
        return BulkWalkQuery(
            True, "cursor", BulkQueryFilter(from_, to, record_id, agent_id, None), "The walk's cursors carry the query's scope."
        )
    return BulkWalkQuery(
        False,
        None,
        None,
        "No page carries a cursor with the query's scope, and no page's queryHash is the hash of a filter with no "
        "time bound (a page read by a key whose reads are not logged carries none). The query may carry a to bound, "
        "so the chains' tips are not established: each chain is verified through the last position the walk holds.",
    )


def _record_chain_identity(record_id: str, entries: Sequence[Mapping[str, Any]]) -> tuple[str, BrokenAt | None]:
    """A record chain's entries held to the record they are filed under, as on
    a record export, and to being record entries: a schema-registry entry type
    belongs on a schema chain."""
    own_id, own_finding = _signed_record_id({"recordId": record_id}, entries)
    if own_finding is not None:
        return own_id, own_finding
    schema = next(
        (e for e in entries if isinstance(e.get("entryType"), str) and e["entryType"] in _SCHEMA_ENTRY_TYPES), None
    )
    if schema is None:
        return own_id, None
    position: object = schema.get("chainPosition")
    return own_id, BrokenAt(
        position=cast("int", position) if _is_number(position) else 0,
        code="CHAIN_PAYLOAD_BINDING_MISMATCH",
        detail=f"The entry is a {schema['entryType']} entry, which the Server writes on a schema chain, on record "
        f"{record_id}'s chain.",
    )
