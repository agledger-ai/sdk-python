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

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from pydantic import BaseModel

from agledger.verify.acknowledgements import read_acknowledgement_sources
from agledger.verify.anchors import (
    AcknowledgementReport,
    AnchorChainView,
    AnchorDocumentInput,
    AnchorVerdict,
    HeldInPart,
    RewindAcknowledgement,
    anchor_document_iat,
    compare_checkpoint_anchors,
    page_acknowledgement_copy_disagreement,
    verify_rewind_acknowledgements,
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
    assert_walk_read_after_signed,
    cap_slice,
    cursor_link_reasons,
    cursors_stated,
    decode_cursor,
    entry_of_row,
    latest_read_time,
    merge_page_metadata,
    page_read_time_findings,
    page_read_times,
    position_of,
    position_range,
    read_pages,
    read_times_note,
    walk_result,
)
from agledger.verify.history_seal import PLATFORM_OPS_CHAIN_KEY
from agledger.verify.key_statements import DistrustedKey, rfc3339_ms
from agledger.verify.verify_export import (
    BrokenAt,
    ChainReading,
    ChainSlice,
    KeyCache,
    ListedCheckpointsReading,
    VerdictCap,
    VerifyExportResult,
    _signed_record_id,  # pyright: ignore[reportPrivateUsage]
    deep_equal,
    js_text,
    verify_export_chain,
)
from agledger.verify.walk_anchors import (
    AcknowledgementItem,
    WalkAcknowledgements,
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
    judge_listed_checkpoints,
    listed_envelope_shas,
)

__all__ = ["BulkQueryFilter", "BulkWalkChainSet", "BulkWalkQuery", "VerifyBulkExportResult", "verify_bulk_export"]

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


@dataclass(frozen=True)
class BulkWalkChainSet:
    """Whether the set of chains a bulk walk holds was held to anything
    signed. The pages' cursors are unsigned, so the chains of the walk are the ones these pages hold, unless a listed
    checkpoint (``checkpoints``) or an anchor document of another chain shows
    one missing.

    ``state``: ``pages_only``, nothing was given to hold the set to;
    ``held_to_listing``, every listed checkpoint and anchor document of a
    chain the walk holds no entry of was placed inside or outside the walk's
    query, and one inside it that was signed before the read is a failure
    (``missing``); ``undecided``, some could not be placed (``undecided``),
    and the verdict reads at best ``unanchored``. ``missing``: chains a signed
    checkpoint inside the walk's query names that the walk holds no entry
    of. ``undecided`` and ``outside``: ``(chain_key, reason)`` of the chains
    the walk holds no entry of whose checkpoints could not be placed, or are
    outside its query."""

    state: Literal["pages_only", "held_to_listing", "undecided"]
    detail: str
    missing: tuple[str, ...] = ()
    undecided: tuple[tuple[str, str], ...] = ()
    outside: tuple[tuple[str, str], ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "detail": self.detail,
            "missing": list(self.missing),
            "undecided": [{"chainKey": k, "reason": r} for k, r in self.undecided],
            "outside": [{"chainKey": k, "reason": r} for k, r in self.outside],
        }


@dataclass(kw_only=True)
class VerifyBulkExportResult(ExportWalkResult):
    """The result of :func:`verify_bulk_export`. ``server_statement_hash_chain_valid``:
    what the Server stated about each page, in walk order (its check of the
    links between rows of one record that sit next to each other on the page,
    ``chainMetadata.hashChainValid``; None where a page states none).
    Unsigned, and no part of the verdict. JSON ``serverStatement.hashChainValid``.
    ``chain_set``: whether the set of chains the walk holds was held to
    anything signed (:class:`BulkWalkChainSet`). ``supplied_acknowledgements``:
    the acknowledgements the pages carry and ``acknowledgements`` gave, each
    verified from its own envelope."""

    server_statement_hash_chain_valid: list[bool | None]
    query: BulkWalkQuery
    chain_set: BulkWalkChainSet
    supplied_acknowledgements: AcknowledgementReport = field(default_factory=AcknowledgementReport)
    kind: Literal["bulk"] = "bulk"

    def to_json(self, result_json: Callable[[VerifyExportResult], Any]) -> dict[str, Any]:
        """The result in verify-core's JSON shape, each chain's result written by ``result_json``."""
        return {
            "kind": self.kind,
            **self._base_json(result_json),
            "chainSet": self.chain_set.to_json(),
            "suppliedAcknowledgements": self.supplied_acknowledgements.to_json(),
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
    public_keys: Mapping[str, str] | Sequence[Any] | BaseModel | None = None,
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
    acknowledgements: Sequence[object] | None = None,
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
        holds that chain whole (a walk under a platform key), those the pages
        carry (``exportMetadata.acknowledgedRewinds``, Server 4.0.0), and those
        ``acknowledgements`` gives. A document of a chain the walk holds no
        entry of is held to the walk's query as a listed checkpoint is
        (``chain_set``): inside it, one that verifies under a trusted key and
        was signed before the read fails ANCHOR_CHAIN_CUT unless an
        acknowledgement accounts for it.
    :param acknowledgements: Acknowledgements of lost history the walk does
        not carry, as :func:`~agledger.verify.verify_export` takes them:
        record exports, pages of a walk under a platform key, or
        ``acknowledgedRewinds`` items. An org admin's walk leaves out the
        platform-ops chain that holds them.
    :param checkpoints: Pages of ``GET /v1/audit-vault/checkpoints``. Each
        listed checkpoint filed under a chain the walk holds is verified
        (claim, key, signature, key window) and held to the entry at its
        position; one at the last position the walk holds holds the chain's
        end there (``chains[].held_to``). A disagreement fails the chain:
        CHECKPOINT_HASH_MISMATCH, or CHECKPOINT_ROW_MISSING for one signed
        before the read time above the last entry of a chain whose tip the
        walk establishes. A listed checkpoint of a chain the walk holds no
        entry of is held to the walk's query (``chain_set``): one inside it
        that verifies under a trusted key and was signed before the read
        fails CHECKPOINT_ROW_MISSING (the walk left out a chain it serves);
        one outside it (another org's chain on an org admin's walk, a schema
        chain, another record under a recordId filter, a checkpoint signed
        after the caller's read time) is not compared; one the pages cannot
        place either way holds the verdict at best ``unanchored``.
    :param export_date: When the last page of the walk was read (RFC 3339).
        Anchors and listed checkpoints are judged through it, less one
        second, in place of the pages' own ``exportMetadata.exportDate``,
        which nothing signs: one above the last entry held of its chain that
        is set aside as signed after the read on the pages' own read time, or
        on none, holds the verdict at best ``unanchored`` (``capped``). A time
        earlier than the signed iat of an entry the pages hold raises
        ``TypeError`` naming the entry. For batched entries, a page that
        states its own read time is read at it, whatever this says; this
        dates the pages that state none (a Server before 4.0.0). A batched entry that carries no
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
    given_sources = read_acknowledgement_sources(_FN, acknowledgements)
    read, given_order = read_pages(pages, "bulk", _FN)
    # The acknowledgements the pages carry (Server 4.0.0, to every caller),
    # then those the caller gave, each once by entryId. A page's item whose
    # unsigned coveredRanges are not its signed coveredFindings for the chains
    # that page holds fails, as on a record export, and covers nothing.
    copy_findings: list[ExportWalkFinding] = []
    bad_copies: set[str] = set()
    carried: list[object] = []
    for i, page in enumerate(read):
        ack: object = cast("Mapping[str, Any]", page["exportMetadata"]).get("acknowledgedRewinds")
        if not isinstance(ack, list):
            continue
        carried.append(cast("list[object]", ack))
        on_page = {
            r["recordId"].lower()
            for r in cast("list[Mapping[str, Any]]", page.get("data") or [])
            if isinstance(r.get("recordId"), str) and r["recordId"] != ""
        }
        for j, item in enumerate(cast("list[object]", ack)):
            why = page_acknowledgement_copy_disagreement(item, on_page)
            if why is None:
                continue
            raw_id = cast("Mapping[str, Any]", item).get("entryId") if isinstance(item, Mapping) else None
            entry_id = raw_id if isinstance(raw_id, str) else None
            if entry_id is not None:
                bad_copies.add(entry_id.lower())
            copy_findings.append(
                ExportWalkFinding(
                    "REWIND_ACKNOWLEDGEMENT_INVALID",
                    i + 1,
                    f"Page {i + 1} exportMetadata.acknowledgedRewinds[{j}] (RESTORE_EPOCH "
                    f"{entry_id if entry_id is not None else 'with no entryId'}): {why}. It covers nothing.",
                )
            )
    page_sources = [
        (item, src)
        for item, src in read_acknowledgement_sources(_FN, carried)
        if str(item.get("entryId")).lower() not in bad_copies
    ]
    page_ack_ids = {str(item.get("entryId")).lower() for item, _ in page_sources}
    supplied_sources = [
        *page_sources,
        *((item, src) for item, src in given_sources if str(item.get("entryId")).lower() not in page_ack_ids),
    ]
    given_count = len(supplied_sources) - len(page_sources)
    if not read:
        raise TypeError(f"{_FN}: the input holds no page.")
    assert_walk_read_after_signed(_FN, export_date, read)
    merged = merge_page_metadata(read)
    findings: list[ExportWalkFinding] = [*merged.findings, *page_read_time_findings(read), *copy_findings]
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
    incomplete.extend(cursor_link_reasons(read, notes))
    query = _walk_query(read, groups)
    # Whether the walk reaches its end as one walk: what establishes each
    # chain's tip.
    tail_complete = not incomplete
    # A chain that starts above position 1 on a walk with no from bound shows
    # a page missing before the one it starts on. That leaves the tips of the
    # other chains where they were, and the walk is still not every page.
    if query.established and query.filter is not None and query.filter.from_ is None:
        for chain_key, group in groups.items():
            rng0 = position_range(list(group.values()))
            first = rng0[0] if rng0 is not None else 1
            if first > 1:
                incomplete.append(
                    f"Chain {chain_key} starts at position {first} on a walk with no from bound: the "
                    f"page{'' if first == 2 else 's'} holding position{'' if first == 2 else 's'} 1"
                    f"{'' if first == 2 else f' to {first - 1}'} of it {'is' if first == 2 else 'are'} missing."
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

    if query.filter is not None and query.filter.to is not None:
        up_to = query.filter.to

    # Each chain's run and what the walk establishes about its ends.
    plans: list[_Plan] = []
    for chain_key, group in groups.items():
        rows = list(group.values())
        rng = position_range(rows)
        start = rng[0] if rng is not None else 1
        tip = (
            "The walk does not end at a null nextCursor, or shows a page missing (see walk.incomplete), so the "
            "chain's tip is not established."
            if not tail_complete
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
    # The caller's read time first: the pages' own is unsigned.
    read_time_given = export_date is not None
    judged_through_iat = judged_through_of(export_date if read_time_given else walk_read.export_date)
    registry: list[tuple[KeyCache, str | None]] = []

    def capture_keys(keys: KeyCache, signing_since: str | None) -> None:
        if not registry:
            registry.append((keys, signing_since))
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
            keys=capture_keys,
            anchors=ExportAnchorsWalkView(
                judged_through_iat=judged_through_iat,
                read_time_given=read_time_given,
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
                ListedCheckpointView(plan.first, plan.last, not plan.tip_open, judged_through_iat, read_time_given),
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
    chain_acks: list[RewindAcknowledgement] = []
    ops = next((p for p in plans if p.chain_key == PLATFORM_OPS_CHAIN_KEY), None)
    # Acknowledgements the pages carry or the caller gave, verified once under the walk's keys.
    supplied_report = AcknowledgementReport()
    supplied_acks: list[RewindAcknowledgement] = []
    supplied_findings: list[Any] = []
    if supplied_sources and plans:
        if not registry:
            verify_plan(plans[0], [])
        if registry:
            supplied_report, supplied_acks, supplied_findings = verify_rewind_acknowledgements(
                [item for item, _ in supplied_sources], PLATFORM_OPS_CHAIN_KEY, registry[0][0], registry[0][1], True
            )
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
            chain_acks = platform_ops_acknowledgements(ops.rows, first_run[0])
            ack_source = WalkAcknowledgements(
                "platform-ops-chain",
                f"The walk holds the platform-ops chain whole (positions 1 to {ops.last}); its RESTORE_EPOCH entries "
                "that verified with their links are the acknowledgements of lost history "
                f"({len(chain_acks)}).",
                tuple(AcknowledgementItem(a.entry_id, a.chain_position, a.state, a.iat) for a in chain_acks),
            )
            results[ops.chain_key] = (
                verify_plan(ops, chain_acks)
                if ops.chain_key in by_chain and chain_acks
                else first_run
            )

    held_ids = {str(a.entry_id).lower() for a in chain_acks}
    extra = [a for a in supplied_acks if str(a.entry_id).lower() not in held_ids]
    if extra:
        chain_acks = [*chain_acks, *extra]
        from_pages = len(page_sources) > 0
        what = (
            "carried on the pages (exportMetadata.acknowledgedRewinds) or given (acknowledgements)"
            if from_pages and given_count > 0
            else "carried on the pages (exportMetadata.acknowledgedRewinds)"
            if from_pages
            else "given (acknowledgements)"
        )
        n_extra = len(extra)
        given_text = (
            f"{n_extra} acknowledgement{'' if n_extra == 1 else 's'} {what}, each verified from its own envelope; "
            f"{'its' if n_extra == 1 else 'their'} link in the platform-ops chain is established only by a dump of "
            "that chain."
        )
        ack_source = WalkAcknowledgements(
            ("pages" if from_pages else "given") if ack_source.source == "none" else ack_source.source,
            given_text if ack_source.source == "none" else f"{ack_source.detail} {given_text}",
            (
                *ack_source.items,
                *(AcknowledgementItem(a.entry_id, a.chain_position, a.state, a.iat) for a in extra),
            ),
        )
    findings.extend(ExportWalkFinding(f.code, 0, f.detail) for f in supplied_findings)

    chains: list[ExportChainResult] = []
    verdicts: list[AnchorVerdict] = [walk_verdict(v, None) for v in unreadable]
    for plan in plans:
        result, held_to = results.get(plan.chain_key) or verify_plan(plan, chain_acks)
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
    walk_caps: list[VerdictCap] = []
    if not complete:
        walk_caps.append(
            VerdictCap(
                "walk_not_read_to_end",
                f"The walk does not end at a null nextCursor, or shows a page missing: {' '.join(incomplete)}",
            )
        )
    chain_set = _judge_unheld_chains(
        pages=read,
        groups=groups,
        listed=listed,
        documents=by_chain,
        query=query,
        registry=registry[0] if registry else None,
        judged_through_iat=judged_through_iat,
        read_time_given=read_time_given,
        acknowledgements=chain_acks,
        holds_platform_ops=ops is not None,
    )
    findings.extend(chain_set.findings)
    verdicts.extend(chain_set.verdicts)
    walk_caps.extend(chain_set.caps)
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
            walk=ExportWalkReport(len(read), entries, complete, incomplete, notes, list(given_order), cursors_stated(read)),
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
                else "exportDate"
                if read_time_given
                else judged_through_source_of(walk_read.latest_source),
                acknowledgements=ack_source,
                verdicts=verdicts,
            ),
            unsigned_fields=merged.unsigned_fields,
            capped=walk_caps,
        )
    )
    return VerifyBulkExportResult(
        **{f: getattr(base, f) for f in base.__dataclass_fields__},
        server_statement_hash_chain_valid=[
            hv if isinstance(hv := cast("Mapping[str, Any]", p["chainMetadata"]).get("hashChainValid"), bool) else None
            for p in read
        ],
        query=query,
        chain_set=chain_set.report,
        supplied_acknowledgements=supplied_report,
    )


#: The window either side of a key's validity the Server's clock may stray
#: by; a checkpoint signed this close to a to bound may cover entries after it.
_TO_BOUND_SKEW_SECONDS = 300

_SCHEMA_KEY = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-8", re.IGNORECASE)


def _chain_kind_of(chain_key: str) -> Literal["platform-ops", "schema", "record"]:
    """A chain key's kind, from the uuid the checkpoints sign: a version-8
    uuid is a derived schema-chain key (record ids are UUIDv7)."""
    if chain_key == PLATFORM_OPS_CHAIN_KEY:
        return "platform-ops"
    return "schema" if _SCHEMA_KEY.match(chain_key) else "record"


@dataclass
class _UnheldJudgement:
    report: BulkWalkChainSet
    findings: list[ExportWalkFinding]
    verdicts: list[AnchorVerdict]
    caps: list[VerdictCap]


def _not_held(chain_key: str, v_source: str, object_key: str | None, detail: str, *, position: object = None,
              iat: object = None, key_id: str | None = None, unsigned: Sequence[str] = ()) -> AnchorVerdict:
    return AnchorVerdict(
        kind="not_comparable",
        reason="chain_not_held",
        source=v_source,
        object_key=object_key,
        position=cast("int | float | None", position),
        iat=cast("int | float | None", iat),
        key_id=key_id,
        unsigned_disagreements=list(unsigned),
        detail=detail,
        chain_key=chain_key,
        chain_key_first=True,
    )


def _judge_unheld_chains(
    *,
    pages: Sequence[Mapping[str, Any]],
    groups: Mapping[str, object],
    listed: Mapping[str, list[tuple[Mapping[str, Any], str]]] | None,
    documents: Mapping[str, list[AnchorDocumentInput]],
    query: BulkWalkQuery,
    registry: tuple[KeyCache, str | None] | None,
    judged_through_iat: int | None,
    read_time_given: bool,
    acknowledgements: Sequence[RewindAcknowledgement],
    holds_platform_ops: bool,
) -> _UnheldJudgement:
    """Hold the listed checkpoints and anchor documents of chains the walk
    holds no entry of to the walk's query.

    Whose chains the walk serves: a walk under a platform key (its pages
    carry ``bulkExports``, or it holds the platform-ops chain) serves every
    record chain and the platform-ops chain; a walk under an org admin key
    (``bulkExport``) serves that org's record chains, which an org admin's
    listing of ``GET /v1/audit-vault/checkpoints`` names (a listing naming no
    platform-ops checkpoint and one schema chain); schema chains are never in
    the bulk export. A ``recordId`` filter serves that chain alone. The
    filters below apply to every chain served, the platform-ops chain as much
    as a record chain. Then each checkpoint: under a ``to`` bound, one signed more than
    ``_TO_BOUND_SKEW_SECONDS`` before it is inside the query, one signed later
    cannot be placed; an ``agentId`` or ``from`` filter, or a query the pages
    do not establish, places none.

    Inside the query, a listed checkpoint is judged as one above the last
    position of a chain the walk holds whole would be (at last position 0),
    and an anchor document is compared as with a chain of which nothing is
    held. One the walk cannot place: an acknowledgement that accounts for it
    still does; otherwise the verdict reads at best ``unanchored``. A check
    this host refused to compute is one it cannot place. Mirrors verify-core
    ``judgeUnheldChains``."""
    from agledger.verify.schema_chain_export import schema_checkpoint_key
    from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]

    findings: list[ExportWalkFinding] = []
    verdicts: list[AnchorVerdict] = []
    caps: list[VerdictCap] = []
    missing: dict[str, None] = {}
    undecided: dict[str, str] = {}
    outside: dict[str, str] = {}
    keys: dict[str, None] = {}
    listed_keys: list[str] = list(listed) if listed is not None else []
    for k in [*listed_keys, *documents]:
        if k != "" and k not in groups:
            keys[k] = None
    if listed is None and len(documents) == 0:
        return _UnheldJudgement(
            BulkWalkChainSet(
                "pages_only",
                "No checkpoint listing or anchor document was given, so the chains of the walk are the ones these "
                "pages hold: a chain whose every page is missing shows only where something signed names it.",
            ),
            findings,
            verdicts,
            caps,
        )

    # Whose chains the walk serves.
    platform_walk = holds_platform_ops or any(isinstance(p.get("bulkExports"), list) for p in pages)
    org_walk = not platform_walk and any(isinstance(p.get("bulkExport"), Mapping) for p in pages)
    listing_rows = list(listed.items()) if listed is not None else []
    schema_keys = {k for k, _ in listing_rows if _chain_kind_of(k) == "schema"}
    platform_listing = (
        any(k == PLATFORM_OPS_CHAIN_KEY or any(r.get("chain") == "admin" for r, _ in rows) for k, rows in listing_rows)
        or len(schema_keys) > 1
    )
    org_listing = listed is not None and not platform_listing
    walk_org: str | None = None
    for p in pages:
        c = decode_cursor(p.get("nextCursor"))
        if c is not None and isinstance(c.get("_org"), str):
            walk_org = cast("str", c["_org"])
            break
    listing_of_another_org = (
        org_listing
        and walk_org is not None
        and len(schema_keys) == 1
        and schema_checkpoint_key(walk_org).lower() not in schema_keys
    )
    flt = query.filter
    to_ms = rfc3339_ms(flt.to) if flt is not None and flt.to is not None else None

    def chain_place(chain_key: str) -> tuple[Literal["in", "out", "undecided"], str]:
        """Where one chain stands before any one checkpoint's time is read."""
        kind = _chain_kind_of(chain_key)
        if kind == "schema":
            return "out", "a schema chain, which the bulk export does not serve"
        if not query.established or flt is None:
            return "undecided", "the pages do not establish the walk's query"
        if flt.record_id is not None:
            return (
                ("in", "")
                if chain_key == flt.record_id.lower()
                else ("out", f"the walk's query reads record {flt.record_id} alone")
            )
        if kind == "platform-ops" and not platform_walk:
            return (
                ("out", "the platform-ops chain, which a walk under an org admin key does not serve")
                if org_walk
                else (
                    "undecided",
                    ("the pages do not show whether the walk was read under a platform key, which serves the "
                    "platform-ops chain"),
                )
            )
        if not platform_walk:
            if not org_listing:
                return (
                    "undecided",
                    ("the walk is not shown to be under a platform key, and the listing given is not one org's, so "
                    "whether the walk serves this chain is not established"),
                )
            if listing_of_another_org:
                return "undecided", "the listing given is of another org than the walk"
            if listed is None or chain_key not in listed:
                return (
                    "undecided",
                    "an anchor document of a chain the org listing does not name, which may be another org's",
                )
        if flt.agent_id is not None:
            return (
                "undecided",
                (f"the walk's query reads entries of agent {flt.agent_id} alone, and the pages do not show whose this "
                "chain's are"),
            )
        if flt.from_ is not None:
            return (
                "undecided",
                (f"the walk's query reads entries written from {flt.from_}, and a checkpoint does not say when the "
                "entries it signs were written"),
            )
        return "in", ""

    def time_place(iat: int | float | None) -> tuple[Literal["in", "undecided"], str]:
        """One checkpoint, by its signed iat, under a to bound."""
        if to_ms is None:
            return "in", ""
        if iat is not None and (iat + _TO_BOUND_SKEW_SECONDS) * 1000 < to_ms:
            return "in", ""
        return (
            "undecided",
            (f"the walk's query reads entries written before {js_text(flt.to if flt is not None else None)}, and the "
            f"checkpoint was signed at iat {js_text(iat)}, too close to it or after it to tell whether it signs "
            "entries the query leaves out"),
        )

    def listed_iat(item: tuple[Mapping[str, Any], str]) -> int | float | None:
        cose = item[0].get("coseSign1")
        if not isinstance(cose, str):
            return None
        try:
            data = base64.b64decode(cose + "=" * (-len(cose) % 4), validate=False)
        except (binascii.Error, ValueError):
            return None
        claim = _decode_signed_claim(data)
        return claim.iat if claim is not None else None

    def refused(code: str) -> bool:
        return code == "CHAIN_UNSUPPORTED_ALGORITHM"

    def missing_detail(detail: str, chain_key: str) -> str:
        return f"{detail} The walk holds no entry of chain {chain_key}, and its query serves it."

    for chain_key in keys:
        place, place_why = chain_place(chain_key)
        rows = listed.get(chain_key, []) if listed is not None else []
        docs = documents.get(chain_key, [])
        if place == "out":
            outside[chain_key] = place_why
            verdicts.extend(
                _not_held(
                    chain_key,
                    d.source,
                    d.object_key,
                    f"{d.source}: a checkpoint of chain {chain_key}, which the walk holds no entry of: {place_why}.",
                )
                for d in docs
            )
            continue
        if registry is None:
            undecided[chain_key] = "the walk holds no entry, so no key was read to verify its checkpoints under"
            continue

        def split(items: Sequence[Any], iat_of: Callable[[Any], int | float | None]) -> tuple[list[Any], list[Any], str]:
            inside: list[Any] = []
            unplaced: list[Any] = []
            why = place_why
            for it in items:
                t = time_place(iat_of(it)) if place == "in" else ("undecided", place_why)
                if t[0] == "in":
                    inside.append(it)
                else:
                    unplaced.append(it)
                    why = t[1]
            return inside, unplaced, why

        row_in, row_out, row_why = split(rows, listed_iat)
        doc_in, doc_out, doc_why = split(docs, anchor_document_iat)
        view = ListedCheckpointView(1, 0, True, judged_through_iat, read_time_given)
        unplaced_here = False

        # Listed checkpoints.
        for part, lst in (("in", row_in), ("undecided", row_out)):
            if not lst:
                continue
            judged = judge_listed_checkpoints(chain_key, lst, [], registry[0], registry[1], view)
            if part == "in":
                caps.extend(VerdictCap("read_time_not_given", c) for c in judged.capped)
            elif judged.capped:
                unplaced_here = True
            for f in judged.findings:
                if part == "in" and not refused(f.code):
                    if f.code in ("CHECKPOINT_ROW_MISSING", "ANCHOR_CHAIN_CUT"):
                        missing[chain_key] = None
                    findings.append(ExportWalkFinding(f.code, 0, missing_detail(f.detail, chain_key)))
                else:
                    unplaced_here = True
        # Anchor documents.
        for part, lst in (("in", doc_in), ("undecided", doc_out)):
            if not lst:
                continue
            cmp = compare_checkpoint_anchors(
                lst,
                AnchorChainView(
                    chain_key=chain_key,
                    entries=[],
                    last_entry_position=None,
                    judged_through_iat=judged_through_iat,
                    read_time_given=read_time_given,
                ),
                registry[0],
                acknowledgements,
            )
            # On a chain the walk cannot place, what holds the verdict is that, not the read time.
            if part == "in":
                caps.extend(VerdictCap("read_time_not_given", c) for c in cmp.capped)
            for v in cmp.verdicts:
                unplaced = v.kind == "disagree" or (
                    v.kind == "not_comparable"
                    and (v.reason == "no_read_time" or (v.reason == "signed_after_read" and not read_time_given))
                )
                if unplaced and part == "undecided":
                    unplaced_here = True
                    rest = re.sub(r"^[^:]*: ", "", v.detail, count=1)
                    verdicts.append(
                        _not_held(
                            chain_key,
                            v.source,
                            v.object_key,
                            f"{v.source}: a checkpoint of chain {chain_key}, which the walk holds no entry of, and "
                            f"which the walk cannot place inside or outside its query ({doc_why}); were it inside, "
                            f"{rest}",
                            position=v.position,
                            iat=v.iat,
                            key_id=v.key_id,
                            unsigned=v.unsigned_disagreements,
                        )
                    )
                else:
                    verdicts.append(walk_verdict(v, chain_key))
            for f in cmp.findings:
                if part == "in" and not refused(f.code):
                    if f.code in ("CHECKPOINT_ROW_MISSING", "ANCHOR_CHAIN_CUT"):
                        missing[chain_key] = None
                    findings.append(ExportWalkFinding(f.code, 0, missing_detail(f.detail, chain_key)))
                else:
                    unplaced_here = True
        if unplaced_here:
            undecided[chain_key] = (
                row_why if row_out else doc_why if doc_out else "a check of its checkpoint this host could not compute"
            )
    for chain_key, why in undecided.items():
        caps.append(
            VerdictCap(
                "chain_set_undecided",
                f"The walk holds no entry of chain {chain_key}, and a checkpoint signs entries of it that the walk "
                f"cannot place inside or outside its query: {why}.",
            )
        )
    state: Literal["pages_only", "held_to_listing", "undecided"] = "undecided" if undecided else "held_to_listing"
    counted = len(keys)
    n_missing = len(missing)
    if state == "undecided":
        detail = (
            f"{len(undecided)} of the {counted} chain{'' if counted == 1 else 's'} named by a listed checkpoint or "
            "anchor document that the walk holds no entry of could not be placed inside or outside the walk's query, "
            "so the set of chains the walk holds is not established."
        )
    elif n_missing > 0:
        detail = (
            f"{n_missing} chain{'' if n_missing == 1 else 's'} inside the walk's query "
            f"{'has' if n_missing == 1 else 'have'} a signed checkpoint and no entry in the walk: the walk left "
            f"{'it' if n_missing == 1 else 'them'} out."
        )
    elif counted == 0:
        detail = "Every chain named by a listed checkpoint or anchor document is one the walk holds."
    else:
        detail = (
            "Every chain named by a listed checkpoint or anchor document that the walk holds no entry of is outside "
            f"its query, or has no checkpoint signed before the read ({counted} chain{'' if counted == 1 else 's'})."
        )
    return _UnheldJudgement(
        BulkWalkChainSet(
            state,
            detail,
            tuple(missing),
            tuple(undecided.items()),
            tuple(outside.items()),
        ),
        findings,
        verdicts,
        caps,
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
