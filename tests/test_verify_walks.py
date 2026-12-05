"""verify_bulk_export and verify_schema_chain_export on the live Server 4.0.0
walks, edited copies of them, small walks signed under a test key, and hosts
that refuse an algorithm. Mirrors verify-core's bulk-export,
schema-chain-export, walk-anchors, export-chain-slice and export-walk FIPS
tests."""

from __future__ import annotations

import base64
import copy
import hashlib
from datetime import datetime
from typing import Any

import pytest

from agledger.verify import (
    VerifyBulkExportResult,
    schema_checkpoint_key,
    verify_bulk_export,
    verify_export,
    verify_schema_chain_export,
)
from agledger.verify.verify_export import ChainReading, ChainSlice, verify_export_chain

from .anchor_fixtures import (
    JUDGED_THROUGH,
    PLATFORM_OPS,
    CheckpointSpec,
    EpochSpec,
    anchor_document,
    checkpoint_envelope,
    export_under,
    iso,
    object_key_of,
    restore_epoch_envelope,
)
from .key_statement_helpers import make_key
from .test_verify_history_seal import SealOpts, sealed
from .test_verify_host_refusal_counterfactual import (
    ed25519_refused_at_load,
    ml_dsa_refused_at_load,
)
from .test_verify_unverifiable_verdict import fips_host
from .walk_fixtures import (
    bulk_cursor,
    ed25519_bulk_page,
    ed25519_pin,
    live_checkpoints,
    live_keys,
    live_pages,
    live_pin,
    query_hash_of,
    rehash,
    row_at,
    rows_of,
)

__all__ = ["ed25519_refused_at_load", "fips_host", "ml_dsa_refused_at_load"]

PIN = live_pin()
PINNED: dict[str, Any] = {"trust_anchors": [PIN]}

#: The chain a test edits: the first record, seven unbatched entries on page 1.
FIRST = "01a23f96-8044-7374-9ac5-7fa03a4ba4f1"
#: A record whose chain runs from page 1 onto page 2.
SPLIT = "01a23f9d-8297-73df-be36-b6fb44326d9a"
#: The record created with an asserted on_behalf_of (metadata.actContext).
ASSERTED = "01a24216-dc97-7147-8303-787463806990"
NEWEST = ["01a24216-dc97-7147-8303-787463806990", "01a24216-dd6d-7b6d-92ab-f8407afe2e86", "01a24216-ddd1-761a-91c4-af9cd2723bde"]
ORG = "01a23f95-ffb9-7fd5-99db-01662f3642a7"
KEY = "aae1d7f9-6a48-87e2-9ef7-2a245584c602"
OTHER_ORG = "01a23f95-0000-7000-8000-000000000001"


def walk() -> list[dict[str, Any]]:
    return live_pages("bulk-json")


NO_CURSOR_NOTE = (
    "No page states the cursor it was requested with (exportMetadata.cursor, from Server 4.0.0), so a page missing "
    "between two given pages is seen only where a chain shows it."
)


def schema_walk() -> list[dict[str, Any]]:
    return live_pages("schema-json")


def chain_of(r: VerifyBulkExportResult, key: str) -> Any:
    return next(c for c in r.chains if c.chain_key == key)


# --- verify_bulk_export: a whole walk ---


def test_a_whole_walk_reads_trusted_under_the_vault_key_s_pin_every_chain_whole() -> None:
    r = verify_bulk_export(walk(), **PINNED)
    assert r.kind == "bulk"
    assert (r.verdict, r.valid, r.empty) == ("trusted", True, False)
    assert r.walk.to_json() == {
        "pages": 8, "entries": 69, "endsAtNullCursor": True, "incomplete": [], "notes": [NO_CURSOR_NOTE], "order": list(range(8)), "cursors": "none",
    }
    assert (r.total_entries, r.verified_entries, len(r.chains)) == (69, 69, 26)
    assert all(c.extent == "whole" and c.result.verdict == "trusted" and c.chain == "record" for c in r.chains)
    assert r.findings == []
    assert r.key_trust is not None and r.key_trust.status == "walked"
    assert r.server_statement_hash_chain_valid == [True] * 8
    assert r.unsigned_projection_fields == ["actorDisplayName", "actorOwnerType", "humanReadableLabel"]


def test_a_whole_walk_reads_unanchored_with_no_pin() -> None:
    r = verify_bulk_export(walk())
    assert (r.verdict, r.valid) == ("unanchored", True)


def test_a_whole_walk_reads_trusted_with_the_published_keys_beside_the_pin() -> None:
    r = verify_bulk_export(walk(), public_keys=live_keys()["data"], require_supplied_keys=True, **PINNED)
    assert r.verdict == "trusted"


def test_a_chain_the_walk_carries_across_two_pages_is_one_chain() -> None:
    pages = walk()
    assert {page for row, page in rows_of(pages) if row["recordId"] == SPLIT} == {0, 1}
    c = chain_of(verify_bulk_export(pages, **PINNED), SPLIT)
    assert (c.extent, c.first_position, c.last_position, c.result.verdict) == ("whole", 1, 5, "trusted")


def test_the_ndjson_pages_read_the_same_separately_or_as_one_text() -> None:
    whole = verify_bulk_export(walk(), **PINNED)
    nd = live_pages("bulk-ndjson")
    # The Server ends a page's last line with no newline: pages joined into one text are joined with one.
    assert not nd[0].endswith("\n")
    for walk_input in (nd, "\n".join(nd)):
        r = verify_bulk_export(walk_input, **PINNED)
        assert r.verdict == "trusted"
        assert (r.walk.pages, r.walk.entries, r.walk.ends_at_null_cursor) == (2, 69, True)
        assert [(c.chain_key, c.extent, c.result.verdict) for c in r.chains] == [
            (c.chain_key, c.extent, c.result.verdict) for c in whole.chains
        ]


def test_a_single_page_is_a_walk_of_one() -> None:
    r = verify_bulk_export(walk()[-1], **PINNED)
    assert (r.walk.pages, r.walk.ends_at_null_cursor) == (1, True)


# --- verify_bulk_export: chains the walk holds part of ---


def test_a_walk_that_stops_on_a_page_with_a_next_cursor_holds_every_chain_as_a_slice() -> None:
    r = verify_bulk_export(walk()[:1], **PINNED)
    assert r.walk.ends_at_null_cursor is False
    assert r.walk.incomplete == [
        "The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk."
    ]
    assert all(c.extent == "slice" for c in r.chains)
    assert r.verdict == "unanchored"
    c = chain_of(r, FIRST)
    assert (c.extent, c.first_position, c.last_position, c.result.verdict) == ("slice", 1, 7, "unanchored")
    assert c.slice_reason == (
        "The walk does not end at a null nextCursor, or shows a page missing (see walk.incomplete), so the chain's tip "
        "is not established."
    )


def test_a_held_back_last_page_is_incomplete_and_names_the_wait() -> None:
    pages = walk()
    last = pages[-1]
    last.update(
        hasMore=True,
        heldBack=True,
        retryAfterSeconds=2,
        nextCursor=bulk_cursor(last["data"][-1]["id"], {"_org": ORG, "agentId": "01a23f96-542a-7f2e-b7cc-dbb31732ca15"}),
    )
    r = verify_bulk_export(pages, **PINNED)
    assert r.walk.ends_at_null_cursor is False
    assert r.walk.incomplete[0].startswith("The last page was held back: ")
    assert " after 2 seconds" in r.walk.incomplete[0]
    assert r.verdict == "unanchored"


def test_a_page_that_states_has_more_with_no_cursor_is_incomplete() -> None:
    pages = walk()
    pages[-1]["hasMore"] = True
    r = verify_bulk_export(pages, **PINNED)
    assert any(s.startswith("Page 8 states hasMore true with nextCursor null") for s in r.walk.incomplete)
    assert r.verdict == "unanchored"


def test_a_from_filtered_walk_holds_the_chain_that_starts_above_position_1_as_a_slice() -> None:
    r = verify_bulk_export(live_pages("bulk-from"), **PINNED)
    assert r.walk.ends_at_null_cursor is True
    slices = [c for c in r.chains if c.extent == "slice"]
    assert [(c.chain_key, c.first_position, c.last_position) for c in slices] == [(SPLIT, 2, 5)]
    assert slices[0].slice_reason == (
        "The walk holds positions 2 to 5 of this chain; position 1 is not in it (a from filter, or a walk begun "
        "past its first page)."
    )
    assert (slices[0].result.verdict, slices[0].result.valid) == ("unanchored", True)
    assert all(c.result.verdict == "trusted" for c in r.chains if c.extent == "whole")
    assert r.verdict == "unanchored"


def test_a_from_filtered_slice_whose_first_entry_is_edited_fails_by_the_link_after_it() -> None:
    pages = live_pages("bulk-from")
    row_at(pages, SPLIT, 2)[0]["payloadHash"] = "ab" * 32
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.position) == (SPLIT, 2)


def test_a_slice_whose_first_entry_names_no_entry_before_it_fails_chain_link_broken() -> None:
    pages = live_pages("bulk-from")
    row_at(pages, SPLIT, 2)[0]["previousHash"] = None
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.position, r.broken_at.code) == (SPLIT, 2, "CHAIN_LINK_BROKEN")


def test_a_to_filtered_walk_holds_slices_the_cursors_carry_the_bound() -> None:
    r = verify_bulk_export(live_pages("bulk-to"), **PINNED)
    assert r.walk.ends_at_null_cursor is True
    assert all(c.extent == "slice" for c in r.chains)
    assert r.chains[0].slice_reason == (
        "The query reads entries written up to 2026-12-04T06:09:29.200Z (its to filter), so the chain's tip is not "
        "established."
    )
    assert r.query.established and r.query.source == "query_hash"
    assert r.query.filter is not None
    assert (r.query.filter.to, r.query.filter.from_, r.query.filter.limit) == ("2026-12-04T06:09:29.200Z", None, 20)
    assert r.verdict == "unanchored"


def test_the_query_a_walk_was_served_under_comes_from_the_pages_query_hash() -> None:
    r = verify_bulk_export(walk(), **PINNED)
    assert r.query.established and r.query.source == "query_hash"
    assert r.query.filter is not None and r.query.filter.to_json() == {
        "from": None, "to": None, "recordId": None, "agentId": "01a23f96-542a-7f2e-b7cc-dbb31732ca15", "limit": 9,
    }
    assert all(c.held_to.by == "page_content" and c.held_to.position == c.last_position for c in r.chains)


def test_a_page_with_no_cursor_whose_query_hash_names_no_unbounded_filter_holds_slices() -> None:
    # The last page of the to-filtered walk, on its own: it was served under a to bound and carries no cursor.
    r = verify_bulk_export(live_pages("bulk-to")[-1:], **PINNED)
    assert r.walk.ends_at_null_cursor is True
    assert (r.query.established, r.query.source, r.query.filter) == (False, None, None)
    assert all(c.extent == "slice" and "do not establish the query" in (c.slice_reason or "") for c in r.chains)
    assert r.verdict == "unanchored"


def test_a_page_with_no_logged_read_and_no_cursor_holds_slices() -> None:
    page = walk()[-1]
    del page["bulkExport"]
    r = verify_bulk_export([page], **PINNED)
    assert r.query.established is False
    assert all(c.extent == "slice" for c in r.chains)


def test_a_walk_begun_past_its_first_page_holds_whole_the_chains_it_holds_from_position_1() -> None:
    pages = walk()
    on_second = [row["chainPosition"] for row, page in rows_of(pages) if row["recordId"] == SPLIT and page == 1]
    r = verify_bulk_export(pages[1:], **PINNED)
    c = chain_of(r, SPLIT)
    assert (c.extent, c.first_position, c.last_position, c.result.verdict) == ("slice", min(on_second), 5, "unanchored")
    assert chain_of(r, "01a23f9d-9eb1-7351-95c1-d4a95132ca82").extent == "whole"
    assert r.verdict == "unanchored"


def test_a_missing_position_inside_a_chain_fails_chain_position_gap() -> None:
    pages = walk()
    _, page = row_at(pages, FIRST, 4)
    pages[page]["data"] = [x for x in pages[page]["data"] if not (x["recordId"] == FIRST and x["chainPosition"] == 4)]
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.code) == (FIRST, "CHAIN_POSITION_GAP")


def test_pages_given_out_of_order_are_read_in_walk_order() -> None:
    pages = walk()
    pages[2], pages[3] = pages[3], pages[2]
    r = verify_bulk_export(pages, **PINNED)
    assert (r.walk.ends_at_null_cursor, r.walk.incomplete, r.walk.order) == (True, [], [0, 1, 3, 2, 4, 5, 6, 7])
    assert r.verdict == "trusted"


def test_a_page_given_twice_is_an_overlap_not_a_conflict() -> None:
    pages = walk()
    r = verify_bulk_export([pages[0], *pages], **PINNED)
    assert r.findings == []
    assert any("the pages overlap" in s for s in r.walk.incomplete)


def test_pages_of_two_different_queries_are_not_one_walk() -> None:
    r = verify_bulk_export([walk()[0], live_pages("bulk-to")[0]], **PINNED)
    assert r.walk.ends_at_null_cursor is False


# --- verify_bulk_export: tampering ---


def test_an_edited_payload_hash_fails_its_chain_alone() -> None:
    pages = walk()
    row_at(pages, FIRST, 3)[0]["payloadHash"] = "00" * 32
    r = verify_bulk_export(pages, **PINNED)
    assert (r.verdict, r.valid) == ("failed", False)
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.position, r.broken_at.code) == (FIRST, 3, "CHAIN_HASH_MISMATCH")
    assert chain_of(r, SPLIT).result.verdict == "trusted"


def test_a_signature_edited_with_the_hash_and_the_link_recomputed_fails() -> None:
    pages = walk()
    row, _ = row_at(pages, FIRST, 2)
    b = bytearray(base64.b64decode(row["coseSign1"]))
    b[-10] ^= 0x01
    row["coseSign1"] = base64.b64encode(bytes(b)).decode()
    rehash(pages, row)
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.position, r.broken_at.code) == (FIRST, 2, "CHAIN_SIGNATURE_INVALID")


def test_an_edited_readable_payload_fails() -> None:
    pages = walk()
    row_at(pages, FIRST, 1)[0]["payload"]["category"] = "edited"
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.position) == (FIRST, 1)


def test_the_on_behalf_of_a_row_carries_is_held_to_the_one_the_entry_signs() -> None:
    assert chain_of(verify_bulk_export(walk(), **PINNED), ASSERTED).result.verdict == "trusted"
    for field, value in (("sub", "user:mallory@example.com"), ("validated", True)):
        pages = walk()
        row_at(pages, ASSERTED, 1)[0]["payload"]["on_behalf_of"][field] = value
        r = verify_bulk_export(pages, **PINNED)
        assert r.verdict == "failed"
        assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.position) == (ASSERTED, 1)
    pages = walk()
    del row_at(pages, ASSERTED, 1)[0]["payload"]["on_behalf_of"]
    r = verify_bulk_export(pages, **PINNED)
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.position) == (ASSERTED, 1)


def test_a_row_filed_under_another_record_fails() -> None:
    pages = walk()
    row_at(pages, FIRST, 7)[0]["recordId"] = SPLIT
    assert verify_bulk_export(pages, **PINNED).verdict == "failed"


def test_a_vault_key_that_differs_between_pages_fails_export_page_conflict() -> None:
    pages = walk()
    kid = next(iter(pages[0]["exportMetadata"]["signingPublicKeys"]))
    pages[3]["exportMetadata"]["signingPublicKeys"][kid] = make_key("ML-DSA-87").public_key
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert [(f.code, f.page) for f in r.findings] == [("EXPORT_PAGE_CONFLICT", 4)]
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.code) == (None, "EXPORT_PAGE_CONFLICT")


def test_a_key_statement_or_batch_head_that_differs_between_pages_fails_export_page_conflict() -> None:
    pages = walk()
    kid, statements = next(iter(pages[0]["exportMetadata"]["signingKeyStatements"].items()))
    pages[5]["exportMetadata"]["signingKeyStatements"][kid] = [{**s, "createdAt": "2026-12-04T00:00:00.000Z"} for s in statements]
    assert [(f.code, f.page) for f in verify_bulk_export(pages, **PINNED).findings] == [("EXPORT_PAGE_CONFLICT", 6)]

    again = walk()
    with_heads = [i for i, p in enumerate(again) if p["exportMetadata"].get("batchHeads")]
    head = again[with_heads[0]]["exportMetadata"]["batchHeads"][0]
    again[with_heads[1]]["exportMetadata"]["batchHeads"].append({**head, "createdAt": "2026-12-04T00:00:00.000Z"})
    r = verify_bulk_export(again, **PINNED)
    assert [(f.code, f.page) for f in r.findings] == [("EXPORT_PAGE_CONFLICT", with_heads[1] + 1)]


def test_one_entry_id_carrying_two_different_rows_fails_export_page_conflict() -> None:
    pages = walk()
    twin = copy.deepcopy(pages[0]["data"][0])
    twin["actorId"] = "00000000-0000-4000-8000-000000000000"
    pages[1]["data"].insert(0, twin)
    r = verify_bulk_export(pages, **PINNED)
    assert (r.findings[0].code, r.findings[0].page) == ("EXPORT_PAGE_CONFLICT", 2)


# --- verify_bulk_export: batched entries and the read time ---


def pending() -> list[dict[str, Any]]:
    """The newest three records, served before their batch head was written."""
    pages = walk()
    for record_id in NEWEST:
        del row_at(pages, record_id, 1)[0]["batch"]
    return pages


def test_every_batched_entry_that_carries_its_inclusion_proof_verifies() -> None:
    pages = walk()
    assert sum(1 for row, _ in rows_of(pages) if "batch" in row) > 40
    r = verify_bulk_export(pages, **PINNED)
    assert r.verdict == "trusted"
    t = r.read_time.to_json()
    assert {k: t[k] for k in ("exportDate", "source", "undated", "detail")} == {
        "exportDate": None, "source": None, "undated": [], "detail": None
    }
    assert sorted(c["chainKey"] for c in t["chains"]) == sorted(c.chain_key for c in r.chains)
    assert {(c["exportDate"], c["source"]) for c in t["chains"]} == {(None, None)}


def test_with_no_read_time_each_proofless_entry_fails_batch_unattested_and_says_what_resolves_it() -> None:
    r = verify_bulk_export(pending(), **PINNED)
    assert r.verdict == "failed"
    assert [(u.chain_key, u.position) for u in r.read_time.undated] == [(k, 1) for k in NEWEST]
    assert r.read_time.detail == (
        "3 batched entries carry no inclusion proof on a page that states no read time (exportMetadata.exportDate, "
        "which a Server from 4.0.0 writes on every page), and none was given, so each fails BATCH_UNATTESTED, as on "
        "an export that states no read time. Give the time the last page was read as exportDate: an entry written "
        "within 300 seconds before it is read as waiting for its batch head, and one written earlier still fails."
    )
    assert chain_of(r, NEWEST[0]).result.entries[0].code == "BATCH_UNATTESTED"


def test_with_a_read_time_inside_the_grace_they_wait_for_their_batch_head() -> None:
    r = verify_bulk_export(pending(), export_date="2026-12-04T17:26:00Z", **PINNED)
    assert r.valid is True
    assert (r.read_time.export_date, r.read_time.source, r.read_time.undated) == ("2026-12-04T17:26:00Z", "option", [])
    assert {(c.export_date, c.source) for c in r.read_time.chains} == {("2026-12-04T17:26:00Z", "option")}
    for record_id in NEWEST:
        c = chain_of(r, record_id)
        assert [(e.position, e.valid, e.signature) for e in c.result.entries] == [(1, True, "pending")]
        assert c.result.verdict == "unanchored"
    assert all(c.result.verdict == "trusted" for c in r.chains if c.chain_key not in NEWEST)
    assert r.verdict == "unanchored"


def test_with_a_read_time_past_the_grace_they_still_fail() -> None:
    r = verify_bulk_export(pending(), export_date="2026-12-04T18:00:00Z", **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and r.broken_at.code == "BATCH_UNATTESTED"
    assert r.read_time.undated == []


def dated(pages: list[dict[str, Any]], at: str) -> list[dict[str, Any]]:
    """Every page stating the read time a Server from 4.0.0 writes on it."""
    for page in pages:
        page["exportMetadata"]["exportDate"] = at
    return pages


def test_each_page_s_own_read_time_judges_the_entries_on_it_with_no_option_given() -> None:
    r = verify_bulk_export(dated(pending(), "2026-12-04T17:26:00Z"), **PINNED)
    assert (r.valid, r.verdict) == (True, "unanchored")
    assert (r.read_time.export_date, r.read_time.source, r.read_time.undated) == ("2026-12-04T17:26:00Z", "pages", [])
    assert {(c.export_date, c.source) for c in r.read_time.chains} == {("2026-12-04T17:26:00Z", "pages")}
    assert (r.anchors.judged_through_iat, r.anchors.judged_through_source) == (
        int(datetime.fromisoformat("2026-12-04T17:26:00Z").timestamp()) - 1,
        "pages",
    )
    assert r.walk.notes == [NO_CURSOR_NOTE]


def test_a_page_read_past_the_grace_fails_its_proofless_entries_whatever_the_option_says() -> None:
    pages = dated(pending(), "2026-12-04T18:00:00Z")
    r = verify_bulk_export(pages, export_date="2026-12-04T17:26:00Z", **PINNED)
    assert r.broken_at is not None and r.broken_at.code == "BATCH_UNATTESTED"
    assert r.read_time.source == "pages"
    assert r.walk.notes[-1] == (
        "exportDate 2026-12-04T17:26:00Z was given, and every page states its own read time "
        "(exportMetadata.exportDate): each page was read at its own."
    )


def test_the_option_dates_only_the_pages_that_state_no_read_time() -> None:
    pages = pending()
    pages[0]["exportMetadata"]["exportDate"] = "2026-12-04T17:00:00Z"
    r = verify_bulk_export(pages, export_date="2026-12-04T17:26:00Z", **PINNED)
    assert r.valid is True
    assert (r.read_time.export_date, r.read_time.source) == ("2026-12-04T17:26:00Z", "mixed")


def test_a_page_read_time_that_is_not_rfc_3339_is_read_as_stating_none() -> None:
    pages = dated(pending(), "2026-12-04T17:26:00Z")
    pages[-1]["exportMetadata"]["exportDate"] = "yesterday"
    r = verify_bulk_export(pages, **PINNED)
    assert (
        f"Page {len(pages)}'s exportMetadata.exportDate \"yesterday\" is not an RFC 3339 instant, so the page was "
        "read as stating no read time."
    ) in r.walk.notes


def test_a_read_time_that_is_not_rfc_3339_is_refused() -> None:
    with pytest.raises(TypeError, match=r"^verify_bulk_export: export_date must be an RFC 3339 instant"):
        verify_bulk_export(walk(), export_date="2026-12-04")


# --- verify_bulk_export: what it refuses and what holds nothing ---


def test_a_walk_with_no_entry_reaches_no_verdict() -> None:
    page = walk()[-1]
    page.update(data=[], chainMetadata={"firstPosition": None, "lastPosition": None, "hashChainValid": True})
    r = verify_bulk_export(page, **PINNED)
    assert (r.verdict, r.empty, r.valid, r.chains, r.total_entries, r.key_trust) == (None, True, False, [], 0, None)


def test_the_schema_chain_export_an_unknown_option_and_expected_entry_count_are_refused_by_name() -> None:
    with pytest.raises(TypeError, match="verify_schema_chain_export reads it"):
        verify_bulk_export(schema_walk())
    with pytest.raises(TypeError, match="expected_entry_count holds one chain's length"):
        verify_bulk_export(walk(), expected_entry_count=3)  # pyright: ignore[reportCallIssue]
    with pytest.raises(TypeError, match="holds no page"):
        verify_bulk_export([])
    with pytest.raises(TypeError):
        verify_bulk_export(walk(), trust_anchor=PIN)  # pyright: ignore[reportCallIssue]
    with pytest.raises(TypeError, match='before any kind:"metadata" line'):
        verify_bulk_export('{"kind":"entry"}\n{"kind":"entry"}')
    empty = walk()[-1]
    empty["data"] = []
    with pytest.raises(TypeError):
        verify_bulk_export(empty, trust_anchors=["nope"])


def test_verify_export_names_the_function_that_reads_a_page() -> None:
    with pytest.raises(TypeError, match="with verify_bulk_export"):
        verify_export(walk()[0])
    with pytest.raises(TypeError, match="with verify_schema_chain_export"):
        verify_export(schema_walk()[0])


# --- schema_checkpoint_key and verify_schema_chain_export ---


def test_the_schema_checkpoint_key_is_the_one_the_server_files_the_chain_under() -> None:
    assert schema_checkpoint_key(ORG) == KEY
    assert schema_walk()[0]["chainMetadata"]["checkpointKey"] == KEY
    assert schema_checkpoint_key(None) == live_pages("schema-serverwide")[0]["chainMetadata"]["checkpointKey"]


def test_a_whole_schema_walk_reads_trusted_held_to_the_first_page_s_count_and_checkpoint() -> None:
    r = verify_schema_chain_export(schema_walk(), **PINNED)
    assert (r.kind, r.verdict, r.valid) == ("schema-chain", "trusted", True)
    assert r.walk.to_json() == {
        "pages": 3, "entries": 8, "endsAtNullCursor": True, "incomplete": [], "notes": [NO_CURSOR_NOTE], "order": [0, 1, 2], "cursors": "none",
    }
    assert (r.org_id, r.org_id_source, r.checkpoint_key, r.total_entries, r.verified_entries) == (ORG, "signed", KEY, 8, 8)
    [chain] = r.chains
    assert (chain.chain_key, chain.chain, chain.extent, chain.first_position, chain.last_position) == (KEY, "schema", "whole", 1, 8)
    assert (chain.result.entry_count.expected_entries, chain.result.entry_count.stated_entries) == (6, 8)
    assert (chain.result.checkpoint_evidence.position, chain.result.checkpoint_evidence.state) == (6, "verified")
    assert r.server_statement.to_json() == {"chainIntegrity": True, "chainIntegrityReason": None, "brokenAtPosition": None, "total": 8}
    assert r.read_time.export_date == schema_walk()[2]["chainMetadata"]["checkpointEvidence"]["evidenceReadAt"]
    assert (r.read_time.source, r.read_time.undated) == ("checkpoint_evidence", [])


def test_a_schema_walk_reads_unanchored_with_no_pin_and_the_same_from_its_ndjson_page() -> None:
    assert verify_schema_chain_export(schema_walk()).verdict == "unanchored"
    r = verify_schema_chain_export(live_pages("schema-ndjson"), **PINNED)
    assert r.verdict == "trusted"
    assert (r.walk.pages, r.walk.entries, r.walk.ends_at_null_cursor) == (1, 8, True)


def test_the_read_time_the_caller_gives_is_taken_over_the_pages_own() -> None:
    r = verify_schema_chain_export(schema_walk(), export_date="2026-12-04T17:30:00Z", **PINNED)
    assert (r.read_time.export_date, r.read_time.source, r.verdict) == ("2026-12-04T17:30:00Z", "option", "trusted")


def test_the_schema_chain_is_held_to_expected_entry_count() -> None:
    assert verify_schema_chain_export(schema_walk(), expected_entry_count=8, **PINNED).verdict == "trusted"
    r = verify_schema_chain_export(schema_walk(), expected_entry_count=9, **PINNED)
    assert r.broken_at is not None and r.broken_at.code == "CHAIN_POSITION_GAP"


def test_a_schema_walk_that_starts_above_position_1_is_a_slice_held_to_the_checkpoint_inside_it() -> None:
    r = verify_schema_chain_export(schema_walk()[1:], expected_entry_count=8, **PINNED)
    assert r.walk.ends_at_null_cursor is False
    assert r.walk.incomplete == ["The walk starts at position 4, not at the chain's first entry: the pages before it are not here."]
    assert r.walk.notes == [NO_CURSOR_NOTE, "expectedEntryCount was not applied: the walk holds a slice of the chain, not the whole chain."]
    c = r.chains[0]
    assert (c.extent, c.first_position, c.last_position) == ("slice", 4, 8)
    assert c.slice_reason == "The walk holds positions 4 to 8; positions 1 to 3 are not in it."
    assert (c.result.checkpoint_evidence.position, c.result.checkpoint_evidence.state) == (6, "verified")
    assert (r.verdict, r.valid) == ("unanchored", True)


def test_a_schema_walk_that_stops_on_a_page_with_a_next_cursor_is_a_slice() -> None:
    r = verify_schema_chain_export(schema_walk()[:2], **PINNED)
    assert r.walk.incomplete == [
        "The last page has a nextCursor: more entries follow it. Request the pages that follow and verify the whole walk."
    ]
    assert r.walk.notes == [
        NO_CURSOR_NOTE,
        ("chainMetadata.checkpointEvidence was not applied: the walk holds a slice of the chain that does not reach "
        "both the checkpoint's position and the tip the block was read at.")
    ]
    assert r.chains[0].extent == "slice"
    assert r.chains[0].result.checkpoint_evidence.state == "absent"
    assert r.verdict == "unanchored"


def ended_at_six() -> list[dict[str, Any]]:
    """Pages 1 and 2 of the walk, the second edited to end it, as a Server would serve a chain of six."""
    a, b, _ = schema_walk()
    b.update(hasMore=False, nextCursor=None)
    return [a, b]


def test_a_schema_walk_that_ends_short_of_the_count_its_first_page_states_fails() -> None:
    r = verify_schema_chain_export(ended_at_six(), **PINNED)
    assert (r.walk.ends_at_null_cursor, r.verdict) == (True, "failed")
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.position, r.broken_at.code) == (KEY, 7, "CHAIN_POSITION_GAP")


def test_a_schema_walk_cut_below_its_signed_checkpoint_fails_checkpoint_row_missing() -> None:
    pages = ended_at_six()
    pages[1]["data"].pop()
    for p in pages:
        p["total"] = 5
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.code) == (KEY, "CHECKPOINT_ROW_MISSING")


def test_schema_pages_whose_total_disagrees_are_not_one_walk() -> None:
    pages = schema_walk()
    pages[2]["total"] = 9
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.walk.incomplete == ["Page 3 states the walk began with 9 entries, and page 1 8: the pages are not one walk."]
    assert r.verdict == "unanchored"


def test_a_schema_cursor_that_resumes_elsewhere_is_not_one_walk() -> None:
    pages = schema_walk()
    pages.insert(1, copy.deepcopy(pages[0]))
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.walk.ends_at_null_cursor is False
    assert any("the pages overlap" in s for s in r.walk.incomplete)


def test_a_stated_org_that_differs_from_the_one_every_entry_signs_fails() -> None:
    pages = schema_walk()
    for p in pages:
        p["chainMetadata"].update(orgId=OTHER_ORG, checkpointKey=schema_checkpoint_key(OTHER_ORG))
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert (r.org_id, r.org_id_source, r.checkpoint_key) == (ORG, "signed", KEY)
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.position, r.broken_at.code) == (KEY, 1, "CHAIN_PAYLOAD_BINDING_MISMATCH")
    assert r.broken_at.detail == (
        f"The entry signs org {ORG}, and chainMetadata.orgId states org {OTHER_ORG}: the unsigned metadata was "
        "edited, or the entry is another chain's."
    )


def test_a_stated_checkpoint_key_that_is_not_the_one_derived_from_the_org_fails() -> None:
    pages = schema_walk()
    pages[1]["chainMetadata"]["checkpointKey"] = schema_checkpoint_key(OTHER_ORG)
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert [(f.code, f.page) for f in r.findings] == [("CHAIN_PAYLOAD_BINDING_MISMATCH", 2)]


def test_a_schema_entry_filed_under_a_record_or_relabelled_fails() -> None:
    pages = schema_walk()
    pages[0]["data"][1]["recordId"] = FIRST
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.position, r.broken_at.code) == (2, "CHAIN_PAYLOAD_BINDING_MISMATCH")
    pages = schema_walk()
    pages[0]["data"][0]["entryType"] = "SCHEMA_IMPORTED"
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.verdict == "failed"
    assert r.broken_at is not None and r.broken_at.position == 1


def test_an_edited_schema_payload_and_an_edited_link_fail() -> None:
    pages = schema_walk()
    pages[1]["data"][0]["payload"]["version"] = "99"
    r = verify_schema_chain_export(pages, **PINNED)
    assert r.broken_at is not None and r.broken_at.position == 4
    again = schema_walk()
    again[2]["data"][0]["previousHash"] = "00" * 32
    r = verify_schema_chain_export(again, **PINNED)
    assert r.broken_at is not None and r.broken_at.position == 7


def test_pages_of_two_chains_and_a_bulk_page_are_refused_by_name() -> None:
    pages = schema_walk()
    pages[2]["chainMetadata"]["orgId"] = OTHER_ORG
    with pytest.raises(TypeError, match="page 3 is of the schema chain of org 01a23f95-0000"):
        verify_schema_chain_export(pages)
    with pytest.raises(TypeError, match="verify_bulk_export reads it"):
        verify_schema_chain_export(walk())


def test_the_server_wide_chain_with_no_registration_reaches_no_verdict() -> None:
    r = verify_schema_chain_export(live_pages("schema-serverwide"), **PINNED)
    assert (r.verdict, r.empty, r.valid, r.chains) == (None, True, False, [])
    assert (r.org_id, r.org_id_source, r.checkpoint_key) == (None, "stated", schema_checkpoint_key(None))
    assert r.server_statement.total == 0


# --- anchor documents and listed checkpoints on a walk ---

KEY_ED = make_key("Ed25519")
BASE = export_under(KEY_ED)
RECORD: str = BASE["exportMetadata"]["recordId"]
ED_PIN = {"trust_anchors": [f"sha256:{hashlib.sha256(base64.b64decode(KEY_ED.public_key)).hexdigest()}"]}
#: One second after the latest iat judged.
READ_AT = iso(JUDGED_THROUGH + 1)


def _tip(p: int) -> str:
    return BASE["entries"][p - 1]["integrity"]["payloadHash"]


def _id(n: int) -> str:
    return f"01a24000-0000-7000-8000-{n:012x}"


def record_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i, e in enumerate(copy.deepcopy(BASE["entries"])):
        integrity = e.pop("integrity")
        for name in ("humanReadableLabel", "actorDisplayName", "actorOwnerType"):
            e.pop(name, None)
        rows.append({
            **e,
            "id": _id(10 + i),
            "payloadHash": integrity["payloadHash"],
            "previousHash": integrity["previousHash"],
            "coseSign1": integrity["coseSign1"],
            "signingKeyId": integrity["signingKeyId"],
            "coseSign1Decoded": True,
        })
    return rows


def epoch_row(position: int, iat: int, covered: list[dict[str, Any]], previous: str | None = None) -> dict[str, Any]:
    cose, payload = restore_epoch_envelope(KEY_ED, EpochSpec(position, iat, covered, previous))
    return {
        "id": _id(position),
        "recordId": PLATFORM_OPS,
        "entryType": "RESTORE_EPOCH",
        "payload": payload,
        "payloadHash": hashlib.sha256(base64.b64decode(cose)).hexdigest(),
        "previousHash": previous,
        "chainPosition": position,
        "coseSign1": cose,
        "signingKeyId": KEY_ED.kid,
        "coseSign1Decoded": True,
        "createdAt": iso(iat + 0.12),
    }


def page(rows: list[dict[str, Any]], logged: bool = True) -> dict[str, Any]:
    shell = ed25519_bulk_page()
    shell.update(
        data=rows,
        exportMetadata={
            "exportFormatVersion": "2.0",
            "canonicalization": "RFC8949-CDE",
            "signingPublicKey": KEY_ED.public_key,
            "signingPublicKeys": {KEY_ED.kid: KEY_ED.public_key},
        },
    )
    if logged:
        shell["bulkExport"] = {
            "exportBatchId": _id(900),
            "manifestId": _id(901),
            "recordCount": 1,
            "queryHash": query_hash_of(agent_id=None, cursor=None, from_=None, limit=100, record_id=None, to=None),
        }
    else:
        del shell["bulkExport"]
    return shell


def spec(**over: Any) -> CheckpointSpec:
    return CheckpointSpec(**{"chain_key": RECORD, "position": 2, "tip": _tip(2), "iat": JUDGED_THROUGH - 100, **over})


def doc(s: CheckpointSpec, source: str | None = None) -> dict[str, Any]:
    return {"source": source or f"anchor-{s.position}.json", "document": anchor_document(KEY_ED, s), "objectKey": object_key_of(s)}


def listed_row(s: CheckpointSpec) -> dict[str, Any]:
    return {
        "id": _id(500 + s.position),
        "recordId": s.chain_key,
        "chain": "record",
        "chainPosition": s.position,
        "payloadHash": s.tip,
        "coseSign1": checkpoint_envelope(KEY_ED, s),
        "signingKeyId": KEY_ED.kid,
        "createdAt": iso(s.iat + 0.05),
    }


def listed(*rows: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"data": list(rows)}]


ABOVE = spec(position=5, tip="ab" * 32)


def test_an_anchor_of_a_position_the_walk_holds_agrees_judged_by_the_walk_s_read_time() -> None:
    r = verify_bulk_export([page(record_rows())], anchor_documents=[doc(spec())], export_date=READ_AT)
    assert r.valid is True
    assert (r.anchors.applicability, r.anchors.judged_through_iat, r.anchors.judged_through_source) == (
        "applied", JUDGED_THROUGH, "exportDate")
    assert r.anchors.counts.to_json() == {"agree": 1, "disagree": 0, "accounted": 0, "notComparable": 0}
    v = r.anchors.verdicts[0]
    assert (v.kind, v.chain_key, v.position) == ("agree", RECORD, 2)
    assert r.chains[0].result.anchors.judged_through_iat == JUDGED_THROUGH


def test_an_anchor_above_a_whole_chain_signed_before_the_read_fails_anchor_chain_cut() -> None:
    r = verify_bulk_export([page(record_rows())], anchor_documents=[doc(ABOVE)], export_date=READ_AT)
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.code, r.broken_at.position) == (RECORD, "ANCHOR_CHAIN_CUT", 5)
    assert (r.anchors.acknowledgements.source, list(r.anchors.acknowledgements.items)) == ("none", [])
    assert "no platform-ops chain" in r.anchors.acknowledgements.detail


def test_a_restore_epoch_on_the_platform_ops_chain_the_walk_holds_whole_accounts_for_the_cut() -> None:
    epoch = epoch_row(1, JUDGED_THROUGH - 10, [{"recordId": RECORD, "lo": 3, "hi": 5, "finding": "rewound"}])
    r = verify_bulk_export([page([epoch, *record_rows()])], anchor_documents=[doc(ABOVE)], export_date=READ_AT)
    assert r.valid is True
    assert sorted(c.chain for c in r.chains) == ["platform-ops", "record"]
    assert r.anchors.acknowledgements.source == "platform-ops-chain"
    [item] = r.anchors.acknowledgements.items
    assert (item.chain_position, item.state, item.iat) == (1, "verified", JUDGED_THROUGH - 10)
    v = r.anchors.verdicts[0]
    assert (v.kind, v.code) == ("accounted", "ANCHOR_CHAIN_CUT")
    assert v.acknowledgement is not None and (v.acknowledgement["chainPosition"], v.acknowledgement["linkChecked"]) == (1, True)


def test_no_acknowledgement_comes_from_a_platform_ops_chain_the_walk_holds_in_part() -> None:
    epoch = epoch_row(2, JUDGED_THROUGH - 10, [{"recordId": RECORD, "lo": 3, "hi": 5, "finding": "rewound"}], "cd" * 32)
    r = verify_bulk_export([page([epoch, *record_rows()])], anchor_documents=[doc(ABOVE)], export_date=READ_AT)
    assert r.anchors.acknowledgements.source == "none"
    assert "in part (positions 2 to 2)" in r.anchors.acknowledgements.detail
    assert r.broken_at is not None and (r.broken_at.chain_key, r.broken_at.code) == (RECORD, "ANCHOR_CHAIN_CUT")


def test_without_a_read_time_an_anchor_at_or_below_the_last_entry_is_judged_and_one_above_listed() -> None:
    r = verify_bulk_export([page(record_rows())], anchor_documents=[doc(spec()), doc(ABOVE)])
    assert r.valid is True
    assert (r.anchors.judged_through_iat, r.anchors.judged_through_source) == (None, None)
    assert (r.anchors.counts.agree, r.anchors.counts.not_comparable) == (1, 1)
    v = next(v for v in r.anchors.verdicts if v.position == 5)
    assert (v.kind, v.reason) == ("not_comparable", "no_read_time")


def test_an_anchor_signed_after_the_read_time_is_listed_and_not_judged() -> None:
    late = spec(position=5, tip="ab" * 32, iat=JUDGED_THROUGH + 30)
    r = verify_bulk_export([page(record_rows())], anchor_documents=[doc(late)], export_date=READ_AT)
    assert r.valid is True
    assert (r.anchors.verdicts[0].kind, r.anchors.verdicts[0].reason) == ("not_comparable", "signed_after_read")


def test_a_chain_held_in_part_is_judged_only_at_the_positions_it_holds() -> None:
    # No logged read and no cursor: a to bound is not ruled out, so the chain's tip is not established.
    r = verify_bulk_export([page(record_rows(), logged=False)], anchor_documents=[doc(spec()), doc(ABOVE)], export_date=READ_AT)
    assert r.chains[0].extent == "slice"
    assert r.valid is True
    above = next(v for v in r.anchors.verdicts if v.position == 5)
    assert (above.kind, above.reason) == ("not_comparable", "chain_held_in_part")
    assert "outside the run of the chain this artifact holds (1 to 3): The pages do not establish the query" in above.detail
    assert next(v for v in r.anchors.verdicts if v.position == 2).kind == "agree"


def test_a_fork_outside_the_run_the_walk_holds_still_fails() -> None:
    r = verify_bulk_export(
        [page(record_rows(), logged=False)],
        anchor_documents=[doc(ABOVE, "a.json"), doc(spec(position=5, tip="cd" * 32), "b.json")],
        export_date=READ_AT,
    )
    assert r.verdict == "failed"
    assert r.broken_at is not None and (r.broken_at.code, r.broken_at.position) == ("ANCHOR_FORK", 5)


def test_a_document_of_a_chain_the_walk_does_not_hold_reads_chain_not_held() -> None:
    other = "7b0c1d9e-1111-4222-8333-944455556666"
    r = verify_bulk_export([page(record_rows())], anchor_documents=[doc(spec(chain_key=other)), {"source": "junk.json", "document": {"hello": 1}}])
    assert r.valid is True
    assert {(v.chain_key, v.kind, v.reason) for v in r.anchors.verdicts} == {
        (other, "not_comparable", "chain_not_held"),
        (None, "not_comparable", "not_an_anchor_document"),
    }
    assert r.anchors.applicability == "not_checked"


def test_the_anchor_report_is_skipped_with_no_documents_and_a_malformed_option_is_refused() -> None:
    r = verify_bulk_export([page(record_rows())])
    assert (r.anchors.applicability, r.anchors.verdicts) == ("skipped_no_input", [])
    with pytest.raises(TypeError, match="anchor_documents must be a list"):
        verify_bulk_export([page(record_rows())], anchor_documents={})  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError):
        verify_bulk_export([page(record_rows())], compliance_records=[])  # pyright: ignore[reportCallIssue]


def test_a_signed_checkpoint_at_the_last_position_holds_the_chain_there() -> None:
    r = verify_bulk_export([page(record_rows())], checkpoints=listed(listed_row(spec(position=3, tip=_tip(3)))), **ED_PIN)
    assert r.verdict == "trusted"
    held = r.chains[0].held_to
    assert (held.position, held.by) == (3, "signed_checkpoint")
    assert held.checkpoint is not None and held.checkpoint.position == 3
    assert "whole through position 3" in held.detail


def test_the_typed_rows_audit_vault_checkpoints_list_returns_hold_the_chain_as_the_raw_json_does() -> None:
    # client.audit.vault_checkpoints.list() returns its page with each row a
    # VaultCheckpoint model; the walk reads it under its wire names.
    from agledger.types import VaultCheckpoint

    row = listed_row(spec(position=3, tip=_tip(3)))
    typed = [{"data": [VaultCheckpoint.model_validate(row)]}]
    r = verify_bulk_export([page(record_rows())], checkpoints=typed, **ED_PIN)
    assert r.verdict == "trusted"
    assert (r.chains[0].held_to.position, r.chains[0].held_to.by) == (3, "signed_checkpoint")
    tampered = [{"data": [VaultCheckpoint.model_validate({**row, "payloadHash": "ab" * 32})]}]
    failed = verify_bulk_export([page(record_rows())], checkpoints=tampered, **ED_PIN)
    assert failed.broken_at is not None and failed.broken_at.code == "CHECKPOINT_CLAIM_MISMATCH"


def test_a_checkpoint_below_the_last_position_leaves_the_end_to_the_page_content() -> None:
    r = verify_bulk_export([page(record_rows())], checkpoints=listed(listed_row(spec())), **ED_PIN)
    held = r.chains[0].held_to
    assert (held.position, held.by) == (3, "page_content")
    assert held.checkpoint is not None and held.checkpoint.position == 2
    assert (held.checkpoints[0].outcome, held.checkpoints[0].position) == ("agrees", 2)


def test_a_chain_whose_tip_the_walk_does_not_establish_is_whole_through_a_checkpoint_at_its_last_position() -> None:
    without = verify_bulk_export([page(record_rows(), logged=False)], **ED_PIN)
    assert (without.chains[0].extent, without.chains[0].result.verdict) == ("slice", "unanchored")
    r = verify_bulk_export([page(record_rows(), logged=False)], checkpoints=listed(listed_row(spec(position=3, tip=_tip(3)))), **ED_PIN)
    assert (r.chains[0].extent, r.chains[0].held_to.by, r.chains[0].held_to.position) == ("whole", "signed_checkpoint", 3)
    assert r.chains[0].slice_reason is None
    assert r.verdict == "trusted"


def test_a_checkpoint_whose_tip_the_entry_there_does_not_have_fails_checkpoint_hash_mismatch() -> None:
    r = verify_bulk_export([page(record_rows())], checkpoints=listed(listed_row(spec(tip="ab" * 32))))
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert (r.broken_at.chain_key, r.broken_at.code, r.broken_at.position) == (RECORD, "CHECKPOINT_HASH_MISMATCH", 2)
    assert r.chains[0].held_to.checkpoints[0].outcome == "disagrees"


def test_a_checkpoint_above_a_whole_chain_signed_before_the_read_fails_checkpoint_row_missing() -> None:
    above = listed_row(ABOVE)
    timed = verify_bulk_export([page(record_rows())], checkpoints=listed(above), export_date=READ_AT)
    assert timed.broken_at is not None and (timed.broken_at.code, timed.broken_at.position) == ("CHECKPOINT_ROW_MISSING", 4)
    untimed = verify_bulk_export([page(record_rows())], checkpoints=listed(above))
    assert untimed.valid is True
    assert untimed.chains[0].held_to.checkpoints[0].outcome == "not_comparable"
    partial = verify_bulk_export([page(record_rows(), logged=False)], checkpoints=listed(above), export_date=READ_AT)
    assert partial.valid is True
    assert "holds the chain in part" in partial.chains[0].held_to.checkpoints[0].detail


def test_a_listed_checkpoint_whose_signature_does_not_verify_fails() -> None:
    row = listed_row(spec(position=3, tip=_tip(3)))
    b = bytearray(base64.b64decode(row["coseSign1"]))
    b[-1] ^= 0x01
    row["coseSign1"] = base64.b64encode(bytes(b)).decode()
    r = verify_bulk_export([page(record_rows())], checkpoints=listed(row))
    assert r.broken_at is not None and (r.broken_at.code, r.broken_at.position) == ("CHECKPOINT_SIGNATURE_INVALID", 3)
    assert r.chains[0].held_to.by == "page_content"


def test_checkpoints_of_chains_the_walk_does_not_hold_are_held_to_its_query_and_a_malformed_option_refused() -> None:
    other = "7b0c1d9e-1111-4222-8333-944455556666"
    r = verify_bulk_export([page(record_rows())], checkpoints=listed(listed_row(spec(chain_key=other))))
    assert (r.valid, r.verdict) == (True, "unanchored")
    assert r.chain_set.state == "held_to_listing"
    # With no read time, a checkpoint above anything the walk holds of its chain cannot be told from a cut.
    assert [c.reason for c in r.capped] == ["read_time_not_given"]
    assert other in r.capped[0].detail
    with pytest.raises(TypeError, match="checkpoints must be a list"):
        verify_bulk_export([page(record_rows())], checkpoints={})  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match=r"checkpoints\[0\] is not"):
        verify_bulk_export([page(record_rows())], checkpoints=[{}])


def test_the_live_checkpoints_hold_nine_chain_ends_and_an_edited_one_fails() -> None:
    r = verify_bulk_export(live_pages("bulk-ndjson"), checkpoints=[live_checkpoints()], **PINNED)
    assert r.verdict == "trusted"
    assert sum(1 for c in r.chains if c.held_to.by == "signed_checkpoint") == 9
    edited = live_checkpoints()
    next(row for row in edited["data"] if row["chain"] == "record")["payloadHash"] = "ab" * 32
    assert verify_bulk_export(live_pages("bulk-ndjson"), checkpoints=[edited], **PINNED).verdict == "failed"


def test_a_schema_walk_judges_by_its_checkpoint_block_and_reads_another_chain_s_document_as_not_held() -> None:
    pages = schema_walk()
    block = pages[0]["chainMetadata"]["checkpointEvidence"]
    r = verify_schema_chain_export(pages, anchor_documents=[doc(spec())])
    assert (r.anchors.judged_through_iat, r.anchors.judged_through_source) == (block["anchorsJudgedThroughIat"], "checkpointEvidence")
    assert r.anchors.acknowledgements.source == "checkpoint-evidence"
    assert (r.anchors.verdicts[0].chain_key, r.anchors.verdicts[0].reason) == (RECORD, "chain_not_held")
    assert (r.chains[0].held_to.by, r.chains[0].held_to.position) == ("page_content", 8)


def test_the_read_time_the_caller_gives_beats_the_schema_checkpoint_block() -> None:
    r = verify_schema_chain_export(schema_walk(), anchor_documents=[doc(spec())], export_date="2026-12-04T18:00:00Z")
    assert (r.anchors.judged_through_iat, r.anchors.judged_through_source) == (
        int(datetime.fromisoformat("2026-12-04T18:00:00Z").timestamp()) - 1,
        "exportDate",
    )


def test_a_schema_slice_that_does_not_apply_the_block_is_judged_by_the_walk_s_read_time() -> None:
    # The first page alone holds positions 1 to 3, short of the checkpoint the block embeds at 6.
    r = verify_schema_chain_export(schema_walk()[:1], anchor_documents=[doc(spec())], export_date="2026-12-04T18:00:00Z")
    assert r.chains[0].extent == "slice"
    assert (r.anchors.judged_through_iat, r.anchors.judged_through_source) == (
        int(datetime.fromisoformat("2026-12-04T18:00:00Z").timestamp()) - 1,
        "exportDate",
    )
    assert r.anchors.acknowledgements.source == "none"


# --- a slice of a sealed chain ---


def _with_entries(exp: dict[str, Any], positions: list[int]) -> dict[str, Any]:
    out = copy.deepcopy(exp)
    out["exportMetadata"].update(totalEntries=len(positions), expectedEntries=None)
    out["entries"] = [e for e in out["entries"] if e["chainPosition"] in positions]
    return out


def test_a_slice_compares_the_seal_with_the_entry_at_its_position_when_the_run_holds_it() -> None:
    b = sealed()
    pin = [f"sha256:{b.pq.digest}"]
    prev = b.exp["entries"][0]["integrity"]["payloadHash"]
    r = verify_export_chain(_with_entries(b.exp, [2, 3]), ChainReading(slice=ChainSlice(2, prev)), trust_anchors=pin)
    assert r.valid is True
    wrong = sealed(SealOpts(leaf_hash="cc" * 32))
    bad = verify_export_chain(
        _with_entries(wrong.exp, [2, 3]),
        ChainReading(slice=ChainSlice(2, wrong.exp["entries"][0]["integrity"]["payloadHash"])),
        trust_anchors=[f"sha256:{wrong.pq.digest}"],
    )
    assert bad.verdict == "failed"


def test_a_sealed_position_above_an_open_run_is_not_compared_and_above_a_closed_one_is() -> None:
    b = sealed()
    pin = [f"sha256:{b.pq.digest}"]
    open_run = verify_export_chain(_with_entries(b.exp, [1, 2]), ChainReading(slice=ChainSlice(1, None, True)), trust_anchors=pin)
    assert open_run.valid is True
    closed = verify_export_chain(_with_entries(b.exp, [1, 2]), ChainReading(slice=ChainSlice(1, None)), trust_anchors=pin)
    assert closed.verdict == "failed"


@pytest.mark.parametrize("start", [0, -1, True])
def test_a_malformed_slice_is_refused(start: Any) -> None:
    b = sealed()
    with pytest.raises(TypeError, match=r"^slice must be"):
        verify_export_chain(b.exp, ChainReading(slice=ChainSlice(start, None)))


# --- hosts that refuse an algorithm ---


@pytest.mark.parametrize("refusal", ["fips_host", "ed25519_refused_at_load"])
def test_a_bulk_walk_of_ed25519_entries_reads_unverifiable_on_a_host_that_refuses_ed25519(
    refusal: str, request: pytest.FixtureRequest
) -> None:
    request.getfixturevalue(refusal)
    for options in ({"trust_anchors": [ed25519_pin()]}, {}):
        r = verify_bulk_export(ed25519_bulk_page(), **options)
        assert r.verdict == "unverifiable"
        assert len(r.chains) == 3
        assert all(c.result.verdict == "unverifiable" for c in r.chains)
        assert r.uncomputable.count >= 5
        assert "Ed25519" in [a.algorithm for a in r.uncomputable.algorithms]


@pytest.mark.parametrize("refusal", ["fips_host", "ed25519_refused_at_load"])
def test_a_host_that_refuses_ed25519_still_fails_a_hash_and_a_link_it_can_compute(
    refusal: str, request: pytest.FixtureRequest
) -> None:
    request.getfixturevalue(refusal)
    hashed = ed25519_bulk_page()
    hashed["data"][1]["payloadHash"] = "00" * 32
    r = verify_bulk_export(hashed, trust_anchors=[ed25519_pin()])
    assert r.verdict == "failed"
    assert r.broken_at is not None and r.broken_at.code == "CHAIN_HASH_MISMATCH"
    linked = ed25519_bulk_page()
    linked["data"][2]["previousHash"] = "00" * 32
    assert verify_bulk_export(linked, trust_anchors=[ed25519_pin()]).verdict == "failed"


def test_walks_signed_under_ml_dsa_read_unverifiable_where_ml_dsa_keys_will_not_load(
    ml_dsa_refused_at_load: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """verify-core marks a Node.js build below its floor; this package has no
    runtime floor, and a cryptography build without ML-DSA reads the same way."""
    from agledger import _runtime_crypto

    # A build without ML-DSA refuses every parameter set; the vault key is ML-DSA-87.
    monkeypatch.setattr(_runtime_crypto, "_CACHE", {"ML-DSA-44": False, "ML-DSA-65": False, "ML-DSA-87": False})
    for r in (
        verify_bulk_export(walk(), **PINNED),
        verify_schema_chain_export(schema_walk(), **PINNED),
    ):
        assert r.verdict == "unverifiable"
        assert r.uncomputable.count > 0
        assert "ML-DSA-87" in [a.algorithm for a in r.uncomputable.algorithms]


# --- a page's acknowledgement held to its envelope; filters and the platform-ops chain; unchecked ---


def _page_acknowledged_rewind(spec_: EpochSpec, page_chain_keys: list[str]) -> dict[str, Any]:
    """An acknowledgement as a bulk export page carries it: its ranges for the
    chains the page holds, each naming its chain."""
    cose, _payload = restore_epoch_envelope(KEY_ED, spec_)
    return {
        "entryId": f"01a24000-0000-7000-8000-{spec_.position:012x}",
        "chainPosition": spec_.position,
        "createdAt": iso(spec_.iat + 0.12),
        "signingKeyId": KEY_ED.kid,
        "coseSign1": cose,
        "coveredRanges": [
            {"recordId": f["recordId"], "lo": f["lo"], "hi": f["hi"], "finding": f["finding"]}
            for f in spec_.covered_findings
            if f["recordId"] in page_chain_keys
        ],
    }


def test_a_page_acknowledgement_whose_ranges_are_not_its_signed_findings_fails_and_covers_nothing() -> None:
    import re

    cut = doc(ABOVE)
    covered = [
        {"recordId": RECORD, "lo": 3, "hi": 5, "finding": "rewound"},
        {"recordId": "7b0c1d9e-1111-4222-8333-944455556666", "lo": 1, "hi": 2, "finding": "rewound"},
    ]
    item = _page_acknowledged_rewind(EpochSpec(1, JUDGED_THROUGH - 10, covered), [RECORD])
    # The signed list names another chain too; the page carries only its own chain's range.
    assert item["coveredRanges"] == [{"recordId": RECORD, "lo": 3, "hi": 5, "finding": "rewound"}]
    widened = page(record_rows())
    widened["exportMetadata"]["acknowledgedRewinds"] = [
        {**item, "coveredRanges": [{"recordId": RECORD, "lo": 0, "hi": 1000, "finding": "rewound"}]}
    ]
    r = verify_bulk_export([widened], **ED_PIN, anchor_documents=[cut], export_date=READ_AT)
    assert r.verdict == "failed"
    assert [(f.code, f.page) for f in r.findings] == [("REWIND_ACKNOWLEDGEMENT_INVALID", 1)]
    assert re.fullmatch(
        r"Page 1 exportMetadata\.acknowledgedRewinds\[0\] \(RESTORE_EPOCH [0-9a-f-]{36}\): the unsigned "
        r"coveredRanges \[.*\] are not the signed coveredFindings for the chains the page holds \[.*\]\. It covers "
        r"nothing\.",
        r.findings[0].detail,
    )
    # It covers nothing, so the cut reads as one.
    assert (r.anchors.verdicts[0].kind, r.anchors.verdicts[0].code) == ("disagree", "ANCHOR_CHAIN_CUT")
    genuine = page(record_rows())
    genuine["exportMetadata"]["acknowledgedRewinds"] = [item]
    assert verify_bulk_export([genuine], **ED_PIN, anchor_documents=[cut], export_date=READ_AT).verdict == "trusted"


def _platform_walk(scope: dict[str, Any]) -> list[dict[str, Any]]:
    """A platform key's walk whose cursors carry the query's scope, so the query is established from them."""
    import json

    cursor = base64.urlsafe_b64encode(json.dumps({"after_id": _id(12), **scope}, separators=(",", ":")).encode()).decode().rstrip("=")
    shell = page(record_rows())
    rest = {k: v for k, v in shell.items() if k != "bulkExport"}
    batch = {"exportBatchId": _id(900), "manifestId": _id(901), "recordCount": 1, "queryHash": "f" * 64}
    return [
        {**rest, "bulkExports": [batch], "nextCursor": cursor},
        {**rest, "data": [], "bulkExports": [batch], "nextCursor": None},
    ]


@pytest.mark.parametrize(
    ("scope", "why"),
    [
        ({"from": "2026-01-01T00:00:00.000Z", "to": None, "recordId": None, "agentId": None},
         r"reads entries written from 2026-01-01T00:00:00\.000Z"),
        ({"from": None, "to": None, "recordId": None, "agentId": "7b0c1d9e-1111-4222-8333-000000000001"},
         r"reads entries of agent 7b0c1d9e-1111-4222-8333-000000000001 alone"),
    ],
    ids=["from", "agentId"],
)
def test_a_filtered_platform_walk_reads_the_platform_ops_chain_it_holds_no_entry_of_as_undecided(
    scope: dict[str, Any], why: str
) -> None:
    import re

    other = "7b0c1d9e-1111-4222-8333-944455556666"
    checkpoints = listed(listed_row(spec(chain_key=other)), {**listed_row(spec(chain_key=PLATFORM_OPS)), "chain": "admin"})
    r = verify_bulk_export(_platform_walk(scope), **ED_PIN, checkpoints=checkpoints, export_date=READ_AT)
    assert (r.query.established, r.query.source) == (True, "cursor")
    assert "CHECKPOINT_ROW_MISSING" not in [f.code for f in r.findings]
    assert r.valid is True
    assert r.chain_set.state == "undecided"
    assert list(r.chain_set.missing) == []
    assert sorted(key for key, _reason in r.chain_set.undecided) == sorted([PLATFORM_OPS, other])
    for _key, reason in r.chain_set.undecided:
        assert re.search(why, reason)
    assert "chain_set_undecided" in [c.reason for c in r.capped]


def test_an_unfiltered_platform_walk_still_fails_the_platform_ops_chain_it_holds_no_entry_of() -> None:
    checkpoints = listed({**listed_row(spec(chain_key=PLATFORM_OPS)), "chain": "admin"})
    r = verify_bulk_export(_platform_walk({}), **ED_PIN, checkpoints=checkpoints, export_date=READ_AT)
    assert "CHECKPOINT_ROW_MISSING" in [f.code for f in r.findings]
    assert list(r.chain_set.missing) == [PLATFORM_OPS]


def test_a_listed_checkpoint_this_host_cannot_check_reads_unchecked(fips_host: Any) -> None:
    r = verify_bulk_export([page(record_rows())], **ED_PIN, checkpoints=listed(listed_row(spec())), export_date=READ_AT)
    chain = next(c for c in r.chains if c.chain_key == RECORD)
    assert [o.outcome for o in chain.held_to.checkpoints] == ["unchecked"]
    assert chain.result.verdict == "unverifiable"
    assert r.verdict == "unverifiable"
    from agledger.verify._walk_cli import _ends_summary  # pyright: ignore[reportPrivateUsage]

    assert _ends_summary(r.chains).endswith(
        "(1 listed checkpoint compared, 1 of them not checked: signed under an algorithm this host cannot compute)"
    )
