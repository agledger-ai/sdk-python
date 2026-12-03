"""The issuer a Server signs under moves only through an announced change on
the platform-ops chain. The tracker reads only signed bytes, so these envelopes
carry an empty signature: the chain walk grades signatures. Mirrors
``@agledger/verify``'s ``issuer-continuity.test.ts``, messages included."""

from __future__ import annotations

import base64
import itertools
from pathlib import Path
from typing import Any

import cbor2

from agledger.verify import load_dump, verify_dump
from agledger.verify.issuer_continuity import PLATFORM_CHAIN_KEY, IssuerContinuity

OLD = "https://old.example"
NEW = "https://new.example"
RECORD = "019a0000-0000-7000-8000-000000000001"
_n = itertools.count(1)


def _row(
    chain_key: str,
    iss: str,
    created_at: str,
    entry_type: str = "RECORD_STATE_CHANGE",
    payload: dict[str, Any] | None = None,
    row_id: str | None = None,
) -> dict[str, Any]:
    n = next(_n)
    prot = cbor2.dumps({15: {1: iss}}, canonical=True)
    body = cbor2.dumps({"predicate": {"payload": payload or {}}}, canonical=True)
    env = b"\xd2" + cbor2.dumps([prot, {}, body, bytes(64)], canonical=True)
    return {
        "id": row_id or f"row-{n}",
        "record_id": chain_key,
        "chain_key": chain_key,
        "entry_type": entry_type,
        "payload": payload or {},
        "chain_position": n,
        "created_at": created_at,
        "cose_sign1": base64.b64encode(env).decode(),
    }


def _walk(rows: list[dict[str, Any]]) -> list[Any] | None:
    t = IssuerContinuity()
    for r in rows:
        t.observe(r["chain_key"], r)
    return t.findings()


_ANNOUNCE = _row(
    PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:01Z", "ISSUER_CHANGE_ANNOUNCED",
    {"issuer": OLD, "nextIssuer": NEW, "instanceId": "i"}, "ann-1",
)
_CHANGED = _row(
    PLATFORM_CHAIN_KEY, NEW, "2026-12-01T00:00:03Z", "ISSUER_CHANGED",
    {"issuer": NEW, "previousIssuer": OLD, "announcementEntryId": "ann-1", "changedAt": "2026-12-01T00:00:02Z", "instanceId": "i"},
)


def test_one_issuer_throughout_is_no_finding() -> None:
    assert _walk([_row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"), _row(RECORD, OLD, "2026-12-01T00:00:05Z")]) == []


def test_an_announced_and_completed_change_explains_the_new_issuer_and_old_issuer_entries_after_it() -> None:
    rows = [
        _row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"),
        _ANNOUNCE,
        _CHANGED,
        _row(RECORD, NEW, "2026-12-01T00:00:04Z"),
        _row(RECORD, OLD, "2026-12-01T00:00:05Z"),
    ]
    assert _walk(rows) == []


def test_a_second_issuer_no_change_reaches_is_unexplained_at_its_first_entry() -> None:
    stray = _row(RECORD, NEW, "2026-12-01T00:00:04Z")
    found = _walk([_row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"), stray])
    assert found is not None and len(found) == 1
    f = found[0]
    assert (f.code, f.scope_id, f.position) == ("CHAIN_ISSUER_CHANGE_UNEXPLAINED", RECORD, stray["chain_position"])
    assert f.message == (
        f'Chain {RECORD} pos {stray["chain_position"]}: signed under issuer "{NEW}", which neither began the '
        f'platform-ops chain ("{OLD}") nor is reached by an ISSUER_CHANGE_ANNOUNCED and ISSUER_CHANGED pair on it'
    )


def test_a_change_whose_announcement_was_withdrawn_or_names_another_successor_explains_nothing() -> None:
    withdraw = _row(
        PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:02Z", "ISSUER_CHANGE_ANNOUNCED",
        {"issuer": OLD, "nextIssuer": None, "withdrawnIssuer": NEW, "withdrawnEntryId": "ann-1", "instanceId": "i"},
    )
    assert len(_walk([_row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"), _ANNOUNCE, withdraw, _CHANGED]) or []) == 1
    other = _row(
        PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:01Z", "ISSUER_CHANGE_ANNOUNCED",
        {"issuer": OLD, "nextIssuer": "https://third.example", "instanceId": "i"}, "ann-1",
    )
    assert len(_walk([_row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"), other, _CHANGED]) or []) == 1


def test_an_entry_under_the_successor_written_before_its_announcement_is_unexplained() -> None:
    early = _row(RECORD, NEW, "2026-12-01T00:00:00.500Z")
    found = _walk([_row(PLATFORM_CHAIN_KEY, OLD, "2026-12-01T00:00:00Z"), _ANNOUNCE, _CHANGED, early])
    assert found is not None and len(found) == 1
    assert found[0].message == (
        f'Chain {RECORD} pos {early["chain_position"]}: signed under issuer "{NEW}" at 2026-12-01T00:00:00.500Z, '
        "before the ISSUER_CHANGE_ANNOUNCED entry that named it"
    )


def test_a_dump_with_no_platform_ops_chain_leaves_the_issuer_unchecked() -> None:
    assert _walk([_row(RECORD, OLD, "2026-12-01T00:00:00Z"), _row(RECORD, NEW, "2026-12-01T00:00:01Z")]) is None


def test_the_corpus_dump_with_a_platform_ops_chain_verifies_clean() -> None:
    root = Path(__file__).resolve().parents[1] / "testdata" / "conformance" / "dump" / "valid-identity"
    assert verify_dump(load_dump(str(root))).ok is True
