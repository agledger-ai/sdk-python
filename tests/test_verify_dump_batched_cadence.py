"""A dump from a Server on the batched signing cadence, built here from the
dump format: ``dump/valid`` with every entry rewritten to carry the batch
marker and an empty signature under a key this test holds, one signed head
over all of them, and a leaf row per entry.

Ported case for case from ``@agledger/verify``'s ``batched-cadence.test.ts``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import cbor2
import pytest

from agledger.verify import BATCH_HEAD_CTY, BATCH_LEAF_FORMAT
from agledger.verify.dump_batches import batch_chain_key
from agledger.verify.key_statements import rfc3339_ms
from agledger.verify.loader import load_dump
from agledger.verify.types import Dump, VerifyReport
from agledger.verify.verify_dump import verify_dump, verify_dump_dir

from .key_statement_helpers import make_key, sign_statement
from .test_verify_batched_cadence import merkle_path, merkle_root

# Server 3.0.0 output, frozen: these tests are written against its files, keys and pins.
VALID = Path(__file__).resolve().parent / "fixtures" / "server-3.0.0" / "dump" / "valid"

KEY = make_key("ML-DSA-87")
KID = KEY.kid


def _leaf(chain_key: str, position: int, entry_hash: str) -> bytes:
    return bytes.fromhex(chain_key.replace("-", "")) + position.to_bytes(8, "big") + bytes.fromhex(entry_hash)


def _iso(ms_value: int) -> str:
    from agledger.verify.verify_export import _iso_of_ms  # pyright: ignore[reportPrivateUsage]

    return _iso_of_ms(ms_value)


def _ms(instant: str) -> int:
    value = rfc3339_ms(instant)
    assert value is not None
    return value


def _sign_head(head_id: str, leaves: list[bytes], created_at: str) -> dict[str, Any]:
    root = merkle_root(leaves)
    payload = cbor2.dumps(
        {
            "typ": "batch-head",
            "iss": "https://ledger.example",
            "batch": head_id,
            "treeSize": len(leaves),
            "root": root,
            "leaf": BATCH_LEAF_FORMAT,
            "iat": _ms(created_at) // 1000,
        },
        canonical=True,
    )
    return {
        "id": head_id,
        "signing_key_id": KID,
        "tree_size": len(leaves),
        "root_hash": root.hex(),
        "cose_sign1": base64.b64encode(sign_statement(payload, KEY, cty=BATCH_HEAD_CTY)).decode(),
        "created_at": created_at,
    }


def batched_dump() -> Dump:
    """``dump/valid`` as a Server on the batched cadence writes it."""
    dump = load_dump(str(VALID))
    dump.signing_keys.append(
        {**dump.signing_keys[0], "key_id": KID, "public_key": KEY.public_key, "algorithm": "ML-DSA-87"}
    )
    # The corpus checkpoints sign the entry hashes this rewrite replaces.
    dump.vault_checkpoints = []
    previous: dict[str, bytes] = {}
    for e in dump.vault_entries:
        tagged: Any = cbor2.loads(base64.b64decode(e["cose_sign1"]))
        protected0, _unprotected, payload, _signature = tagged.value
        header: dict[int, Any] = cbor2.loads(protected0)
        prev = previous.get(e["chain_key"])
        header[1] = -50
        header[4] = bytes.fromhex(KID)
        header[-65541] = 1
        header[-65537][2] = prev
        envelope = cbor2.dumps(
            cbor2.CBORTag(18, [cbor2.dumps(header, canonical=True), {}, payload, b""]), canonical=True
        )
        digest = hashlib.sha256(envelope).digest()
        e["cose_sign1"] = base64.b64encode(envelope).decode()
        e["payload_hash"] = digest.hex()
        e["previous_hash"] = None if prev is None else prev.hex()
        e["signing_key_id"] = KID
        previous[e["chain_key"]] = digest
    leaves = [_leaf(e["chain_key"], e["chain_position"], e["payload_hash"]) for e in dump.vault_entries]
    newest = max(_ms(e["created_at"]) for e in dump.vault_entries)
    head = _sign_head(str(uuid.uuid4()), leaves, _iso(newest + 2000))
    dump.batch_heads = [head]
    dump.batch_leaves = [
        {
            "batch_id": head["id"],
            "leaf_index": i,
            "chain_key": e["chain_key"],
            "chain_position": e["chain_position"],
            "entry_hash": e["payload_hash"],
            "audit_path": [h.hex() for h in merkle_path(leaves, i)],
        }
        for i, e in enumerate(dump.vault_entries)
    ]
    return dump


def _another_entry_hash(leaf: dict[str, Any]) -> None:
    leaf["entry_hash"] = "ab" * 32


def _another_index(leaf: dict[str, Any]) -> None:
    leaf["leaf_index"] = (leaf["leaf_index"] + 1) % 5


def _not_hex(leaf: dict[str, Any]) -> None:
    leaf["audit_path"] = ["nope"]


def _changed_node(leaf: dict[str, Any]) -> None:
    leaf["audit_path"][0] = "cd" * 32


def codes(report: VerifyReport) -> list[str]:
    return [f.code for f in report.vault.failures]


def on_disk(tmp_path: Path, dump: Dump, *, heads: bool = True, leaves: bool = True) -> str:
    """Write a dump to a directory the CLI can read."""
    target = tmp_path / "dump"
    shutil.copytree(VALID, target)

    def nd(rows: list[Any]) -> str:
        return "".join(json.dumps(r) + "\n" for r in rows)

    (target / "audit_vault.ndjson").write_text(nd(dump.vault_entries))
    (target / "vault_checkpoints.ndjson").write_text(nd(dump.vault_checkpoints))
    (target / "vault_signing_keys.ndjson").write_text(nd(dump.signing_keys))
    if heads:
        (target / "vault_batch_heads.ndjson").write_text(nd(dump.batch_heads))
    if leaves:
        (target / "vault_batch_leaves.ndjson").write_text(nd(dump.batch_leaves))
    return str(target)


class TestADumpFromAServerThatSignsInBatches:
    def test_verifies_every_entry_through_its_leaf_and_the_signed_head(self) -> None:
        dump = batched_dump()
        report = verify_dump(dump)
        assert report.vault.failures == []
        assert report.ok
        n = len(dump.vault_entries)
        v = report.vault
        assert (v.signed_entries, v.batched_entries, v.pending_entries, v.batch_head_count) == (n, n, 0, 1)

    def test_reads_the_two_files_from_a_dump_directory_and_the_report_says_how_the_entries_were_signed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agledger.verify.cli import run_cli

        dump = batched_dump()
        target = on_disk(tmp_path, dump)
        report = verify_dump_dir(target)
        assert report.ok
        assert report.vault.batched_entries == len(dump.vault_entries)
        assert report.to_json()["vault"]["batchedEntries"] == len(dump.vault_entries)
        assert run_cli([target]) == 0
        assert re.search(r"batched {5}: 5 entries signed through 1 batch head\n", capsys.readouterr().out)

    def test_a_dump_with_neither_file_fails_every_marked_entry_batch_unattested(self, tmp_path: Path) -> None:
        # Leaving the files out switches nothing off.
        report = verify_dump_dir(on_disk(tmp_path, batched_dump(), heads=False, leaves=False))
        assert not report.ok
        assert set(codes(report)) == {"BATCH_UNATTESTED"}
        assert report.vault.signed_entries == 0

    def test_a_leaf_file_without_its_heads_fails_batch_head_invalid(self, tmp_path: Path) -> None:
        report = verify_dump_dir(on_disk(tmp_path, batched_dump(), heads=False))
        assert set(codes(report)) == {"BATCH_HEAD_INVALID"}

    def test_an_entry_written_after_the_newest_head_with_no_leaf_is_pending_and_not_counted_as_signed(
        self,
    ) -> None:
        dump = batched_dump()
        last = dump.vault_entries[0]
        for e in dump.vault_entries:
            if _ms(e["created_at"]) > _ms(last["created_at"]):
                last = e
        dump.batch_leaves = [
            leaf
            for leaf in dump.batch_leaves
            if not (leaf["chain_key"] == last["chain_key"] and leaf["chain_position"] == last["chain_position"])
        ]
        report = verify_dump(dump)
        assert report.ok
        assert (report.vault.signed_entries, report.vault.pending_entries) == (len(dump.vault_entries) - 1, 1)

    def test_an_entry_with_no_leaf_written_longer_before_the_newest_head_than_an_entry_waits_fails(self) -> None:
        dump = batched_dump()
        first = dump.vault_entries[0]
        dump.batch_leaves = [
            leaf
            for leaf in dump.batch_leaves
            if not (leaf["chain_key"] == first["chain_key"] and leaf["chain_position"] == first["chain_position"])
        ]
        dump.batch_heads[0] = {**dump.batch_heads[0], "created_at": _iso(_ms(first["created_at"]) + 301_000)}
        report = verify_dump(dump)
        assert not report.ok
        assert codes(report) == ["BATCH_UNATTESTED"]

    @pytest.mark.parametrize(
        "edit",
        [
            pytest.param(_another_entry_hash, id="a leaf naming another entry hash"),
            pytest.param(_another_index, id="a leaf at another index"),
            pytest.param(_not_hex, id="a path that is not hex hashes"),
            pytest.param(_changed_node, id="a changed path node"),
        ],
    )
    def test_fails_batch_leaf_mismatch(self, edit: Callable[[dict[str, Any]], None]) -> None:
        dump = batched_dump()
        edit(dump.batch_leaves[1])
        assert codes(verify_dump(dump)) == ["BATCH_LEAF_MISMATCH"]

    @pytest.mark.parametrize(
        ("column", "value"),
        [
            pytest.param("tree_size", 6, id="a tree_size column the head does not sign"),
            pytest.param("root_hash", "ef" * 32, id="a root_hash column the head does not sign"),
            pytest.param("signing_key_id", "15d63684b387235c", id="a head filed under another key"),
            pytest.param("created_at", "2026-01-01T00:00:00.000Z", id="a head written before its key was activated"),
        ],
    )
    def test_fails_every_entry_it_covers_batch_head_invalid(self, column: str, value: object) -> None:
        dump = batched_dump()
        dump.batch_heads[0] = {**dump.batch_heads[0], column: value}
        report = verify_dump(dump)
        assert set(codes(report)) == {"BATCH_HEAD_INVALID"}
        assert report.vault.signed_entries == 0

    def test_an_entry_edited_after_its_head_was_signed_fails_since_its_leaf_no_longer_names_its_hash(self) -> None:
        dump = batched_dump()
        dump.vault_entries[0]["payload_hash"] = "ee" * 32
        assert not verify_dump(dump).ok


class TestBatchChainKey:
    def test_is_the_record_id_for_a_record_chain(self) -> None:
        record_id = str(uuid.uuid4())
        assert batch_chain_key(record_id) == record_id

    def test_is_the_uuid_the_server_derives_for_a_schema_chain_the_one_its_checkpoints_are_filed_under(self) -> None:
        assert batch_chain_key("schema:0199a8f0-0000-7000-8000-000000000abc") == "19bdc711-868d-8882-bbf8-1e05b64f1839"
        assert batch_chain_key("schema:__platform__") == "ad7b096a-f779-817c-8e78-579cb35fe463"



def test_a_head_dated_at_the_start_of_year_0000_dates_nothing_and_the_dump_still_returns_a_report() -> None:
    # Not in @agledger/verify's suite: its fix carries no test.
    dump = batched_dump()
    for k in dump.signing_keys:
        k["activated_at"] = "0000-01-01T00:00:00.000Z"
    dump.batch_heads[0] = {**dump.batch_heads[0], "created_at": "0000-01-01T00:01:00.000Z"}
    first = dump.vault_entries[0]
    dump.batch_leaves = [
        leaf
        for leaf in dump.batch_leaves
        if not (leaf["chain_key"] == first["chain_key"] and leaf["chain_position"] == first["chain_position"])
    ]
    report = verify_dump(dump)
    assert codes(report) == ["BATCH_UNATTESTED"]
