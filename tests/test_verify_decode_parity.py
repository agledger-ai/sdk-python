"""Both verifiers read the same input the same way: base64 is decoded as Node's
``Buffer.from(value, 'base64')`` decodes it, and a key window that is an array
states no retirement instant, as verify-core reads one."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import verify_dump, verify_export
from agledger.verify.export_pages import decode_cursor
from agledger.verify.federation_wire import normalize_federation_key

from .dump_fixtures import build_happy_dump

FIXTURES = Path(__file__).parent / "fixtures"
EVIDENCE = FIXTURES / "evidence-4.0.0"


def _respell(value: str) -> str:
    """Another spelling of the same bytes: ``=0`` in place of the padding, or a
    dangling character where there is none."""
    return value.rstrip("=") + "=0" if value.endswith("=") else value + "A"


def _load(name: str) -> tuple[dict[str, Any], list[str]]:
    """An evidence export, with the key it says it is anchored from as the pin."""
    doc = json.loads((EVIDENCE / name).read_text())
    return doc, [doc["exportMetadata"]["anchoredFrom"]]


def _outcome(doc: dict[str, Any], anchors: list[str]) -> tuple[object, ...]:
    result = verify_export(doc, trust_anchors=anchors)
    return result.valid, result.broken_at, result.verified_entries


@pytest.mark.parametrize(
    ("name", "target"),
    [("receipts.json", "receipt"), ("receipts.json", "coseSign1"), ("checkpoint.json", "checkpoint")],
)
def test_an_export_reads_a_respelled_value_as_the_same_bytes(name: str, target: str) -> None:
    doc, anchors = _load(name)
    edited = copy.deepcopy(doc)
    if target == "checkpoint":
        cp = edited["exportMetadata"]["checkpointEvidence"]["checkpoint"]
        cp["coseSign1"] = _respell(cp["coseSign1"])
    else:
        for entry in edited["entries"]:
            entry["integrity"][target] = _respell(entry["integrity"][target])
    before = _outcome(doc, anchors)
    assert before[0] is True
    assert _outcome(edited, anchors) == before


@pytest.mark.parametrize(
    ("table", "column"),
    [("vault_entries", "cose_sign1"), ("vault_checkpoints", "cose_sign1"), ("signing_keys", "public_key")],
)
def test_a_dump_reads_a_respelled_column_as_the_same_bytes(table: str, column: str) -> None:
    dump, _ = build_happy_dump()
    rows = [{**row, column: _respell(row[column])} for row in getattr(dump, table)]
    before = verify_dump(dump)
    after = verify_dump(replace(dump, **{table: rows}))
    assert before.vault.failures == []
    assert after.vault.failures == []


def test_a_cursor_and_a_federation_key_are_read_leniently() -> None:
    assert decode_cursor("eyJhIjoxfQ=0") == {"a": 1}
    raw_key = "A" * 43 + "="
    assert normalize_federation_key(_respell(raw_key)) == normalize_federation_key(raw_key)


def test_a_key_window_wrapped_in_an_array_is_a_retirement_no_closure_signs() -> None:
    doc, anchors = _load("receipts.json")
    windows = doc["exportMetadata"]["signingKeyWindows"]
    for key_id in list(windows):
        windows[key_id] = [windows[key_id]]
    result = verify_export(doc, trust_anchors=anchors)
    assert result.valid is False
    assert result.broken_at is not None
    assert result.broken_at.code == "KEY_CLOSURE_INVALID"
