"""A page of the cross-record exports (``GET /v1/audit-vault/export`` and
``GET /v1/audit-vault/schema-chain/export``) is refused by ``verify_export`` by
name rather than read as an empty chain, and the CLI reads it as a walk.
Mirrors verify-core's malformed-input test."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import NOT_A_RECORD_EXPORT, audit_vault_export_kind, verify_export
from agledger.verify.cli import run_cli

VALID: dict[str, Any] = json.loads(
    (Path(__file__).parent.parent / "testdata" / "conformance" / "export" / "valid.json").read_text()
)
PAGE: dict[str, Any] = {"data": [], "exportMetadata": VALID["exportMetadata"], "verificationGuide": {}}
BULK: dict[str, Any] = {
    **PAGE, "chainMetadata": {"firstPosition": 1, "lastPosition": 9, "hashChainValid": True}, "hasMore": False,
}
SCHEMA_CHAIN: dict[str, Any] = {
    **PAGE, "chainMetadata": {"chain": "org", "checkpointKey": "k", "firstPosition": 1, "lastPosition": 2},
}


def test_the_kind_of_a_cross_record_page_is_named() -> None:
    assert audit_vault_export_kind(BULK) == "bulk"
    assert audit_vault_export_kind(SCHEMA_CHAIN) == "schema-chain"
    assert audit_vault_export_kind(VALID) is None
    assert audit_vault_export_kind([]) is None


def test_verify_export_refuses_a_cross_record_page_by_name() -> None:
    with pytest.raises(TypeError) as bulk:
        verify_export(BULK)
    assert str(bulk.value) == NOT_A_RECORD_EXPORT["bulk"]
    with pytest.raises(TypeError, match=r"schema-chain/export"):
        verify_export(SCHEMA_CHAIN)


def test_an_export_whose_entries_were_removed_is_still_a_failed_verdict() -> None:
    result = verify_export({**VALID, "entries": []})
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_EMPTY"


def test_the_cli_reads_a_bulk_page_with_no_entries_as_a_walk_that_reaches_no_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "page.json"
    target.write_text(json.dumps(BULK))
    assert run_cli([str(target)]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err == (
        f"NO VERDICT [EMPTY_WALK]: the walk of the bulk export (GET /v1/audit-vault/export) in {target} holds no entries, "
        "so nothing was verified.\n"
    )


def test_the_cli_points_a_document_it_cannot_read_at_help_in_json_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "other.json"
    target.write_text(json.dumps({"hello": "world"}))
    assert run_cli([str(target), "--report-format", "json"]) == 2
    body = json.loads(capsys.readouterr().out)
    assert body["error"]["message"].endswith("Run agledger-verify --help for usage.")
