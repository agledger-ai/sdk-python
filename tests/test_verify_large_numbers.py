"""A number past 2**53 in a signed payload. The Server signs a JSON number as
the double it holds, and prints that double's shortest digits in the row, so
the row's int and the signed float are one value written two ways."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger._canonical_json import same_number
from agledger.verify import Dump, verify_dump, verify_export
from agledger.verify.cli import run_cli
from agledger.verify.verify_export import deep_equal, strict_eq

from .anchor_fixtures import export_under
from .dump_fixtures import build_happy_dump, build_vault_entry
from .key_statement_helpers import make_key, resigned_under

#: As the caller sent them, and as a JSON row holds them.
ROW = {"summary": "x", "b": 9007199254740992, "c": 12345678901234567000, "d": [{"e": 18446744073709552000}]}
#: As the signed CBOR decodes them.
SIGNED = {"summary": "x", "b": 2.0**53, "c": 12345678901234567000.0, "d": [{"e": 2.0**64}]}


def _export(row: dict[str, Any]) -> dict[str, Any]:
    key = make_key()

    def sign_criteria(i: int, statement: dict[str, Any]) -> None:
        if i == 0:
            statement["predicate"]["payload"]["criteria"] = SIGNED

    export = resigned_under(key, sign_criteria, base=export_under(key))
    export["entries"][0]["payload"]["criteria"] = row
    return json.loads(json.dumps(export))


def _dump(row: dict[str, Any]) -> Dump:
    dump, key = build_happy_dump()
    first = dump.vault_entries[0]
    signed = build_vault_entry("record-cccc", 1, None, "RECORD_CREATED", {**first["payload"], "criteria": SIGNED}, key)
    signed["payload"] = {**first["payload"], "criteria": row}
    dump.vault_entries.append(json.loads(json.dumps(signed)))
    return dump


def test_an_untouched_row_verifies_on_an_export_and_a_dump() -> None:
    result = verify_export(_export(ROW))
    assert result.valid, result.broken_at
    report = verify_dump(_dump(ROW))
    assert report.ok, report.vault.failures


def test_the_command_passes_an_untouched_row(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = tmp_path / "export.json"
    file.write_text(json.dumps(_export(ROW)))
    assert run_cli([str(file)]) == 0, capsys.readouterr().out


@pytest.mark.parametrize(
    "edit",
    [{"b": 2**53 + 2}, {"b": str(2**53)}, {"b": True}, {"c": 12345678901234570000}, {"d": [{"e": 10**400}]}, {"b": None}],
)
def test_an_edited_row_still_fails(edit: dict[str, Any]) -> None:
    broken = verify_export(_export({**ROW, **edit})).broken_at
    assert broken is not None
    assert broken.code == "CHAIN_PAYLOAD_BINDING_MISMATCH"
    failures = verify_dump(_dump({**ROW, **edit})).vault.failures
    assert [f.code for f in failures] == ["CHAIN_PAYLOAD_BINDING_MISMATCH"]


def test_numbers_compare_by_the_value_a_double_holds() -> None:
    for equal in (deep_equal, strict_eq):
        assert equal(1, 1.0)
        assert equal(2**53, 2.0**53)
        assert equal(12345678901234567000, 12345678901234567000.0)
        assert equal(-(2**64), -(2.0**64))
        assert not equal(2**53, 2**53 + 2)
        assert not equal(2**53 + 2, 2.0**53)
        assert not equal(2**53, 2**53 + 1)  # two JSON integers
        assert not equal(1, True)
        assert not equal(0.0, False)
        assert not equal(1, "1")
        assert not equal(10**400, float("inf"))
    assert not same_number(float("nan"), float("nan"))
