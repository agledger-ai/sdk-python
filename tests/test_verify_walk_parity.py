"""verify_bulk_export and verify_schema_chain_export against verify-core's
verifyBulkExport and verifySchemaChainExport, the whole walk result: the walk
report, every chain with its extent, slice reason, held-to report and
verification, the query, the read time, the anchor report, the findings, the
first break, the merged uncomputable report and the Server's statement.

The walks are the live Server 4.0.0 pages in ``fixtures/live-4.0.0`` as
served and edited (``fixtures/walks-4.0.0/inputs.json``, written by
``tests/walk_parity_inputs.py``), and small walks signed under a test key
for anchor documents and listed checkpoints. The verify-core results were
recorded by ``scripts/record-verify-core-exports.mjs``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import verify_bulk_export, verify_schema_chain_export

from .test_verify_export_parity import _project  # pyright: ignore[reportPrivateUsage]
from .walk_parity_inputs import LIVE, apply_edits, live_pages

_RECORDED: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "verify-core-exports.json").read_text())
_INPUTS: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "walks-4.0.0" / "inputs.json").read_text())

_OPTION_NAMES = {
    "trustAnchors": "trust_anchors",
    "publicKeys": "public_keys",
    "requireSuppliedKeys": "require_supplied_keys",
    "exportDate": "export_date",
    "anchorDocuments": "anchor_documents",
    "checkpoints": "checkpoints",
    "expectedEntryCount": "expected_entry_count",
    "acknowledgements": "acknowledgements",
}


def _options(options: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in options.items():
        if value == "@keys":
            value = json.loads((LIVE / "verification-keys.json").read_text())["data"]
        elif value == "@checkpoints":
            value = [json.loads((LIVE / "checkpoints.json").read_text())]
        out[_OPTION_NAMES[name]] = value
    return out


def test_the_fixture_covers_every_walk_case() -> None:
    assert set(_RECORDED["walks"]) == set(_INPUTS["cases"])
    assert len(_INPUTS["cases"]) >= 70


@pytest.mark.parametrize("case_id", sorted(_INPUTS["cases"]))
def test_a_walk_reads_as_verify_core_reads_it(case_id: str) -> None:
    c = _INPUTS["cases"][case_id]
    built = _INPUTS["built"].get(c["walk"])
    pages = apply_edits(built if built is not None else live_pages(c["walk"]), c["edits"])
    walk_input: Any = "\n".join(pages) if c["form"] == "joined" else pages
    verify = verify_bulk_export if c["kind"] == "bulk" else verify_schema_chain_export
    recorded = _RECORDED["walks"][case_id]
    if "refused" in recorded:
        with pytest.raises(TypeError) as refused:
            verify(walk_input, **_options(c["options"]))
        assert _ts_names(str(refused.value)) == recorded["refused"]
        return
    result = verify(walk_input, **_options(c["options"]))
    assert result.to_json(_project) == recorded["result"]


def _ts_names(message: str) -> str:
    """A refusal with the Python function and option names verify-core's spell differently."""
    for py, ts in (("verify_bulk_export", "verifyBulkExport"), ("verify_schema_chain_export", "verifySchemaChainExport"),
                   ("verify_export", "verifyAuditExport"), ("export_date", "exportDate")):
        message = message.replace(py, ts)
    return message
