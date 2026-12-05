"""verify_export against @agledger/verify-core's verifyAuditExport, field for
field, on every corpus export vector unpinned and pinned on the export's own
anchoredFrom: validity, every entry's position, code, detail and signature
state, the broken-at entry, signature coverage, key provenance, the optional
checks, the agent-signature and evidence-binding counts and the whole
key-trust report; on the live export taken after a dated distrust entry,
pinned alone and with a distrust entry at the Server's instant, a later one
and an earlier one; and on live Server 2.2 exports taken with
``?evidence=true``, unedited and with one inlined body edited or misplaced.

The verify-core results in ``fixtures/verify-core-exports.json`` were recorded
by ``scripts/record-verify-core-exports.mjs`` from the verify-core build the
fixture names; re-record them when verify-core's export walk changes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import VerifyExportResult, verify_export

CONFORMANCE = Path(__file__).resolve().parent.parent / "testdata" / "conformance"
_RECORDED: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "verify-core-exports.json").read_text())


def _json(rel: str) -> Any:
    return json.loads((CONFORMANCE / rel).read_text())


def _project(r: VerifyExportResult) -> dict[str, Any]:
    """The result in verify-core's shape, the fields the fixture records."""
    trust = r.key_trust.to_json()
    return {
        "valid": r.valid,
        "totalEntries": r.total_entries,
        "verifiedEntries": r.verified_entries,
        "brokenAt": (
            {"position": r.broken_at.position, "code": r.broken_at.code, "detail": r.broken_at.detail}
            if r.broken_at is not None
            else None
        ),
        "entries": [
            {"position": e.position, "valid": e.valid, "code": e.code, "detail": e.detail, "signature": e.signature}
            for e in r.entries
        ],
        "signatureCoverage": {
            "signed": r.signature_coverage.signed,
            "unsigned": r.signature_coverage.unsigned,
            "skipped": r.signature_coverage.skipped,
            "total": r.signature_coverage.total,
            "pending": r.signature_coverage.pending,
            "batched": r.signature_coverage.batched,
        },
        "keyProvenance": {"supplied": r.key_provenance.supplied, "embedded": r.key_provenance.embedded},
        "optionalChecks": dict(r.optional_checks),
        "agentSignatures": {"present": r.agent_signatures.present, "verified": r.agent_signatures.verified},
        "evidenceBinding": {
            "present": r.evidence_binding.present,
            "verified": r.evidence_binding.verified,
            "clientHashed": r.evidence_binding.client_hashed,
            "failed": r.evidence_binding.failed,
        },
        "historySeal": r.history_seal.to_json(),
        "unsignedProjectionFields": r.unsigned_projection_fields,
        "checkpointEvidence": {"position": r.checkpoint_evidence.position, "state": r.checkpoint_evidence.state},
        "receipts": {"present": r.receipts.present, "verified": r.receipts.verified},
        "uncomputable": r.uncomputable.to_json(),
        "verdict": r.verdict,
        "checkpointCoverage": r.checkpoint_coverage.to_json(),
        "acknowledgedRewinds": r.acknowledged_rewinds.to_json(),
        "anchors": r.anchors.to_json(),
        "suppliedAcknowledgements": r.supplied_acknowledgements.to_json(),
        "capped": [c.to_json() for c in r.capped],
        "attestations": r.attestations.to_json(),
        "keyTrust": trust,
    }


def test_the_fixture_covers_every_corpus_export_vector_both_ways() -> None:
    files = {v["file"] for v in _json("manifest-export.json")["vectors"]}
    assert {run["file"] for run in _RECORDED["runs"].values()} == files
    assert sum(1 for run in _RECORDED["runs"].values() if run["trustAnchors"]) >= 20


@pytest.mark.parametrize("run_id", sorted(_RECORDED["runs"]))
def test_verify_export_gives_verify_core_s_result_field_for_field(run_id: str) -> None:
    run = _RECORDED["runs"][run_id]
    options = run["options"]
    kwargs: dict[str, Any] = {}
    if "keysFile" in options:
        keys = _json(options["keysFile"])
        kwargs["public_keys"] = keys["data"] if isinstance(keys, dict) and isinstance(keys.get("data"), list) else keys
    if "agentKeysFile" in options:
        kwargs["agent_keys"] = _json(options["agentKeysFile"])
    if "requireKeyId" in options:
        kwargs["require_key_id"] = options["requireKeyId"]
    if options.get("requireSuppliedKeys"):
        kwargs["require_supplied_keys"] = True
    result = verify_export(_json(run["file"]), trust_anchors=run["trustAnchors"], **kwargs)
    assert _project(result) == run["result"]


DISTRUST_EXPORT = (
    Path(__file__).parent / "fixtures" / "live-2.0.0" / "export-dated-distrust.json"
)


def test_the_fixture_covers_the_dated_distrust_export_under_four_distrust_entries() -> (
    None
):
    assert sorted(_RECORDED["distrust"]) == [
        "earlier instant",
        "later instant",
        "pin only",
        "server instant",
    ]


@pytest.mark.parametrize("run_id", sorted(_RECORDED["distrust"]))
def test_verify_export_gives_verify_core_s_result_on_a_dated_distrust_export(
    run_id: str,
) -> None:
    """The export lists its distrusted key with ``distrustedFrom``: the finding's
    wording, the note and the verdict are verify-core's, byte for byte."""
    run = _RECORDED["distrust"][run_id]
    result = verify_export(
        json.loads(DISTRUST_EXPORT.read_text()),
        trust_anchors=run["trustAnchors"],
        distrusted_keys=run["distrustedKeys"],
    )
    assert _project(result) == run["result"]


EVIDENCE_DIR = Path(__file__).parent / "fixtures" / "live-2.2.0"


def test_the_fixture_covers_the_evidence_exports() -> None:
    assert len(_RECORDED["evidence"]) == 7


@pytest.mark.parametrize("run_id", sorted(_RECORDED["evidence"]))
def test_verify_export_gives_verify_core_s_result_on_inlined_evidence(run_id: str) -> None:
    """Each inlined body is re-bound to the hash its entry signs: the counts,
    the failure code and its detail are verify-core's, byte for byte."""
    run = _RECORDED["evidence"][run_id]
    doc = json.loads((EVIDENCE_DIR / run["file"]).read_text())
    edit = run["edit"]
    if edit is not None:
        at = edit["at"]
        entry = doc["entries"][at] if isinstance(at, int) else next(e for e in doc["entries"] if e["entryType"] == at)
        entry["evidence"] = {**entry["evidence"], **edit["merge"]} if "merge" in edit else edit["set"]
    result = verify_export(doc, trust_anchors=run["trustAnchors"])
    assert _project(result) == run["result"]


SIGNED_EVIDENCE_DIR = Path(__file__).parent / "fixtures" / "evidence-3.0.0"


def test_the_fixture_covers_every_signed_evidence_export() -> None:
    files = {p.name for p in SIGNED_EVIDENCE_DIR.glob("*.json")}
    assert {run["file"] for run in _RECORDED["signedEvidence"].values()} == files


@pytest.mark.parametrize("run_id", sorted(_RECORDED["signedEvidence"]))
def test_verify_export_gives_verify_core_s_result_on_an_embedded_checkpoint_or_receipts(run_id: str) -> None:
    """An export carrying the record's checkpoint (a Server's own rows and
    checkpoint) or Receipts, unedited and with one thing broken: the checkpoint
    and Receipt reports, the failure code and its detail are verify-core's,
    byte for byte."""
    run = _RECORDED["signedEvidence"][run_id]
    doc = json.loads((SIGNED_EVIDENCE_DIR / run["file"]).read_text())
    result = verify_export(doc, trust_anchors=run["trustAnchors"])
    assert _project(result) == run["result"]


_ANCHOR_INPUTS: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "anchors-4.0.0" / "inputs.json").read_text())


def test_the_fixture_covers_every_anchor_case() -> None:
    assert set(_RECORDED["anchored"]) == set(_ANCHOR_INPUTS["cases"])


@pytest.mark.parametrize("case_id", sorted(_ANCHOR_INPUTS["cases"]))
def test_verify_export_gives_verify_core_s_result_on_anchors_acknowledgements_coverage_and_attestations(
    case_id: str,
) -> None:
    """An export given anchor documents, acknowledgements of lost history,
    edited coverage fields or compliance records: the anchor, acknowledgement,
    coverage and attestation reports, every verdict's detail, the failure code
    and its detail are verify-core's, byte for byte."""
    from .anchor_parity_inputs import rebuild

    c = _ANCHOR_INPUTS["cases"][case_id]
    options = c["options"]
    recorded = _RECORDED["anchored"][case_id]

    def run() -> Any:
        return verify_export(
            rebuild(_ANCHOR_INPUTS["exports"], c["export"]),
            anchor_documents=c["anchorDocuments"],
            compliance_records=c["complianceRecords"],
            export_date=options.get("exportDate"),
            acknowledgements=options.get("acknowledgements"),
        )

    if "refused" in recorded:
        with pytest.raises(TypeError) as refused:
            run()
        assert str(refused.value).replace("verify_export", "verifyAuditExport").replace("export_date", "exportDate") == recorded["refused"]
        return
    assert _project(run()) == recorded["result"]
