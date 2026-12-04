"""COMPLIANCE_ATTESTATION entries and the compliance record bodies they bind.
Mirrors verify-core's attestation tests case for case."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from typing import Any

import pytest

from agledger.verify import verify_export
from agledger.verify.attestation import read_compliance_records
from agledger.verify.federation_wire import canonicalize_json

from .key_statement_helpers import TestKey, make_key, resigned_under

key = make_key()
ATTESTATION: dict[str, Any] = {
    "framework": "EU-AI-Act",
    "article": "9",
    "controls": [{"id": "RM-1", "status": "met", "note": "reviewed 2026-11-30"}],
    "score": 0.5,
}


def content_hash(body: object) -> str:
    return f"sha256:{hashlib.sha256(canonicalize_json(body).encode()).hexdigest()}"


def export_with_attestation(
    edit: Callable[[dict[str, Any]], None] = lambda _p: None,
    signer: TestKey = key,
    cr_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cr_id = cr_id or str(uuid.uuid4())
    seen: dict[str, Any] = {}

    def edit_statement(i: int, stmt: dict[str, Any]) -> None:
        if i != 2:
            return
        predicate = stmt["predicate"]
        seen["recordId"] = predicate["record_id"]
        payload: dict[str, Any] = {
            "complianceRecordId": cr_id,
            "recordId": predicate["record_id"],
            "recordType": "risk_assessment",
            "attestedBy": "compliance-officer@example.com",
            "attestedAt": "2026-12-03T08:11:44.300Z",
            "contentHash": content_hash(ATTESTATION),
        }
        edit(payload)
        seen["payload"] = payload
        stmt["predicate"] = {**predicate, "entry_type": "COMPLIANCE_ATTESTATION", "payload": payload}

    exp = resigned_under(signer, edit_statement)
    exp["exportMetadata"]["signingPublicKeys"] = {signer.kid: signer.public_key}
    exp["exportMetadata"].pop("signingKeyWindows", None)
    exp["exportMetadata"].pop("signingKeyStatements", None)
    entry = exp["entries"][2]
    entry["entryType"] = "COMPLIANCE_ATTESTATION"
    entry["payload"] = seen["payload"]
    entry["integrity"]["contentBinding"] = "verified"
    record = {
        "id": cr_id,
        "recordId": seen["recordId"],
        "orgId": exp["exportMetadata"].get("orgId"),
        "recordType": "risk_assessment",
        "attestation": ATTESTATION,
        "attestedBy": "compliance-officer@example.com",
        "attestedAt": "2026-12-03T08:11:44.300Z",
        "createdAt": "2026-12-03T08:11:44.300Z",
        "nextSteps": [],
    }
    return exp, record


def test_verifies_with_attested_at_and_content_hash_signed_and_reports_the_servers_binding_apart() -> None:
    exp, _ = export_with_attestation()
    r = verify_export(exp)
    assert r.broken_at is None
    assert r.valid is True
    assert r.optional_checks["payload_binding"] == "applied"
    assert r.optional_checks["attestation_bodies"] == "skipped_no_input"
    (e,) = r.attestations.entries
    assert (e.position, e.entry_type, e.body, e.server_content_binding, e.content_hash) == (
        3,
        "COMPLIANCE_ATTESTATION",
        "not_supplied",
        "verified",
        content_hash(ATTESTATION),
    )
    # The Server's answer does not move the verdict either way.
    exp["entries"][2]["integrity"]["contentBinding"] = "content_hash_mismatch"
    assert verify_export(exp).valid is True


def test_binds_a_supplied_compliance_record_by_its_id_and_holds_its_body_to_the_signed_content_hash() -> None:
    exp, record = export_with_attestation()
    for supplied in [record, [record], {"data": [record]}]:
        r = verify_export(exp, compliance_records=supplied)
        assert r.optional_checks["attestation_bodies"] == "applied"
        assert r.attestations.entries[0].body == "matched"
        assert r.valid is True
    # Key order is not content: RFC 8785 sorts it.
    reordered = {
        **record,
        "attestation": {"score": 0.5, "controls": ATTESTATION["controls"], "article": "9", "framework": "EU-AI-Act"},
    }
    assert verify_export(exp, compliance_records=reordered).valid is True


def test_fails_content_hash_mismatch_on_an_edited_body() -> None:
    exp, record = export_with_attestation()
    r = verify_export(exp, compliance_records={**record, "attestation": {**ATTESTATION, "score": 0.9}})
    assert r.broken_at is not None
    assert (r.broken_at.code, r.broken_at.position) == ("CONTENT_HASH_MISMATCH", 3)
    assert r.verdict == "failed"
    assert r.attestations.entries[0].body == "mismatch"


def test_fails_content_field_drift_on_a_field_that_is_not_the_signed_one_comparing_attested_at_as_an_instant() -> None:
    exp, record = export_with_attestation()
    for name, value in [
        ("recordType", "impact_assessment"),
        ("attestedBy", "someone-else@example.com"),
        ("attestedAt", "2026-12-03T08:11:45.300Z"),
        ("recordId", str(uuid.uuid4())),
    ]:
        b = verify_export(exp, compliance_records={**record, name: value}).broken_at
        assert b is not None and b.code == "CONTENT_FIELD_DRIFT", name
    assert verify_export(exp, compliance_records={**record, "attestedAt": "2026-12-03T08:11:44.300+00:00"}).valid is True


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p.update(contentHash="sha256:ABC"),
        lambda p: p.update(contentHash=f"sha512:{'a' * 64}"),
        lambda p: p.update(attestedAt="yesterday"),
        lambda p: p.update(attestedAt=1796285504),
    ],
)
def test_fails_content_binding_malformed_on_a_signed_value_not_in_the_servers_form(
    edit: Callable[[dict[str, Any]], None],
) -> None:
    exp, _ = export_with_attestation(edit)
    r = verify_export(exp)
    assert r.broken_at is not None and r.broken_at.code == "CONTENT_BINDING_MALFORMED"
    assert r.attestations.entries[0].body == "malformed"


def test_reads_an_entry_written_before_bodies_were_bound_as_unbound_and_fails_nothing() -> None:
    def drop(p: dict[str, Any]) -> None:
        del p["contentHash"]
        del p["attestedAt"]

    exp, _ = export_with_attestation(drop)
    r = verify_export(exp)
    assert r.valid is True
    assert r.attestations.entries[0].body == "unbound"


def test_fails_content_row_unsigned_on_a_record_no_entry_names_and_lists_one_of_another_record() -> None:
    exp, record = export_with_attestation()
    stray = {**record, "id": str(uuid.uuid4())}
    b = verify_export(exp, compliance_records=[record, stray]).broken_at
    assert b is not None and b.code == "CONTENT_ROW_UNSIGNED"
    other = {**record, "id": str(uuid.uuid4()), "recordId": str(uuid.uuid4())}
    r = verify_export(exp, compliance_records=[other])
    assert r.valid is True
    assert r.optional_checks["attestation_bodies"] == "not_checked"
    assert r.attestations.other_records == [{"id": other["id"], "recordId": other["recordId"]}]


def test_raises_type_error_on_an_item_that_is_not_a_compliance_record() -> None:
    with pytest.raises(TypeError):
        read_compliance_records({"id": "x"})
    with pytest.raises(TypeError):
        read_compliance_records([{"data": 1}])
    exp, _ = export_with_attestation()
    with pytest.raises(TypeError):
        verify_export(exp, compliance_records="nope")
