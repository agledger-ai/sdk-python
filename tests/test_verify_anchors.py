"""The anchor bucket, the acknowledgements of lost history, the coverage
fields and the embedded checkpoint placed by its signed iat, on an export.
Mirrors verify-core's anchors tests case for case."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from typing import Any

import pytest

from agledger.verify import verify_export
from agledger.verify.anchors import (
    AnchorChainView,
    AnchorDocumentInput,
    AnchorVerdict,
    anchor_object_key_of_path,
    compare_checkpoint_anchors,
    place_signed_iat,
    rewind_acknowledgement_of,
)
from agledger.verify.export_evidence import verify_export_checkpoint
from agledger.verify.key_statements import DistrustSpan
from agledger.verify.verify_export import KeyCache, RegisteredKey

from .anchor_fixtures import (
    JUDGED_THROUGH,
    PLATFORM_OPS,
    CheckpointSpec,
    EpochSpec,
    acknowledged_rewind,
    anchor_document,
    checkpoint_envelope,
    epoch,
    export_under,
    flip_last_byte,
    fresh,
    iso,
    object_key_of,
    restore_epoch_envelope,
)
from .key_statement_helpers import EXPORT_DIR, TestKey, make_key

key = make_key()
base = export_under(key)
RECORD: str = base["exportMetadata"]["recordId"]


def tip_at(exp: dict[str, Any], p: int) -> str:
    return exp["entries"][p - 1]["integrity"]["payloadHash"]


def spec(**over: Any) -> CheckpointSpec:
    return CheckpointSpec(**{"chain_key": RECORD, "position": 2, "tip": tip_at(base, 2), "iat": JUDGED_THROUGH - 100, **over})


def doc(s: CheckpointSpec, signer: TestKey = key, source: str | None = None) -> dict[str, Any]:
    return {"source": source or f"anchor-{s.position}.json", "document": anchor_document(signer, s), "objectKey": object_key_of(s)}


def hexstr() -> str:
    return os.urandom(32).hex()


def run(exp: dict[str, Any], docs: list[dict[str, Any]]) -> Any:
    return verify_export(exp, anchor_documents=docs)


def only(verdicts: list[AnchorVerdict]) -> AnchorVerdict:
    assert len(verdicts) == 1
    return verdicts[0]


def load_valid() -> dict[str, Any]:
    return json.loads((EXPORT_DIR / "valid.json").read_text())


def sha(b64: str) -> str:
    return hashlib.sha256(base64.b64decode(b64)).hexdigest()


# --- anchors on an export ---


def test_is_skipped_with_no_documents_and_the_export_reads_as_before() -> None:
    r = verify_export(fresh(base))
    assert r.optional_checks["anchors"] == "skipped_no_input"
    assert r.anchors.verdicts == []
    assert r.valid is True
    assert r.verdict == "unanchored"


def test_agrees_with_an_anchor_whose_signed_tip_is_the_entry_at_its_position() -> None:
    r = run(fresh(base), [doc(spec())])
    assert r.valid is True
    assert r.optional_checks["anchors"] == "applied"
    v = only(r.anchors.verdicts)
    assert (v.kind, v.how, v.position, v.unsigned_disagreements) == ("agree", "same_tip", 2, [])
    assert r.anchors.counts.to_json() == {"agree": 1, "disagree": 0, "accounted": 0, "notComparable": 0}
    assert r.anchors.judged_through_iat == JUDGED_THROUGH


def test_reads_same_bytes_when_the_anchor_holds_the_embedded_checkpoint_and_places_it_in_the_bucket() -> None:
    exp = fresh(base)
    s = spec(position=3, tip=tip_at(exp, 3))
    d = doc(s)
    cose = d["document"]["coseSign1"]
    exp["exportMetadata"]["checkpointEvidence"] = {
        **exp["exportMetadata"]["checkpointEvidence"],
        "coverage": "tip_covered",
        "coveredThroughPosition": 3,
        "uncoveredFromPosition": None,
        "uncoveredEntries": 0,
        "checkpoint": {
            "id": str(uuid.uuid4()),
            "chainPosition": 3,
            "chainTipHash": f"sha256:{s.tip}",
            "signingKeyId": key.kid,
            "createdAt": "2026-12-03T08:10:05.000Z",
            "coseSign1": cose,
            "coseSign1Sha256": sha(cose),
        },
        "anchor": {
            "instanceId": "default",
            "chainPrefix": f"vault-anchors/default/{RECORD}/",
            "objectKey": object_key_of(s),
            "documentVersion": 2,
            "pending": False,
            "pendingSince": None,
            "pendingAttempts": 0,
        },
    }
    r = run(exp, [d])
    assert r.broken_at is None
    assert r.checkpoint_evidence.state == "verified"
    v = only(r.anchors.verdicts)
    assert (v.kind, v.how, v.position) == ("agree", "same_bytes", 3)
    assert r.anchors.embedded_checkpoint is not None
    assert r.anchors.embedded_checkpoint.to_json() == {
        "position": 3,
        "objectKey": object_key_of(s),
        "found": "same_bytes",
        "source": d["source"],
    }
    # A checkpoint re-signed over the same tip, as after a restore.
    resigned = run(exp, [doc(spec(position=3, tip=s.tip, iat=s.iat - 5))])
    assert resigned.anchors.embedded_checkpoint is not None
    assert resigned.anchors.embedded_checkpoint.found == "same_tip"
    # Documents for the chain, none at the checkpoint's position.
    absent = run(exp, [doc(spec())])
    assert absent.anchors.embedded_checkpoint is not None
    assert absent.anchors.embedded_checkpoint.found == "absent"


def test_fails_anchor_chain_cut_on_an_anchor_above_the_last_entry() -> None:
    r = run(fresh(base), [doc(spec(position=5, tip=hexstr()))])
    assert r.valid is False
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert (r.broken_at.code, r.broken_at.position) == ("ANCHOR_CHAIN_CUT", 5)
    v = only(r.anchors.verdicts)
    assert (v.kind, v.code) == ("disagree", "ANCHOR_CHAIN_CUT")


def test_fails_anchor_chain_rewritten_on_an_anchor_whose_tip_is_not_the_entry_at_its_position() -> None:
    r = run(fresh(base), [doc(spec(tip=hexstr()))])
    assert r.broken_at is not None
    assert (r.broken_at.code, r.broken_at.position) == ("ANCHOR_CHAIN_REWRITTEN", 2)
    assert r.verdict == "failed"


def test_fails_anchor_fork_on_two_verified_anchors_at_one_position_over_different_tips() -> None:
    r = run(fresh(base), [doc(spec(), key, "a.json"), doc(spec(tip=hexstr(), iat=JUDGED_THROUGH - 50), key, "b.json")])
    assert r.broken_at is not None and r.broken_at.code == "ANCHOR_FORK"
    assert [v.code if v.kind == "disagree" else False for v in r.anchors.verdicts] == ["ANCHOR_FORK", "ANCHOR_FORK"]
    assert len([f for f in r.anchors.findings if f.code == "ANCHOR_FORK"]) == 1


def test_judges_a_fork_whatever_the_read_time_since_a_position_is_anchored_once() -> None:
    r = run(fresh(base), [doc(spec(), key, "a.json"), doc(spec(tip=hexstr(), iat=JUDGED_THROUGH + 500), key, "b.json")])
    assert r.broken_at is not None and r.broken_at.code == "ANCHOR_FORK"


# --- an acknowledgement of lost history ---

CUT = spec(position=5, tip=hexstr())


def with_ack(lo: int, hi: int, iat: int, chain_key: str = RECORD) -> dict[str, Any]:
    exp = fresh(base)
    exp["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"] = [
        acknowledged_rewind(key, EpochSpec(7, iat, [{"recordId": chain_key, "lo": lo, "hi": hi, "finding": "rewound"}]), RECORD)
    ]
    return exp


def test_an_acknowledgement_accounts_for_a_cut_it_covers_signed_after_the_anchor() -> None:
    r = run(with_ack(3, 5, CUT.iat + 1), [doc(CUT)])
    assert r.broken_at is None
    assert r.valid is True
    a = r.acknowledged_rewinds
    assert (a.applicability, a.present, a.verified, a.link_checked) == ("applied", 1, 1, False)
    v = only(r.anchors.verdicts)
    assert (v.kind, v.code) == ("accounted", "ANCHOR_CHAIN_CUT")
    assert v.acknowledgement is not None
    assert (v.acknowledgement["chainPosition"], v.acknowledgement["linkChecked"]) == (7, False)
    assert re.search("established only by a dump of that chain", v.detail)


def test_an_acknowledgement_accounts_for_a_rewrite_and_a_fork() -> None:
    v = only(run(with_ack(1, 2, CUT.iat + 1), [doc(spec(tip=hexstr()))]).anchors.verdicts)
    assert (v.kind, v.code) == ("accounted", "ANCHOR_CHAIN_REWRITTEN")
    forked = run(
        with_ack(1, 2, JUDGED_THROUGH - 10),
        [doc(spec(), key, "a.json"), doc(spec(tip=hexstr(), iat=JUDGED_THROUGH - 20), key, "b.json")],
    )
    assert forked.valid is True
    assert forked.anchors.counts.accounted == 2
    # Signed before the later of the two documents, it covers neither.
    early = run(
        with_ack(1, 2, JUDGED_THROUGH - 30),
        [doc(spec(), key, "a.json"), doc(spec(tip=hexstr(), iat=JUDGED_THROUGH - 20), key, "b.json")],
    )
    assert early.broken_at is not None and early.broken_at.code == "ANCHOR_FORK"


def test_an_acknowledgement_covers_nothing_signed_in_the_anchors_second_or_before_outside_its_range_or_for_another_chain() -> None:
    for exp in [
        with_ack(3, 5, CUT.iat),
        with_ack(3, 5, CUT.iat - 60),
        with_ack(5, 9, CUT.iat + 1),
        with_ack(3, 4, CUT.iat + 1),
        with_ack(4, 9, CUT.iat + 1),
    ]:
        r = run(exp, [doc(CUT)])
        assert r.broken_at is not None and r.broken_at.code == "ANCHOR_CHAIN_CUT"
    other = fresh(base)
    other["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"] = [
        acknowledged_rewind(
            key, EpochSpec(7, CUT.iat + 1, [{"recordId": str(uuid.uuid4()), "lo": 3, "hi": 5, "finding": "rewound"}]), RECORD
        )
    ]
    r = run(other, [doc(CUT)])
    assert r.broken_at is not None and r.broken_at.code == "ANCHOR_CHAIN_CUT"


def test_fails_rewind_acknowledgement_invalid_on_an_unsigned_copy_that_is_not_the_signed_findings() -> None:
    exp = with_ack(3, 5, CUT.iat + 1)
    exp["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"][0]["coveredRanges"][0]["hi"] = 9
    r = run(exp, [doc(CUT)])
    assert r.acknowledged_rewinds.items[0].state == "failed"
    assert r.broken_at is not None and r.broken_at.code == "REWIND_ACKNOWLEDGEMENT_INVALID"
    assert "ANCHOR_CHAIN_CUT" in [f.code for f in r.anchors.findings]
    # Without anchor documents the acknowledgement still fails on its own.
    alone = verify_export(exp)
    assert alone.broken_at is not None and alone.broken_at.code == "REWIND_ACKNOWLEDGEMENT_INVALID"


def test_fails_a_row_that_names_another_position_or_key_a_forged_signature_a_foreign_key_and_no_restore_epoch() -> None:
    def edit(f: Any) -> str | None:
        exp = with_ack(3, 5, CUT.iat + 1)
        f(exp["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"][0])
        b = verify_export(exp).broken_at
        return None if b is None else b.code

    assert edit(lambda i: i.update(chainPosition=8)) == "REWIND_ACKNOWLEDGEMENT_INVALID"
    assert edit(lambda i: i.update(coseSign1=flip_last_byte(i["coseSign1"]))) == "REWIND_ACKNOWLEDGEMENT_INVALID"
    stranger = make_key()
    forged = acknowledged_rewind(
        stranger, EpochSpec(7, CUT.iat + 1, [{"recordId": RECORD, "lo": 3, "hi": 5, "finding": "rewound"}]), RECORD
    )
    assert edit(lambda i: i.update(forged)) == "CHAIN_SIGNATURE_MISSING_KEY"
    assert edit(lambda i: i.update(coseSign1=base["entries"][0]["integrity"]["coseSign1"])) == "REWIND_ACKNOWLEDGEMENT_INVALID"
    assert edit(lambda i: i.pop("coveredRanges")) == "REWIND_ACKNOWLEDGEMENT_INVALID"


def test_reads_the_signed_findings_with_rewind_acknowledgement_of_and_none_for_an_envelope_that_carries_none() -> None:
    cose, _ = restore_epoch_envelope(
        key, EpochSpec(4, 1796285600, [{"recordId": RECORD, "lo": 1, "hi": 2, "finding": "fork"}])
    )
    a = rewind_acknowledgement_of(base64.b64decode(cose), "e", "verified", True)
    assert a is not None
    assert (a.entry_id, a.chain_position, a.state, a.iat, a.link_checked) == ("e", 4, "verified", 1796285600, True)
    assert [f.to_json() for f in a.covered_findings] == [{"recordId": RECORD, "lo": 1, "hi": 2, "finding": "fork"}]
    assert rewind_acknowledgement_of(base64.b64decode(base["entries"][0]["integrity"]["coseSign1"]), None, "verified", True) is None
    assert PLATFORM_OPS == "00000000-0000-0000-0000-000000000000"


# --- documents that are not compared ---


def reason_of(d: dict[str, Any], exp: dict[str, Any] | None = None) -> str:
    r = run(exp if exp is not None else fresh(base), [d])
    assert r.valid is True
    v = only(r.anchors.verdicts)
    return v.reason if v.kind == "not_comparable" and v.reason is not None else v.kind


def test_names_the_reason_for_each_document_not_compared_and_none_fails_the_verdict() -> None:
    s = spec()
    good = anchor_document(key, s)
    assert reason_of({"source": "x", "document": {"hello": "world"}}) == "not_an_anchor_document"
    assert reason_of({"source": "x", "document": [1, 2]}) == "not_an_anchor_document"
    v1 = {
        "version": 1,
        "instanceId": "default",
        "recordId": RECORD,
        "chainPosition": 2,
        "payloadHash": s.tip,
        "signature": "AA==",
        "signatureAlg": "Ed25519",
        "signingKeyId": key.kid,
        "anchoredAt": "2026-12-03T08:00:00.000Z",
    }
    assert reason_of({"source": "x", "document": v1}) == "unsupported_document_version"
    scitt = {"kind": "scitt-tree-head", "version": 1, "orgId": str(uuid.uuid4()), "treeSize": 4}
    assert reason_of({"source": "x", "document": scitt}) == "scitt_head_document"
    assert reason_of({"source": "x", "document": good, "objectKey": object_key_of(spec(position=3))}) == "key_mismatch"
    assert reason_of({"source": "x", "document": good, "objectKey": object_key_of(s, "other-instance")}) == "key_mismatch"
    assert reason_of(doc(spec(count=7))) == "not_a_checkpoint"
    assert reason_of({"source": "x", "document": {**good, "coseSign1": base["entries"][1]["integrity"]["coseSign1"]}}) == "not_a_checkpoint"
    assert reason_of(doc(spec(chain_key=str(uuid.uuid4())))) == "other_chain"
    assert reason_of(doc(spec(kid="0000000000000000"))) == "unsigned_checkpoint"
    assert reason_of(doc(spec(), make_key())) == "key_unknown"
    assert reason_of({"source": "x", "document": {**good, "coseSign1": flip_last_byte(good["coseSign1"])}}) == "signature_invalid"
    assert reason_of(doc(spec(position=5, tip=hexstr(), iat=JUDGED_THROUGH + 1))) == "signed_after_read"
    # A signature that does not verify is evidence of nothing, even of a cut.
    cut_forged = anchor_document(key, spec(position=9, tip=hexstr()))
    forged = {**cut_forged, "coseSign1": flip_last_byte(cut_forged["coseSign1"])}
    assert reason_of({"source": "x", "document": forged}) == "signature_invalid"


def test_places_an_anchor_by_its_signed_iat_with_300_seconds_of_skew_at_each_edge_of_the_key_window() -> None:
    exp = fresh(base)
    activated = "2026-12-03T08:00:00.000Z"
    exp["exportMetadata"]["signingKeyWindows"] = {key.kid: {"activatedAt": activated, "retiredAt": None}}
    at = epoch(activated)
    assert reason_of(doc(spec(iat=at - 301)), exp) == "outside_key_window"
    assert only(run(exp, [doc(spec(iat=at - 300))]).anchors.verdicts).kind == "agree"


def test_lists_the_unsigned_fields_that_differ_from_the_signed_claim_and_compares_the_signed_claim() -> None:
    s = spec()
    d = anchor_document(key, s)
    edited = {**d, "payloadHash": hexstr(), "signingKeyId": "ffffffffffffffff", "recordId": str(uuid.uuid4()), "chainPosition": 3}
    v = only(run(fresh(base), [{"source": "x", "document": edited}]).anchors.verdicts)
    assert v.kind == "agree"
    assert len(v.unsigned_disagreements) == 4
    assert re.search("payloadHash .* where the checkpoint signs sha256:", " ".join(v.unsigned_disagreements))
    # A stored rewrite shows only in the signed claim.
    lie = anchor_document(key, spec(tip=hexstr()))
    rr = run(fresh(base), [{"source": "x", "document": {**lie, "payloadHash": s.tip}}])
    assert rr.broken_at is not None and rr.broken_at.code == "ANCHOR_CHAIN_REWRITTEN"
    assert only(rr.anchors.verdicts).unsigned_disagreements[0].startswith("payloadHash")


def test_raises_type_error_on_an_anchor_documents_option_of_the_wrong_shape() -> None:
    with pytest.raises(TypeError):
        verify_export(fresh(base), anchor_documents={})  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError):
        verify_export(fresh(base), anchor_documents=[{"document": {}}])


def test_takes_anchor_document_inputs_as_well_as_mappings() -> None:
    s = spec()
    r = verify_export(fresh(base), anchor_documents=[AnchorDocumentInput("x", anchor_document(key, s), object_key_of(s))])
    assert only(r.anchors.verdicts).kind == "agree"


# --- compare_checkpoint_anchors on its own ---


def chain(**over: Any) -> AnchorChainView:
    fields: dict[str, Any] = {
        "chain_key": RECORD,
        "entries": [(e["chainPosition"], e["integrity"]["payloadHash"]) for e in base["entries"]],
        "last_entry_position": 3,
        "judged_through_iat": None,
        **over,
    }
    return AnchorChainView(**fields)


def reg(**k: Any) -> KeyCache:
    return KeyCache({key.kid: RegisteredKey(spki_base64=key.public_key, source="embedded", **k)})


def as_input(d: dict[str, Any]) -> AnchorDocumentInput:
    return AnchorDocumentInput(d["source"], d["document"], d.get("objectKey"))


def test_compare_is_skipped_no_input_with_no_documents() -> None:
    c = compare_checkpoint_anchors([], chain(), reg())
    assert (c.applicability, c.verdicts) == ("skipped_no_input", [])


def test_compare_with_no_read_time_judges_an_anchor_at_or_below_the_last_entry_and_lists_one_above() -> None:
    below = compare_checkpoint_anchors([as_input(doc(spec(iat=JUDGED_THROUGH + 10_000, tip=hexstr())))], chain(), reg())
    assert [f.code for f in below.findings] == ["ANCHOR_CHAIN_REWRITTEN"]
    above = compare_checkpoint_anchors([as_input(doc(spec(position=4, tip=hexstr())))], chain(), reg())
    v = only(above.verdicts)
    assert (v.kind, v.reason) == ("not_comparable", "no_read_time")
    assert above.findings == []
    assert above.applicability == "not_checked"
    # A chain with nothing held is cut by any anchor judged against a read time.
    empty = compare_checkpoint_anchors(
        [as_input(doc(spec(position=1)))],
        chain(entries=[], last_entry_position=None, judged_through_iat=JUDGED_THROUGH),
        reg(),
    )
    assert [f.code for f in empty.findings] == ["ANCHOR_CHAIN_CUT"]


def test_compare_lists_an_unanchored_key_a_distrusted_one_and_one_outside_its_window() -> None:
    assert only(compare_checkpoint_anchors([as_input(doc(spec()))], chain(), reg(trust="unanchored")).verdicts).reason == "key_unanchored"
    span = DistrustSpan(cutoff="2026-12-01T00:00:00.000Z", retired_at="2027-01-01T00:00:00.000Z")
    distrusted = compare_checkpoint_anchors(
        [as_input(doc(spec(tip=hexstr())))], chain(), reg(trust="unanchored", distrust_span=span)
    )
    assert only(distrusted.verdicts).reason == "key_distrusted"
    windowed = compare_checkpoint_anchors(
        [as_input(doc(spec()))],
        chain(),
        reg(activated_at="2026-01-01T00:00:00.000Z", retired_at="2026-06-01T00:00:00.000Z"),
    )
    assert only(windowed.verdicts).reason == "outside_key_window"


def test_place_signed_iat_allows_the_skew_and_names_the_distrust_instant_past_it() -> None:
    k = RegisteredKey(
        spki_base64=key.public_key,
        source="embedded",
        activated_at="2026-12-03T08:00:00.000Z",
        retired_at="2026-12-03T09:00:00.000Z",
    )
    assert place_signed_iat("k", k, epoch("2026-12-03T07:55:00Z"), "X").placement == "inside"
    assert place_signed_iat("k", k, epoch("2026-12-03T07:54:59Z"), "X").placement == "not-yet-active"
    assert place_signed_iat("k", k, epoch("2026-12-03T09:05:00Z"), "X").placement == "inside"
    assert place_signed_iat("k", k, epoch("2026-12-03T09:05:01Z"), "X").placement == "expired"
    assert place_signed_iat("k", k, 1.7976931348623157e308, "X").placement == "unplaceable"


def test_recovers_the_bucket_key_from_a_copy_of_the_bucket() -> None:
    k = f"vault-anchors/default/{RECORD}/3.json"
    assert anchor_object_key_of_path(f"backup/{k}") == k
    assert anchor_object_key_of_path(f"default/{RECORD}/3.json") == k
    assert anchor_object_key_of_path("anchors/3.json") is None
    assert anchor_object_key_of_path("default/not-a-uuid/3.json") is None


# --- the coverage checkpointEvidence states ---


def test_holds_every_coverage_field_to_the_entries_the_export_carries() -> None:
    r = verify_export(load_valid())
    assert r.checkpoint_coverage.to_json() == {
        "applicability": "applied",
        "checked": ["lastEntryPosition", "coveredThroughPosition", "coverage", "uncoveredFromPosition", "uncoveredEntries"],
    }
    for name, value in [("uncoveredEntries", 2), ("uncoveredFromPosition", 2), ("coveredThroughPosition", 3), ("lastEntryPosition", 2)]:
        exp = load_valid()
        exp["exportMetadata"]["checkpointEvidence"][name] = value
        b = verify_export(exp).broken_at
        assert b is not None and b.code == "CHECKPOINT_COVERAGE_MISMATCH", name


def test_fails_chain_position_gap_when_the_last_position_it_states_is_above_the_last_entry_carried() -> None:
    exp = load_valid()
    del exp["entries"][2:]
    exp["exportMetadata"]["totalEntries"] = 2
    b = verify_export(exp).broken_at
    assert b is not None and (b.code, b.position) == ("CHAIN_POSITION_GAP", 3)


def test_coverage_is_skipped_on_a_block_that_states_none_of_them() -> None:
    exp = load_valid()
    exp["exportMetadata"]["checkpointEvidence"] = {"version": 1, "checkpoint": None}
    assert verify_export(exp).checkpoint_coverage.to_json() == {"applicability": "skipped_no_input", "checked": []}


# --- the embedded checkpoint is placed by its signed iat ---

ACTIVATED = "2026-12-03T08:00:00.000Z"
AT = epoch(ACTIVATED)


def _with_checkpoint(exp: dict[str, Any], s: CheckpointSpec, coverage: str = "tip_covered", sha256: bool = True) -> None:
    cose = checkpoint_envelope(key, s)
    cp: dict[str, Any] = {
        "chainPosition": 3,
        "chainTipHash": f"sha256:{s.tip}",
        "signingKeyId": key.kid,
        "createdAt": "2026-12-03T08:12:00.000Z",
        "coseSign1": cose,
    }
    if sha256:
        cp["coseSign1Sha256"] = sha(cose)
    exp["exportMetadata"]["checkpointEvidence"] = {
        **exp["exportMetadata"]["checkpointEvidence"],
        "coverage": coverage,
        "coveredThroughPosition": 3,
        "uncoveredFromPosition": None,
        "uncoveredEntries": 0,
        "checkpoint": cp,
    }


def embed(iat: int, activated_at: str) -> Any:
    exp = fresh(base)
    _with_checkpoint(exp, spec(position=3, tip=tip_at(exp, 3), iat=iat))
    exp["exportMetadata"]["signingKeyWindows"] = {key.kid: {"activatedAt": activated_at, "retiredAt": None}}
    return verify_export(exp)


def test_the_embedded_checkpoint_is_inside_the_window_with_the_skew_whatever_its_unsigned_created_at() -> None:
    r = embed(AT - 300, ACTIVATED)
    assert r.checkpoint_evidence.state == "verified"
    assert r.broken_at is None


def test_fails_checkpoint_coverage_mismatch_on_a_coverage_its_checkpoint_and_entries_do_not_give() -> None:
    exp = fresh(base)
    _with_checkpoint(exp, spec(position=3, tip=tip_at(exp, 3)), coverage="tip_uncovered", sha256=False)
    b = verify_export(exp).broken_at
    assert b is not None and b.code == "CHECKPOINT_COVERAGE_MISMATCH"


def test_fails_checkpoint_key_not_yet_active_on_a_signed_iat_more_than_300_seconds_before_activation() -> None:
    b = embed(AT - 301, ACTIVATED).broken_at
    assert b is not None and b.code == "CHECKPOINT_KEY_NOT_YET_ACTIVE"


def test_fails_checkpoint_claim_mismatch_on_a_count_or_range_that_is_not_its_position() -> None:
    exp = fresh(base)
    _with_checkpoint(exp, spec(position=3, tip=tip_at(exp, 3), count=2), sha256=False)
    b = verify_export(exp).broken_at
    assert b is not None and b.code == "CHECKPOINT_CLAIM_MISMATCH"
    assert re.search("signed count 2", b.detail or "")


def test_an_edited_created_at_moves_nothing_and_a_key_activated_after_the_signed_iat_fails() -> None:
    # verify-core export-evidence: the checkpoint is placed by the iat it signs.
    exp = fresh(base)
    s = spec(position=3, tip=tip_at(exp, 3))
    _with_checkpoint(exp, s)
    exp["exportMetadata"]["checkpointEvidence"]["checkpoint"]["createdAt"] = "2020-01-01T00:00:00.000Z"
    assert verify_export(exp).broken_at is None
    entries = [(e["chainPosition"], e["integrity"]["payloadHash"]) for e in exp["entries"]]

    def keyed(activated_at: str) -> KeyCache:
        return KeyCache({key.kid: RegisteredKey(spki_base64=key.public_key, source="embedded", activated_at=activated_at)})

    evidence = exp["exportMetadata"]["checkpointEvidence"]
    _, report, _ = verify_export_checkpoint(RECORD, evidence, entries, keyed(iso(s.iat + 300)), None)
    assert report.state == "verified"
    _, _, finding = verify_export_checkpoint(RECORD, evidence, entries, keyed(iso(s.iat + 301)), None)
    assert finding is not None and finding.code == "CHECKPOINT_KEY_NOT_YET_ACTIVE"
