"""Anchors and acknowledgements on a host that refuses Ed25519, under both
simulations: a FIPS provider that loads Ed25519 keys and will not verify, and
one that refuses them at key load. Mirrors @agledger/verify's FIPS dump anchor
tests, and holds the counterfactual rule: a refused anchor is left out of the
rerun, a refused acknowledgement is assumed verified in it."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

import pytest

from agledger.verify import Dump, verify_dump, verify_export

from .anchor_fixtures import (
    JUDGED_THROUGH,
    CheckpointSpec,
    EpochSpec,
    acknowledged_rewind,
    anchor_document,
    export_under,
    fresh,
)
from .dump_fixtures import (
    build_cose_sign1,
    build_vault_entry,
    generate_key,
    signing_key_dump,
    stable_uuid_from_string,
)
from .key_statement_helpers import TestKey, make_key
from .test_verify_dump_anchors import clone, restore_epoch_row
from .test_verify_host_refusal_counterfactual import ed25519_refused_at_load
from .test_verify_unverifiable_verdict import fips_host

__all__ = ["ed25519_refused_at_load", "fips_host"]

REFUSALS = ["fips_host", "ed25519_refused_at_load"]

es = make_key("ES384")
ed_material = generate_key()
ed = ed_material.as_test_key()
B = stable_uuid_from_string("record-bbbb")
IAT = 1769907600  # 2026-02-01T01:00:00Z
AS_OF = "2026-03-01T00:00:00Z"


def happy_under(key: TestKey) -> Dump:
    """The happy dump's two chains and checkpoint, signed under ``key``, with
    the Ed25519 key's row held as well."""
    entries: list[dict[str, Any]] = []
    for record in ("record-aaaa", "record-bbbb"):
        previous: str | None = None
        for position in (1, 2, 3):
            payload: dict[str, Any] = (
                {"kind": "create", "m": record} if position == 1 else {"kind": "transition", "m": record, "n": position}
            )
            e = build_vault_entry(
                record, position, previous, "RECORD_CREATED" if position == 1 else "RECORD_STATE_CHANGE", payload, key
            )
            entries.append(e)
            previous = e["payload_hash"]
    envelope = build_cose_sign1(
        kind="vault-checkpoint",
        key=key,
        sub=B,
        iat=1747574500,
        chain_position=3,
        previous_hash=None,
        subject=[{"name": "record_id", "digest": {"sha256": hashlib.sha256(bytes.fromhex(B.replace("-", ""))).digest()}}],
        predicate={"chain_tip_hash": f"sha256:{entries[-1]['payload_hash']}", "range": {"start": 1, "end": 3}, "count": 3},
    )
    checkpoint = {
        "id": "cp-record-bbbb-3",
        "record_id": B,
        "chain_position": 3,
        "payload_hash": entries[-1]["payload_hash"],
        "cose_sign1": base64.b64encode(envelope).decode(),
        "signing_key_id": key.kid,
        "created_at": "2026-02-01T06:00:00.000Z",
    }
    key_row = {**signing_key_dump(ed_material), "key_id": key.kid, "public_key": key.public_key, "algorithm": key.alg}
    return Dump(
        vault_entries=entries,
        vault_checkpoints=[checkpoint],
        signing_keys=[key_row, signing_key_dump(ed_material)],
        key_statements=[],
        org_admin_reads=[],
        org_admin_reads_checkpoints=[],
    )


base = happy_under(es)
TIP2 = next(e["payload_hash"] for e in base.vault_entries if e["record_id"] == B and e["chain_position"] == 2)


def cut_doc(signer: TestKey) -> dict[str, Any]:
    return {"source": "cut.json", "document": anchor_document(signer, CheckpointSpec(B, 5, "a" * 64, IAT))}


def test_without_a_refusal_the_es384_dump_and_both_anchors_verify() -> None:
    assert verify_dump(base).ok is True
    assert verify_dump(base, anchor_documents=[cut_doc(ed)], as_of=AS_OF).broken_at is not None


@pytest.mark.parametrize("refusal", REFUSALS)
class TestDumpAnchorsOnAHostThatRefusesEd25519:
    def test_the_dump_verifies_with_no_anchors(self, refusal: str, request: pytest.FixtureRequest) -> None:
        request.getfixturevalue(refusal)
        assert verify_dump(base).ok is True

    def test_an_agreeing_anchor_and_a_cut_it_cannot_verify_both_read_unverifiable_never_failed(
        self, refusal: str, request: pytest.FixtureRequest
    ) -> None:
        request.getfixturevalue(refusal)
        agree = verify_dump(
            base,
            anchor_documents=[{"source": "a.json", "document": anchor_document(ed, CheckpointSpec(B, 2, TIP2, IAT))}],
            as_of=AS_OF,
        )
        assert agree.verdict == "unverifiable"
        assert agree.vault.anchors is not None
        v = agree.vault.anchors.verdicts[0]
        assert (v.reason, v.if_verified) == ("unsupported_algorithm", "agree")
        cut = verify_dump(base, anchor_documents=[cut_doc(ed)], as_of=AS_OF)
        assert cut.verdict == "unverifiable"
        assert cut.vault.anchors is not None
        v = cut.vault.anchors.verdicts[0]
        assert (v.reason, v.if_verified) == ("unsupported_algorithm", "ANCHOR_CHAIN_CUT")

    def test_a_cut_an_anchor_this_host_verified_shows_fails(self, refusal: str, request: pytest.FixtureRequest) -> None:
        request.getfixturevalue(refusal)
        r = verify_dump(base, anchor_documents=[cut_doc(es)], as_of=AS_OF)
        assert r.verdict == "failed"
        assert r.broken_at is not None and r.broken_at.code == "ANCHOR_CHAIN_CUT"

    def test_an_acknowledgement_it_could_not_verify_accounts_for_nothing_and_the_cut_reads_unverifiable(
        self, refusal: str, request: pytest.FixtureRequest
    ) -> None:
        request.getfixturevalue(refusal)
        dump = clone(base)
        dump.vault_entries[:0] = [
            restore_epoch_row(ed, 1, None, IAT + 60, [{"recordId": B, "lo": 3, "hi": 5, "finding": "rewound"}])
        ]
        r = verify_dump(dump, anchor_documents=[cut_doc(es)], as_of=AS_OF)
        assert r.verdict == "unverifiable"
        assert r.vault.anchors is not None
        assert r.vault.anchors.acknowledgements[0].state == "uncomputable"
        v = r.vault.anchors.verdicts[0]
        assert (v.kind, v.code) == ("disagree", "ANCHOR_CHAIN_CUT")
        assert v.acknowledgement_uncomputable is not None
        assert v.acknowledgement_uncomputable["chainPosition"] == 1


# --- the same rule on an export ---

es_exp = export_under(es)
RECORD: str = es_exp["exportMetadata"]["recordId"]
ED_PUBLISHED = {**es_exp["exportMetadata"]["signingPublicKeys"], ed.kid: ed.public_key}


def export_with_ed() -> dict[str, Any]:
    exp = fresh(es_exp)
    exp["exportMetadata"]["signingPublicKeys"] = dict(ED_PUBLISHED)
    return exp


def export_doc(signer: TestKey, position: int, tip: str) -> dict[str, Any]:
    return {"source": "x.json", "document": anchor_document(signer, CheckpointSpec(RECORD, position, tip, JUDGED_THROUGH - 100))}


@pytest.mark.parametrize("refusal", REFUSALS)
class TestExportAnchorsOnAHostThatRefusesEd25519:
    def test_a_refused_anchor_is_left_out_of_the_rerun_so_a_cut_it_shows_reads_unverifiable(
        self, refusal: str, request: pytest.FixtureRequest
    ) -> None:
        request.getfixturevalue(refusal)
        tip2 = es_exp["entries"][1]["integrity"]["payloadHash"]
        assert verify_export(export_with_ed()).verdict == "unanchored"
        agree = verify_export(export_with_ed(), anchor_documents=[export_doc(ed, 2, tip2)])
        assert agree.verdict == "unverifiable"
        assert (agree.anchors.verdicts[0].reason, agree.anchors.verdicts[0].if_verified) == ("unsupported_algorithm", "agree")
        cut = verify_export(export_with_ed(), anchor_documents=[export_doc(ed, 9, "e" * 64)])
        assert cut.verdict == "unverifiable"
        assert cut.anchors.verdicts[0].if_verified == "ANCHOR_CHAIN_CUT"
        shown = verify_export(export_with_ed(), anchor_documents=[export_doc(es, 9, "e" * 64)])
        assert shown.verdict == "failed"
        assert shown.broken_at is not None and shown.broken_at.code == "ANCHOR_CHAIN_CUT"

    def test_a_refused_acknowledgement_is_assumed_verified_in_the_rerun(
        self, refusal: str, request: pytest.FixtureRequest
    ) -> None:
        request.getfixturevalue(refusal)
        exp = export_with_ed()
        covered = [{"recordId": RECORD, "lo": 3, "hi": 9, "finding": "rewound"}]
        exp["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"] = [
            acknowledged_rewind(ed, EpochSpec(7, JUDGED_THROUGH - 10, covered), RECORD)
        ]
        r = verify_export(exp, anchor_documents=[export_doc(es, 9, "e" * 64)])
        assert r.acknowledged_rewinds.items[0].state == "uncomputable"
        v = r.anchors.verdicts[0]
        assert (v.kind, v.code) == ("disagree", "ANCHOR_CHAIN_CUT")
        assert v.acknowledgement_uncomputable is not None
        # It would account for the cut had it verified, so the verdict is not failed.
        assert r.verdict == "unverifiable"
