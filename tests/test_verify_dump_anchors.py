"""Anchors on a dump, and the --anchor-doc, --as-of and --compliance-record
flags. Mirrors @agledger/verify's anchor tests case for case."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import Dump, VerifyReport, verify_dump
from agledger.verify.cli import run_cli
from agledger.verify.dump_anchors import DumpAnchorsReport

from .anchor_fixtures import (
    PLATFORM_OPS,
    CheckpointSpec,
    anchor_document,
    export_under,
    iso,
)
from .dump_fixtures import (
    _ACTOR,  # pyright: ignore[reportPrivateUsage]
    KeyMaterial,
    build_cose_sign1,
    build_happy_dump,
    stable_uuid_from_string,
)
from .fips_route_dump import write_dump_dir
from .key_statement_helpers import TestKey

happy, material = build_happy_dump()
key: TestKey = material.as_test_key()
B = stable_uuid_from_string("record-bbbb")
IAT = 1769907600  # 2026-02-01T01:00:00Z
AS_OF = "2026-03-01T00:00:00Z"


def tip_b(p: int, dump: Dump = happy) -> str:
    return next(e["payload_hash"] for e in dump.vault_entries if e["record_id"] == B and e["chain_position"] == p)


def spec(**over: Any) -> CheckpointSpec:
    return CheckpointSpec(**{"chain_key": B, "position": 2, "tip": tip_b(2), "iat": IAT, **over})


def doc_of(signer: TestKey, s: CheckpointSpec) -> dict[str, Any]:
    return anchor_document(signer, s)


def given(document: dict[str, Any], source: str = "doc.json") -> dict[str, Any]:
    return {"source": source, "document": document}


def hexof(c: str) -> str:
    return c * 64


def clone(d: Dump) -> Dump:
    return replace(
        d,
        vault_entries=[dict(e) for e in d.vault_entries],
        vault_checkpoints=[dict(c) for c in d.vault_checkpoints],
        signing_keys=[dict(k) for k in d.signing_keys],
    )


def restore_epoch_row(
    signer: KeyMaterial | TestKey, position: int, previous: str | None, iat: int, covered: list[dict[str, Any]]
) -> dict[str, Any]:
    """A RESTORE_EPOCH row on the platform-ops chain acknowledging ``covered``, as a dump holds it."""
    payload = {
        "reason": "rewind_acknowledged",
        "detectedAt": iso(iat - 600),
        "evidence": {"source": "anchor_verify"},
        "acknowledgedBy": _ACTOR["key_id"],
        "scittTreeSizes": [],
        "coveredFindings": covered,
    }
    envelope = build_cose_sign1(
        kind="record-state",
        key=signer,
        sub=PLATFORM_OPS,
        iat=iat,
        chain_position=position,
        previous_hash=previous,
        subject=[{"name": "record_id", "digest": {"sha256": hashlib.sha256(PLATFORM_OPS.encode()).digest()}}],
        predicate={"payload": payload, "record_id": PLATFORM_OPS, "entry_type": "RESTORE_EPOCH"},
    )
    return {
        "id": str(uuid.uuid4()),
        "record_id": PLATFORM_OPS,
        "chain_key": PLATFORM_OPS,
        "entry_type": "RESTORE_EPOCH",
        "payload": payload,
        "payload_hash": hashlib.sha256(envelope).hexdigest(),
        "previous_hash": previous,
        "chain_position": position,
        "cose_sign1": base64.b64encode(envelope).decode(),
        "signing_key_id": signer.key_id if isinstance(signer, KeyMaterial) else signer.kid,
        "actor_key_id": _ACTOR["key_id"],
        "actor_role": _ACTOR["role"],
        "actor_owner_id": _ACTOR["owner_id"],
        "created_at": iso(iat + 0.12),
    }


def with_platform_ops(acks: list[tuple[int, list[dict[str, Any]]]], base: Dump = happy, signer: Any = None) -> Dump:
    d = clone(base)
    rows: list[dict[str, Any]] = []
    for i, (iat, covered) in enumerate(acks):
        rows.append(restore_epoch_row(signer or material, i + 1, rows[-1]["payload_hash"] if rows else None, iat, covered))
    d = replace(d, vault_entries=[*rows, *d.vault_entries])
    return d


def anchors_of(r: VerifyReport) -> DumpAnchorsReport:
    assert r.vault.anchors is not None
    return r.vault.anchors


def cut_covering(lo: int = 3, hi: int = 5) -> list[dict[str, Any]]:
    return [{"recordId": B, "lo": lo, "hi": hi, "finding": "rewound"}]


# --- anchors on a dump ---


def test_reports_nothing_about_anchors_when_none_are_given() -> None:
    r = verify_dump(happy)
    assert r.vault.anchors is None
    assert r.ok is True


def test_agrees_with_an_anchor_over_the_chain_and_says_the_dump_holds_no_platform_ops_chain() -> None:
    r = verify_dump(happy, anchor_documents=[given(doc_of(key, spec()))])
    assert r.ok is True
    a = anchors_of(r)
    assert (a.applicability, a.platform_ops_held) == ("applied", False)
    v = a.verdicts[0]
    assert (v.kind, v.how, v.chain_key) == ("agree", "same_tip", B)
    # The anchor that holds the very checkpoint row the dump carries.
    same = doc_of(key, spec(position=3, tip=tip_b(3)))
    dump = clone(happy)
    dump.vault_checkpoints[0]["cose_sign1"] = same["coseSign1"]
    r2 = verify_dump(dump, anchor_documents=[given(same)])
    assert r2.ok is True
    assert (anchors_of(r2).verdicts[0].kind, anchors_of(r2).verdicts[0].how) == ("agree", "same_bytes")


def test_fails_anchor_chain_cut_above_the_last_entry_given_the_read_time_and_lists_no_read_time_without() -> None:
    d = given(doc_of(key, spec(position=5, tip=hexof("a"))))
    cut = verify_dump(happy, anchor_documents=[d], as_of=AS_OF)
    assert cut.verdict == "failed"
    assert cut.broken_at is not None
    assert (cut.broken_at.code, cut.broken_at.scope_id, cut.broken_at.position) == ("ANCHOR_CHAIN_CUT", B, 5)
    assert anchors_of(cut).judged_through_iat == 1772323200 - 1
    untimed = verify_dump(happy, anchor_documents=[d])
    assert untimed.ok is True
    v = anchors_of(untimed).verdicts[0]
    assert (v.kind, v.reason) == ("not_comparable", "no_read_time")
    assert anchors_of(untimed).applicability == "not_checked"
    # Signed after the read time: listed, not judged.
    late = verify_dump(happy, anchor_documents=[d], as_of="2026-02-01T00:30:00Z")
    assert late.ok is True
    assert anchors_of(late).verdicts[0].reason == "signed_after_read"


def test_fails_rewritten_and_fork_with_no_read_time_since_the_entries_were_in_the_dump() -> None:
    b = verify_dump(happy, anchor_documents=[given(doc_of(key, spec(tip=hexof("b"))))]).broken_at
    assert b is not None and b.code == "ANCHOR_CHAIN_REWRITTEN"
    fork = verify_dump(
        happy,
        anchor_documents=[given(doc_of(key, spec()), "a.json"), given(doc_of(key, spec(tip=hexof("c"), iat=IAT + 5)), "b.json")],
    ).broken_at
    assert fork is not None and fork.code == "ANCHOR_FORK"


def test_accounts_for_a_cut_a_restore_epoch_on_the_platform_ops_chain_covers_with_its_link_checked() -> None:
    dump = with_platform_ops([(IAT + 60, cut_covering())])
    d = given(doc_of(key, spec(position=5, tip=hexof("a"))))
    r = verify_dump(dump, anchor_documents=[d], as_of=AS_OF)
    assert r.broken_at is None
    assert r.ok is True
    a = anchors_of(r)
    assert a.platform_ops_held is True
    assert [(x.chain_position, x.state) for x in a.acknowledgements] == [(1, "verified")]
    v = a.verdicts[0]
    assert (v.kind, v.code) == ("accounted", "ANCHOR_CHAIN_CUT")
    assert v.acknowledgement is not None
    assert (v.acknowledgement["chainPosition"], v.acknowledgement["linkChecked"]) == (1, True)
    # Signed before the anchor, it covers nothing.
    early = with_platform_ops([(IAT - 60, cut_covering())])
    b = verify_dump(early, anchor_documents=[d], as_of=AS_OF).broken_at
    assert b is not None and b.code == "ANCHOR_CHAIN_CUT"


def test_on_a_dump_holding_the_platform_ops_chain_reads_an_anchor_of_a_chain_it_lacks_as_a_cut() -> None:
    dump = with_platform_ops([(IAT, [])])
    missing = stable_uuid_from_string("record-gone")
    r = verify_dump(
        dump, anchor_documents=[given(doc_of(key, spec(chain_key=missing, position=1, tip=hexof("d"))))], as_of=AS_OF
    )
    assert r.broken_at is not None
    assert (r.broken_at.code, r.broken_at.scope_id) == ("ANCHOR_CHAIN_CUT", missing)


def test_on_an_org_scoped_dump_lists_an_anchor_of_a_chain_it_lacks_as_chain_not_held() -> None:
    missing = stable_uuid_from_string("record-gone")
    r = verify_dump(
        happy, anchor_documents=[given(doc_of(key, spec(chain_key=missing, position=1, tip=hexof("d"))))], as_of=AS_OF
    )
    assert r.ok is True
    v = anchors_of(r).verdicts[0]
    assert (v.kind, v.reason) == ("not_comparable", "chain_not_held")


def test_raises_type_error_on_an_as_of_that_is_no_instant_and_on_anchor_documents_of_the_wrong_shape() -> None:
    with pytest.raises(TypeError):
        verify_dump(happy, anchor_documents=[], as_of="yesterday")
    with pytest.raises(TypeError):
        verify_dump(happy, anchor_documents=[{"document": {}}])


# --- the CLI ---

ORG_SCOPED_NOTE = "this dump holds no platform-ops chain"


def write_anchor_tree(root: Path, docs: list[dict[str, Any]]) -> None:
    for d in docs:
        path = root / "vault-anchors" / str(d["instanceId"]) / str(d["recordId"]) / f"{d['chainPosition']}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(d))


def write(tmp: Path, name: str, body: Any) -> str:
    path = tmp / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return str(path)


@pytest.fixture
def dump_dir(tmp_path: Path) -> str:
    d = tmp_path / "dump"
    d.mkdir()
    return str(write_dump_dir(happy, d))


def cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = run_cli(list(argv))
    return code, capsys.readouterr().out


def test_cli_agrees_exits_0_and_says_what_it_compared(tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "agree"
    write_anchor_tree(root, [doc_of(key, spec())])
    code, out = cli(capsys, dump_dir, "--anchor-doc", str(root))
    assert code == 0
    assert "anchor bucket" in out
    assert "agree 1, disagree 0" in out
    assert ORG_SCOPED_NOTE in out
    _, out = cli(capsys, dump_dir, f"--anchor-doc={root}", "-f", "json")
    v = json.loads(out)["vault"]["anchors"]["verdicts"][0]
    assert (v["kind"], v["objectKey"]) == ("agree", f"vault-anchors/default/{B}/2.json")


def test_cli_exits_1_on_an_unaccounted_cut_with_as_of(tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "cut"
    write_anchor_tree(root, [doc_of(key, spec(position=5, tip=hexof("a")))])
    code, out = cli(capsys, dump_dir, "--anchor-doc", str(root), "--as-of", AS_OF)
    assert code == 1
    assert "broken at: [ANCHOR_CHAIN_CUT]" in out
    code, out = cli(capsys, dump_dir, "--anchor-doc", str(root))
    assert code == 0
    assert "Give the time the artifact was read with --as-of to judge it." in out
    assert "not anchored because: 1 reason holds this result at VERIFIED, NOT ANCHORED" in out
    assert "- [read_time_not_given] Anchor" in out


def test_cli_reads_the_bucket_key_from_the_path_and_lists_a_misfiled_document_as_key_mismatch(
    tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, f"mis/vault-anchors/default/{B}/3.json", doc_of(key, spec()))
    _, out = cli(capsys, dump_dir, "--anchor-doc", str(tmp_path / "mis"), "-f", "json")
    v = json.loads(out)["vault"]["anchors"]["verdicts"][0]
    assert (v["reason"], v["source"]) == ("key_mismatch", path)


def test_cli_lists_a_json_that_is_no_anchor_document_as_not_comparable(
    tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = cli(capsys, dump_dir, "--anchor-doc", write(tmp_path, "junk.json", {"hello": "world"}))
    assert code == 0
    assert "not comparable, not_an_anchor_document" in out
    assert "no document was compared with a chain" in out


def test_cli_exits_2_on_unreadable_input_a_bad_as_of_and_a_flag_given_to_the_wrong_target(
    tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli(capsys, dump_dir, "--anchor-doc", str(tmp_path / "nope"))[0] == 2
    assert cli(capsys, dump_dir, "--anchor-doc", write(tmp_path, "bad.json", "{not json"))[0] == 2
    code, out = cli(capsys, dump_dir, "--anchor-doc", write(tmp_path, "bad2.json", "nope"), "-f", "json")
    assert code == 2
    body = json.loads(out)
    assert body["ok"] is False and body["error"]["kind"] == "input"
    assert cli(capsys, dump_dir, "--as-of", "yesterday")[0] == 2
    assert cli(capsys, dump_dir, "--compliance-record", write(tmp_path, "cr.json", {}))[0] == 2
    exp = write(tmp_path, "export.json", export_under(key))
    assert cli(capsys, exp, "--as-of", AS_OF)[0] == 2
    assert cli(capsys, exp, "--compliance-record", write(tmp_path, "cr-bad.json", {"id": "x"}))[0] == 2
    assert cli(capsys, exp, "--compliance-record", str(tmp_path / "missing.json"))[0] == 2
    assert cli(capsys, dump_dir, "--anchor-doc")[0] == 2
    assert cli(capsys, dump_dir, "--as-of=")[0] == 2


def test_cli_usage_messages_are_the_typescript_ones(
    tmp_path: Path, dump_dir: str, capsys: pytest.CaptureFixture[str]
) -> None:
    run_cli([dump_dir, "--as-of", "yesterday"])
    assert "--as-of must be an RFC 3339 instant, such as 2026-12-04T09:30:00Z (got yesterday)." in capsys.readouterr().err
    run_cli([dump_dir, "--compliance-record", "x.json"])
    assert (
        "--compliance-record applies to /audit-export files only; a dump carries no compliance record bodies to hold one to."
        in capsys.readouterr().err
    )
    missing = str(tmp_path / "nope")
    run_cli([dump_dir, "--anchor-doc", missing])
    assert f"Cannot read --anchor-doc {missing}: ENOENT: no such file or directory, stat '{missing}'" in capsys.readouterr().err
    exp = write(tmp_path, "export.json", export_under(key))
    run_cli([exp, "--compliance-record", write(tmp_path, "cr-bad.json", {"id": "x"})])
    assert "--compliance-record " in capsys.readouterr().err


class TestOnAnExport:
    @pytest.fixture
    def setup(self, tmp_path: Path) -> tuple[Path, str, dict[str, Any]]:
        exp = export_under(key)
        return tmp_path, write(tmp_path, "signed-export.json", exp), exp

    @staticmethod
    def export_spec(exp: dict[str, Any], **over: Any) -> CheckpointSpec:
        judged = exp["exportMetadata"]["checkpointEvidence"]["anchorsJudgedThroughIat"]
        fields: dict[str, Any] = {
            "chain_key": exp["exportMetadata"]["recordId"],
            "position": 2,
            "tip": exp["entries"][1]["integrity"]["payloadHash"],
            "iat": judged - 100,
            **over,
        }
        return CheckpointSpec(**fields)

    def test_agrees_and_exits_0_reporting_coverage_and_anchors_in_text_and_json(
        self, setup: tuple[Path, str, dict[str, Any]], capsys: pytest.CaptureFixture[str]
    ) -> None:
        tmp, file, exp = setup
        path = write(tmp, "exp-agree.json", doc_of(key, self.export_spec(exp)))
        code, out = cli(capsys, file, "--anchor-doc", path)
        assert code == 0
        assert (
            "coverage          : lastEntryPosition, coveredThroughPosition, coverage, uncoveredFromPosition, "
            "uncoveredEntries held to the entries"
        ) in out
        assert "anchors           : 1 document(s): agree 1" in out
        _, out = cli(capsys, file, "--anchor-doc", path, "-f", "json")
        body = json.loads(out)
        assert body["optionalChecks"]["anchors"] == "applied"
        assert body["anchors"]["verdicts"][0]["kind"] == "agree"

    def test_exits_1_on_a_cut_and_0_on_an_anchor_signed_after_the_export_was_read(
        self, setup: tuple[Path, str, dict[str, Any]], capsys: pytest.CaptureFixture[str]
    ) -> None:
        tmp, file, exp = setup
        cut = write(tmp, "exp-cut.json", doc_of(key, self.export_spec(exp, position=9, tip=hexof("e"))))
        assert cli(capsys, file, "--anchor-doc", cut)[0] == 1
        judged = exp["exportMetadata"]["checkpointEvidence"]["anchorsJudgedThroughIat"]
        late = write(tmp, "exp-late.json", doc_of(key, self.export_spec(exp, position=9, tip=hexof("e"), iat=judged + 1)))
        code, out = cli(capsys, file, "--anchor-doc", late)
        assert code == 0
        assert "signed_after_read" in out

    def test_exits_1_on_a_compliance_record_of_this_record_that_no_entry_names(
        self, setup: tuple[Path, str, dict[str, Any]], capsys: pytest.CaptureFixture[str]
    ) -> None:
        tmp, file, exp = setup
        cr = write(
            tmp,
            "cr-unsigned.json",
            {
                "id": "7f0c7a0e-8d77-4d0e-9d7a-1f6b2a3c4d5e",
                "recordId": exp["exportMetadata"]["recordId"],
                "orgId": exp["exportMetadata"].get("orgId"),
                "recordType": "risk_assessment",
                "attestation": {"framework": "EU-AI-Act"},
                "attestedBy": "officer@example.com",
                "attestedAt": "2026-12-03T08:11:44.300Z",
                "createdAt": "2026-12-03T08:11:44.300Z",
                "nextSteps": [],
            },
        )
        code, out = cli(capsys, file, "--compliance-record", cr)
        assert code == 1
        assert "CONTENT_ROW_UNSIGNED" in out


def test_cli_keeps_the_platform_ops_note_off_a_dump_that_holds_that_chain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = tmp_path / "dump"
    d.mkdir()
    write_dump_dir(with_platform_ops([(IAT + 60, cut_covering())]), d)
    root = tmp_path / "accounted"
    write_anchor_tree(root, [doc_of(key, spec(position=5, tip=hexof("a")))])
    code, out = cli(capsys, str(d), "--anchor-doc", str(root), "--as-of", AS_OF)
    assert code == 0
    assert "accounted, ANCHOR_CHAIN_CUT" in out
    assert ORG_SCOPED_NOTE not in out
    assert PLATFORM_OPS == "00000000-0000-0000-0000-000000000000"


def test_an_as_of_earlier_than_a_row_the_dump_holds_raises_naming_it() -> None:
    import re

    from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]
    from agledger.verify.verify_export import _iso_of_ms  # pyright: ignore[reportPrivateUsage]

    with pytest.raises(TypeError) as raised:
        verify_dump(happy, as_of="2025-01-01T00:00:00Z")
    assert re.fullmatch(
        r"verify_dump: as_of 2025-01-01T00:00:00Z is earlier than the checkpoint at position \d+ of record "
        r"[0-9a-f-]{36}, signed at iat \d+ \(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z\): the dump was read after "
        r"that\. Give the time the dump was read\.",
        str(raised.value),
    )
    no_checkpoints = clone(happy)
    no_checkpoints.vault_checkpoints.clear()
    with pytest.raises(TypeError, match=r"is earlier than entry entry-record-aaaa-1 \(position 1 of record [0-9a-f-]{36}\), signed at iat"):
        verify_dump(no_checkpoints, as_of="2025-01-01T00:00:00Z")
    # Read in the same second as the latest row it holds: the iat is that second, rounded down.
    latest = max(
        c.iat
        for r in [*happy.vault_entries, *happy.vault_checkpoints]
        if (c := _decode_signed_claim(base64.b64decode(r["cose_sign1"]))) is not None and isinstance(c.iat, int)
    )
    assert verify_dump(happy, as_of=_iso_of_ms(latest * 1000 + 999)).ok
    with pytest.raises(TypeError):
        verify_dump(happy, as_of=_iso_of_ms(latest * 1000 - 1))


def test_cli_an_as_of_earlier_than_a_row_the_dump_holds_is_exit_2(dump_dir: str, capsys: pytest.CaptureFixture[str]) -> None:
    import re

    code = run_cli([dump_dir, "--as-of", "2025-01-01T00:00:00Z"])
    err = capsys.readouterr().err
    assert code == 2
    assert re.search(
        rf"^{re.escape(dump_dir)}: --as-of 2025-01-01T00:00:00Z is earlier than the checkpoint at position \d+ of "
        r"record [0-9a-f-]{36}, signed at iat \d+",
        err,
    )
