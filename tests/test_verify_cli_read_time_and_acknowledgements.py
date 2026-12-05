"""The CLI on a record export given the time it was read (``--as-of``),
acknowledgements of lost history it does not carry (``--acknowledgements``),
anchor documents of other chains (``--list-anchors``) and an anchor
directory that holds none: the flags, the refusals and the report lines
``@agledger/verify`` gives. The exports and documents are the frozen anchor
parity inputs (``fixtures/anchors-4.0.0``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger.verify.cli import run_cli

from .anchor_parity_inputs import rebuild

_INPUTS: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "anchors-4.0.0" / "inputs.json").read_text())


def _export(tmp: Path, name: str) -> str:
    """The export a case is run on, or the export of that name."""
    case = _INPUTS["cases"].get(name)
    path = tmp / "export.json"
    path.write_text(json.dumps(rebuild(_INPUTS["exports"], name if case is None else case["export"])))
    return str(path)


def _bucket(tmp: Path, *cases: str) -> str:
    """A copy of the anchor bucket's vault-anchors/ prefix holding each case's documents."""
    root = tmp / "bucket"
    for case in cases:
        for d in _INPUTS["cases"][case]["anchorDocuments"]:
            path = root / d["objectKey"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(d["document"]))
    return str(root)


def _given_acknowledgements(tmp: Path) -> str:
    path = tmp / "acks.json"
    path.write_text(json.dumps(_INPUTS["cases"]["cut, acknowledgement given as items"]["options"]["acknowledgements"][0]))
    return str(path)


def _cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = run_cli(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def _flat(text: str) -> str:
    return " ".join(text.split())


def test_a_cut_judged_by_the_export_s_own_read_time_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _cli(capsys, _export(tmp_path, "cut"), "--anchor-doc", _bucket(tmp_path, "cut"))
    assert code == 1
    assert "broken at: [ANCHOR_CHAIN_CUT]" in out or "[ANCHOR_CHAIN_CUT]" in out
    assert "lost history: no acknowledgement is in reach." in _flat(out)


def test_as_of_is_taken_on_a_record_export_and_refused_when_earlier_than_a_signed_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export, bucket = _export(tmp_path, "cut"), _bucket(tmp_path, "cut")
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "--as-of", "2030-01-01T00:00:00Z", "-f", "json")
    assert code == 1
    report = json.loads(out)
    assert report["anchors"]["judgedThroughIat"] == 1893455999
    code, out, err = _cli(capsys, export, "--as-of", "2020-01-01T00:00:00Z")
    assert (code, out) == (2, "")
    assert err.startswith(f"{export}: --as-of 2020-01-01T00:00:00Z is earlier than the entry at position 1, signed at iat ")
    code, _, err = _cli(capsys, export, "--as-of", "yesterday")
    assert code == 2 and err.startswith("--as-of must be an RFC 3339 instant")


def test_acknowledgements_given_account_for_a_cut(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export, bucket, acks = _export(tmp_path, "cut"), _bucket(tmp_path, "cut"), _given_acknowledgements(tmp_path)
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "--acknowledgements", acks)
    assert code == 0
    assert (
        "  acknowledgements  : 1/1 given with --acknowledgements verified from their own envelopes; an "
        "acknowledgement's link in the platform-ops chain is established only by a dump of that chain" in out
    )
    assert "[accounted, ANCHOR_CHAIN_CUT]" in out
    assert "lost history: no acknowledgement is in reach" not in out
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "--acknowledgements", acks, "-f", "json")
    report = json.loads(out)
    assert (report["suppliedAcknowledgements"]["present"], report["suppliedAcknowledgements"]["verified"]) == (1, 1)
    # A directory of them is read for .json files.
    d = tmp_path / "ack-dir"
    d.mkdir()
    (d / "a.json").write_text(Path(acks).read_text())
    assert _cli(capsys, export, "--anchor-doc", bucket, "--acknowledgements", str(d))[0] == 0


def test_acknowledgements_that_cannot_be_read_or_carry_no_signed_entry_are_refused_naming_the_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export = _export(tmp_path, "base")
    empty = tmp_path / "empty"
    empty.mkdir()
    code, _, err = _cli(capsys, export, "--acknowledgements", str(empty))
    assert code == 2
    assert err == f"--acknowledgements {empty} is a directory that holds no .json file, so no acknowledgement was read.\n"
    status = tmp_path / "rewind.json"
    status.write_text(json.dumps({"blocked": False, "openFindings": []}))
    code, _, err = _cli(capsys, export, "--acknowledgements", str(status))
    assert code == 2
    assert err.startswith(f"--acknowledgements {status} is a GET /v1/admin/vault/rewind response, which reports")
    code, _, err = _cli(capsys, export, "--acknowledgements", str(tmp_path / "missing.json"))
    assert code == 2 and err.startswith(f"Cannot read --acknowledgements {tmp_path / 'missing.json'}: ")


def test_acknowledgements_are_refused_on_a_dump(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from .dump_fixtures import build_happy_dump
    from .fips_route_dump import write_dump_dir

    dump = tmp_path / "dump"
    dump.mkdir()
    write_dump_dir(build_happy_dump()[0], dump)
    code, _, err = _cli(capsys, str(dump), "--acknowledgements", _given_acknowledgements(tmp_path))
    assert code == 2
    assert err.startswith("--acknowledgements applies to /audit-export files and export walks; a dump holds")


def test_an_anchor_directory_that_holds_no_document_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "anchors"
    empty.mkdir()
    code, out, err = _cli(capsys, _export(tmp_path, "base"), "--anchor-doc", str(empty))
    assert (code, out) == (2, "")
    assert err == (
        f"--anchor-doc {empty} is a directory that holds no .json file, so no anchor document was read. Give a copy "
        "of the anchor bucket's vault-anchors/ prefix (aws s3 cp --recursive s3://<bucket>/vault-anchors/ <dir>) or "
        "an anchor document file.\n"
    )


def test_documents_of_other_chains_are_counted_on_one_line_unless_listed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export, bucket = _export(tmp_path, "base"), _bucket(tmp_path, "other chain", "agree same_tip")
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket)
    assert code == 0
    assert (
        "    [not comparable, other_chain] 1 document(s) are checkpoints of 1 other chain(s), not compared with this "
        "one (--list-anchors lists each)" in out
    )
    assert "[agree, same tip]" in out
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "--list-anchors")
    assert code == 0
    assert "--list-anchors lists each" not in out
    assert "[not comparable, other_chain] pos 2 " in out


def test_an_anchor_set_aside_on_the_export_s_own_read_time_holds_the_verdict_until_as_of_is_given(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The anchor is signed after the export's unsigned anchorsJudgedThroughIat, above its last entry.
    export, bucket = _export(tmp_path, "signed after read"), _bucket(tmp_path, "signed after read")
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket)
    assert code == 0
    assert "  not anchored because: 1 reason holds this result at VERIFIED, NOT ANCHORED" in out
    assert "    - [read_time_not_given] " in out
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "-f", "json")
    assert [c["reason"] for c in json.loads(out)["capped"]] == ["read_time_not_given"]
    code, out, _ = _cli(capsys, export, "--anchor-doc", bucket, "--as-of", "2030-01-01T00:00:00Z")
    assert code == 1
    assert "[ANCHOR_CHAIN_CUT]" in out


def test_compliance_records_of_other_records_are_counted_before_they_are_listed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case = _INPUTS["cases"]["attestation other record"]
    record = tmp_path / "record.json"
    record.write_text(json.dumps(case["complianceRecords"]))
    code, out, _ = _cli(capsys, _export(tmp_path, "attestation other record"), "--compliance-record", str(record))
    assert code == 0
    assert (
        "    1 compliance record(s) given with --compliance-record belong to another record, and were not held to "
        "this one:" in out
    )
    assert "    [other record] compliance record " in out


def test_the_entry_count_line_says_the_stated_count_is_unsigned_when_no_checkpoint_is_embedded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = _cli(capsys, _export(tmp_path, "base"))
    assert (
        "  entry count       : 3, as the export states, unsigned; it names no checkpoint for this record yet, so a "
        "chain cut from the end with the count edited would pass." in out
    )
