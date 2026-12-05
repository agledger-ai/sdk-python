"""agledger-verify on the walks of the Server's two paged cross-record
exports, read from page files. The pages are the live Server 4.0.0 walks in
``fixtures/live-4.0.0``; tests edit copies in a temporary directory, never the
files. Mirrors ``@agledger/verify``'s cross-record-export test."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agledger.verify.cli import parse_args, run_cli

from .walk_fixtures import LIVE, live_pin

KEYS = LIVE / "verification-keys.json"
PIN = live_pin()
NEWEST = {
    "01a24216-dc97-7147-8303-787463806990",
    "01a24216-dd6d-7b6d-92ab-f8407afe2e86",
    "01a24216-ddd1-761a-91c4-af9cd2723bde",
}


def copy_of(tmp_path: Path, walk: str) -> Path:
    to = tmp_path / walk
    shutil.copytree(LIVE / walk, to)
    return to


def files_in(d: Path) -> list[str]:
    return sorted(str(p) for p in d.iterdir())


def edit_lines(file: str, edit: Callable[[dict[str, Any]], None]) -> None:
    """Edit each NDJSON line of a page file."""
    out: list[str] = []
    for line in Path(file).read_text().split("\n"):
        v: dict[str, Any] = json.loads(line)
        edit(v)
        out.append(json.dumps(v, separators=(",", ":")))
    Path(file).write_text("\n".join(out))


def cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = run_cli(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_targets_and_checkpoints_are_parsed_in_order() -> None:
    a = parse_args(["a.json", "b.json", "--checkpoints", "c.json", "--checkpoints=d.json"])
    assert (a.target, a.targets, a.checkpoints) == ("a.json", ["a.json", "b.json"], ["c.json", "d.json"])


# --- a bulk export walk ---


def test_a_bulk_walk_verifies_trusted_from_its_page_files_in_any_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = list(reversed(files_in(copy_of(tmp_path, "bulk-ndjson"))))
    code, out, err = cli([*files, "--trust-anchor", PIN], capsys)
    assert (code, err) == (0, "")
    assert out.startswith("[PASS] AGLedger offline verification (bulk export walk)")
    # The live pages predate the cursor, so they are put in walk order by what they hold.
    assert "  pages             : 2 in 2 files, put in walk order by what they hold" in out
    assert "  walk              : ends at a null nextCursor, and nothing in the pages shows one missing." in out
    assert "  entries           : 69/69 verified" in out
    assert "  chains            : 26 (26 whole, 0 held in part): 26 trusted" in out


def test_the_directory_of_pages_verifies_and_json_lists_the_files_in_walk_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = copy_of(tmp_path, "bulk-ndjson")
    code, out, _ = cli([str(d), "--trust-anchor", PIN, "--report-format", "json"], capsys)
    assert code == 0
    report = json.loads(out)
    assert (report["verdict"], report["kind"], report["walk"]["endsAtNullCursor"]) == ("trusted", "bulk", True)
    assert next(iter(report)) == "verdict" and list(report)[-1] == "files"
    assert report["files"] == files_in(d)
    assert len(report["chains"]) == 26


def test_page_files_are_ordered_by_what_they_hold_not_by_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = copy_of(tmp_path, "bulk-json")
    (d / "page-01.json").rename(d / "zz.json")
    code, out, _ = cli([str(d), "--trust-anchor", PIN, "-f", "json"], capsys)
    assert code == 0
    assert json.loads(out)["files"][0] == str(d / "zz.json")


def test_an_empty_held_back_page_sits_where_its_cursor_resumes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = copy_of(tmp_path, "bulk-json")
    first = json.loads((d / "page-01.json").read_text())
    # A held-back retry of page 1's cursor: empty, handing back the cursor it was sent.
    held = {**first, "data": [], "hasMore": True, "heldBack": True, "retryAfterSeconds": 1}
    (d / "aa-held.json").write_text(json.dumps(held))
    _, out, _ = cli([str(d), "--trust-anchor", PIN, "-f", "json"], capsys)
    files = json.loads(out)["files"]
    assert files[:3] == [str(d / "page-01.json"), str(d / "aa-held.json"), str(d / "page-02.json")]


def test_no_pin_reads_verified_not_anchored_and_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = cli([str(copy_of(tmp_path, "bulk-ndjson"))], capsys)
    assert code == 0
    assert out.startswith("[VERIFIED, NOT ANCHORED]")
    assert "chains listed" not in out


def test_a_walk_that_stops_early_exits_3_naming_why_and_each_chain_held_in_part(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = files_in(copy_of(tmp_path, "bulk-ndjson"))[0]
    code, out, _ = cli([first, "--trust-anchor", PIN], capsys)
    assert code == 3
    assert "  walk              : does NOT end at a null nextCursor, or shows a page missing (each reason" in out
    assert "not anchored because: 1 reason holds this result at VERIFIED, NOT ANCHORED" in out
    assert "- [walk_not_read_to_end]" in out
    assert "The last page has a nextCursor: more entries follow it." in out
    assert re.search(r"chains listed {5}: \d+ \(failed, could not verify, held in part", out)
    assert (
        "but this is NOT a trusted verdict: the walk does not end at a null nextCursor, or shows a page missing. "
        'Each is listed under "not anchored because" below.' in flat(out)
    )


def test_an_edited_entry_exits_1_naming_its_chain_and_position(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    first = files_in(copy_of(tmp_path, "bulk-ndjson"))[0]

    def edit(line: dict[str, Any]) -> None:
        if line.get("recordId") == "01a23f96-8044-7374-9ac5-7fa03a4ba4f1" and line.get("chainPosition") == 3:
            line["payloadHash"] = "00" * 32

    edit_lines(first, edit)
    code, out, _ = cli([str(Path(first).parent), "--trust-anchor", PIN], capsys)
    assert code == 1
    assert out.startswith("[FAIL]")
    assert "  broken at: [CHAIN_HASH_MISMATCH] 01a23f96-8044-7374-9ac5-7fa03a4ba4f1 pos 3:" in out


def test_a_key_that_differs_between_pages_exits_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    files = files_in(copy_of(tmp_path, "bulk-ndjson"))

    def edit(line: dict[str, Any]) -> None:
        if line.get("kind") == "metadata":
            keys = line["signingPublicKeys"]
            kid = next(iter(keys))
            keys[kid] = keys[kid][:-8] + "AAAAAAAA"

    edit_lines(files[1], edit)
    code, out, _ = cli([*files, "--trust-anchor", PIN], capsys)
    assert code == 1
    assert "  broken at: [EXPORT_PAGE_CONFLICT] the pages:" in out


def test_as_of_dates_proofless_batched_entries_and_without_it_they_fail_naming_the_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = files_in(copy_of(tmp_path, "bulk-ndjson"))

    def edit(line: dict[str, Any]) -> None:
        if line.get("recordId") in NEWEST:
            line.pop("batch", None)

    for f in files:
        edit_lines(f, edit)
    code, out, _ = cli([*files, "--trust-anchor", PIN], capsys)
    assert code == 1
    assert "Give the time the last page was read with --as-of: an entry written within 300 seconds" in flat(out)
    code, out, _ = cli([*files, "--trust-anchor", PIN, "--as-of", "2026-12-04T17:26:00Z", "-f", "json"], capsys)
    assert code == 3
    report = json.loads(out)
    assert (report["verdict"], report["valid"]) == ("unanchored", True)
    assert report["readTime"]["exportDate"] == "2026-12-04T17:26:00Z" and report["readTime"]["source"] == "option"
    _, out, _ = cli([*files, "--trust-anchor", PIN, "--as-of", "2026-12-04T17:26:00Z"], capsys)
    assert (
        "3 of the walk's 26 chains read as not anchored, 3 with no signature of their own verified (each entry "
        "waiting for its batch head, or written before the install began signing)." in flat(out)
    )


def test_flags_that_do_not_apply_to_a_bulk_walk_are_refused_before_a_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = str(copy_of(tmp_path, "bulk-ndjson"))
    not_page = tmp_path / "not-a-page.json"
    not_page.write_text('{"checkpointing":{}}')
    for args, message in [
        (["--expected-entry-count", "69"], r"^--expected-entry-count holds one chain's length, and a walk of the bulk export holds many"),
        (["--as-of", "yesterday"], r"^--as-of must be an RFC 3339 instant"),
        (["--compliance-record", str(KEYS)], r"^--compliance-record applies to /audit-export files only"),
        (["--checkpoints", str(not_page)], r"^--checkpoints .* is not a page of GET /v1/audit-vault/checkpoints"),
        (["--checkpoints", "/nonexistent/checkpoints.json"], r"^Cannot read --checkpoints"),
    ]:
        code, _, err = cli([d, *args], capsys)
        assert code == 2
        assert re.search(message, err), err


def test_checkpoints_on_a_target_that_is_no_walk_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = cli([str(KEYS), "--checkpoints", str(LIVE / "checkpoints.json")], capsys)
    assert code == 2
    assert err.startswith("--checkpoints applies to export walks")


# --- a schema-chain export walk ---


def test_a_schema_walk_verifies_trusted_with_the_org_its_entries_sign(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = cli([str(copy_of(tmp_path, "schema-json")), "--trust-anchor", PIN], capsys)
    assert code == 0
    assert out.startswith("[PASS] AGLedger offline verification (schema-chain export walk)")
    assert (
        "  schema chain      : org 01a23f95-ffb9-7fd5-99db-01662f3642a7 (the org id the entries sign), "
        "checkpoint key aae1d7f9-6a48-87e2-9ef7-2a245584c602" in out
    )
    assert "  server statement  : chainIntegrity true, total 8 (unsigned; read beside the verdict, not as part of it)" in out


def test_a_schema_walk_is_held_to_expected_entry_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = str(copy_of(tmp_path, "schema-json"))
    assert cli([d, "--trust-anchor", PIN, "--expected-entry-count", "8"], capsys)[0] == 0
    assert cli([d, "--trust-anchor", PIN, "--expected-entry-count", "9"], capsys)[0] == 1


def test_a_stated_org_the_entries_do_not_sign_exits_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    files = files_in(copy_of(tmp_path, "schema-json"))
    for f in files:
        page = json.loads(Path(f).read_text())
        page["chainMetadata"]["orgId"] = "01a23f95-0000-7000-8000-000000000001"
        Path(f).write_text(json.dumps(page))
    code, out, _ = cli([*files, "--trust-anchor", PIN], capsys)
    assert code == 1
    assert "[CHAIN_PAYLOAD_BINDING_MISMATCH]" in out


def test_a_walk_with_no_entries_exits_2_saying_nothing_was_verified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = copy_of(tmp_path, "schema-serverwide")
    code, out, err = cli([str(d), "--trust-anchor", PIN], capsys)
    assert (code, out) == (2, "")
    assert err == (
        "NO VERDICT [EMPTY_WALK]: the walk of the schema-chain export (GET /v1/audit-vault/schema-chain/export) in "
        f"{d / 'page-01.json'} holds no entries, so nothing was verified.\n"
    )
    code, out, _ = cli([str(d), "-f", "json"], capsys)
    assert code == 2
    body = json.loads(out)
    assert body["ok"] is False and body["error"]["kind"] == "input" and body["error"]["code"] == "EMPTY_WALK"
    assert list(body["error"]) == ["kind", "code", "message"]
    assert body["error"]["message"].startswith("NO VERDICT [EMPTY_WALK]: ")


# --- what is not one walk ---


def test_pages_of_both_exports_a_target_that_is_no_page_and_a_directory_among_files_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bulk = files_in(copy_of(tmp_path, "bulk-ndjson"))
    schema = files_in(copy_of(tmp_path, "schema-json"))
    code, _, err = cli([bulk[0], schema[0]], capsys)
    assert code == 2 and err.startswith("The files hold pages of both")
    code, _, err = cli([schema[0], str(KEYS)], capsys)
    assert code == 2
    assert err.startswith("Several targets are read as the pages of one walk of GET /v1/audit-vault/export or GET "
                          "/v1/audit-vault/schema-chain/export, and 1 of the 2 given is not one.\n")
    assert f"  {KEYS}: not a page of GET /v1/audit-vault/export" in err
    code, _, err = cli([schema[0], str(tmp_path)], capsys)
    assert code == 2
    assert f"  {tmp_path}: a directory: a dump directory, or the directory of one walk's pages, is given on its own" in err


def test_every_target_refused_is_named_and_a_missing_one_is_refused_first(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    schema = files_in(copy_of(tmp_path, "schema-json"))
    export = tmp_path / "export.json"
    export.write_text(json.dumps({"exportMetadata": {}, "entries": []}))
    junk = tmp_path / "junk.json"
    junk.write_text("not json")
    code, _, err = cli([schema[0], str(export), str(junk)], capsys)
    assert code == 2
    assert err == (
        "Several targets are read as the pages of one walk of GET /v1/audit-vault/export or GET "
        "/v1/audit-vault/schema-chain/export, and 2 of the 3 given are not.\n"
        f"  {export}: a record export (GET /v1/records/{{id}}/audit-export), verified on its own\n"
        f"  {junk}: not JSON or NDJSON\n"
    )
    gone = tmp_path / "gone.json"
    code, _, err = cli([schema[0], str(export), str(gone)], capsys)
    assert code == 2
    assert err == f"Cannot read {gone}: no such file or directory.\n"


def test_two_missing_targets_are_both_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    one, two = tmp_path / "nope1.json", tmp_path / "nope2.json"
    code, out, err = cli([str(one), str(two)], capsys)
    assert code == 2
    assert out == ""
    assert err == f"Cannot read 2 of the 2 targets, no such file or directory:\n  {one}\n  {two}\n"


def test_a_directory_mixing_pages_with_other_json_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = copy_of(tmp_path, "schema-json")
    shutil.copy(KEYS, d / "keys.json")
    code, _, err = cli([str(d)], capsys)
    assert code == 2
    assert re.search(r"holds export page files and 1 \.json or \.ndjson file\(s\) that are not pages", err)


def test_two_targets_that_are_not_pages_of_a_walk_are_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    other = tmp_path / "other.json"
    other.write_text("{}")
    code, _, err = cli([str(other), str(other)], capsys)
    assert code == 2
    assert err.startswith("Each of these targets is verified on its own: run agledger-verify once for each record "
                          "export, dump directory or walk.")
    assert f"  {other}: not a page of GET /v1/audit-vault/export" in err


# --- the console script on a walk ---


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "agledger.verify.cli", *args], capture_output=True, text=True, timeout=60, check=False
    )


def test_the_console_script_exits_0_1_2_and_3_as_the_walk_reads(tmp_path: Path) -> None:
    bulk = copy_of(tmp_path, "bulk-ndjson")
    assert _run([str(bulk), "--trust-anchor", PIN]).returncode == 0
    assert _run([files_in(bulk)[0], "--trust-anchor", PIN]).returncode == 3
    assert _run([str(copy_of(tmp_path, "schema-serverwide"))]).returncode == 2
    schema = copy_of(tmp_path, "schema-json")
    second = files_in(schema)[1]
    page = json.loads(Path(second).read_text())
    page["data"][0]["previousHash"] = "00" * 32
    Path(second).write_text(json.dumps(page))
    failed = _run([str(schema), "--trust-anchor", PIN, "-f", "json"])
    assert failed.returncode == 1
    assert json.loads(failed.stdout)["verdict"] == "failed"


def test_chain_ends_are_held_to_a_page_of_signed_checkpoints_the_server_served(tmp_path: Path) -> None:
    bulk = str(copy_of(tmp_path, "bulk-ndjson"))
    listed = str(LIVE / "checkpoints.json")
    held = _run([bulk, "--trust-anchor", PIN, "--checkpoints", listed])
    assert held.returncode == 0
    assert re.search(r"query {13}: ", held.stdout)
    assert re.search(r"chain ends {8}: .* 9 of 26 held there by a signed checkpoint", held.stdout)
    report = json.loads(_run([bulk, "--trust-anchor", PIN, "--checkpoints", listed, "-f", "json"]).stdout)
    assert sum(1 for c in report["chains"] if c["heldTo"]["by"] == "signed_checkpoint") == 9

    page = json.loads(Path(listed).read_text())
    next(r for r in page["data"] if r["chain"] == "record")["payloadHash"] = "ab" * 32
    edited = tmp_path / "checkpoints-edited.json"
    edited.write_text(json.dumps(page))
    assert _run([bulk, "--trust-anchor", PIN, "--checkpoints", str(edited), "-f", "json"]).returncode == 1
