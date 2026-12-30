"""The evidence on one permit, read off its audit export. The fixture is a
permit a Server approved and redeemed once: RECORD_CREATED, PERMIT_APPROVED,
PERMIT_REDEEMED."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

import agledger
import agledger.verify
from agledger._canonical_json import canonicalize_json
from agledger.types import RecordAuditExport
from agledger.verify import (
    PERMIT_EVIDENCE_CHECKS,
    PermitEvidence,
    PermitEvidenceCheck,
    PermitEvidenceTail,
    action_digest,
    is_permit_export,
    verify_export,
    verify_permit_evidence,
)
from agledger.verify.cli import run_cli
from agledger.verify.permit_evidence import read_permit_evidence
from agledger.verify.verify_export import CheckpointEvidenceReport

# The same permit with an approval that allows no use, every entry signed again
# under a key the export's `anchoredFrom` pins: the chain verifies and the
# permit does not hold.
OVER_REDEEMED = Path(__file__).parent / "fixtures" / "permits" / "over-redeemed-resigned-export.json"
OTHER_PIN = "sha256:" + "0" * 64
FIXTURE = Path(__file__).parent / "fixtures" / "permits" / "redeemed-export.json"
CONFORMANCE = Path(__file__).parent.parent / "testdata" / "conformance" / "export" / "valid.json"
APPROVER_AGENT = "01a2a98b-4447-7a71-bbdd-fce45d834e72"
DIGEST = "d3cf7dfb9452e16605ace3e6050dc4faf468d308b45cb36040decee28fb56537"


def _load() -> Any:
    return json.loads(FIXTURE.read_text())


def _payload(export: Any, i: int) -> dict[str, Any]:
    return export["entries"][i]["payload"]


def _evidence(export: Any, **options: Any) -> PermitEvidence:
    evidence = verify_permit_evidence(export, **options)
    assert evidence is not None
    return evidence


def _failed(export: Any) -> list[str]:
    evidence = _evidence(export)
    assert evidence.failed_checks == [c.name for c in evidence.checks if not c.passed]
    return list(evidence.failed_checks)


def _check(evidence: PermitEvidence, name: str) -> PermitEvidenceCheck:
    return next(c for c in evidence.checks if c.name == name)


def _cut() -> Any:
    """The approved permit as an export cut after its approval."""
    export = _load()
    del export["entries"][2:]
    export["exportMetadata"]["totalEntries"] = 2
    export["exportMetadata"].pop("checkpointEvidence", None)
    return export


def _read(export: Any, expected_entry_count: int | None = None) -> PermitEvidence:
    """The evidence on `export` over a chain that verifies: what the holder of
    the vault key can write is a chain of any entries, signed and linked."""
    evidence = read_permit_evidence(export, verify_export(_load()), expected_entry_count)
    assert evidence is not None
    return evidence


def _revocation(export: Any, position: int) -> dict[str, Any]:
    payload = {"actionDigest": DIGEST, "reason": "withdrawn", "newState": "PERMIT_REVOKED", "newStatus": "REVOKED"}
    return {**export["entries"][1], "chainPosition": position, "entryType": "PERMIT_REVOKED", "payload": payload}


def _saved(tmp_path: Path, value: Any) -> str:
    file = tmp_path / "export.json"
    file.write_text(json.dumps(value))
    return str(file)


def _cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = run_cli(argv)
    return code, capsys.readouterr().out


def _cli_json(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, Any]]:
    code, out = _cli(capsys, *argv, "--report-format", "json")
    return code, json.loads(out)


def test_the_action_digest_is_the_one_on_the_permit_whatever_the_key_order() -> None:
    criteria = _payload(_load(), 0)["criteria"]
    assert action_digest(criteria) == DIGEST == _payload(_load(), 0)["actionDigest"]
    assert action_digest(dict(reversed(list(criteria.items())))) == DIGEST
    assert agledger.action_digest is agledger.verify.action_digest
    bad: Any = []
    with pytest.raises(TypeError):
        action_digest(bad)
    with pytest.raises(ValueError):
        action_digest({"a": float("nan")})


def test_the_action_digest_refuses_an_integer_a_double_does_not_hold() -> None:
    def digest(n: object) -> str:
        return action_digest({"parameters": {"amountMinor": n}})

    for bad in (2**53 + 1, -(2**53) - 1, 2**64 + 1, 12345678901234567100, 10**20 + 1):
        with pytest.raises(ValueError, match=r"criteria\.parameters\.amountMinor is "):
            digest(bad)
    with pytest.raises(ValueError, match=r"criteria\.lines\[1\]\.n is past the largest double"):
        action_digest({"lines": [{"n": 1}, {"n": 10**400}]})
    assert digest(2**53) == digest(float(2**53)) != digest(2**53 + 2)
    assert digest(2**64) == digest(float(2**64))
    # The double written to seventeen digits is the literal the Server holds.
    assert digest(12345678901234567000) == digest(float(12345678901234567000))
    assert digest(10**23) == digest(1e23)
    assert digest(2**53 - 1) != digest(2**53)
    assert digest(True) != digest(1)
    assert digest(str(2**53 + 1)) != digest(str(2**53))
    with pytest.raises(ValueError):
        digest(float("inf"))


def test_the_canonical_form_writes_what_a_reader_of_the_json_holds() -> None:
    # The right-hand sides are ECMAScript's JSON.stringify of the same values.
    cases: list[tuple[object, str]] = [
        (12345678901234567890, "12345678901234567000"),
        (-(2**53) - 1, "-9007199254740992"),
        (2**53 - 1, "9007199254740991"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (123456789012345680000.0, "123456789012345680000"),
        (-0.0, "0"),
        (1.0, "1"),
        (1e-7, "1e-7"),
        ({"b": 1, "a": "\u00e9\ud800"}, '{"a":"\u00e9\\ud800","b":1}'),
    ]
    for value, text in cases:
        assert canonicalize_json(value) == text
    # An int key goes out as its text, and digests as it.
    keyed: Any = {1: "x"}
    assert action_digest(keyed) == action_digest({"1": "x"})


def test_the_action_digest_refuses_two_keys_sent_under_one_member_name() -> None:
    for twice in ({1: "mallory", "1": "alice"}, {True: 1, "true": 2}, {None: 1, "null": 2}):
        with pytest.raises(ValueError, match="names it twice"):
            action_digest({"parameters": twice})


def test_who_asked_who_decided_and_each_use_read_off_a_real_export() -> None:
    e = _evidence(_load())
    assert e.overall == "consistent"
    assert tuple(c.name for c in e.checks) == PERMIT_EVIDENCE_CHECKS
    assert all(c.passed and c.outcome == "passed" for c in e.checks)
    assert e.chain.valid
    assert (e.valid, e.verdict, e.failed_checks) == (True, e.chain.verdict, [])
    assert e.last_entry_status == "REDEEMED"
    assert e.record_id == _load()["exportMetadata"]["recordId"]
    assert e.requested_by == {"issuer": "https://idp.example.com", "subject": "user:alice@example.com"}
    assert (e.decision.outcome, e.decision.statement, e.decision.redemptions_allowed) == ("approved", "ok", 1)
    assert e.decision.actor is not None
    assert (e.decision.actor.role, e.decision.actor.owner_id) == ("agent", APPROVER_AGENT)
    assert [(r.redemption_number, r.request_id, r.chain_position) for r in e.redemptions] == [(1, "r1", 3)]
    assert "record_matches_chain" in [n.name for n in e.not_checked]


def test_the_typed_export_reads_as_the_json_does_and_options_reach_the_chain() -> None:
    typed = RecordAuditExport.model_validate(_load())
    assert is_permit_export(typed)
    assert _evidence(typed).overall == "consistent"
    assert not _evidence(typed, trust_anchors=[OTHER_PIN]).chain.valid


def test_a_failed_check_fails_a_chain_that_verifies_under_the_pinned_key() -> None:
    export = json.loads(OVER_REDEEMED.read_text())
    e = _evidence(export, trust_anchors=[export["exportMetadata"]["anchoredFrom"]])
    assert (e.chain.verdict, e.chain.valid) == ("trusted", True)
    assert (e.verdict, e.valid, e.overall) == ("failed", False, "inconsistent")
    assert e.failed_checks == ["redemption_numbers_complete"]
    assert _check(e, "redemption_numbers_complete").outcome == "failed"
    assert _check(e, "chain_intact").outcome == "passed"


def test_an_unmet_pin_reads_unproven() -> None:
    e = _evidence(_load(), trust_anchors=[OTHER_PIN])
    assert e.chain.verdict == "unanchored"
    assert (e.verdict, e.valid, e.overall, e.failed_checks) == ("unanchored", False, "unproven", [])
    chain_check = _check(e, "chain_intact")
    assert (chain_check.passed, chain_check.outcome) == (False, "not_established")
    assert "reaches none of the keys" in chain_check.detail
    # A failed check still fails it under the same pin.
    over = _load()
    _payload(over, 1)["redemptionsAllowed"] = 0
    failed = _evidence(over, trust_anchors=[OTHER_PIN])
    assert (failed.verdict, failed.overall) == ("failed", "inconsistent")


def test_a_chain_this_host_could_not_compute_reads_unproven() -> None:
    document = _load()
    refused = dataclasses.replace(verify_export(document), valid=False, unverifiable=True)
    e = read_permit_evidence(document, refused, None)
    assert e is not None
    assert (e.verdict, e.valid, e.overall) == ("unverifiable", False, "unproven")
    chain_check = _check(e, "chain_intact")
    assert chain_check.outcome == "not_established"
    assert chain_check.detail.startswith("This host could not compute every signature on the chain")


def test_a_cut_export_gives_no_standing_status() -> None:
    e = _evidence(_cut())
    assert e.tail == PermitEvidenceTail(pinned=False, by=None, last_position=2)
    assert (e.status, e.last_entry_status) == (None, "APPROVED")
    detail = _check(e, "no_redemption_after_end").detail
    assert "holds no entry that ends the permit" in detail
    assert "a later entry is not ruled out: a checkpoint shows the chain was at least that long" in detail
    assert "Verify with expected_entry_count set to" in detail


def test_an_expected_entry_count_holds_the_tail() -> None:
    held = _evidence(_cut(), expected_entry_count=2)
    assert held.tail == PermitEvidenceTail(pinned=True, by="expected_entry_count", last_position=2)
    assert held.status == "APPROVED"
    assert _check(held, "no_redemption_after_end").detail == "The permit was not denied, revoked, expired or used up."
    short = _evidence(_cut(), expected_entry_count=3)
    assert (short.verdict, short.valid, short.failed_checks) == ("failed", False, ["chain_intact"])


@pytest.mark.parametrize(("position", "state"), [(3, "verified"), (2, "verified"), (3, "failed")])
def test_a_checkpoint_is_a_floor_and_holds_no_tail(position: int, state: Any) -> None:
    # A checkpoint that verified at the last entry held: entries written after it can be cut away under it.
    document = _cut()
    chain = dataclasses.replace(
        verify_export(document), checkpoint_evidence=CheckpointEvidenceReport(position=position, state=state)
    )
    e = read_permit_evidence(document, chain, None)
    assert e is not None
    assert (e.tail.pinned, e.tail.by, e.status, e.last_entry_status) == (False, None, None, "APPROVED")


def test_an_expected_count_the_export_does_not_meet_holds_nothing() -> None:
    e = verify_permit_evidence(_cut(), expected_entry_count=3)
    assert e is not None
    assert (e.verdict, e.tail.pinned, e.tail.by, e.status, e.last_entry_status) == ("failed", False, None, None, None)
    assert "holds 2 entries where expected_entry_count is 3" in _check(e, "no_redemption_after_end").detail


def test_an_approval_after_the_end_fails_and_the_ended_status_stands() -> None:
    export = _cut()
    revocation = _revocation(export, 2)
    approval = export["entries"].pop()
    export["entries"] += [revocation, {**approval, "chainPosition": 3}]
    e = _read(export, 3)
    assert e.failed_checks == ["no_redemption_after_end"]
    assert _check(e, "no_redemption_after_end").detail == "Chain entry 3 approve the permit after entry 2 ended it."
    assert (e.verdict, e.status, e.last_entry_status) == ("failed", "REVOKED", "APPROVED")


def test_an_approval_after_the_last_redemption_allowed_fails() -> None:
    export = _load()
    export["entries"].append({**export["entries"][1], "chainPosition": 4})
    e = _read(export, 4)
    assert e.failed_checks == ["no_redemption_after_end"]
    assert _check(e, "no_redemption_after_end").detail == "Chain entry 4 approve the permit after entry 3 ended it."
    assert (e.status, e.last_entry_status) == ("REDEEMED", "APPROVED")


def test_a_permit_redeemed_for_the_last_time_reads_as_ended() -> None:
    e = _evidence(_load())
    assert (e.overall, e.status, e.tail.pinned) == ("consistent", "REDEEMED", False)
    detail = _check(e, "no_redemption_after_end").detail
    assert detail == "Nothing was redeemed or approved after chain entry 3 ended the permit."


def test_a_chain_that_does_not_verify_gives_no_status_and_holds_no_tail() -> None:
    # The unsigned copy of a revocation's status edited, and deleted, under a count the export meets.
    for edit in ({"newStatus": "APPROVED"}, {}):
        export = _cut()
        export["entries"].append(_revocation(export, 3))
        export["entries"][2]["payload"] = {"actionDigest": DIGEST, **edit}
        e = _evidence(export, expected_entry_count=3)
        assert "chain_intact" in e.failed_checks
        assert (e.verdict, e.status, e.last_entry_status, e.tail.pinned, e.tail.by) == ("failed", None, None, False, None)


def test_an_unmet_pin_gives_no_status() -> None:
    e = _evidence(_load(), trust_anchors=[OTHER_PIN], expected_entry_count=3)
    assert (e.verdict, e.overall, e.status, e.last_entry_status, e.tail.pinned) == (
        "unanchored", "unproven", None, None, False,
    )


def test_the_ending_entry_is_the_entry_not_the_first_at_its_position() -> None:
    # A revoked permit whose approval is written at the revocation's position.
    export = _cut()
    export["entries"].append(_revocation(export, 3))
    export["entries"][1]["chainPosition"] = 3
    e = _read(export)
    assert (e.status, e.last_entry_status) == ("REVOKED", "REVOKED")


def test_an_approval_fails_when_the_creation_entry_names_no_creator() -> None:
    export = _load()
    del export["entries"][0]["payload"]["principalAgentId"]
    e = _read(export)
    assert e.failed_checks == ["decider_is_separate"]
    assert _check(e, "decider_is_separate").detail == "The creation entry names no creator to compare the approver with."


def test_an_entry_whose_type_is_no_string_is_an_entry_of_no_permit_type() -> None:
    export = _load()
    export["entries"][1]["entryType"] = ["PERMIT_APPROVED"]
    e = _evidence(export)
    assert (e.verdict, e.status) == ("failed", None)


def test_an_approval_that_names_no_actor_fails() -> None:
    export = _load()
    approval = export["entries"][1]
    for column in ("actorId", "actorRole", "actorOwnerId"):
        approval[column] = None
    approval["integrity"]["coseSign1"] = ""
    check = _check(_evidence(export), "decider_is_separate")
    assert (check.passed, check.detail) == (False, "The approval entry names no actor to compare with the party that asked.")


def test_an_envelope_with_a_stray_trailing_character_is_read_as_node_reads_it(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    export = _load()
    integrity = export["entries"][0]["integrity"]
    integrity["coseSign1"] = integrity["coseSign1"].rstrip("=") + ("A" if len(integrity["coseSign1"].rstrip("=")) % 4 == 0 else "")
    for entry in export["entries"]:
        unpadded = entry["integrity"]["coseSign1"].rstrip("=")
        if len(unpadded) % 4 == 0:
            entry["integrity"]["coseSign1"] = unpadded + "A"
    code, out = _cli(capsys, _saved(tmp_path, export))
    assert code in (0, 1)
    assert out.startswith("[")


def test_an_entry_that_ended_the_permit_gives_the_status_on_any_tail() -> None:
    export = _cut()
    export["entries"].append(_revocation(export, 3))
    e = _read(export)
    assert not e.tail.pinned
    assert (e.overall, e.status) == ("consistent", "REVOKED")


def test_an_export_that_is_not_a_permits_reads_as_none() -> None:
    other = json.loads(CONFORMANCE.read_text())
    assert not is_permit_export(other)
    assert verify_permit_evidence(other) is None


def test_a_redemption_with_no_approval_before_it_fails() -> None:
    export = _load()
    del export["entries"][1]
    assert "redemptions_within_approval" in _failed(export)
    swapped = _load()
    swapped["entries"][1]["chainPosition"], swapped["entries"][2]["chainPosition"] = 3, 2
    assert "redemptions_within_approval" in _failed(swapped)


def test_a_redemption_signed_after_the_approval_ended_fails() -> None:
    export = _load()
    _payload(export, 1)["deadline"] = "2026-12-24T19:00:00.000Z"
    check = next(c for c in _evidence(export).checks if c.name == "redemptions_within_approval")
    assert not check.passed
    assert "after the approval ended at 2026-12-24T19:00:00.000Z" in check.detail


def test_too_many_redemptions_a_gap_and_a_repeated_request_id_fail() -> None:
    over = _load()
    _payload(over, 1)["redemptionsAllowed"] = 0
    assert "redemption_numbers_complete" in _failed(over)
    gap = _load()
    _payload(gap, 2)["redemptionNumber"] = 2
    assert "redemption_numbers_complete" in _failed(gap)
    twice = _load()
    _payload(twice, 1)["redemptionsAllowed"] = 2
    twice["entries"].append(
        {**twice["entries"][2], "chainPosition": 4, "payload": {**_payload(twice, 2), "redemptionNumber": 2}}
    )
    assert "redemption_numbers_complete" in _failed(twice)


def test_an_approver_who_created_or_asked_for_the_permit_fails() -> None:
    creator = _load()
    _payload(creator, 0)["principalAgentId"] = APPROVER_AGENT
    assert "decider_is_separate" in _failed(creator)
    requester = _load()
    _payload(requester, 0)["requestedBy"]["agentId"] = APPROVER_AGENT.upper()
    assert "decider_is_separate" in _failed(requester)
    subject = _load()
    _payload(subject, 0)["requestedBy"] = {"subject": APPROVER_AGENT.upper()}
    assert "decider_is_separate" in _failed(subject)
    person = _load()
    person["entries"][1]["actorOidcIss"] = "https://idp.example.com"
    person["entries"][1]["actorOidcSub"] = "user:alice@example.com"
    assert "decider_is_separate" in _failed(person)


def test_criteria_and_later_entries_are_held_to_the_digest() -> None:
    edited = _load()
    _payload(edited, 0)["criteria"]["target"] = "order:4712"
    assert {"chain_intact", "action_digest_consistent"} <= set(_failed(edited))
    assert _evidence(edited).overall == "inconsistent"
    other = _load()
    _payload(other, 2)["actionDigest"] = "ab" * 32
    assert "action_digest_consistent" in _failed(other)


def test_a_redemption_after_the_permit_was_revoked_fails() -> None:
    export = _load()
    revoked = {
        **export["entries"][1], "chainPosition": 3, "entryType": "PERMIT_REVOKED",
        "payload": {"actionDigest": DIGEST, "reason": "withdrawn"},
    }
    export["entries"].insert(2, revoked)
    export["entries"][3]["chainPosition"] = 4
    evidence = _evidence(export)
    assert "no_redemption_after_end" in _failed(export)
    assert evidence.revocation is not None and evidence.revocation.reason == "withdrawn"


def test_the_synthesized_flag_is_held_to_the_signed_on_behalf_of() -> None:
    set_flag = json.loads(CONFORMANCE.read_text())
    set_flag["entries"][0].update(actorOidcSynthesized=True, actorOidcIss=None, actorOidcSub=None)
    broken = verify_export(set_flag).broken_at
    assert broken is not None
    assert (broken.code, broken.detail) == (
        "CHAIN_OIDC_ACTOR_MISMATCH", "actor_oidc_synthesized=true but the entry signs no predicate.on_behalf_of."
    )
    live = Path(__file__).parent / "fixtures"
    cleared = json.loads(next(live.rglob("export-cert-lifecycle.json")).read_text())
    entry = next(e for e in cleared["entries"] if e.get("actorOidcSynthesized") is True)
    entry.update(actorOidcSynthesized=False, actorOidcIss=None, actorOidcSub=None)
    broken = verify_export(cleared).broken_at
    assert broken is not None
    assert broken.code == "CHAIN_OIDC_ACTOR_MISMATCH"
    assert broken.detail is not None and "is the actor's own identity" in broken.detail


def test_the_command_reports_the_permit_after_the_chain(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _cli(capsys, str(FIXTURE))
    assert code == 0
    chain, _, permit = out.partition("\nPermit: ")
    assert chain.startswith("[VERIFIED, NOT ANCHORED] ")
    assert "held to the entries (the export embeds no checkpoint)" in chain
    lines = permit.splitlines()
    assert lines[0] == "CONSISTENT, REDEEMED"
    e = _evidence(_load())
    assert f"       Decision: approved {e.decision.decided_at} by agent {APPROVER_AGENT}: \"ok\"" in lines
    assert f"       Action digest: {DIGEST}" in lines
    assert "       Requested by: user:alice@example.com (https://idp.example.com)" in lines
    assert f"       Use 1: {e.redemptions[0].redeemed_at}, request r1" in lines
    marks = [line.split(":")[0] for line in lines if line.startswith("       ok    ")]
    assert marks == [f"       ok    {name}" for name in PERMIT_EVIDENCE_CHECKS]
    assert lines[-1].startswith("       --    action_performed: ")

    code, report = _cli_json(capsys, str(FIXTURE))
    assert (code, report["verdict"], report["valid"]) == (0, "unanchored", True)
    held = report["permit"]
    assert list(held) == [
        "recordId", "overall", "failedChecks", "status", "lastEntryStatus", "tail", "actionDigest", "criteria",
        "requestedBy", "principalAgentId", "request", "decision", "redemptions", "revocation", "expiry", "checks",
        "notChecked",
    ]
    assert held["criteria"] == _payload(_load(), 0)["criteria"]
    assert held["tail"] == {"pinned": False, "by": None, "lastPosition": 3}
    assert held["decision"]["redemptionsAllowed"] == 1
    assert held["checks"][0].keys() == {"name", "passed", "outcome", "detail"}


def test_the_command_adds_nothing_to_an_export_that_is_not_a_permits(capsys: pytest.CaptureFixture[str]) -> None:
    assert "Permit" not in _cli(capsys, str(CONFORMANCE))[1]
    assert "permit" not in _cli_json(capsys, str(CONFORMANCE))[1]


def test_the_command_fails_a_permit_check_on_a_chain_that_verifies(capsys: pytest.CaptureFixture[str]) -> None:
    pin = json.loads(OVER_REDEEMED.read_text())["exportMetadata"]["anchoredFrom"]
    code, report = _cli_json(capsys, str(OVER_REDEEMED), "--trust-anchor", pin)
    assert (code, report["verdict"], report["valid"], report["keyTrust"]["status"]) == (1, "failed", False, "walked")
    assert report["permit"]["overall"] == "inconsistent"
    assert report["permit"]["failedChecks"] == ["redemption_numbers_complete"]
    code, out = _cli(capsys, str(OVER_REDEEMED), "--trust-anchor", pin)
    assert code == 1
    assert out.startswith("[FAIL] ")
    assert "[PASS]" not in out
    assert "What the entries say about the permit does not hold: redemption_numbers_complete failed." in out
    assert "\nPermit: INCONSISTENT" in out
    assert "       FAIL  redemption_numbers_complete: " in out


def test_the_command_exits_3_on_a_permit_under_a_pin_that_is_not_met(capsys: pytest.CaptureFixture[str]) -> None:
    code, report = _cli_json(capsys, str(FIXTURE), "--trust-anchor", OTHER_PIN)
    assert (code, report["verdict"]) == (3, "unanchored")
    assert (report["permit"]["overall"], report["permit"]["failedChecks"]) == ("unproven", [])
    code, out = _cli(capsys, str(FIXTURE), "--trust-anchor", OTHER_PIN)
    assert code == 3
    assert out.startswith("[NOT ANCHORED] ")
    assert "\nPermit: NOT PROVEN\n" in out
    assert "       ?     chain_intact: " in out
    assert "FAIL  chain_intact" not in out


def test_the_command_says_when_a_later_entry_is_not_ruled_out(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    file = _saved(tmp_path, _cut())
    code, out = _cli(capsys, file)
    assert code == 0
    assert (
        "\nPermit: CONSISTENT, APPROVED at the last entry this export holds (entry 2); a later entry is not ruled out\n"
        in out
    )
    assert "Verify with --expected-entry-count set to the number of entries the Server reports" in out
    assert "was not denied" not in out
    permit = _cli_json(capsys, file)[1]["permit"]
    assert (permit["status"], permit["lastEntryStatus"], permit["tail"]["pinned"]) == (None, "APPROVED", False)
    assert "--expected-entry-count" in permit["checks"][-1]["detail"]
    assert _cli(capsys, file, "--expected-entry-count", "3")[0] == 1
    unmet = _cli_json(capsys, file, "--expected-entry-count", "3")[1]["permit"]
    assert (unmet["status"], unmet["tail"]["pinned"], unmet["tail"]["by"]) == (None, False, None)
    code, out = _cli(capsys, file, "--expected-entry-count", "2")
    assert code == 0
    assert "\nPermit: CONSISTENT, APPROVED\n" in out
    assert "The permit was not denied, revoked, expired or used up." in out


def test_the_command_names_a_revocation_and_the_party_it_was_made_for(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    export = _cut()
    export["entries"].append(
        {
            **export["entries"][1], "chainPosition": 3, "entryType": "PERMIT_REVOKED",
            "actorOidcIss": "https://idp.example.com", "actorOidcSub": "carol",
            "payload": {"actionDigest": DIGEST, "reason": 'No "longer" needed', "newStatus": "REVOKED"},
        }
    )
    code, out = _cli(capsys, _saved(tmp_path, export))
    assert code == 1
    assert "The permit's chain does not verify, so what its entries say is not proven." in out
    assert "\nPermit: INCONSISTENT\n" in out
    assert 'by carol (https://idp.example.com): "No \\"longer\\" needed"\n' in out
