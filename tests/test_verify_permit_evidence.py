"""The evidence on one permit, read off its audit export. The fixture is a
permit a Server approved and redeemed once: RECORD_CREATED, PERMIT_APPROVED,
PERMIT_REDEEMED."""

from __future__ import annotations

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
    action_digest,
    is_permit_export,
    verify_export,
    verify_permit_evidence,
)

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
    return [c.name for c in _evidence(export).checks if not c.passed]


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


def test_who_asked_who_decided_and_each_use_read_off_a_real_export() -> None:
    e = _evidence(_load())
    assert e.overall == "consistent"
    assert tuple(c.name for c in e.checks) == PERMIT_EVIDENCE_CHECKS
    assert e.chain.valid
    assert e.status == "REDEEMED"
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
    stranger = _evidence(_load(), trust_anchors=["sha256:" + "0" * 64])
    assert not stranger.chain.valid
    assert stranger.overall == "inconsistent"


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
