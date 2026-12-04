"""The sealed federation message on a receiving Server's chain entry
(``payload.wire``): its body hash and its agreement with the entry on every
sealed message, and its signature under the sender's federation key when one
is supplied. A wire is sealed here the way the Server seals it, from a test
sender key the walk under test never saw. Mirrors verify-core's
federation-wire.test.ts."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from collections.abc import Callable
from typing import Any

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA384
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_private_key,
)

from agledger.verify import (
    FEDERATION_KEY_WINDOW_SKEW_MS,
    FederationKeyHistoryError,
    VerifyExportResult,
    build_federation_key_registry,
    canonicalize_json,
    normalize_federation_key,
    verify_export,
    verify_federation_ack,
    verify_federation_co_sign,
)
from agledger.verify.federation_wire import federation_sign_input

from .key_statement_helpers import Alg, TestKey, make_key

VAULT = Ed25519PrivateKey.generate()
SENDER = Ed25519PrivateKey.generate()
STRANGER = Ed25519PrivateKey.generate()
KEY_ID = "a1b2c3d4e5f60718"
SENDER_HUB = "hub-sender"
RECIPIENT_HUB = "hub-receiver"
RECORD_ID = "0199a8f0-0000-7000-8000-0000000000aa"
BODY: dict[str, Any] = {
    "recordId": RECORD_ID,
    "state": "FULFILLED",
    "type": "principal-gate-generic-v1",
    "idempotencyKey": "0199a8f0-0000-7000-8000-00000000c0de",
    "schemaRef": {"type": "principal-gate-generic-v1", "manifestDigest": "sha256:" + "ab" * 32},
    "principalAgentId": "0199a8f0-0000-7000-8000-000000000001",
    "performerAgentId": "0199a8f0-0000-7000-8000-000000000002",
}


def _spki(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()


def _raw32(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def _sealed(sender: Ed25519PrivateKey, body: dict[str, Any], **over: Any) -> dict[str, Any]:
    """A message sealed the way the Server's peer-auth hook seals it."""
    wire: dict[str, Any] = {
        "scheme": "agledger.federation.v2",
        "senderHubId": SENDER_HUB,
        "senderPublicKey": _spki(sender),
        "recipientHubId": RECIPIENT_HUB,
        "method": "POST",
        "path": "/federation/v1/state-transition",
        "bodyHash": hashlib.sha256(canonicalize_json(body).encode()).hexdigest(),
        "timestamp": "2026-10-22T18:00:00.000Z",
        "nonce": "a1b2c3d4e5f60718a1b2c3d4e5f60718",
        "signature": "",
        "body": body,
    }
    wire.update(over)
    wire["signature"] = sender.sign(federation_sign_input(wire).encode()).hex()
    wire.update(over)
    return wire


def _projection(wire: Any, **over: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "peerHubId": SENDER_HUB,
        "recordType": "principal-gate-generic-v1",
        "state": "FULFILLED",
        "principalAgentId": BODY["principalAgentId"],
        "performerAgentId": BODY["performerAgentId"],
        "schemaRef": BODY["schemaRef"],
        "outcome": "inserted",
        "wire": wire,
    }
    payload.update(over)
    return payload


def _export(payload: dict[str, Any], created_at: str | None = None) -> dict[str, Any]:
    """A one-entry export whose FEDERATION_STATE_SYNC entry carries ``payload``,
    its predicate built the way the engine builds it from the row, signed
    under a vault key this test holds."""
    protected = cbor2.dumps({1: -8, 4: bytes.fromhex(KEY_ID), -65537: {1: 1, 2: None}}, canonical=True)
    predicate = {"record_id": RECORD_ID, "entry_type": "FEDERATION_STATE_SYNC", "payload": payload}
    payload_bstr = cbor2.dumps({"predicate": predicate}, canonical=True)
    signature = VAULT.sign(cbor2.dumps(["Signature1", protected, b"", payload_bstr], canonical=True))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload_bstr, signature]), canonical=True)
    return {
        "exportMetadata": {
            "recordId": RECORD_ID,
            "exportFormatVersion": "2.0",
            "canonicalization": "RFC8949-CDE",
            "signingPublicKeys": {KEY_ID: _spki(VAULT)},
        },
        "entries": [
            {
                "chainPosition": 1,
                "recordId": RECORD_ID,
                **({"createdAt": created_at} if created_at is not None else {}),
                "entryType": "FEDERATION_STATE_SYNC",
                "payload": payload,
                "integrity": {
                    "payloadHash": hashlib.sha256(envelope).hexdigest(),
                    "previousHash": None,
                    "coseSign1": base64.b64encode(envelope).decode(),
                    "signingKeyId": KEY_ID,
                },
            }
        ],
    }


def test_a_sealed_message_is_held_to_its_hash_and_entry_without_a_key():
    result = verify_export(_export(_projection(_sealed(SENDER, BODY))))
    assert result.valid
    assert result.optional_checks["federation_wire"] == "applied"
    assert (result.federation_wire.present, result.federation_wire.verified) == (1, 0)


@pytest.mark.parametrize("form", ["spki", "raw32", "list"])
def test_it_is_verified_under_the_senders_key_in_either_form(form: str):
    doc = _export(_projection(_sealed(SENDER, BODY)))
    keys: Any = (
        {SENDER_HUB: _spki(SENDER)}
        if form == "spki"
        else {SENDER_HUB: _raw32(SENDER)}
        if form == "raw32"
        else [{"hubId": SENDER_HUB, "publicKey": _spki(SENDER)}]
    )
    result = verify_export(doc, federation_keys=keys)
    assert result.valid
    assert (result.federation_wire.present, result.federation_wire.verified) == (1, 1)


def test_a_key_for_another_hub_checks_nothing_here():
    result = verify_export(_export(_projection(_sealed(SENDER, BODY))), federation_keys={"hub-other": _spki(STRANGER)})
    assert result.valid
    assert (result.federation_wire.present, result.federation_wire.verified) == (1, 0)


def test_the_sealed_key_must_be_the_key_the_senders_operator_supplied():
    result = verify_export(_export(_projection(_sealed(SENDER, BODY))), federation_keys={SENDER_HUB: _spki(STRANGER)})
    assert not result.valid
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_FEDERATION_WIRE_INVALID")
    assert "not the federation key supplied" in (result.broken_at.detail or "")
    assert (result.federation_wire.present, result.federation_wire.verified, result.federation_wire.failed) == (1, 0, 1)


def test_a_signature_by_someone_else_under_the_senders_key_id_fails():
    forged = _sealed(STRANGER, BODY, senderPublicKey=_spki(SENDER))
    doc = _export(_projection(forged))
    assert verify_export(doc).valid
    result = verify_export(doc, federation_keys={SENDER_HUB: _spki(SENDER)})
    assert not result.valid
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"
    assert "does not verify" in (result.broken_at.detail or "")


def test_an_edited_body_no_longer_hashes_to_what_was_signed():
    wire = _sealed(SENDER, BODY)
    wire["body"] = {**BODY, "state": "CANCELLED"}
    result = verify_export(_export(_projection(wire, state="CANCELLED")))
    assert not result.valid
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"
    assert "does not hash" in (result.broken_at.detail or "")


def test_an_entry_that_asserts_a_state_the_body_does_not_carry_fails():
    result = verify_export(_export(_projection(_sealed(SENDER, BODY), state="CANCELLED")))
    assert not result.valid
    assert result.broken_at is not None
    assert 'Entry state is "CANCELLED"' in (result.broken_at.detail or "")


@pytest.mark.parametrize("record_id", ["absent", None, 7])
def test_a_state_sync_whose_sealed_body_names_no_string_record_fails(record_id: Any):
    body = {k: v for k, v in BODY.items() if k != "recordId"}
    if record_id != "absent":
        body["recordId"] = record_id
    result = verify_export(_export(_projection(_sealed(SENDER, body))))
    assert not result.valid
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_FEDERATION_WIRE_INVALID")
    assert "must name its record" in (result.broken_at.detail or "")


def test_a_field_present_on_one_side_only_fails_and_one_optional_on_both_sides_does_not():
    no_state = {k: v for k, v in BODY.items() if k != "state"}
    in_body = verify_export(_export(_projection(_sealed(SENDER, no_state))))
    assert not in_body.valid
    assert "the entry asserts what the sender did not sign" in (in_body.broken_at.detail if in_body.broken_at else "")
    in_entry = verify_export(_export(_projection(_sealed(SENDER, BODY), recordType=None)))
    assert not in_entry.valid
    assert "leaves out what the sender signed" in (in_entry.broken_at.detail if in_entry.broken_at else "")
    assert verify_export(_export(_projection(_sealed(SENDER, BODY)))).valid


def test_a_required_field_neither_side_carries_fails():
    no_state = {k: v for k, v in BODY.items() if k != "state"}
    result = verify_export(_export(_projection(_sealed(SENDER, no_state), state=None)))
    assert not result.valid
    assert "must carry state" in (result.broken_at.detail if result.broken_at else "")


def test_a_dispute_projection_carries_no_state_but_its_dispute_id_and_action():
    dispute_body: dict[str, Any] = {
        "recordId": RECORD_ID,
        "action": "opened",
        "disputeId": "0199a8f0-0000-7000-8000-00000000d15b",
        "disputeStatus": "OPEN",
        "idempotencyKey": "0199a8f0-0000-7000-8000-00000000c0df",
        "schemaRef": BODY["schemaRef"],
    }

    def dispute_entry(wire: Any, **over: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "peerHubId": SENDER_HUB,
            "kind": "dispute",
            "action": dispute_body["action"],
            "disputeId": dispute_body["disputeId"],
            "disputeStatus": dispute_body["disputeStatus"],
            "wire": wire,
        }
        entry.update(over)
        return entry

    assert verify_export(_export(dispute_entry(_sealed(SENDER, dispute_body)))).valid
    no_dispute_id = {k: v for k, v in dispute_body.items() if k != "disputeId"}
    bad = verify_export(_export(dispute_entry(_sealed(SENDER, no_dispute_id), disputeId=None)))
    assert not bad.valid
    assert "must carry disputeId" in (bad.broken_at.detail if bad.broken_at else "")


def test_an_entry_with_no_payload_or_entry_type_fails_under_federation_keys_and_marks_the_check_not_checked():
    bare = _export(_projection(_sealed(SENDER, BODY)))
    del bare["entries"][0]["payload"]
    del bare["entries"][0]["entryType"]
    plain = verify_export(bare)
    assert plain.valid
    assert plain.optional_checks["payload_binding"] == "skipped_no_input"
    keyed = verify_export(bare, federation_keys={SENDER_HUB: _spki(SENDER)})
    assert not keyed.valid
    assert keyed.broken_at is not None
    assert (keyed.broken_at.position, keyed.broken_at.code) == (1, "CHAIN_PAYLOAD_BINDING_MISMATCH")
    assert "federationKeys were supplied" in (keyed.broken_at.detail or "")
    assert keyed.optional_checks["federation_wire"] == "not_checked"
    assert keyed.optional_checks["payload_binding"] == "not_checked"


def test_an_entry_naming_another_peer_fails():
    result = verify_export(_export(_projection(_sealed(SENDER, BODY), peerHubId="hub-other")))
    assert not result.valid
    assert result.broken_at is not None
    assert "names peer hub-other" in (result.broken_at.detail or "")


def test_a_wire_that_is_not_a_sealed_message_fails():
    result = verify_export(_export(_projection("yes")))
    assert not result.valid
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"


def test_an_entry_with_no_sealed_message_reports_the_check_as_not_applicable():
    payload = _projection(None)
    del payload["wire"]
    result = verify_export(_export(payload))
    assert result.valid
    assert result.optional_checks["federation_wire"] == "skipped_no_input"
    assert (result.federation_wire.present, result.federation_wire.verified) == (0, 0)


def test_a_key_that_is_not_a_federation_key_is_refused_before_verifying_anything():
    with pytest.raises(TypeError):
        build_federation_key_registry({SENDER_HUB: "not a key"})
    with pytest.raises(TypeError, match="not a federation public key"):
        build_federation_key_registry({SENDER_HUB: make_key("ES256").public_key})
    with pytest.raises(TypeError, match="names no hubId"):
        build_federation_key_registry([{"hubId": "", "publicKey": _spki(SENDER)}])
    with pytest.raises(TypeError):
        verify_export(_export(_projection(None)), federation_keys={SENDER_HUB: "nope"})


def test_normalize_federation_key_maps_the_raw_bytes_onto_spki():
    assert normalize_federation_key(_raw32(SENDER)) == _spki(SENDER)
    assert normalize_federation_key(_spki(SENDER)) == _spki(SENDER)
    assert normalize_federation_key("") is None
    assert normalize_federation_key("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "A" * 86 + "==") is None


def test_canonicalize_json_produces_the_rfc_8785_test_vector():
    text = (
        '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],'
        '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\u002f","literals":[null,true,false]}'
    )
    expected = (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonicalize_json(json.loads(text)) == expected


def test_canonicalize_json_writes_negative_zero_as_zero_and_sorts_keys_by_code_unit():
    assert canonicalize_json({"b": 1, "c": -0.0, "Z": [float("nan")]}) == '{"Z":[null],"b":1,"c":0}'
    # UTF-16 code-unit order puts a surrogate pair (D83D DE00) before U+FF5E, as JavaScript sorts.
    assert canonicalize_json({"\uff5e": 2, "\U0001f600": 1}) == '{"\U0001f600":1,"\uff5e":2}'


def test_the_cli_flag_is_parsed_and_checked_before_any_verification():
    from agledger.verify.cli import parse_args, parse_federation_keys

    assert parse_args(["x", "--federation-key", "hub-b=AAA", "--federation-key=hub-c=BBB"]).federation_keys == [
        "hub-b=AAA",
        "hub-c=BBB",
    ]
    assert parse_federation_keys([f"hub-b={_spki(SENDER)}"]) == [{"hubId": "hub-b", "publicKey": _spki(SENDER)}]
    assert "Invalid --federation-key" in str(parse_federation_keys(["hub-b"]))
    assert "not a federation public key" in str(parse_federation_keys(["hub-b=nope"]))
    # A hub named twice pins two keys (a key no succession links to the first).
    assert len(parse_federation_keys([f"hub-b={_spki(SENDER)}", f"hub-b={_spki(SENDER)}"])) == 2


def test_the_json_report_carries_federation_wire_and_the_text_report_a_line(capsys: pytest.CaptureFixture[str]):
    import os
    import tempfile

    from agledger.verify.cli import run_cli as run

    doc = _export(_projection(_sealed(SENDER, BODY)))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "export.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        assert run([path, "--federation-key", f"{SENDER_HUB}={_spki(SENDER)}", "-f", "json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["federationWire"] == {"present": 1, "verified": 1, "failed": 0, "afterRetirement": 0}
        assert out["optionalChecks"]["federation_wire"] == "applied"
        assert run([path]) == 0
        text = capsys.readouterr().out
        assert "peer messages     : present=1 verified=0 failed=0 (1 hashed and matched to its entry; the peer signatures were NOT checked" in text
        # A key that does not match is a failure, not a hub given no key.
        assert run([path, "--federation-key", f"{SENDER_HUB}={_spki(STRANGER)}"]) == 1
        text = capsys.readouterr().out
        assert "peer messages     : present=1 verified=0 failed=1, counted on the entries that passed every other check (1 failed: see the failures below)" in text
        assert "no --federation-key" not in text
        assert run([path, "--federation-key", "hub-b=nope"]) == 2


# Key histories served by a real Server booted on K1, then K2 succeeding K1,
# then K3 succeeding K2 (succession.json), then K4 naming K3 only by digest
# (genesis-by-digest.json). keys.json holds the four test keys. The same
# fixtures back verify-core's federation-wire.test.ts.
# Windows in succession.json: K1 to 04:22:03.323630Z, K2 to 04:22:09.386169Z, K3 after.
_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "federation-key-history")


def _fixture(name: str) -> Any:
    with open(os.path.join(_FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


_FED_KEYS = _fixture("keys.json")
_HUB = _FED_KEYS["instanceId"]
_SUCCESSION = _fixture("succession.json")
_BY_DIGEST = _fixture("genesis-by-digest.json")


def _fed_key(name: str) -> Ed25519PrivateKey:
    key = load_der_private_key(base64.b64decode(_FED_KEYS[name]["privateKey"]), password=None)
    assert isinstance(key, Ed25519PrivateKey)
    return key


def _under(name: str, signed_at: str, created_at: str = "2030-01-01T00:00:00.000Z", key: Any = None) -> dict[str, Any]:
    """An export whose entry seals a message the sender signed under ``name``
    (or ``key``) at ``signed_at``. The entry's ``createdAt`` sits inside no
    window at all, so a test passes only if the walk places the message by the
    signed timestamp."""
    sender = key if key is not None else _fed_key(name)
    wire = _sealed(sender, BODY, senderHubId=_HUB, timestamp=signed_at)
    wire["signature"] = sender.sign(federation_sign_input(wire).encode()).hex()
    return _export(_projection(wire, peerHubId=_HUB), created_at)


def _pin(name: str, history: Any = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"hubId": _HUB, "publicKey": _FED_KEYS[name]["publicKey"]}
    if history is not None:
        entry["history"] = history
    return entry


def test_an_entry_under_an_earlier_key_verifies_through_the_history_from_the_pin():
    r = verify_export(_under("K1", "2026-11-05T04:22:02.000Z"), federation_keys=[_pin("K3", _SUCCESSION)])
    assert r.valid
    assert (r.federation_wire.verified, r.federation_wire.after_retirement) == (1, 0)
    # Forward too: a pin on the oldest key trusts the keys it handed over to.
    assert verify_export(_under("K3", "2026-11-05T04:22:10.000Z"), federation_keys=[_pin("K1", _SUCCESSION)]).valid


def test_without_the_history_the_earlier_key_fails_and_the_detail_says_what_to_supply():
    r = verify_export(_under("K1", "2026-11-05T04:22:02.000Z"), federation_keys={_HUB: _FED_KEYS["K3"]["publicKey"]})
    assert not r.valid
    assert r.broken_at is not None and "agledger-federation-keys.json" in str(r.broken_at.detail)


# K2 is activated, and K1 retired, at 04:22:03.323630Z. The signing process's
# clock and the sender's database clock may differ, so each edge carries
# FEDERATION_KEY_WINDOW_SKEW_MS (300 s).


def test_the_allowance_at_each_edge_is_300_seconds():
    assert FEDERATION_KEY_WINDOW_SKEW_MS == 300_000


def test_a_message_signed_more_than_the_allowance_before_its_key_was_activated_fails():
    r = verify_export(_under("K2", "2026-11-05T04:17:03.322Z"), federation_keys=[_pin("K3", _SUCCESSION)])
    assert not r.valid
    assert r.broken_at is not None and "activates at 2026-11-05T04:22:03.323630Z" in str(r.broken_at.detail)
    assert "more than 300s after the sender signed it" in str(r.broken_at.detail)


def test_a_message_signed_within_the_allowance_before_its_key_was_activated_verifies():
    for signed_at in ("2026-11-05T04:22:01.000Z", "2026-11-05T04:17:03.323Z"):
        r = verify_export(_under("K2", signed_at), federation_keys=[_pin("K3", _SUCCESSION)])
        assert r.valid, signed_at
        assert (r.federation_wire.verified, r.federation_wire.failed, r.federation_wire.after_retirement) == (1, 0, 0)


def test_a_message_signed_more_than_the_allowance_after_its_key_was_retired_fails():
    r = verify_export(_under("K1", "2026-11-05T04:27:03.324Z"), federation_keys=[_pin("K3", _SUCCESSION)])
    assert not r.valid
    assert r.broken_at is not None
    assert r.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"
    assert "retired at 2026-11-05T04:22:03.323630Z" in str(r.broken_at.detail)
    assert r.federation_wire.after_retirement == 0


def test_that_message_verifies_and_is_counted_when_allow_after_retirement_is_given():
    r = verify_export(
        _under("K1", "2026-11-05T04:27:03.324Z"),
        federation_keys=[_pin("K3", _SUCCESSION)],
        allow_after_retirement=True,
    )
    assert r.valid
    assert (r.federation_wire.verified, r.federation_wire.after_retirement) == (1, 1)


def test_a_message_signed_within_the_allowance_after_its_key_was_retired_is_not_counted():
    for signed_at in ("2026-11-05T04:22:05.000Z", "2026-11-05T04:27:03.323Z"):
        r = verify_export(_under("K1", signed_at), federation_keys=[_pin("K3", _SUCCESSION)])
        assert r.valid, signed_at
        assert (r.federation_wire.verified, r.federation_wire.failed, r.federation_wire.after_retirement) == (1, 0, 0)


def test_windows_come_from_the_signed_statements_not_the_keys_summary():
    doctored = json.loads(json.dumps(_SUCCESSION))
    for key in doctored["keys"]:
        key["activatedAt"] = None
    assert not verify_export(_under("K2", "2026-11-05T04:16:00.000Z"), federation_keys=[_pin("K3", doctored)]).valid


def test_a_genesis_by_digest_links_nothing_until_the_older_key_is_pinned_too():
    msg = _under("K3", "2026-11-05T04:22:10.000Z")
    alone = verify_export(msg, federation_keys=[_pin("K4", _BY_DIGEST)])
    assert not alone.valid
    assert alone.broken_at is not None and "linked: false" in str(alone.broken_at.detail)
    both = [_pin("K4", _BY_DIGEST), _pin("K3")]
    assert verify_export(msg, federation_keys=both).valid
    assert verify_export(_under("K1", "2026-11-05T04:22:02.000Z"), federation_keys=both).valid


def test_an_altered_foreign_or_unlinked_history_is_refused_before_anything_is_verified():
    altered = json.loads(json.dumps(_SUCCESSION))
    altered["statements"][1]["payload"] = altered["statements"][1]["payload"].replace("04:22:03", "04:21:03")
    # A statement that does not verify takes no part, so what rests on it is not trusted.
    whole = build_federation_key_registry([_pin("K3", _SUCCESSION)])[_HUB]
    try:
        with_altered = build_federation_key_registry([_pin("K3", altered)])
    except FederationKeyHistoryError as err:
        assert err.code == "FEDERATION_KEY_HISTORY_INVALID"
        assert "do not verify and take no part" in str(err)
    else:
        assert len(with_altered[_HUB]) < len(whole)
    with pytest.raises(FederationKeyHistoryError, match="key history of hub"):
        build_federation_key_registry([{**_pin("K3", _SUCCESSION), "hubId": "another-hub"}])
    with pytest.raises(TypeError, match=r"no key pinned for hub .* is a key the history given for it admits"):
        build_federation_key_registry([{"hubId": _HUB, "publicKey": _spki(STRANGER), "history": _SUCCESSION}])
    with pytest.raises(FederationKeyHistoryError):
        build_federation_key_registry([{"hubId": _HUB, "publicKey": _spki(STRANGER), "history": _SUCCESSION}])


def test_a_message_is_placed_by_its_signed_timestamp_and_an_edited_created_at_moves_nothing():
    for created_at in ("2026-11-05T04:22:01.000Z", "2026-11-05T04:22:20.000Z"):
        r = verify_export(_under("K2", "2026-11-05T04:22:05.000Z", created_at), federation_keys=[_pin("K3", _SUCCESSION)])
        assert r.valid
        assert (r.federation_wire.verified, r.federation_wire.after_retirement) == (1, 0)


def test_a_timestamp_that_is_not_rfc3339_cannot_be_placed_in_a_window():
    r = verify_export(_under("K2", "Thu, 05 Nov 2026 04:22:05 GMT"), federation_keys=[_pin("K3", _SUCCESSION)])
    assert not r.valid
    assert r.broken_at is not None and "not an RFC 3339 instant" in str(r.broken_at.detail)


def test_a_pin_the_history_does_not_list_sits_beside_it_and_is_trusted_on_its_own():
    pins = [_pin("K3", _SUCCESSION), {"hubId": _HUB, "publicKey": _spki(STRANGER)}]
    stranger_msg = _under("", "2026-11-05T04:21:00.000Z", key=STRANGER)
    r = verify_export(stranger_msg, federation_keys=pins)
    assert r.valid and r.federation_wire.verified == 1
    assert verify_export(_under("K1", "2026-11-05T04:22:02.000Z"), federation_keys=pins).valid
    assert not verify_export(stranger_msg, federation_keys=[pins[0]]).valid


def test_a_hub_whose_pins_the_history_lists_none_of_is_refused_naming_each_pin():
    with pytest.raises(TypeError, match=r"federation_keys\[0\] \([0-9a-f]{16}\), federation_keys\[1\] \([0-9a-f]{16}\)"):
        build_federation_key_registry(
            [{"hubId": _HUB, "publicKey": _spki(STRANGER), "history": _SUCCESSION}, _pin("K4")]
        )


def test_the_cli_takes_a_history_file_beside_the_key_for_its_hub(capsys: pytest.CaptureFixture[str]):
    import tempfile

    from agledger.verify.cli import run_cli as run

    history = os.path.join(_FIXTURES, "succession.json")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "export.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(_under("K1", "2026-11-05T04:22:05.000Z"), fh)
        pin = f"{_HUB}={_FED_KEYS['K3']['publicKey']}"
        assert run([path, "--federation-key", pin, "--federation-key-history", history, "-f", "json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["federationWire"] == {"present": 1, "verified": 1, "failed": 0, "afterRetirement": 0}
        assert run([path, "--federation-key", pin, "--federation-key-history", history]) == 0
        capsys.readouterr()
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(_under("K1", "2026-11-05T04:27:03.324Z"), fh)
        assert run([path, "--federation-key", pin, "--federation-key-history", history]) == 1
        assert "retired at 2026-11-05T04:22:03.323630Z" in capsys.readouterr().out
        assert run([path, "--federation-key-history", history]) == 2
        assert "no --federation-key names that hub" in capsys.readouterr().err


def _write_dump(directory: str, export: dict[str, Any]) -> str:
    """The export's one entry as a dump directory signed by the same vault key."""
    entry = export["entries"][0]
    row = {
        "id": "entry-1",
        "record_id": entry["recordId"],
        "chain_key": entry["recordId"],
        "entry_type": entry["entryType"],
        "payload": entry["payload"],
        "payload_hash": entry["integrity"]["payloadHash"],
        "previous_hash": None,
        "chain_position": 1,
        "cose_sign1": entry["integrity"]["coseSign1"],
        "signing_key_id": KEY_ID,
        "created_at": "2026-11-05T05:00:00.000Z",
    }
    key = {
        "key_id": KEY_ID,
        "public_key": _spki(VAULT),
        "algorithm": "Ed25519",
        "status": "active",
        "activated_at": "2026-01-01T00:00:00.000Z",
        "retired_at": None,
        "retired_by": None,
    }
    rows = {
        "audit_vault.ndjson": [row],
        "vault_signing_keys.ndjson": [key],
        "vault_checkpoints.ndjson": [],
        "org_admin_reads.ndjson": [],
        "org_admin_reads_checkpoints.ndjson": [],
        "vault_key_statements.ndjson": [],
    }
    for name, items in rows.items():
        with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(item) + "\n" for item in items))
    return directory


def test_the_cli_fails_a_message_signed_after_its_key_retired_unless_allow_after_retirement_is_given(
    capsys: pytest.CaptureFixture[str],
):
    import tempfile

    from agledger.verify.cli import parse_args, run_cli as run

    assert parse_args(["x"]).allow_after_retirement is False
    assert parse_args(["x", "--allow-after-retirement"]).allow_after_retirement is True

    history = os.path.join(_FIXTURES, "succession.json")
    pin = ["--federation-key", f"{_HUB}={_FED_KEYS['K3']['publicKey']}", "--federation-key-history", history, "-f", "json"]
    late = _under("K1", "2026-11-05T04:27:03.324Z")
    with tempfile.TemporaryDirectory() as d:
        export_path = os.path.join(d, "export.json")
        with open(export_path, "w", encoding="utf-8") as fh:
            json.dump(late, fh)
        dump_dir = os.path.join(d, "dump")
        os.mkdir(dump_dir)
        _write_dump(dump_dir, late)

        # An /audit-export file.
        assert run([export_path, *pin]) == 1
        failed = json.loads(capsys.readouterr().out)
        assert failed["brokenAt"]["code"] == "CHAIN_FEDERATION_WIRE_INVALID"
        assert "--allow-after-retirement" in failed["brokenAt"]["detail"]
        assert run([export_path, *pin, "--allow-after-retirement"]) == 0
        counted = json.loads(capsys.readouterr().out)
        assert counted["federationWire"] == {"present": 1, "verified": 1, "failed": 0, "afterRetirement": 1}

        # A dump directory.
        assert run([dump_dir, *pin]) == 1
        failed = json.loads(capsys.readouterr().out)
        found = [f for f in failed["vault"]["failures"] if f["code"] == "CHAIN_FEDERATION_WIRE_INVALID"]
        assert found and "--allow-after-retirement" in found[0]["message"]
        assert run([dump_dir, *pin, "--allow-after-retirement"]) == 0
        counted = json.loads(capsys.readouterr().out)
        assert counted["vault"]["federationWire"] == {"present": 1, "verified": 1, "failed": 0, "afterRetirement": 1}


# --- a projection held under a fresh local id ---------------------------------
# The sender named WIRE_ID; the receiver already held it, so the projection
# lives under RECORD_ID and its entries sign ``origin``. The sealed body keeps
# the id the sender named.
WIRE_ID = "0199a8f0-0000-7000-8000-0000000000bb"
WIRE_BODY: dict[str, Any] = {**BODY, "recordId": WIRE_ID}


def test_origin_naming_the_sender_and_the_sealed_record_id_verifies():
    exp = _export(_projection(_sealed(SENDER, WIRE_BODY), origin={"peerHubId": SENDER_HUB, "recordId": WIRE_ID}))
    result = verify_export(exp, federation_keys={SENDER_HUB: _spki(SENDER)})
    assert result.broken_at is None
    assert result.valid


def test_origin_naming_the_entrys_own_record_verifies():
    exp = _export(_projection(_sealed(SENDER, BODY), origin={"peerHubId": SENDER_HUB, "recordId": RECORD_ID}))
    assert verify_export(exp).valid


def test_origin_naming_another_record_than_the_sealed_one_fails():
    exp = _export(_projection(_sealed(SENDER, WIRE_BODY), origin={"peerHubId": SENDER_HUB, "recordId": RECORD_ID}))
    result = verify_export(exp)
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"
    assert f"Entry origin names record {RECORD_ID}, the sealed message names record {WIRE_ID}" in (
        result.broken_at.detail or ""
    )


def test_origin_naming_another_sender_fails():
    exp = _export(_projection(_sealed(SENDER, WIRE_BODY), origin={"peerHubId": "hub-other", "recordId": WIRE_ID}))
    result = verify_export(exp)
    assert result.broken_at is not None
    assert "Entry origin names peer hub-other" in (result.broken_at.detail or "")


def test_without_origin_a_sealed_message_naming_another_record_fails():
    result = verify_export(_export(_projection(_sealed(SENDER, WIRE_BODY))))
    assert result.broken_at is not None
    assert f"Entry is on record {RECORD_ID}, the sealed message names record {WIRE_ID}" in (
        result.broken_at.detail or ""
    )


@pytest.mark.parametrize("origin", ["hub-sender", [SENDER_HUB, WIRE_ID], {"peerHubId": SENDER_HUB}])
def test_an_origin_that_is_not_an_object_naming_both_fields_fails(origin: object):
    result = verify_export(_export(_projection(_sealed(SENDER, WIRE_BODY), origin=origin)))
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"


# --- a message sealed under an ML-DSA-87 or ES384 federation key ------------

P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)
PQ_HUB = "hub-pq"


def _raw_sign(key: TestKey, text: str) -> bytes:
    """Sign as a Server from 4.0.0 does: the key's own algorithm, ES384 as low-S r||s."""
    data = text.encode()
    if key.alg != "ES384":
        return key.private_key.sign(data)
    r, s = decode_dss_signature(key.private_key.sign(data, ec.ECDSA(SHA384())))
    if s > P384_ORDER // 2:
        s = P384_ORDER - s
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _spell(key: TestKey, text: str) -> str:
    raw = _raw_sign(key, text)
    return raw.hex() if key.alg == "Ed25519" else _b64url(raw)


def _export_sealed_by(key: TestKey, signature: Callable[[dict[str, Any]], str] | None = None) -> dict[str, Any]:
    wire = _sealed(SENDER, BODY, senderHubId=PQ_HUB, senderPublicKey=key.public_key)
    wire["signature"] = signature(wire) if signature else _spell(key, federation_sign_input(wire))
    return _export(_projection(wire, peerHubId=PQ_HUB))


def _check(key: TestKey, signature: Callable[[dict[str, Any]], str] | None = None) -> VerifyExportResult:
    return verify_export(_export_sealed_by(key, signature), federation_keys={PQ_HUB: key.public_key})


@pytest.mark.parametrize("alg", ["ML-DSA-87", "ES384"])
def test_verifies_a_base64url_signature_under(alg: Alg):
    r = _check(make_key(alg))
    assert r.valid
    w = r.federation_wire
    assert (w.present, w.verified, w.failed) == (1, 1, 0)


@pytest.mark.parametrize(
    "spelled",
    [
        pytest.param(lambda key: lambda w: _raw_sign(key, federation_sign_input(w)).hex(), id="hex"),
        pytest.param(
            lambda key: lambda w: base64.b64encode(_raw_sign(key, federation_sign_input(w))).decode(),
            id="padded base64",
        ),
        pytest.param(
            lambda key: lambda w: _spell(key, federation_sign_input(w)) + "A", id="base64url with a trailing character"
        ),
    ],
)
def test_refuses_a_signature_spelled_as(spelled: Callable[[TestKey], Callable[[dict[str, Any]], str]]):
    key = make_key("ML-DSA-87")
    r = _check(key, spelled(key))
    assert not r.valid
    assert r.broken_at is not None
    assert r.broken_at.code == "CHAIN_FEDERATION_WIRE_INVALID"
    assert "4627 bytes of base64url without padding" in (r.broken_at.detail or "")


def test_refuses_an_es384_signature_in_its_high_s_form_which_verifies_as_ecdsa_and_is_not_the_form_a_server_signs():
    key = make_key("ES384")

    def high_s(w: dict[str, Any]) -> str:
        raw = _raw_sign(key, federation_sign_input(w))
        s = int.from_bytes(raw[48:], "big")
        return _b64url(raw[:48] + (P384_ORDER - s).to_bytes(48, "big"))

    r = _check(key, high_s)
    assert not r.valid
    assert r.broken_at is not None and "low S" in (r.broken_at.detail or "")


def test_refuses_a_base64url_signature_under_an_ed25519_key():
    wire = {**_sealed(SENDER, BODY), "signature": _b64url(bytes(64))}
    r = verify_export(_export(_projection(wire)), federation_keys={SENDER_HUB: _spki(SENDER)})
    assert r.broken_at is not None and "64 bytes of hex" in (r.broken_at.detail or "")


def test_a_signature_by_another_key_of_the_same_algorithm_does_not_verify():
    key = make_key("ML-DSA-87")
    other = make_key("ML-DSA-87")
    r = _check(key, lambda w: _spell(other, federation_sign_input(w)))
    assert r.broken_at is not None and "does not verify" in (r.broken_at.detail or "")


def test_takes_ml_dsa_87_and_es384_keys_as_pins_and_no_other():
    for alg in ("ML-DSA-87", "ES384"):
        key = make_key(alg)  # type: ignore[arg-type]
        assert normalize_federation_key(key.public_key) == key.public_key
    assert normalize_federation_key(make_key("ML-DSA-65").public_key) is None
    assert normalize_federation_key(make_key("ES256").public_key) is None


# with a key history that crosses algorithms

_OLD = make_key("Ed25519")
_NEXT = make_key("ML-DSA-87")
_HANDOVER = "2026-12-01T00:00:00.000000Z"
_DOMAIN = "agledger.federation.key-statement.v1"


def _digest_of(key: TestKey) -> str:
    return hashlib.sha256(base64.b64decode(key.public_key)).hexdigest()


def _statement_of(payload: dict[str, Any], subject: TestKey, predecessor: TestKey | None, sid: str) -> dict[str, Any]:
    text = canonicalize_json(payload)
    return {
        "id": sid,
        "kind": payload["typ"],
        "payload": text,
        "subjectSignature": _spell(subject, f"{_DOMAIN}:{text}"),
        "predecessorSignature": None if predecessor is None else _spell(predecessor, f"{_DOMAIN}:{text}"),
    }


_CROSS_HISTORY: dict[str, Any] = {
    "hubId": PQ_HUB,
    "statementDomain": _DOMAIN,
    "statements": [
        _statement_of(
            {
                "typ": "genesis",
                "hubId": PQ_HUB,
                "subject": {"publicKey": _OLD.public_key, "spkiSha256": _digest_of(_OLD), "activatedAt": None},
            },
            _OLD,
            None,
            "s1",
        ),
        _statement_of(
            {
                "typ": "succession",
                "hubId": PQ_HUB,
                "subject": {"publicKey": _NEXT.public_key, "spkiSha256": _digest_of(_NEXT), "activatedAt": _HANDOVER},
                "predecessor": {"publicKey": _OLD.public_key, "spkiSha256": _digest_of(_OLD), "retiredAt": _HANDOVER},
            },
            _NEXT,
            _OLD,
            "s2",
        ),
    ],
}


def test_links_an_ed25519_key_to_its_ml_dsa_87_successor_the_old_half_signs_in_hex_the_new_in_base64url():
    keys = build_federation_key_registry([{"hubId": PQ_HUB, "publicKey": _NEXT.public_key, "history": _CROSS_HISTORY}])[
        PQ_HUB
    ]
    assert sorted(k.public_key for k in keys) == sorted([_OLD.public_key, _NEXT.public_key])
    old = next(k for k in keys if k.public_key == _OLD.public_key)
    assert old.retired_at == _HANDOVER


def test_verifies_a_hex_signed_message_from_before_the_handover_under_the_pin_on_the_new_key():
    wire = _sealed(_OLD.private_key, BODY, senderHubId=PQ_HUB, timestamp="2026-11-20T00:00:00.000Z")
    wire["signature"] = _spell(_OLD, federation_sign_input(wire))
    r = verify_export(
        _export(_projection(wire, peerHubId=PQ_HUB)),
        federation_keys=[{"hubId": PQ_HUB, "publicKey": _NEXT.public_key, "history": _CROSS_HISTORY}],
    )
    assert r.valid
    assert r.federation_wire.verified == 1


def test_refuses_a_history_whose_ml_dsa_87_half_is_spelled_in_hex():
    altered = copy.deepcopy(_CROSS_HISTORY)
    sig: str = altered["statements"][1]["subjectSignature"]
    altered["statements"][1]["subjectSignature"] = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)).hex()
    with pytest.raises(TypeError, match="subjectSignature does not verify"):
        build_federation_key_registry([{"hubId": PQ_HUB, "publicKey": _NEXT.public_key, "history": altered}])


# --- signatures a Server before 4.0.0 returned to its peer ---

_ED_KEY = Ed25519PrivateKey.generate()
_ED_SPKI = base64.b64encode(_ED_KEY.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()
_CLAIM: dict[str, Any] = {
    "recordId": "r1", "outcome": "accept", "recommendation": "SETTLE", "outcomeHash": "ab" * 32,
    "state": "FULFILLED", "performerHubId": "hub-b", "validUntil": "2026-11-01T00:00:00.000Z",
}


def _ed_hex(text: str) -> str:
    return _ED_KEY.sign(text.encode("utf-8")).hex()


def test_an_ed25519_counter_signature_in_hex_verifies_and_an_edited_claim_or_signature_fails() -> None:
    sig = _ed_hex(f"agledger.federation.co-sign.v1:{canonicalize_json(_CLAIM)}")
    ok = verify_federation_co_sign({"claim": _CLAIM, "counterSignature": sig, "signerPublicKey": _ED_SPKI})
    assert ok.state == "ok"
    edited = verify_federation_co_sign(
        {"claim": {**_CLAIM, "outcome": "reject"}, "counterSignature": sig, "signerPublicKey": _ED_SPKI}
    )
    assert (edited.state, edited.code) == ("invalid", "FEDERATION_SIGNATURE_INVALID")
    flipped = ("1" if sig[0] == "0" else "0") + sig[1:]
    assert verify_federation_co_sign(
        {"claim": _CLAIM, "counterSignature": flipped, "signerPublicKey": _ED_SPKI}
    ).state == "invalid"
    # The one spelling under an Ed25519 key is hex: base64url of the same bytes is refused.
    b64url = base64.urlsafe_b64encode(bytes.fromhex(sig)).decode().rstrip("=")
    assert verify_federation_co_sign(
        {"claim": _CLAIM, "counterSignature": b64url, "signerPublicKey": _ED_SPKI}
    ).state == "invalid"


def test_an_ed25519_acknowledgement_in_hex_verifies_and_not_as_another_kind() -> None:
    ack: dict[str, Any] = {"kind": "ack", "recordId": "r1", "value": "FULFILLED", "serverTimestamp": "2026-11-01T00:00:00.000Z"}
    sig = _ed_hex("agledger.federation.ack.v1:ack:r1:FULFILLED:2026-11-01T00:00:00.000Z")
    assert verify_federation_ack({**ack, "serverSignature": sig, "signerPublicKey": _ED_SPKI}).state == "ok"
    other = verify_federation_ack({**ack, "kind": "signal", "serverSignature": sig, "signerPublicKey": _ED_SPKI})
    assert (other.state, other.code) == ("invalid", "FEDERATION_SIGNATURE_INVALID")
