"""When a row with no signing key is a break, and when it is reduced coverage.

The engine grades an entry whose ``signingKeyId`` is null as ``signature_missing``
when either:

  1. an earlier entry in the same chain names a signing key, whatever that
     entry's own verdict; or
  2. its ``createdAt`` is at or after the earliest ``activatedAt`` across the
     whole signing key set, retired keys included.

Anything else stays a ``skipped`` signature. The same instant turns an unsigned
vault checkpoint into ``checkpoint_unsigned``, and on the cross-party read log
an unsigned leaf (sentinel kid ``0000000000000000``) or tree head into
``leaf_signature_missing`` / ``checkpoint_unsigned``. The verifier codes are
CHAIN_ENTRY_UNSIGNED, CHECKPOINT_UNSIGNED, TENANT_READ_LEAF_UNSIGNED and
TENANT_CHECKPOINT_UNSIGNED.

The cases are ported one for one from verify-core's ``unsigned-entry.test.ts``
so the two suites pin the same behaviour; the dump side is in
``test_verify_dump_unsigned.py``. Every fixture is a mutation of a real corpus
vector: ``valid.json`` (signed with a key activated before its entries were
written) and ``unsigned.json`` (written before any key was registered).
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import cbor2
import pytest

from agledger.verify import load_dump, verify_export
from agledger.verify.types import Dump
from agledger.verify.verify_dump import verify_vault_chains
from agledger.verify.verify_export import (
    KeyCache,
    RegisteredKey,
    earliest_key_activation,
    written_while_signing,
)

CONFORMANCE = Path(__file__).resolve().parent.parent / "testdata" / "conformance"


def _load(rel: str) -> Any:
    return json.loads((CONFORMANCE / rel).read_text())


def _oob_keys() -> dict[str, str]:
    return cast("dict[str, str]", _load("export/keys-oob.json"))


def _real_window() -> tuple[str, dict[str, Any]]:
    """The single real key window valid.json carries, and its key id."""
    windows: dict[str, dict[str, Any]] = _load("export/valid.json")["exportMetadata"]["signingKeyWindows"]
    key_id, window = next(iter(windows.items()))
    return key_id, window


def _valid_all_nulled() -> dict[str, Any]:
    """valid.json with every entry's signingKeyId nulled: a chain written after
    activation with no key."""
    exp = _load("export/valid.json")
    for e in exp["entries"]:
        e["integrity"]["signingKeyId"] = None
    return exp


def _shift_ms(iso: str, ms: int) -> str:
    moved = datetime.fromisoformat(iso) + timedelta(milliseconds=ms)
    return moved.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# --- rule 1: an unsigned entry after a signed one ---------------------------


def test_rule1_fails_at_the_unsigned_position_with_no_key_window_anywhere() -> None:
    exp = _load("export/valid.json")
    # Strip every activation time so only the signed-before half can fire.
    del exp["exportMetadata"]["signingKeyWindows"]
    exp["entries"][1]["integrity"]["signingKeyId"] = None
    result = verify_export(exp, public_keys=_oob_keys())
    assert result.valid is False
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (2, "CHAIN_ENTRY_UNSIGNED")
    assert result.broken_at.detail == (
        "Entry has no signingKeyId but follows a signed entry in the same chain."
    )
    first, second = result.entries[0], result.entries[1]
    assert (first.position, first.valid, first.signature) == (1, True, "ok")
    assert (second.position, second.valid, second.signature) == (2, False, "not-checked")
    assert result.optional_checks["key_temporal"] == "skipped_no_input"


def test_rule1_fires_on_the_tip_entry_the_shape_a_keyless_writer_leaves() -> None:
    exp = _load("export/valid.json")
    del exp["exportMetadata"]["signingKeyWindows"]
    exp["entries"][-1]["integrity"]["signingKeyId"] = None
    result = verify_export(exp)
    n = len(exp["entries"])
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (n, "CHAIN_ENTRY_UNSIGNED")
    assert result.verified_entries == n - 1


def test_rule1_counts_an_earlier_entry_that_names_a_key_even_when_it_failed() -> None:
    # Entry 1 names a key it cannot resolve (CHAIN_SIGNATURE_MISSING_KEY); it
    # still says the chain was being signed, so entry 2 unsigned is a break.
    exp = _load("export/valid.json")
    del exp["exportMetadata"]["signingKeyWindows"]
    exp["exportMetadata"]["signingPublicKeys"] = {}
    exp["entries"][1]["integrity"]["signingKeyId"] = None
    result = verify_export(exp)
    assert [(e.position, e.code) for e in result.entries[:2]] == [
        (1, "CHAIN_SIGNATURE_MISSING_KEY"),
        (2, "CHAIN_ENTRY_UNSIGNED"),
    ]


# --- rule 2: an unsigned entry written once the install signs ---------------


def test_rule2_an_all_unsigned_chain_with_no_keys_is_reduced_coverage() -> None:
    exp = _load("export/unsigned.json")
    assert exp["exportMetadata"]["signingKeyWindows"] == {}
    result = verify_export(exp)
    assert result.valid is True
    cov = result.signature_coverage
    assert (cov.signed, cov.unsigned, cov.skipped) == (0, 0, 3)


def test_rule2_caller_keys_without_activated_at_inherit_the_export_window() -> None:
    result = verify_export(_valid_all_nulled(), public_keys=_oob_keys())
    # valid.json's own export window still applies: the caller keys inherit it.
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_ENTRY_UNSIGNED"

    no_windows = _valid_all_nulled()
    del no_windows["exportMetadata"]["signingKeyWindows"]
    bare = verify_export(no_windows, public_keys=_oob_keys())
    assert bare.valid is True
    assert bare.signature_coverage.skipped == len(no_windows["entries"])


def test_rule2_an_entry_written_before_the_earliest_activation_is_not_a_break() -> None:
    exp = _load("export/unsigned.json")
    key_id, window = _real_window()
    # The generator writes this chain before registering the key valid.json
    # was signed with, so the real window postdates every entry here.
    for e in exp["entries"]:
        assert e["createdAt"] < window["activatedAt"]
    exp["exportMetadata"]["signingKeyWindows"] = {key_id: window}
    result = verify_export(exp)
    assert result.valid is True
    assert result.signature_coverage.skipped == 3


def test_rule2_counts_a_key_that_is_already_retired() -> None:
    exp = _valid_all_nulled()
    key_id, window = _real_window()
    # The only key in the set was retired before the first entry was written.
    retired_at = _shift_ms(window["activatedAt"], 1)
    assert exp["entries"][0]["createdAt"] > retired_at
    exp["exportMetadata"]["signingKeyWindows"] = {
        key_id: {"activatedAt": window["activatedAt"], "retiredAt": retired_at}
    }
    result = verify_export(exp)
    assert result.valid is False
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")
    assert result.broken_at.detail == (
        f"Entry has no signingKeyId but was written {exp['entries'][0]['createdAt']}, "
        f"at or after the earliest signing key activation {window['activatedAt']}."
    )


def test_rule2_counts_a_window_for_a_key_the_export_carries_no_public_key_for() -> None:
    exp = _valid_all_nulled()
    key_id, window = _real_window()
    exp["exportMetadata"]["signingPublicKeys"] = {}
    exp["exportMetadata"]["signingKeyWindows"] = {
        key_id: {"activatedAt": window["activatedAt"], "retiredAt": _shift_ms(window["activatedAt"], 1)}
    }
    result = verify_export(exp)
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")


def test_rule2_takes_the_earliest_activation_across_several_keys() -> None:
    exp = _valid_all_nulled()
    created = exp["entries"][0]["createdAt"]
    exp["exportMetadata"]["signingKeyWindows"] = {
        "later": {"activatedAt": _shift_ms(created, 60_000), "retiredAt": None},
        "earlier": {"activatedAt": _shift_ms(created, -60_000), "retiredAt": _shift_ms(created, -30_000)},
    }
    result = verify_export(exp)
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")


def test_rule2_is_inclusive_at_the_activation_instant_and_silent_one_ms_before() -> None:
    created = _valid_all_nulled()["entries"][0]["createdAt"]

    at = _valid_all_nulled()
    at["entries"] = at["entries"][:1]
    at["exportMetadata"]["totalEntries"] = 1
    at["exportMetadata"]["signingKeyWindows"] = {"k": {"activatedAt": created, "retiredAt": None}}
    at_result = verify_export(at)
    assert at_result.broken_at is not None
    assert (at_result.broken_at.position, at_result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")

    before = _valid_all_nulled()
    before["entries"] = before["entries"][:1]
    before["exportMetadata"]["totalEntries"] = 1
    # The coverage fields describe the chain the export carries.
    if isinstance(before["exportMetadata"].get("checkpointEvidence"), dict):
        before["exportMetadata"]["checkpointEvidence"].update(lastEntryPosition=1, uncoveredEntries=1)
    before["exportMetadata"]["signingKeyWindows"] = {
        "k": {"activatedAt": _shift_ms(created, 1), "retiredAt": None}
    }
    assert verify_export(before).valid is True


def test_rule2_compares_at_millisecond_resolution_as_the_ts_verifier_does() -> None:
    # Date.parse truncates to the millisecond, so an activation 0.4 ms after
    # the write reads as the same instant there, and must here too.
    exp = _valid_all_nulled()
    exp["entries"] = exp["entries"][:1]
    created = exp["entries"][0]["createdAt"]
    assert created.endswith("Z") and len(created.split(".")[1]) == 4
    exp["entries"][0]["createdAt"] = created[:-1] + "1Z"
    exp["exportMetadata"]["signingKeyWindows"] = {"k": {"activatedAt": created[:-1] + "5Z", "retiredAt": None}}
    result = verify_export(exp)
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_ENTRY_UNSIGNED"


def test_rule2_reads_caller_supplied_activated_at_when_the_export_carries_no_windows() -> None:
    exp = _valid_all_nulled()
    del exp["exportMetadata"]["signingKeyWindows"]
    key_id, window = _real_window()
    spki = _oob_keys()[key_id]
    result = verify_export(
        exp,
        public_keys=[
            {
                "keyId": key_id,
                "publicKey": spki,
                "activatedAt": window["activatedAt"],
                "retiredAt": _shift_ms(window["activatedAt"], 1),
            }
        ],
    )
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")


def test_rule2_reads_the_window_off_a_verification_key_model() -> None:
    # The natural caller shape: the .data list of client.verification_keys.list().
    from agledger.types import VerificationKey

    exp = _valid_all_nulled()
    del exp["exportMetadata"]["signingKeyWindows"]
    key_id, window = _real_window()
    model = VerificationKey.model_validate(
        {
            "keyId": key_id,
            "algorithm": "Ed25519",
            "publicKey": _oob_keys()[key_id],
            "status": "active",
            "activatedAt": window["activatedAt"],
            "retiredAt": None,
            "statements": [],
        }
    )
    result = verify_export(exp, public_keys=[model])
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_ENTRY_UNSIGNED"


def test_rule2_prefers_the_callers_window_for_a_key_over_the_exports() -> None:
    exp = _valid_all_nulled()
    key_id, _ = _real_window()
    last_created = exp["entries"][-1]["createdAt"]
    spki = _oob_keys()[key_id]
    result = verify_export(
        exp,
        public_keys=[
            {"keyId": key_id, "publicKey": spki, "activatedAt": _shift_ms(last_created, 1), "retiredAt": None}
        ],
    )
    assert result.valid is True


@pytest.mark.parametrize("blank", ["drop", None, "garbage"])
def test_an_unsigned_entry_with_no_created_at_fails_closed(blank: str | None) -> None:
    exp = _valid_all_nulled()
    for e in exp["entries"]:
        if blank == "drop":
            del e["createdAt"]
        else:
            e["createdAt"] = blank
    result = verify_export(exp)
    assert result.valid is False
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_MALFORMED_ENTRY")
    assert result.broken_at.detail == (
        "Entry has no signingKeyId and no parseable createdAt, so it cannot be placed before "
        f"the earliest signing key activation {_real_window()[1]['activatedAt']}."
    )


def test_with_no_instant_from_which_the_install_signs_an_unsigned_entry_needs_no_created_at() -> None:
    exp = _valid_all_nulled()
    del exp["exportMetadata"]["signingKeyWindows"]
    for e in exp["entries"]:
        del e["createdAt"]
    assert verify_export(exp).valid is True


def test_rule2_ignores_a_key_with_an_unparseable_activation() -> None:
    exp = _valid_all_nulled()
    exp["exportMetadata"]["signingKeyWindows"] = {"k": {"activatedAt": "not a time", "retiredAt": None}}
    assert verify_export(exp).valid is True


# --- ordering against the key policy ----------------------------------------


def test_the_unsigned_break_is_reported_ahead_of_the_key_policy() -> None:
    exp = _valid_all_nulled()
    key_id, _ = _real_window()
    result = verify_export(exp, require_key_id=key_id)
    assert result.broken_at is not None
    assert (result.broken_at.position, result.broken_at.code) == (1, "CHAIN_ENTRY_UNSIGNED")

    oob = verify_export(_valid_all_nulled(), public_keys=_oob_keys(), require_supplied_keys=True)
    assert oob.broken_at is not None
    assert oob.broken_at.code == "CHAIN_ENTRY_UNSIGNED"


# --- a tamper finding on an unsigned entry keeps its own code ---------------

_STRUCTURAL = {
    "CHAIN_POSITION_GAP",
    "CHAIN_GENESIS_INVALID",
    "CHAIN_LINK_BROKEN",
    "CHAIN_HASH_MISMATCH",
    "CHAIN_MALFORMED_ENTRY",
    "CHAIN_COSE_DECODE_FAILED",
    "CHAIN_COSE_HEADER_MISMATCH",
    "CHAIN_PAYLOAD_BINDING_MISMATCH",
    "CHAIN_ACTOR_ATTRIBUTION_MISMATCH",
    "CHAIN_OIDC_ACTOR_MISMATCH",
}
_STRUCTURAL_VECTORS = [
    v
    for v in _load("manifest-export.json")["vectors"]
    if v["expect"] == "fail" and v.get("failureCode") in _STRUCTURAL
]


def test_the_structural_vectors_are_covered() -> None:
    assert len(_STRUCTURAL_VECTORS) >= 8


@pytest.mark.parametrize(
    "vector", _STRUCTURAL_VECTORS, ids=[f"{v['file']}:{v['failureCode']}" for v in _STRUCTURAL_VECTORS]
)
def test_a_structural_finding_keeps_its_code_with_the_key_id_nulled(vector: dict[str, Any]) -> None:
    exp = _load(vector["file"])
    at = vector.get("brokenAt", 1)
    # Signed entries precede it, so both halves of the rule would fire here if
    # the grading ran ahead of the structural checks.
    nulled = 0
    for e in exp["entries"]:
        if e.get("chainPosition", e.get("position")) == at and e.get("integrity"):
            e["integrity"]["signingKeyId"] = None
            nulled += 1
    assert nulled > 0
    result = verify_export(exp)
    assert result.broken_at is not None
    assert result.broken_at.code == vector["failureCode"]
    if "brokenAt" in vector:
        assert result.broken_at.position == vector["brokenAt"]


# --- a zeroed signature under a named key -----------------------------------


def _zero_signature_export() -> dict[str, Any]:
    """valid.json's first entry alone, its signature slot zeroed and its hash
    recomputed: an entry that names a key but carries no signature."""
    exp = _load("export/valid.json")
    entry = exp["entries"][0]
    tagged = cbor2.loads(base64.b64decode(entry["integrity"]["coseSign1"]))
    protected, unprotected, payload, signature = tagged.value
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, bytes(len(signature))]))
    entry["integrity"]["coseSign1"] = base64.b64encode(envelope).decode()
    entry["integrity"]["payloadHash"] = hashlib.sha256(envelope).hexdigest()
    exp["entries"] = [entry]
    return exp


@pytest.mark.parametrize("policy", ["none", "require_key_id", "require_supplied_keys"])
def test_a_zeroed_signature_under_a_named_key_fails_signature_invalid(policy: str) -> None:
    exp = _zero_signature_export()
    key_id = exp["entries"][0]["integrity"]["signingKeyId"]
    kwargs: dict[str, Any] = {"public_keys": _oob_keys()}
    if policy == "require_key_id":
        kwargs["require_key_id"] = key_id
    elif policy == "require_supplied_keys":
        kwargs["require_supplied_keys"] = True
    result = verify_export(exp, **kwargs)
    assert result.valid is False
    assert result.broken_at is not None
    assert result.broken_at.code == "CHAIN_SIGNATURE_INVALID"
    assert result.broken_at.detail == (
        f"Entry claims signingKeyId={key_id} but carries an all-zero signature."
    )
    assert result.entries[0].signature == "invalid"
    cov = result.signature_coverage
    assert (cov.signed, cov.unsigned, cov.skipped) == (0, 0, 0)


# --- the walk's instant, given directly ---------------------------------------


def _long_chain(d: Dump) -> list[dict[str, Any]]:
    by_chain: dict[str, list[dict[str, Any]]] = {}
    for row in d.vault_entries:
        by_chain.setdefault(str(row.get("chain_key")), []).append(row)
    return sorted(max(by_chain.values(), key=len), key=lambda r: r["chain_position"])


def test_signing_since_none_switches_off_only_the_time_half() -> None:
    d = load_dump(CONFORMANCE / "dump" / "valid")
    rows = _long_chain(d)
    for row in rows:
        row["signing_key_id"] = None
    registry = KeyCache(
        {k["key_id"]: RegisteredKey(spki_base64=k["public_key"], source="embedded") for k in d.signing_keys},
        signing_since=None,
    )
    assert verify_vault_chains(rows, [], d.signing_keys, registry).failures == []

    rows[0]["signing_key_id"] = d.signing_keys[0]["key_id"]
    report = verify_vault_chains(rows, [], d.signing_keys, registry)
    # Row 1 now names a key, so row 2 fails on the signed-before half.
    assert (2, "CHAIN_ENTRY_UNSIGNED") in [(f.position, f.code) for f in report.failures]


def test_an_unparseable_signing_since_is_refused_rather_than_switching_the_check_off() -> None:
    with pytest.raises(TypeError):
        KeyCache({}, signing_since="soon")


# --- the shared helpers ------------------------------------------------------


def test_earliest_key_activation_takes_the_minimum_and_ignores_unusable_keys() -> None:
    _, window = _real_window()
    assert earliest_key_activation([]) is None
    assert earliest_key_activation([{}, {"activatedAt": None}, {"activatedAt": "not a time"}]) is None
    retired = _shift_ms(window["activatedAt"], -5_000)
    assert (
        earliest_key_activation([{"activatedAt": window["activatedAt"]}, {"activatedAt": retired}, {}])
        == retired
    )
    # The dump spelling reads the same.
    assert earliest_key_activation([{"activated_at": retired}]) == retired


def test_written_while_signing_is_inclusive_and_fails_closed_on_a_row_with_no_time() -> None:
    _, window = _real_window()
    since = window["activatedAt"]
    assert written_while_signing(since, since) is True
    assert written_while_signing(_shift_ms(since, 1), since) is True
    assert written_while_signing(_shift_ms(since, -1), since) is False
    assert written_while_signing(since, None) is False
    assert written_while_signing(since, "garbage") is False
    # Once signing began, a row with no readable time fails closed.
    for blank in (None, "", "garbage", 7):
        assert written_while_signing(blank, since) is True


# --- an unsigned entry is classified by its null signingKeyId ---------------


def _re_encode(cose_sign1: str, alg: int, signature_length: int, previous_hash: str | None) -> str:
    """An unsigned entry's envelope under another header ``alg`` and another
    zero-filled signature length, relinked to ``previous_hash``."""
    protected, unprotected, payload, _sig = cbor2.loads(base64.b64decode(cose_sign1)).value
    header: dict[int, Any] = cbor2.loads(protected)
    header[1] = alg
    header[-65537][2] = None if previous_hash is None else bytes.fromhex(previous_hash)
    envelope = cbor2.CBORTag(18, [cbor2.dumps(header, canonical=True), unprotected, payload, bytes(signature_length)])
    return base64.b64encode(cbor2.dumps(envelope, canonical=True)).decode()


def _unsigned_as(shapes: list[tuple[int, int]]) -> dict[str, Any]:
    """unsigned.json with each entry's envelope under the given ``alg`` and
    sentinel length, hashes relinked."""
    exp = _load("export/unsigned.json")
    previous: str | None = None
    for i, e in enumerate(exp["entries"]):
        alg, length = shapes[min(i, len(shapes) - 1)]
        cose = _re_encode(e["integrity"]["coseSign1"], alg, length, previous)
        payload_hash = hashlib.sha256(base64.b64decode(cose)).hexdigest()
        e["integrity"].update(coseSign1=cose, payloadHash=payload_hash, previousHash=previous)
        previous = payload_hash
    exp["exportMetadata"].pop("checkpointEvidence", None)
    return exp


_OLD, _ML_DSA_87, _ES384 = (-8, 64), (-50, 4627), (-35, 96)


def test_an_ml_dsa_87_shaped_unsigned_entry_is_reduced_coverage() -> None:
    result = verify_export(_unsigned_as([_ML_DSA_87]))
    assert result.valid is True
    assert (result.signature_coverage.signed, result.signature_coverage.skipped) == (0, 3)


def test_one_chain_holds_both_the_ed25519_and_the_ml_dsa_87_shaped_unsigned_entries() -> None:
    result = verify_export(_unsigned_as([_OLD, _ML_DSA_87, _ES384]))
    assert result.valid is True
    assert [e.signature for e in result.entries] == ["skipped", "skipped", "skipped"]


def test_a_zero_filled_signature_is_not_unsigned_when_the_entry_names_a_key() -> None:
    signed = _load("export/valid.json")
    key_id, _ = _real_window()
    exp = _unsigned_as([_ML_DSA_87])
    exp["exportMetadata"]["signingPublicKeys"] = signed["exportMetadata"]["signingPublicKeys"]
    exp["entries"][0]["integrity"]["signingKeyId"] = key_id
    result = verify_export(exp, public_keys=_oob_keys())
    assert result.valid is False
    assert result.broken_at is not None and result.broken_at.position == 1
