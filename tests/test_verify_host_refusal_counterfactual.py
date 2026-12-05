"""The ``unverifiable`` verdict as a counterfactual: a result that is not valid
reads ``unverifiable`` when this host refused signature checks under an
algorithm this build supports, and the same input with the same options
would be valid had exactly those checks verified. Mirrors the verify-core
tests of the same name, on the same FIPS simulation the other unverifiable
tests use."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import cbor2
import pytest

from agledger._runtime_crypto import declared_key_algorithm
from agledger.verify import (
    _host_refusal,
    uncomputable_note,
    unverifiable_detail,
    verify_dump,
    verify_export,
)
from agledger.verify.cli import _format_dump_text, run_cli  # pyright: ignore[reportPrivateUsage]
from agledger.verify.loader import load_dump

from .fips_route_dump import fips_route_dump, write_dump_dir
from .key_statement_helpers import (
    T0,
    T1,
    TestKey,
    ed25519_history_es384_successor,
    make_key,
    ms,
    pub,
    resigned_under,
    statement,
)
from .test_verify_batched_cadence import batched, pins as batched_pins
from .test_verify_history_seal import sealed
from .test_verify_unverifiable_verdict import (  # pyright: ignore[reportPrivateUsage]
    _foreign_spki,
    _load,
    fips_host,
    verify_export_module,
)

__all__ = ["fips_host"]

RETIRED = "2026-12-04T00:00:00.000000Z"
SHAPES: dict[str, Callable[[], tuple[dict[str, Any], str, TestKey, TestKey]]] = {
    "Ed25519 history with a closure": lambda: ed25519_history_es384_successor(retired_at=RETIRED),
    "ES384 entries after the Ed25519 key retired": lambda: ed25519_history_es384_successor(
        retired_at="2026-09-03T00:00:00.000000Z", entries_under="ES384"
    ),
}


def _pin(key: TestKey) -> str:
    return f"sha256:{key.digest}"


@pytest.fixture
def reruns(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Counts the counterfactual reruns, which a capable host must never start."""
    calls: list[int] = []
    real = _host_refusal.assuming_host_refusals_verify

    def counted(*, statements: bool = True) -> Any:
        calls.append(1)
        return real(statements=statements)

    monkeypatch.setattr(_host_refusal, "assuming_host_refusals_verify", counted)
    return calls


def _cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run_cli(argv)
    return code, capsys.readouterr().out


# --- export ---


#: What an unverifiable reading that assumed key statements must never say:
#: those statements were never checked, and a forgery reads the same.
FORBIDDEN = (
    "Nothing was found wrong",
    "with them verified, nothing fails",
    "follow from those checks",
    "NOT tamper evidence",
    "not evidence of tampering",
)


def assert_assumed_statements_said_so(detail: str, anchor: str | None, refused: str = "Ed25519") -> None:
    for phrase in FORBIDDEN:
        assert phrase not in detail
    if anchor is None:
        assert "No trust anchor this host can use was given, so no key was established on this host." in detail
    else:
        assert f"The trust anchor given is an {anchor} key, which this host cannot use" in detail
    assert "No signature here was verified under an established key: the record is neither verified nor refuted, and this is not a pass." in detail
    assert "pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator)" in detail
    assert f"or re-run the verification on a host whose runtime computes {refused}" in detail


@pytest.mark.parametrize("shape", SHAPES)
def test_the_ed25519_pin_alone_whose_own_statements_this_host_refused_is_unverifiable(
    shape: str, fips_host: Any, reruns: list[int]
) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES[shape]()
    r = verify_export(exp, trust_anchors=[_pin(ed25519)])
    assert len(reruns) == 1
    assert not r.valid
    assert "KEY_CLOSURE_INVALID" in [f.code for f in r.key_trust.findings]
    assert "KEY_CLOSURE_INVALID" in r.uncomputable.consequences
    assert r.verdict == "unverifiable"
    # The only anchor is one this host cannot compute: the rerun assumed the
    # key statements too, and the sentence says what that means.
    assert (r.uncomputable.assumed, r.uncomputable.anchor_algorithms) == ("data-and-key-statements", ["Ed25519"])
    detail = unverifiable_detail(r.uncomputable)
    assert_assumed_statements_said_so(detail, "Ed25519")
    assert re.search(
        r"The other findings listed \(.*KEY_CLOSURE_INVALID.*\) rest on key statements this host could not check\.",
        detail,
    )


def test_unpinned_the_rerun_assumed_the_key_statements_and_says_so(fips_host: Any) -> None:
    for shape in SHAPES.values():
        exp, _pin_es, _ed25519, _es384 = shape()
        r = verify_export(exp)
        if r.verdict == "unverifiable":
            assert r.uncomputable.assumed == "data-and-key-statements"
            assert_assumed_statements_said_so(unverifiable_detail(r.uncomputable), None)
    r = verify_export(_load("valid.json"))
    assert r.verdict == "unverifiable"
    assert_assumed_statements_said_so(unverifiable_detail(r.uncomputable), None)


def test_the_es384_entries_after_the_move_read_trusted_under_the_es384_pin_and_both(fips_host: Any) -> None:
    exp, pin, ed25519, _es384 = SHAPES["ES384 entries after the Ed25519 key retired"]()
    for pins in ([pin], [pin, _pin(ed25519)]):
        r = verify_export(exp, trust_anchors=pins)
        assert r.verdict == "trusted"


def two_ed25519_keys_then_es384() -> tuple[dict[str, Any], str, TestKey, TestKey]:
    """A Server that rotated Ed25519 to Ed25519 and then moved to ES384, each
    succession signed by both its keys, one entry under each key. Returns
    (export, ES384 pin, ed1, ed2)."""
    ed1, ed2, es384 = make_key("Ed25519"), make_key("Ed25519"), make_key("ES384")
    t2 = "2026-09-03T00:00:00.000000Z"
    genesis = statement("genesis", ed1, signers=[ed1], activated_at=T0)
    to_ed2 = statement("succession", ed2, endorser=ed1, signers=[ed1, ed2], activated_at=T1)
    to_es384 = statement("succession", es384, endorser=ed2, signers=[ed2, es384], activated_at=t2)
    exp = resigned_under(lambda i: (ed1, ed2, es384)[min(i, 2)])
    m = exp["exportMetadata"]
    m.pop("checkpointEvidence", None)
    m["signingPublicKeys"] = {k.kid: k.public_key for k in (ed1, ed2, es384)}
    m["signingKeyWindows"] = {
        ed1.kid: {"activatedAt": ms(T0), "retiredAt": None},
        ed2.kid: {"activatedAt": ms(T1), "retiredAt": None},
        es384.kid: {"activatedAt": ms(t2), "retiredAt": None},
    }
    m["anchoredFrom"] = _pin(es384)
    m["signingKeyStatements"] = {
        ed1.kid: [pub(genesis, "2026-09-01T00:00:00.000100Z")],
        ed2.kid: [pub(to_ed2, "2026-09-02T00:00:00.000100Z")],
        es384.kid: [pub(to_es384, "2026-09-03T00:00:00.000100Z")],
    }
    return exp, _pin(es384), ed1, ed2


@pytest.mark.parametrize("shape", SHAPES)
def test_genuine_ed25519_history_under_the_es384_pin_alone_assumes_only_data(
    shape: str, fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """From the pinned ES384 key the edge back to the Ed25519 key is carried
    by the ES384 key's own half of the succession, which this host computed,
    so the Ed25519 key is trusted in the rerun and only its entries' refused
    signatures are assumed."""
    exp, pin, ed25519, _es384 = SHAPES[shape]()
    r = verify_export(exp, trust_anchors=[pin])
    if shape.startswith("ES384"):
        assert r.verdict == "trusted"
        return
    assert r.verdict == "unverifiable"
    assert r.key_trust.undecided_key_ids == [ed25519.kid]
    assert (r.uncomputable.assumed, r.uncomputable.consequences) == ("data", [])
    detail = unverifiable_detail(r.uncomputable)
    assert "Every key a signature here was checked under was trusted through signatures this host computed" in detail
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target), "--trust-anchor", pin], capsys)
    assert code == 4
    assert "any other is marked as following from them." in " ".join(out.split())


def test_the_genuine_dump_under_the_es384_pin_alone_assumes_only_data(fips_host: Any) -> None:
    dump, _ed25519, es384 = fips_route_dump()
    report = verify_dump(dump, trust_anchors=[_pin(es384)])
    assert report.verdict == "unverifiable"
    assert report.uncomputable.assumed == "data"


def test_two_ed25519_keys_before_the_es384_key_under_the_es384_pin(fips_host: Any) -> None:
    """Ed1 to Ed2 to ES384, as this verifier reads it today. The ES384 key's
    own half reaches Ed2; the edge back from Ed2 to Ed1 is carried by Ed2's
    half, which this host refused, so even the rerun that assumes data only
    does not reach Ed1. The vouched-key finding then names Ed2's admission,
    whose endorser Ed1 the walk on this host reaches by no computed signature:
    failed. With the Ed1 pin beside it, unverifiable on data alone; unpinned
    or under the Ed1 pin alone, every key statement is assumed."""
    exp, pin, ed1, ed2 = two_ed25519_keys_then_es384()
    r = verify_export(exp, trust_anchors=[pin])
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert r.broken_at.code == "KEY_STATEMENT_INVALID"
    assert r.key_trust.findings[0].key_id == ed2.kid
    assert set(r.key_trust.undecided_key_ids) == {ed1.kid, ed2.kid}
    both = verify_export(exp, trust_anchors=[pin, _pin(ed1)])
    assert (both.verdict, both.uncomputable.assumed) == ("unverifiable", "data")
    for anchors in (None, [_pin(ed1)]):
        r = verify_export(exp, trust_anchors=anchors)
        assert (r.verdict, r.uncomputable.assumed) == ("unverifiable", "data-and-key-statements")


@pytest.mark.parametrize("shape", SHAPES)
def test_both_pins_one_this_host_computes_assume_only_data_signatures(shape: str, fips_host: Any) -> None:
    exp, pin, ed25519, _es384 = SHAPES[shape]()
    r = verify_export(exp, trust_anchors=[pin, _pin(ed25519)])
    if shape.startswith("ES384"):
        assert r.verdict == "trusted"
        return
    assert r.verdict == "unverifiable"
    assert r.uncomputable.assumed == "data"
    assert r.uncomputable.anchor_algorithms == []
    assert r.uncomputable.consequences == []
    detail = unverifiable_detail(r.uncomputable)
    assert (
        "Every key a signature here was checked under was trusted through signatures this host computed; only "
        "signatures over data were left unchecked."
        in detail
    )
    assert "Nothing was found wrong, and the signatures this host refused were never checked, so the chain is neither verified nor refuted." in detail


@pytest.mark.parametrize("shape", SHAPES)
def test_an_altered_entry_hash_beside_them_under_the_ed25519_pin_is_failed(shape: str, fips_host: Any) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES[shape]()
    exp["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
    r = verify_export(exp, trust_anchors=[_pin(ed25519)])
    assert r.verdict == "failed"
    assert r.uncomputable.consequences == []


@pytest.mark.parametrize("shape", SHAPES)
def test_the_signing_key_swapped_for_one_this_build_cannot_compute_under_the_ed25519_pin_is_failed(
    shape: str, fips_host: Any
) -> None:
    exp, _pin_es, ed25519, es384 = SHAPES[shape]()
    signer = es384 if shape.startswith("ES384") else ed25519
    exp["exportMetadata"]["signingPublicKeys"][signer.kid] = _foreign_spki("x25519")
    assert verify_export(exp, trust_anchors=[_pin(ed25519)]).verdict == "failed"


def test_a_failed_result_names_the_first_break_that_is_not_a_could_not_compute_and_keeps_counting_those(
    fips_host: Any,
) -> None:
    exp = _load("valid.json")
    exp["entries"][2]["integrity"]["payloadHash"] = "ab" * 32
    r = verify_export(exp)
    assert r.verdict == "failed"
    assert r.entries[0].code == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert r.broken_at is not None
    assert (r.broken_at.position, r.broken_at.code) == (r.entries[2].position, "CHAIN_HASH_MISMATCH")
    assert r.uncomputable.count > 0
    assert re.fullmatch(
        r"Beside that, \d+ signature checks under Ed25519 could not be computed on this host "
        r"\(CHAIN_UNSUPPORTED_ALGORITHM\): not checked here, so neither verified nor refuted\.",
        uncomputable_note(r.uncomputable),
    )


def test_an_unverifiable_result_keeps_the_first_could_not_compute_as_its_break(fips_host: Any) -> None:
    r = verify_export(_load("valid.json"))
    assert r.verdict == "unverifiable"
    assert r.broken_at is not None
    assert r.broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"


def test_on_a_host_that_computes_every_algorithm_it_reads_as_before_and_no_rerun_starts(reruns: list[int]) -> None:
    for exp, pin, ed25519, _es384 in (shape() for shape in SHAPES.values()):
        assert verify_export(exp).verdict == "unanchored"
        for pins in ([_pin(ed25519)], [pin], [pin, _pin(ed25519)]):
            r = verify_export(exp, trust_anchors=pins)
            assert r.verdict == "trusted"
            assert (r.uncomputable.count, r.uncomputable.algorithms, r.uncomputable.consequences) == (0, [], [])
        altered = copy.deepcopy(exp)
        altered["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
        assert verify_export(altered, trust_anchors=[_pin(ed25519)]).verdict == "failed"
    dump, ed25519, es384 = fips_route_dump()
    for pins in (None, [_pin(ed25519)], [_pin(es384)]):
        assert verify_dump(dump, trust_anchors=pins).ok
    assert reruns == []


# --- dump ---


def test_the_dump_reads_unverifiable_unpinned_and_under_the_ed25519_pin_alone(fips_host: Any) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    for pins in (None, [_pin(ed25519)]):
        report = verify_dump(dump, trust_anchors=pins)
        assert not report.ok
        assert report.verdict == "unverifiable"
        assert report.uncomputable.assumed == "data-and-key-statements"
        assert_assumed_statements_said_so(unverifiable_detail(report.uncomputable), None if pins is None else "Ed25519")
    report = verify_dump(dump, trust_anchors=[_pin(ed25519)])
    assert "KEY_CLOSURE_INVALID" in [f.code for f in report.key_trust.findings]
    assert report.uncomputable.consequences == ["KEY_CLOSURE_INVALID"]
    # Every entry, and the two halves of key statements the Ed25519 key signed.
    assert report.uncomputable.count == len(dump.vault_entries) + 2


def test_a_dump_with_an_altered_entry_hash_is_failed(fips_host: Any) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    dump.vault_entries[3]["payload_hash"] = "00" * 32
    report = verify_dump(dump, trust_anchors=[_pin(ed25519)])
    assert report.verdict == "failed"
    assert report.uncomputable.consequences == []


def test_a_dump_with_its_signing_key_swapped_for_one_this_build_cannot_compute_is_failed(fips_host: Any) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    dump.signing_keys[0] = {**dump.signing_keys[0], "public_key": _foreign_spki("x25519")}
    assert verify_dump(dump, trust_anchors=[_pin(ed25519)]).verdict == "failed"


# --- CLI ---


def test_the_cli_reads_an_export_under_the_ed25519_pin_as_could_not_verify_and_marks_its_findings(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target), "--trust-anchor", _pin(ed25519)], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (audit-export)"
    closure = [line for line in out.splitlines() if "[KEY_CLOSURE_INVALID]" in line]
    assert closure
    assert all(
        line.endswith("(rests on key statements this host could not check, as the headline says)") for line in closure
    )


def test_the_cli_names_the_real_break_on_a_failed_export_and_sums_up_the_rest(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    exp["entries"][1]["integrity"]["payloadHash"] = "00" * 32
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target), "--trust-anchor", _pin(ed25519)], capsys)
    assert code == 1
    assert re.search(r"^  broken at pos \d+: \[CHAIN_HASH_MISMATCH\]", out, re.MULTILINE)
    head = " ".join(out.split("\n\n")[0].split())
    assert re.search(r"Beside that, \d+ signature checks under Ed25519 could not be computed on this host", head)
    assert "follows from the checks this host could not compute" not in out
    code, out = _cli([str(target), "--trust-anchor", _pin(ed25519), "--report-format", "json"], capsys)
    assert code == 1
    parsed = json.loads(out)
    assert parsed["brokenAt"]["code"] == "CHAIN_HASH_MISMATCH"
    assert parsed["uncomputable"]["count"] > 0


def test_the_cli_reads_the_dump_under_the_ed25519_pin_as_could_not_verify(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    code, out = _cli([str(write_dump_dir(dump, tmp_path)), "--trust-anchor", _pin(ed25519)], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (dump)"
    assert "rests on key statements this host could not check, as the headline says" in out
    assert "not evidence of tampering" not in out


def test_the_cli_names_a_failed_dump_s_first_real_break_and_sums_up_the_could_not_compute(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    dump.vault_entries[3]["payload_hash"] = "00" * 32
    report = verify_dump(dump, trust_anchors=[_pin(ed25519)])
    assert report.verdict == "failed"
    assert report.vault.first_failure is not None
    assert report.vault.first_failure.code == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert report.broken_at is not None
    assert report.broken_at.code == "CHAIN_HASH_MISMATCH"
    target = str(write_dump_dir(dump, tmp_path))
    code, out = _cli([target, "--trust-anchor", _pin(ed25519)], capsys)
    assert code == 1
    assert re.search(r"^  broken at: \[CHAIN_HASH_MISMATCH\] Record \S+ pos 2: ", out, re.MULTILINE)
    # The message already says where; the line does not say it twice.
    broken_line = next(line for line in out.splitlines() if line.startswith("  broken at: "))
    assert len(re.findall(r" pos \d+: ", broken_line)) == 1
    head = " ".join(out.split("\n\n")[0].split())
    assert '"broken at" names the first that is not a check this host could not compute.' in head
    assert re.search(r"Beside that, \d+ signature checks under Ed25519 could not be computed on this host", head)
    # Every failure is still listed, and nothing is marked on a failed report.
    assert "[CHAIN_UNSUPPORTED_ALGORITHM]" in out
    assert "follows from the checks this host could not compute" not in out
    code, out = _cli([target, "--trust-anchor", _pin(ed25519), "-f", "json"], capsys)
    assert code == 1
    parsed = json.loads(out)
    assert parsed["brokenAt"]["code"] == "CHAIN_HASH_MISMATCH"
    assert parsed["vault"]["firstFailure"]["code"] == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert parsed["vault"]["firstRefutation"]["code"] == "CHAIN_HASH_MISMATCH"


def test_an_unverifiable_dump_names_its_first_could_not_compute_and_marks_the_findings_that_follow(
    fips_host: Any,
) -> None:
    dump, ed25519, _es384 = fips_route_dump()
    report = verify_dump(dump, trust_anchors=[_pin(ed25519)])
    assert report.verdict == "unverifiable"
    assert report.broken_at is not None
    assert report.broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"


# --- a key this host refuses to load ---


def test_a_batched_ed25519_export_whose_key_this_host_refuses_to_load_is_unverifiable(
    fips_host: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some cryptography builds refuse an Ed25519 key at load under FIPS. The
    entry, its batch head and the key statements read that as the host's
    refusal, never as a malformed key."""
    on_host = verify_export_module._resolve_on_host  # pyright: ignore[reportPrivateUsage]

    def refused_at_load(spki: str) -> Any:
        return "unparseable" if declared_key_algorithm(base64.b64decode(spki)) == "Ed25519" else on_host(spki)

    monkeypatch.setattr(verify_export_module, "_resolve_on_host", refused_at_load)
    b = batched(make_key("Ed25519"))
    for anchors in (None, batched_pins(b)):
        r = verify_export(b.exp, trust_anchors=anchors)
        assert {e.code for e in r.entries} == {"CHAIN_UNSUPPORTED_ALGORITHM"}
        assert r.verdict == "unverifiable"
    altered = copy.deepcopy(b.exp)
    altered["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
    assert verify_export(altered, trust_anchors=batched_pins(b)).verdict == "failed"


# --- the mechanism ---


def test_the_assumption_holds_only_inside_the_rerun_and_is_withdrawn_on_a_throw() -> None:
    assert not _host_refusal.host_refused("Ed25519")
    with _host_refusal.recording_host_refusals() as met:
        assert not _host_refusal.host_refused("Ed25519")
        assert met == ["Ed25519"]
        assert _host_refusal.holds_with_host_refusals_verified(lambda: _host_refusal.host_refused("Ed25519"))

        def boom() -> bool:
            raise RuntimeError("boom")

        with pytest.raises(RuntimeError):
            _host_refusal.holds_with_host_refusals_verified(boom)
        assert not _host_refusal.assuming()
        assert not _host_refusal.host_refused("Ed25519")
    assert _host_refusal.refusals_met() == []


def test_no_rerun_without_a_refusal_and_none_inside_a_rerun() -> None:
    def never() -> bool:
        raise AssertionError("the rerun ran")

    assert not _host_refusal.holds_with_host_refusals_verified(never)
    with _host_refusal.recording_host_refusals():
        assert not _host_refusal.holds_with_host_refusals_verified(never)
        _host_refusal.host_refused("Ed25519")
        with _host_refusal.assuming_host_refusals_verify():
            assert not _host_refusal.holds_with_host_refusals_verified(never)


# --- forgeries under a pin this host computes ---


def es384_forgeries() -> tuple[dict[str, Any], dict[str, dict[str, Any]], str, str, TestKey]:
    """A Server that moved from Ed25519 to ES384 and writes under ES384 (the
    genuine record), and what the holder of database access alone, with no key
    of the Server's, can make of it: entries re-signed under an attacker's own
    ES384 key, with or without a forged succession admitting that key, whose
    Ed25519 endorsement is 64 random bytes and whose own half is valid.
    Returns (genuine, rows, ES384 pin, Ed25519 pin, attacker). Mirrors
    verify-core's ``es384Forgeries``."""
    genuine, pin, ed25519, es384 = ed25519_history_es384_successor(
        retired_at="2026-09-03T00:00:00.000000Z", entries_under="ES384"
    )
    attacker = make_key("ES384")
    forger = replace(ed25519, opaque=True)
    forged = statement("succession", attacker, endorser=forger, signers=[forger, attacker], activated_at=T1)
    meta = genuine["exportMetadata"]

    def rebuild(exp: dict[str, Any], with_succession: bool) -> dict[str, Any]:
        m = exp["exportMetadata"]
        for k in ("signingKeyWindows", "signingKeyStatements", "anchoredFrom"):
            m[k] = copy.deepcopy(meta[k])
        m.pop("checkpointEvidence", None)
        m["signingPublicKeys"] = {**meta["signingPublicKeys"], attacker.kid: attacker.public_key}
        m["signingKeyWindows"] = {**m["signingKeyWindows"], attacker.kid: {"activatedAt": ms(T1), "retiredAt": None}}
        if with_succession:
            m["signingKeyStatements"] = {
                **m["signingKeyStatements"],
                attacker.kid: [pub(forged, "2026-09-02T00:00:00.000200Z")],
            }
        m["totalEntries"] = len(exp["entries"])
        return exp

    def appended() -> dict[str, Any]:
        base = _load("valid.json")
        last = copy.deepcopy(base["entries"][-1])
        last["chainPosition"] = len(base["entries"]) + 1
        last["createdAt"] = "2026-12-03T08:11:45.000Z"
        base["entries"].append(last)
        n = len(base["entries"])
        return resigned_under(lambda i: attacker if i == n - 1 else es384, None, base)

    def invented() -> dict[str, Any]:
        def edit(_i: int, st: dict[str, Any]) -> None:
            st["predicate"]["payload"] = {**st["predicate"]["payload"], "invented": True}

        exp = resigned_under(attacker, edit)
        for e in exp["entries"]:
            e["payload"] = {**e["payload"], "invented": True}
        return exp

    rows = {
        "rewritten under the attacker key": rebuild(resigned_under(attacker), False),
        "rewritten, with a forged succession": rebuild(resigned_under(attacker), True),
        "an attacker entry appended, with a forged succession": rebuild(appended(), True),
        "one entry rewritten, with a forged succession": rebuild(
            resigned_under(lambda i: attacker if i == 1 else es384), True
        ),
        "an invented record, with a forged succession": rebuild(invented(), True),
    }
    return genuine, rows, pin, _pin(ed25519), attacker


def test_the_genuine_es384_record_reads_trusted_under_the_es384_pin_and_both(fips_host: Any) -> None:
    genuine, _rows, pin, ed_pin, _attacker = es384_forgeries()
    assert verify_export(genuine, trust_anchors=[pin]).verdict == "trusted"
    assert verify_export(genuine, trust_anchors=[ed_pin, pin]).verdict == "trusted"


@pytest.mark.parametrize("row", list(es384_forgeries()[1]))
@pytest.mark.parametrize("pins", ["the ES384 pin", "both pins"])
def test_a_forgery_under_a_pin_this_host_computes_is_failed_with_the_rerun_assuming_data_only(
    row: str, pins: str, fips_host: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _genuine, rows, pin, ed_pin, _attacker = es384_forgeries()
    flags: list[bool] = []
    real = _host_refusal.assuming_host_refusals_verify

    def seen(*, statements: bool = True) -> Any:
        flags.append(statements)
        return real(statements=statements)

    monkeypatch.setattr(_host_refusal, "assuming_host_refusals_verify", seen)
    r = verify_export(rows[row], trust_anchors=[pin] if pins == "the ES384 pin" else [ed_pin, pin])
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM"
    assert True not in flags


def test_the_forged_succession_reads_failed_and_names_the_attacker_key_as_unanchored(fips_host: Any) -> None:
    _genuine, rows, pin, _ed_pin, attacker = es384_forgeries()
    r = verify_export(rows["rewritten, with a forged succession"], trust_anchors=[pin])
    assert r.broken_at is not None
    assert r.broken_at.code == "CHAIN_SIGNING_KEY_UNANCHORED"
    assert attacker.kid in r.broken_at.detail


def test_on_a_host_that_computes_every_algorithm_the_forgeries_read_failed_under_every_pin(reruns: list[int]) -> None:
    genuine, rows, pin, ed_pin, _attacker = es384_forgeries()
    assert verify_export(genuine, trust_anchors=[pin]).verdict == "trusted"
    for exp in rows.values():
        for anchors in ([pin], [ed_pin, pin], [ed_pin]):
            r = verify_export(exp, trust_anchors=anchors)
            assert r.verdict == "failed"
            assert r.broken_at is not None
            assert r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM"
    assert reruns == []


@pytest.mark.parametrize("row", list(es384_forgeries()[1]))
def test_a_forgery_under_the_ed25519_pin_alone_reads_could_not_verify_and_claims_nothing(
    row: str, fips_host: Any
) -> None:
    _genuine, rows, _pin_es, ed_pin, _attacker = es384_forgeries()
    r = verify_export(rows[row], trust_anchors=[ed_pin])
    assert r.verdict in ("unverifiable", "failed")
    if r.verdict == "unverifiable":
        assert r.uncomputable.assumed == "data-and-key-statements"
        assert_assumed_statements_said_so(unverifiable_detail(r.uncomputable), "Ed25519", refused="Ed25519")


@pytest.mark.parametrize("garbage", ["wrong length", "zero", "random"])
def test_a_forged_succession_with_a_garbage_es384_half_is_failed(garbage: str, fips_host: Any) -> None:
    """The attacker's own half replaced: the edge back from it is never
    computed and found valid, and the edge into it rides the refused half."""
    _genuine, rows, pin, ed_pin, attacker = es384_forgeries()
    exp = copy.deepcopy(rows["rewritten, with a forged succession"])
    stored = exp["exportMetadata"]["signingKeyStatements"][attacker.kid][0]
    tagged: Any = cbor2.loads(base64.b64decode(stored["cose"][1]))
    protected, unprotected, payload, _sig = tagged.value
    signature = {"wrong length": b"\x07" * 95, "zero": bytes(96), "random": os.urandom(96)}[garbage]
    stored["cose"][1] = base64.b64encode(
        cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))
    ).decode()
    for anchors in ([pin], [ed_pin, pin]):
        r = verify_export(exp, trust_anchors=anchors)
        assert r.verdict == "failed"
        assert r.broken_at is not None
        assert r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM"


def test_an_anchor_that_names_no_key_here_is_no_computable_anchor_and_reads_as_no_pin_does(fips_host: Any) -> None:
    exp, _pin_es, _ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    r = verify_export(exp, trust_anchors=[f"sha256:{'ab' * 32}"])
    assert r.verdict == "unverifiable"
    assert (r.uncomputable.assumed, r.uncomputable.pin_unmet) == ("data-and-key-statements", True)


def test_the_forged_dump_admits_nothing_under_the_es384_pin_or_both(fips_host: Any) -> None:
    dump, ed25519, es384 = fips_route_dump(forged=True)
    for pins in ([_pin(es384)], [_pin(ed25519), _pin(es384)]):
        report = verify_dump(dump, trust_anchors=pins)
        assert report.verdict == "failed"
        assert report.broken_at is not None
        assert report.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM"
    report = verify_dump(dump, trust_anchors=[_pin(ed25519)])
    assert report.verdict == "unverifiable"
    assert_assumed_statements_said_so(unverifiable_detail(report.uncomputable), "Ed25519")


@pytest.mark.parametrize("pins", ["es384", "both"])
def test_the_cli_fails_the_forgeries_under_the_es384_pin(
    pins: str, fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _genuine, rows, pin, ed_pin, _attacker = es384_forgeries()
    target = tmp_path / "export.json"
    target.write_text(json.dumps(rows["rewritten, with a forged succession"]))
    anchors = ["--trust-anchor", pin, *(["--trust-anchor", ed_pin] if pins == "both" else [])]
    code, out = _cli([str(target), *anchors], capsys)
    assert code == 1
    assert out.splitlines()[0] == "[FAIL] AGLedger offline verification (audit-export)"
    assert "[CHAIN_SIGNING_KEY_UNANCHORED]" in out
    dump, d_ed, d_es = fips_route_dump(forged=True)
    d_anchors = ["--trust-anchor", _pin(d_es), *(["--trust-anchor", _pin(d_ed)] if pins == "both" else [])]
    (tmp_path / "dump").mkdir()
    write_dump_dir(dump, tmp_path / "dump")
    code, out = _cli([str(tmp_path / "dump"), *d_anchors], capsys)
    assert code == 1


def test_the_cli_names_both_ways_out_with_no_pin_this_host_computes(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    for anchors, named in ((["--trust-anchor", _pin(ed25519)], "Ed25519"), ([], None)):
        code, out = _cli([str(target), *anchors], capsys)
        assert code == 4
        head = " ".join(out.split("\n\n")[0].split())
        assert_assumed_statements_said_so(head, named)
        assert "any other is marked as resting on key statements this host could not check." in head
        # Every finding beside the could-not-compute ones carries the same mark.
        for phrase in ("Nothing was found wrong", "with them verified, nothing fails", "not evidence of tampering"):
            assert phrase not in out
        marked = [line for line in out.splitlines() if "[KEY_CLOSURE_INVALID]" in line]
        assert all(
            line.endswith("(rests on key statements this host could not check, as the headline says)") for line in marked
        )
        code, out = _cli([str(target), *anchors, "--report-format", "json"], capsys)
        assert code == 4
        assert json.loads(out)["uncomputable"]["assumed"] == "data-and-key-statements"


# --- what needs no algorithm is read first ---


def _last_signature(exp: dict[str, Any], signature: bytes) -> dict[str, Any]:
    """The last entry's COSE signature replaced, its unsigned payloadHash
    recomputed to match, as the holder of the file can; no checkpoint."""
    exp["exportMetadata"].pop("checkpointEvidence", None)
    integrity = exp["entries"][-1]["integrity"]
    tagged: Any = cbor2.loads(base64.b64decode(integrity["coseSign1"]))
    protected, unprotected, payload, _sig = tagged.value
    env = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))
    integrity["coseSign1"] = base64.b64encode(env).decode()
    integrity["payloadHash"] = hashlib.sha256(env).hexdigest()
    return exp


@pytest.mark.parametrize("host", ["capable", "fips"])
def test_an_all_zero_ed25519_signature_is_a_named_failure_never_a_could_not_compute(
    host: str, request: pytest.FixtureRequest
) -> None:
    if host == "fips":
        request.getfixturevalue("fips_host")
    exp = _last_signature(_load("valid.json"), bytes(64))
    for anchors in (None, [exp["exportMetadata"]["anchoredFrom"]]):
        r = verify_export(exp, trust_anchors=anchors)
        assert r.verdict == "failed"
        assert r.entries[-1].code == "CHAIN_SIGNATURE_INVALID"
        assert r.broken_at is not None
        assert (r.broken_at.position, r.broken_at.code) == (len(exp["entries"]), "CHAIN_SIGNATURE_INVALID")


@pytest.mark.parametrize("length", [0, 10, 63, 65, 200])
@pytest.mark.parametrize("host", ["capable", "fips"])
def test_a_signature_of_the_wrong_length_is_invalid_on_every_host(
    length: int, host: str, request: pytest.FixtureRequest
) -> None:
    if host == "fips":
        request.getfixturevalue("fips_host")
    r = verify_export(_last_signature(_load("valid.json"), b"\x07" * length))
    assert r.verdict == "failed"
    assert r.entries[-1].code == "CHAIN_SIGNATURE_INVALID"
    assert r.broken_at is not None
    assert r.broken_at.code == "CHAIN_SIGNATURE_INVALID"


def _exports() -> list[Path]:
    root = Path(__file__).resolve().parent / "fixtures"
    out: list[Path] = []
    for path in sorted(root.rglob("*.json")):
        try:
            data = json.loads(path.read_text())
        except ValueError:
            continue
        if isinstance(data, dict) and "exportMetadata" in data and "entries" in data:
            out.append(path)
    return out


#: A failed export or dump always names a failure that is not a
#: could-not-compute: where a run found none, the rerun's first break is named.
EXPORTS_NAMING_ONLY_A_COULD_NOT_COMPUTE: set[tuple[str, bool]] = set()


def _names_only_a_could_not_compute(verdict: str, broken_at: Any) -> bool:
    return verdict == "failed" and (broken_at is None or broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM")


def test_a_failed_export_names_a_failure_that_is_not_a_could_not_compute_but_on_the_known_paths(
    fips_host: Any,
) -> None:
    found: set[tuple[str, bool]] = set()
    for path in _exports():
        exp = json.loads(path.read_text())
        pin = exp["exportMetadata"].get("anchoredFrom")
        for anchors in (None, [pin] if isinstance(pin, str) else None):
            try:
                r = verify_export(exp, trust_anchors=anchors)
            except TypeError:
                continue
            if _names_only_a_could_not_compute(r.verdict, r.broken_at):
                found.add((path.name, anchors is not None))
    assert found == EXPORTS_NAMING_ONLY_A_COULD_NOT_COMPUTE


def _dumps() -> list[Path]:
    root = Path(__file__).resolve().parent / "fixtures"
    return sorted(p.parent for p in root.rglob("audit_vault.ndjson"))


def _manifest_pins() -> dict[Path, dict[str, list[str]]]:
    """The pins each conformance dump's manifest gives it."""
    out: dict[Path, dict[str, list[str]]] = {}
    root = Path(__file__).resolve().parent / "fixtures"
    for manifest in root.rglob("manifest-dump.json"):
        for v in json.loads(manifest.read_text())["vectors"]:
            opts = v.get("options") or {}
            if opts.get("trustAnchors"):
                out[(manifest.parent / v["file"]).resolve()] = {
                    "trust_anchors": opts["trustAnchors"],
                    **({"distrusted_keys": opts["distrustedKeys"]} if opts.get("distrustedKeys") else {}),
                }
    return out


@pytest.mark.parametrize("refusal", ["fips_host", "ed25519_refused_at_load"])
@pytest.mark.parametrize("path", _dumps(), ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_a_failed_dump_names_a_failure_that_is_not_a_could_not_compute(
    path: Path, refusal: str, request: pytest.FixtureRequest
) -> None:
    """Over every dump fixture, on a host that refuses Ed25519 at verify or at
    key load, unpinned, under its manifest's pins, and under each key a
    statement admits: a failed dump names a cause that is not a
    could-not-compute, in the report and its text. Where the dump's own run
    reaches none (a read log stops at its first leaf this host could not
    check), the rerun's first break names it. Mirrors ``@agledger/verify``'s
    dump corpus property."""
    request.getfixturevalue(refusal)
    dump = load_dump(str(path))
    admitted = {r["subject_key_id"] for r in dump.key_statements if r.get("kind") != "closure"}
    pins = [
        "sha256:" + hashlib.sha256(base64.b64decode(k["public_key"])).hexdigest()
        for k in dump.signing_keys
        if k["key_id"] in admitted
    ]
    manifest = _manifest_pins().get(path.resolve())
    settings: list[dict[str, list[str]]] = [
        {},
        *([manifest] if manifest else []),
        *({"trust_anchors": [p]} for p in pins),
        *([{"trust_anchors": pins}] if len(pins) > 1 else []),
    ]
    for options in settings:
        r = verify_dump(dump, **options)  # pyright: ignore[reportArgumentType]
        if r.verdict != "failed":
            continue
        assert r.broken_at is not None, options
        assert r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM", (options, r.broken_at.message)
        assert r.to_json()["brokenAt"]["code"] == r.broken_at.code
        assert f"broken at: [{r.broken_at.code}]" in _format_dump_text(r), options


def test_the_constructed_runs_never_name_only_a_could_not_compute(fips_host: Any) -> None:
    """verify-core's sweep: every forgery under every pin, the zero and
    wrong-length signatures, and the altered history under every pin."""
    _genuine, rows, pin, ed_pin, _attacker = es384_forgeries()
    exp, g_pin, ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    altered = copy.deepcopy(exp)
    altered["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
    runs: list[tuple[dict[str, Any], list[str] | None]] = [
        *((row, anchors) for row in rows.values() for anchors in ([pin], [ed_pin, pin], [ed_pin], None)),
        (_last_signature(_load("valid.json"), bytes(64)), None),
        *((_last_signature(_load("valid.json"), b"\x07" * n), None) for n in (0, 10, 63, 65, 200)),
        *((altered, anchors) for anchors in ([_pin(ed25519)], [g_pin], [_pin(ed25519), g_pin], None)),
    ]
    for run, anchors in runs:
        r = verify_export(run, trust_anchors=anchors)
        assert not _names_only_a_could_not_compute(r.verdict, r.broken_at)


# --- an ML-DSA key this host refuses to load ---


@pytest.fixture
def ml_dsa_refused_at_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cryptography build that will not load an ML-DSA key."""
    from cryptography.hazmat.primitives import serialization

    from agledger import _runtime_crypto

    def refuse(data: bytes) -> Any:
        declared = declared_key_algorithm(data)
        if declared is not None and declared.startswith("ML-DSA"):
            raise ValueError("unsupported key type")
        return serialization.load_der_public_key(data)

    monkeypatch.setattr(verify_export_module, "_load_der_public_key", refuse)
    monkeypatch.setattr(verify_export_module, "_KEY_ALG_CACHE", {})
    monkeypatch.setattr(_runtime_crypto, "_CACHE", {"ML-DSA-65": False})


def test_a_sealed_export_pinned_on_its_ml_dsa_key_alone_assumes_every_key_statement(
    ml_dsa_refused_at_load: None,
) -> None:
    b = sealed()
    r = verify_export(b.exp, trust_anchors=[_pin(b.pq)])
    assert r.verdict == "unverifiable"
    assert (r.uncomputable.assumed, r.uncomputable.anchor_algorithms) == ("data-and-key-statements", ["ML-DSA-65"])
    assert_assumed_statements_said_so(unverifiable_detail(r.uncomputable), "ML-DSA-65", refused="ML-DSA-65")
    altered = sealed()
    altered.exp["entries"][1]["integrity"]["payloadHash"] = "cc" * 32
    assert verify_export(altered.exp, trust_anchors=[_pin(altered.pq)]).verdict == "failed"


def test_pinned_on_both_keys_the_closure_the_ml_dsa_key_signed_is_not_assumed(ml_dsa_refused_at_load: None) -> None:
    b = sealed()
    r = verify_export(b.exp, trust_anchors=[_pin(b.classical), _pin(b.pq)])
    assert r.verdict == "failed"
    assert r.broken_at is not None
    assert r.broken_at.code == "KEY_CLOSURE_INVALID"


# --- the FIPS route, every pin setting (mirrors verify-core's fipsRouteProperty) ---


@pytest.fixture
def ed25519_refused_at_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """A host whose OpenSSL FIPS provider refuses Ed25519 at key LOAD: every
    Ed25519 public key fails to parse, as on a real FIPS Server."""
    from cryptography.hazmat.primitives import serialization

    from agledger import _runtime_crypto

    real = serialization.load_der_public_key
    prefix = bytes.fromhex("302a300506032b6570032100")

    def refuse(data: bytes, *args: Any, **kwargs: Any) -> Any:
        if len(data) == 44 and data[:12] == prefix:
            raise ValueError("error:1E08010C:DECODER routines::unsupported")
        return real(data, *args, **kwargs)

    monkeypatch.setattr(serialization, "load_der_public_key", refuse)
    monkeypatch.setattr(verify_export_module, "_load_der_public_key", refuse)
    monkeypatch.setattr(verify_export_module, "_KEY_ALG_CACHE", {})
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: True)
    monkeypatch.setattr(_runtime_crypto, "_CACHE", {"Ed25519": False})


def fips_route_rows() -> tuple[tuple[dict[str, Any], str], tuple[dict[str, Any], str], dict[str, tuple[dict[str, Any], str, str]]]:
    """The FIPS route: a Server that wrote an Ed25519 history, moved to ES384
    and retired the Ed25519 key, and what can be made of it without the
    Server's keys. Returns ((history, its ES384 pin), (ES384 record, its pin),
    rows), each row (export, ES384 pin, Ed25519 pin)."""
    h_exp, h_pin, h_ed, h_es = ed25519_history_es384_successor(retired_at=RETIRED)
    e_exp, e_pin, e_ed, e_es = ed25519_history_es384_successor(
        retired_at="2026-09-03T00:00:00.000000Z", entries_under="ES384"
    )

    def appended(g: dict[str, Any], ed: TestKey, es: TestKey, created_at: str) -> dict[str, Any]:
        base = copy.deepcopy(g)
        last = copy.deepcopy(base["entries"][-1])
        last["chainPosition"] = len(base["entries"]) + 1
        last["createdAt"] = created_at
        base["entries"].append(last)
        n = len(base["entries"])
        kinds = [e["integrity"]["signingKeyId"] for e in base["entries"]]
        exp = _last_signature(
            resigned_under(lambda i: ed if i == n - 1 or kinds[i] != es.kid else es, None, base), os.urandom(64)
        )
        exp["exportMetadata"]["totalEntries"] = n
        return exp

    def forged_closure(g: dict[str, Any], ed: TestKey, es: TestKey) -> dict[str, Any]:
        exp = copy.deepcopy(g)
        forger = replace(ed, opaque=True)
        closure = statement(
            "closure",
            es,
            endorser=forger,
            signers=[forger],
            activated_at=T1,
            retired_at="2026-09-02T00:00:01.000000Z",
            created_at="2026-09-02T00:00:01.000000Z",
        )
        lists = exp["exportMetadata"]["signingKeyStatements"]
        lists[es.kid] = [*lists.get(es.kid, []), pub(closure, "2026-09-02T00:00:02.000100Z")]
        return exp

    h = (h_pin, _pin(h_ed))
    e = (e_pin, _pin(e_ed))
    rows: dict[str, tuple[dict[str, Any], str, str]] = {
        "last history entry, all-zero signature": (_last_signature(copy.deepcopy(h_exp), bytes(64)), *h),
        **{
            f"last history entry, {n}-byte signature": (_last_signature(copy.deepcopy(h_exp), b"\x07" * n), *h)
            for n in (0, 1, 63, 65, 200)
        },
        "history entry appended after the Ed25519 key retired": (
            appended(h_exp, h_ed, h_es, "2026-12-05T00:00:00.000Z"),
            *h,
        ),
        "history entry appended inside the window": (appended(h_exp, h_ed, h_es, "2026-12-03T09:00:00.000Z"), *h),
        "Ed25519 entry on the ES384 record, after the Ed25519 key retired": (
            appended(e_exp, e_ed, e_es, "2026-12-03T09:00:00.000Z"),
            *e,
        ),
        "Ed25519 entry on the ES384 record, backdated into the Ed25519 window": (
            appended(e_exp, e_ed, e_es, "2026-09-02T12:00:00.000Z"),
            *e,
        ),
        "forged Ed25519-only closure retiring the ES384 key early": (forged_closure(e_exp, e_ed, e_es), *e),
        "forged Ed25519-only closure on the history": (forged_closure(h_exp, h_ed, h_es), *h),
    }
    return (h_exp, h_pin), (e_exp, e_pin), rows


@pytest.mark.parametrize("refusal", ["verify", "load"])
def test_the_fips_route_under_every_pin_setting(refusal: str, request: pytest.FixtureRequest) -> None:
    """A failed result names a break that is not a could-not-compute; an
    all-zero or wrong-length signature reads CHAIN_SIGNATURE_INVALID whatever
    the trust state of its key; an entry under the Ed25519 kid written after
    that key retired reads CHAIN_KEY_EXPIRED under the ES384 pin; no row reads
    trusted or unanchored under the ES384 pin; a forged closure takes no
    effect."""
    request.getfixturevalue("fips_host" if refusal == "verify" else "ed25519_refused_at_load")
    (history, h_pin), (es384, e_pin), rows = fips_route_rows()
    assert verify_export(copy.deepcopy(history), trust_anchors=[h_pin]).verdict == "unverifiable"
    assert verify_export(copy.deepcopy(es384), trust_anchors=[e_pin]).verdict == "trusted"
    for name, (exp, es, ed) in rows.items():
        for anchors in (None, [ed], [es], [ed, es]):
            r = verify_export(copy.deepcopy(exp), trust_anchors=anchors)
            cell = f"{name}, {anchors}"
            if r.verdict == "failed":
                assert r.broken_at is not None and r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM", cell
            if name.endswith("signature"):
                assert r.verdict == "failed", cell
                assert r.entries[-1].code == "CHAIN_SIGNATURE_INVALID", cell
            pinned_es = anchors is not None and es in anchors
            if "after the Ed25519 key retired" in name and pinned_es:
                assert r.verdict == "failed", cell
                assert r.broken_at is not None and r.broken_at.code == "CHAIN_KEY_EXPIRED", cell
                assert r.entries[-1].code == "CHAIN_KEY_EXPIRED", cell
            if pinned_es and name != "forged Ed25519-only closure retiring the ES384 key early":
                assert r.verdict not in ("trusted", "unanchored"), cell
            if name.startswith("forged") and "closure" in name:
                assert all(e.code != "CHAIN_KEY_EXPIRED" for e in r.entries), cell
            if ("backdated" in name or "inside the window" in name) and pinned_es:
                assert r.verdict == "unverifiable", cell


# --- a pin that names no key here ---

#: A well-formed pin of another Server's key: it names no key in any input here.
FOREIGN_PIN = "sha256:1b01f8262db1a870151ea14d55263484b5a59339b68876dd55d466aa86dccf13"
PIN_UNMET = "The trust anchor given names no key in this input, so it anchored nothing, and no key was established on this host."


def es384_record() -> tuple[dict[str, Any], str]:
    """valid.json signed under one ES384 key with its genesis. Returns
    (export, its pin)."""
    es384 = make_key("ES384")
    genesis = statement("genesis", es384, signers=[es384], activated_at=T0)
    exp = resigned_under(es384)
    m = exp["exportMetadata"]
    m.pop("checkpointEvidence", None)
    m["signingPublicKeys"] = {es384.kid: es384.public_key}
    m["signingKeyWindows"] = {es384.kid: {"activatedAt": ms(T0), "retiredAt": None}}
    m["anchoredFrom"] = _pin(es384)
    m["signingKeyStatements"] = {es384.kid: [pub(genesis, "2026-09-01T00:00:00.000100Z")]}
    return exp, _pin(es384)


def assert_pin_unmet(uncomputable: Any) -> None:
    assert uncomputable.assumed == "data-and-key-statements"
    assert uncomputable.anchor_algorithms == []
    assert uncomputable.pin_unmet is True
    assert uncomputable.to_json()["pinUnmet"] is True
    detail = unverifiable_detail(uncomputable)
    assert PIN_UNMET in detail
    assert "No trust anchor this host can use was given" not in detail
    assert "No signature here was verified under an established key: the record is neither verified nor refuted, and this is not a pass." in detail
    assert "pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator)" in detail


def test_a_genuine_ed25519_export_under_another_server_s_pin_is_unverifiable(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp = _load("valid.json")
    r = verify_export(exp, trust_anchors=[FOREIGN_PIN])
    assert not r.valid
    assert r.verdict == "unverifiable"
    assert_pin_unmet(r.uncomputable)
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target), "--trust-anchor", FOREIGN_PIN], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (audit-export)"
    assert PIN_UNMET in out.replace("\n  ", " ")
    code, out = _cli([str(target), "--trust-anchor", FOREIGN_PIN, "--report-format", "json"], capsys)
    assert code == 4
    assert json.loads(out)["uncomputable"]["pinUnmet"] is True


def test_a_genuine_ed25519_dump_under_another_server_s_pin_is_unverifiable(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dump, _ed25519, _es384 = fips_route_dump()
    report = verify_dump(dump, trust_anchors=[FOREIGN_PIN])
    assert not report.ok
    assert report.verdict == "unverifiable"
    assert_pin_unmet(report.uncomputable)
    code, out = _cli([str(write_dump_dir(dump, tmp_path)), "--trust-anchor", FOREIGN_PIN], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (dump)"
    assert PIN_UNMET in out.replace("\n  ", " ")


def test_on_a_host_that_computes_every_algorithm_another_server_s_pin_reads_unanchored(
    reruns: list[int], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp = _load("valid.json")
    r = verify_export(exp, trust_anchors=[FOREIGN_PIN])
    assert (r.verdict, r.pin_not_met, r.uncomputable.pin_unmet) == ("unanchored", True, False)
    assert "pinUnmet" not in r.uncomputable.to_json()
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    assert _cli([str(target), "--trust-anchor", FOREIGN_PIN], capsys)[0] == 3
    dump, _ed25519, _es384 = fips_route_dump()
    assert verify_dump(dump, trust_anchors=[FOREIGN_PIN]).verdict == "unanchored"
    (tmp_path / "dump").mkdir()
    assert _cli([str(write_dump_dir(dump, tmp_path / "dump")), "--trust-anchor", FOREIGN_PIN], capsys)[0] == 3
    assert reruns == []


def test_a_genuine_es384_record_under_another_server_s_pin_reads_unanchored(fips_host: Any) -> None:
    exp, _pin_es = es384_record()
    r = verify_export(exp, trust_anchors=[FOREIGN_PIN])
    assert (r.verdict, r.pin_not_met, r.uncomputable.pin_unmet) == ("unanchored", True, False)
    # ES384 entries after the move pass on this host without a pin: unanchored
    # by the pin-not-met reading, as on any host.
    moved, _pin, _ed, _es = SHAPES["ES384 entries after the Ed25519 key retired"]()
    assert verify_export(copy.deepcopy(moved)).verdict == "unanchored"
    r = verify_export(moved, trust_anchors=[FOREIGN_PIN])
    assert (r.verdict, r.uncomputable.pin_unmet) == ("unanchored", False)
    assert "pinUnmet" not in r.uncomputable.to_json()


def test_a_tampered_ed25519_export_under_another_server_s_pin_is_failed(fips_host: Any) -> None:
    exp = _load("valid.json")
    exp["entries"][1]["integrity"]["payloadHash"] = "00" * 32
    r = verify_export(exp, trust_anchors=[FOREIGN_PIN])
    assert r.verdict == "failed"
    assert r.uncomputable.pin_unmet is False
    assert r.broken_at is not None
    assert r.broken_at.code != "CHAIN_UNSUPPORTED_ALGORITHM"


@pytest.mark.parametrize("shape", SHAPES)
def test_another_server_s_pin_beside_the_es384_pin_reads_as_the_es384_pin_alone(shape: str, fips_host: Any) -> None:
    exp, pin_es, _ed25519, _es384 = SHAPES[shape]()
    alone = verify_export(copy.deepcopy(exp), trust_anchors=[pin_es])
    both = verify_export(copy.deepcopy(exp), trust_anchors=[FOREIGN_PIN, pin_es])
    assert (both.verdict, both.valid, both.uncomputable.to_json()) == (
        alone.verdict,
        alone.valid,
        alone.uncomputable.to_json(),
    )
    assert both.uncomputable.pin_unmet is False
    dump, _ed, es384 = fips_route_dump()
    d_alone = verify_dump(dump, trust_anchors=[_pin(es384)])
    d_both = verify_dump(dump, trust_anchors=[FOREIGN_PIN, _pin(es384)])
    assert (d_both.verdict, d_both.ok, d_both.uncomputable.to_json(), d_both.to_json()["brokenAt"]) == (
        d_alone.verdict,
        d_alone.ok,
        d_alone.uncomputable.to_json(),
        d_alone.to_json()["brokenAt"],
    )
