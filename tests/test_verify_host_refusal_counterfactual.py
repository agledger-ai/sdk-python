"""The ``unverifiable`` verdict as a counterfactual: a result that is not valid
reads ``unverifiable`` when this host refused signature checks under an
algorithm this build supports, and the same input with the same options
would be valid had exactly those checks verified. Mirrors the verify-core
tests of the same name, on the same FIPS simulation the other unverifiable
tests use."""

from __future__ import annotations

import base64
import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agledger._runtime_crypto import declared_key_algorithm
from agledger.verify import (
    _host_refusal,
    uncomputable_note,
    unverifiable_detail,
    verify_dump,
    verify_export,
)
from agledger.verify.cli import run_cli

from .fips_route_dump import fips_route_dump, write_dump_dir
from .key_statement_helpers import TestKey, ed25519_history_es384_successor, make_key
from .test_verify_batched_cadence import batched, pins as batched_pins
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

    def counted() -> Any:
        calls.append(1)
        return real()

    monkeypatch.setattr(_host_refusal, "assuming_host_refusals_verify", counted)
    return calls


def _cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run_cli(argv)
    return code, capsys.readouterr().out


# --- export ---


@pytest.mark.parametrize("shape", SHAPES)
def test_the_ed25519_pin_alone_whose_own_statements_this_host_refused_is_unverifiable(
    shape: str, fips_host: Any, reruns: list[int]
) -> None:
    exp, _pin_es, ed25519, _es384 = SHAPES[shape]()
    r = verify_export(exp, trust_anchors=[_pin(ed25519)])
    assert len(reruns) == 1
    assert not r.valid
    # Findings follow from the refused statements, and the result says so.
    assert "KEY_CLOSURE_INVALID" in [f.code for f in r.key_trust.findings]
    assert "KEY_CLOSURE_INVALID" in r.uncomputable.consequences
    assert r.verdict == "unverifiable"
    assert re.search(
        r"The other findings listed \(.*KEY_CLOSURE_INVALID.*\) follow from those checks: with them verified, "
        r"nothing fails\.",
        unverifiable_detail(r.uncomputable),
    )


@pytest.mark.parametrize("shape", SHAPES)
def test_the_es384_pin_both_pins_and_none_are_not_failed(shape: str, fips_host: Any) -> None:
    exp, pin, ed25519, _es384 = SHAPES[shape]()
    for pins in ([pin], [pin, _pin(ed25519)], None):
        r = verify_export(exp, trust_anchors=pins)
        assert r.verdict != "failed"
        assert r.uncomputable.consequences == []


def test_the_ed25519_history_reads_unverifiable_under_every_pin(fips_host: Any) -> None:
    exp, pin, ed25519, _es384 = SHAPES["Ed25519 history with a closure"]()
    for pins in (None, [pin], [_pin(ed25519)], [pin, _pin(ed25519)]):
        assert verify_export(exp, trust_anchors=pins).verdict == "unverifiable"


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


def test_the_dump_reads_unverifiable_under_every_pin(fips_host: Any) -> None:
    dump, ed25519, es384 = fips_route_dump()
    for pins in (None, [_pin(es384)], [_pin(ed25519)], [_pin(ed25519), _pin(es384)]):
        report = verify_dump(dump, trust_anchors=pins)
        assert not report.ok
        assert report.verdict == "unverifiable"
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
        line.endswith(
            "(follows from the checks this host could not compute, as the headline says; not evidence of tampering)"
        )
        for line in closure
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
    assert "follows from the checks this host could not compute" in out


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
