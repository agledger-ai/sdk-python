"""The ``unverifiable`` verdict: a result whose only failures are signatures
this host or build could not compute. A port of verify-core's
``unverifiable-verdict.test.ts``, with the dump verifier and the CLI added.

The host is simulated the way ``test_verify_fips_runtime.py`` does it: the
``cryptography`` Ed25519 key refuses to verify, so the capability probe and
the real dispatch both meet the refusal, and an active OpenSSL FIPS provider
is reported. Everything else is real.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import (
    Uncomputable,
    UncomputableAlgorithm,
    VerifyExportResult,
    is_unverifiable,
    load_dump,
    sealed_verdict,
    unverifiable_detail,
    unverifiable_verdict,
    verify_dump,
    verify_export,
)
from agledger.verify.cli import run_cli

from .key_statement_helpers import (
    EXPORT_DIR,
    ed25519_history_es384_successor,
    make_key,
    resigned_under,
)

verify_export_module = importlib.import_module("agledger.verify.verify_export")
runtime_crypto = importlib.import_module("agledger._runtime_crypto")

LIVE_DUMP = Path(__file__).parent / "fixtures" / "live-2.0.0" / "dump"


def _load(name: str) -> dict[str, Any]:
    return json.loads((EXPORT_DIR / name).read_text())


def _clear_caches() -> None:
    runtime_crypto._CACHE.clear()
    verify_export_module._KEY_ALG_CACHE.clear()


@pytest.fixture
def fips_host(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A host whose OpenSSL FIPS provider is active: Ed25519 keys load and
    will not verify."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def refuse(self: Any, signature: bytes, data: bytes) -> None:
        raise UnsupportedAlgorithm("ed25519 is not supported by this backend")

    concrete = type(Ed25519PrivateKey.generate().public_key())
    monkeypatch.setattr(concrete, "verify", refuse)
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: True)
    _clear_caches()
    yield
    _clear_caches()


def _codes_of(r: VerifyExportResult) -> list[str]:
    return [*(e.code for e in r.entries if e.code is not None), *(f.code for f in r.key_trust.findings)]


def _mixed_export(intact: bool) -> dict[str, Any]:
    """valid.json with entry 2 signed under an ES384 key and the rest under an
    Ed25519 key. With ``intact`` false the ES384 entry's key is swapped for
    another ES384 key filed under its id, so its signature is computed and
    fails."""
    ed25519, es384 = make_key("Ed25519"), make_key("ES384")
    exp = resigned_under(lambda i: es384 if i == 2 else ed25519)
    m = exp["exportMetadata"]
    for name in ("checkpointEvidence", "signingKeyWindows", "signingKeyStatements"):
        m.pop(name, None)
    m["signingPublicKeys"] = {
        ed25519.kid: ed25519.public_key,
        es384.kid: es384.public_key if intact else make_key("ES384").public_key,
    }
    return exp


# --- is_unverifiable and unverifiable_verdict ---


HOST = Uncomputable(2, [UncomputableAlgorithm("Ed25519", "host")])


def _never() -> bool:
    raise AssertionError("the rerun ran")


def test_holds_only_for_an_invalid_result_with_a_host_refused_check_that_would_be_valid_had_it_verified() -> None:
    assert is_unverifiable(False, HOST, lambda: True)
    assert not is_unverifiable(False, HOST, lambda: False)
    assert not is_unverifiable(True, HOST, _never)


def test_never_runs_the_rerun_without_a_check_this_host_refused_under_an_algorithm_this_build_supports() -> None:
    assert not is_unverifiable(False, Uncomputable(0, []), _never)
    assert not is_unverifiable(False, Uncomputable(2, [UncomputableAlgorithm("ES512", "build")]), _never)
    assert not is_unverifiable(False, Uncomputable(2, [UncomputableAlgorithm(None, "build")]), _never)
    assert not is_unverifiable(False, Uncomputable(2, []), _never)
    # A host cause beside a build cause still asks the rerun, where the
    # build-cause check still fails.
    assert not is_unverifiable(
        False, Uncomputable(2, [*HOST.algorithms, UncomputableAlgorithm(None, "build")]), lambda: False
    )


def test_takes_precedence_over_the_unanchored_readings_and_does_not_run_them_when_it_holds() -> None:
    calls: list[int] = []

    def otherwise() -> Any:
        calls.append(1)
        return "unanchored"

    assert unverifiable_verdict(False, HOST, lambda: True, otherwise) == "unverifiable"
    assert calls == []
    assert unverifiable_verdict(False, HOST, lambda: False, otherwise) == "unanchored"


# --- verify_export on a host whose runtime refuses Ed25519 ---


def test_an_untouched_ed25519_export_unpinned_is_unverifiable_not_valid_every_failure_listed(fips_host: Any) -> None:
    r = verify_export(_load("valid.json"))
    assert r.valid is False
    assert r.verdict == "unverifiable"
    assert r.broken_at is not None and r.broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert all(e.code == "CHAIN_UNSUPPORTED_ALGORITHM" for e in r.entries)
    assert r.verified_entries == 0
    assert r.uncomputable.algorithms == [UncomputableAlgorithm("Ed25519", "host")]
    assert r.uncomputable.count == r.total_entries


def test_pinned_on_its_own_ed25519_vault_key_it_is_unverifiable_too(fips_host: Any) -> None:
    exp = _load("valid.json")
    r = verify_export(exp, trust_anchors=[exp["exportMetadata"]["anchoredFrom"]])
    assert r.valid is False
    assert r.verdict == "unverifiable"
    assert r.key_trust.findings == []


def test_ed25519_history_under_the_es384_pin_alone_is_unverifiable_assuming_only_data(fips_host: Any) -> None:
    """The ES384 pin is one this host computes. The ES384 key's own half of
    the succession, which this host computed, carries the edge back to the
    Ed25519 key, so only the Ed25519 key's data signatures are assumed."""
    exp, pin, ed25519, _es384 = ed25519_history_es384_successor()
    r = verify_export(exp, trust_anchors=[pin])
    assert r.valid is False
    assert r.verdict == "unverifiable"
    # The walk leaves the Ed25519 key undecided and finds nothing wrong with
    # the statements; its entries could not be computed.
    assert r.key_trust.undecided_key_ids == [ed25519.kid]
    assert r.key_trust.findings == []
    assert r.key_trust.successor_pins == []
    assert all(e.code == "CHAIN_UNSUPPORTED_ALGORITHM" for e in r.entries)
    # Every entry, and the two key statements the Ed25519 key signed.
    assert r.uncomputable == Uncomputable(
        r.total_entries + 2, [UncomputableAlgorithm("Ed25519", "host")], assumed="data"
    )
    # Without the could-not-compute rule: no anchored signature, the pin is
    # met (the ES384 key is anchored), no successor pins, so failed.
    assert r.key_trust.status == "no_anchored_signature"
    assert not r.pin_not_met and not r.pin_predates_successors
    assert sealed_verdict("failed", r.history_seal.unsealed) == "failed"


def test_the_same_history_on_a_host_that_computes_ed25519_is_trusted() -> None:
    exp, pin, _ed25519, _es384 = ed25519_history_es384_successor()
    r = verify_export(exp, trust_anchors=[pin])
    assert r.valid is True
    assert r.verdict == "trusted"
    assert r.uncomputable == Uncomputable(0, [])


def test_a_real_hash_mismatch_beside_the_could_not_compute_failures_is_failed(fips_host: Any) -> None:
    exp = _load("valid.json")
    exp["entries"][1]["integrity"]["payloadHash"] = "ab" * 32
    r = verify_export(exp)
    assert "CHAIN_UNSUPPORTED_ALGORITHM" in _codes_of(r)
    assert any(c != "CHAIN_UNSUPPORTED_ALGORITHM" for c in _codes_of(r))
    assert r.verdict == "failed"


def test_a_signature_checked_and_invalid_beside_the_could_not_compute_failures_is_failed(fips_host: Any) -> None:
    r = verify_export(_mixed_export(intact=False))
    assert (r.entries[2].code, r.entries[2].signature) == ("CHAIN_SIGNATURE_INVALID", "invalid")
    assert r.entries[0].code == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert r.verdict == "failed"


def test_the_same_mixed_export_with_the_es384_signature_intact_is_unverifiable(fips_host: Any) -> None:
    r = verify_export(_mixed_export(intact=True))
    assert (r.entries[2].valid, r.entries[2].signature) == (True, "ok")
    assert r.verified_entries == 1
    assert r.verdict == "unverifiable"
    assert r.uncomputable == Uncomputable(
        2, [UncomputableAlgorithm("Ed25519", "host")], assumed="data-and-key-statements"
    )


# --- a key this build cannot compute ---


def test_an_es512_export_is_failed_and_still_names_the_algorithm_it_could_not_compute() -> None:
    es512 = make_key("ES512")
    exp = resigned_under(es512)
    m = exp["exportMetadata"]
    for name in ("checkpointEvidence", "signingKeyWindows", "signingKeyStatements"):
        m.pop(name, None)
    m["signingPublicKeys"] = {es512.kid: es512.public_key}
    r = verify_export(exp)
    assert r.valid is False
    assert all(e.code == "CHAIN_UNSUPPORTED_ALGORITHM" for e in r.entries)
    assert r.verdict == "failed"
    assert r.uncomputable == Uncomputable(3, [UncomputableAlgorithm("ES512", "build")])
    assert r.broken_at is not None and r.broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"
    assert "upgrade" in r.broken_at.detail.lower()


def _foreign_spki(kind: str) -> str:
    """A real public key of a type no AGLedger Server signs with."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed448, rsa, x25519

    private: Any = (
        x25519.X25519PrivateKey.generate()
        if kind == "x25519"
        else ed448.Ed448PrivateKey.generate()
        if kind == "ed448"
        else rsa.generate_private_key(65537, 2048)
    )
    der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


def _with_key_swapped(exp: dict[str, Any], spki: str) -> dict[str, Any]:
    """The export with every embedded vault key replaced by ``spki``, filed
    under the same ids. None of it is signed."""
    m = exp["exportMetadata"]
    m["signingPublicKey"] = spki
    m["signingPublicKeys"] = dict.fromkeys(m["signingPublicKeys"], spki)
    return exp


def _signature_flipped(exp: dict[str, Any]) -> dict[str, Any]:
    """The last entry's COSE signature with its last bit flipped, and its
    unsigned ``payloadHash`` recomputed to match, as the holder of the file
    can: only the signature now says the entry was altered."""
    integrity = exp["entries"][-1]["integrity"]
    env = bytearray(base64.b64decode(integrity["coseSign1"]))
    env[-1] ^= 0x01
    integrity["coseSign1"] = base64.b64encode(bytes(env)).decode()
    integrity["payloadHash"] = hashlib.sha256(bytes(env)).hexdigest()
    return exp


def test_a_genuine_export_with_a_flipped_signature_is_failed_on_its_signature_alone() -> None:
    r = verify_export(_signature_flipped(_load("valid.json")))
    assert r.verdict == "failed"
    assert {e.code for e in r.entries if e.code is not None} == {"CHAIN_SIGNATURE_INVALID"}


@pytest.mark.parametrize("kind", ["x25519", "rsa", "ed448"])
def test_a_tampered_export_with_its_key_swapped_for_one_of_a_type_no_build_computes_is_still_failed(
    kind: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp = _with_key_swapped(_signature_flipped(_load("valid.json")), _foreign_spki(kind))
    r = verify_export(exp)
    # Every failure now reads could-not-compute, so failure codes alone would
    # call this unverifiable; the build cause keeps it failed.
    assert {e.code for e in r.entries if e.code is not None} == {"CHAIN_UNSUPPORTED_ALGORITHM"}
    assert r.key_trust.findings == []
    assert r.valid is False
    assert r.verdict == "failed"
    assert r.uncomputable.algorithms == [UncomputableAlgorithm(None, "build")]
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target)], capsys)
    assert code == 1
    assert out.startswith("[FAIL]")
    assert "Nothing was found wrong" not in out
    code, out = _cli([str(target), "-f", "json"], capsys)
    assert code == 1
    assert json.loads(out)["verdict"] == "failed"


@pytest.mark.parametrize("kind", ["x25519", "rsa"])
def test_an_untampered_export_whose_key_is_of_an_unknown_type_is_failed(kind: str) -> None:
    r = verify_export(_with_key_swapped(_load("valid.json"), _foreign_spki(kind)))
    assert all(e.code == "CHAIN_UNSUPPORTED_ALGORITHM" for e in r.entries)
    assert r.verdict == "failed"
    assert r.uncomputable.algorithms == [UncomputableAlgorithm(None, "build")]


def test_ed25519_entries_this_host_refused_beside_one_under_an_unrecognized_key_type_are_failed(
    fips_host: Any,
) -> None:
    ed25519, other = make_key("Ed25519"), make_key("ES384")
    exp = resigned_under(lambda i: other if i == 2 else ed25519)
    m = exp["exportMetadata"]
    for name in ("checkpointEvidence", "signingKeyWindows", "signingKeyStatements"):
        m.pop(name, None)
    m["signingPublicKeys"] = {ed25519.kid: ed25519.public_key, other.kid: _foreign_spki("x25519")}
    r = verify_export(exp)
    assert all(e.code == "CHAIN_UNSUPPORTED_ALGORITHM" for e in r.entries)
    assert UncomputableAlgorithm("Ed25519", "host") in r.uncomputable.algorithms
    assert UncomputableAlgorithm(None, "build") in r.uncomputable.algorithms
    assert r.verdict == "failed"


def test_ed25519_entries_this_host_refused_beside_one_entry_under_an_unrecognized_key_type_are_failed(
    fips_host: Any,
) -> None:
    ed25519, other = make_key("Ed25519"), make_key("ES384")
    exp = resigned_under(lambda i: other if i == 2 else ed25519)
    m = exp["exportMetadata"]
    for k in ("checkpointEvidence", "signingKeyWindows", "signingKeyStatements"):
        m.pop(k, None)
    m["signingPublicKeys"] = {ed25519.kid: ed25519.public_key, other.kid: _foreign_spki("x25519")}
    r = verify_export(exp)
    assert {e.code for e in r.entries} == {"CHAIN_UNSUPPORTED_ALGORITHM"}
    assert r.uncomputable.algorithms == [UncomputableAlgorithm("Ed25519", "host"), UncomputableAlgorithm(None, "build")]
    assert r.verdict == "failed"


# --- unverifiable_detail ---


def test_detail_says_what_happened_that_nothing_was_found_wrong_or_verified_and_what_to_do(fips_host: Any) -> None:
    detail = unverifiable_detail(Uncomputable(495, [UncomputableAlgorithm("Ed25519", "host")]))
    assert detail.startswith("495 signature checks under Ed25519 could not be computed on this host.")
    assert "HOST RUNTIME refused to compute it because the OpenSSL FIPS provider is active" in detail
    assert "Nothing was found wrong, and the signatures this host refused were never checked, so the chain is neither verified nor refuted." in detail
    assert "NOT tamper evidence, and it is not a pass" in detail
    assert "Re-run the verification on a host whose runtime computes Ed25519" in detail
    assert "Upgrade the verifier" not in detail


def test_detail_names_both_causes_and_both_remedies_and_a_generic_remedy_when_no_algorithm_is_known() -> None:
    both = unverifiable_detail(
        Uncomputable(2, [UncomputableAlgorithm("ML-DSA-65", "host"), UncomputableAlgorithm(None, "build")])
    )
    assert (
        "under ML-DSA-65 and an algorithm this build does not recognize could not be computed on this host "
        "or by this verifier build"
    ) in both
    assert "upgrade cryptography" in both
    assert "Upgrade the verifier" in both
    one = unverifiable_detail(Uncomputable(1, []))
    assert one.startswith("1 signature check could not be computed")
    assert "upgrade the verifier or cryptography" in one


# --- the dump verifier ---


def test_an_ed25519_dump_on_a_fips_host_is_unverifiable(fips_host: Any) -> None:
    report = verify_dump(load_dump(str(LIVE_DUMP)))
    assert report.ok is False
    assert report.verdict == "unverifiable"
    codes = {f.code for f in [*report.vault.failures, *report.org_admin_reads.failures]}
    assert codes == {"CHAIN_UNSUPPORTED_ALGORITHM"}
    assert report.uncomputable.count == len(report.vault.failures) + len(report.org_admin_reads.failures)
    assert report.uncomputable.algorithms == [UncomputableAlgorithm("Ed25519", "host")]
    assert report.to_json()["uncomputable"]["count"] == report.uncomputable.count


def test_an_ed25519_dump_with_a_real_failure_beside_it_is_failed(fips_host: Any) -> None:
    dump = load_dump(str(LIVE_DUMP))
    dump.vault_entries[0]["payload_hash"] = "ab" * 32
    report = verify_dump(dump)
    assert "CHAIN_UNSUPPORTED_ALGORITHM" in {f.code for f in report.vault.failures}
    assert report.verdict == "failed"


@pytest.mark.parametrize("kind", ["x25519", "rsa"])
def test_a_tampered_dump_with_its_key_swapped_for_one_of_a_type_no_build_computes_is_still_failed(
    kind: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil

    target = tmp_path / "dump"
    shutil.copytree(LIVE_DUMP, target)
    keys_file = target / "vault_signing_keys.ndjson"
    spki = _foreign_spki(kind)
    rows = [json.loads(line) for line in keys_file.read_text().splitlines() if line.strip()]
    keys_file.write_text("".join(json.dumps({**row, "public_key": spki}) + "\n" for row in rows))
    vault_file = target / "audit_vault.ndjson"
    entries = [json.loads(line) for line in vault_file.read_text().splitlines() if line.strip()]
    last = max(range(len(entries)), key=lambda i: (entries[i]["record_id"] == entries[-1]["record_id"], entries[i]["chain_position"]))
    env = bytearray(base64.b64decode(entries[last]["cose_sign1"]))
    env[-1] ^= 0x01
    entries[last]["cose_sign1"] = base64.b64encode(bytes(env)).decode()
    entries[last]["payload_hash"] = hashlib.sha256(bytes(env)).hexdigest()
    vault_file.write_text("".join(json.dumps(e) + "\n" for e in entries))
    report = verify_dump(load_dump(str(target)))
    assert report.verdict == "failed"
    assert report.uncomputable.algorithms == [UncomputableAlgorithm(None, "build")]
    code, out = _cli([str(target)], capsys)
    assert code == 1
    assert out.startswith("[FAIL]")
    assert "Nothing was found wrong" not in out


def test_a_fips_host_dump_with_one_entry_under_a_key_of_an_unknown_type_is_failed(fips_host: Any) -> None:
    dump = load_dump(str(LIVE_DUMP))
    dump.signing_keys.append(
        {**dump.signing_keys[0], "key_id": "ab" * 8, "public_key": _foreign_spki("x25519"), "algorithm": "X25519"}
    )
    dump.vault_entries[0]["signing_key_id"] = "ab" * 8
    report = verify_dump(dump)
    assert "CHAIN_UNSUPPORTED_ALGORITHM" in {f.code for f in report.vault.failures}
    assert UncomputableAlgorithm(None, "build") in report.uncomputable.algorithms
    assert report.verdict == "failed"


def test_a_fips_host_dump_with_a_key_of_an_unknown_type_that_checks_nothing_is_unverifiable(fips_host: Any) -> None:
    """That key changes no outcome, so the counterfactual holds."""
    dump = load_dump(str(LIVE_DUMP))
    dump.signing_keys.append(
        {**dump.signing_keys[0], "key_id": "ab" * 8, "public_key": _foreign_spki("x25519"), "algorithm": "X25519"}
    )
    assert verify_dump(dump).verdict == "unverifiable"


def test_help_says_exit_4_is_a_host_refusal_and_an_unknown_key_type_is_1(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = _cli(["--help"], capsys)
    assert re.search(r" 4 {2}COULD NOT VERIFY: the input was read, this host refused to compute", out)
    assert "a check under a key of a type this verifier cannot compute, which the input alone asserts" in " ".join(
        out.split()
    )


def test_the_same_dump_on_a_host_that_computes_ed25519_is_not_unverifiable() -> None:
    report = verify_dump(load_dump(str(LIVE_DUMP)))
    assert report.ok
    assert report.uncomputable == Uncomputable(0, [])


# --- the CLI ---


_LISTED_UNCHECKED = (
    "Each failure is listed below; the could-not-compute ones read CHAIN_UNSUPPORTED_ALGORITHM, and any other "
    "is marked as resting on key statements this host could not check."
)


def _cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run_cli(argv)
    return code, capsys.readouterr().out


def test_the_cli_reads_could_not_verify_and_exits_4_on_an_export(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "export.json"
    target.write_text(json.dumps(_load("valid.json")))
    code, out = _cli([str(target)], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (audit-export)"
    flat = " ".join(line.strip() for line in out.splitlines())
    assert (
        unverifiable_detail(Uncomputable(3, [UncomputableAlgorithm("Ed25519", "host")], assumed="data-and-key-statements"))
        in flat
    )
    assert _LISTED_UNCHECKED in flat
    assert re.search(r"broken at pos \d+: \[CHAIN_UNSUPPORTED_ALGORITHM\]", out)
    assert "[FAIL]" not in out
    code, out = _cli([str(target), "--report-format", "json"], capsys)
    assert code == 4
    parsed = json.loads(out)
    assert (parsed["verdict"], parsed["valid"]) == ("unverifiable", False)
    assert parsed["uncomputable"] == {
        "count": 3,
        "algorithms": [{"algorithm": "Ed25519", "cause": "host"}],
        "consequences": [],
        "assumed": "data-and-key-statements",
        "anchorAlgorithms": [],
    }


def test_the_cli_reads_could_not_verify_and_exits_4_on_a_dump(
    fips_host: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _cli([str(LIVE_DUMP)], capsys)
    assert code == 4
    assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (dump)"
    assert _LISTED_UNCHECKED in " ".join(line.strip() for line in out.splitlines())
    assert "[CHAIN_UNSUPPORTED_ALGORITHM]" in out
    code, out = _cli([str(LIVE_DUMP), "-f", "json"], capsys)
    assert code == 4
    parsed = json.loads(out)
    assert (parsed["verdict"], parsed["ok"]) == ("unverifiable", False)
    assert parsed["uncomputable"]["algorithms"] == [{"algorithm": "Ed25519", "cause": "host"}]


def test_the_cli_exits_1_when_a_real_failure_sits_beside_them(
    fips_host: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exp = _load("valid.json")
    exp["entries"][1]["integrity"]["payloadHash"] = "ab" * 32
    target = tmp_path / "export.json"
    target.write_text(json.dumps(exp))
    code, out = _cli([str(target)], capsys)
    assert code == 1
    assert out.startswith("[FAIL]")
