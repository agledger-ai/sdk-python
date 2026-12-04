"""ML-DSA (FIPS 204) vault keys in the Python verifier: pure ML-DSA with an
empty context over the COSE Sig_structure, COSE alg -48/-49/-50, SPKI keys.
A port of verify-core's ``ml-dsa.test.ts`` and ``ml-dsa-key-load-refusal.test.ts``."""

from __future__ import annotations

import base64
import importlib
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)

from agledger import _runtime_crypto
from agledger.verify.key_statements import compute_key_trust
from agledger.verify.verify_export import RegisteredKey, verify_cose_sign1

from .key_statement_helpers import (
    T0,
    T1,
    encode_payload,
    make_key,
    row,
    sign_statement,
    statement,
)

# ``agledger.verify`` re-exports a function named verify_export, so the module
# itself is fetched by name.
verify_export: Any = importlib.import_module("agledger.verify.verify_export")

KAT_MESSAGE = b"AGLedger verifier runtime known-answer test"
KEY_ID = "0011223344556677"

SETS: list[tuple[str, Any, int, int]] = [
    ("ML-DSA-44", MLDSA44PrivateKey, -48, 2420),
    ("ML-DSA-65", MLDSA65PrivateKey, -49, 3309),
    ("ML-DSA-87", MLDSA87PrivateKey, -50, 4627),
]


def _spki(private: Any) -> str:
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def _envelope(alg: int, sign: Callable[[bytes], bytes], signature: bytes | None = None) -> bytes:
    protected = cbor2.dumps({1: alg, 4: bytes.fromhex(KEY_ID)}, canonical=True)
    payload = cbor2.dumps({"predicate": {}}, canonical=True)
    tbs = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
    sig = signature if signature is not None else sign(tbs)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig]), canonical=True)


@pytest.mark.parametrize(("name", "cls", "alg", "sig_length"), SETS)
def test_an_ml_dsa_key_resolves_from_its_spki_and_its_kat_runs(name: str, cls: Any, alg: int, sig_length: int) -> None:
    resolved = verify_export._resolve_key_algorithm(_spki(cls.generate()))  # pyright: ignore[reportPrivateUsage]
    assert resolved == verify_export.KeyAlgorithm(name, (alg,), sig_length, True)
    assert _runtime_crypto.runtime_can_compute(name)


@pytest.mark.parametrize(("name", "cls", "alg", "sig_length"), SETS)
def test_envelopes_under_an_ml_dsa_key(name: str, cls: Any, alg: int, sig_length: int) -> None:
    private = cls.generate()
    key = RegisteredKey(spki_base64=_spki(private), source="supplied")
    sign: Callable[[bytes], bytes] = private.sign
    assert verify_cose_sign1(_envelope(alg, sign), key) == "ok"
    assert verify_cose_sign1(_envelope(alg, sign, sign(b"other bytes")), key) == "invalid"
    assert verify_cose_sign1(_envelope(-8, sign), key) == "alg-mismatch"
    assert verify_cose_sign1(_envelope(-49 if alg != -49 else -48, sign), key) == "alg-mismatch"
    assert verify_cose_sign1(_envelope(alg, sign, bytes(sig_length)), key) == "unsigned"
    assert verify_cose_sign1(_envelope(alg, sign, bytes(64)), key) == "invalid"


def test_the_kats_are_the_typescript_verifiers_bytes() -> None:
    for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        spki, sig = _runtime_crypto._ALGORITHM_KATS[name]  # pyright: ignore[reportPrivateUsage]
        public: Any = serialization.load_der_public_key(base64.b64decode(spki))
        public.verify(base64.b64decode(sig), KAT_MESSAGE)
        assert _runtime_crypto.declared_key_algorithm(base64.b64decode(spki)) == name


def test_a_key_this_host_cannot_load_is_an_algorithm_gap_not_tamper(monkeypatch: pytest.MonkeyPatch) -> None:
    private = MLDSA65PrivateKey.generate()
    spki = _spki(private)
    key = RegisteredKey(spki_base64=spki, source="supplied")
    env = _envelope(-49, private.sign)

    def refuse(data: bytes) -> Any:
        if _runtime_crypto.declared_key_algorithm(data) is not None and len(data) > 44:
            raise ValueError("unsupported key type")
        return serialization.load_der_public_key(data)

    monkeypatch.setattr(verify_export, "_load_der_public_key", refuse)
    monkeypatch.setattr(verify_export, "_KEY_ALG_CACHE", {})
    monkeypatch.setattr(_runtime_crypto, "_CACHE", {"ML-DSA-65": False})
    assert verify_cose_sign1(env, key) == "unsupported-key-algorithm"
    detail = verify_export._describe_unsupported_algorithm("k", spki)  # pyright: ignore[reportPrivateUsage]
    assert "ML-DSA-65" in detail and "upgrade cryptography" in detail and "NOT tamper evidence" in detail
    truncated = RegisteredKey(spki_base64=base64.b64encode(base64.b64decode(spki)[:1000]).decode(), source="supplied")
    assert verify_cose_sign1(env, truncated) == "invalid"


def test_a_walk_pinned_to_the_ml_dsa_65_key_reaches_the_ed25519_key_through_its_own_half() -> None:
    c, n = make_key(), make_key("ML-DSA-65")
    genesis = statement("genesis", c, signers=[c], activated_at=T0)
    succ = statement("succession", n, endorser=c, signers=[c, n], activated_at=T1)
    trust = compute_key_trust(keys=[row(c, T0), row(n, T1)], statements=[genesis, succ], trust_anchors=[f"sha256:{n.digest}"])
    assert sorted(trust.trusted) == sorted([c.digest, n.digest])
    assert trust.findings == []
    assert trust.notes == []


def test_a_walk_pinned_to_the_ed25519_key_does_not_reach_the_ml_dsa_65_key() -> None:
    # A classical signature admits no ML-DSA key.
    c, n = make_key(), make_key("ML-DSA-65")
    genesis = statement("genesis", c, signers=[c], activated_at=T0)
    succ = statement("succession", n, endorser=c, signers=[c, n], activated_at=T1)
    trust = compute_key_trust(keys=[row(c, T0), row(n, T1)], statements=[genesis, succ], trust_anchors=[f"sha256:{c.digest}"])
    assert list(trust.trusted) == [c.digest]
    # An honest succession read from the wrong side: said, with the pin to use, and not a finding.
    assert trust.findings == []
    assert len(trust.notes) == 1
    assert f"Pin sha256:{n.digest} in trustAnchors" in trust.notes[0].detail


def test_an_ml_dsa_key_admits_an_ml_dsa_key_and_a_classical_key_still_admits_a_classical_one() -> None:
    a, b = make_key("ML-DSA-65"), make_key("ML-DSA-65")
    pq = compute_key_trust(
        keys=[row(a, T0), row(b, T1)],
        statements=[
            statement("genesis", a, signers=[a], activated_at=T0),
            statement("succession", b, endorser=a, signers=[a, b], activated_at=T1),
        ],
        trust_anchors=[f"sha256:{a.digest}"],
    )
    assert sorted(pq.trusted) == sorted([a.digest, b.digest])
    c, d = make_key(), make_key()
    classical = compute_key_trust(
        keys=[row(c, T0), row(d, T1)],
        statements=[
            statement("genesis", c, signers=[c], activated_at=T0),
            statement("succession", d, endorser=c, signers=[c, d], activated_at=T1),
        ],
        trust_anchors=[f"sha256:{c.digest}"],
    )
    assert sorted(classical.trusted) == sorted([c.digest, d.digest])


def test_an_ml_dsa_statement_signature_under_another_cose_alg_is_a_finding() -> None:
    c, n = make_key(), make_key("ML-DSA-65")
    genesis = statement("genesis", c, signers=[c], activated_at=T0)
    succ = statement("succession", n, endorser=c, signers=[c, n], activated_at=T1)
    bad = sign_statement(encode_payload(succ.payload), n, -8)
    trust = compute_key_trust(
        keys=[row(c, T0), row(n, T1)],
        statements=[genesis, replace(succ, cose=[succ.cose[0], bad])],
        trust_anchors=[f"sha256:{c.digest}"],
    )
    assert sorted(trust.trusted) == [c.digest]
    assert "KEY_STATEMENT_INVALID" in [f.code for f in trust.findings]
