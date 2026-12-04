"""ES384 vault keys in the Python verifier: ECDSA P-384 over SHA-384, raw
``r||s`` of 96 bytes, COSE alg -35 on chain entries and key statements. A port
of verify-core's ES384 tests."""

from __future__ import annotations

import base64
import importlib
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, HashAlgorithm

from agledger import _runtime_crypto
from agledger.verify.key_statements import compute_key_trust
from agledger.verify.verify_export import RegisteredKey, verify_cose_sign1

from .key_statement_helpers import (
    T0,
    T1,
    T2,
    encode_payload,
    make_key,
    row,
    sign_statement,
    statement,
)

verify_export: Any = importlib.import_module("agledger.verify.verify_export")

KAT_MESSAGE = b"AGLedger verifier runtime known-answer test"
KEY_ID = "0011223344556677"


def _spki(private: Any) -> str:
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def _p1363(private: ec.EllipticCurvePrivateKey, digest: HashAlgorithm) -> Callable[[bytes], bytes]:
    def sign(tbs: bytes) -> bytes:
        r, s = decode_dss_signature(private.sign(tbs, ec.ECDSA(digest)))
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")

    return sign


def _envelope(alg: int, sign: Callable[[bytes], bytes], signature: bytes | None = None) -> bytes:
    protected = cbor2.dumps({1: alg, 4: bytes.fromhex(KEY_ID)}, canonical=True)
    payload = cbor2.dumps({"predicate": {}}, canonical=True)
    tbs = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
    sig = signature if signature is not None else sign(tbs)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig]), canonical=True)


def test_a_p384_key_resolves_to_es384_and_its_kat_runs() -> None:
    private = ec.generate_private_key(ec.SECP384R1())
    resolved = verify_export._resolve_key_algorithm(_spki(private))  # pyright: ignore[reportPrivateUsage]
    assert resolved == verify_export.KeyAlgorithm("ES384", (-35,), 96, True)
    assert _runtime_crypto.runtime_can_compute("ES384")


def test_the_kat_is_the_typescript_verifiers_bytes() -> None:
    spki, sig = _runtime_crypto._ALGORITHM_KATS["ES384"]  # pyright: ignore[reportPrivateUsage]
    raw = base64.b64decode(sig)
    assert len(raw) == 96
    public: Any = serialization.load_der_public_key(base64.b64decode(spki))
    assert isinstance(public.curve, ec.SECP384R1)


def test_envelopes_under_an_es384_key() -> None:
    private = ec.generate_private_key(ec.SECP384R1())
    key = RegisteredKey(spki_base64=_spki(private), source="supplied")
    sign = _p1363(private, SHA384())
    assert verify_cose_sign1(_envelope(-35, sign), key) == "ok"
    assert verify_cose_sign1(_envelope(-35, sign, sign(b"other bytes")), key) == "invalid"
    # A SHA-256 signature, and a DER one, do not verify.
    assert verify_cose_sign1(_envelope(-35, _p1363(private, SHA256())), key) == "invalid"
    assert verify_cose_sign1(_envelope(-35, lambda tbs: private.sign(tbs, ec.ECDSA(SHA384()))), key) == "invalid"
    # -35 only: ES256's label, ESP384 (-51) and EdDSA are a mismatch.
    for alg in (-7, -51, -8):
        assert verify_cose_sign1(_envelope(alg, sign), key) == "alg-mismatch"
    assert verify_cose_sign1(_envelope(-35, sign, bytes(96)), key) == "unsigned"
    assert verify_cose_sign1(_envelope(-35, sign, bytes(64)), key) == "invalid"


def test_an_es384_key_takes_over_from_ed25519_and_hands_over_to_ml_dsa_87() -> None:
    c, e, q = make_key(), make_key("ES384"), make_key("ML-DSA-87")
    first = statement("succession", e, endorser=c, signers=[c, e], activated_at=T1)
    second = statement("succession", q, endorser=e, signers=[e, q], activated_at=T2)
    trust = compute_key_trust(
        keys=[row(c, T0), row(e, T1), row(q, T2)],
        statements=[first, second],
        trust_anchors=[f"sha256:{q.digest}"],
    )
    assert trust.findings == []
    assert sorted(trust.trusted) == sorted([c.digest, e.digest, q.digest])
    # -7 is ES256's label: an ES384 statement signature under it is refused.
    bad = sign_statement(encode_payload(first.payload), e, -7)
    refused = compute_key_trust(
        keys=[],
        statements=[replace(first, cose=[first.cose[0], bad])],
        trust_anchors=[f"sha256:{c.digest}"],
    )
    assert [f.code for f in refused.findings] == ["KEY_STATEMENT_INVALID"]
