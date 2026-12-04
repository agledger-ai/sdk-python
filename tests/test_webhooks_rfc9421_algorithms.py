"""RFC 9421 webhook deliveries under every algorithm a Server signs them with.

Each delivery is signed here the way the Server's webhook signer does it: the
signature base over ``content-digest`` and ``x-agledger-idempotency-key``, the
``alg`` parameter naming the vault key's algorithm, and the signature in that
algorithm's raw form (ECDSA as low-S ``r||s``, ML-DSA pure with the empty
context), base64 in the ``Signature`` header.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384

from agledger import SignatureAlgorithmUnavailableError, SignatureVerificationError
from agledger.webhooks import (
    construct_event_rfc9421,
    verify as webhook_verify,
    verify_rfc9421,
)

BODY = json.dumps({"type": "signal.emitted", "data": {"recordId": "rec-1", "signal": "SETTLE"}, "id": "evt-9"})
IDK = "11111111-2222-3333-4444-555555555555"
KEY_ID = "0f1e2d3c4b5a6978"
NOW = 1_796_428_800

#: The algorithm's RFC 9421 name, as the Server puts it in ``alg``.
RFC9421_ALG = {
    "Ed25519": "ed25519",
    "ES256": "ecdsa-p256-sha256",
    "ES384": "ecdsa-p384-sha384",
    "ML-DSA-65": "ml-dsa-65",
    "ML-DSA-87": "ml-dsa-87",
}
SIGNATURE_LENGTH = {"Ed25519": 64, "ES256": 64, "ES384": 96, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
_P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
_P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

Signer = Callable[[bytes], bytes]


def make_key(alg: str) -> tuple[Signer, str]:
    """A fresh key: how it signs, and its base64 SPKI DER as the Server publishes it."""
    priv: Any
    if alg == "Ed25519":
        priv = ed25519.Ed25519PrivateKey.generate()
        sign: Signer = priv.sign
    elif alg in ("ES256", "ES384"):
        curve, digest, half, order = (
            (ec.SECP256R1(), SHA256(), 32, _P256_ORDER) if alg == "ES256" else (ec.SECP384R1(), SHA384(), 48, _P384_ORDER)
        )
        priv = ec.generate_private_key(curve)

        def sign(data: bytes) -> bytes:
            r, s = decode_dss_signature(priv.sign(data, ec.ECDSA(digest)))
            s = min(s, order - s)  # the Server emits the low-S half
            return r.to_bytes(half, "big") + s.to_bytes(half, "big")

    else:
        priv = (mldsa.MLDSA65PrivateKey if alg == "ML-DSA-65" else mldsa.MLDSA87PrivateKey).generate()
        sign = priv.sign
    spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return sign, base64.b64encode(spki).decode()


def deliver(sign: Signer, alg: str, *, body: str = BODY, created: int = NOW) -> dict[str, str]:
    """The headers the Server sends, ``alg`` naming the given RFC 9421 algorithm."""
    digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()}:"
    params = f'("content-digest" "x-agledger-idempotency-key");created={created};keyid="{KEY_ID}";alg="{alg}"'
    base = f'"content-digest": {digest}\n"x-agledger-idempotency-key": {IDK}\n"@signature-params": {params}'
    return {
        "Content-Digest": digest,
        "Signature-Input": f"sig1={params}",
        "Signature": f"sig1=:{base64.b64encode(sign(base.encode())).decode()}:",
        "X-AGLedger-Idempotency-Key": IDK,
    }


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(webhook_verify.time, "time", lambda: float(NOW))


ALGS = list(RFC9421_ALG)


@pytest.mark.parametrize("alg", ALGS)
def test_a_delivery_verifies_under_the_key_it_was_signed_with(alg: str) -> None:
    sign, spki = make_key(alg)
    headers = deliver(sign, RFC9421_ALG[alg])
    assert len(base64.b64decode(headers["Signature"][6:-1])) == SIGNATURE_LENGTH[alg]
    assert verify_rfc9421(headers, BODY, spki) is True
    keys = [{"keyId": KEY_ID, "algorithm": alg, "publicKey": spki, "activatedAt": "2026-01-01T00:00:00.000000Z", "retiredAt": None}]
    assert verify_rfc9421(headers, BODY.encode(), keys) is True
    assert construct_event_rfc9421(headers, BODY, keys)["type"] == "signal.emitted"


@pytest.mark.parametrize("alg", ALGS)
def test_a_tampered_body_fails(alg: str) -> None:
    sign, spki = make_key(alg)
    headers = deliver(sign, RFC9421_ALG[alg])
    assert verify_rfc9421(headers, BODY + " ", spki) is False
    # Re-digested to match the edited body, it still fails the signature.
    edited = BODY.replace("SETTLE", "HOLD")
    headers["Content-Digest"] = f"sha-256=:{base64.b64encode(hashlib.sha256(edited.encode()).digest()).decode()}:"
    assert verify_rfc9421(headers, edited, spki) is False
    with pytest.raises(SignatureVerificationError):
        construct_event_rfc9421(headers, edited, spki)


@pytest.mark.parametrize("alg", ALGS)
@pytest.mark.parametrize("declared", ALGS)
def test_an_alg_that_is_not_the_keys_fails_though_the_signature_holds(alg: str, declared: str) -> None:
    # The declared alg is inside the signed params, so the signature verifies
    # over the base and only the alg check can refuse it.
    sign, spki = make_key(alg)
    assert verify_rfc9421(deliver(sign, RFC9421_ALG[declared]), BODY, spki) is (alg == declared)


@pytest.mark.parametrize("alg", ALGS)
def test_a_delivery_with_no_alg_is_checked_under_the_keys_algorithm(alg: str) -> None:
    sign, spki = make_key(alg)
    headers = deliver(sign, RFC9421_ALG[alg])
    other_sign, _ = make_key(alg)
    assert verify_rfc9421(headers, BODY, spki) is True
    headers_other = deliver(other_sign, RFC9421_ALG[alg])
    assert verify_rfc9421(headers_other, BODY, spki) is False


@pytest.mark.parametrize(
    ("signed_by", "checked_under"),
    [("ML-DSA-65", "ML-DSA-87"), ("ML-DSA-87", "ML-DSA-65"), ("ES384", "ES256"), ("ES256", "ES384"), ("ML-DSA-87", "ES384")],
)
def test_a_signature_under_another_key_type_fails(signed_by: str, checked_under: str) -> None:
    sign, _ = make_key(signed_by)
    _, spki = make_key(checked_under)
    assert verify_rfc9421(deliver(sign, RFC9421_ALG[checked_under]), BODY, spki) is False


def test_an_es384_signature_in_der_fails() -> None:
    priv = ec.generate_private_key(ec.SECP384R1())
    pub = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    der = deliver(lambda data: priv.sign(data, ec.ECDSA(SHA384())), "ecdsa-p384-sha384")
    assert verify_rfc9421(der, BODY, pub) is False


def test_an_es384_signature_with_the_high_s_half_verifies_as_the_server_verifies_it() -> None:
    priv = ec.generate_private_key(ec.SECP384R1())
    pub = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()

    def high_s(data: bytes) -> bytes:
        r, s = decode_dss_signature(priv.sign(data, ec.ECDSA(SHA384())))
        s = max(s, _P384_ORDER - s)
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")

    assert verify_rfc9421(deliver(high_s, "ecdsa-p384-sha384"), BODY, pub) is True


def test_an_ml_dsa_signature_cut_short_fails() -> None:
    sign, spki = make_key("ML-DSA-87")
    assert verify_rfc9421(deliver(lambda data: sign(data)[:-1], "ml-dsa-87"), BODY, spki) is False


def test_an_ml_dsa_44_key_signs_no_webhook_delivery() -> None:
    priv = mldsa.MLDSA44PrivateKey.generate()
    spki = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    assert verify_rfc9421(deliver(priv.sign, "ml-dsa-44"), BODY, spki) is False


@pytest.mark.parametrize("alg", ALGS)
def test_both_edges_of_the_replay_window_hold(alg: str) -> None:
    sign, spki = make_key(alg)
    name = RFC9421_ALG[alg]
    assert verify_rfc9421(deliver(sign, name, created=NOW - 300), BODY, spki) is True
    assert verify_rfc9421(deliver(sign, name, created=NOW - 301), BODY, spki) is False
    assert verify_rfc9421(deliver(sign, name, created=NOW + 300), BODY, spki) is True
    assert verify_rfc9421(deliver(sign, name, created=NOW + 301), BODY, spki) is False
    assert verify_rfc9421(deliver(sign, name, created=NOW - 60), BODY, spki, tolerance_seconds=59) is False


@pytest.fixture
def no_ml_dsa(monkeypatch: pytest.MonkeyPatch) -> None:
    """A host whose ``cryptography`` cannot compute or even load ML-DSA."""
    from cryptography.exceptions import UnsupportedAlgorithm

    real = webhook_verify.runtime_can_compute
    monkeypatch.setattr(webhook_verify, "runtime_can_compute", lambda name: not name.startswith("ML-DSA-") and real(name))
    real_load = serialization.load_der_public_key

    def load(data: bytes, *args: Any, **kwargs: Any) -> Any:
        if data.startswith(bytes.fromhex("3082")) and b"\x60\x86\x48\x01\x65\x03\x04\x03" in data[:24]:
            raise UnsupportedAlgorithm("ML-DSA is not supported by this backend")
        return real_load(data, *args, **kwargs)

    monkeypatch.setattr(serialization, "load_der_public_key", load)


@pytest.mark.parametrize("alg", ["ML-DSA-65", "ML-DSA-87"])
def test_a_host_that_cannot_compute_ml_dsa_says_so_rather_than_failing_the_signature(
    alg: str, no_ml_dsa: None
) -> None:
    sign, spki = make_key(alg)
    headers = deliver(sign, RFC9421_ALG[alg])
    with pytest.raises(SignatureAlgorithmUnavailableError) as excinfo:
        verify_rfc9421(headers, BODY, spki)
    assert excinfo.value.algorithm == alg
    assert "NOT a failed signature" in str(excinfo.value)
    assert "ML-DSA" in str(excinfo.value)
    assert "ecdsa-p384-sha384" in str(excinfo.value)
    # What the sender controls still decides a reject without asking the host.
    assert verify_rfc9421(deliver(sign, "ecdsa-p384-sha384"), BODY, spki) is False
    assert verify_rfc9421(deliver(lambda data: sign(data)[:-1], RFC9421_ALG[alg]), BODY, spki) is False
    assert verify_rfc9421(headers, BODY + " ", spki) is False


def test_a_host_without_ml_dsa_still_verifies_ecdsa(no_ml_dsa: None) -> None:
    sign, spki = make_key("ES384")
    assert verify_rfc9421(deliver(sign, "ecdsa-p384-sha384"), BODY, spki) is True


# --- deliveries the Server's own webhook signer produced, one per algorithm ---

_SERVER_DELIVERIES: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "webhook-rfc9421-server-4.0.0.json").read_text()
)


@pytest.mark.parametrize("delivery", _SERVER_DELIVERIES, ids=[d["name"] for d in _SERVER_DELIVERIES])
def test_a_delivery_the_server_signed_verifies(delivery: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    headers: dict[str, str] = delivery["headers"]
    created = int(headers["Signature-Input"].split("created=")[1].split(";")[0])
    monkeypatch.setattr(webhook_verify.time, "time", lambda: float(created))
    assert f'alg="{RFC9421_ALG[delivery["name"]]}"' in headers["Signature-Input"]
    assert verify_rfc9421(headers, delivery["body"], delivery["publicKey"]) is True
    assert verify_rfc9421(headers, delivery["body"] + " ", delivery["publicKey"]) is False
    _, other = make_key(delivery["name"])
    assert verify_rfc9421(headers, delivery["body"], other) is False
