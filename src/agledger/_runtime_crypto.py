"""Whether the host runtime can actually compute a signature algorithm.

Knowing that this build implements an algorithm is only half of whether a
signature can be checked. The other half is whether the HOST RUNTIME will
perform the operation, and a runtime can refuse: an active OpenSSL FIPS
provider carries no EdDSA, so ``cryptography`` rejects a perfectly good Ed25519
key, either at load or at verify depending on how it was built. A runtime can
also refuse everything: see :func:`runtime_computes_nothing`.

Both refusals are reported as a runtime error, never as a failed signature: a
failed signature is indistinguishable from a forgery, and would tell an auditor
an intact chain had been tampered with, and a webhook receiver that every
legitimate delivery was forged.

Lives here, outside ``agledger.verify``, so the webhook path can use it without
pulling in the verify extra's dependencies.
"""

from __future__ import annotations

import base64
from typing import Any, Literal

# Fixed (key, message, signature) triples, byte-identical to
# ``@agledger/verify-core``'s ALGORITHM_KATS so both SDKs agree on which
# runtimes can compute what.
#
# Deliberately fixed, self-contained bytes rather than a freshly generated
# keypair or anything read from the data under verification: promoting a
# signature failure to "not checked" is a security-relevant downgrade, so the
# signal that triggers it must be one no attacker can influence.
_KAT_MESSAGE = b"AGLedger verifier runtime known-answer test"

_ALGORITHM_KATS: dict[str, tuple[str, str]] = {
    "Ed25519": (
        "MCowBQYDK2VwAyEAjChcTn8MOj5h5PpKz/+MvHfomativmvfmC1zV5Sczfo=",
        (
            "iinDVfJ5uwoE4aWjLhunX340+yPlu4l2S8RFG+IfXqzWoiIXYL/ND7+ouGVzAnejozCE"
            "rkL9GneR1sc3vY1sAg=="
        ),
    ),
    "ES256": (
        (
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEyJ40hViXjp41rIWYdbJT9bUHWVjYWps"
            "OLKdc4F1L+c4reEK7WmCx1fI4sl0okBN/lNvhZT+0HZ44aUw5HKmFA=="
        ),
        (
            "eQ8fKfXT5GuBUz7gueqcq9hTmzrJlSuaoF/ukCPtKJsxqrynVgIREn/XMPKbdSHp7wMy"
            "FOEAgmbVfoMDnR5x/Q=="
        ),
    ),
    "ES384": (
        (
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEnBY5YY4NaY21MROLzLa8e3jw6c5j1ebNFv29"
            "jDnB+aNAGuxk1dGLJptcDTnsgpw45lR2hCjiKUseIf95Tao2LR9SrdhFajS4kU67c8kj"
            "g/pes9LO69ot8cQIfu+yToni"
        ),
        (
            "UevJXyi6EMz+GTK52SSfBb1A+Z8e4rojB/8AYjR9WaVvwU65cd8ih1hBWA3NuGsCPFry"
            "TiHQ+o6GQT8hg7XbIBrK/24XJwR9QnPAlojJM2GdAIiTstx+xkKYOmA5TnVQ"
        ),
    ),
    # ML-DSA (FIPS 204), pure, empty context: the same bytes as verify-core's
    # ml-dsa-kats.ts.
    "ML-DSA-44": (
        (
            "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"
            "oIqaWU6YaX4="
        ),
        (
            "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"
            "AAAAAAAAAAAAAAAAAAAAAAAAABAdKzc="
        ),
    ),
    "ML-DSA-65": (
        (
            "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"
        ),
        (
            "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"
        ),
    ),
    "ML-DSA-87": (
        (
            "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"
            "D7VQ2sH60Rjr672k0w=="
        ),
        (
            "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"
        ),
    ),
}

_CACHE: dict[str, bool] = {}

AlgorithmName = Literal["Ed25519", "ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

# SPKI DER prefix for an Ed25519 public key: SEQUENCE(44) { SEQUENCE(5) {
# OID 1.3.101.112 } BIT STRING(33) }. RFC 8410 fixes the whole structure, so an
# Ed25519 SPKI is always these 12 bytes followed by the 32-byte key.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED25519_SPKI_LENGTH = 44
_ED25519_RAW_LENGTH = 32


def looks_like_ed25519_key(raw: bytes) -> bool:
    """Whether these bytes DECLARE themselves an Ed25519 public key, judged
    without ``cryptography``.

    Needed because a host that refuses EdDSA may refuse at key load, leaving no
    key object to ask about the algorithm. Reading the OID directly separates
    "this is an Ed25519 key my runtime will not touch" from "these are garbage
    bytes", which is the difference between an environment problem and tamper.
    Structure only: it says nothing about whether the key is valid or trusted.
    """
    return raw.startswith(_ED25519_SPKI_PREFIX) and len(raw) == _ED25519_SPKI_LENGTH


# SPKI DER prefix and total length per ML-DSA parameter set: SEQUENCE {
# SEQUENCE { OID 2.16.840.1.101.3.4.3.17/18/19 } BIT STRING { key } }, with no
# parameters, so every key of a set is these bytes followed by its raw key.
_ML_DSA_SPKI: tuple[tuple[str, bytes, int], ...] = (
    ("ML-DSA-44", bytes.fromhex("30820532300b06096086480165030403110382052100"), 1334),
    ("ML-DSA-65", bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1974),
    ("ML-DSA-87", bytes.fromhex("30820a32300b060960864801650304031303820a2100"), 2614),
)


def declared_key_algorithm(raw: bytes) -> str | None:
    """The algorithm these SPKI bytes DECLARE by their structure, judged
    without ``cryptography``: ``"Ed25519"``, an ML-DSA parameter set, or None.

    Widens :func:`looks_like_ed25519_key` to every algorithm a host can refuse
    at load: a ``cryptography`` build without ML-DSA cannot load an ML-DSA key,
    and that must read as "not verified here", not as tamper. Mirrors
    verify-core's ``declaredKeyAlgorithm``.
    """
    if looks_like_ed25519_key(raw):
        return "Ed25519"
    for name, prefix, length in _ML_DSA_SPKI:
        if len(raw) == length and raw.startswith(prefix):
            return name
    return None


def _run_kat(alg_name: str) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ec import (
        ECDSA,
        SECP256R1,
        SECP384R1,
        EllipticCurvePublicKey as _EC,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey as _Ed,
    )
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.hashes import SHA256, SHA384
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    spki_base64, signature_base64 = _ALGORITHM_KATS[alg_name]
    key: Any = load_der_public_key(base64.b64decode(spki_base64))
    signature = base64.b64decode(signature_base64)

    if alg_name.startswith("ML-DSA-"):
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA44PublicKey,
            MLDSA65PublicKey,
            MLDSA87PublicKey,
        )

        expected = {
            "ML-DSA-44": MLDSA44PublicKey,
            "ML-DSA-65": MLDSA65PublicKey,
            "ML-DSA-87": MLDSA87PublicKey,
        }[alg_name]
        if not isinstance(key, expected):
            return False
        key.verify(signature, _KAT_MESSAGE)
        return True

    if alg_name == "Ed25519":
        if not isinstance(key, _Ed):
            return False
        key.verify(signature, _KAT_MESSAGE)
        return True

    curve, digest, half = (SECP384R1, SHA384(), 48) if alg_name == "ES384" else (SECP256R1, SHA256(), 32)
    if not isinstance(key, _EC) or not isinstance(key.curve, curve) or len(signature) != 2 * half:
        return False
    r = int.from_bytes(signature[:half], "big")
    s = int.from_bytes(signature[half:], "big")
    key.verify(encode_dss_signature(r, s), _KAT_MESSAGE, ECDSA(digest))
    return True


def runtime_can_compute(alg_name: str) -> bool:
    """Whether this host can compute ``alg_name``, proven against a known-good
    signature. Covers both refusal points, since the probe loads a key and then
    verifies with it.

    Any outcome other than a confirmed success counts as incapable: a runtime
    that cannot confirm a signature known to be valid cannot be trusted to tell
    a good signature from a forged one. Fail closed, and callers must surface
    this as "could not check", never as a pass and never as a failed signature.

    An algorithm with no known-answer vector is a packaging error rather than a
    runtime gap, so it reports capable and leaves real verification in charge.
    """
    cached = _CACHE.get(alg_name)
    if cached is not None:
        return cached
    if alg_name not in _ALGORITHM_KATS:
        supported = True
    else:
        try:
            supported = _run_kat(alg_name)
        except Exception:
            supported = False
    _CACHE[alg_name] = supported
    return supported


# SHA-256 of _KAT_MESSAGE: the baseline every OpenSSL provider computes.
_BASELINE = "SHA-256"
_BASELINE_DIGEST = "d6ee975e4d80191f9ca823636520e5026106b56926bed79e85c915b14073b441"


def _run_baseline() -> bool:
    from cryptography.hazmat.primitives import hashes

    digest = hashes.Hash(hashes.SHA256())
    digest.update(_KAT_MESSAGE)
    return digest.finalize().hex() == _BASELINE_DIGEST


def runtime_computes_nothing() -> bool:
    """Whether this ``cryptography`` build computes nothing on this host, not
    even SHA-256 over fixed bytes. Tells "this algorithm is refused" (an
    active OpenSSL FIPS provider and Ed25519) from "no algorithm is": a pip
    wheel of ``cryptography`` carries its own OpenSSL, and when the OpenSSL
    configuration names a FIPS provider that OpenSSL cannot activate (the
    module is absent, or another OpenSSL in the process already holds it) and
    sets ``default_properties = fips=yes``, nothing it fetches resolves.

    Asked only to explain a refusal, never to decide one: each algorithm's
    own known-answer test decides whether this host computes it. False when
    ``cryptography`` is not installed at all, which is not this state."""
    cached = _CACHE.get(_BASELINE)
    if cached is None:
        try:
            import cryptography  # noqa: F401  # pyright: ignore[reportUnusedImport]
        except ImportError:
            return False
        try:
            cached = _run_baseline()
        except Exception:
            cached = False
        _CACHE[_BASELINE] = cached
    return not cached


def openssl_fips_active() -> bool:
    """Whether ``cryptography`` reports the OpenSSL FIPS provider active,
    best effort. Used only to explain a refusal, never to decide one."""
    try:
        from cryptography.hazmat.bindings._rust import openssl as rust_openssl

        return bool(rust_openssl.is_fips_enabled())
    except Exception:
        return False


def cryptography_build() -> tuple[str, str]:
    """``("cryptography <version>", "<OpenSSL version text>")`` for the build
    in use, each ``"unknown"`` when it cannot be read."""
    try:
        import cryptography

        library = f"cryptography {cryptography.__version__}"
    except Exception:
        library = "cryptography (version unknown)"
    try:
        from cryptography.hazmat.bindings._rust import openssl as rust_openssl

        openssl = str(rust_openssl.openssl_version_text())
    except Exception:
        openssl = "OpenSSL (version unknown)"
    return library, openssl


def active_openssl_conf() -> str | None:
    """The ``OPENSSL_CONF`` this process was started with, if any."""
    import os

    return os.environ.get("OPENSSL_CONF") or None


def no_provider_cause(library: str | None = None, openssl: str | None = None, conf: str | None = None) -> str:
    """The cause, as a clause, when :func:`runtime_computes_nothing`: names
    the build and the configuration, and no algorithm. Each argument left
    None is read from this process."""
    if library is None or openssl is None:
        library, openssl = cryptography_build()
        conf = active_openssl_conf()
    where = f" (OPENSSL_CONF={conf})" if conf else ""
    return (
        f"this cryptography build ({library}, {openssl}) has no usable OpenSSL provider under the OpenSSL "
        f"configuration active here{where}, so it computes no algorithm at all, not even SHA-256"
    )


def no_provider_remedy(runner: str = "the verifier") -> str:
    """The next step when :func:`runtime_computes_nothing`, for ``runner``
    (what runs on this host), as a sentence."""
    return (
        "Use the distribution's cryptography package (python3-cryptography on RHEL and UBI), which uses the "
        "host's own OpenSSL and its FIPS provider: in a virtual environment, create it with "
        "--system-site-packages before installing agledger, so pip keeps that build, or uninstall the "
        f"cryptography pip installed there. Or run {runner} under an OpenSSL configuration this "
        "cryptography build can load."
    )


#: :func:`no_provider_remedy` for the offline verifier.
NO_PROVIDER_REMEDY = no_provider_remedy().removesuffix(".") + "; the input is portable and the verification is offline."
