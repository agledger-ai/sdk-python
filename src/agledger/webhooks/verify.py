"""
AGLedger SDK: Webhook signature verification.
Mirrors the TypeScript SDK's webhooks/verify.ts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast

from agledger._errors import (
    ConfigurationError,
    SignatureAlgorithmUnavailableError,
    SignatureVerificationError,
)
from agledger._runtime_crypto import (
    declared_key_algorithm,
    looks_like_ed25519_key,
    no_provider_cause,
    no_provider_remedy,
    runtime_can_compute,
    runtime_computes_nothing,
)
from agledger.webhooks._structured_fields import (
    ByteSequence,
    InnerList,
    Item,
    parse_dictionary,
    serialize_inner_list,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_TOLERANCE_SECONDS = 300

#: Clock skew allowed at each edge of a signing key's window when a delivery's
#: ``created`` time is placed in it. The Server publishes the same allowance to
#: receivers; it is fixed, and separate from the replay tolerance.
KEY_WINDOW_SKEW_MS = 300_000

#: Covered components a signed delivery signs, lowercased per RFC 9421.
RFC9421_COVERED_COMPONENTS = ("content-digest", "x-agledger-idempotency-key")


def sign_payload(raw_body: str, secret: str, timestamp: int | None = None) -> dict[str, Any]:
    """Sign a payload (for testing). Returns header, timestamp, signature."""
    ts = int(time.time()) if timestamp is None else timestamp
    signed_payload = f"{ts}.{raw_body}"
    signature = hmac.new(secret.encode(), signed_payload.encode(), hashlib.sha256).hexdigest()
    return {
        "header": f"t={ts},v1={signature}",
        "timestamp": ts,
        "signature": signature,
    }


def _parse_header(header: str) -> dict[str, Any] | None:
    ts: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        kv = part.split("=", 1)
        if len(kv) != 2:
            return None
        key, value = kv[0].strip(), kv[1].strip()
        if key == "t":
            # ASCII digits only, as @agledger/sdk reads it: int() would also
            # take "+123", "1_7" and other scripts' digits.
            if not re.fullmatch(r"[0-9]+", value):
                return None
            ts = int(value)
        elif key == "v1":
            signatures.append(value)
    if ts is None or not signatures:
        return None
    return {"timestamp": ts, "signatures": signatures}


def _resolve_tolerance(value: object) -> float:
    """The replay window in seconds: the caller's value capped at 300. A value
    that is not a finite number, 0 or more, raises instead of being capped:
    ``nan`` would make every freshness comparison false and so switch the
    window off. As ``@agledger/sdk`` refuses it."""
    # Typed float on the public functions, but checked here as it arrives.
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError("tolerance_seconds must be a finite number, 0 or more.")
    return min(value, MAX_TOLERANCE_SECONDS)


def _checked_secrets(secrets: str | Sequence[str]) -> list[str]:
    """The signing secrets as a list, refusing any that would let a caller forge.

    An empty secret is a valid HMAC key, so accepting one would let anyone
    compute a passing signature. An empty list, a secret that is not a ``str``,
    or a blank one is a configuration mistake, raised rather than reported as
    a failed delivery.
    """
    given = cast(object, secrets)  # The annotation is not a runtime guarantee.
    secret_list: list[object]
    if isinstance(given, str):
        secret_list = [given]
    elif isinstance(given, Sequence) and not isinstance(given, (bytes, bytearray)):
        secret_list = list(cast(Sequence[object], given))
    else:
        raise _not_a_str(given)
    if not secret_list:
        raise ConfigurationError(
            "The list of webhook signing secrets is empty. Pass the endpoint's secret, "
            "or a non-empty list of secrets during rotation."
        )
    for secret in secret_list:
        if not isinstance(secret, str):
            raise _not_a_str(secret)
        if not secret.strip():
            raise ConfigurationError(
                "Webhook signing secret is empty. Pass the endpoint's secret, "
                "or a non-empty list of secrets during rotation."
            )
    return cast(list[str], secret_list)


def _not_a_str(value: object) -> ConfigurationError:
    return ConfigurationError(
        f"A webhook signing secret must be a str, not {type(value).__name__}. "
        "Pass the endpoint's secret as text, or a list of them during rotation."
    )


def _body_text(raw_body: str | bytes) -> str | None:
    """The body as text. Frameworks hand the raw body over as bytes as often as
    str; bytes are read as UTF-8, and bytes that are not UTF-8 verify nothing
    (None). A bytes body used to be signed as its ``b'...'`` repr and so never
    verified."""
    if isinstance(raw_body, bytes):
        try:
            return raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return raw_body


def verify_signature(
    raw_body: str | bytes,
    header: str,
    secrets: str | Sequence[str],
    tolerance_seconds: float = MAX_TOLERANCE_SECONDS,
) -> bool:
    """Verify a webhook signature. Supports key rotation via list of secrets.

    Raises :class:`ConfigurationError` when the secret is not a ``str`` or is empty or blank, and
    ``ValueError`` when ``tolerance_seconds`` is not a finite number, 0 or more.
    """
    secret_list = _checked_secrets(secrets)
    tolerance = _resolve_tolerance(tolerance_seconds)
    body = _body_text(raw_body)
    parsed = _parse_header(header)
    if not parsed or body is None:
        return False

    now = int(time.time())
    if abs(now - parsed["timestamp"]) > tolerance:
        return False

    signed_payload = f"{parsed['timestamp']}.{body}"

    for secret in secret_list:
        expected = hmac.new(secret.encode(), signed_payload.encode(), hashlib.sha256).hexdigest()
        for sig in parsed["signatures"]:
            if hmac.compare_digest(sig.encode("utf-8"), expected.encode("ascii")):
                return True

    return False


def construct_event(
    raw_body: str | bytes,
    header: str,
    secrets: str | Sequence[str],
    tolerance_seconds: float = MAX_TOLERANCE_SECONDS,
) -> dict[str, Any]:
    """Verify signature and parse the webhook payload in one step.

    Raises SignatureVerificationError if signature is invalid.
    """
    if not verify_signature(raw_body, header, secrets, tolerance_seconds):
        raise SignatureVerificationError(
            "Webhook signature verification failed",
            payload=(raw_body if isinstance(raw_body, bytes) else raw_body.encode()) if raw_body else None,
        )
    return _parse_webhook_event(raw_body)


def _parse_webhook_event(raw_body: str | bytes) -> dict[str, Any]:
    """Parse a verified webhook body into a typed event (shared by both verify
    paths). A body that is JSON but not an object (a list, null) is carried as
    the event's data, as @agledger/sdk carries it, rather than raising."""
    loaded: object = json.loads(raw_body)
    if not isinstance(loaded, dict):
        return {"type": "unknown", "data": loaded, "timestamp": "", "id": None}
    parsed = cast(dict[str, Any], loaded)
    return {
        "type": parsed.get("type") or parsed.get("event", "unknown"),
        "data": parsed.get("data") or parsed.get("payload", parsed),
        "timestamp": parsed.get("timestamp") or parsed.get("created_at", ""),
        "id": parsed.get("id") or parsed.get("event_id"),
    }


# RFC 9421 webhook verification (ed25519, ecdsa-p256-sha256, ecdsa-p384-sha384,
# ml-dsa-65, ml-dsa-87).
#
# The asymmetric, opt-in signing tier (``signing_alg`` other than ``'hmac'``;
# the wire ``alg`` parameter reflects the Server's ACTIVE vault key). Deliveries are signed with the Server vault key as RFC
# 9421 HTTP Message Signatures; the receiver verifies against the published
# public key at GET /v1/verification-keys (matched by ``keyid``) and holds no
# secret, so it can check the Server's signature on a Settlement Signal on its
# own. The verification
# algorithm is dispatched from the resolved key's type, never from the
# attacker-writable ``alg`` parameter; when ``alg`` is present it is asserted
# against the key. Covered components are exactly ``content-digest`` (RFC 9530
# body integrity) and ``x-agledger-idempotency-key``; derived components are
# excluded because proxies rewrite them. ECDSA signatures are raw ``r||s``
# (64 bytes under P-256, 96 under P-384); ML-DSA is pure, with the empty
# context, at its fixed length (3309 bytes for ML-DSA-65, 4627 for ML-DSA-87).
# Requires the optional ``cryptography`` dependency
# (``pip install 'agledger[verify]'``); a ``cryptography`` build that cannot
# compute ML-DSA reports so rather than failing the signature.

#: The RFC 9421 ``alg`` name and the fixed signature length per algorithm a
#: Server signs webhook deliveries with, by the algorithm's registry name.
_RFC9421_ALGORITHMS: dict[str, tuple[str, int | None]] = {
    "Ed25519": ("ed25519", None),
    "ES256": ("ecdsa-p256-sha256", 64),
    "ES384": ("ecdsa-p384-sha384", 96),
    "ML-DSA-65": ("ml-dsa-65", 3309),
    "ML-DSA-87": ("ml-dsa-87", 4627),
}


class _MlDsaKey:
    """An ML-DSA-65 or ML-DSA-87 public key, held as its SPKI bytes so a host
    whose ``cryptography`` cannot load ML-DSA still knows what the key is."""

    def __init__(self, name: str, spki: bytes) -> None:
        self.name = name
        self.spki = spki





def _normalize_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Lowercase header keys and build each field's component value as RFC 9421
    section 2.1 does: every value trimmed, obsolete line folding replaced by a
    space, multiple values joined with ``, ``."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        if v is None:
            continue
        values = [str(x) for x in cast("Sequence[Any]", v)] if isinstance(v, (list, tuple)) else [str(v)]
        out[k.lower()] = ", ".join(re.sub(r"\n\s*", " ", x.strip()) for x in values)
    return out


def _content_digest(raw_body: str | bytes) -> str:
    data = raw_body if isinstance(raw_body, bytes) else raw_body.encode("utf-8")
    digest = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
    return f"sha-256=:{digest}:"


def _load_public_key(base64_key: str) -> Ed25519PublicKey | EllipticCurvePublicKey | _MlDsaKey:
    """Build a public key object from base64 (raw 32-byte Ed25519, or SPKI DER
    of an Ed25519, P-256, P-384, ML-DSA-65 or ML-DSA-87 key). Raises
    ``ValueError`` for any other key type so verification fails closed. An
    ML-DSA key is identified by its SPKI structure and loaded only when it is
    verified, so a host that cannot load it says so then."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key
    except ImportError as err:  # pragma: no cover
        raise ImportError(
            "The 'cryptography' package is required for RFC 9421 webhook verification. "
            "Install via: pip install 'agledger[verify]'"
        ) from err
    # validate=True: the default decoder drops characters outside the
    # alphabet, so a base64url key decoded to other bytes. A key that is not
    # standard padded base64 is not one the Server published.
    raw = base64.b64decode(base64_key, validate=True)
    # Gate BEFORE loading, not after. A host that refuses EdDSA may refuse at
    # key load, in which case the check further down never runs and the caught
    # exception becomes a `False` that reads as a forged delivery. Both key
    # encodings are covered: a bare 32-byte key is Ed25519 by definition here,
    # and an SPKI is identified by its OID rather than by loading it.
    if len(raw) == 32 or looks_like_ed25519_key(raw):
        _assert_runtime_can_compute("Ed25519")
    if len(raw) == 32:
        return Ed25519PublicKey.from_public_bytes(raw)
    declared = declared_key_algorithm(raw)
    if declared is not None and declared.startswith("ML-DSA-"):
        if declared not in _RFC9421_ALGORITHMS:
            raise ValueError(f"{declared} does not sign webhook deliveries")
        return _MlDsaKey(declared, raw)
    loaded = load_der_public_key(raw)
    if not isinstance(loaded, (Ed25519PublicKey, EllipticCurvePublicKey)):
        raise ValueError("public key is not Ed25519, EC or ML-DSA")
    return loaded


def _extract_key_fields(item: object) -> tuple[str | None, str | None, tuple[object, object]]:
    """Pull (keyId, publicKey, (activatedAt, retiredAt)) from a VerificationKey
    model or a mapping."""
    if isinstance(item, Mapping):
        m = cast("Mapping[str, Any]", item)
        keyid = m.get("keyId") or m.get("key_id")
        material = m.get("publicKey") or m.get("public_key")
        activated = m.get("activatedAt", m.get("activated_at"))
        retired = m.get("retiredAt", m.get("retired_at"))
    else:
        keyid = getattr(item, "key_id", None)
        material = getattr(item, "public_key", None)
        activated = getattr(item, "activated_at", None)
        retired = getattr(item, "retired_at", None)
    return (
        keyid if isinstance(keyid, str) else None,
        material if isinstance(material, str) else None,
        (activated, retired),
    )


def _resolve_public_key(
    key: str | Sequence[object], keyid: str | None
) -> tuple[Ed25519PublicKey | EllipticCurvePublicKey | _MlDsaKey, tuple[object, object] | None] | None:
    """Resolve a public key, and its window when it came from a
    verification-keys list, from a single string or that list."""
    if isinstance(key, str):
        return _load_public_key(key), None
    for item in key:
        item_keyid, material, window = _extract_key_fields(item)
        if item_keyid != keyid or material is None:
            continue
        return _load_public_key(material), window
    return None


def _inside_key_window(created_seconds: int, window: tuple[object, object]) -> bool:
    """Whether a signature created at ``created_seconds`` falls inside its key's
    window, with the skew allowance at each edge. A window that cannot be read
    (no ``activatedAt``, or an instant that is not RFC 3339) places nothing."""
    # Imported here: the HMAC path must load without the ``verify`` extra.
    from agledger.verify.key_statements import instant_ms

    activated, retired = window
    created_ms = created_seconds * 1000
    activated_ms = instant_ms(activated)
    if activated_ms is None or created_ms < activated_ms - KEY_WINDOW_SKEW_MS:
        return False
    if retired is None:
        return True
    retired_ms = instant_ms(retired)
    return retired_ms is not None and created_ms <= retired_ms + KEY_WINDOW_SKEW_MS


def verify_rfc9421(
    headers: Mapping[str, Any],
    raw_body: str | bytes,
    key: str | Sequence[Any],
    tolerance_seconds: float = MAX_TOLERANCE_SECONDS,
) -> bool:
    """Verify an RFC 9421 webhook delivery (ed25519, ecdsa-p256-sha256,
    ecdsa-p384-sha384, ml-dsa-65 or ml-dsa-87), the non-repudiable tier.

    Recomputes the Content-Digest over ``raw_body``, reconstructs the RFC 9421
    signature base, resolves the public key by ``keyid``, verifies the
    signature under the algorithm that key commits to, and enforces the
    ``created`` replay window. Given the key list, it also holds ``created`` to
    the signing key's ``[activatedAt, retiredAt]`` window with 300 seconds
    allowed at each edge (``retiredAt`` of None means the window is still
    open). ``status`` is not consulted: a key retired between signing and your
    fetch still verifies what it signed while it was active. A single key
    string carries no window, so pinning one accepts whatever that key signed
    inside the replay window.

    :param headers: delivery HTTP headers, which must include ``content-digest``,
        ``signature-input``, ``signature``, and ``x-agledger-idempotency-key``.
        Casing and multi-value (list) headers are handled.
    :param raw_body: The raw request body, str or bytes (do NOT parse JSON first).
    :param key: A single base64 public key (SPKI DER, or a raw 32-byte Ed25519 key), or the
        ``.data`` list from ``client.verification_keys.list()`` (resolved by
        ``keyid``).
    :param tolerance_seconds: Replay window for the ``created`` time (default/max 300).
        A value that is not a finite number, 0 or more, raises ``ValueError``.
    :returns: True only if the signature, digest, replay window and key window all hold.
    :raises SignatureAlgorithmUnavailableError: when this host cannot compute the
        signing key's algorithm (EdDSA under an OpenSSL FIPS provider, or ML-DSA
        on a ``cryptography`` build without it). Nothing was verified.
    """
    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError as err:  # pragma: no cover
        raise ImportError(
            "The 'cryptography' package is required for RFC 9421 webhook verification. "
            "Install via: pip install 'agledger[verify]'"
        ) from err

    tolerance = _resolve_tolerance(tolerance_seconds)
    h = _normalize_headers(headers)

    content_digest = h.get("content-digest")
    idempotency_key = h.get("x-agledger-idempotency-key")
    sig_input_field = h.get("signature-input")
    sig_field = h.get("signature")
    if not (sig_input_field and sig_field and content_digest and idempotency_key):
        return False

    # RFC 9530 body integrity.
    if content_digest != _content_digest(raw_body):
        return False

    inputs = parse_dictionary(sig_input_field)
    signatures = parse_dictionary(sig_field)
    if inputs is None or signatures is None:
        return False

    now = time.time()
    component_values = {"content-digest": content_digest, "x-agledger-idempotency-key": idempotency_key}

    # The delivery verifies when one of its signatures does; a sender may add
    # signatures of its own (an intermediary's), which are passed over. A host
    # that cannot compute a key's algorithm is a receiver fault, raised once no
    # signature verified, never turned into False.
    unavailable: SignatureAlgorithmUnavailableError | None = None
    for label, sig_input in inputs.items():
        if not isinstance(sig_input, InnerList):
            continue
        sig = signatures.get(label)
        if not (isinstance(sig, Item) and isinstance(sig.value, ByteSequence)):
            continue
        try:
            if _verify_one(sig_input, sig.value.data, component_values, key, tolerance, now, InvalidSignature):
                return True
        except SignatureAlgorithmUnavailableError as err:
            unavailable = unavailable or err
    if unavailable is not None:
        raise unavailable
    return False


def _verify_one(
    sig_input: InnerList,
    signature: bytes,
    component_values: dict[str, str],
    key: str | Sequence[Any],
    tolerance: float,
    now: float,
    invalid_signature: type[Exception],
) -> bool:
    """One signature: it must cover exactly ``content-digest`` then
    ``x-agledger-idempotency-key`` with no component parameters, and name
    ``created`` (an Integer) and ``keyid`` (a String). ``expires`` is held when
    present. The same rules as the TypeScript SDK."""
    covered = [item.value for item in sig_input.items]
    if covered != list(RFC9421_COVERED_COMPONENTS) or any(item.params for item in sig_input.items):
        return False

    params = sig_input.params
    created = params.get("created")
    keyid = params.get("keyid")
    expires = params.get("expires")
    alg = params.get("alg")
    if isinstance(created, bool) or not isinstance(created, int) or not isinstance(keyid, str):
        return False
    if expires is not None and (isinstance(expires, bool) or not isinstance(expires, int) or now > expires + tolerance):
        return False
    if alg is not None and not isinstance(alg, str):
        return False

    # The replay window, symmetric as on the HMAC path.
    if abs(now - created) > tolerance:
        return False

    try:
        resolved = _resolve_public_key(key, keyid)
    except SignatureAlgorithmUnavailableError:
        # "Could not check" must not be flattened into "did not verify".
        raise
    except Exception:
        return False
    if resolved is None:
        return False
    public_key, window = resolved
    if window is not None and not _inside_key_window(created, window):
        return False

    lines = [f'"{c}": {component_values[c]}' for c in RFC9421_COVERED_COMPONENTS]
    lines.append(f'"@signature-params": {serialize_inner_list(sig_input)}')
    base = "\n".join(lines).encode("utf-8")
    return _verify_rfc9421_signature(public_key, signature, base, alg, invalid_signature)


def _assert_runtime_can_compute(alg_name: str) -> None:
    """Refuse to proceed when the host cannot compute the key's algorithm.

    A verification failure and an inability to verify are different events with
    opposite responses, so this raises instead of joining the ``False`` path: a
    caller doing ``if not ok: return 401`` would otherwise reject every
    legitimate delivery as forged. An uncaught exception surfacing as a 500 is
    the correct outcome, because the fault is in the receiver's configuration,
    not in the sender's signature.

    Capability is proven against a fixed known-answer signature, never inferred
    from a failed verification of the delivery itself: nothing an attacker
    sends may decide whether a bad signature gets reported as uncheckable.
    """
    if runtime_can_compute(alg_name):
        return
    if runtime_computes_nothing():
        # Nothing computes here, so no algorithm is the cause and no other
        # algorithm is the way out.
        raise SignatureAlgorithmUnavailableError(
            f"This host cannot compute {alg_name}, so the webhook signature could not be checked, because "
            f"{no_provider_cause()}. This is NOT a failed signature: the delivery may be valid, forged, or "
            f"expired, and on this host none of those can be told apart. "
            + no_provider_remedy("the receiver"),
            algorithm=alg_name,
        )
    cause = (
        "a cryptography build or OpenSSL without ML-DSA (FIPS 204)"
        if alg_name.startswith("ML-DSA-")
        else "an active OpenSSL FIPS provider, which carries no EdDSA"
        if alg_name == "Ed25519"
        else "the OpenSSL configuration active on this host"
    )
    raise SignatureAlgorithmUnavailableError(
        f"This host cannot compute {alg_name}, so the webhook signature could not "
        f"be checked. The usual cause is {cause}. This is NOT a failed signature: "
        f"the delivery may be valid, forged, or expired, and on this host none of "
        f"those can be told apart. Terminate the signature on a host that computes "
        f"{alg_name}"
        + (
            ", or have the sender sign under an ES384 vault key (ecdsa-p384-sha384), which a FIPS provider computes."
            if alg_name != "ES384"
            else "."
        ),
        algorithm=alg_name,
    )


def _verify_rfc9421_signature(
    public_key: Ed25519PublicKey | EllipticCurvePublicKey | _MlDsaKey,
    signature: bytes,
    base: bytes,
    declared_alg: str | None,
    invalid_signature: type[Exception],
) -> bool:
    """Dispatch RFC 9421 signature verification from the resolved key's type.

    The declared ``alg`` parameter (when present) is asserted against the
    key's algorithm, mirroring the TS SDK's ``algs`` allowlist: a P-256 key
    under ``alg="ed25519"`` must fail, never fall into a different code path.
    ECDSA signatures are raw ``r||s`` (64 bytes for P-256, 96 for P-384) per
    RFC 9421; ``cryptography`` expects DER, so the halves are re-encoded. An
    ML-DSA signature is pure ML-DSA with the empty context, at its fixed
    length. Any other key type fails closed.
    """
    from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, SECP256R1, SECP384R1
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.hashes import SHA256, SHA384

    try:
        if isinstance(public_key, Ed25519PublicKey):
            if declared_alg is not None and declared_alg != "ed25519":
                return False
            _assert_runtime_can_compute("Ed25519")
            public_key.verify(signature, base)
            return True
        if isinstance(public_key, _MlDsaKey):
            name = public_key.name
        elif isinstance(public_key.curve, SECP256R1):
            name = "ES256"
        elif isinstance(public_key.curve, SECP384R1):
            name = "ES384"
        else:
            return False
        rfc9421_alg, length = _RFC9421_ALGORITHMS[name]
        # Attacker-controlled checks first, capability last. A mismatched
        # `alg` or a wrong-length signature is a definite reject, and must
        # stay a reject rather than becoming an environment error: nothing
        # the sender controls may decide whether we raise.
        if declared_alg is not None and declared_alg != rfc9421_alg:
            return False
        if length is None or len(signature) != length:
            return False
        _assert_runtime_can_compute(name)
        if isinstance(public_key, _MlDsaKey):
            from cryptography.hazmat.primitives.serialization import load_der_public_key

            # Pure ML-DSA over the signature base, with the empty context.
            ml_dsa_key: Any = load_der_public_key(public_key.spki)
            ml_dsa_key.verify(signature, base)
            return True
        half = length // 2
        r = int.from_bytes(signature[:half], "big")
        s = int.from_bytes(signature[half:], "big")
        digest = SHA256() if name == "ES256" else SHA384()
        public_key.verify(encode_dss_signature(r, s), base, ECDSA(digest))
        return True
    except SignatureAlgorithmUnavailableError:
        # First, not last. `invalid_signature` is a caller-supplied class, so a
        # future caller passing something broad would otherwise swallow this
        # and silently reinstate the bug. Ordering makes the guarantee
        # structural rather than incidental.
        raise
    except invalid_signature:
        return False
    except Exception:
        return False


def construct_event_rfc9421(
    headers: Mapping[str, Any],
    raw_body: str | bytes,
    key: str | Sequence[Any],
    tolerance_seconds: float = MAX_TOLERANCE_SECONDS,
) -> dict[str, Any]:
    """Verify an RFC 9421 delivery and parse the payload in one step.

    Raises SignatureVerificationError if verification fails.
    """
    if not verify_rfc9421(headers, raw_body, key, tolerance_seconds):
        raise SignatureVerificationError(
            "RFC 9421 webhook signature verification failed",
            payload=(raw_body if isinstance(raw_body, bytes) else raw_body.encode()) if raw_body else None,
        )
    return _parse_webhook_event(raw_body)
