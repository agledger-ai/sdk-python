"""The sealed federation message on a receiving Server's chain entry.

When a peer's signed message (a state transition, a settlement signal, a
dispute leg, a co-sign request) is accepted, the receiver's chain entry for it
carries ``payload.wire``: the message as the sender signed it, with the
sender's registered key, the recipient hub id, the method, path, body hash,
timestamp, nonce, signature, and a copy of the body the hash covers. The
receiver's own vault signature covers all of that, so the entry proves what
the receiver accepted; verifying the sealed signature under the sender's
federation key proves what the sender asserted, from the receiver's export
alone.

The recipe is the Server's peer-auth check, re-run offline:

    bodyHash  = sha256 hex over the RFC 8785 (JCS) canonical JSON of body
    signInput = "<scheme>:<recipientHubId>:<method>:<path>:<bodyHash>:<timestamp>:<nonce>"
    verify signature over the UTF-8 sign-input under senderPublicKey

The algorithm is the key's own: ML-DSA-87 or ES384, the signature base64url
without padding, or Ed25519 with a hex signature on a message a Server before
4.0.0 sealed.

then the entry's own fields against the body it sealed. Entries from before
the Server sealed messages, and entries a direct projection wrote, carry no
``wire``; absent is not a failure. Mirrors ``federation-wire.ts`` in
``@agledger/verify-core``.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast

from agledger._runtime_crypto import declared_key_algorithm, runtime_can_compute
from agledger.verify._host_refusal import host_refused, judging_key_statements
from agledger.verify.key_statements import rfc3339_ms

if TYPE_CHECKING:
    from agledger.verify.verify_export import KeyAlgorithm

FEDERATION_WIRE_SCHEME = "agledger.federation.v2"

#: The domain a federation key statement's signatures sign under.
FEDERATION_KEY_STATEMENT_DOMAIN = "agledger.federation.key-statement.v1"

_INSTANT_US = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_SIG = re.compile(r"^[0-9a-fA-F]{128}$")

#: The 12-byte SPKI prefix of an Ed25519 key.
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

#: The algorithms a federation key signs messages with. Ed25519 signed them
#: before Server 4.0.0.
_FEDERATION_ALGORITHMS = frozenset({"ML-DSA-87", "ES384", "Ed25519"})

#: The order of P-384, for the low-S form an ES384 federation signature takes.
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)


def _federation_key_algorithm(spki_base64: str) -> KeyAlgorithm | None:
    """The federation algorithm a base64 SPKI DER key is for, or None. Read
    from the key's structure first, so an ML-DSA or Ed25519 key reads as
    itself on a host that cannot load it."""
    # Imported here: verify_export imports this module.
    from agledger.verify.verify_export import (
        _ALGORITHMS_BY_NAME,  # pyright: ignore[reportPrivateUsage]
        KeyAlgorithm,
        _resolve_key_algorithm,  # pyright: ignore[reportPrivateUsage]
    )

    try:
        raw = base64.b64decode(spki_base64)
    except (binascii.Error, ValueError):
        raw = b""
    declared = _ALGORITHMS_BY_NAME.get(declared_key_algorithm(raw) or "")
    alg = declared if declared is not None else _resolve_key_algorithm(spki_base64)
    return alg if isinstance(alg, KeyAlgorithm) and alg.name in _FEDERATION_ALGORITHMS else None


def _federation_signature_bytes(alg: KeyAlgorithm, signature: object) -> bytes | None:
    """The bytes of a federation signature in the one spelling its key's
    algorithm takes, else None: 128 hex characters under an Ed25519 key; under
    ML-DSA-87 or ES384, base64url without padding that decodes to exactly the
    algorithm's length and encodes back to the same characters, and for ES384
    the low-S form of r||s."""
    if not isinstance(signature, str):
        return None
    if alg.name == "Ed25519":
        return bytes.fromhex(signature) if _HEX_SIG.match(signature) else None
    if len(signature) != math.ceil(alg.signature_length * 4 / 3):
        return None
    try:
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(raw) != alg.signature_length or base64.urlsafe_b64encode(raw).decode().rstrip("=") != signature:
        return None
    if alg.name == "ES384" and int.from_bytes(raw[len(raw) // 2 :], "big") > _P384_ORDER // 2:
        return None
    return raw


def _signature_spelling(alg: KeyAlgorithm) -> str:
    """How a signature under ``alg`` is spelled, for a failure line."""
    if alg.name == "Ed25519":
        return "64 bytes of hex"
    low_s = ", r||s with low S" if alg.name == "ES384" else ""
    return f"{alg.signature_length} bytes of base64url without padding{low_s}"


def _cannot_compute(alg: KeyAlgorithm) -> str:
    """Why this host cannot compute ``alg``, for a line that says nothing was verified."""
    if alg.name == "Ed25519":
        return "this host cannot compute Ed25519 (an active OpenSSL FIPS provider carries no EdDSA)"
    # Imported here: verify_export imports this module.
    from agledger.verify.verify_export import _openssl_fips_active  # pyright: ignore[reportPrivateUsage]

    if alg.name.startswith("ML-DSA") and _openssl_fips_active():
        return f"this host cannot compute {alg.name} (the OpenSSL FIPS provider active on this host did not compute it)"
    return f"this host cannot compute {alg.name}"


def _verify_signature(spki_base64: str, message: bytes, signature: bytes) -> bool:
    """Whether ``signature`` verifies over ``message`` under the key, by the
    algorithm the key material commits to. Mirrors verify-core
    ``verifySignatureBytes``."""
    # Imported here: verify_export imports this module.
    from agledger.verify.verify_export import verify_spki_signature

    return verify_spki_signature(spki_base64, message, signature)


_WIRE_STRING_FIELDS = (
    "scheme",
    "senderHubId",
    "senderPublicKey",
    "recipientHubId",
    "method",
    "path",
    "bodyHash",
    "timestamp",
    "nonce",
    "signature",
)

#: Which entry payload fields must equal which body fields, per entry type.
#: The receiver projects these from the message, so a disagreement means the
#: entry says something the sender did not sign.
def _is_dispute_sync(payload: Mapping[str, Any]) -> bool:
    """A state sync with ``kind: "dispute"`` projects a dispute event, which
    carries no state."""
    return payload.get("kind") == "dispute"


def _always(_payload: Mapping[str, Any]) -> bool:
    return True


def _never(_payload: Mapping[str, Any]) -> bool:
    return False


def _not_dispute_sync(payload: Mapping[str, Any]) -> bool:
    return not _is_dispute_sync(payload)


#: ``(entry field, body field, required)``: when neither side carries a required
#: field the entry fails, and a field present on one side only always fails.
_FIELD_PAIRS: Mapping[str, Sequence[tuple[str, str, Callable[[Mapping[str, Any]], bool]]]] = {
    "FEDERATION_STATE_SYNC": (
        ("state", "state", _not_dispute_sync),
        ("recordType", "type", _never),
        ("disputeId", "disputeId", _is_dispute_sync),
        ("action", "action", _is_dispute_sync),
    ),
    "FEDERATION_SIGNAL_RECEIVED": (("recommendation", "recommendation", _always),),
    "FEDERATION_CO_SIGN_RESPONDED": (
        ("recommendation", "recommendation", _always),
        ("state", "state", _always),
        ("outcomeHash", "outcomeHash", _never),
        ("idempotencyKey", "idempotencyKey", _never),
    ),
}


def _js_number(value: float) -> str:
    """A float as ECMAScript ``Number::toString`` writes it, which is what
    RFC 8785 specifies: the shortest round-trip digits, positional for
    exponents in [-6, 21), exponential outside."""
    if math.isnan(value) or math.isinf(value):
        return "null"
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    text = repr(value)
    sign = "-" if text.startswith("-") else ""
    text = text.lstrip("-")
    if "e" in text:
        mantissa, exponent_text = text.split("e")
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0
    integer_part, _, fraction_part = mantissa.partition(".")
    all_digits = integer_part + fraction_part
    stripped = all_digits.lstrip("0")
    digits = stripped.rstrip("0") or "0"
    trailing = len(stripped) - len(digits)
    k = len(digits)
    # value = digits * 10 ** (n - k)
    n = exponent - len(fraction_part) + trailing + k
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    e_text = ("+" if e >= 0 else "-") + str(abs(e))
    if k == 1:
        return sign + digits + "e" + e_text
    return sign + digits[0] + "." + digits[1:] + "e" + e_text


def canonicalize_json(value: object) -> str:
    """RFC 8785 (JCS) canonical JSON, as the Server's ``canonicalize`` writes
    it: object keys sorted by UTF-16 code unit, no whitespace, ``-0`` as ``0``,
    non-finite numbers as ``null``, numbers in ECMAScript's shortest form."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _js_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        items = cast("Sequence[object]", value)
        return "[" + ",".join(canonicalize_json(v) for v in items) + "]"
    if isinstance(value, Mapping):
        obj = cast("Mapping[object, object]", value)
        keys = sorted((k for k in obj if isinstance(k, str)), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonicalize_json(obj[k]) for k in keys) + "}"
    return "null"


def normalize_federation_key(public_key_base64: object) -> str | None:
    """A federation key as base64 SPKI DER: an ML-DSA-87 or ES384 key as it
    is, and an Ed25519 key (a Server before 4.0.0) from either form that
    Server's peer table held, SPKI DER or the raw 32-byte key. None for
    anything else (so a caller refuses it by name rather than verifying
    nothing under it)."""
    if not isinstance(public_key_base64, str) or not public_key_base64:
        return None
    try:
        raw = base64.b64decode(public_key_base64, validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(raw) == 32:
        return base64.b64encode(_ED25519_SPKI_PREFIX + raw).decode()
    spki = base64.b64encode(raw).decode()
    return None if _federation_key_algorithm(spki) is None else spki


@dataclass(frozen=True)
class FederationTrustedKey:
    """One federation key a sender hub is trusted under, base64 SPKI DER, with
    the window its signed statements give it. Both bounds are None for a key
    given without a history: it is trusted at any time."""

    public_key: str
    activated_at: str | None = None
    retired_at: str | None = None


#: Hub id to the federation keys its messages are trusted under.
FederationKeyRegistry = Mapping[str, Sequence[FederationTrustedKey]]


@dataclass(frozen=True)
class _Statement:
    typ: str
    subject_key: str
    subject_digest: str
    activated_at: str | None
    predecessor_key: str | None = None
    predecessor_digest: str | None = None
    retired_at: str | None = None


def _spki_sha256(spki_base64: str) -> str:
    return hashlib.sha256(base64.b64decode(spki_base64)).hexdigest()


def _key_ref(value: object, extra: str) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    ref = cast("Mapping[str, Any]", value)
    if any(k not in ("publicKey", "spkiSha256", extra) for k in ref):
        return None
    public_key = ref.get("publicKey")
    digest = ref.get("spkiSha256")
    if not isinstance(public_key, str) or not isinstance(digest, str) or not _HEX64.match(digest):
        return None
    if normalize_federation_key(public_key) != public_key or _spki_sha256(public_key) != digest:
        return None
    return ref


def _verify_statement_signature(public_key: str, signature: object, payload: str, hub_id: str) -> bool:
    alg = _federation_key_algorithm(public_key)
    if alg is None:
        return False
    # Checks that need no computation run before this host's capability is asked.
    raw = _federation_signature_bytes(alg, signature)
    if raw is None or not any(raw):
        return False
    if not runtime_can_compute(alg.name):
        raise TypeError(f"The federation key history for hub {hub_id} cannot be checked: {_cannot_compute(alg)}.")
    message = f"{FEDERATION_KEY_STATEMENT_DOMAIN}:{payload}".encode()
    return _verify_signature(public_key, message, raw)


def _verify_key_statement(stmt: object, hub_id: str) -> _Statement | str:
    """The statement when it holds as the Server holds it, else why not.
    Mirrors verify-core's ``verifyKeyStatement``."""
    if not isinstance(stmt, Mapping):
        return "it is not an object"
    st = cast("Mapping[str, Any]", stmt)
    payload = st.get("payload")
    if not isinstance(payload, str):
        return "it carries no payload string"
    try:
        parsed: object = json.loads(payload)
    except ValueError:
        return "its payload is not JSON"
    if not isinstance(parsed, Mapping):
        return "its payload is not in its RFC 8785 canonical form"
    p = cast("Mapping[str, Any]", parsed)
    if canonicalize_json(p) != payload:
        return "its payload is not in its RFC 8785 canonical form"
    if any(k not in ("typ", "hubId", "subject", "predecessor") for k in p):
        return "its payload carries a field a statement does not"
    typ = p.get("typ")
    if typ not in ("genesis", "succession"):
        return f"its typ is {json.dumps(typ)}"
    if st.get("kind") != typ:
        return f"its kind {json.dumps(st.get('kind'))} is not its payload's typ {typ}"
    if p.get("hubId") != hub_id:
        return f"it names hub {json.dumps(p.get('hubId'))}"
    subject = _key_ref(p.get("subject"), "activatedAt")
    if subject is None:
        return "its subject is not a federation key with its digest"
    activated_at = subject.get("activatedAt")
    if not (activated_at is None or (isinstance(activated_at, str) and _INSTANT_US.match(activated_at))):
        return "its subject.activatedAt is not a microsecond RFC 3339 instant or null"
    predecessor: Mapping[str, Any] | None = None
    if "predecessor" in p:
        predecessor = _key_ref(p.get("predecessor"), "retiredAt")
        if predecessor is None:
            return "its predecessor is not a federation key with its digest"
        if not isinstance(predecessor.get("retiredAt"), str) or predecessor.get("retiredAt") != activated_at:
            return "its predecessor.retiredAt is not its subject.activatedAt"
        if predecessor["spkiSha256"] == subject["spkiSha256"]:
            return "it names one key as its own predecessor"
    elif activated_at is not None:
        return "it activates a key at a signed instant without naming a predecessor"
    if typ == "succession" and predecessor is None:
        return "it is a succession with no predecessor"
    if not _verify_statement_signature(str(subject["publicKey"]), st.get("subjectSignature"), payload, hub_id):
        return "its subjectSignature does not verify under its subject key"
    if typ == "succession":
        assert predecessor is not None
        if not _verify_statement_signature(
            str(predecessor["publicKey"]), st.get("predecessorSignature"), payload, hub_id
        ):
            return "its predecessorSignature does not verify under its predecessor key"
    elif st.get("predecessorSignature") is not None:
        return "it is a genesis carrying a predecessorSignature"
    return _Statement(
        typ=str(typ),
        subject_key=str(subject["publicKey"]),
        subject_digest=str(subject["spkiSha256"]),
        activated_at=activated_at,
        predecessor_key=None if predecessor is None else str(predecessor["publicKey"]),
        predecessor_digest=None if predecessor is None else str(predecessor["spkiSha256"]),
        retired_at=None if predecessor is None else str(predecessor["retiredAt"]),
    )


class FederationKeyHistoryError(TypeError):
    """A federation key history that does not hold for the keys pinned beside
    it: the pin is not a key the history admits, the statement that admits it
    does not verify, or the document is another hub's or another domain's. A
    ``TypeError``, as every refused ``federation_keys`` input is, carrying the
    canonical ``code``."""

    code: Literal["FEDERATION_KEY_HISTORY_INVALID"] = "FEDERATION_KEY_HISTORY_INVALID"


def _newest_first(x: FederationTrustedKey, y: FederationTrustedKey) -> int:
    """verify-core's comparator: a later ``activated_at`` first, and a first
    key (no signed activation) last."""
    if x.activated_at == y.activated_at:
        return 0
    if x.activated_at is None:
        return 1
    if y.activated_at is None:
        return -1
    return 1 if x.activated_at < y.activated_at else -1


def _trusted_keys_from_history(
    hub_id: str,
    pins: Sequence[tuple[str, str]],
    histories: Sequence[tuple[object, str]],
) -> list[FederationTrustedKey]:
    """The pin and every key a chain of successions links to it, each
    succession counted only when it admits its subject. Mirrors verify-core's
    ``trustedKeysFromHistory``."""
    statements: list[_Statement] = []
    dropped: list[str] = []
    seen_ids: set[str] = set()
    for doc, label in histories:
        if not isinstance(doc, Mapping) or not isinstance(cast("Mapping[str, Any]", doc).get("statements"), list):
            raise FederationKeyHistoryError(f"{label} is not a federation key-history document (no statements array).")
        d = cast("Mapping[str, Any]", doc)
        if d.get("hubId") != hub_id:
            raise FederationKeyHistoryError(
                f"{label} is the key history of hub {json.dumps(d.get('hubId'))}, not {hub_id}."
            )
        if d.get("statementDomain") != FEDERATION_KEY_STATEMENT_DOMAIN:
            raise FederationKeyHistoryError(
                f"{label} signs under {json.dumps(d.get('statementDomain'))}, not {FEDERATION_KEY_STATEMENT_DOMAIN}."
            )
        for j, stmt in enumerate(cast("list[object]", d["statements"])):
            sid = cast("Mapping[str, Any]", stmt).get("id") if isinstance(stmt, Mapping) else None
            ident = sid if isinstance(sid, str) else f"#{j}"
            if ident in seen_ids:
                continue
            seen_ids.add(ident)
            # A statement that does not verify takes no part in the walk, as on
            # the Server: a row is not trust, and a statement the pinned key
            # does not rest on cannot take the pin's own history down.
            # A federation key's history decides which keys a peer hub signs
            # with: a key statement, read as this host reads it in a rerun
            # that assumes none.
            with judging_key_statements():
                verified = _verify_key_statement(cast("object", stmt), hub_id)
            if isinstance(verified, str):
                dropped.append(f"{label}.statements[{j}] ({ident}): {verified}")
            else:
                statements.append(verified)

    admission: dict[str, _Statement] = {}
    for st in statements:
        admission.setdefault(st.subject_digest, st)
    public_key_of: dict[str, str] = {}
    for st in statements:
        public_key_of[st.subject_digest] = st.subject_key
        if st.predecessor_digest is not None and st.predecessor_key is not None:
            public_key_of[st.predecessor_digest] = st.predecessor_key
    links: dict[str, list[str]] = {}
    retired_at: dict[str, str] = {}
    for st in statements:
        if st.typ != "succession" or admission.get(st.subject_digest) is not st or st.predecessor_digest is None:
            continue
        links.setdefault(st.predecessor_digest, []).append(st.subject_digest)
        links.setdefault(st.subject_digest, []).append(st.predecessor_digest)
        if st.retired_at is not None:
            retired_at.setdefault(st.predecessor_digest, st.retired_at)

    # A pin the histories list roots a walk through its successions. A pin they
    # do not list (a key from before a change made with neither predecessor
    # setting, which no history names) is trusted on its own, at any time, as a
    # pin is without a history. At least one pin must be listed, or nothing
    # links the histories to a key you hold.
    if not any(_spki_sha256(spki) in public_key_of for spki, _ in pins):
        named = ", ".join(f"{label} ({_spki_sha256(spki)[:16]})" for spki, label in pins)
        unverified = (
            f" {len(dropped)} statement(s) do not verify and take no part: {'; '.join(dropped)}." if dropped else ""
        )
        raise FederationKeyHistoryError(
            f"{', '.join(label for _, label in histories)}: no key pinned for hub {hub_id} is a key the history "
            f"given for it admits ({named}), so the history is not linked to anything you hold. Pin a key the "
            f"history lists: its current key, or one you held before the change.{unverified}"
        )
    trusted: list[str] = []
    standalone: list[str] = []
    for spki, _label in pins:
        digest = _spki_sha256(spki)
        if digest not in public_key_of:
            if spki not in standalone:
                standalone.append(spki)
            continue
        queue = [digest]
        while queue:
            k = queue.pop()
            if k in trusted:
                continue
            trusted.append(k)
            queue.extend(links.get(k, []))
    # Newest first, whichever key the walk started from: a first key (no
    # signed activation) is the oldest.
    linked = sorted(
        (
            FederationTrustedKey(
                public_key=public_key_of[d],
                activated_at=admission[d].activated_at if d in admission else None,
                retired_at=retired_at.get(d),
            )
            for d in trusted
        ),
        key=functools.cmp_to_key(_newest_first),
    )
    return linked + [FederationTrustedKey(public_key=spki, activated_at=None, retired_at=None) for spki in standalone]


def build_federation_key_registry(
    keys: Mapping[str, str] | Sequence[Mapping[str, Any]],
) -> dict[str, list[FederationTrustedKey]]:
    """Hub id to the keys its messages are trusted under, from ``{hubId: key}``
    or ``[{"hubId": ..., "publicKey": ..., "history"?: ...}]``. ``history`` is
    the sender's ``GET /.well-known/agledger-federation-keys.json``: every key
    it links to the pinned ``publicKey`` through successions both keys signed
    is trusted inside its window. A hub may be named more than once, to pin a
    key no succession links. Raises ``TypeError`` naming the entry on a key
    that is not a federation key, and :class:`FederationKeyHistoryError` (code
    ``FEDERATION_KEY_HISTORY_INVALID``) on a history that is another hub's or
    admits none of the keys pinned for its hub, so a bad input is refused
    before any verification runs. A statement that does not verify takes no
    part: the keys it alone would link are not trusted. Trusted keys are listed
    newest first."""
    entries: list[tuple[str, object, object, str]] = []
    given = cast("object", keys)
    if isinstance(given, Mapping):
        mapping = cast("Mapping[object, object]", given)
        for hub_id, key in mapping.items():
            label = f"federation_keys[{json.dumps(str(hub_id))}]"
            entries.append((hub_id if isinstance(hub_id, str) else "", key, None, label))
    elif isinstance(given, Sequence) and not isinstance(given, (str, bytes)):
        for i, item in enumerate(cast("Sequence[object]", given)):
            hub_id: object = None
            key: object = None
            history: object = None
            if isinstance(item, Mapping):
                m = cast("Mapping[object, object]", item)
                hub_id = m.get("hubId")
                key = m.get("publicKey")
                history = m.get("history")
            entries.append((hub_id if isinstance(hub_id, str) else "", key, history, f"federation_keys[{i}]"))
    else:
        raise TypeError("federation_keys must be a {hubId: key} mapping or a list of {hubId, publicKey} entries.")
    by_hub: dict[str, tuple[list[tuple[str, str]], list[tuple[object, str]]]] = {}
    for hub_id, key, history, label in entries:
        if not hub_id:
            raise TypeError(f"{label} names no hubId.")
        spki = normalize_federation_key(key)
        if spki is None:
            raise TypeError(
                f"{label} is not a federation public key: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 "
                "key of a Server before 4.0.0 (base64 SPKI DER, or base64 of the raw 32 bytes)."
            )
        pins, histories = by_hub.setdefault(hub_id, ([], []))
        pins.append((spki, label))
        if history is not None:
            histories.append((history, f"{label}.history"))
    out: dict[str, list[FederationTrustedKey]] = {}
    for hub_id, (pins, histories) in by_hub.items():
        if not histories:
            out[hub_id] = [FederationTrustedKey(public_key=k) for k in dict.fromkeys(spki for spki, _ in pins)]
        else:
            out[hub_id] = _trusted_keys_from_history(hub_id, pins, histories)
    return out


def federation_sign_input(wire: Mapping[str, Any]) -> str:
    """The sign-input the Server builds, a colon-joined line under the scheme."""
    return ":".join(
        str(wire[k]) for k in ("scheme", "recipientHubId", "method", "path", "bodyHash", "timestamp", "nonce")
    )


def extract_federation_wire(payload: Mapping[str, Any]) -> Mapping[str, Any] | Literal["malformed"] | None:
    """The ``wire`` a row payload carries, or None when it carries none. A
    ``wire`` that is present but is not a sealed message is ``"malformed"``, so
    the caller fails it rather than reading an edited row as one with no
    message."""
    if "wire" not in payload:
        return None
    wire = payload["wire"]
    if not isinstance(wire, Mapping):
        return "malformed"
    w = cast("Mapping[str, Any]", wire)
    for k in _WIRE_STRING_FIELDS:
        if not isinstance(w.get(k), str):
            return "malformed"
    if not isinstance(w.get("body"), Mapping):
        return "malformed"
    return w


#: The allowance at both edges of a federation key's window, as the Server's
#: receiver recipe gives it. ``wire["timestamp"]`` is the clock of the process
#: that signed the message and the window's edges are the sender's database
#: clock, so a message signed within this of a key change is on the right key.
FEDERATION_KEY_WINDOW_SKEW_MS = 300_000


@dataclass
class FederationWireOutcome:
    outcome: Literal["ok", "unchecked", "invalid", "unsupported"]
    detail: str | None = None
    #: With ``ok``, whether the signature was checked under a supplied key.
    signature_checked: bool = False
    #: With ``ok`` (only under ``allow_after_retirement``), the key the message
    #: is sealed under was retired, by a succession it signed, before the sender
    #: signed the message: a publisher not yet restarted onto its new key sends
    #: exactly this for a short gap.
    after_retirement: bool = False


@dataclass
class FederationWireCounts:
    """Federation messages sealed on the chain. ``present`` counts entries that
    passed every other check and carry one, each held to its own body hash
    and to the entry that carries it; ``verified`` counts those whose sealed
    signature was also checked under a ``federation_keys`` entry for the
    sending hub and found good; ``failed`` counts those that failed a check
    (the body hash, the entry, or the signature under the hub's key).
    ``present - verified - failed`` is the messages from a hub with no key
    supplied. ``after_retirement`` counts verified ones sealed under a key the
    sender's history retired before the sender signed the message, which
    verify only under ``allow_after_retirement``."""

    present: int = 0
    verified: int = 0
    failed: int = 0
    after_retirement: int = 0


def check_federation_wire(
    entry_type: object,
    record_id: object,
    payload: Mapping[str, Any],
    wire: Mapping[str, Any],
    keys: FederationKeyRegistry | None,
    *,
    allow_after_retirement: bool = False,
) -> FederationWireOutcome:
    """Check one sealed message against the entry that carries it, and under
    the sender's key when ``keys`` has one for ``wire["senderHubId"]``. Runs on
    an entry that already passed every other check, so ``payload`` is what the
    receiver signed. When the sender's keys came with a history, the message is
    placed in a key's window by ``wire["timestamp"]``: the sender signed it, the
    receiver sealed it under its own signature after holding it to its
    clock-skew allowance, and it is read from the sender's clock, the clock the
    history's windows are written by, with :data:`FEDERATION_KEY_WINDOW_SKEW_MS`
    allowed at each edge. The entry's ``createdAt`` is a column no signature
    covers, so it places nothing.

    A message signed by a key its history had already retired (beyond the
    allowance) is invalid unless ``allow_after_retirement``: a retired key
    signing later is also what a leaked key does. With it the message verifies
    and is counted in ``after_retirement``."""
    if wire["scheme"] != FEDERATION_WIRE_SCHEME:
        return FederationWireOutcome(
            "invalid", f"Sealed message scheme is {json.dumps(wire['scheme'])}, not {FEDERATION_WIRE_SCHEME}."
        )
    body = cast("Mapping[str, Any]", wire["body"])
    body_hash = hashlib.sha256(canonicalize_json(body).encode("utf-8")).hexdigest()
    if body_hash != str(wire["bodyHash"]).lower():
        return FederationWireOutcome(
            "invalid",
            "Sealed body does not hash to the bodyHash the sender signed: the body copy was edited after the "
            "message was verified.",
        )
    peer = payload.get("peerHubId")
    if isinstance(peer, str) and peer != wire["senderHubId"]:
        return FederationWireOutcome(
            "invalid", f"Entry names peer {peer}, the sealed message was sent by {wire['senderHubId']}."
        )
    # A projection is keyed by its sending Server and the record id that Server
    # named. When the receiver already held that id, the projection lives under
    # a fresh local id and its entries sign ``origin``, the sender and the id it
    # sent: the sealed body names ``origin.recordId``, not the entry's record.
    # Entries written before ``origin`` was signed name the entry's own record.
    origin: object = payload.get("origin")
    expected_record_id: object = record_id
    if origin is not None:
        if not isinstance(origin, Mapping):
            return FederationWireOutcome(
                "invalid",
                f"Entry origin is {canonicalize_json(origin)}, not an object naming the sending Server and the "
                "record id it sent.",
            )
        o = cast("Mapping[str, Any]", origin)
        origin_peer = o.get("peerHubId")
        origin_record = o.get("recordId")
        if not isinstance(origin_peer, str) or not isinstance(origin_record, str):
            return FederationWireOutcome(
                "invalid",
                f"Entry origin {canonicalize_json(o)} does not name both peerHubId and recordId as strings.",
            )
        if origin_peer != wire["senderHubId"]:
            return FederationWireOutcome(
                "invalid",
                f"Entry origin names peer {origin_peer}, the sealed message was sent by {wire['senderHubId']}.",
            )
        expected_record_id = origin_record
    body_record_id = body.get("recordId")
    pairs = _FIELD_PAIRS.get(str(entry_type))
    if pairs is not None:
        # A message of these types is about one record, so a body that names
        # none, or an entry that names none to compare it with, proves nothing.
        if not isinstance(body_record_id, str):
            return FederationWireOutcome(
                "invalid",
                f"A {entry_type} message must name its record, and the sealed body carries no string recordId.",
            )
        if not isinstance(expected_record_id, str):
            return FederationWireOutcome(
                "invalid",
                f"A {entry_type} entry carries no record id, so the record the sealed message names "
                f"({body_record_id}) cannot be compared with it.",
            )
    if (
        isinstance(expected_record_id, str)
        and isinstance(body_record_id, str)
        and body_record_id.lower() != expected_record_id.lower()
    ):
        detail = (
            f"Entry is on record {record_id}, the sealed message names record {body_record_id}."
            if origin is None
            else f"Entry origin names record {expected_record_id}, the sealed message names record {body_record_id}."
        )
        return FederationWireOutcome("invalid", detail)
    for entry_field, body_field, required in pairs or ():
        mine = payload.get(entry_field)
        theirs = body.get(body_field)
        if mine is None and theirs is None:
            if not required(payload):
                continue
            return FederationWireOutcome(
                "invalid",
                f"A {entry_type} entry must carry {entry_field}, and neither the entry nor the sealed "
                f"message's {body_field} does.",
            )
        if mine is None or theirs is None:
            return FederationWireOutcome(
                "invalid",
                (
                    f"The sealed message's {body_field} is {canonicalize_json(theirs)} and the entry carries no "
                    f"{entry_field}: the entry leaves out what the sender signed."
                    if mine is None
                    else f"Entry {entry_field} is {canonicalize_json(mine)} and the sealed message carries no "
                    f"{body_field}: the entry asserts what the sender did not sign."
                ),
            )
        if canonicalize_json(mine) != canonicalize_json(theirs):
            return FederationWireOutcome(
                "invalid",
                f"Entry {entry_field} is {canonicalize_json(mine)}, the sealed message's {body_field} is "
                f"{canonicalize_json(theirs)}: the entry asserts what the sender did not sign.",
            )

    trusted = keys.get(str(wire["senderHubId"])) if keys is not None else None
    if trusted is None:
        return FederationWireOutcome("unchecked")
    sealed = normalize_federation_key(wire["senderPublicKey"])
    key = next((k for k in trusted if k.public_key == sealed), None)
    if key is None:
        with_history = any(k.activated_at is not None or k.retired_at is not None for k in trusted)
        return FederationWireOutcome(
            "invalid",
            f"The sealed senderPublicKey for {wire['senderHubId']} is not a federation key its history links to "
            "the key you pinned: the receiver verified this message under a key no succession from your pin "
            "reaches. A key listed linked: false sits behind a genesis that named it without its signature; pin "
            "it too once its operator confirms it."
            if with_history
            else f"The sealed senderPublicKey for {wire['senderHubId']} is not the federation key supplied for "
            "that hub: the receiver verified this message under a key the sender's operator did not give you. If "
            "the sender changed its federation key, supply its key history (GET "
            "/.well-known/agledger-federation-keys.json on the sender) with the key you pinned.",
        )
    after_retirement = False
    if key.activated_at is not None or key.retired_at is not None:
        at = rfc3339_ms(wire["timestamp"])
        if at is None:
            return FederationWireOutcome(
                "invalid",
                f"Sealed message from {wire['senderHubId']} carries timestamp {json.dumps(wire['timestamp'])}, "
                "which is not an RFC 3339 instant, so it cannot be placed in its key's window.",
            )
        activated = rfc3339_ms(key.activated_at)
        if activated is not None and at < activated - FEDERATION_KEY_WINDOW_SKEW_MS:
            return FederationWireOutcome(
                "invalid",
                f"Sealed message from {wire['senderHubId']} is signed at {wire['timestamp']} under a federation "
                f"key its history activates at {key.activated_at}, more than "
                f"{FEDERATION_KEY_WINDOW_SKEW_MS // 1000}s after the sender signed it.",
            )
        retired = rfc3339_ms(key.retired_at)
        after_retirement = retired is not None and at > retired + FEDERATION_KEY_WINDOW_SKEW_MS
        if after_retirement and not allow_after_retirement:
            return FederationWireOutcome(
                "invalid",
                f"Sealed message from {wire['senderHubId']} is signed at {wire['timestamp']} under a federation "
                f"key its history retired at {key.retired_at}, more than "
                f"{FEDERATION_KEY_WINDOW_SKEW_MS // 1000}s before the sender signed it. A retired key signing is "
                "what a leaked key does; if the sender's publisher was only slow to restart onto its new key, "
                "pass allowAfterRetirement.",
            )
    alg = _federation_key_algorithm(key.public_key)
    if alg is None:
        return FederationWireOutcome(
            "invalid",
            f"The federation key supplied for {wire['senderHubId']} is not an ML-DSA-87, ES384 or Ed25519 key.",
        )
    # Checks that need no computation run before this host's capability is asked.
    signature = _federation_signature_bytes(alg, wire["signature"])
    if signature is None or not any(signature):
        return FederationWireOutcome(
            "invalid",
            f"Sealed signature from {wire['senderHubId']} is not {_signature_spelling(alg)} and not all zero, the "
            f"form a signature under its {alg.name} federation key takes.",
        )
    assumed = not runtime_can_compute(alg.name) and host_refused(alg.name)
    if not runtime_can_compute(alg.name) and not assumed:
        return FederationWireOutcome(
            "unsupported",
            f"Sealed message from {wire['senderHubId']} could not be checked: {_cannot_compute(alg)}. Not "
            "verified, and not tamper evidence.",
        )
    verified = assumed or _verify_signature(key.public_key, federation_sign_input(wire).encode("utf-8"), signature)
    if not verified:
        return FederationWireOutcome(
            "invalid",
            f"Sealed signature from {wire['senderHubId']} does not verify under that hub's federation key over "
            "the sign-input the entry seals.",
        )
    return FederationWireOutcome("ok", signature_checked=True, after_retirement=after_retirement)


# --- Signatures a Server returns to its peer ---

#: A member the input does not carry (JavaScript's ``undefined``).
_UNSET: Any = object()


def _json_text(value: object) -> str:
    """``JSON.stringify(value)``: ``undefined`` for a member not carried or a
    value JSON cannot hold."""
    if value is _UNSET:
        return "undefined"
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        return "undefined"

#: Domain an acknowledgement signature covers.
FEDERATION_ACK_DOMAIN = "agledger.federation.ack.v1"
#: Domain a co-sign counter-signature covers.
FEDERATION_CO_SIGN_DOMAIN = "agledger.federation.co-sign.v1"

#: What an acknowledgement acknowledges: a state transition, a signal or a dispute leg.
FEDERATION_ACK_KINDS = ("ack", "signal", "dispute")

#: The members of a co-sign claim, exactly.
FEDERATION_CO_SIGN_CLAIM_FIELDS = (
    "recordId",
    "outcome",
    "recommendation",
    "outcomeHash",
    "state",
    "performerHubId",
    "validUntil",
)


@dataclass(frozen=True)
class FederationSignatureOutcome:
    """``ok``; ``invalid`` with ``code`` ``FEDERATION_SIGNATURE_INVALID`` and a
    ``detail``; or ``unsupported`` (this host cannot compute the key's
    algorithm, so nothing was verified) with a ``detail``."""

    state: Literal["ok", "invalid", "unsupported"]
    code: Literal["FEDERATION_SIGNATURE_INVALID"] | None = None
    detail: str | None = None


def _invalid_peer_signature(detail: str) -> FederationSignatureOutcome:
    return FederationSignatureOutcome("invalid", "FEDERATION_SIGNATURE_INVALID", detail)


def _check_peer_signature(
    what: str, signer_public_key: object, signature: object, sign_input: str
) -> FederationSignatureOutcome:
    spki = normalize_federation_key(signer_public_key) if isinstance(signer_public_key, str) else None
    alg = None if spki is None else _federation_key_algorithm(spki)
    if spki is None or alg is None:
        return _invalid_peer_signature(
            f"{what} names a signer key that is not a federation key: ML-DSA-87 or ES384 as base64 SPKI DER, "
            "or the Ed25519 key of a Server before 4.0.0."
        )
    # Checks that need no computation run before this host's capability is asked.
    raw = _federation_signature_bytes(alg, signature)
    if raw is None or not any(raw):
        return _invalid_peer_signature(
            f"{what} is not a signature in the form of its {alg.name} key: {_signature_spelling(alg)}, not all zero."
        )
    if not runtime_can_compute(alg.name):
        return FederationSignatureOutcome("unsupported", detail=f"{what} cannot be checked: {_cannot_compute(alg)}.")
    if not _verify_signature(spki, sign_input.encode("utf-8"), raw):
        return _invalid_peer_signature(f"{what} does not verify under the signer's {alg.name} key.")
    return FederationSignatureOutcome("ok")


def verify_federation_ack(ack: Mapping[str, Any]) -> FederationSignatureOutcome:
    """Verify the acknowledgement a receiving Server returned for a federated
    transition, signal or dispute leg (``serverSignature``), given ``kind``
    (``ack``, ``signal`` or ``dispute``), ``recordId``, ``value``,
    ``serverTimestamp``, ``serverSignature`` and ``signerPublicKey`` (the
    signing Server's federation key: ML-DSA-87 or ES384 as base64 SPKI DER, or
    the Ed25519 key a Server before 4.0.0 held, whose signatures are 128 hex
    characters). It
    covers ``agledger.federation.ack.v1:<kind>:<recordId>:<value>:<serverTimestamp>``,
    so an acknowledgement made for one kind does not verify as another.
    Mirrors verify-core's ``verifyFederationAck``."""
    if not isinstance(ack, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
        return _invalid_peer_signature("The acknowledgement is not an object.")
    kind: object = ack["kind"] if "kind" in ack else _UNSET
    record_id = ack.get("recordId")
    value = ack.get("value")
    server_timestamp = ack.get("serverTimestamp")
    if not isinstance(kind, str) or kind not in FEDERATION_ACK_KINDS:
        return _invalid_peer_signature(
            f"The acknowledgement's kind is {_json_text(kind)}, not one of {', '.join(FEDERATION_ACK_KINDS)}."
        )
    if not isinstance(record_id, str) or not isinstance(value, str) or not isinstance(server_timestamp, str):
        return _invalid_peer_signature("The acknowledgement carries no recordId, value or serverTimestamp string.")
    return _check_peer_signature(
        "The acknowledgement signature",
        ack.get("signerPublicKey"),
        ack.get("serverSignature"),
        f"{FEDERATION_ACK_DOMAIN}:{kind}:{record_id}:{value}:{server_timestamp}",
    )


def verify_federation_co_sign(co_sign: Mapping[str, Any]) -> FederationSignatureOutcome:
    """Verify a co-sign counter-signature, given ``claim``,
    ``counterSignature`` and ``signerPublicKey``: the counterparty Server's
    signature over ``agledger.federation.co-sign.v1:`` and the RFC 8785 form
    of the claim. The claim holds exactly the fields in
    :data:`FEDERATION_CO_SIGN_CLAIM_FIELDS`. Mirrors verify-core's
    ``verifyFederationCoSign``."""
    claim: object = co_sign.get("claim") if isinstance(co_sign, Mapping) else None  # pyright: ignore[reportUnnecessaryIsInstance]
    if not isinstance(claim, Mapping):
        return _invalid_peer_signature("The co-sign input carries no claim object.")
    c = cast("Mapping[str, Any]", claim)
    keys = list(c)
    if len(keys) != len(FEDERATION_CO_SIGN_CLAIM_FIELDS) or not all(f in c for f in FEDERATION_CO_SIGN_CLAIM_FIELDS):
        held = ", ".join(sorted(keys)) or "no fields"
        return _invalid_peer_signature(
            f"The co-sign claim holds {held}; it holds exactly {', '.join(sorted(FEDERATION_CO_SIGN_CLAIM_FIELDS))}."
        )
    return _check_peer_signature(
        "The counter-signature",
        co_sign.get("signerPublicKey"),
        co_sign.get("counterSignature"),
        f"{FEDERATION_CO_SIGN_DOMAIN}:{canonicalize_json(c)}",
    )
