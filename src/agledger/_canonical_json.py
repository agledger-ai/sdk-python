"""RFC 8785 (JCS) canonical JSON, and the action digest a permit is redeemed with.

Needs nothing beyond the standard library, so the client can compute a digest
without the ``[verify]`` extra; the offline verifier uses the same functions.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, cast

#: The largest integer a JSON number holds exactly in ECMAScript.
_MAX_SAFE_INTEGER = 2**53 - 1

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _js_number(value: float) -> str:
    """A float as ECMAScript ``Number::toString`` writes it, which is what
    RFC 8785 specifies: the shortest round-trip digits, positional for
    exponents in [-6, 21), exponential outside."""
    if math.isnan(value) or math.isinf(value):
        return "null"
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER:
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


def _js_integer(value: int) -> str:
    """An integer as a reader of the JSON holds it: past 2**53 a JSON number
    is the nearest double, and that is the value its canonical form writes."""
    if abs(value) <= _MAX_SAFE_INTEGER:
        return str(int(value))
    try:
        return _js_number(float(value))
    except OverflowError:
        return "null"


def _js_string(value: str) -> str:
    """A string as ECMAScript's ``JSON.stringify`` writes it, a lone surrogate
    as its ``\\uXXXX`` escape."""
    text = json.dumps(value, ensure_ascii=False)
    return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def canonicalize_json(value: object) -> str:
    """RFC 8785 (JCS) canonical JSON, as the Server's ``canonicalize`` writes
    it: object keys sorted by UTF-16 code unit, no whitespace, ``-0`` as ``0``,
    non-finite numbers as ``null``, numbers in ECMAScript's shortest form."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return _js_integer(value)
    if isinstance(value, float):
        return _js_number(value)
    if isinstance(value, str):
        return _js_string(value)
    if isinstance(value, (list, tuple)):
        items = cast("Sequence[object]", value)
        return "[" + ",".join(canonicalize_json(v) for v in items) + "]"
    if isinstance(value, Mapping):
        obj = cast("Mapping[object, object]", value)
        keys = sorted((k for k in obj if isinstance(k, str)), key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_js_string(k) + ":" + canonicalize_json(obj[k]) for k in keys) + "}"
    return "null"


def digest_of(value: object) -> str:
    """SHA-256, lowercase hex, over the canonical form of parsed JSON."""
    return hashlib.sha256(canonicalize_json(value).encode("utf-8")).hexdigest()


def action_digest(criteria: Mapping[str, Any]) -> str:
    """The action digest of a permit's ``criteria``: SHA-256, lowercase hex,
    over its RFC 8785 canonical form. Equal to the ``action_digest`` the Server
    puts on the permit, so it is the value to send to ``records.redeem()`` for
    the action about to be performed.

    Raises ``TypeError`` when ``criteria`` is not a mapping or holds a value
    JSON has no form for, and ``ValueError`` on ``nan`` or an infinity, as
    ``records.create()`` does with the same ``criteria``."""
    if not isinstance(criteria, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("action_digest: criteria must be a JSON object.")
    # Through the JSON the client sends, so a key or value json.dumps writes
    # in another form (an int key, a str enum) digests as the Server reads it.
    return digest_of(json.loads(json.dumps(dict(criteria), allow_nan=False)))
