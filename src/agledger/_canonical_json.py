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


def same_number(a: float, b: float) -> bool:
    """Whether two numbers are one value to a reader of JSON, which holds a
    number as a double. An integer past 2**53 is signed as the double it is and
    comes back as a float, while the JSON row prints that double's shortest
    digits, which parse to an int of another value: the pair is compared as
    doubles. Two ints, or two floats, compare as they are."""
    if isinstance(a, float) != isinstance(b, float):
        try:
            return float(a) == float(b)
        except OverflowError:
            return False
    return a == b


def js_string(value: str) -> str:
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
        return js_string(value)
    if isinstance(value, (list, tuple)):
        items = cast("Sequence[object]", value)
        return "[" + ",".join(canonicalize_json(v) for v in items) + "]"
    if isinstance(value, Mapping):
        obj = cast("Mapping[object, object]", value)
        keys = sorted((k for k in obj if isinstance(k, str)), key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(js_string(k) + ":" + canonicalize_json(obj[k]) for k in keys) + "}"
    return "null"


def digest_of(value: object) -> str:
    """SHA-256, lowercase hex, over the canonical form of parsed JSON."""
    return hashlib.sha256(canonicalize_json(value).encode("utf-8")).hexdigest()


def _members_once(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """A parsed JSON object, or ``ValueError`` when a member name repeats."""
    members = dict(pairs)
    if len(members) != len(pairs):
        seen: set[str] = set()
        repeated = next(name for name, _ in pairs if name in seen or seen.add(name))
        raise ValueError(
            f"action_digest: two keys are sent as the member {repeated!r}, so the body names it twice. "
            "Give each member one key."
        )
    return members


def _refuse_inexact(value: object, path: str) -> None:
    """Raise ``ValueError`` naming the first int in parsed JSON that a double
    does not hold exactly."""
    if isinstance(value, dict):
        for key, member in cast("dict[str, object]", value).items():
            _refuse_inexact(member, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(cast("list[object]", value)):
            _refuse_inexact(item, f"{path}[{i}]")
    elif isinstance(value, int):
        try:
            held = int(float(value))
        except OverflowError:
            held = None
        # The Server's rule for an integer literal: it is held when the double
        # is the literal to the precision it is written in, within half a unit
        # of its last significant digit. `12345678901234567000` is the double
        # `12345678901234567168` written to seventeen digits, and is held.
        unit = 1
        while value != 0 and value % (unit * 10) == 0:
            unit *= 10
        if held is None or abs(held - value) * 2 > unit:
            reads = "is past the largest double" if held is None else f"is {value}, which a double holds as {held}"
            raise ValueError(
                f"action_digest: {path} {reads}, so another integer has the same digest. Send digits that must all be "
                "kept as a string, or give the float the member stands for."
            )


def action_digest(criteria: Mapping[str, Any]) -> str:
    """The action digest of a permit's ``criteria``: SHA-256, lowercase hex,
    over its RFC 8785 canonical form. Equal to the ``action_digest`` the Server
    puts on the permit, so it is the value to send to ``records.redeem()`` for
    the action about to be performed.

    Raises ``TypeError`` when ``criteria`` is not a mapping or holds a value
    JSON has no form for, and ``ValueError`` on ``nan`` or an infinity, as
    ``records.create()`` does with the same ``criteria``. Raises ``ValueError``
    naming the member on an int the Server refuses as inexact, such as
    ``2**53 + 1``: JSON numbers are read as doubles, so it would share its
    digest with a neighbor. An int is held when a double is that int to the
    digits it is written in: ``2**53``, ``2**64`` and
    ``12345678901234567000`` are. Raises ``ValueError`` too when two keys are
    sent under one member name, such as ``1`` and ``"1"``: a JSON object with a
    repeated name has no one reading."""
    if not isinstance(criteria, Mapping):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("action_digest: criteria must be a JSON object.")
    # Through the JSON the client sends, so a key or value json.dumps writes
    # in another form (an int key, a str enum) digests as the Server reads it.
    body = criteria if isinstance(criteria, dict) else dict(criteria)
    sent: object = json.loads(json.dumps(body, allow_nan=False), object_pairs_hook=_members_once)
    _refuse_inexact(sent, "criteria")
    return digest_of(sent)
