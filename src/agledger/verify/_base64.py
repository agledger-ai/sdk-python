"""The one decoder for base64 the verifier reads as input. Mirrors Node's
``Buffer.from(value, 'base64')``, which the TypeScript verifier uses, so both
read the same bytes from the same text."""

from __future__ import annotations

import base64
import binascii
import re


def b64decode_lenient(value: str) -> bytes:
    """Either alphabet, padding optional: characters outside the alphabet are
    ignored, decoding stops at the first ``=``, a dangling single character is
    dropped, and nothing raises."""
    cleaned = re.sub(r"[^A-Za-z0-9+/\-_]", "", value.split("=", 1)[0]).replace("-", "+").replace("_", "/")
    if len(cleaned) % 4 == 1:
        cleaned = cleaned[:-1]
    try:
        return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4))
    except (binascii.Error, ValueError):
        return b""
