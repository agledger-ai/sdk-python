"""Concise problem details (RFC 9290): the CBOR error body the SCITT routes
answer with, read into the fields of the JSON problem body every other route
sends.

The base install carries no CBOR library (``cbor2`` comes with the ``[verify]``
extra), and these bodies need a small subset of CBOR: definite-length integers,
strings, arrays, maps, tags, booleans and null. Anything else, or a body that
ends early or holds invalid UTF-8, reads as None, and the caller falls back to
the HTTP status line. The same rules as ``@agledger/sdk``.
"""

from __future__ import annotations

from typing import Any, cast

CONCISE_PROBLEM_DETAILS = "application/concise-problem-details+cbor"

_MAX_DEPTH = 16
"""Nesting allowed below the top-level map."""

_LABELS = {-1: "title", -2: "detail", -3: "instance", -4: "type"}


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    @property
    def done(self) -> bool:
        return self._offset == len(self._data)

    def _take(self, length: int) -> bytes:
        """The next ``length`` bytes. Raises past the end, which also bounds a
        claimed length by what arrived."""
        end = self._offset + length
        if end > len(self._data):
            raise ValueError("CBOR item runs past the end of the body")
        out = self._data[self._offset : end]
        self._offset = end
        return out

    def _argument(self, info: int) -> int:
        """The argument of an item head: the value, length or count its low five bits announce."""
        if info < 24:
            return info
        if info > 27:
            raise ValueError("indefinite-length and reserved CBOR items are not read")
        return int.from_bytes(self._take(2 ** (info - 24)), "big")

    def value(self, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise ValueError("CBOR nests too deep")
        head = self._take(1)[0]
        major, info = head >> 5, head & 0x1F
        if major == 7:
            if info in (20, 21):
                return info == 21
            if info == 22:
                return None
            raise ValueError("CBOR simple values and floats are not read")
        argument = self._argument(info)
        if major == 0:
            return argument
        if major == 1:
            return -1 - argument
        if major == 2:
            return self._take(argument)
        if major == 3:
            return self._take(argument).decode("utf-8")
        if major == 4:
            return [self.value(depth + 1) for _ in range(argument)]
        if major == 5:
            members: dict[Any, Any] = {}
            for _ in range(argument):
                key = self.value(depth + 1)
                members[key if isinstance(key, int) and not isinstance(key, bool) else str(key)] = self.value(depth + 1)
            return members
        return self.value(depth + 1)  # a tag: the item it wraps


def _text(value: object) -> str | None:
    """A text member: a string, or a language-tagged one (tag 38, ``[language, text]``)."""
    if isinstance(value, list):
        items = cast("list[object]", value)
        value = items[1] if len(items) > 1 else None
    return value if isinstance(value, str) else None


def _plain(value: Any) -> Any:
    """A decoded value with string keys throughout, as a JSON body has."""
    if isinstance(value, list):
        return [_plain(item) for item in cast("list[Any]", value)]
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in cast("dict[Any, Any]", value).items()}
    return value


def read_concise_problem_details(data: bytes) -> dict[str, Any] | None:
    """The problem body in ``data``, keyed as the JSON one: label -1 is
    ``title``, -2 ``detail``, -3 ``instance``, and -4 ``type`` (the Server puts
    its problem URI there). Every other member keeps its own key. None when the
    bytes are not such a map, or name neither a title nor a detail."""
    reader = _Reader(data)
    try:
        decoded = reader.value()
    except ValueError:  # UnicodeDecodeError included
        return None
    if not reader.done or not isinstance(decoded, dict):
        return None
    members = cast("dict[int | str, Any]", decoded)
    named: dict[str, Any] = {}
    for label, name in _LABELS.items():
        text = _text(members.get(label))
        if text is not None:
            named[name] = text
            del members[label]
    if "title" not in named and "detail" not in named:
        return None
    return {**_plain(members), **named}
