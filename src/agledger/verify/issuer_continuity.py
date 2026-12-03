"""The issuer (CWT ``iss``) a Server signs under moves only through a signed
procedure on the platform-ops chain: an ``ISSUER_CHANGE_ANNOUNCED`` entry under
the old issuer names the successor, and the first process booted under it signs
an ``ISSUER_CHANGED`` entry under the new issuer naming the old one and the
announcement. A withdrawal is an ``ISSUER_CHANGE_ANNOUNCED`` with
``nextIssuer: null`` naming the announcement it withdraws.

Every entry of every chain is read for the issuer it signs. An issuer that is
neither the platform-ops chain's first nor reached by such a pair, or an entry
signed under a successor before its announcement, is a finding
(CHAIN_ISSUER_CHANGE_UNEXPLAINED). Entries under the old issuer after the
change are not: old processes keep signing under it until they stop.

Every value read here comes from the signed envelope, never the row. Mirrors
``issuer-continuity.ts`` in ``@agledger/verify``.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from agledger.verify.types import DumpRow, Failure
from agledger.verify.verify_export import (
    _instant_ms,  # pyright: ignore[reportPrivateUsage]
    cbor_whole,
    decode_cose_parts,
    decode_cose_predicate,
    js_text,
)

#: The platform-ops chain's key: the all-zero record id.
PLATFORM_CHAIN_KEY = "00000000-0000-0000-0000-000000000000"

_COSE_HEADER_CWT_CLAIMS = 15
_CWT_LABEL_ISS = 1


def signed_issuer(envelope: bytes) -> str | None:
    """The signed CWT ``iss`` of an envelope, or ``None`` when it carries none."""
    parts = decode_cose_parts(envelope)
    if parts is None:
        return None
    try:
        header: object = cbor_whole(parts[0])
    except Exception:
        return None
    if not isinstance(header, Mapping):
        return None
    cwt = cast("Mapping[object, object]", header).get(_COSE_HEADER_CWT_CLAIMS)
    if not isinstance(cwt, Mapping):
        return None
    iss = cast("Mapping[object, object]", cwt).get(_CWT_LABEL_ISS)
    return iss if isinstance(iss, str) else None


def _bytes(value: object) -> bytes:
    if not isinstance(value, str):
        return b""
    try:
        return base64.b64decode(value)
    except ValueError:
        return b""


def _time_of(value: object) -> int | None:
    return _instant_ms(value) if isinstance(value, str) else None


@dataclass
class _Sighting:
    chain_key: str
    position: object
    created_at: str
    at: int | None


@dataclass
class _Announcement:
    issuer: object
    next_issuer: object
    at: int | None


@dataclass
class _Change:
    signed_under: str
    issuer: object
    previous_issuer: object
    announcement_entry_id: object


class IssuerContinuity:
    """Reads each vault row for the issuer it signs, then judges the issuers
    against the changes the platform-ops chain announces and completes."""

    def __init__(self) -> None:
        self._earliest: dict[str, _Sighting] = {}
        self._genesis: str | None = None
        self._platform_seen = False
        self._announcements: dict[str, _Announcement] = {}
        self._withdrawn: set[str] = set()
        self._changes: list[_Change] = []

    def observe(self, chain_key: str, e: DumpRow) -> None:
        """Read one vault row. Rows of a chain arrive in position order."""
        envelope = _bytes(e.get("cose_sign1"))
        iss = signed_issuer(envelope)
        if iss is None:
            return
        at = _time_of(e.get("created_at"))
        seen = self._earliest.get(iss)
        if seen is None or (at is not None and (seen.at is None or at < seen.at)):
            self._earliest[iss] = _Sighting(chain_key, e.get("chain_position"), js_text(e.get("created_at")), at)
        if chain_key != PLATFORM_CHAIN_KEY:
            return
        if not self._platform_seen:
            self._platform_seen = True
            self._genesis = iss
        entry_type = e.get("entry_type")
        if entry_type not in ("ISSUER_CHANGE_ANNOUNCED", "ISSUER_CHANGED"):
            return
        predicate = decode_cose_predicate(envelope)
        signed = predicate.get("payload") if predicate is not None else None
        if not isinstance(signed, Mapping):
            return
        p = cast("Mapping[str, Any]", signed)
        if entry_type == "ISSUER_CHANGE_ANNOUNCED":
            withdrawn = p.get("withdrawnEntryId")
            if "nextIssuer" in p and p["nextIssuer"] is None and isinstance(withdrawn, str):
                self._withdrawn.add(withdrawn)
            else:
                self._announcements[js_text(e.get("id"))] = _Announcement(p.get("issuer"), p.get("nextIssuer"), at)
            return
        self._changes.append(_Change(iss, p.get("issuer"), p.get("previousIssuer"), p.get("announcementEntryId")))

    def findings(self) -> list[Failure] | None:
        """The findings, one per unexplained issuer at its earliest entry.
        ``None`` when the dump holds no platform-ops chain (a dump scoped to one
        org), which leaves the issuer unchecked."""
        if not self._platform_seen or self._genesis is None:
            return None
        # The issuer each change reached, and from when entries under it are explained.
        # (whether the issuer has a lower bound at all, and that bound).
        explained: dict[str, tuple[bool, int | None]] = {self._genesis: (False, None)}
        for c in self._changes:
            if not isinstance(c.issuer, str) or c.signed_under != c.issuer:
                continue
            if not isinstance(c.announcement_entry_id, str):
                continue
            ann = self._announcements.get(c.announcement_entry_id)
            if ann is None or c.announcement_entry_id in self._withdrawn:
                continue
            if not isinstance(c.previous_issuer, str) or ann.next_issuer != c.issuer or ann.issuer != c.previous_issuer:
                continue
            if c.previous_issuer not in explained or c.issuer in explained:
                continue
            explained[c.issuer] = (True, ann.at)
        out: list[Failure] = []
        for iss, first in self._earliest.items():
            position = first.position if isinstance(first.position, int) and not isinstance(first.position, bool) else None
            if iss not in explained:
                out.append(
                    Failure(
                        code="CHAIN_ISSUER_CHANGE_UNEXPLAINED",
                        message=(
                            f"Chain {first.chain_key} pos {js_text(first.position)}: signed under issuer "
                            f"{json.dumps(iss, ensure_ascii=False)}, which neither began the platform-ops chain "
                            f"({json.dumps(self._genesis, ensure_ascii=False)}) nor is reached by an "
                            "ISSUER_CHANGE_ANNOUNCED and ISSUER_CHANGED pair on it"
                        ),
                        scope_id=first.chain_key,
                        position=position,
                    )
                )
                continue
            bounded, since = explained[iss]
            if bounded and (first.at is None or (since is not None and first.at < since)):
                out.append(
                    Failure(
                        code="CHAIN_ISSUER_CHANGE_UNEXPLAINED",
                        message=(
                            f"Chain {first.chain_key} pos {js_text(first.position)}: signed under issuer "
                            f"{json.dumps(iss, ensure_ascii=False)} at {first.created_at}, before the "
                            "ISSUER_CHANGE_ANNOUNCED entry that named it"
                        ),
                        scope_id=first.chain_key,
                        position=position,
                    )
                )
        return out
