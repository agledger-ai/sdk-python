"""The pages of a cross-record export walk, read and held to each other: the
bulk export (``GET /v1/audit-vault/export``) and the schema-chain export
(``GET /v1/audit-vault/schema-chain/export``). Both are paged, both come as a
JSON document or as NDJSON (a ``kind: "metadata"`` line, then one
``kind: "entry"`` line per entry), and both carry the same flat entry rows and
the same key material on every page.

This module turns the input into pages, merges what every page carries (keys,
key statements, batch heads, history seals) into one set, reporting bytes that
differ under one id as EXPORT_PAGE_CONFLICT, and turns each chain's rows into
the record-export document :func:`~agledger.verify.verify_export` reads. The
two readers (:mod:`~agledger.verify.bulk_export`,
:mod:`~agledger.verify.schema_chain_export`) hold the walk to its own rules
and judge the chains. Mirrors verify-core's ``export-pages.ts``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal, cast

from agledger.verify.anchors import js_json
from agledger.verify.batch import BATCH_PENDING_GRACE_SECONDS
from agledger.verify.failures import FailureCode
from agledger.verify.key_statements import KeyTrustReport, Verdict, rfc3339_ms
from agledger.verify.types import Uncomputable, UncomputableAlgorithm
from agledger.verify.verify_export import (
    _UNDEFINED,  # pyright: ignore[reportPrivateUsage]
    VerifyExportResult,
    audit_vault_export_kind,
    deep_equal,
    host_runtime_of,
    js_text,
    safe_int,
    strict_eq,
)

if TYPE_CHECKING:
    from agledger.verify.walk_anchors import WalkAnchorsReport
    from agledger.verify.walk_checkpoints import ChainHeldTo

__all__ = [
    "ChainReadTime",
    "ExportChainResult",
    "ExportReadTime",
    "ExportWalkFinding",
    "ExportWalkReport",
    "ExportWalkResult",
    "ReadTimeSource",
    "UndatedEntry",
    "WalkBrokenAt",
]

ExportKind = Literal["bulk", "schema-chain"]

#: A walk as a caller holds it: its pages in order, each a parsed JSON page or
#: the NDJSON text of one or more pages; or one page; or the NDJSON text of a
#: whole walk.
ExportWalkInput = Mapping[str, Any] | str | Sequence[Mapping[str, Any] | str]


@dataclass(frozen=True)
class ExportWalkFinding:
    """A finding on the pages themselves rather than on one chain. ``page`` is
    1-based; 0 when it concerns no single page."""

    code: FailureCode
    page: int
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"code": self.code, "page": self.page, "detail": self.detail}


@dataclass
class ExportWalkReport:
    """Whether the pages are one walk, read to its end. ``entries``: entries
    the walk holds, duplicates removed. ``complete``: the pages are one walk
    from its first page to one that ends it. ``incomplete``: each reason the
    walk is not established as complete. ``notes``: what was not checked about
    the walk, and why."""

    pages: int
    entries: int
    complete: bool
    incomplete: list[str] = field(default_factory=list[str])
    notes: list[str] = field(default_factory=list[str])

    def to_json(self) -> dict[str, Any]:
        return {
            "pages": self.pages,
            "entries": self.entries,
            "complete": self.complete,
            "incomplete": list(self.incomplete),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class UndatedEntry:
    chain_key: str
    position: int

    def to_json(self) -> dict[str, Any]:
        return {"chainKey": self.chain_key, "position": self.position}


#: Where a page's read time came from. ``pages``: the page's own
#: ``exportMetadata.exportDate``. ``option``: the caller's ``export_date``, for a
#: page that states none. ``checkpoint_evidence``: on a schema-chain page that
#: states neither, the latest ``chainMetadata.checkpointEvidence.evidenceReadAt``
#: the pages state.
ReadTimeSource = Literal["pages", "option", "checkpoint_evidence"]


@dataclass(frozen=True)
class ChainReadTime:
    """One chain's read time, over the pages its rows were served on."""

    chain_key: str
    export_date: str | None
    source: ReadTimeSource | Literal["mixed"] | None

    def to_json(self) -> dict[str, Any]:
        return {"chainKey": self.chain_key, "exportDate": self.export_date, "source": self.source}


@dataclass
class ExportReadTime:
    """How batched entries with no inclusion proof were dated. Each row is
    judged against the read time of the page it was served on: the page's own
    ``exportMetadata.exportDate``; for a page that states none (a Server
    before 4.0.0), the caller's ``export_date``; on a schema-chain page that
    states neither, the latest ``evidenceReadAt`` the pages state.

    ``export_date``: the latest read time of any page, which anchors are
    judged through; None when no page was dated. ``source``: where the pages'
    read times came from, one :data:`ReadTimeSource`, ``mixed`` when pages
    were dated from different ones, None when none was. ``chains``: the same,
    for each chain, over the pages its rows were served on. ``undated``:
    batched entries with no proof that failed BATCH_UNATTESTED because nothing
    dated the page they were on; ``detail`` says what resolves them."""

    export_date: str | None
    source: ReadTimeSource | Literal["mixed"] | None
    chains: list[ChainReadTime] = field(default_factory=list[ChainReadTime])
    undated: list[UndatedEntry] = field(default_factory=list[UndatedEntry])
    detail: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "exportDate": self.export_date,
            "source": self.source,
            "chains": [c.to_json() for c in self.chains],
            "undated": [u.to_json() for u in self.undated],
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PageReadTime:
    """One page's read time and where it came from; both None when nothing dates the page."""

    export_date: str | None
    source: ReadTimeSource | None


_UNDATED_PAGE = PageReadTime(None, None)


def page_read_times(
    pages: Sequence[Mapping[str, Any]],
    option: str | None,
    notes: list[str],
    fallback: PageReadTime | None = None,
) -> list[PageReadTime]:
    """Each page's read time: its own ``exportMetadata.exportDate``, else
    ``option``, else ``fallback``. A page whose ``exportDate`` is present and
    not an RFC 3339 instant states none, and ``notes`` says so."""
    out: list[PageReadTime] = []
    for i, page in enumerate(pages):
        own: object = cast("Mapping[str, Any]", page["exportMetadata"]).get("exportDate")
        if isinstance(own, str) and rfc3339_ms(own) is not None:
            out.append(PageReadTime(own, "pages"))
            continue
        if own is not None:
            notes.append(
                f"Page {i + 1}'s exportMetadata.exportDate {js_json(own)} is not an RFC 3339 instant, so the page "
                "was read as stating no read time."
            )
        if option is not None:
            out.append(PageReadTime(option, "option"))
        else:
            out.append(fallback if fallback is not None else _UNDATED_PAGE)
    return out


@dataclass(frozen=True)
class LatestReadTime:
    export_date: str | None
    source: ReadTimeSource | Literal["mixed"] | None
    latest_source: ReadTimeSource | None


def latest_read_time(times: Sequence[PageReadTime]) -> LatestReadTime:
    """The latest of some page read times, and where the read times came from."""
    latest: PageReadTime | None = None
    sources: dict[ReadTimeSource, None] = {}
    for t in times:
        if t.export_date is None or t.source is None:
            continue
        sources[t.source] = None
        if latest is None or (rfc3339_ms(t.export_date) or 0) > (rfc3339_ms(latest.export_date) or 0):
            latest = t
    source: ReadTimeSource | Literal["mixed"] | None = (
        None if not sources else next(iter(sources)) if len(sources) == 1 else "mixed"
    )
    return LatestReadTime(
        latest.export_date if latest is not None else None,
        source,
        latest.source if latest is not None else None,
    )


def read_times_note(option: str | None, times: Sequence[PageReadTime], notes: list[str]) -> None:
    """Note an ``export_date`` the pages' own read times all took the place of."""
    if option is not None and all(t.source == "pages" for t in times):
        notes.append(
            f"exportDate {option} was given, and every page states its own read time "
            "(exportMetadata.exportDate): each page was read at its own."
        )


@dataclass
class ExportChainResult:
    """One chain the walk holds, and its verdict. ``chain_key``: the record id
    the chain is filed under (bulk), or the schema chain's checkpoint key.
    ``extent``: ``whole`` from position 1 in a walk read to its end, ``slice``
    for a run of positions inside a chain whose start or tip the walk does not
    establish (``slice_reason`` says why). ``held_to``: the last position the
    walk holds of the chain, and what holds it there. ``result``: the
    verification, as :func:`~agledger.verify.verify_export` reads a record
    export of these entries; on a slice, a verdict that would read ``trusted``
    reads ``unanchored``."""

    chain_key: str
    chain: Literal["record", "platform-ops", "schema"]
    first_position: int
    last_position: int
    extent: Literal["whole", "slice"]
    held_to: ChainHeldTo
    result: VerifyExportResult
    slice_reason: str | None = None

    def to_json(self, result_json: Callable[[VerifyExportResult], Any]) -> dict[str, Any]:
        return {
            "chainKey": self.chain_key,
            "chain": self.chain,
            "firstPosition": self.first_position,
            "lastPosition": self.last_position,
            "extent": self.extent,
            **({"sliceReason": self.slice_reason} if self.slice_reason is not None else {}),
            "heldTo": self.held_to.to_json(),
            "result": result_json(self.result),
        }


@dataclass(frozen=True)
class WalkBrokenAt:
    """The first failure of a walk: a finding on the pages (``chain_key``
    None, position 0), else the first failed chain's break."""

    chain_key: str | None
    position: int | float
    code: FailureCode
    detail: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "chainKey": self.chain_key,
            "position": self.position,
            "code": self.code,
            **({"detail": self.detail} if self.detail is not None else {}),
        }


@dataclass
class ExportWalkResult:
    """What :func:`~agledger.verify.verify_bulk_export` and
    :func:`~agledger.verify.verify_schema_chain_export` share.

    ``verdict``: the worst chain verdict (``failed``, then ``unverifiable``,
    then ``unanchored``, then ``trusted``), or ``failed`` on a finding on the
    pages; None when the walk holds no entry (``empty``): nothing was
    verified. ``valid``: every chain valid and no finding on the pages; False
    on an empty walk. ``key_trust``: the key-anchoring report of the chain
    that set the verdict (of a chain whose signatures the walk anchored, when
    that chain verified none of its own), or None on an empty walk."""

    verdict: Verdict | None
    empty: bool
    valid: bool
    total_entries: int
    verified_entries: int
    walk: ExportWalkReport
    chains: list[ExportChainResult]
    findings: list[ExportWalkFinding]
    broken_at: WalkBrokenAt | None
    key_trust: KeyTrustReport | None
    uncomputable: Uncomputable
    read_time: ExportReadTime
    anchors: WalkAnchorsReport
    unsigned_projection_fields: list[str]

    def _base_json(self, result_json: Callable[[VerifyExportResult], Any]) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "empty": self.empty,
            "valid": self.valid,
            "totalEntries": self.total_entries,
            "verifiedEntries": self.verified_entries,
            "walk": self.walk.to_json(),
            "chains": [c.to_json(result_json) for c in self.chains],
            "findings": [f.to_json() for f in self.findings],
            **({"brokenAt": self.broken_at.to_json()} if self.broken_at is not None else {}),
            "keyTrust": self.key_trust.to_json() if self.key_trust is not None else None,
            "uncomputable": self.uncomputable.to_json(),
            "readTime": self.read_time.to_json(),
            "anchors": self.anchors.to_json(),
            "unsignedProjectionFields": list(self.unsigned_projection_fields),
        }


# --- reading the input ---

_PAGE_LEVEL_KEYS = frozenset({
    "kind",
    "chainMetadata",
    "verificationGuide",
    "nextCursor",
    "heldBack",
    "holdbackSeconds",
    "retryAfterSeconds",
    "hasMore",
    "total",
    "bulkExport",
    "bulkExports",
})

_ROUTE: Mapping[ExportKind, str] = {
    "bulk": "GET /v1/audit-vault/export",
    "schema-chain": "GET /v1/audit-vault/schema-chain/export",
}


def _page_from_ndjson(metadata: Mapping[str, Any], rows: list[Mapping[str, Any]]) -> dict[str, Any]:
    page: dict[str, Any] = {}
    export_metadata: dict[str, Any] = {}
    for key, value in metadata.items():
        if key == "kind":
            continue
        if key in _PAGE_LEVEL_KEYS:
            page[key] = value
        else:
            export_metadata[key] = value
    page["exportMetadata"] = export_metadata
    page["data"] = [{k: v for k, v in row.items() if k != "kind"} for row in rows]
    return page


def _ndjson_pages(text: str, fn: str) -> list[dict[str, Any]]:
    pages: list[dict[str, Any]] = []
    metadata: Mapping[str, Any] | None = None
    rows: list[Mapping[str, Any]] = []
    for i, line in enumerate(re.split(r"\r?\n", text)):
        if line.strip() == "":
            continue
        try:
            value: object = json.loads(line)
        except ValueError as err:
            raise TypeError(f"{fn}: NDJSON line {i + 1} is not JSON ({err}).") from err
        kind = cast("Mapping[str, Any]", value).get("kind") if isinstance(value, Mapping) else None
        if kind not in ("metadata", "entry"):
            raise TypeError(f'{fn}: NDJSON line {i + 1} is neither a kind:"metadata" line nor a kind:"entry" line.')
        record = cast("Mapping[str, Any]", value)
        if kind == "metadata":
            if metadata is not None:
                pages.append(_page_from_ndjson(metadata, rows))
            metadata = record
            rows = []
        else:
            if metadata is None:
                raise TypeError(
                    f'{fn}: NDJSON line {i + 1} is an entry before any kind:"metadata" line; each page starts '
                    "with its metadata line."
                )
            rows.append(record)
    if metadata is not None:
        pages.append(_page_from_ndjson(metadata, rows))
    return pages


def _pages_of_text(text: str, fn: str) -> list[object]:
    """The pages one string holds: a JSON page, a JSON array of pages, or NDJSON."""
    try:
        whole: object = json.loads(text)
    except ValueError:
        whole = _UNDEFINED
    if isinstance(whole, list):
        return list(cast("list[object]", whole))
    if isinstance(whole, Mapping) and cast("Mapping[str, Any]", whole).get("kind") != "metadata":
        return [whole]
    return list(_ndjson_pages(text, fn))


def read_pages(value: object, kind: ExportKind, fn: str) -> list[Mapping[str, Any]]:
    """The input as pages, each checked to be a page of ``kind``. Raises
    ``TypeError`` on anything that is not one: a malformed NDJSON line, a page
    without ``data``, ``exportMetadata`` or ``chainMetadata``, or a page of
    the other export."""
    parts: Sequence[object] = (
        cast("Sequence[object]", value) if isinstance(value, (list, tuple)) else [value]
    )
    pages: list[object] = []
    for part in parts:
        if isinstance(part, str):
            pages.extend(_pages_of_text(part, fn))
        else:
            pages.append(part)
    other = "verify_schema_chain_export" if kind == "bulk" else "verify_bulk_export"
    for i, page in enumerate(pages):
        what = f"{fn}: page {i + 1}"
        p = cast("Mapping[str, Any]", page) if isinstance(page, Mapping) else None
        if (
            p is None
            or not isinstance(p.get("data"), list)
            or not isinstance(p.get("exportMetadata"), Mapping)
            or not isinstance(p.get("chainMetadata"), Mapping)
        ):
            raise TypeError(
                f"{what} is not an export page: {{ data: [...], exportMetadata: {{...}}, chainMetadata: {{...}}, "
                "nextCursor }, or its NDJSON form."
            )
        found = audit_vault_export_kind(p)
        if found != kind:
            raise TypeError(
                f"{what} is not a page of {_ROUTE[kind]}."
                if found is None
                else f"{what} is a page of {_ROUTE[found]}; {other} reads it."
            )
        for j, row in enumerate(cast("list[object]", p["data"])):
            if not isinstance(row, Mapping):
                raise TypeError(f"{what}: data[{j}] is not an object.")
    return cast("list[Mapping[str, Any]]", pages)


def assert_export_date(fn: str, value: object) -> None:
    """Raise ``TypeError`` on an ``export_date`` that is not a strict RFC 3339 instant."""
    if value is None:
        return
    if not isinstance(value, str) or rfc3339_ms(value) is None:
        raise TypeError(
            f"{fn}: export_date must be an RFC 3339 instant such as 2026-12-04T10:00:00Z (got "
            f"{json.dumps(value, ensure_ascii=False, default=str)})."
        )


# --- merging the key material ---


def _get(m: object, key: str) -> object:
    return cast("Mapping[str, Any]", m).get(key, _UNDEFINED) if isinstance(m, Mapping) else _UNDEFINED


def _is_mapping(value: object) -> bool:
    """Whether ``value`` is a mapping, without narrowing it to one of unknown types."""
    return isinstance(value, Mapping)


def _entries(value: object) -> list[tuple[str, object]]:
    return list(cast("Mapping[str, object]", value).items()) if isinstance(value, Mapping) else []


@dataclass
class MergedMetadata:
    meta: dict[str, Any]
    findings: list[ExportWalkFinding]
    unsigned_fields: list[str]


def _supported(fmt: tuple[object, object]) -> bool:
    return fmt[0] == "2.0" and fmt[1] == "RFC8949-CDE"


def merge_page_metadata(pages: Sequence[Mapping[str, Any]]) -> MergedMetadata:
    """Merge the key material of every page. A key, a key statement, a batch
    head or a history seal that two pages carry under one id with different
    bytes is EXPORT_PAGE_CONFLICT, and the first page's stands. A key's window
    may close during a walk (a retirement, or a distrust instant added), so a
    later page's window wins where it only adds those; any other difference is
    a conflict. New keys and statements on later pages are added.
    ``anchoredFrom`` is the last page's: the Server's own key, which can change
    during a walk."""
    findings: list[ExportWalkFinding] = []
    keys: dict[str, Any] = {}
    windows: dict[str, Any] = {}
    statements: dict[str, Any] = {}
    statement_page: dict[str, int] = {}
    heads: dict[str, tuple[Mapping[str, Any], int]] = {}
    seals: dict[str, tuple[Mapping[str, Any], int]] = {}
    unsigned: dict[str, None] = {}
    anchored_from: object = _UNDEFINED
    fmt: tuple[object, object] | None = None
    for i, p in enumerate(pages):
        n = i + 1
        m = cast("Mapping[str, Any]", p["exportMetadata"])
        # The walk is read in the first page's format, or in the first other
        # format a later page states, so a page this verifier does not read
        # fails UNSUPPORTED_FORMAT by name.
        here = (m.get("exportFormatVersion", _UNDEFINED), m.get("canonicalization", _UNDEFINED))
        if fmt is None or (_supported(fmt) and not _supported(here)):
            fmt = here
        for key_id, spki in _entries(m.get("signingPublicKeys")):
            if key_id not in keys:
                keys[key_id] = spki
            elif not strict_eq(keys[key_id], spki):
                findings.append(
                    ExportWalkFinding(
                        "EXPORT_PAGE_CONFLICT", n, f"Page {n} publishes key {key_id} as different bytes than an earlier page."
                    )
                )
        for key_id, window in _entries(m.get("signingKeyWindows")):
            known = windows.get(key_id, _UNDEFINED)
            if known is _UNDEFINED or not _is_mapping(window):
                if known is _UNDEFINED:
                    windows[key_id] = window
                continue
            closes = (
                strict_eq(_get(known, "activatedAt"), _get(window, "activatedAt"))
                and (
                    strict_eq(_get(known, "retiredAt"), _get(window, "retiredAt"))
                    or _get(known, "retiredAt") is None
                )
                and (
                    strict_eq(_get(known, "distrustedFrom"), _get(window, "distrustedFrom"))
                    or _get(known, "distrustedFrom") is _UNDEFINED
                )
            )
            if closes:
                windows[key_id] = window
            else:
                findings.append(
                    ExportWalkFinding(
                        "EXPORT_PAGE_CONFLICT",
                        n,
                        f"Page {n} gives key {key_id} the window {js_json(window)}, and an earlier page "
                        f"{js_json(known)}: a window only closes during a walk.",
                    )
                )
        for key_id, lst in _entries(m.get("signingKeyStatements")):
            if not isinstance(lst, list):
                statements.setdefault(key_id, lst)
                continue
            into = statements.setdefault(key_id, [])
            if not isinstance(into, list):
                continue
            into_list = cast("list[object]", into)
            for st in cast("list[object]", lst):
                st_id = _get(st, "id")
                sid = f"{key_id}|{st_id}" if isinstance(st_id, str) else None
                same = next(
                    (
                        s
                        for s in into_list
                        if (sid is not None and _is_mapping(s) and f"{key_id}|{js_text(_get(s, 'id'))}" == sid)
                        or deep_equal(s, st)
                    ),
                    _UNDEFINED,
                )
                if same is _UNDEFINED:
                    into_list.append(st)
                    if sid is not None:
                        statement_page[sid] = n
                elif not deep_equal(same, st):
                    findings.append(
                        ExportWalkFinding(
                            "EXPORT_PAGE_CONFLICT",
                            n,
                            f"Page {n} carries key statement {js_text(st_id)} of key {key_id} with different content "
                            f"than page {statement_page.get(sid or '', 'an earlier one')}.",
                        )
                    )
        raw_heads: object = m.get("batchHeads")
        for head in cast("list[object]", raw_heads) if isinstance(raw_heads, list) else []:
            head_id = _get(head, "id")
            if not isinstance(head_id, str):
                continue
            h = cast("Mapping[str, Any]", head)
            known_head = heads.get(head_id.lower())
            if known_head is None:
                heads[head_id.lower()] = (h, n)
            elif not deep_equal(known_head[0], h):
                findings.append(
                    ExportWalkFinding(
                        "EXPORT_PAGE_CONFLICT",
                        n,
                        f"Page {n} carries batch head {head_id} with different content than page {known_head[1]}.",
                    )
                )
        raw_seals: object = m.get("historySeals")
        for seal in cast("list[object]", raw_seals) if isinstance(raw_seals, list) else []:
            seal_id = _get(seal, "id")
            if not isinstance(seal_id, str):
                continue
            sm = cast("Mapping[str, Any]", seal)
            known_seal = seals.get(seal_id.lower())
            if known_seal is None:
                seals[seal_id.lower()] = (sm, n)
            elif not deep_equal(known_seal[0], sm):
                findings.append(
                    ExportWalkFinding(
                        "EXPORT_PAGE_CONFLICT",
                        n,
                        f"Page {n} carries history seal {seal_id} with different content than page {known_seal[1]}.",
                    )
                )
        if "anchoredFrom" in m:
            anchored_from = m["anchoredFrom"]
        guide: object = p.get("verificationGuide")
        fields = _get(guide, "unsignedFields")
        for f in cast("list[object]", fields) if isinstance(fields, list) else []:
            if isinstance(f, str):
                unsigned[f] = None
    stated = fmt or (_UNDEFINED, _UNDEFINED)
    meta: dict[str, Any] = {
        **({"exportFormatVersion": stated[0]} if stated[0] is not _UNDEFINED else {}),
        **({"canonicalization": stated[1]} if stated[1] is not _UNDEFINED else {}),
        "signingPublicKeys": keys,
        "signingKeyWindows": windows,
        "signingKeyStatements": statements,
        **({"anchoredFrom": anchored_from} if anchored_from is not _UNDEFINED else {}),
        **({"batchHeads": [h for h, _ in heads.values()]} if heads else {}),
        **({"historySeals": [s for s, _ in seals.values()]} if seals else {}),
    }
    return MergedMetadata(meta, findings, list(unsigned))


_COPIED = (
    "chainPosition",
    "createdAt",
    "recordId",
    "entryType",
    "payload",
    "actorId",
    "actorRole",
    "actorOwnerId",
    "actorOidcIss",
    "actorOidcSub",
    "actorOidcSynthesized",
)


def entry_of_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """A page row as the record export's entry shape :func:`verify_export` reads."""
    integrity = {k: row[k] for k in ("payloadHash", "previousHash", "coseSign1", "signingKeyId", "batch") if k in row}
    entry: dict[str, Any] = {"integrity": integrity}
    for key in _COPIED:
        if key in row:
            entry[key] = row[key]
    return entry


def position_of(row: Mapping[str, Any]) -> int | None:
    """A row's chain position when it is a safe integer, else None."""
    return safe_int(row.get("chainPosition"))


def position_range(rows: Sequence[Mapping[str, Any]]) -> tuple[int, int] | None:
    """The lowest and highest safe-integer position at or above 1 among ``rows``, or None."""
    positions = [p for p in (position_of(r) for r in rows) if p is not None and p >= 1]
    if not positions:
        return None
    return min(positions), max(positions)


def decode_cursor(cursor: object) -> dict[str, Any] | None:
    """The base64url JSON object an opaque cursor decodes to, or None."""
    if not isinstance(cursor, str) or cursor == "":
        return None
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("utf-8", errors="replace")
        value: object = json.loads(text)
    except (binascii.Error, ValueError):
        return None
    return cast("dict[str, Any]", value) if isinstance(value, dict) else None


_VERDICT_ORDER: tuple[Verdict, ...] = ("failed", "unverifiable", "unanchored", "trusted")


def worse_verdict(a: Verdict, b: Verdict) -> Verdict:
    """The worse of two verdicts."""
    return a if _VERDICT_ORDER.index(a) <= _VERDICT_ORDER.index(b) else b


_UNSUPPORTED = "CHAIN_UNSUPPORTED_ALGORITHM"

#: BATCH_UNATTESTED's detail when nothing dated the artifact's read.
_UNDATED = "nothing dates when this artifact was cut"


@dataclass
class WalkParts:
    """What a reader hands :func:`walk_result`."""

    chains: list[ExportChainResult]
    findings: list[ExportWalkFinding]
    walk: ExportWalkReport
    export_date: str | None
    read_source: ReadTimeSource | Literal["mixed"] | None
    chain_read_times: list[ChainReadTime]
    anchors: WalkAnchorsReport
    unsigned_fields: list[str]


def walk_result(parts: WalkParts) -> ExportWalkResult:
    """Put the walk's result together from its chains and the findings on its
    pages. The verdict is the worst chain's, ``failed`` on any page finding,
    and None on a walk that holds no entry."""
    chains, findings, walk = parts.chains, parts.findings, parts.walk
    empty = walk.entries == 0
    verdict: Verdict | None = None
    representative: ExportChainResult | None = None
    for c in chains:
        if verdict is None or worse_verdict(c.result.verdict, verdict) != verdict:
            verdict = c.result.verdict
            representative = c
    if findings and verdict is not None:
        verdict = "failed"
    if empty:
        verdict = None
    valid = not empty and not findings and all(c.result.valid for c in chains)
    first_failed = next(
        (c for c in chains if c.result.verdict == "failed" and c.result.broken_at is not None), None
    ) or next((c for c in chains if c.result.broken_at is not None), None)
    broken_at: WalkBrokenAt | None = None
    if findings:
        broken_at = WalkBrokenAt(None, 0, findings[0].code, findings[0].detail)
    elif first_failed is not None and first_failed.result.broken_at is not None:
        b = first_failed.result.broken_at
        broken_at = WalkBrokenAt(first_failed.chain_key, b.position, b.code, b.detail)

    # The key statements are the walk's, read once per chain: count their
    # uncomputable checks once, and each chain's entries.
    def entry_unsupported(r: VerifyExportResult) -> int:
        return sum(1 for e in r.entries if e.code == _UNSUPPORTED)

    rep = representative.result if representative is not None else None
    algorithms: dict[str, UncomputableAlgorithm] = {}
    for c in chains:
        for a in c.result.uncomputable.algorithms:
            algorithms[f"{a.algorithm or ''}|{a.cause}"] = a
    if rep is None:
        uncomputable = Uncomputable()
    else:
        consequences: dict[str, None] = {}
        if verdict == "unverifiable":
            for c in chains:
                for code in c.result.uncomputable.consequences:
                    consequences[code] = None
        uncomputable = replace(
            rep.uncomputable,
            count=sum(entry_unsupported(c.result) for c in chains)
            + max(0, rep.uncomputable.count - entry_unsupported(rep)),
            algorithms=list(algorithms.values()),
            consequences=list(consequences),
            host_runtime=host_runtime_of(list(algorithms.values())),
        )
    undated = [
        UndatedEntry(c.chain_key, e.position)
        for c in chains
        for e in c.result.entries
        if e.code == "BATCH_UNATTESTED" and _UNDATED in (e.detail or "")
    ]
    # Every chain walks the same merged key material; a chain whose entries
    # carry no verified signature (one still waiting for its batch head)
    # reports that about itself, not about the walk's keys.
    key_trust: KeyTrustReport | None = None
    if rep is not None and rep.key_trust.status == "no_anchored_signature":
        key_trust = next((c.result.key_trust for c in chains if c.result.key_trust.status == "walked"), None)
    if key_trust is None and rep is not None:
        key_trust = rep.key_trust
    n = len(undated)
    return ExportWalkResult(
        verdict=verdict,
        empty=empty,
        valid=valid,
        total_entries=sum(c.result.total_entries for c in chains),
        verified_entries=sum(c.result.verified_entries for c in chains),
        walk=walk,
        chains=chains,
        findings=findings,
        broken_at=broken_at,
        key_trust=key_trust,
        uncomputable=uncomputable,
        read_time=ExportReadTime(
            parts.export_date,
            parts.read_source,
            parts.chain_read_times,
            undated,
            None
            if n == 0
            else f"{n} batched {'entry carries' if n == 1 else 'entries carry'} no inclusion proof on a page that "
            "states no read time (exportMetadata.exportDate, which a Server from 4.0.0 writes on every page), and "
            "none was given, so each fails BATCH_UNATTESTED, as on an export that states no read time. Give the time the last page was read as exportDate: an entry written within "
            f"{BATCH_PENDING_GRACE_SECONDS} seconds before it is read as waiting for its batch head, and one "
            "written earlier still fails.",
        ),
        anchors=parts.anchors,
        unsigned_projection_fields=parts.unsigned_fields,
    )


def cap_slice(result: VerifyExportResult) -> VerifyExportResult:
    """Cap a slice's verdict: a run not held to its chain's start or tip is never ``trusted``."""
    return replace(result, held_in_part=True)
