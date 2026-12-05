"""Acknowledgements of lost history a caller gives beside an artifact that
does not carry them: an org admin's export walk leaves out the platform-ops
chain whose RESTORE_EPOCH entries they are, so a genuine acknowledged rewind
would read as a cut there.

Each acknowledgement is a platform-ops RESTORE_EPOCH entry, verified from its
own signed envelope as an export's ``checkpointEvidence.acknowledgedRewinds``
are (:func:`~agledger.verify.anchors.verify_rewind_acknowledgements`): only
its signed ``coveredFindings`` are read, and its link in the platform-ops
chain is established only by a dump of that chain. Mirrors verify-core's
``acknowledgements.ts``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, cast

from agledger.verify.history_seal import PLATFORM_OPS_CHAIN_KEY

__all__ = ["read_acknowledgement_sources"]


def _is_record(value: object) -> bool:
    return isinstance(value, Mapping)


def _is_item(value: object) -> bool:
    if not isinstance(value, Mapping):
        return False
    m = cast("Mapping[str, Any]", value)
    return isinstance(m.get("coseSign1"), str) and "chainPosition" in m and "entryId" in m


def read_acknowledgement_sources(fn: str, sources: object) -> list[tuple[Mapping[str, Any], str]]:
    """The acknowledgement items the sources hold, each once (by entryId),
    with where each came from. A source is a parsed JSON document:

    - a record export (``GET /v1/records/{id}/audit-export``), read at
      ``exportMetadata.checkpointEvidence.acknowledgedRewinds``;
    - a page of a walk of ``GET /v1/audit-vault/export`` under a platform
      key, read as the RESTORE_EPOCH rows of its platform-ops chain;
    - a list of ``acknowledgedRewinds`` items, or one item, or an object
      carrying ``acknowledgedRewinds``.

    Raises ``TypeError`` on a source that is none of these, naming why."""
    if sources is None:
        return []
    if not isinstance(sources, (list, tuple)):
        raise TypeError(
            f"{fn}: acknowledgements must be a list of sources (record exports, bulk export pages, or "
            "acknowledgedRewinds items)."
        )
    out: list[tuple[Mapping[str, Any], str]] = []
    seen: set[str] = set()

    def add(item: Mapping[str, Any], source: str) -> None:
        entry_id = item.get("entryId")
        if isinstance(entry_id, str):
            key = entry_id.lower()
            if key in seen:
                return
            seen.add(key)
        out.append((item, source))

    for i, src in enumerate(cast("Sequence[object]", sources)):
        where = f"acknowledgements[{i}]"
        if isinstance(src, (list, tuple)):
            for j, item in enumerate(cast("Sequence[object]", src)):
                if not _is_item(item):
                    raise TypeError(
                        f"{fn}: {where}[{j}] is not an acknowledgedRewinds item {{ entryId, chainPosition, createdAt, "
                        "signingKeyId, coseSign1 }."
                    )
                add(cast("Mapping[str, Any]", item), f"{where}[{j}]")
            continue
        if not _is_record(src):
            raise TypeError(f"{fn}: {where} is not a JSON object or array.")
        m = cast("Mapping[str, Any]", src)
        if _is_item(m):
            add(m, where)
            continue
        if "blocked" in m and "openFindings" in m:
            raise TypeError(
                f"{fn}: {where} is a GET /v1/admin/vault/rewind response, which reports the rewind state and "
                "carries no signed RESTORE_EPOCH entry. Give a record export whose checkpointEvidence lists the "
                "acknowledgement (GET /v1/records/{id}/audit-export, for a record the rewind covers), or the pages "
                "of a bulk export walk under a platform key, which hold the platform-ops chain."
            )
        meta = m.get("exportMetadata")
        if isinstance(meta, Mapping) and isinstance(m.get("entries"), list):
            evidence = cast("Mapping[str, Any]", meta).get("checkpointEvidence")
            listed = cast("Mapping[str, Any]", evidence).get("acknowledgedRewinds") if isinstance(evidence, Mapping) else None
            if listed is None:
                continue
            if not isinstance(listed, list):
                raise TypeError(f"{fn}: {where}.exportMetadata.checkpointEvidence.acknowledgedRewinds is not an array.")
            for j, item in enumerate(cast("list[object]", listed)):
                if not _is_item(item):
                    raise TypeError(
                        f"{fn}: {where}.exportMetadata.checkpointEvidence.acknowledgedRewinds[{j}] is not an "
                        "acknowledgedRewinds item."
                    )
                add(cast("Mapping[str, Any]", item), f"{where} acknowledgedRewinds[{j}]")
            continue
        if isinstance(m.get("data"), list) and isinstance(m.get("chainMetadata"), Mapping):
            for j, row in enumerate(cast("list[object]", m["data"])):
                if not isinstance(row, Mapping):
                    continue
                r = cast("Mapping[str, Any]", row)
                if r.get("entryType") != "RESTORE_EPOCH" or r.get("recordId") != PLATFORM_OPS_CHAIN_KEY:
                    continue
                add(
                    {
                        "entryId": r.get("id"),
                        "chainPosition": r.get("chainPosition"),
                        "createdAt": r.get("createdAt"),
                        "signingKeyId": r.get("signingKeyId"),
                        "coseSign1": r.get("coseSign1"),
                        "coveredRanges": [],
                    },
                    f"{where} data[{j}]",
                )
            continue
        if isinstance(m.get("acknowledgedRewinds"), list):
            for j, item in enumerate(cast("list[object]", m["acknowledgedRewinds"])):
                if not _is_item(item):
                    raise TypeError(f"{fn}: {where}.acknowledgedRewinds[{j}] is not an acknowledgedRewinds item.")
                add(cast("Mapping[str, Any]", item), f"{where} acknowledgedRewinds[{j}]")
            continue
        raise TypeError(f"{fn}: {where} is not a record export, a bulk export page, or acknowledgedRewinds items.")
    return out
