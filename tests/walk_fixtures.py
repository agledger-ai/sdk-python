"""Walks of the two cross-record exports, as the Server serves them.

``fixtures/live-4.0.0/`` holds unmodified pages a Server 4.0.0 install served
on the batched signing cadence under an ML-DSA-87 vault key, walked from the
first page to the one whose nextCursor is null, the /v1/verification-keys
document of that install, and a page of GET /v1/audit-vault/checkpoints:

- ``bulk-json``: GET /v1/audit-vault/export?limit=9&agentId=..., eight pages;
- ``bulk-ndjson``: the same query with format=ndjson and limit=35, two pages;
- ``bulk-from``: the same query from an instant inside one record's chain;
- ``bulk-to``: the same query up to an instant inside one record's chain;
- ``schema-json``: GET /v1/audit-vault/schema-chain/export?limit=3, three pages;
- ``schema-ndjson``: the same chain with format=ndjson in one page;
- ``schema-serverwide``: the Server-wide schema chain, which holds no entry.

The tests edit copies of these pages, never the files. Mirrors verify-core's
bulk fixtures.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from agledger.verify.verify_export import decode_cose_predicate

from .key_statement_helpers import EXPORT_DIR, SERVER_3
from .walk_parity_inputs import LIVE, live_pages

__all__ = ["LIVE", "live_pages"]


def live_keys() -> dict[str, Any]:
    """The install's /v1/verification-keys document."""
    return json.loads((LIVE / "verification-keys.json").read_text())


def live_pin() -> str:
    """The trust-anchor pin of the install's vault key."""
    key = live_keys()["data"][0]
    return f"sha256:{hashlib.sha256(base64.b64decode(key['publicKey'])).hexdigest()}"


def live_checkpoints() -> dict[str, Any]:
    """The install's GET /v1/audit-vault/checkpoints page."""
    return json.loads((LIVE / "checkpoints.json").read_text())


def rows_of(pages: list[dict[str, Any]]) -> list[tuple[dict[str, Any], int]]:
    """Every row of a walk, with the page it is on."""
    return [(row, i) for i, p in enumerate(pages) for row in p["data"]]


def row_at(pages: list[dict[str, Any]], record_id: str, position: int) -> tuple[dict[str, Any], int]:
    for row, page in rows_of(pages):
        if row.get("recordId") == record_id and row.get("chainPosition") == position:
            return row, page
    raise LookupError(f"fixture: no row {record_id}@{position}")


def rehash(pages: list[dict[str, Any]], row: dict[str, Any]) -> None:
    """Recompute an envelope's hash after an edit, and relink the next entry of its chain."""
    h = hashlib.sha256(base64.b64decode(row["coseSign1"])).hexdigest()
    row["payloadHash"] = h
    for other, _ in rows_of(pages):
        if other.get("recordId") == row["recordId"] and other.get("chainPosition") == row["chainPosition"] + 1:
            other["previousHash"] = h


def bulk_cursor(after_id: str, scope: dict[str, Any]) -> str:
    """A keyset cursor as the bulk export mints one: base64url JSON of the position and the query's scope."""
    text = json.dumps({"after_id": after_id, **scope}, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def query_hash_of(*, agent_id: str | None, cursor: str | None, from_: str | None, limit: int, record_id: str | None,
                  to: str | None) -> str:
    """The ``queryHash`` a bulk page's read manifest carries: sha256 of the RFC 8785 form of the query's filter."""
    ordered = {"agentId": agent_id, "cursor": cursor, "from": from_, "limit": limit, "recordId": record_id, "to": to}
    return hashlib.sha256(json.dumps(ordered, separators=(",", ":")).encode()).hexdigest()


_LABELS = {"RECORD_CREATED": "Record opened", "RECORD_STATE_CHANGE": "Record state transitioned"}


def _served_payload(payload: dict[str, Any], cose_sign1: str) -> dict[str, Any]:
    """The row payload as the bulk export serves it: ``on_behalf_of`` and
    ``traceparent`` taken from the signed predicate, where the Server keeps them."""
    served = {k: v for k, v in payload.items() if k not in ("on_behalf_of", "traceparent")}
    predicate = decode_cose_predicate(base64.b64decode(cose_sign1)) or {}
    for name in ("on_behalf_of", "traceparent"):
        if name in predicate:
            served[name] = predicate[name]
    return served


def ed25519_bulk_page() -> dict[str, Any]:
    """One bulk export page built from the Server 3.0.0 vault dump, whose
    entries the Server signed under an Ed25519 key: each vault row in the bulk
    export's row shape, the key material of that Server's record export, and
    the page fields of a bulk page that ends the walk."""
    lines = (SERVER_3 / "dump" / "valid" / "audit_vault.ndjson").read_text().splitlines()
    rows = sorted((json.loads(line) for line in lines if line.strip()), key=lambda r: r["id"])
    meta = json.loads((EXPORT_DIR / "valid.json").read_text())["exportMetadata"]
    guide = live_pages("bulk-json")[0]["verificationGuide"]
    return {
        "data": [
            {
                "id": r["id"],
                "recordId": r["record_id"],
                "entryType": r["entry_type"],
                "humanReadableLabel": _LABELS.get(r["entry_type"], r["entry_type"]),
                "payload": _served_payload(r["payload"], r["cose_sign1"]),
                "payloadHash": r["payload_hash"],
                "previousHash": r["previous_hash"],
                "chainPosition": r["chain_position"],
                "coseSign1": r["cose_sign1"],
                "signingKeyId": r["signing_key_id"],
                "actorId": r["actor_key_id"],
                "actorRole": r["actor_role"],
                "actorOwnerId": r["actor_owner_id"],
                "actorDisplayName": None,
                "actorOwnerType": None,
                "actorOidcIss": r["actor_oidc_iss"],
                "actorOidcSub": r["actor_oidc_sub"],
                "actorOidcSynthesized": r["actor_oidc_synthesized"],
                "coseSign1Decoded": True,
                "createdAt": r["created_at"],
            }
            for r in rows
        ],
        "exportMetadata": {
            "exportFormatVersion": meta["exportFormatVersion"],
            "canonicalization": meta["canonicalization"],
            "signingPublicKey": meta.get("signingPublicKey"),
            "signingPublicKeys": meta["signingPublicKeys"],
            "signingKeyWindows": meta["signingKeyWindows"],
            "signingKeyStatements": meta["signingKeyStatements"],
            "anchoredFrom": meta.get("anchoredFrom"),
        },
        "chainMetadata": {"firstPosition": 1, "lastPosition": 1, "hashChainValid": True},
        "verificationGuide": guide,
        "hasMore": False,
        "nextCursor": None,
        "heldBack": False,
        "holdbackSeconds": 0,
        "retryAfterSeconds": None,
        # An org admin's unfiltered first page at the default size, logged as a read.
        "bulkExport": {
            "exportBatchId": "01a24300-0000-7000-8000-000000000001",
            "manifestId": "01a24300-0000-7000-8000-000000000002",
            "recordCount": len({r["record_id"] for r in rows}),
            "queryHash": query_hash_of(agent_id=None, cursor=None, from_=None, limit=100, record_id=None, to=None),
        },
    }


def ed25519_pin() -> str:
    """The Ed25519 key's pin."""
    meta = json.loads((EXPORT_DIR / "valid.json").read_text())["exportMetadata"]
    key = next(iter(meta["signingPublicKeys"].values()))
    return f"sha256:{hashlib.sha256(base64.b64decode(key)).hexdigest()}"
