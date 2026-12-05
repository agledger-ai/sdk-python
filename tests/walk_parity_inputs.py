"""Writes ``fixtures/walks-4.0.0/inputs.json``: export walks, each the live
Server 4.0.0 pages in ``fixtures/live-4.0.0`` (or a small walk signed under a
fixed Ed25519 key) with a list of edits, and the options to verify it with,
for ``scripts/record-verify-core-exports.mjs`` to run through verify-core and
``test_verify_walk_parity.py`` to hold the Python walk readers to.

An edit is ``{"op": "slice", "start", "end"}`` (keep pages start to end),
``{"op": "set", "path", "value"}``, ``{"op": "delete", "path"}`` (a key, or
an item of a list), ``{"op": "insert", "path", "value"}`` (into a list), or
``{"op": "swap", "a", "b"}`` (two pages). An insert takes ``value``, or
``from``: a path whose copy is inserted, which may start with
``"walk:<name>"`` to read another live walk's pages. A walk named
``corpus:<vector>`` is a conformance vector's pages, verified with the
options its manifest gives (the pin is read from it, not written here). A path starts at the
page index. Option values ``"@keys"`` and
``"@checkpoints"`` stand for the live verification keys and checkpoints page.
Regenerate with ``uv run --extra verify python -m tests.walk_parity_inputs``,
then re-record."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

from .anchor_fixtures import (
    JUDGED_THROUGH,
    PLATFORM_OPS,
    CheckpointSpec,
    EpochSpec,
    anchor_document,
    checkpoint_envelope,
    export_under,
    iso,
    object_key_of,
    restore_epoch_envelope,
)
from .anchor_parity_inputs import _fixed_key  # pyright: ignore[reportPrivateUsage]

LIVE = Path(__file__).parent / "fixtures" / "live-4.0.0"
CORPUS = Path(__file__).parent.parent / "testdata" / "conformance"
OUT = Path(__file__).parent / "fixtures" / "walks-4.0.0" / "inputs.json"

FIRST = "01a23f96-8044-7374-9ac5-7fa03a4ba4f1"
SPLIT = "01a23f9d-8297-73df-be36-b6fb44326d9a"
NEWEST = ["01a24216-dc97-7147-8303-787463806990", "01a24216-dd6d-7b6d-92ab-f8407afe2e86", "01a24216-ddd1-761a-91c4-af9cd2723bde"]
OTHER_ORG = "01a23f95-0000-7000-8000-000000000001"
READ_AT = iso(JUDGED_THROUGH + 1)


def live_pages(walk: str) -> list[Any]:
    """The pages of a live walk, or of a conformance vector named ``corpus:<vector>``."""
    folder = CORPUS / walk[len("corpus:") :] if walk.startswith("corpus:") else LIVE / walk
    return [
        json.loads(f.read_text()) if f.suffix == ".json" else f.read_text()
        for f in sorted(folder.iterdir())
        if f.name.startswith("page-") or not walk.startswith("corpus:")
    ]


def corpus_options(vector: str) -> dict[str, Any]:
    """The options the corpus manifest gives a vector: its pin, read from the vector, never written here."""
    kind = vector.split("/")[0]
    manifest = json.loads((CORPUS / f"manifest-{kind}.json").read_text())
    return dict(next(v for v in manifest["vectors"] if v["file"] == vector)["options"])


def _where(pages: list[Any], record_id: str, position: int) -> tuple[int, int]:
    for i, p in enumerate(pages):
        for j, row in enumerate(p["data"]):
            if row.get("recordId") == record_id and row.get("chainPosition") == position:
                return i, j
    raise LookupError(f"no row {record_id}@{position}")


def _id(n: int) -> str:
    return f"01a24000-0000-7000-8000-{n:012x}"


def _sha(b64: str) -> str:
    import base64

    return hashlib.sha256(base64.b64decode(b64)).hexdigest()


def _query_hash(limit: int) -> str:
    ordered = {"agentId": None, "cursor": None, "from": None, "limit": limit, "recordId": None, "to": None}
    return hashlib.sha256(json.dumps(ordered, separators=(",", ":")).encode()).hexdigest()


def build() -> dict[str, Any]:
    key = _fixed_key(1)
    base = export_under(key)
    record: str = base["exportMetadata"]["recordId"]

    def tip(p: int) -> str:
        return base["entries"][p - 1]["integrity"]["payloadHash"]

    def spec(**over: Any) -> CheckpointSpec:
        return CheckpointSpec(**{"chain_key": record, "position": 2, "tip": tip(2), "iat": JUDGED_THROUGH - 100, **over})

    def doc(s: CheckpointSpec, source: str | None = None) -> dict[str, Any]:
        return {"source": source or f"anchor-{s.position}.json", "document": anchor_document(key, s), "objectKey": object_key_of(s)}

    def listed_row(s: CheckpointSpec) -> dict[str, Any]:
        return {
            "id": _id(500 + s.position),
            "recordId": s.chain_key,
            "chain": "record",
            "chainPosition": s.position,
            "payloadHash": s.tip,
            "coseSign1": checkpoint_envelope(key, s),
            "signingKeyId": key.kid,
            "createdAt": iso(s.iat + 0.05),
        }

    rows = []
    for i, e in enumerate(base["entries"]):
        rest = {k: v for k, v in copy.deepcopy(e).items() if k not in ("integrity", "humanReadableLabel", "actorDisplayName", "actorOwnerType")}
        integrity = e["integrity"]
        rows.append({
            **rest,
            "id": _id(10 + i),
            "payloadHash": integrity["payloadHash"],
            "previousHash": integrity["previousHash"],
            "coseSign1": integrity["coseSign1"],
            "signingKeyId": integrity["signingKeyId"],
            "coseSign1Decoded": True,
        })

    def epoch_row(position: int, iat: int, covered: list[dict[str, Any]], previous: str | None = None) -> dict[str, Any]:
        cose, payload = restore_epoch_envelope(key, EpochSpec(position, iat, covered, previous), _id(700 + position))
        return {
            "id": _id(position),
            "recordId": PLATFORM_OPS,
            "entryType": "RESTORE_EPOCH",
            "payload": payload,
            "payloadHash": _sha(cose),
            "previousHash": previous,
            "chainPosition": position,
            "coseSign1": cose,
            "signingKeyId": key.kid,
            "coseSign1Decoded": True,
            "createdAt": iso(iat + 0.12),
        }

    def page(data: list[dict[str, Any]], logged: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "data": data,
            "exportMetadata": {
                "exportFormatVersion": "2.0",
                "canonicalization": "RFC8949-CDE",
                "signingPublicKey": key.public_key,
                "signingPublicKeys": {key.kid: key.public_key},
            },
            "chainMetadata": {"firstPosition": 1, "lastPosition": 1, "hashChainValid": True},
            "verificationGuide": {"unsignedFields": ["actorDisplayName", "actorOwnerType", "humanReadableLabel"]},
            "hasMore": False,
            "nextCursor": None,
            "heldBack": False,
            "holdbackSeconds": 0,
            "retryAfterSeconds": None,
        }
        if logged:
            out["bulkExport"] = {"exportBatchId": _id(900), "manifestId": _id(901), "recordCount": 1, "queryHash": _query_hash(100)}
        return out

    above = spec(position=5, tip="ab" * 32)
    cut = [{"recordId": record, "lo": 3, "hi": 5, "finding": "rewound"}]
    built = {
        "record": [page(rows)],
        "record-unlogged": [page(rows, logged=False)],
        "with-epoch": [page([epoch_row(1, JUDGED_THROUGH - 10, cut), *rows])],
        "with-partial-epoch": [page([epoch_row(2, JUDGED_THROUGH - 10, cut, "cd" * 32), *rows])],
    }
    pin = f"sha256:{hashlib.sha256(__import__('base64').b64decode(key.public_key)).hexdigest()}"

    live_key = json.loads((LIVE / "verification-keys.json").read_text())["data"][0]
    live_pin = f"sha256:{hashlib.sha256(__import__('base64').b64decode(live_key['publicKey'])).hexdigest()}"
    pinned = {"trustAnchors": [live_pin]}
    bulk = live_pages("bulk-json")
    kid = next(iter(bulk[0]["exportMetadata"]["signingPublicKeys"]))
    first_statements = next(iter(bulk[0]["exportMetadata"]["signingKeyStatements"].items()))
    with_heads = [i for i, p in enumerate(bulk) if p["exportMetadata"].get("batchHeads")]

    def at(record_id: str, position: int, *rest: Any, walk: list[Any] = bulk) -> list[Any]:
        i, j = _where(walk, record_id, position)
        return [i, "data", j, *rest]

    from_pages = live_pages("bulk-from")
    cases: dict[str, Any] = {}

    def case(name: str, walk: str, options: dict[str, Any] | None = None, edits: list[Any] | None = None, *,
             kind: str = "bulk", form: str = "pages") -> None:
        cases[name] = {"kind": kind, "walk": walk, "form": form, "edits": edits or [], "options": options or {}}

    # Live walks as served.
    case("bulk whole, pinned", "bulk-json", pinned)
    case("bulk whole, no pin", "bulk-json")
    case("bulk whole, supplied keys", "bulk-json", {**pinned, "publicKeys": "@keys", "requireSuppliedKeys": True})
    case("bulk ndjson pages", "bulk-ndjson", pinned, form="texts")
    case("bulk ndjson one text", "bulk-ndjson", pinned, form="joined")
    case("bulk one page", "bulk-json", pinned, [{"op": "slice", "start": 7, "end": 8}])
    case("bulk from filter", "bulk-from", pinned)
    case("bulk to filter", "bulk-to", pinned)
    case("bulk to filter, last page alone", "bulk-to", pinned, [{"op": "slice", "start": 1, "end": 2}])
    case("bulk begun past its first page", "bulk-json", pinned, [{"op": "slice", "start": 1, "end": 8}])
    # Incomplete walks.
    case("bulk stops early", "bulk-json", pinned, [{"op": "slice", "start": 0, "end": 1}])
    last_id = bulk[-1]["data"][-1]["id"]
    import base64

    cursor = base64.urlsafe_b64encode(json.dumps({"after_id": last_id, "_org": "01a23f95-ffb9-7fd5-99db-01662f3642a7", "agentId": "01a23f96-542a-7f2e-b7cc-dbb31732ca15"}, separators=(",", ":")).encode()).decode().rstrip("=")
    case("bulk held back", "bulk-json", pinned, [
        {"op": "set", "path": [7, "hasMore"], "value": True},
        {"op": "set", "path": [7, "heldBack"], "value": True},
        {"op": "set", "path": [7, "retryAfterSeconds"], "value": 2},
        {"op": "set", "path": [7, "nextCursor"], "value": cursor},
    ])
    case("bulk hasMore without cursor", "bulk-json", pinned, [{"op": "set", "path": [7, "hasMore"], "value": True}])
    case("bulk pages out of order", "bulk-json", pinned, [{"op": "swap", "a": 2, "b": 3}])
    case("bulk page given twice", "bulk-json", pinned, [{"op": "insert", "path": [0], "from": [0]}])
    case("bulk pages of two queries", "bulk-json", pinned, [
        {"op": "slice", "start": 0, "end": 1},
        {"op": "insert", "path": [1], "from": ["walk:bulk-to", 0]},
    ])
    case("bulk no logged read", "bulk-json", pinned, [{"op": "slice", "start": 7, "end": 8}, {"op": "delete", "path": [0, "bulkExport"]}])
    # Tampering.
    case("bulk payloadHash edited", "bulk-json", pinned, [{"op": "set", "path": at(FIRST, 3, "payloadHash"), "value": "00" * 32}])
    case("bulk payload edited", "bulk-json", pinned, [{"op": "set", "path": at(FIRST, 1, "payload", "category"), "value": "edited"}])
    case("bulk row filed under another record", "bulk-json", pinned, [{"op": "set", "path": at(FIRST, 7, "recordId"), "value": SPLIT}])
    case("bulk position gap", "bulk-json", pinned, [{"op": "delete", "path": at(FIRST, 4)}])
    case("bulk from slice, first entry edited", "bulk-from", pinned, [
        {"op": "set", "path": at(SPLIT, 2, "payloadHash", walk=from_pages), "value": "ab" * 32}
    ])
    case("bulk from slice, first link null", "bulk-from", pinned, [
        {"op": "set", "path": at(SPLIT, 2, "previousHash", walk=from_pages), "value": None}
    ])
    case("bulk key differs between pages", "bulk-json", pinned, [
        {"op": "set", "path": [3, "exportMetadata", "signingPublicKeys", kid], "value": _fixed_key(3).public_key}
    ])
    case("bulk key statement differs between pages", "bulk-json", pinned, [
        {"op": "set", "path": [5, "exportMetadata", "signingKeyStatements", first_statements[0]],
         "value": [{**s, "createdAt": "2026-12-04T00:00:00.000Z"} for s in first_statements[1]]}
    ])
    case("bulk batch head differs between pages", "bulk-json", pinned, [
        {"op": "insert", "path": [with_heads[1], "exportMetadata", "batchHeads", 0],
         "value": {**bulk[with_heads[0]]["exportMetadata"]["batchHeads"][0], "createdAt": "2026-12-04T00:00:00.000Z"}}
    ])
    twin = {**copy.deepcopy(bulk[0]["data"][0]), "actorId": "00000000-0000-4000-8000-000000000000"}
    case("bulk one id, two rows", "bulk-json", pinned, [{"op": "insert", "path": [1, "data", 0], "value": twin}])
    # Batched entries and the read time.
    pending = [{"op": "delete", "path": at(r, 1, "batch")} for r in NEWEST]
    case("bulk pending, no read time", "bulk-json", pinned, pending)
    case("bulk pending, read inside the grace", "bulk-json", {**pinned, "exportDate": "2026-12-04T17:26:00Z"}, pending)
    case("bulk pending, read past the grace", "bulk-json", {**pinned, "exportDate": "2026-12-04T18:00:00Z"}, pending)
    def dated(at: str, pages: range = range(8)) -> list[dict[str, Any]]:
        return [{"op": "set", "path": [i, "exportMetadata", "exportDate"], "value": at} for i in pages]

    case("bulk pending, pages read inside the grace", "bulk-json", pinned, [*pending, *dated("2026-12-04T17:26:00Z")])
    case("bulk pending, pages read past the grace", "bulk-json", pinned, [*pending, *dated("2026-12-04T18:00:00Z")])
    case("bulk pending, pages and the option", "bulk-json", {**pinned, "exportDate": "2026-12-04T18:00:00Z"},
         [*pending, *dated("2026-12-04T17:26:00Z")])
    case("bulk pending, some pages dated", "bulk-json", {**pinned, "exportDate": "2026-12-04T17:26:00Z"},
         [*pending, *dated("2026-12-04T17:00:00Z", range(2))])
    case("bulk pending, a page read time unreadable", "bulk-json", pinned,
         [*pending, *dated("2026-12-04T17:26:00Z", range(7)), *dated("yesterday", range(7, 8))])
    case("bulk empty", "bulk-json", pinned, [
        {"op": "slice", "start": 7, "end": 8},
        {"op": "set", "path": [0, "data"], "value": []},
        {"op": "set", "path": [0, "chainMetadata"], "value": {"firstPosition": None, "lastPosition": None, "hashChainValid": True}},
    ])
    # Listed checkpoints the Server served, agreeing and disagreeing.
    case("bulk checkpoints agree", "bulk-ndjson", {**pinned, "checkpoints": "@checkpoints"}, form="texts")
    listed = json.loads((LIVE / "checkpoints.json").read_text())
    j = next(i for i, r in enumerate(listed["data"]) if r["chain"] == "record")
    edited = copy.deepcopy(listed)
    edited["data"][j]["payloadHash"] = "ab" * 32
    case("bulk checkpoint disagrees", "bulk-ndjson", {**pinned, "checkpoints": [edited]}, form="texts")
    case("bulk checkpoints, no pin, read time", "bulk-json", {"checkpoints": "@checkpoints", "exportDate": "2026-12-04T18:00:00Z"})
    # Anchors and listed checkpoints on a small walk signed under a test key.
    anchors = {"anchorDocuments": [doc(spec())], "exportDate": READ_AT}
    case("anchor agrees", "record", anchors)
    case("anchor cut", "record", {"anchorDocuments": [doc(above)], "exportDate": READ_AT})
    case("anchor cut accounted by the platform-ops chain", "with-epoch", {"anchorDocuments": [doc(above)], "exportDate": READ_AT})
    case("anchor cut, platform-ops held in part", "with-partial-epoch", {"anchorDocuments": [doc(above)], "exportDate": READ_AT})
    case("anchors without a read time", "record", {"anchorDocuments": [doc(spec()), doc(above)]})
    case("anchor signed after the read", "record", {"anchorDocuments": [doc(spec(position=5, tip="ab" * 32, iat=JUDGED_THROUGH + 30))], "exportDate": READ_AT})
    case("anchors on a chain held in part", "record-unlogged", {"anchorDocuments": [doc(spec()), doc(above)], "exportDate": READ_AT})
    case("anchor fork outside the run", "record-unlogged", {
        "anchorDocuments": [doc(above, "a.json"), doc(spec(position=5, tip="cd" * 32), "b.json")], "exportDate": READ_AT})
    case("anchors of no held chain", "record", {"anchorDocuments": [doc(spec(chain_key="7b0c1d9e-1111-4222-8333-944455556666")), {"source": "junk.json", "document": {"hello": 1}}]})
    case("listed checkpoint at the tip", "record", {"checkpoints": [{"data": [listed_row(spec(position=3, tip=tip(3)))]}], "trustAnchors": [pin]})
    case("listed checkpoint below the tip", "record", {"checkpoints": [{"data": [listed_row(spec())]}], "trustAnchors": [pin]})
    case("listed checkpoint makes a slice whole", "record-unlogged", {"checkpoints": [{"data": [listed_row(spec(position=3, tip=tip(3)))]}], "trustAnchors": [pin]})
    case("listed checkpoint disagrees", "record", {"checkpoints": [{"data": [listed_row(spec(tip="ab" * 32))]}]})
    case("listed checkpoint above the tip, read", "record", {"checkpoints": [{"data": [listed_row(above)]}], "exportDate": READ_AT})
    case("listed checkpoint above the tip, unread", "record", {"checkpoints": [{"data": [listed_row(above)]}]})
    case("listed checkpoint above a slice", "record-unlogged", {"checkpoints": [{"data": [listed_row(above)]}], "exportDate": READ_AT})
    bad = listed_row(spec(position=3, tip=tip(3)))
    sig = bytearray(base64.b64decode(bad["coseSign1"]))
    sig[-1] ^= 1
    bad["coseSign1"] = base64.b64encode(bytes(sig)).decode()
    case("listed checkpoint signature fails", "record", {"checkpoints": [{"data": [bad]}]})
    case("listed checkpoint of another chain", "record", {"checkpoints": [{"data": [listed_row(spec(chain_key="7b0c1d9e-1111-4222-8333-944455556666"))]}]})

    # Schema chain.
    def s(name: str, options: dict[str, Any] | None = None, edits: list[Any] | None = None, walk: str = "schema-json", form: str = "pages") -> None:
        case(name, walk, options, edits, kind="schema-chain", form=form)

    s("schema whole, pinned", pinned)
    s("schema whole, no pin")
    s("schema ndjson", pinned, walk="schema-ndjson", form="texts")
    s("schema read time given", {**pinned, "exportDate": "2026-12-04T17:30:00Z"})
    schema_dated = [{"op": "set", "path": [i, "exportMetadata", "exportDate"], "value": "2026-12-04T17:31:00Z"} for i in range(3)]
    s("schema pages dated", pinned, schema_dated)
    s("schema pages dated and the option", {**pinned, "exportDate": "2026-12-04T17:30:00Z"}, schema_dated)
    s("schema one page dated", pinned, schema_dated[:1])
    s("schema pages dated, anchors", {"anchorDocuments": [doc(spec())]}, schema_dated)
    s("schema count held", {**pinned, "expectedEntryCount": 8})
    s("schema count short", {**pinned, "expectedEntryCount": 9})
    s("schema starts late", {**pinned, "expectedEntryCount": 8}, [{"op": "slice", "start": 1, "end": 3}])
    s("schema stops early", pinned, [{"op": "slice", "start": 0, "end": 2}])
    ended = [{"op": "slice", "start": 0, "end": 2}, {"op": "set", "path": [1, "hasMore"], "value": False}, {"op": "set", "path": [1, "nextCursor"], "value": None}]
    s("schema ends short of its count", pinned, ended)
    s("schema cut below its checkpoint", pinned, [*ended, {"op": "delete", "path": [1, "data", -1]}, {"op": "set", "path": [0, "total"], "value": 5}, {"op": "set", "path": [1, "total"], "value": 5}])
    s("schema totals disagree", pinned, [{"op": "set", "path": [2, "total"], "value": 9}])
    s("schema page given twice", pinned, [{"op": "insert", "path": [1], "from": [0]}])
    from agledger.verify import schema_checkpoint_key

    other_meta = []
    for i in range(3):
        other_meta += [{"op": "set", "path": [i, "chainMetadata", "orgId"], "value": OTHER_ORG},
                       {"op": "set", "path": [i, "chainMetadata", "checkpointKey"], "value": schema_checkpoint_key(OTHER_ORG)}]
    s("schema stated org differs", pinned, other_meta)
    s("schema checkpointKey edited", pinned, [{"op": "set", "path": [1, "chainMetadata", "checkpointKey"], "value": schema_checkpoint_key(OTHER_ORG)}])
    s("schema entry filed under a record", pinned, [{"op": "set", "path": [0, "data", 1, "recordId"], "value": FIRST}])
    s("schema entry type relabelled", pinned, [{"op": "set", "path": [0, "data", 0, "entryType"], "value": "SCHEMA_IMPORTED"}])
    s("schema payload edited", pinned, [{"op": "set", "path": [1, "data", 0, "payload", "version"], "value": "99"}])
    s("schema link edited", pinned, [{"op": "set", "path": [2, "data", 0, "previousHash"], "value": "00" * 32}])
    s("schema server-wide, empty", pinned, walk="schema-serverwide")
    s("schema checkpoints listed", {**pinned, "checkpoints": "@checkpoints"})
    s("schema anchor of another chain", {"anchorDocuments": [doc(spec())], "exportDate": "2026-12-04T18:00:00Z"})
    s("schema slice anchors", {"anchorDocuments": [doc(spec())], "exportDate": "2026-12-04T18:00:00Z"}, [{"op": "slice", "start": 0, "end": 1}])

    # Pages that state the cursor each was requested with (Server 4.0.0 conformance vectors).
    for vector in ("bulk/valid", "bulk/held-back", "bulk/held-back-unfinished", "bulk/platform-key-valid", "bulk/window-from"):
        case(f"corpus {vector}", f"corpus:{vector}", corpus_options(vector))
    cv = corpus_options("bulk/valid")
    case("cursor walk given in reverse", "corpus:bulk/valid", cv, [{"op": "swap", "a": 0, "b": 4}, {"op": "swap", "a": 1, "b": 3}])
    case("cursor walk, a page missing", "corpus:bulk/valid", cv, [{"op": "delete", "path": [2]}])
    case("cursor walk, first page cursor set", "corpus:bulk/valid", cv, [{"op": "set", "path": [0, "exportMetadata", "cursor"], "value": "eyJ4IjoxfQ"}])
    case("cursor walk, a cursor rewritten", "corpus:bulk/valid", cv, [{"op": "set", "path": [3, "exportMetadata", "cursor"], "value": "eyJ4IjoxfQ"}])
    case("cursor walk, a later page with a null cursor", "corpus:bulk/valid", cv, [{"op": "set", "path": [2, "exportMetadata", "cursor"], "value": None}])
    case("cursor walk, one page states none", "corpus:bulk/valid", cv, [{"op": "delete", "path": [1, "exportMetadata", "cursor"]}])
    case("cursor walk, read before an entry was signed", "corpus:bulk/valid", {**cv, "exportDate": "2026-01-01T00:00:00Z"})
    case("cursor walk, a page dated before its entries", "corpus:bulk/valid", cv,
         [{"op": "set", "path": [1, "exportMetadata", "exportDate"], "value": "2026-01-01T00:00:00Z"}])
    case("cursor walk, read time given", "corpus:bulk/valid", {**cv, "exportDate": "2030-01-01T00:00:00Z"})
    case("corpus ndjson pages", "corpus:bulk/valid-ndjson", corpus_options("bulk/valid-ndjson"), form="texts")
    sv = corpus_options("schema-chain/valid-org")
    s("corpus schema-chain/valid-org", sv, walk="corpus:schema-chain/valid-org")
    s("corpus schema-chain/valid-server-wide", corpus_options("schema-chain/valid-server-wide"), walk="corpus:schema-chain/valid-server-wide")
    s("schema payload key nothing signs", sv, [{"op": "set", "path": [0, "data", 0, "payload", "injected"], "value": "x"}],
      walk="corpus:schema-chain/valid-org")
    s("schema cursor walk, a page missing", sv, [{"op": "delete", "path": [1]}], walk="corpus:schema-chain/valid-org")
    s("schema read before an entry was signed", {**sv, "exportDate": "2026-01-01T00:00:00Z"}, walk="corpus:schema-chain/valid-org")

    # Acknowledgements given beside the walk, and carried on its pages.
    epoch_page = built["with-epoch"][0]
    epoch = epoch_page["data"][0]
    item = {k: epoch[k] for k in ("chainPosition", "createdAt", "signingKeyId", "coseSign1")} | {"entryId": epoch["id"]}
    cut_read = {"anchorDocuments": [doc(above)], "exportDate": READ_AT}
    case("anchor cut, acknowledgement given as a page", "record", {**cut_read, "acknowledgements": [epoch_page]})
    case("anchor cut, acknowledgement given as items", "record", {**cut_read, "acknowledgements": [[item]]})
    case("anchor cut, acknowledgement given twice", "record", {**cut_read, "acknowledgements": [[item], {"acknowledgedRewinds": [item]}]})
    case("anchor cut, acknowledgement on the page", "record", cut_read,
         [{"op": "set", "path": [0, "exportMetadata", "acknowledgedRewinds"], "value": [item]}])
    case("anchor cut, acknowledgement on the page and given", "record", {**cut_read, "acknowledgements": [[item]]},
         [{"op": "set", "path": [0, "exportMetadata", "acknowledgedRewinds"], "value": [item]}])
    forged = {**item, "coseSign1": base["entries"][0]["integrity"]["coseSign1"]}
    case("anchor cut, given acknowledgement is no restore epoch", "record", {**cut_read, "acknowledgements": [[forged]]})
    case("acknowledgements given a rewind status", "record", {**cut_read, "acknowledgements": [{"blocked": False, "openFindings": []}]})
    case("acknowledgements given a non-item", "record", {**cut_read, "acknowledgements": [[{"hello": 1}]]})
    # The chain set: checkpoints of chains the walk holds no entry of, held to its query.
    other = "7b0c1d9e-1111-4222-8333-944455556666"
    case("listed checkpoint of another chain, read", "record",
         {"checkpoints": [{"data": [listed_row(spec(chain_key=other))]}], "exportDate": READ_AT})
    case("listed checkpoint of another chain, signed after the read", "record",
         {"checkpoints": [{"data": [listed_row(spec(chain_key=other, iat=JUDGED_THROUGH + 30))]}], "exportDate": READ_AT})
    case("anchor of another chain, read", "record", {"anchorDocuments": [doc(spec(chain_key=other))], "exportDate": READ_AT})
    case("anchor of another chain, record-filtered walk", "record",
         {"anchorDocuments": [doc(spec(chain_key=other))], "exportDate": READ_AT},
         [{"op": "set", "path": [0, "bulkExport", "queryHash"], "value": "00" * 32}])
    case("listed checkpoint of the schema chain on a bulk walk", "record", {
        "checkpoints": [{"data": [{**listed_row(spec(chain_key=schema_checkpoint_key(OTHER_ORG))), "chain": "schema"}]}],
        "exportDate": READ_AT})
    return {"built": built, "cases": cases}


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), indent=1) + "\n")


if __name__ == "__main__":
    main()


def _parent(root: Any, path: list[Any]) -> tuple[Any, Any]:
    node = root
    for step in path[:-1]:
        node = node[step]
    return node, path[-1]


def _resolve(pages: list[Any], path: list[Any]) -> Any:
    node: Any = live_pages(path[0][len("walk:") :]) if isinstance(path[0], str) else pages
    for step in path[1:] if isinstance(path[0], str) else path:
        node = node[step]
    return copy.deepcopy(node)


def apply_edits(pages: list[Any], edits: list[dict[str, Any]]) -> list[Any]:
    """The pages with ``edits`` applied in order (see the module docstring)."""
    out = copy.deepcopy(pages)
    for e in edits:
        op = e["op"]
        if op == "slice":
            out = out[e["start"] : e["end"]]
        elif op == "swap":
            out[e["a"]], out[e["b"]] = out[e["b"]], out[e["a"]]
        elif op == "set":
            parent, last = _parent(out, e["path"])
            parent[last] = copy.deepcopy(e["value"])
        elif op == "delete":
            parent, last = _parent(out, e["path"])
            del parent[last]
        elif op == "insert":
            parent, last = _parent(out, e["path"])
            parent.insert(last, _resolve(out, e["from"]) if "from" in e else copy.deepcopy(e["value"]))
        else:
            raise ValueError(f"unknown edit {op}")
    return out
