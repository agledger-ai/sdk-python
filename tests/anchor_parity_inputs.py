"""Writes ``fixtures/anchors-4.0.0/inputs.json``: exports with anchor
documents, acknowledgements of lost history, coverage edits and compliance
records, one case per check, for ``scripts/record-verify-core-exports.mjs``
to run through verify-core and ``test_verify_export_parity.py`` to hold
verify_export to. Signed under a fixed Ed25519 key. Regenerate with
``uv run --extra verify python -m tests.anchor_parity_inputs``, then re-record."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .anchor_fixtures import (
    JUDGED_THROUGH,
    CheckpointSpec,
    EpochSpec,
    acknowledged_rewind,
    anchor_document,
    checkpoint_envelope,
    epoch,
    export_under,
    flip_last_byte,
    iso,
    object_key_of,
)
from .key_statement_helpers import TestKey
from .test_verify_attestation import ATTESTATION, export_with_attestation

OUT = Path(__file__).parent / "fixtures" / "anchors-4.0.0" / "inputs.json"


def _fixed_key(seed: int) -> TestKey:
    private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"anchor-parity-{seed}".encode()).digest())
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(der).hexdigest()
    return TestKey(private, base64.b64encode(der).decode(), digest, digest[:16], "Ed25519")


def _hex(c: str) -> str:
    return c * 64


def build() -> dict[str, Any]:
    key = _fixed_key(1)
    stranger = _fixed_key(2)
    base = export_under(key)
    record: str = base["exportMetadata"]["recordId"]

    def tip(p: int) -> str:
        return base["entries"][p - 1]["integrity"]["payloadHash"]

    def spec(**over: Any) -> CheckpointSpec:
        return CheckpointSpec(**{"chain_key": record, "position": 2, "tip": tip(2), "iat": JUDGED_THROUGH - 100, **over})

    def doc(s: CheckpointSpec, signer: TestKey = key, source: str | None = None) -> dict[str, Any]:
        return {"source": source or f"anchor-{s.position}.json", "document": anchor_document(signer, s), "objectKey": object_key_of(s)}

    exports: dict[str, Any] = {"base": base}
    cases: dict[str, Any] = {}

    def case(name: str, export: str, docs: list[dict[str, Any]] | None = None, records: Any = None, **options: Any) -> None:
        cases[name] = {"export": export, "anchorDocuments": docs, "complianceRecords": records, "options": options}

    # Anchors compared with the chain.
    case("no documents", "base")
    case("agree same_tip", "base", [doc(spec())])
    case("cut", "base", [doc(spec(position=5, tip=_hex("a")))])
    case("rewritten", "base", [doc(spec(tip=_hex("b")))])
    case("fork", "base", [doc(spec(), key, "a.json"), doc(spec(tip=_hex("c"), iat=JUDGED_THROUGH - 50), key, "b.json")])
    case("fork past the read time", "base", [doc(spec(), key, "a.json"), doc(spec(tip=_hex("c"), iat=JUDGED_THROUGH + 500), key, "b.json")])
    good = anchor_document(key, spec())
    case("unsigned fields differ", "base", [{"source": "x", "document": {**good, "payloadHash": _hex("d"), "signingKeyId": "ffffffffffffffff", "recordId": "6c7b0bd4-4f7b-4b7e-9b8a-0b6b1f4f9a10", "chainPosition": 3}}])
    lie = anchor_document(key, spec(tip=_hex("e")))
    case("stored rewrite hidden in the unsigned copy", "base", [{"source": "x", "document": {**lie, "payloadHash": tip(2)}}])

    # Documents that are not compared.
    case("not an anchor document", "base", [{"source": "x", "document": {"hello": "world"}}, {"source": "y", "document": [1, 2]}])
    case("unsupported document version", "base", [{"source": "x", "document": {"version": 1, "instanceId": "default", "recordId": record, "chainPosition": 2, "payloadHash": tip(2), "signature": "AA==", "signatureAlg": "Ed25519", "signingKeyId": key.kid, "anchoredAt": "2026-12-03T08:00:00.000Z"}}])
    case("scitt head document", "base", [{"source": "x", "document": {"kind": "scitt-tree-head", "version": 1, "orgId": "0b6b1f4f-9a10-4b7e-9b8a-6c7b0bd44f7b", "treeSize": 4}}])
    case("key mismatch", "base", [{"source": "x", "document": good, "objectKey": object_key_of(spec(position=3))}, {"source": "y", "document": good, "objectKey": object_key_of(spec(), "other-instance")}])
    case("not a checkpoint", "base", [doc(spec(count=7)), {"source": "x", "document": {**good, "coseSign1": base["entries"][1]["integrity"]["coseSign1"]}}])
    case("other chain", "base", [doc(spec(chain_key="9a10f4f9-0b6b-4b7e-9b8a-6c7b0bd44f7b"))])
    case("unsigned checkpoint", "base", [doc(spec(kid="0000000000000000"))])
    case("key unknown", "base", [doc(spec(), stranger)])
    case("signature invalid", "base", [{"source": "x", "document": {**good, "coseSign1": flip_last_byte(good["coseSign1"])}}])
    case("signed after read", "base", [doc(spec(position=5, tip=_hex("a"), iat=JUDGED_THROUGH + 1))])
    windowed = copy.deepcopy(base)
    activated = "2026-12-03T08:00:00.000Z"
    windowed["exportMetadata"]["signingKeyWindows"] = {key.kid: {"activatedAt": activated, "retiredAt": None}}
    exports["windowed"] = windowed
    case("outside key window", "windowed", [doc(spec(iat=epoch(activated) - 301)), doc(spec(iat=epoch(activated) - 300), key, "edge.json")])

    # Acknowledgements of lost history.
    cut = spec(position=5, tip=_hex("a"))

    def acked(name: str, lo: int, hi: int, iat: int, chain_key: str = record, edit: Any = None, signer: TestKey = key) -> str:
        exp = copy.deepcopy(base)
        item = acknowledged_rewind(signer, EpochSpec(7, iat, [{"recordId": chain_key, "lo": lo, "hi": hi, "finding": "rewound"}]), record)
        item["entryId"] = str(uuid.uuid5(uuid.NAMESPACE_URL, name))
        if edit is not None:
            edit(item)
        exp["exportMetadata"]["checkpointEvidence"]["acknowledgedRewinds"] = [item]
        exports[name] = exp
        return name

    case("ack accounts for a cut", acked("ack 3-5", 3, 5, cut.iat + 1), [doc(cut)])
    case("ack in the anchor's second", acked("ack same second", 3, 5, cut.iat), [doc(cut)])
    case("ack outside the range", acked("ack 4-9", 4, 9, cut.iat + 1), [doc(cut)])
    case("ack for another chain", acked("ack other chain", 3, 5, cut.iat + 1, "9a10f4f9-0b6b-4b7e-9b8a-6c7b0bd44f7b"), [doc(cut)])
    case("ack accounts for a rewrite", acked("ack 1-2", 1, 2, cut.iat + 1), [doc(spec(tip=_hex("b")))])
    case("ack accounts for a fork", acked("ack 1-2 late", 1, 2, JUDGED_THROUGH - 10), [doc(spec(), key, "a.json"), doc(spec(tip=_hex("c"), iat=JUDGED_THROUGH - 20), key, "b.json")])

    # The caller's read time and acknowledgements given beside the export.
    given = acknowledged_rewind(key, EpochSpec(7, cut.iat + 1, [{"recordId": record, "lo": 3, "hi": 5, "finding": "rewound"}]), record)
    given["entryId"] = str(uuid.uuid5(uuid.NAMESPACE_URL, "ack given"))
    later = iso(JUDGED_THROUGH + 600)
    case("cut, read time given", "base", [doc(cut)], exportDate=later)
    case("cut signed after the given read time", "base", [doc(spec(position=5, tip=_hex("a"), iat=JUDGED_THROUGH + 300))], exportDate=iso(JUDGED_THROUGH + 1))
    case("cut, acknowledgement given as items", "base", [doc(cut)], acknowledgements=[[given]])
    case("cut, acknowledgement given as an export", "base", [doc(cut)], acknowledgements=[{"exportMetadata": {"checkpointEvidence": {"acknowledgedRewinds": [given]}}, "entries": []}])
    case("cut, acknowledgement given and carried", acked("ack carried", 3, 5, cut.iat + 1), [doc(cut)], acknowledgements=[[given]])
    case("cut, given acknowledgement for another chain", "base", [doc(cut)], acknowledgements=[[acknowledged_rewind(key, EpochSpec(8, cut.iat + 1, [{"recordId": "9a10f4f9-0b6b-4b7e-9b8a-6c7b0bd44f7b", "lo": 3, "hi": 5, "finding": "rewound"}]), "9a10f4f9-0b6b-4b7e-9b8a-6c7b0bd44f7b") | {"entryId": str(uuid.uuid5(uuid.NAMESPACE_URL, "ack given other"))}]])
    case("read time given before an entry", "base", exportDate="2020-01-01T00:00:00Z")
    case("read time given, not RFC 3339", "base", exportDate="yesterday")
    case("acknowledgements given a rewind status", "base", acknowledgements=[{"blocked": True, "openFindings": []}])
    stated_early = copy.deepcopy(base)
    stated_early["exportMetadata"]["checkpointEvidence"]["anchorsJudgedThroughIat"] = 1000
    stated_early["exportMetadata"]["exportDate"] = "2020-01-01T00:00:00.000Z"
    exports["stated read time early"] = stated_early
    case("stated read time before an entry", "stated read time early")

    def widen(i: dict[str, Any]) -> None:
        i["coveredRanges"][0]["hi"] = 9

    case("ack unsigned copy differs", acked("ack widened", 3, 5, cut.iat + 1, edit=widen), [doc(cut)])
    case("ack unsigned copy differs, no documents", "ack widened")
    case("ack names another position", acked("ack moved", 3, 5, cut.iat + 1, edit=lambda i: i.update(chainPosition=8)), [doc(cut)])
    case("ack signature forged", acked("ack flipped", 3, 5, cut.iat + 1, edit=lambda i: i.update(coseSign1=flip_last_byte(i["coseSign1"]))), [doc(cut)])
    case("ack by a foreign key", acked("ack stranger", 3, 5, cut.iat + 1, signer=stranger), [doc(cut)])
    case("ack is no restore epoch", acked("ack entry", 3, 5, cut.iat + 1, edit=lambda i: i.update(coseSign1=base["entries"][0]["integrity"]["coseSign1"])), [doc(cut)])
    case("ack without coveredRanges", acked("ack bare", 3, 5, cut.iat + 1, edit=lambda i: i.pop("coveredRanges")), [doc(cut)])

    # The embedded checkpoint, placed by its signed iat, and the coverage fields.
    def embedded(name: str, s: CheckpointSpec, coverage: str = "tip_covered", activated_at: str | None = None, created_at: str = "2026-12-03T08:12:00.000Z") -> str:
        exp = copy.deepcopy(base)
        cose = checkpoint_envelope(key, s)
        exp["exportMetadata"]["checkpointEvidence"] = {
            **exp["exportMetadata"]["checkpointEvidence"],
            "coverage": coverage,
            "coveredThroughPosition": 3,
            "uncoveredFromPosition": None,
            "uncoveredEntries": 0,
            "checkpoint": {
                "id": str(uuid.uuid5(uuid.NAMESPACE_URL, name)),
                "chainPosition": 3,
                "chainTipHash": f"sha256:{s.tip}",
                "signingKeyId": key.kid,
                "createdAt": created_at,
                "coseSign1": cose,
                "coseSign1Sha256": hashlib.sha256(base64.b64decode(cose)).hexdigest(),
            },
            "anchor": {
                "instanceId": "default",
                "chainPrefix": f"vault-anchors/default/{record}/",
                "objectKey": object_key_of(s),
                "documentVersion": 2,
                "pending": False,
                "pendingSince": None,
                "pendingAttempts": 0,
            },
        }
        if activated_at is not None:
            exp["exportMetadata"]["signingKeyWindows"] = {key.kid: {"activatedAt": activated_at, "retiredAt": None}}
        exports[name] = exp
        return name

    s3 = spec(position=3, tip=tip(3))
    case("embedded checkpoint held same_bytes", embedded("embedded", s3), [{"source": "same.json", "document": anchor_document(key, s3), "objectKey": object_key_of(s3)}])
    case("embedded checkpoint held same_tip", "embedded", [doc(spec(position=3, tip=tip(3), iat=s3.iat - 5))])
    case("embedded checkpoint absent", "embedded", [doc(spec())])
    case("embedded checkpoint, edited createdAt", embedded("embedded old createdAt", s3, created_at="2020-01-01T00:00:00.000Z"))
    case("embedded checkpoint inside the skew", embedded("embedded skew edge", spec(position=3, tip=tip(3), iat=epoch(activated) - 300), activated_at=activated))
    case("embedded checkpoint before activation", embedded("embedded too early", spec(position=3, tip=tip(3), iat=epoch(activated) - 301), activated_at=activated))
    case("embedded checkpoint count mismatch", embedded("embedded count", spec(position=3, tip=tip(3), count=2)))
    case("coverage stated wrong", embedded("embedded uncovered", s3, coverage="tip_uncovered"))
    for field, value in [("uncoveredEntries", 2), ("uncoveredFromPosition", 2), ("coveredThroughPosition", 3), ("lastEntryPosition", 2)]:
        exp = copy.deepcopy(base)
        exp["exportMetadata"]["checkpointEvidence"][field] = value
        exports[f"coverage {field}"] = exp
        case(f"coverage {field} edited", f"coverage {field}")
    tail = copy.deepcopy(base)
    del tail["entries"][2:]
    tail["exportMetadata"]["totalEntries"] = 2
    exports["tail cut"] = tail
    case("tail cut", "tail cut")
    none_stated = copy.deepcopy(base)
    none_stated["exportMetadata"]["checkpointEvidence"] = {"version": 1, "checkpoint": None}
    exports["coverage none stated"] = none_stated
    case("coverage none stated", "coverage none stated")

    # COMPLIANCE_ATTESTATION entries and the bodies they bind.
    cr_id = "3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
    att, rec = export_with_attestation(signer=key, cr_id=cr_id)
    exports["attestation"] = att
    case("attestation, no body", "attestation")
    case("attestation matched", "attestation", None, rec)
    case("attestation matched, list body", "attestation", None, {"data": [rec]})
    case("attestation matched, keys reordered", "attestation", None, {**rec, "attestation": dict(reversed(list(ATTESTATION.items())))})
    case("attestation body edited", "attestation", None, {**rec, "attestation": {**ATTESTATION, "score": 0.9}})
    for name, value in [("recordType", "impact_assessment"), ("attestedBy", "someone-else@example.com"), ("attestedAt", "2026-12-03T08:11:45.300Z"), ("recordId", "6c7b0bd4-4f7b-4b7e-9b8a-0b6b1f4f9a10")]:
        case(f"attestation {name} drift", "attestation", None, {**rec, name: value})
    case("attestation attestedAt same instant", "attestation", None, {**rec, "attestedAt": "2026-12-03T08:11:44.300+00:00"})
    case("attestation row unsigned", "attestation", None, [rec, {**rec, "id": "4a5b6c7d-8e9f-4a0b-8c1d-2e3f4a5b6c7d"}])
    case("attestation other record", "attestation", None, [{**rec, "id": "5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e", "recordId": "6c7b0bd4-4f7b-4b7e-9b8a-0b6b1f4f9a10"}])
    for name, edit in [
        ("contentHash uppercase", {"contentHash": "sha256:ABC"}),
        ("contentHash sha512", {"contentHash": f"sha512:{'a' * 64}"}),
        ("attestedAt not an instant", {"attestedAt": "yesterday"}),
        ("attestedAt a number", {"attestedAt": 1796285504}),
    ]:
        malformed, _ = export_with_attestation(lambda p, e=edit: p.update(e), signer=key, cr_id=cr_id)
        exports[f"attestation {name}"] = malformed
        case(f"attestation malformed, {name}", f"attestation {name}")

    def unbind(p: dict[str, Any]) -> None:
        del p["contentHash"]
        del p["attestedAt"]

    exports["attestation unbound"], _ = export_with_attestation(unbind, signer=key, cr_id=cr_id)
    case("attestation unbound", "attestation unbound")
    return {"exports": _as_overrides(exports), "cases": cases}


def _as_overrides(exports: dict[str, Any]) -> dict[str, Any]:
    """Every export but ``base`` and ``attestation`` as the top-level fields
    it changes on the nearer of the two (``{"from": ..., <field>: ...}``),
    which keeps the file to a fraction of its size. The recorder and the
    parity test rebuild each one with :func:`rebuild`."""
    roots = ("base", "attestation")
    out: dict[str, Any] = {r: exports[r] for r in roots}
    for name, exp in exports.items():
        if name in roots:
            continue
        best: dict[str, Any] | None = None
        for r in roots:
            diff = {"from": r, **{k: v for k, v in exp.items() if exports[r].get(k) != v}}
            if best is None or len(json.dumps(diff)) < len(json.dumps(best)):
                best = diff
        out[name] = best
    return out


def rebuild(exports: dict[str, Any], name: str) -> dict[str, Any]:
    """The export ``name`` of an inputs file, whole."""
    stored = exports[name]
    if "from" not in stored:
        return copy.deepcopy(stored)
    return copy.deepcopy({**exports[stored["from"]], **{k: v for k, v in stored.items() if k != "from"}})


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {OUT}")
