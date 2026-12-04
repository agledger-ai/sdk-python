"""FEDERATION-kind conformance corpus runner: every vector of
``testdata/conformance/manifest-federation.json``, by the rules in the corpus's
own ``SPEC.md``. The documents are Server output; a pass vector that fails, a
fail vector that passes, or a failure under another code fails the suite.

Modelled on verify-core's ``corpus-federation.test.ts``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import (
    FederationKeyHistoryError,
    build_federation_key_registry,
    check_federation_wire,
    extract_federation_wire,
    verify_federation_ack,
    verify_federation_co_sign,
)

from .test_conformance import missing_algorithms

_CONFORMANCE_DIR = Path(__file__).resolve().parents[1] / "testdata" / "conformance"
_MANIFEST = _CONFORMANCE_DIR / "manifest-federation.json"
_VECTORS: list[dict[str, Any]] = json.loads(_MANIFEST.read_text())["vectors"]


def _load(rel: str) -> dict[str, Any]:
    return json.loads((_CONFORMANCE_DIR / rel).read_text())


def _run(doc: dict[str, Any]) -> tuple[str | None, str, Any]:
    """The failure code a document reads (None on a pass), its detail, and on a
    key history the keys trusted for the hub."""
    subject = doc["subject"]
    if subject == "wire":
        wire = extract_federation_wire(doc["payload"])
        if wire is None or wire == "malformed":
            return "CHAIN_FEDERATION_WIRE_INVALID", "the payload carries no sealed message", None
        keys = build_federation_key_registry(doc["keys"]) if doc["keys"] else None
        out = check_federation_wire(doc["entryType"], doc["recordId"], doc["payload"], wire, keys)
        if out.outcome == "invalid":
            return "CHAIN_FEDERATION_WIRE_INVALID", out.detail or "", None
        if out.outcome == "unsupported":
            return "UNSUPPORTED", out.detail or "", None
        # With keys supplied, a pass must be a checked signature, never a skipped one.
        if keys is not None and (out.outcome != "ok" or not out.signature_checked):
            return "UNCHECKED", "the signature was not checked", None
        return None, "", None
    if subject == "key-history":
        try:
            registry = build_federation_key_registry(doc["keys"])
        except FederationKeyHistoryError as err:
            return err.code, str(err), None
        trusted = [
            {"publicKey": k.public_key, "activatedAt": k.activated_at, "retiredAt": k.retired_at}
            for k in registry[doc["keys"][0]["hubId"]]
        ]
        return None, "", trusted
    if subject in ("ack", "co-sign"):
        verdict = verify_federation_ack(doc) if subject == "ack" else verify_federation_co_sign(doc)
        if verdict.state == "ok":
            return None, "", None
        return (verdict.code if verdict.state == "invalid" else "UNSUPPORTED"), verdict.detail or "", None
    raise AssertionError(f"unknown federation subject {subject!r}")


def test_carries_federation_vectors_of_all_four_subjects_each_naming_its_algorithms() -> None:
    assert len(_VECTORS) > 0
    assert sorted({_load(v["file"])["subject"] for v in _VECTORS}) == ["ack", "co-sign", "key-history", "wire"]
    for v in _VECTORS:
        assert v["kind"] == "federation", v["file"]
        assert len(v["requiresAlgorithms"]) > 0, v["file"]


def _id(v: dict[str, Any]) -> str:
    return f"{v['file'].removeprefix('federation/').removesuffix('.json')}:{v.get('failureCode') or v['expect']}"


@pytest.mark.parametrize("vector", _VECTORS, ids=[_id(v) for v in _VECTORS])
def test_federation_conformance_vector(vector: dict[str, Any]) -> None:
    missing = missing_algorithms(vector)
    if missing:
        pytest.skip(f"this host cannot compute {', '.join(missing)}")
    doc = _load(vector["file"])
    code, detail, keys = _run(doc)
    if vector["expect"] == "pass":
        assert (code, detail) == (None, ""), vector["file"]
        if doc["subject"] == "key-history":
            # Exactly the expected keys, newest first, with those windows.
            assert keys == doc["expectKeys"], vector["file"]
    else:
        assert code == vector["failureCode"], f"{vector['file']}: {detail}"
