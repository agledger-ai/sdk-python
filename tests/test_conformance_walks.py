"""BULK, SCHEMA-CHAIN, ANCHOR and ATTESTATION conformance corpus runner: every
vector of ``testdata/conformance/manifest-{bulk,schema-chain,anchor,attestation}.json``,
by the rules in the corpus's own ``SPEC.md``.

Each vector is given only what its manifest names: a walk its pages and
``options``, an anchor vector its export beside its anchor documents, an
attestation vector its export beside its compliance records. No read time and
no query is passed; a page states its own read time. Everything the manifest
states is asserted: pass or fail, the failure code, its position and (on a
bulk walk) its chain, the verdict where present, the chains held and whether
the walk is complete, each where the vector states it. A walk vector asserts
a verdict only where it gives one: SPEC.md has a windowed walk and an
unfinished one assert none.

A manifest file or a vector ``kind`` this runner does not know fails the
suite (:func:`corpus_coverage_problems`), so a new kind is never skipped
without a word.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agledger.verify import (
    verify_bulk_export,
    verify_export,
    verify_schema_chain_export,
)
from agledger.verify.cli import run_cli

from .test_conformance import missing_algorithms

_CONFORMANCE_DIR = Path(__file__).resolve().parents[1] / "testdata" / "conformance"

#: Every manifest this suite runs, by file, with the one vector kind it holds
#: and the runner that runs it.
KNOWN_MANIFESTS: dict[str, str] = {
    "manifest-export.json": "export",
    "manifest-dump.json": "dump",
    "manifest-federation.json": "federation",
    "manifest-bulk.json": "bulk",
    "manifest-schema-chain.json": "schema-chain",
    "manifest-anchor.json": "anchor",
    "manifest-attestation.json": "attestation",
}


def corpus_coverage_problems(corpus_dir: Path) -> list[str]:
    """What in a corpus this suite would not run: a manifest file it does not
    know, a known manifest that is missing or holds no vector, and a vector
    whose ``kind`` is not the one its manifest holds."""
    problems: list[str] = []
    present = sorted(p.name for p in corpus_dir.glob("manifest-*.json"))
    problems += [f"unknown manifest {name}: no runner reads it" for name in present if name not in KNOWN_MANIFESTS]
    for name, kind in KNOWN_MANIFESTS.items():
        path = corpus_dir / name
        if not path.exists():
            problems.append(f"{name} is missing")
            continue
        vectors: list[dict[str, Any]] = json.loads(path.read_text()).get("vectors", [])
        if not vectors:
            problems.append(f"{name} holds no vector")
        problems += [
            f"{name}: {v.get('file')} has kind {v.get('kind')!r}, which this runner does not run there"
            for v in vectors
            if v.get("kind") != kind
        ]
    return problems


def test_every_manifest_and_kind_in_the_corpus_is_run() -> None:
    assert corpus_coverage_problems(_CONFORMANCE_DIR) == []


def test_the_coverage_gate_fails_on_an_unknown_manifest_or_kind(tmp_path: Path) -> None:
    for name in KNOWN_MANIFESTS:
        shutil.copy(_CONFORMANCE_DIR / name, tmp_path / name)
    assert corpus_coverage_problems(tmp_path) == []
    (tmp_path / "manifest-receipts.json").write_text(json.dumps({"vectors": [{"file": "x", "kind": "receipts"}]}))
    assert corpus_coverage_problems(tmp_path) == ["unknown manifest manifest-receipts.json: no runner reads it"]
    (tmp_path / "manifest-receipts.json").unlink()
    bulk = json.loads((tmp_path / "manifest-bulk.json").read_text())
    bulk["vectors"][0]["kind"] = "bulk-v2"
    (tmp_path / "manifest-bulk.json").write_text(json.dumps(bulk))
    assert corpus_coverage_problems(tmp_path) == [
        f"manifest-bulk.json: {bulk['vectors'][0]['file']} has kind 'bulk-v2', which this runner does not run there"
    ]


def _vectors(kind: str) -> list[dict[str, Any]]:
    name = next(n for n, k in KNOWN_MANIFESTS.items() if k == kind)
    return json.loads((_CONFORMANCE_DIR / name).read_text())["vectors"]


def _id(v: dict[str, Any]) -> str:
    return f"{v['file'].split('/')[-1]}:{v.get('failureCode') or v['expect']}"


#: The manifest options this runner maps. A vector naming any other would run
#: without it, passing or failing for the wrong reason.
_MAPPED_OPTIONS = {"trustAnchors"}


def _options(v: dict[str, Any]) -> dict[str, Any]:
    options: dict[str, Any] = v.get("options") or {}
    assert set(options) <= _MAPPED_OPTIONS, f"{v['file']}: unmapped options {set(options) - _MAPPED_OPTIONS}"
    return {"trust_anchors": options["trustAnchors"]} if "trustAnchors" in options else {}


def _skip_unless_computable(v: dict[str, Any]) -> None:
    missing = missing_algorithms(v)
    if missing:
        pytest.skip(f"this host cannot compute {', '.join(missing)}")


def _assert_outcome(v: dict[str, Any], valid: bool, broken: Any, verdict: str | None, *, verdict_default: bool) -> None:
    """Pass or fail, the first failure's code and position, and the verdict."""
    where = v["file"]
    if v["expect"] == "pass":
        assert valid, f"{where}: expected pass, got {broken}"
        assert broken is None, f"{where}: expected no failure, got {broken}"
    else:
        assert not valid, f"{where}: expected {v['failureCode']}, verified clean"
        assert broken is not None and broken.code == v["failureCode"], f"{where}: first failure {broken}"
        if "brokenAt" in v:
            assert broken.position == v["brokenAt"], f"{where}: first failure at {broken.position}"
    if "expectVerdict" in v:
        assert verdict == v["expectVerdict"], f"{where}: verdict {verdict}"
    elif verdict_default and v["expect"] == "pass" and (v.get("options") or {}).get("trustAnchors"):
        assert verdict == "trusted", f"{where}: verdict {verdict}"


# --- walks ---

_WALK_FIELDS = {
    "file", "kind", "pages", "expect", "expectVerdict", "expectWalkComplete", "expectChains", "failureCode",
    "brokenAt", "brokenChain", "options", "note", "requiresAlgorithms",
}


def _run_walk(v: dict[str, Any], verify: Callable[..., Any]) -> None:
    assert set(v) <= _WALK_FIELDS, f"{v['file']}: fields this runner does not assert: {set(v) - _WALK_FIELDS}"
    _skip_unless_computable(v)
    pages = [(_CONFORMANCE_DIR / p).read_text() for p in v["pages"]]
    # The directory holds the pages and nothing else.
    held = sorted(p.relative_to(_CONFORMANCE_DIR).as_posix() for p in (_CONFORMANCE_DIR / v["file"]).iterdir())
    assert held == sorted(v["pages"]), f"{v['file']}: the directory holds {held}"
    r = verify(pages, **_options(v))
    _assert_outcome(v, r.valid, r.broken_at, r.verdict, verdict_default=False)
    if "brokenChain" in v:
        assert r.broken_at.chain_key == v["brokenChain"], f"{v['file']}: broken chain {r.broken_at.chain_key}"
    if "expectWalkComplete" in v:
        assert r.walk.ends_at_null_cursor is v["expectWalkComplete"], f"{v['file']}: walk {r.walk}"
    held_chains = sorted(
        (c.chain_key, c.first_position, c.last_position, c.result.total_entries) for c in r.chains
    )
    assert held_chains == sorted(
        (c["chainKey"], c["firstPosition"], c["lastPosition"], c["entries"]) for c in v["expectChains"]
    ), f"{v['file']}: chains {held_chains}"


_BULK = _vectors("bulk")
_SCHEMA = _vectors("schema-chain")


@pytest.mark.parametrize("vector", _BULK, ids=[_id(v) for v in _BULK])
def test_bulk_conformance_vector(vector: dict[str, Any]) -> None:
    _run_walk(vector, verify_bulk_export)


@pytest.mark.parametrize("vector", _SCHEMA, ids=[_id(v) for v in _SCHEMA])
def test_schema_chain_conformance_vector(vector: dict[str, Any]) -> None:
    _run_walk(vector, verify_schema_chain_export)


# --- record exports beside anchor documents and compliance records ---


def _load(rel: str) -> Any:
    return json.loads((_CONFORMANCE_DIR / rel).read_text())


_ANCHOR = _vectors("anchor")
_ATTESTATION = _vectors("attestation")
_ANCHOR_FIELDS = {
    "file", "kind", "export", "anchorDocuments", "expect", "expectVerdict", "failureCode", "brokenAt", "options",
    "note", "requiresAlgorithms",
}
_ATTESTATION_FIELDS = (_ANCHOR_FIELDS - {"anchorDocuments"}) | {"complianceRecords"}


@pytest.mark.parametrize("vector", _ANCHOR, ids=[_id(v) for v in _ANCHOR])
def test_anchor_conformance_vector(vector: dict[str, Any]) -> None:
    assert set(vector) <= _ANCHOR_FIELDS, f"{vector['file']}: {set(vector) - _ANCHOR_FIELDS}"
    _skip_unless_computable(vector)
    documents = [
        {"source": d["file"], "document": _load(d["file"]), "objectKey": d["objectKey"]}
        for d in vector["anchorDocuments"]
    ]
    r = verify_export(_load(vector["export"]), anchor_documents=documents, **_options(vector))
    _assert_outcome(vector, r.valid, r.broken_at, r.verdict, verdict_default=True)


@pytest.mark.parametrize("vector", _ATTESTATION, ids=[_id(v) for v in _ATTESTATION])
def test_attestation_conformance_vector(vector: dict[str, Any]) -> None:
    assert set(vector) <= _ATTESTATION_FIELDS, f"{vector['file']}: {set(vector) - _ATTESTATION_FIELDS}"
    _skip_unless_computable(vector)
    records = [_load(f) for f in vector["complianceRecords"]]
    r = verify_export(_load(vector["export"]), compliance_records=records, **_options(vector))
    _assert_outcome(vector, r.valid, r.broken_at, r.verdict, verdict_default=True)


def test_the_counts_of_each_new_kind() -> None:
    assert (len(_BULK), len(_SCHEMA), len(_ANCHOR), len(_ATTESTATION)) == (13, 5, 7, 3)


# --- the CLI on the fork: one --anchor-doc per bucket directory ---


def test_the_cli_reports_the_fork_from_one_anchor_doc_per_bucket(capsys: pytest.CaptureFixture[str]) -> None:
    v = next(x for x in _ANCHOR if x["file"] == "anchor/fork")
    fork = _CONFORMANCE_DIR / v["file"]
    pin = v["options"]["trustAnchors"][0]
    argv = [str(fork / "export.json"), "--trust-anchor", pin, "--anchor-doc", str(fork / "bucket-a"),
            "--anchor-doc", str(fork / "bucket-b")]
    assert run_cli([*argv, "-f", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["brokenAt"]["code"], report["brokenAt"]["position"]) == ("ANCHOR_FORK", 4)
    # Either bucket alone holds one document: the first reads as a rewrite.
    assert run_cli([str(fork / "export.json"), "--trust-anchor", pin, "--anchor-doc", str(fork / "bucket-a"),
                    "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["brokenAt"]["code"] == "ANCHOR_CHAIN_REWRITTEN"
    assert run_cli(argv) == 1
    assert "ANCHOR_FORK" in capsys.readouterr().out
