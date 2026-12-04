"""Shared conformance-corpus runner for the Python offline verifiers.

Loads the cross-language anti-drift corpus (see ``testdata/conformance/SPEC.md``)
and runs its manifests by the rules in "What a runner does":
  - ``manifest-export.json``     through ``agledger.verify.verify_export`` (per-record)
  - ``manifest-dump.json``       through ``agledger.verify.verify_dump`` (full vault)
  - ``manifest-federation.json`` in ``test_conformance_federation.py``

Each vector pairs a real-shaped document with an expected verdict and a canonical
``FailureCode``; the TS verify-core, the TS ``@agledger/verify`` dump verifier,
and these Python verifiers all run the SAME corpus, so a wire-format change that
breaks one language's verifier is caught here in lockstep.

This MUST fail loudly on any mismatch: a ``pass`` vector returning invalid, or a
``fail`` vector returning the wrong code, is the exact drift the corpus exists to
catch. A vector is skipped only when ``requiresAlgorithms`` names an algorithm
this host cannot compute; nothing else is skipped.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from agledger._runtime_crypto import runtime_can_compute
from agledger.verify import VerifyReport, load_dump, verify_dump, verify_export
from agledger.verify.verify_dump import report_codes

# tests/ -> repo root (standalone source-of-truth layout; corpus vendored at
# repo-root testdata/conformance/).
_REPO_ROOT = Path(__file__).resolve().parents[1]
_CONFORMANCE_DIR = _REPO_ROOT / "testdata" / "conformance"
_MANIFEST = _CONFORMANCE_DIR / "manifest-export.json"
_DUMP_MANIFEST = _CONFORMANCE_DIR / "manifest-dump.json"

#: The algorithm names a vector's ``requiresAlgorithms`` uses (SPEC.md, step 1).
_ALGORITHM_NAMES = frozenset({"ML-DSA-87", "ML-DSA-65", "ES384", "Ed25519", "ES256"})


def missing_algorithms(vector: dict[str, Any]) -> list[str]:
    """The algorithms a vector names that this host cannot compute: the one
    reason a vector is skipped. A name the corpus does not define counts as
    one this host cannot compute."""
    return [n for n in vector["requiresAlgorithms"] if n not in _ALGORITHM_NAMES or not runtime_can_compute(n)]


def _skip_unless_computable(vector: dict[str, Any]) -> None:
    missing = missing_algorithms(vector)
    if missing:
        pytest.skip(f"this host cannot compute {', '.join(missing)}")


def test_the_corpus_is_the_one_its_lock_names() -> None:
    """Every corpus file, SPEC.md included, hashes to what CORPUS-LOCK.json
    records: the corpus changes only by a regeneration from the Server, synced
    whole and relocked with ``python scripts/corpus_lock.py``."""
    spec = importlib.util.spec_from_file_location("corpus_lock", _REPO_ROOT / "scripts" / "corpus_lock.py")
    assert spec is not None and spec.loader is not None
    lock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lock)
    assert lock.drift(_CONFORMANCE_DIR) == []
    assert "SPEC.md" in json.loads((_CONFORMANCE_DIR / "CORPUS-LOCK.json").read_text())["files"]


def test_every_vector_names_the_algorithms_it_needs() -> None:
    for name in ("export", "dump", "federation"):
        for v in json.loads((_CONFORMANCE_DIR / f"manifest-{name}.json").read_text())["vectors"]:
            assert isinstance(v.get("requiresAlgorithms"), list) and v["requiresAlgorithms"], v["file"]
            assert set(v["requiresAlgorithms"]) <= _ALGORITHM_NAMES, v["file"]


def _load_manifest() -> dict[str, Any]:
    return json.loads(_MANIFEST.read_text())


def _export_vectors() -> list[dict[str, Any]]:
    if not _MANIFEST.exists():
        return []
    return [v for v in _load_manifest().get("vectors", []) if v.get("kind") == "export"]


def _vector_id(vector: dict[str, Any]) -> str:
    label = vector["file"].split("/")[-1].removesuffix(".json")
    suffix = vector.get("failureCode") or vector["expect"]
    opts = vector.get("options") or {}
    if opts.get("requireKeyId"):
        suffix += "+requireKeyId"
    if opts.get("requireSuppliedKeys"):
        suffix += "+requireSupplied"
    if opts.get("trustAnchors"):
        suffix += "+pinned"
    return f"{label}:{suffix}"


_VECTORS = _export_vectors()


def test_manifest_present_and_nonempty() -> None:
    """Guard: the corpus must exist and carry export vectors. A missing corpus
    must FAIL loudly here, not skip: a silently absent corpus would green the
    whole anti-drift gate while running zero vectors."""
    assert _MANIFEST.exists(), (
        f"conformance corpus manifest missing at {_MANIFEST}: the anti-drift gate "
        f"cannot run; vendor the corpus before testing"
    )
    manifest = _load_manifest()
    assert manifest.get("formatVersion") == "2.0"
    assert len(_VECTORS) > 0, "manifest-export.json has no export-kind vectors"


@pytest.mark.skipif(not _VECTORS, reason="no export vectors in conformance manifest")
@pytest.mark.parametrize("vector", _VECTORS, ids=[_vector_id(v) for v in _VECTORS])
def test_conformance_vector(vector: dict[str, Any]) -> None:
    _skip_unless_computable(vector)
    code = vector.get("failureCode")
    options = vector.get("options") or {}
    kwargs: dict[str, Any] = {}
    keys_file = options.get("keysFile")
    if keys_file:
        keys = json.loads((_CONFORMANCE_DIR / keys_file).read_text())
        kwargs["public_keys"] = keys["data"] if isinstance(keys, dict) and isinstance(keys.get("data"), list) else keys
    if options.get("requireKeyId"):
        kwargs["require_key_id"] = options["requireKeyId"]
    if options.get("requireSuppliedKeys"):
        kwargs["require_supplied_keys"] = True
    if options.get("trustAnchors"):
        kwargs["trust_anchors"] = options["trustAnchors"]
    # Unmapped, a vector expecting CHAIN_AGENT_SIGNATURE_INVALID runs with no
    # agent keys, the check reports skipped_no_input, the export passes, and
    # the suite fails on a vector that was never actually exercised.
    agent_keys_file = options.get("agentKeysFile")
    if agent_keys_file:
        kwargs["agent_keys"] = json.loads((_CONFORMANCE_DIR / agent_keys_file).read_text())

    export_data = json.loads((_CONFORMANCE_DIR / vector["file"]).read_text())
    result = verify_export(export_data, **kwargs)

    expect_pass = vector["expect"] == "pass"
    assert result.valid is expect_pass, (
        f"{vector['file']}: expected valid={expect_pass}, got {result.valid} "
        f"(broken_at={result.broken_at})"
    )

    expect_verdict = vector.get("expectVerdict")
    if expect_verdict is not None:
        assert result.verdict == expect_verdict, f"{vector['file']}: verdict {result.verdict}"
    elif expect_pass and options.get("trustAnchors"):
        assert result.verdict == "trusted", f"{vector['file']}: verdict {result.verdict}"

    if not expect_pass:
        assert result.broken_at is not None, f"{vector['file']}: fail vector has no broken_at"
        assert result.broken_at.code == code, (
            f"{vector['file']}: expected code {code}, got {result.broken_at.code}"
        )
        if "brokenAt" in vector:
            assert result.broken_at.position == vector["brokenAt"], (
                f"{vector['file']}: expected position {vector['brokenAt']}, "
                f"got {result.broken_at.position}"
            )

    expected_cov = vector.get("expectSignatureCoverage")
    if expected_cov is not None:
        cov = result.signature_coverage
        assert cov.signed == expected_cov["signed"], f"{vector['file']}: signed coverage mismatch"
        assert cov.unsigned == expected_cov["unsigned"], f"{vector['file']}: unsigned coverage mismatch"
        assert cov.skipped == expected_cov["skipped"], f"{vector['file']}: skipped coverage mismatch"


# --- DUMP-kind conformance vectors (manifest-dump.json) ---
# The full-vault dump verifier (agledger.verify.verify_dump) replays the SAME
# corpus as the TS @agledger/verify dump verifier, every vector, the batched and
# history-seal families included. A pass vector reports no failure; a fail
# vector's first failure carries its failureCode (see _first_dump_failure).


def _first_dump_failure(report: VerifyReport) -> str | None:
    """A dump's first failure: the first its chains and read log report. The
    key-statement walk's findings come before them only when they are all
    there is: a dump whose rows were edited also reports the key statement
    those rows rest on beside the chain failure (the vectors' notes say so),
    and the chain failure is the one the vector names."""
    chain = [*report.vault.failures, *report.org_admin_reads.failures]
    first = chain[0] if chain else (report.key_trust.findings[0] if report.key_trust.findings else None)
    return None if first is None else first.code


def _dump_vectors() -> list[dict[str, Any]]:
    if not _DUMP_MANIFEST.exists():
        return []
    manifest = json.loads(_DUMP_MANIFEST.read_text())
    return [v for v in manifest.get("vectors", []) if v.get("kind") == "dump"]


def _dump_vector_id(vector: dict[str, Any]) -> str:
    label = vector["file"].split("/")[-1]
    pinned = "+pinned" if (vector.get("options") or {}).get("trustAnchors") else ""
    return f"{label}:{vector.get('failureCode') or vector['expect']}{pinned}"


_DUMP_VECTORS = _dump_vectors()


def test_dump_manifest_present_and_nonempty() -> None:
    """Guard: the dump corpus must exist and carry the full required code set.
    A missing corpus must FAIL loudly here, not skip; otherwise the gate greens
    while running zero dump vectors."""
    assert _DUMP_MANIFEST.exists(), (
        f"dump conformance corpus manifest missing at {_DUMP_MANIFEST}: the "
        f"anti-drift gate cannot run; vendor the corpus before testing"
    )
    manifest = json.loads(_DUMP_MANIFEST.read_text())
    assert manifest.get("formatVersion") == "2.0"
    assert len(_DUMP_VECTORS) > 0, "manifest-dump.json has no dump-kind vectors"
    codes = {v.get("failureCode") for v in _DUMP_VECTORS if v.get("failureCode")}
    for required in (
        "CHAIN_EMPTY",
        "CHECKPOINT_ROW_MISSING",
        "CHECKPOINT_HASH_MISMATCH",
        "CHAIN_PAYLOAD_BINDING_MISMATCH",
        "CHAIN_OIDC_ACTOR_MISMATCH",
        "CHAIN_KEY_EXPIRED",
        "TENANT_CHECKPOINT_ROOT_MISMATCH",
        "TENANT_CHECKPOINT_FORK",
    ):
        assert required in codes, f"missing required dump vector for {required}"
    assert any(v["expect"] == "pass" for v in _DUMP_VECTORS)


# A manifest option the runner does not map runs the vector without it, so a
# vector passes or fails for the wrong reason. Fail on any key not mapped here.
_MAPPED_DUMP_OPTIONS = {"trustAnchors", "distrustedKeys"}


def test_dump_vectors_name_no_option_the_runner_ignores() -> None:
    used = {k for v in _DUMP_VECTORS for k in (v.get("options") or {})}
    assert used - _MAPPED_DUMP_OPTIONS == set()
    # A dump report carries no signature coverage to compare.
    assert not any("expectSignatureCoverage" in v for v in _DUMP_VECTORS)


def _accounted_of(report: Any) -> dict[str, list[tuple[Any, ...]]]:
    """The report's accounted-for artifacts in the manifest's ``expectAccounted`` form."""
    return {
        "entries": sorted((e.record_id or "", e.position) for e in report.vault.accounted),
        "checkpoints": sorted((e.record_id or "", e.position) for e in report.vault.accounted_checkpoints),
        "readLog": sorted((e.at, e.kind) for e in report.org_admin_reads.accounted),
    }


@pytest.mark.skipif(not _DUMP_VECTORS, reason="no dump vectors in conformance manifest")
@pytest.mark.parametrize("vector", _DUMP_VECTORS, ids=[_dump_vector_id(v) for v in _DUMP_VECTORS])
def test_dump_conformance_vector(vector: dict[str, Any]) -> None:
    _skip_unless_computable(vector)
    options = vector.get("options") or {}
    anchors = options.get("trustAnchors")
    report = verify_dump(
        load_dump(str(_CONFORMANCE_DIR / vector["file"])),
        trust_anchors=anchors,
        distrusted_keys=options.get("distrustedKeys"),
    )
    codes = report_codes(report)

    if vector["expect"] == "pass":
        assert report.ok, f"{vector['file']}: expected pass but got failures {codes}"
        assert codes == [], f"{vector['file']}: expected no failure, got {codes}"
        assert report.verdict == vector.get("expectVerdict", "trusted" if anchors else "unanchored")
        want = vector.get("expectAccounted")
        if want:
            assert _accounted_of(report) == {
                "entries": sorted((e["recordId"], e["position"]) for e in want["entries"]),
                "checkpoints": sorted((e["recordId"], e["position"]) for e in want["checkpoints"]),
                "readLog": sorted((e["at"], e["kind"]) for e in want["readLog"]),
            }, vector["file"]
        return

    assert not report.ok, f"{vector['file']}: expected fail but verified clean"
    assert report.verdict == "failed"
    assert _first_dump_failure(report) == vector["failureCode"], (
        f"{vector['file']}: expected first failure {vector['failureCode']}, got {codes}"
    )
