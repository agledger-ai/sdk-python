"""verify_org_read_checkpoint, verify_org_read_proof, verify_org_read_log and
org_read_document_kind against verify-core's verifyOrgReadCheckpoint,
verifyOrgReadProof, verifyOrgReadLog and orgReadDocumentKind: the whole
result, field for field, every detail included.

The cases are the ones verify-core's read-log tests cover, over the read log a
Server 3.0.0 wrote and logs re-signed under test keys
(``fixtures/read-log-4.0.0/inputs.json``, written by
``tests/read_log_parity_inputs.py``), on this host and on the hosts both
sides simulate. The verify-core results were recorded by
``scripts/record-verify-core-exports.mjs``. verify-core marks a Node.js build
below its floor with ``runtime``; this package has no such field, so a
below-floor case is compared without it."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agledger import _runtime_crypto
from agledger.verify import (
    org_read_document_kind,
    verify_org_read_checkpoint,
    verify_org_read_log,
    verify_org_read_proof,
)

from .read_log_parity_inputs import resolve
from .test_verify_host_refusal_counterfactual import (
    ed25519_refused_at_load,
    ml_dsa_refused_at_load,
)
from .test_verify_unverifiable_verdict import fips_host

__all__ = ["ed25519_refused_at_load", "fips_host", "ml_dsa_refused_at_load"]

_RECORDED: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "verify-core-exports.json").read_text())
_INPUTS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "read-log-4.0.0" / "inputs.json").read_text()
)

_OPTION_NAMES = {
    "publicKeys": "public_keys",
    "trustAnchors": "trust_anchors",
    "distrustedKeys": "distrusted_keys",
    "cosignerKeys": "cosigner_keys",
    "requireCosignature": "require_cosignature",
}


@pytest.fixture
def host(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The host the case was recorded on, simulated here as verify-core simulated it."""
    name = request.param
    if name == "fips-verify":
        request.getfixturevalue("fips_host")
    elif name == "fips-key-load":
        request.getfixturevalue("ed25519_refused_at_load")
    elif name == "below-floor":
        request.getfixturevalue("ml_dsa_refused_at_load")
        monkeypatch.setattr(_runtime_crypto, "_CACHE", {"ML-DSA-44": False, "ML-DSA-65": False, "ML-DSA-87": False})
    yield


def _run(c: dict[str, Any]) -> Any:
    args = resolve(c["args"], _INPUTS["docs"])
    options = {_OPTION_NAMES[k]: v for k, v in resolve(c["options"], _INPUTS["docs"]).items()}
    if c["fn"] == "kind":
        return org_read_document_kind(args[0])
    if c["fn"] == "checkpoint":
        return verify_org_read_checkpoint(args[0], **options).to_json()
    if c["fn"] == "proof":
        return verify_org_read_proof(args[0], args[1], args[2], **options).to_json()
    return verify_org_read_log(args[0], args[1], **options).to_json()


def test_the_fixture_covers_every_read_log_case() -> None:
    assert set(_RECORDED["readLog"]) == set(_INPUTS["cases"])
    assert len(_INPUTS["cases"]) >= 200
    hosts = {c["host"] for c in _INPUTS["cases"].values()}
    assert hosts == {None, "fips-verify", "fips-key-load", "below-floor"}


@pytest.mark.parametrize(
    ("case_id", "host"),
    [(cid, c["host"]) for cid, c in sorted(_INPUTS["cases"].items())],
    indirect=["host"],
)
def test_a_read_log_document_reads_as_verify_core_reads_it(case_id: str, host: None) -> None:
    recorded = _RECORDED["readLog"][case_id]
    c = _INPUTS["cases"][case_id]
    if "throws" in recorded:
        assert recorded["throws"] == "TypeError"
        with pytest.raises(TypeError):
            _run(c)
        return
    expected = recorded["result"]
    if c["host"] == "below-floor":
        assert expected.pop("runtime")["belowFloor"] is True
    assert _run(c) == expected
