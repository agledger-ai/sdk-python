"""agledger-verify on the org-read log as the API serves it. The documents in
``fixtures/read-log`` are a Server 3.0.0 dump's read log (two leaves, one
signed tree head) in the shapes ``GET /v1/audit/org-reads``, ``.../checkpoints``
and ``.../proof`` serve; tests edit copies in a temporary directory. Mirrors
``@agledger/verify``'s read-log CLI tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agledger.verify.cli import HELP_TEXT, parse_args, run_cli

from .test_verify_host_refusal_counterfactual import ed25519_refused_at_load

__all__ = ["ed25519_refused_at_load"]

FIX = Path(__file__).parent / "fixtures" / "read-log"
KEYS = str(FIX / "verification-keys.json")
CHECKPOINT = str(FIX / "checkpoint.json")
PIN = "sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"
OTHER_PIN = f"sha256:{'ab' * 32}"


def at(name: str) -> str:
    return str(FIX / name)


def read(name: str) -> dict[str, Any]:
    return json.loads((FIX / name).read_text())


def cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = run_cli(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def as_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code, out, _ = cli([*argv, "-f", "json"], capsys)
    return code, json.loads(out)


@pytest.fixture
def write(tmp_path: Path) -> Any:
    def write(name: str, value: Any) -> str:
        path = tmp_path / name
        path.write_text(json.dumps(value))
        return str(path)

    return write


def _spki(key: Ed25519PrivateKey) -> str:
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def _flip(b64: str, at_: int) -> str:
    data = bytearray(base64.b64decode(b64))
    data[at_] ^= 0x01
    return base64.b64encode(bytes(data)).decode()


def test_the_read_log_flags_parse() -> None:
    args = parse_args(
        [CHECKPOINT, "--proof", "p.json", "--leaf=l.json", "--cosign-key", "a=b", "--cosign-key=c=d", "--require-cosignature"]
    )
    assert (args.proof, args.leaf, args.cosign_keys, args.require_cosignature) == ("p.json", "l.json", ["a=b", "c=d"], True)


def test_a_tree_head_is_trusted_pinned_unanchored_bare_and_not_anchored_under_another_pin(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = cli([CHECKPOINT, "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert code == 0
    assert out.startswith("[PASS] AGLedger offline verification (org-read tree head)")
    assert "  signature         : verified (key 15d63684b387235c" in out
    code, out, _ = cli([CHECKPOINT, "--keys", KEYS], capsys)
    assert code == 0
    assert out.startswith("[VERIFIED, NOT ANCHORED]")
    assert as_json([CHECKPOINT, "--keys", KEYS], capsys)[1]["verdict"] == "unanchored"
    assert cli([CHECKPOINT, "--keys", KEYS, "--trust-anchor", OTHER_PIN], capsys)[0] == 3


def test_a_tree_head_fails_with_an_altered_root_size_or_signature(capsys: pytest.CaptureFixture[str], write: Any) -> None:
    cp = read("checkpoint.json")
    for name, edit in (("root", {"rootHash": "00" * 32}), ("size", {"treeSize": 3})):
        code, body = as_json([write(f"cp-{name}.json", {**cp, **edit}), "--keys", KEYS, "--trust-anchor", PIN], capsys)
        assert code == 1
        assert body["kind"] == "org-read-checkpoint"
        assert body["brokenAt"]["code"] == "TENANT_CHECKPOINT_CLAIM_MISMATCH"
    envelope = cp["coseSign1Base64"]
    altered = write("cp-sig.json", {**cp, "coseSign1Base64": _flip(envelope, len(base64.b64decode(envelope)) - 1)})
    code, body = as_json([altered, "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert code == 1
    assert body["brokenAt"]["code"] == "TENANT_CHECKPOINT_SIGNATURE_INVALID"
    code, out, _ = cli([altered, "--keys", KEYS], capsys)
    assert out.startswith("[FAIL]")
    assert "broken at: [TENANT_CHECKPOINT_SIGNATURE_INVALID]" in out


def test_a_key_the_keys_file_does_not_hold_names_keys(capsys: pytest.CaptureFixture[str], write: Any) -> None:
    code, body = as_json([CHECKPOINT, "--keys", write("keys-empty.json", {"data": []})], capsys)
    assert code == 1
    assert body["brokenAt"]["code"] == "CHAIN_SIGNATURE_MISSING_KEY"
    assert "(--keys: the GET /v1/verification-keys document)" in body["brokenAt"]["detail"]


def test_a_witness_co_signature_is_verified_under_cosign_key(capsys: pytest.CaptureFixture[str], write: Any) -> None:
    cp = read("checkpoint.json")
    witness = Ed25519PrivateKey.generate()
    sig = witness.sign(base64.b64decode(cp["coseSign1Base64"]))

    def cosigned(s: bytes) -> dict[str, Any]:
        return {
            **cp,
            "witnessKeyId": "auditor",
            "witnessSignature": base64.b64encode(s).decode(),
            "witnessCosignedAt": "2026-12-03T09:00:00.000Z",
            "nextSteps": [],
        }

    key = f"auditor={_spki(witness)}"
    good = write("cosigned.json", cosigned(sig))
    code, out, _ = cli([good, "--keys", KEYS, "--trust-anchor", PIN, "--cosign-key", key], capsys)
    assert code == 0
    assert "  co-signature      : verified (witness auditor, co-signed 2026-12-03T09:00:00.000Z)" in out
    bad = bytearray(sig)
    bad[3] ^= 0x01
    code, body = as_json([write("bad.json", cosigned(bytes(bad))), "--keys", KEYS, "--trust-anchor", PIN, "--cosign-key", key], capsys)
    assert code == 1
    assert body["brokenAt"]["code"] == "TENANT_CHECKPOINT_COSIGNATURE_INVALID"
    code, out, _ = cli([good, "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert code == 0
    assert "not checked (no --cosign-key for its witnessKeyId)" in out
    code, body = as_json([CHECKPOINT, "--keys", KEYS, "--trust-anchor", PIN, "--require-cosignature"], capsys)
    assert code == 1
    assert body["brokenAt"]["code"] == "TENANT_CHECKPOINT_COSIGNATURE_INVALID"
    assert "--require-cosignature was given" in body["brokenAt"]["detail"]


@pytest.mark.parametrize("leaf", [["--leaf", at("entry.json")], ["--leaf", at("org-reads.json")], ["--leaf", at("dump-row.json")], []])
def test_a_proof_holds_from_a_listing_row_a_page_a_dump_row_or_alone(leaf: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    code, body = as_json([CHECKPOINT, "--keys", KEYS, "--trust-anchor", PIN, "--proof", at("proof.json"), *leaf], capsys)
    assert code == 0
    assert body["kind"] == "org-read-proof"
    assert body["inclusion"] == "included"


def test_a_proof_reports_what_its_leaf_binds(capsys: pytest.CaptureFixture[str]) -> None:
    _, body = as_json([CHECKPOINT, "--keys", KEYS, "--proof", at("proof.json"), "--leaf", at("dump-row.json")], capsys)
    assert body["leaf"] == {**body["leaf"], "source": "envelope", "signature": "verified", "fieldsBound": True}
    _, out, _ = cli([CHECKPOINT, "--keys", KEYS, "--proof", at("proof.json"), "--leaf", at("entry.json")], capsys)
    assert "bound to nothing signed" in out


def test_a_proof_fails_a_wrong_index_path_byte_or_moved_leaf(capsys: pytest.CaptureFixture[str], write: Any) -> None:
    proof = read("proof.json")
    code, body = as_json([CHECKPOINT, "--keys", KEYS, "--proof", write("p-index.json", {**proof, "leafIndex": 0})], capsys)
    assert (code, body["brokenAt"]["code"]) == (1, "TENANT_READ_PROOF_INVALID")
    path = list(proof["path"])
    path[0] = path[0][:63] + ("1" if path[0].endswith("0") else "0")
    _, body = as_json([CHECKPOINT, "--keys", KEYS, "--proof", write("p-path.json", {**proof, "path": path})], capsys)
    assert body["brokenAt"]["code"] == "TENANT_READ_PROOF_INVALID"
    row = read("dump-row.json")
    moved = write("row.json", {**row, "cose_sign1": _flip(row["cose_sign1"], len(base64.b64decode(row["cose_sign1"])) - 2)})
    code, body = as_json([CHECKPOINT, "--keys", KEYS, "--proof", at("proof.json"), "--leaf", moved], capsys)
    assert (code, body["brokenAt"]["code"]) == (1, "TENANT_READ_LEAF_HASH_MISMATCH")
    # No signature was reached: the bytes do not hash to the leaf hash.
    assert body["leaf"]["signature"] == "not_checked"
    _, out, _ = cli([CHECKPOINT, "--keys", KEYS, "--proof", at("proof.json"), "--leaf", moved], capsys)
    text = " ".join(out.split())
    assert (
        "from the dump row's envelope: its bytes do not hash to the leaf hash served beside it, so its signature "
        "was not checked and its columns are NOT bound"
    ) in text
    assert "signature FAILED" not in text


@pytest.mark.parametrize("order", [("org-reads.json", "checkpoints.json"), ("checkpoints.json", "org-reads.json")])
def test_a_walk_recomputes_the_signed_root_in_either_order(order: tuple[str, str], capsys: pytest.CaptureFixture[str]) -> None:
    code, body = as_json([*(at(n) for n in order), "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert code == 0
    assert body["kind"] == "org-read-log"
    assert (body["heldTo"]["by"], body["heldTo"]["treeSize"]) == ("signed_checkpoint", 2)
    _, out, _ = cli([*(at(n) for n in order), "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert "root recomputed from the leaves" in out
    assert "  held to           : signed tree head 01a23af5-a06d-7378-9720-4354bb20ab75 at size 2" in out


def test_a_walk_fails_a_leaf_hash_the_tree_head_did_not_sign(capsys: pytest.CaptureFixture[str], write: Any) -> None:
    page = read("org-reads.json")
    page["data"][1]["leafHash"] = "cd" * 32
    code, body = as_json([write("edited.json", page), at("checkpoints.json"), "--keys", KEYS, "--trust-anchor", PIN], capsys)
    assert (code, body["brokenAt"]["code"]) == (1, "TENANT_CHECKPOINT_ROOT_MISMATCH")


def test_usage_refusals_name_what_to_give(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = cli([CHECKPOINT], capsys)
    assert code == 2 and "pass --keys" in err
    code, _, err = cli([CHECKPOINT, "--keys", KEYS, "--expected-entry-count", "2"], capsys)
    assert code == 2 and "--expected-entry-count does not apply to the org-read log" in err
    code, _, err = cli([at("proof.json"), "--keys", KEYS], capsys)
    assert code == 2 and "--proof" in err
    assert cli([CHECKPOINT, "--keys", KEYS, "--leaf", at("entry.json")], capsys)[0] == 2
    code, _, err = cli([CHECKPOINT, "--keys", KEYS, "--cosign-key", "nokey"], capsys)
    assert code == 2 and "<witnessKeyId>=<key>" in err
    code, body = as_json([CHECKPOINT, "--keys", KEYS, "--cosign-key", "w=bm90IGEga2V5"], capsys)
    assert code == 2
    assert body["ok"] is False and body["error"]["kind"] == "input"
    assert '--cosign-key entry "w" is not a public key' in body["error"]["message"]


def test_the_read_log_flags_are_refused_on_another_input(capsys: pytest.CaptureFixture[str]) -> None:
    live = str(Path(__file__).parent / "fixtures" / "live-4.0.0")
    code, _, err = cli([live, "--proof", at("proof.json")], capsys)
    assert code == 2
    assert "--proof applies to the org-read log" in err


def test_the_help_documents_the_read_log_run() -> None:
    assert "agledger-verify <checkpoint.json> --keys <file>" in HELP_TEXT
    assert "--cosign-key <id>=<key>" in HELP_TEXT
    assert "The org-read log" in HELP_TEXT


def test_a_host_that_refuses_ed25519_reads_could_not_verify(
    ed25519_refused_at_load: None, capsys: pytest.CaptureFixture[str]
) -> None:
    for pin in (["--trust-anchor", PIN], []):
        code, out, _ = cli([CHECKPOINT, "--keys", KEYS, *pin], capsys)
        assert code == 4
        assert out.startswith("[COULD NOT VERIFY]")
        code, body = as_json(
            [CHECKPOINT, "--keys", KEYS, "--proof", at("proof.json"), "--leaf", at("dump-row.json"), *pin], capsys
        )
        assert code == 4
        assert body["verdict"] == "unverifiable"
