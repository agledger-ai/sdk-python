"""The history seal in a dump, built here from the format rather than with the
code under test: an Ed25519 vault key signs every entry, an ML-DSA-87 key
succeeds it and then retires it, and the retirement writes a closure that names
one seal and the seal that names the closure back. The seal is an RFC 9162 root
over one 56-byte leaf per chain (chain key uuid, tip position u64be, tip entry
hash), signed by the ML-DSA key.

Ported case for case from ``@agledger/verify``'s ``history-seal.test.ts``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import cbor2
import pytest

from agledger.verify import Dump, VerifyReport, verify_dump, verify_dump_dir
from agledger.verify.dump_batches import batch_chain_key

from .dump_fixtures import (
    KeyMaterial,
    build_cose_sign1,
    build_vault_checkpoint,
    build_vault_entry,
    generate_key,
    stable_uuid_from_string,
)
from .key_statement_helpers import TestKey, make_key, sign_statement
from .test_verify_batched_cadence import leaf_bytes, merkle_path, merkle_root

STATEMENT_CTY = "application/vnd.agledger.key-statement+cbor"
SEAL_CTY = "application/vnd.agledger.history-seal+cbor"
LEAF_FORMAT = "chain-key-uuid16.position-u64be.entry-sha256"
ISS = "https://ledger.example"
PLATFORM = "00000000-0000-0000-0000-000000000000"
SCHEMA = "schema:org-1"

T0 = "2026-01-01T00:00:00.000000Z"
SUCCEEDED = "2026-05-01T00:00:00.000000Z"
RETIRED = "2026-05-02T00:00:00.000000Z"
ENTRIES = 9


def ms(instant: str) -> str:
    return f"{instant[:23]}Z"


def _epoch(instant: str) -> int:
    return int(datetime.fromisoformat(instant).timestamp())


def key_statement(
    kind: str,
    subject: TestKey,
    *,
    signers: list[TestKey],
    activated_at: str,
    created_at: str,
    endorser: TestKey | None = None,
    retired_at: str | None = None,
    history: Any = None,
) -> tuple[dict[str, Any], str]:
    """One vault_key_statements row, its payload signed by each of ``signers``,
    and the payload digest a seal names."""
    subject_map: dict[str, Any] = {
        "kid": subject.kid,
        "spkiSha256": subject.digest,
        "alg": subject.alg,
        "spki": base64.b64decode(subject.public_key),
        "activatedAt": activated_at,
    }
    if retired_at is not None:
        subject_map["retiredAt"] = retired_at
    payload: dict[str, Any] = {"typ": kind, "iss": ISS, "subject": subject_map, "iat": _epoch(created_at)}
    if endorser is not None:
        payload["endorser"] = {"kid": endorser.kid, "spkiSha256": endorser.digest}
    if kind == "closure":
        payload["forced"] = False
    if history is not None:
        payload["history"] = history
    data = cbor2.dumps(payload, canonical=True)
    row = {
        "id": str(uuid.uuid4()),
        "kind": kind,
        "subject_key_id": subject.kid,
        "endorser_key_id": endorser.kid if endorser is not None else None,
        "statement": [base64.b64encode(sign_statement(data, k, cty=STATEMENT_CTY)).decode() for k in signers],
        "created_at": ms(created_at),
    }
    return row, hashlib.sha256(data).hexdigest()


def platform_chain(count: int, key: KeyMaterial) -> list[dict[str, Any]]:
    """``count`` entries of the platform-ops chain (the all-zero record id), signed by ``key``."""
    out: list[dict[str, Any]] = []
    for position in range(1, count + 1):
        previous = out[-1]["payload_hash"] if out else None
        payload = {"n": position}
        envelope = build_cose_sign1(
            kind="record-state",
            key=key,
            sub=PLATFORM,
            iat=1767225600 + position,
            chain_position=position,
            previous_hash=previous,
            subject=[{"name": "record_id", "digest": {"sha256": hashlib.sha256(PLATFORM.encode()).hexdigest()}}],
            predicate={"record_id": PLATFORM, "entry_type": "AUTH_KEY_ROTATED", "payload": payload},
        )
        out.append(
            {
                "id": f"entry-platform-{position}",
                "record_id": PLATFORM,
                "chain_key": PLATFORM,
                "entry_type": "AUTH_KEY_ROTATED",
                "payload": payload,
                "payload_hash": hashlib.sha256(envelope).hexdigest(),
                "previous_hash": previous,
                "chain_position": position,
                "cose_sign1": base64.b64encode(envelope).decode(),
                "signing_key_id": key.key_id,
                "actor_key_id": "11111111-1111-1111-1111-111111111111",
                "actor_role": "agent",
                "actor_owner_id": "22222222-2222-2222-2222-222222222222",
                "created_at": f"2026-02-01T00:00:0{position}.000Z",
            }
        )
    return out


def record_chain(record: str, count: int, key: KeyMaterial, tag: str = "") -> list[dict[str, Any]]:
    """``count`` entries of one record chain; ``tag`` changes what each signs, so two builds of a chain differ."""
    out: list[dict[str, Any]] = []
    for position in range(1, count + 1):
        out.append(
            build_vault_entry(
                record,
                position,
                out[-1]["payload_hash"] if out else None,
                "RECORD_CREATED" if position == 1 else "RECORD_STATE_CHANGE",
                {"r": record, "n": position, "tag": tag},
                key,
                created_at=f"2026-02-02T00:00:0{position}.000Z",
            )
        )
    return out


@dataclass
class SealOpts:
    #: The position the seal names for record A; default its tip (3).
    sealed_at_a: int = 3
    #: Leave these chains (by dump chain key) out of the seal's tree.
    omit: tuple[str, ...] = ()
    #: Write no closure, no seal: the classical key is not retired yet.
    unretired: bool = False


@dataclass
class Built:
    dump: Dump
    classical: TestKey
    classical_material: KeyMaterial
    pq: TestKey
    pin: str
    record_a: str
    record_b: str
    seal_id: str


def sealed(opts: SealOpts | None = None) -> Built:
    """A dump whose entries the Ed25519 key signed: the platform-ops chain (2),
    record A (3, with a checkpoint at 3), record B (2) and one schema chain
    (2). The ML-DSA key succeeded the Ed25519 key, then retired it with a seal
    over all four chains' tips."""
    o = opts or SealOpts()
    material = generate_key()
    classical = material.as_test_key()
    pq = make_key("ML-DSA-87")
    platform = platform_chain(2, material)
    a = record_chain("rec-a", 3, material)
    b = record_chain("rec-b", 2, material)
    schema = [{**e, "chain_key": SCHEMA} for e in record_chain("schema-src", 2, material)]
    record_a, record_b = a[0]["record_id"], b[0]["record_id"]
    checkpoint = build_vault_checkpoint("rec-a", 3, a[2]["payload_hash"], material)

    tips = [
        (PLATFORM, 2, platform[1]["payload_hash"]),
        (record_a, o.sealed_at_a, a[o.sealed_at_a - 1]["payload_hash"]),
        (record_b, 2, b[1]["payload_hash"]),
        (SCHEMA, 2, schema[1]["payload_hash"]),
    ]
    in_tree = sorted(
        ((batch_chain_key(key), position, h) for key, position, h in tips if key not in o.omit),
        key=lambda t: t[0],
    )
    leaves = [leaf_bytes(k, p, h) for k, p, h in in_tree]
    root = merkle_root(leaves)
    seal_id = str(uuid.uuid4())

    genesis, _ = key_statement(
        "genesis", classical, signers=[classical], activated_at=T0, created_at="2026-01-01T00:00:00.000100Z"
    )
    succession, _ = key_statement(
        "succession",
        pq,
        endorser=classical,
        signers=[classical, pq],
        activated_at=SUCCEEDED,
        created_at="2026-05-01T00:00:00.000100Z",
    )
    closure, closure_digest = key_statement(
        "closure",
        classical,
        endorser=pq,
        signers=[pq],
        activated_at=T0,
        retired_at=RETIRED,
        created_at="2026-05-02T00:00:00.000100Z",
        history={"seal": seal_id, "root": root, "treeSize": len(leaves)},
    )
    seal_payload = cbor2.dumps(
        {
            "typ": "history-seal",
            "iss": ISS,
            "seal": seal_id,
            "treeSize": len(leaves),
            "root": root,
            "leaf": LEAF_FORMAT,
            "subject": {
                "kid": classical.kid,
                "spkiSha256": classical.digest,
                "alg": classical.alg,
                "activatedAt": T0,
                "retiredAt": RETIRED,
            },
            "closure": closure_digest,
            "iat": _epoch(RETIRED),
        },
        canonical=True,
    )
    dump = Dump(
        vault_entries=[*platform, *a, *b, *schema],
        vault_checkpoints=[checkpoint],
        signing_keys=[
            {
                "key_id": classical.kid,
                "public_key": classical.public_key,
                "algorithm": "Ed25519",
                "status": "active" if o.unretired else "retired",
                "activated_at": ms(T0),
                "retired_at": None if o.unretired else ms(RETIRED),
                "retired_by": None,
            },
            {
                "key_id": pq.kid,
                "public_key": pq.public_key,
                "algorithm": "ML-DSA-87",
                "status": "active",
                "activated_at": ms(SUCCEEDED),
                "retired_at": None,
                "retired_by": None,
            },
        ],
        key_statements=[genesis, succession] if o.unretired else [genesis, succession, closure],
        org_admin_reads=[],
        org_admin_reads_checkpoints=[],
        history_seals=[]
        if o.unretired
        else [
            {
                "id": seal_id,
                "retired_key_id": classical.kid,
                "signing_key_id": pq.kid,
                "tree_size": len(leaves),
                "root_hash": root.hex(),
                "cose_sign1": base64.b64encode(sign_statement(seal_payload, pq, cty=SEAL_CTY)).decode(),
                "created_at": "2026-05-02T00:00:00.000200Z",
            }
        ],
        history_seal_leaves=[]
        if o.unretired
        else [
            {
                "seal_id": seal_id,
                "leaf_index": i,
                "chain_key": k,
                "chain_position": p,
                "entry_hash": h,
                "audit_path": [x.hex() for x in merkle_path(leaves, i)],
            }
            for i, (k, p, h) in enumerate(in_tree)
        ],
    )
    return Built(dump, classical, material, pq, f"sha256:{pq.digest}", record_a, record_b, seal_id)


def verify(b: Built) -> VerifyReport:
    return verify_dump(b.dump, trust_anchors=[b.pin])


def codes(report: VerifyReport) -> list[str]:
    return [f.code for f in report.vault.failures]


def on_disk(tmp_path: Path, dump: Dump, with_seal_files: bool = True) -> str:
    """Write a dump to a directory the CLI can read, with or without the two seal files."""
    target = tmp_path / "dump"
    target.mkdir()

    def nd(rows: list[Any]) -> str:
        return "".join(json.dumps(r) + "\n" for r in rows)

    files = {
        "audit_vault.ndjson": dump.vault_entries,
        "vault_checkpoints.ndjson": dump.vault_checkpoints,
        "vault_signing_keys.ndjson": dump.signing_keys,
        "vault_key_statements.ndjson": dump.key_statements,
        "org_admin_reads.ndjson": dump.org_admin_reads,
        "org_admin_reads_checkpoints.ndjson": dump.org_admin_reads_checkpoints,
    }
    if with_seal_files:
        files["vault_history_seals.ndjson"] = dump.history_seals
        files["vault_history_seal_leaves.ndjson"] = dump.history_seal_leaves
    for name, rows in files.items():
        (target / name).write_text(nd(rows))
    return str(target)


def _cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    from agledger.verify.cli import run_cli

    code = run_cli(argv)
    return code, capsys.readouterr().out


# --- a dump whose classical entries are held to the history seal ---


def test_reads_trusted_from_the_ml_dsa_pin_every_chain_sealed_under_its_own_chain_key() -> None:
    report = verify(sealed())
    assert report.vault.failures == []
    assert report.key_trust.findings == []
    assert report.verdict == "trusted"
    v = report.vault
    assert (v.sealed_entries, v.unsealed_entries, v.unsealed_keys, v.history_seal_count) == (ENTRIES, 0, [], 1)
    assert v.optional_checks["history_seal"] == "applied"


def test_reads_the_two_files_from_a_dump_directory_and_the_cli_says_how_the_entries_were_sealed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed()
    target = on_disk(tmp_path, b.dump)
    report = verify_dump_dir(target, trust_anchors=[b.pin])
    assert report.verdict == "trusted"
    assert report.vault.sealed_entries == ENTRIES
    code, out = _cli([target, "--trust-anchor", b.pin], capsys)
    assert code == 0
    assert "[PASS]" in out
    assert re.search(
        r"history seal: sealed=9 unsealed=0 seals=1 \(9 signed by an Ed25519, ES256 or ES384 key, each at or below "
        r"its chain's tip",
        out,
    )
    _, out = _cli([target, "--trust-anchor", b.pin, "-f", "json"], capsys)
    vault = json.loads(out)["vault"]
    assert {k: vault[k] for k in ("sealedEntries", "unsealedEntries", "unsealedKeys", "historySealCount")} == {
        "sealedEntries": ENTRIES,
        "unsealedEntries": 0,
        "unsealedKeys": [],
        "historySealCount": 1,
    }


def test_an_entry_above_the_sealed_position_fails_exceeded_and_so_does_a_checkpoint_there() -> None:
    b = sealed(SealOpts(sealed_at_a=2))
    report = verify(b)
    assert report.verdict == "failed"
    exceeded = [f for f in report.vault.failures if f.code == "HISTORY_SEAL_EXCEEDED"]
    assert [(f.scope_id, f.position) for f in exceeded] == [(b.record_a, 3), (b.record_a, 3)]
    assert "Checkpoint at position 3" in exceeded[1].message
    assert set(codes(report)) == {"HISTORY_SEAL_EXCEEDED"}
    assert report.vault.sealed_entries == ENTRIES - 1


def test_a_record_chain_the_seal_has_no_leaf_for_fails_missing_chain() -> None:
    record_b = stable_uuid_from_string("rec-b")
    report = verify(sealed(SealOpts(omit=(record_b,))))
    assert set(codes(report)) == {"HISTORY_SEAL_MISSING_CHAIN"}
    assert {f.scope_id for f in report.vault.failures} == {record_b}


@pytest.mark.parametrize("chain_key", [PLATFORM, SCHEMA], ids=["platform-ops", "schema"])
def test_a_chain_is_looked_up_under_its_own_leaf_with_it_left_out_only_that_chain_fails(chain_key: str) -> None:
    report = verify(sealed(SealOpts(omit=(chain_key,))))
    assert set(codes(report)) == {"HISTORY_SEAL_MISSING_CHAIN"}
    assert {f.scope_id for f in report.vault.failures} == {chain_key}


def test_a_chain_rewritten_and_re_signed_under_the_classical_key_fails() -> None:
    # The sealed tip is not the entry the dump holds.
    b = sealed()
    forged = record_chain("rec-a", 3, b.classical_material, "forged")
    b.dump.vault_entries = [
        forged[e["chain_position"] - 1] if e["record_id"] == b.record_a else e for e in b.dump.vault_entries
    ]
    b.dump.vault_checkpoints = []
    report = verify(b)
    assert report.verdict == "failed"
    assert set(codes(report)) == {"HISTORY_SEAL_INVALID"}
    assert "the entry at that position hashes to" in report.vault.failures[0].message
    assert {f.scope_id for f in report.vault.failures} == {b.record_a}


def _flip(b: Built) -> None:
    raw = bytearray(base64.b64decode(b.dump.history_seals[0]["cose_sign1"]))
    raw[-1] ^= 1
    b.dump.history_seals[0]["cose_sign1"] = base64.b64encode(bytes(raw)).decode()


def _root_hash(b: Built) -> None:
    b.dump.history_seals[0]["root_hash"] = "ee" * 32


def _filed_for_pq(b: Built) -> None:
    b.dump.history_seals[0]["retired_key_id"] = b.pq.kid


@pytest.mark.parametrize("tamper", [_flip, _root_hash, _filed_for_pq], ids=["bit-flipped", "root-hash", "filed-for-another-key"])
def test_a_tampered_seal_fails_every_classical_entry_history_seal_invalid(tamper: Any) -> None:
    b = sealed()
    tamper(b)
    report = verify(b)
    assert report.verdict == "failed"
    assert set(codes(report)) == {"HISTORY_SEAL_INVALID"}
    assert report.vault.sealed_entries == 0


def test_a_leaf_whose_path_does_not_reach_the_signed_root_fails_that_chain() -> None:
    b = sealed()
    leaf = next(row for row in b.dump.history_seal_leaves if row["chain_key"] == b.record_b)
    leaf["audit_path"][0] = "dd" * 32
    report = verify(b)
    assert set(codes(report)) == {"HISTORY_SEAL_INVALID"}
    assert {f.scope_id for f in report.vault.failures} == {b.record_b}


def test_with_no_trust_anchors_nothing_is_held_to_a_seal_even_a_tampered_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed(SealOpts(sealed_at_a=1))
    b.dump.history_seals[0]["root_hash"] = "ee" * 32
    report = verify_dump(b.dump)
    assert report.ok
    assert report.verdict == "unanchored"
    assert report.vault.optional_checks["history_seal"] == "skipped_no_input"
    assert (report.vault.sealed_entries, report.vault.unsealed_entries, report.vault.history_seal_count) == (0, 0, 1)
    _, out = _cli([on_disk(tmp_path, b.dump)], capsys)
    assert "history seal: seals=1 (not checked: no --trust-anchor was given" in out


def test_a_walk_pinned_to_the_classical_key_reaches_no_ml_dsa_key_so_it_is_held_to_no_seal() -> None:
    b = sealed(SealOpts(sealed_at_a=1))
    report = verify_dump(b.dump, trust_anchors=[f"sha256:{b.classical.digest}"])
    assert report.vault.optional_checks["history_seal"] == "skipped_no_input"
    assert report.vault.sealed_entries == 0
    assert "HISTORY_SEAL_EXCEEDED" not in codes(report)


def test_a_pin_on_the_classical_key_from_before_the_move_to_ml_dsa_reads_unanchored_and_names_the_key_to_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed()
    classical_pin = f"sha256:{b.classical.digest}"
    both = verify_dump(b.dump, trust_anchors=[classical_pin, b.pin])
    assert both.verdict == "trusted"
    stale = verify_dump(b.dump, trust_anchors=[classical_pin])
    assert stale.key_trust.successor_pins == [b.pin]
    assert stale.ok is False
    assert stale.pin_predates_successors
    assert stale.verdict == "unanchored"
    target = on_disk(tmp_path, b.dump)
    code, out = _cli([target, "--trust-anchor", classical_pin], capsys)
    assert code == 3
    assert out.splitlines()[0] == "[NOT ANCHORED] AGLedger offline verification (dump)"
    assert "[FAIL]" not in out
    assert "KEY_CLOSURE_INVALID" in out  # still listed, as what the stale pin leads to
    assert "follows from the old pin, as the headline says; not evidence of tampering" in out
    assert f"handed to         : {b.pin} (ML-DSA" in out
    code, out = _cli([target, "--trust-anchor", classical_pin, "-f", "json"], capsys)
    assert code == 3
    parsed = json.loads(out)
    assert (parsed["verdict"], parsed["ok"]) == ("unanchored", False)
    assert parsed["keyTrust"]["successorPins"] == [b.pin]
    code, _ = _cli([target, "--trust-anchor", classical_pin, "--trust-anchor", b.pin], capsys)
    assert code == 0


def test_a_stale_pin_does_not_excuse_anything_else_on_a_dump(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    b = sealed()
    b.dump.vault_entries[0]["payload_hash"] = "cc" * 32
    classical_pin = f"sha256:{b.classical.digest}"
    report = verify_dump(b.dump, trust_anchors=[classical_pin])
    assert report.key_trust.successor_pins == [b.pin]
    assert not report.pin_predates_successors
    assert report.verdict == "failed"
    code, _ = _cli([on_disk(tmp_path, b.dump), "--trust-anchor", classical_pin], capsys)
    assert code == 1


# --- a classical key no seal covers ---


def test_an_unsealed_key_leaves_its_entries_valid_never_trusted_and_says_what_seals_it() -> None:
    b = sealed(SealOpts(unretired=True))
    report = verify(b)
    assert report.ok
    assert report.vault.failures == []
    assert report.verdict == "unanchored"
    assert report.vault.sealed_entries == 0
    assert report.vault.unsealed_entries == ENTRIES
    assert len(report.vault.unsealed_keys) == 1
    assert report.vault.unsealed_keys[0].key_id == b.classical.kid
    assert "Retire it on the Server" in report.vault.unsealed_keys[0].detail


def test_an_unsealed_dump_exits_as_a_pinned_unanchored_dump_does_and_never_reads_trusted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = sealed(SealOpts(unretired=True))
    target = on_disk(tmp_path, b.dump)
    code, out = _cli([target, "--trust-anchor", b.pin], capsys)
    assert code == 3
    assert "[VERIFIED, NOT ANCHORED]" in out
    assert "[PASS]" not in out
    assert f"unsealed key {b.classical.kid}: " in out
    assert re.search(r"history seal: sealed=0 unsealed=9 seals=0 \(9 signed by a key no seal covers", out)
    _, out = _cli([target, "--trust-anchor", b.pin, "-f", "json"], capsys)
    parsed = json.loads(out)
    assert parsed["verdict"] == "unanchored"
    assert [k["keyId"] for k in parsed["vault"]["unsealedKeys"]] == [b.classical.kid]


def test_a_dump_with_the_two_seal_files_left_out_reads_unsealed_not_trusted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Leaving them out switches nothing off.
    b = sealed()
    target = on_disk(tmp_path, b.dump, with_seal_files=False)
    report = verify_dump_dir(target, trust_anchors=[b.pin])
    assert report.ok
    assert report.verdict == "unanchored"
    v = report.vault
    assert (v.sealed_entries, v.unsealed_entries, v.history_seal_count) == (0, ENTRIES, 0)
    assert "no history seal written at or after" in v.unsealed_keys[0].detail
    code, out = _cli([target, "--trust-anchor", b.pin], capsys)
    assert code == 3
    assert "take the dump again with vault_history_seals.ndjson and vault_history_seal_leaves.ndjson" in out

