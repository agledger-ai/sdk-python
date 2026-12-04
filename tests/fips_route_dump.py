"""A dump from a Server that took the FIPS route: its Ed25519 vault key handed
over to an ES384 key in a succession both signed, and the ES384 key retired
it with a closure. Every entry is signed under the Ed25519 key."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from agledger.verify import Dump

from .dump_fixtures import build_vault_entry, generate_key
from .key_statement_helpers import TestKey, make_key
from .test_verify_dump_history_seal import (
    RETIRED,
    SUCCEEDED,
    T0,
    key_statement,
    ms,
    platform_chain,
    record_chain,
)


def fips_route_dump(*, forged: bool = False) -> tuple[Dump, TestKey, TestKey]:
    """Returns (dump, ed25519, es384). With ``forged``, an attacker has added
    a key row for an ES384 key of their own, a succession admitting it whose
    Ed25519 endorsement is 64 random bytes (their own half is genuine), and a
    record they signed under it."""
    material = generate_key()
    ed25519 = material.as_test_key()
    es384 = make_key("ES384")
    genesis, _ = key_statement(
        "genesis", ed25519, signers=[ed25519], activated_at=T0, created_at="2026-01-01T00:00:00.000100Z"
    )
    succession, _ = key_statement(
        "succession",
        es384,
        endorser=ed25519,
        signers=[ed25519, es384],
        activated_at=SUCCEEDED,
        created_at="2026-05-01T00:00:00.000100Z",
    )
    closure, _ = key_statement(
        "closure",
        ed25519,
        endorser=es384,
        signers=[es384],
        activated_at=T0,
        retired_at=RETIRED,
        created_at="2026-05-02T00:00:00.000100Z",
    )
    attacker_rows: list[dict[str, object]] = []
    attacker_statements: list[dict[str, object]] = []
    attacker_entries: list[dict[str, object]] = []
    if forged:
        attacker = make_key("ES384")
        forged_succession, _ = key_statement(
            "succession",
            attacker,
            endorser=replace(ed25519, opaque=True),
            signers=[replace(ed25519, opaque=True), attacker],
            activated_at=T0,
            created_at="2026-01-15T00:00:00.000100Z",
        )
        attacker_statements.append(forged_succession)
        attacker_rows.append(
            {
                "key_id": attacker.kid,
                "public_key": attacker.public_key,
                "algorithm": "ES384",
                "status": "active",
                "activated_at": ms(T0),
                "retired_at": None,
                "retired_by": None,
            }
        )
        for position in (1, 2):
            attacker_entries.append(
                build_vault_entry(
                    "rec-invented",
                    position,
                    attacker_entries[-1]["payload_hash"] if attacker_entries else None,  # type: ignore[arg-type]
                    "RECORD_CREATED" if position == 1 else "RECORD_STATE_CHANGE",
                    {"r": "rec-invented", "n": position},
                    attacker,
                    created_at=f"2026-02-03T00:00:0{position}.000Z",
                )
            )
    dump = Dump(
        vault_entries=[*platform_chain(2, material), *record_chain("rec-a", 3, material), *attacker_entries],
        vault_checkpoints=[],
        signing_keys=[
            {
                "key_id": ed25519.kid,
                "public_key": ed25519.public_key,
                "algorithm": "Ed25519",
                "status": "retired",
                "activated_at": ms(T0),
                "retired_at": ms(RETIRED),
                "retired_by": None,
            },
            {
                "key_id": es384.kid,
                "public_key": es384.public_key,
                "algorithm": "ES384",
                "status": "active",
                "activated_at": ms(SUCCEEDED),
                "retired_at": None,
                "retired_by": None,
            },
            *attacker_rows,
        ],
        key_statements=[genesis, succession, closure, *attacker_statements],
        org_admin_reads=[],
        org_admin_reads_checkpoints=[],
    )
    return dump, ed25519, es384


def write_dump_dir(dump: Dump, directory: Path) -> Path:
    """``dump`` as the directory of NDJSON files the CLI reads."""
    tables = {
        "audit_vault.ndjson": dump.vault_entries,
        "vault_signing_keys.ndjson": dump.signing_keys,
        "vault_checkpoints.ndjson": dump.vault_checkpoints,
        "org_admin_reads.ndjson": dump.org_admin_reads,
        "org_admin_reads_checkpoints.ndjson": dump.org_admin_reads_checkpoints,
        "vault_key_statements.ndjson": dump.key_statements,
    }
    for name, rows in tables.items():
        (directory / name).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return directory
