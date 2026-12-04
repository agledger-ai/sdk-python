"""A dump from a Server that took the FIPS route: its Ed25519 vault key handed
over to an ES384 key in a succession both signed, and the ES384 key retired
it with a closure. Every entry is signed under the Ed25519 key."""

from __future__ import annotations

import json
from pathlib import Path

from agledger.verify import Dump

from .dump_fixtures import generate_key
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


def fips_route_dump() -> tuple[Dump, TestKey, TestKey]:
    """Returns (dump, ed25519, es384)."""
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
    dump = Dump(
        vault_entries=[*platform_chain(2, material), *record_chain("rec-a", 3, material)],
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
        ],
        key_statements=[genesis, succession, closure],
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
