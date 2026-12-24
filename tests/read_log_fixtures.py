"""The read log as the API serves it, built from what a Server 3.0.0 wrote: a
dump vector's ``org_admin_reads`` rows and ``org_admin_reads_checkpoints``
row, and its signing key with the genesis statement it signed, mapped to the
documents ``GET /v1/audit/org-reads``, ``GET .../checkpoints/{id}``,
``GET .../checkpoints/{id}/proof`` and ``GET /v1/verification-keys`` serve.
The test-key variants decode those envelopes, edit them, and sign them again
in the Server's shapes. A port of verify-core's ``read-log-fixtures.ts``."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agledger.verify.key_statements import rfc3339_ms

from .key_statement_helpers import (
    T0,
    Alg,
    TestKey,
    make_key,
    ms,
    pub,
    raw_sign,
    statement,
)

DUMP = Path(__file__).parent / "fixtures" / "server-3.0.0" / "dump"
PLATFORM_SENTINEL = "00000000-0000-0000-0000-000000000000"
UNSIGNED_KID = "0000000000000000"
_COSE_ALG = {"Ed25519": -8, "ES256": -7, "ES384": -35, "ES512": -36, "ML-DSA-65": -49, "ML-DSA-87": -50}


def fixed_key(alg: Alg, seed: str) -> TestKey:
    """A key derived from ``seed``, so a regenerated fixture keeps its keys:
    Ed25519 and ES256 only (an ML-DSA key is made fresh)."""
    digest = hashlib.sha256(f"read-log-parity-{seed}".encode()).digest()
    if alg == "Ed25519":
        private: Any = Ed25519PrivateKey.from_private_bytes(digest)
    elif alg == "ES256":
        private = ec.derive_private_key(int.from_bytes(digest, "big") % (2**255), ec.SECP256R1())
    else:
        return make_key(alg)
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    spki_digest = hashlib.sha256(der).hexdigest()
    return TestKey(private, base64.b64encode(der).decode(), spki_digest, spki_digest[:16], alg)


def iso_ms(ms_value: int) -> str:
    """``new Date(ms).toISOString()``."""
    return datetime.fromtimestamp(ms_value / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms_value % 1000:03d}Z"


def _parse_ms(instant: str) -> int:
    value = rfc3339_ms(instant)
    assert value is not None, instant
    return value


def _rows(vector: str, file: str) -> list[dict[str, Any]]:
    text = (DUMP / vector / file).read_text()
    return [json.loads(line) for line in text.split("\n") if line.strip()]


def entry_of(row: dict[str, Any]) -> dict[str, Any]:
    """A dump row as ``GET /v1/audit/org-reads`` serves it."""
    iss, sub = row.get("actor_oidc_iss"), row.get("actor_oidc_sub")
    return {
        "id": row["id"],
        "orgId": row["org_id"],
        "leafIndex": row["leaf_index"],
        "leafHash": row["leaf_hash"],
        "recordId": row["record_id"],
        "callerKeyId": None if row["caller_key_id"] == PLATFORM_SENTINEL else row["caller_key_id"],
        "callerOidc": {"iss": iss, "sub": sub} if iss is not None and sub is not None else None,
        "filterApplied": row["filter_applied"],
        "readContext": row["read_context"],
        "exportBatchId": row["export_batch_id"],
        "readAt": row["read_at"],
    }


def checkpoint_of(row: dict[str, Any]) -> dict[str, Any]:
    """A dump checkpoint row as ``GET /v1/audit/org-reads/checkpoints/{id}`` serves it."""
    return {
        "id": row["id"],
        "orgId": row["org_id"],
        "treeSize": row["tree_size"],
        "rootHash": row["root_hash"],
        "checkpointAt": row["checkpoint_at"],
        "logId": row["log_id"],
        "coseSign1Base64": row["cose_sign1"],
        "signingKeyId": row.get("signing_key_id"),
        "witnessSignature": row.get("witness_signature"),
        "witnessKeyId": row.get("witness_key_id"),
        "witnessCosignedAt": row.get("witness_cosigned_at"),
    }


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _subtree_root(hashes: list[bytes]) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    k = _split(len(hashes))
    return _node(_subtree_root(hashes[:k]), _subtree_root(hashes[k:]))


def _path_of(hashes: list[bytes], m: int) -> list[bytes]:
    if len(hashes) == 1:
        return []
    k = _split(len(hashes))
    if m < k:
        return [*_path_of(hashes[:k], m), _subtree_root(hashes[k:])]
    return [*_path_of(hashes[k:], m - k), _subtree_root(hashes[:k])]


def proof_of(leaf_hashes: list[str], m: int) -> dict[str, Any]:
    """``GET .../checkpoints/{id}/proof?leaf=<m>`` over these leaf hashes, built from RFC 9162 here."""
    leaves = [bytes.fromhex(h) for h in leaf_hashes]
    return {
        "leafIndex": m,
        "leafHash": leaf_hashes[m],
        "treeSize": len(leaf_hashes),
        "rootHash": _subtree_root(leaves).hex(),
        "path": [b.hex() for b in _path_of(leaves, m)],
    }


def root_of(hashes: list[str]) -> str:
    """The tree root over leaf hashes, from RFC 9162 here."""
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    return _subtree_root([bytes.fromhex(h) for h in hashes]).hex()


@dataclass
class ServerReadLog:
    dump_rows: list[dict[str, Any]]
    entries: list[dict[str, Any]]
    checkpoints: list[dict[str, Any]]
    keys: dict[str, Any]
    pin: str


def server_read_log(vector: str = "valid") -> ServerReadLog:
    """What a Server 3.0.0 served for one dump vector's read log, and its key document.
    Raises ``FileNotFoundError`` when the vector has no read log."""
    dump_rows = _rows(vector, "org_admin_reads.ndjson")
    checkpoints = [checkpoint_of(r) for r in _rows(vector, "org_admin_reads_checkpoints.ndjson")]
    statements = _rows(vector, "vault_key_statements.ndjson")
    key_rows = _rows(vector, "vault_signing_keys.ndjson")
    keys = {
        "data": [
            {
                "keyId": k["key_id"],
                "publicKey": k["public_key"],
                "algorithm": k["algorithm"],
                "status": k["status"],
                "activatedAt": k["activated_at"],
                "retiredAt": k["retired_at"],
                "statements": [
                    {"kind": s["kind"], "cose": s["statement"]} for s in statements if s["subject_key_id"] == k["key_id"]
                ],
            }
            for k in key_rows
        ],
        "keyStatementFormat": "application/vnd.agledger.key-statement+cbor",
    }
    genesis = next(s for s in statements if s["kind"] == "genesis")
    root = next(k for k in key_rows if k["key_id"] == genesis["subject_key_id"])
    pin = f"sha256:{hashlib.sha256(base64.b64decode(root['public_key'])).hexdigest()}"
    return ServerReadLog(dump_rows, [entry_of(r) for r in dump_rows], checkpoints, keys, pin)


def _decoded(b64: str) -> tuple[dict[Any, Any], dict[str, Any]]:
    tagged: Any = cbor2.loads(base64.b64decode(b64))
    prot, _unprot, payload, _sig = tagged.value
    return cbor2.loads(prot), cbor2.loads(payload)


def signed_envelope(key: TestKey, header: dict[Any, Any], stmt: dict[str, Any], kid: str | None = None) -> bytes:
    """Sign ``header`` over ``stmt`` with ``key``, kid set to ``kid`` (default the key's own)."""
    header[1] = _COSE_ALG[key.alg]
    header[4] = bytes.fromhex(kid if kid is not None else key.kid)
    prot = cbor2.dumps(header, canonical=True)
    payload = cbor2.dumps(stmt, canonical=True)
    tbs = cbor2.dumps(["Signature1", prot, b"", payload], canonical=True)
    return cbor2.dumps(cbor2.CBORTag(18, [prot, {}, payload, raw_sign(key, tbs)]), canonical=True)


def _uuid_bytes(uuid: str) -> bytes:
    return bytes.fromhex(uuid.replace("-", ""))


def _leaf_hash_of(envelope: bytes) -> str:
    return hashlib.sha256(b"\x00" + envelope).hexdigest()


REAL = server_read_log()
ORG: str = REAL.checkpoints[0]["orgId"]
#: The real checkpoint's time: 2026-12-03, after T0.
CHECKPOINT_AT: str = REAL.checkpoints[0]["checkpointAt"]


def leaves_under(key: TestKey, n: int, shift_seconds: int = 0) -> list[dict[str, Any]]:
    """``n`` read-log leaves signed by ``key``, written the way the Server
    writes them (the real leaf envelope with position, previous hash, record
    and time set), as dump rows."""
    template = REAL.dump_rows[0]
    out: list[dict[str, Any]] = []
    prev: str | None = None
    for i in range(n):
        header, stmt = _decoded(template["cose_sign1"])
        record_id = f"13c0d09f-e5f4-4543-9481-{i:012d}"
        read_at = iso_ms(_parse_ms(template["read_at"]) + (i + shift_seconds) * 1000)
        cwt = header[15]
        cwt[2] = record_id
        cwt[6] = _parse_ms(read_at) // 1000
        header[-65537] = {1: i + 1, 2: None if prev is None else bytes.fromhex(prev)}
        stmt["subject"] = [{"name": "record_id", "digest": {"sha256": hashlib.sha256(_uuid_bytes(record_id)).digest()}}]
        stmt["predicate"]["record_id"] = record_id
        envelope = signed_envelope(key, header, stmt)
        leaf_hash = _leaf_hash_of(envelope)
        out.append(
            {
                **template,
                "id": f"08e2bd16-dab9-48b0-a0b4-{i:012d}",
                "record_id": record_id,
                "read_at": read_at,
                "leaf_index": i,
                "leaf_hash": leaf_hash,
                "cose_sign1": base64.b64encode(envelope).decode(),
            }
        )
        prev = leaf_hash
    return out


def agent_reader_leaf(key: TestKey, row: dict[str, Any], agent_id: str) -> dict[str, Any]:
    """``row`` as an agent reader's leaf: the signed actor is the agent's key
    with the agent as its owner, the way the Server signs a read by a permit's
    approver. The row keeps its org."""
    header, stmt = _decoded(row["cose_sign1"])
    actor = header[15][-65539]
    actor[2] = "agent"
    actor[3] = _uuid_bytes(agent_id)
    envelope = signed_envelope(key, header, stmt)
    return {**row, "leaf_hash": _leaf_hash_of(envelope), "cose_sign1": base64.b64encode(envelope).decode()}


def checkpoint_under(
    key: TestKey,
    *,
    tree_size: int,
    root_hash: str,
    iat: int | None = None,
    kid: str | None = None,
    id: str | None = None,
) -> dict[str, Any]:
    """A tree head over ``tree_size`` leaves with root ``root_hash``, signed by ``key``, as the Server writes one."""
    real = REAL.checkpoints[0]
    header, stmt = _decoded(real["coseSign1Base64"])
    signed_iat = iat if iat is not None else _parse_ms(real["checkpointAt"]) // 1000
    header[15][6] = signed_iat
    header[-65537] = {1: tree_size, 2: None}
    stmt["subject"] = [{"name": "org_admin_reads_root", "digest": {"sha256": bytes.fromhex(root_hash)}}]
    stmt["predicate"] = {
        "count": tree_size,
        "range": {"end": tree_size - 1 if tree_size > 0 else 0, "start": 0},
        "chain_tip_hash": f"sha256:{root_hash}",
    }
    envelope = signed_envelope(key, header, stmt, kid if kid is not None else key.kid)
    return {
        **real,
        "id": id if id is not None else real["id"],
        "treeSize": tree_size,
        "rootHash": root_hash,
        "checkpointAt": iso_ms(signed_iat * 1000 + 645),
        "coseSign1Base64": base64.b64encode(envelope).decode(),
        "signingKeyId": kid if kid is not None else key.kid,
    }


def key_document(entries: list[tuple[TestKey, str, str | None, list[Any]]]) -> dict[str, Any]:
    """A ``/v1/verification-keys`` document for keys admitted by these statements:
    each entry is ``(key, activated_at, retired_at, statements)``."""
    return {
        "data": [
            {
                "keyId": key.kid,
                "publicKey": key.public_key,
                "algorithm": key.alg,
                "status": "retired" if retired else "active",
                "activatedAt": ms(activated),
                "retiredAt": ms(retired) if retired else None,
                "statements": [pub(s, None) for s in statements],
            }
            for key, activated, retired, statements in entries
        ]
    }


@dataclass
class ReadLog:
    key: TestKey
    rows: list[dict[str, Any]]
    entries: list[dict[str, Any]]
    checkpoint: dict[str, Any]
    keys: dict[str, Any]
    pin: str
    hashes: list[str]


def make_log(n: int = 5, key: TestKey | None = None) -> ReadLog:
    """A log of ``n`` leaves under ``key`` (a fresh Ed25519 key by default),
    its tree head, its key document and pin."""
    key = key or make_key()
    genesis = statement("genesis", key, signers=[key], activated_at=T0)
    rows = leaves_under(key, n)
    hashes = [r["leaf_hash"] for r in rows]
    return ReadLog(
        key,
        rows,
        [entry_of(r) for r in rows],
        checkpoint_under(key, tree_size=n, root_hash=root_of(hashes)),
        key_document([(key, T0, None, [genesis])]),
        f"sha256:{key.digest}",
        hashes,
    )

