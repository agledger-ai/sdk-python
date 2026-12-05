"""Anchor documents, checkpoint envelopes and RESTORE_EPOCH acknowledgements
built from envelopes the Server signed (a dump vector's checkpoint row and its
first platform-ops entry), edited and re-signed under test keys, in the
shapes the Server writes them. Mirrors verify-core's anchor fixtures."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import cbor2

from .key_statement_helpers import (  # pyright: ignore[reportPrivateUsage]
    _STATEMENT_ALG,
    SERVER_3,
    TestKey,
    raw_sign,
    resigned_under,
)

DUMP = SERVER_3 / "dump"
PLATFORM_OPS = "00000000-0000-0000-0000-000000000000"
#: ``exportMetadata.checkpointEvidence.anchorsJudgedThroughIat`` of the corpus export.
JUDGED_THROUGH = 1796285503


def _first_row(directory: str, file: str) -> dict[str, Any]:
    text = (DUMP / directory / file).read_text()
    return json.loads(next(line for line in text.split("\n") if line.strip()))


CHECKPOINT_ROW = _first_row("valid", "vault_checkpoints.ndjson")
PLATFORM_ROW = _first_row("valid-identity", "audit_vault.ndjson")


def iso(seconds: float) -> str:
    """``new Date(seconds * 1000).toISOString()``."""
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{round(seconds * 1000) % 1000:03d}Z"


def epoch(instant: str) -> int:
    """``Date.parse(instant) / 1000`` for a whole-second instant."""
    return int(datetime.fromisoformat(instant).timestamp())


def _uuid_bytes(value: str) -> bytes:
    return bytes.fromhex(value.replace("-", ""))


def _decoded(row: dict[str, Any]) -> tuple[dict[int, Any], dict[str, Any]]:
    tagged: Any = cbor2.loads(base64.b64decode(row["cose_sign1"]))
    protected, _unprotected, payload, _sig = tagged.value
    return cbor2.loads(protected), cbor2.loads(payload)


def _signed(key: TestKey, header: dict[int, Any], statement: dict[str, Any]) -> str:
    header[1] = _STATEMENT_ALG[key.alg]
    protected = cbor2.dumps(header, canonical=True)
    payload = cbor2.dumps(statement, canonical=True)
    signature = raw_sign(key, cbor2.dumps(["Signature1", protected, b"", payload], canonical=True))
    env = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)
    return base64.b64encode(env).decode()


@dataclass(frozen=True)
class CheckpointSpec:
    chain_key: str
    position: int
    #: Hex payloadHash of the entry at ``position``.
    tip: str
    iat: int
    #: Signed kid in place of the key's (hex); ``0000000000000000`` is the unsigned kid.
    kid: str | None = None
    count: int | None = None


def checkpoint_envelope(key: TestKey, spec: CheckpointSpec) -> str:
    """A vault checkpoint envelope over ``spec``, signed by ``key``."""
    header, statement = _decoded(CHECKPOINT_ROW)
    header[4] = bytes.fromhex(spec.kid or key.kid)
    cwt = header[15]
    cwt[2] = spec.chain_key
    cwt[6] = spec.iat
    header[-65537] = {1: spec.position, 2: None}
    statement["subject"] = [{"name": "record_id", "digest": {"sha256": hashlib.sha256(_uuid_bytes(spec.chain_key)).digest()}}]
    statement["predicate"] = {
        "count": spec.count if spec.count is not None else spec.position,
        "range": {"end": spec.position, "start": 1},
        "chain_tip_hash": f"sha256:{spec.tip}",
    }
    return _signed(key, header, statement)


def anchor_document(key: TestKey, spec: CheckpointSpec, instance_id: str = "default") -> dict[str, Any]:
    """An anchor document as the Server writes it to ``vault-anchors/<instanceId>/<chainKey>/<P>.json``."""
    return {
        "version": 2,
        "instanceId": instance_id,
        "recordId": spec.chain_key,
        "chainPosition": spec.position,
        "payloadHash": spec.tip,
        "coseSign1": checkpoint_envelope(key, spec),
        "signingKeyId": spec.kid or key.kid,
        "anchoredAt": iso(spec.iat + 2),
    }


def object_key_of(spec: CheckpointSpec, instance_id: str = "default") -> str:
    return f"vault-anchors/{instance_id}/{spec.chain_key}/{spec.position}.json"


@dataclass(frozen=True)
class EpochSpec:
    #: Position on the platform-ops chain.
    position: int
    iat: int
    covered_findings: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    #: Hex payloadHash of the platform-ops entry before it, or None.
    previous: str | None = None


def epoch_payload(spec: EpochSpec, acknowledged_by: str) -> dict[str, Any]:
    """The signed payload of an acknowledgement RESTORE_EPOCH."""
    return {
        "reason": "rewind_acknowledged",
        "detectedAt": iso(spec.iat - 600),
        "evidence": {"source": "anchor_verify"},
        "acknowledgedBy": acknowledged_by,
        "scittTreeSizes": [],
        "coveredFindings": spec.covered_findings,
    }


def restore_epoch_envelope(
    key: TestKey, spec: EpochSpec, acknowledged_by: str | None = None
) -> tuple[str, dict[str, Any]]:
    """A RESTORE_EPOCH entry envelope on the platform-ops chain acknowledging
    ``spec.covered_findings``, signed by ``key``: (coseSign1, payload)."""
    by = acknowledged_by or str(uuid.uuid5(uuid.NAMESPACE_URL, f"acknowledged-by {spec.position} {spec.iat}"))
    header, statement = _decoded(PLATFORM_ROW)
    header[4] = bytes.fromhex(key.kid)
    cwt = header[15]
    cwt[6] = spec.iat
    cwt[-65539][1] = _uuid_bytes(by)
    header[-65537] = {1: spec.position, 2: bytes.fromhex(spec.previous) if spec.previous else None}
    payload = epoch_payload(spec, by)
    statement["predicate"] = {"payload": payload, "record_id": PLATFORM_OPS, "entry_type": "RESTORE_EPOCH"}
    return _signed(key, header, statement), payload


def acknowledged_rewind(key: TestKey, spec: EpochSpec, chain_key: str) -> dict[str, Any]:
    """One ``checkpointEvidence.acknowledgedRewinds`` item for ``chain_key``, as the export lists it."""
    cose, _payload = restore_epoch_envelope(key, spec)
    return {
        "entryId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"acknowledgement {spec.position} {spec.iat} {chain_key}")),
        "chainPosition": spec.position,
        "createdAt": iso(spec.iat + 0.12),
        "signingKeyId": key.kid,
        "coseSign1": cose,
        "coveredRanges": [
            {"lo": f["lo"], "hi": f["hi"], "finding": f["finding"]}
            for f in spec.covered_findings
            if f["recordId"] == chain_key
        ],
    }


def export_under(key: TestKey) -> dict[str, Any]:
    """The corpus export's chain (3 entries) re-signed under ``key``, with ``key`` its only published key and no window."""
    exp = resigned_under(key)
    exp["exportMetadata"]["signingPublicKeys"] = {key.kid: key.public_key}
    exp["exportMetadata"].pop("signingKeyWindows", None)
    exp["exportMetadata"].pop("signingKeyStatements", None)
    return exp


def fresh(exp: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(exp)


def flip_last_byte(cose_b64: str) -> str:
    b = bytearray(base64.b64decode(cose_b64))
    b[-1] ^= 1
    return base64.b64encode(bytes(b)).decode()

