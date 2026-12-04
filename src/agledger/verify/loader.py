"""NDJSON dump-directory loader. Reads the six expected files, and the two
batch files and the two history-seal files when present, and returns a typed :class:`Dump`. A missing file raises :class:`DumpLoadError` rather than
producing a silent empty array: a verifier that reports OK on a half-empty dump
is the wrong default. Mirrors the TS ``loader.ts``.

Row shapes are NOT validated beyond JSON parsing: the verifier itself catches
semantic problems, so schema-level pickiness here would just duplicate the chain
checks.
"""

from __future__ import annotations

import json
import os
from typing import Any

from agledger.verify.types import Dump, DumpRow


class DumpLoadError(Exception):
    """A dump directory is missing a required file or carries malformed NDJSON.

    Distinct from a verification failure: this is an input/IO problem (the CLI
    maps it to exit code 2), not evidence of tamper.
    """


#: The six required files, in (attribute, filename) form. API 2.0 dumps always
#: write ``vault_key_statements.ndjson``; the trust walk reads it.
DEFAULT_FILENAMES: dict[str, str] = {
    "vault_entries": "audit_vault.ndjson",
    "vault_checkpoints": "vault_checkpoints.ndjson",
    "signing_keys": "vault_signing_keys.ndjson",
    "org_admin_reads": "org_admin_reads.ndjson",
    "org_admin_reads_checkpoints": "org_admin_reads_checkpoints.ndjson",
    "key_statements": "vault_key_statements.ndjson",
}

#: The two files only a Server on the batched signing cadence writes, read
#: when present. Kept out of :data:`DEFAULT_FILENAMES`, which lists the files
#: every dump has.
BATCH_FILENAMES: dict[str, str] = {
    "batch_heads": "vault_batch_heads.ndjson",
    "batch_leaves": "vault_batch_leaves.ndjson",
}

#: The two files a Server writes once it has retired a classical key from a
#: process that signs with ML-DSA, read when present.
HISTORY_SEAL_FILENAMES: dict[str, str] = {
    "history_seals": "vault_history_seals.ndjson",
    "history_seal_leaves": "vault_history_seal_leaves.ndjson",
}


def _read_optional_ndjson(dump_dir: str, name: str) -> list[DumpRow]:
    """A file a dump may leave out, or no rows when the dump has none."""
    path = os.path.join(dump_dir, name)
    return _read_ndjson(path) if os.path.exists(path) else []


def _read_ndjson(path: str) -> list[DumpRow]:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except FileNotFoundError as err:
        raise DumpLoadError(f"Required dump file not found: {path}") from err

    out: list[DumpRow] = []
    for i, line in enumerate(raw.split("\n")):
        if not line.strip():
            continue
        try:
            parsed: Any = json.loads(line)
        except json.JSONDecodeError as err:
            raise DumpLoadError(f"Invalid JSON on line {i + 1} of {path}: {err}") from err
        out.append(parsed)
    return out


def load_dump(dump_dir: str, filenames: dict[str, str] = DEFAULT_FILENAMES) -> Dump:
    """Load a six-file NDJSON dump directory into a :class:`Dump`, with
    ``vault_batch_heads.ndjson`` and ``vault_batch_leaves.ndjson`` when the
    directory has them (``filenames`` may rename them under ``batch_heads``
    and ``batch_leaves``), and likewise ``vault_history_seals.ndjson`` and
    ``vault_history_seal_leaves.ndjson`` (``history_seals`` and
    ``history_seal_leaves``).

    :raises DumpLoadError: if a required file is missing or a line is malformed.
    """
    return Dump(
        vault_entries=_read_ndjson(os.path.join(dump_dir, filenames["vault_entries"])),
        vault_checkpoints=_read_ndjson(os.path.join(dump_dir, filenames["vault_checkpoints"])),
        signing_keys=_read_ndjson(os.path.join(dump_dir, filenames["signing_keys"])),
        org_admin_reads=_read_ndjson(os.path.join(dump_dir, filenames["org_admin_reads"])),
        org_admin_reads_checkpoints=_read_ndjson(
            os.path.join(dump_dir, filenames["org_admin_reads_checkpoints"])
        ),
        key_statements=_read_ndjson(os.path.join(dump_dir, filenames["key_statements"])),
        batch_heads=_read_optional_ndjson(dump_dir, filenames.get("batch_heads", BATCH_FILENAMES["batch_heads"])),
        batch_leaves=_read_optional_ndjson(dump_dir, filenames.get("batch_leaves", BATCH_FILENAMES["batch_leaves"])),
        history_seals=_read_optional_ndjson(
            dump_dir, filenames.get("history_seals", HISTORY_SEAL_FILENAMES["history_seals"])
        ),
        history_seal_leaves=_read_optional_ndjson(
            dump_dir, filenames.get("history_seal_leaves", HISTORY_SEAL_FILENAMES["history_seal_leaves"])
        ),
    )
