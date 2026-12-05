"""The org-read log on the command line: a signed tree head, an inclusion proof
against one, or pages of the listings walked together. Detected by document
kind (:func:`~agledger.verify.org_read_document_kind`) before any other input
kind is tried, and verified by :func:`~agledger.verify.verify_org_read_checkpoint`,
:func:`~agledger.verify.verify_org_read_proof` and
:func:`~agledger.verify.verify_org_read_log`. The flags, refusals, report
words, JSON and exit codes are ``@agledger/verify``'s; the key anchoring lines
are this verifier's own layout, as in every other report."""

from __future__ import annotations

import dataclasses
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar, cast

from agledger.verify.cli import (
    _cannot_verify,  # pyright: ignore[reportPrivateUsage]
    _consequence_mark,  # pyright: ignore[reportPrivateUsage]
    _exit_code_for,  # pyright: ignore[reportPrivateUsage]
    _flag_wording,  # pyright: ignore[reportPrivateUsage]
    _fs_message,  # pyright: ignore[reportPrivateUsage]
    _key_trust_lines,  # pyright: ignore[reportPrivateUsage]
    _key_trust_with_flags,  # pyright: ignore[reportPrivateUsage]
    _wrapped,  # pyright: ignore[reportPrivateUsage]
    headline,
)
from agledger.verify.read_log import (
    OrgReadCheckpointReport,
    OrgReadCosignerKey,
    OrgReadDocumentKind,
    OrgReadFinding,
    VerifyOrgReadCheckpointResult,
    VerifyOrgReadLogResult,
    VerifyOrgReadProofResult,
    org_read_document_kind,
    verify_org_read_checkpoint,
    verify_org_read_log,
    verify_org_read_proof,
)
from agledger.verify.verify_export import strict_eq

if TYPE_CHECKING:
    from agledger.verify.cli import ParsedArgs
    from agledger.verify.key_statements import DistrustedKey

_Result = VerifyOrgReadCheckpointResult | VerifyOrgReadProofResult | VerifyOrgReadLogResult
_R = TypeVar("_R", VerifyOrgReadCheckpointResult, VerifyOrgReadProofResult, VerifyOrgReadLogResult)


@dataclass(frozen=True)
class ReadLogFile:
    """One positional file, parsed, with the read-log document it holds."""

    path: str
    kind: OrgReadDocumentKind
    value: Any


def read_log_files(targets: Sequence[str]) -> list[ReadLogFile] | None:
    """The positional files as read-log documents, or None when any of them is
    not one (a directory, an NDJSON page, an /audit-export), so the caller
    tries the other input kinds as before."""
    out: list[ReadLogFile] = []
    for path in targets:
        try:
            if not os.path.exists(path) or os.path.isdir(path):
                return None
            with open(path, encoding="utf-8") as fh:
                value: Any = json.load(fh)
        except (OSError, ValueError):
            return None
        kind = org_read_document_kind(value)
        if kind is None:
            return None
        out.append(ReadLogFile(path, kind, value))
    return out or None


_COSIGN_KEY_SHAPE = (
    "Each --cosign-key is <witnessKeyId>=<key>: the witnessKeyId the tree head carries, then the witness "
    "public key as base64 SPKI DER (Ed25519, ECDSA P-256 or P-384, or ML-DSA)."
)


def parse_cosign_keys(values: Sequence[str]) -> list[OrgReadCosignerKey] | str:
    """``--cosign-key`` values as witness keys, or the usage-error message."""
    out: list[OrgReadCosignerKey] = []
    for value in values:
        key_id, eq, public_key = value.partition("=")
        key_id, public_key = (key_id.strip(), public_key.strip()) if eq else ("", "")
        if not key_id or not public_key:
            return f"Invalid --cosign-key {json.dumps(value, ensure_ascii=False)}: {_COSIGN_KEY_SHAPE}"
        out.append(OrgReadCosignerKey(key_id, public_key))
    return out


def _inapplicable_flags(args: ParsedArgs) -> list[str]:
    """The flags that read nothing in a read-log run, named for the error."""
    given = [
        (args.require_key_id is not None, "--require-key-id"),
        (args.require_supplied_keys, "--require-supplied-keys"),
        (args.agent_keys is not None, "--agent-keys"),
        (bool(args.federation_keys), "--federation-key"),
        (bool(args.federation_key_histories), "--federation-key-history"),
        (args.allow_after_retirement, "--allow-after-retirement"),
        (args.expected_entry_count is not None, "--expected-entry-count"),
        (bool(args.anchor_docs), "--anchor-doc"),
        (args.as_of is not None, "--as-of"),
        (bool(args.compliance_records), "--compliance-record"),
        (bool(args.checkpoints), "--checkpoints"),
    ]
    return [flag for on, flag in given if on]


def read_log_flags_given(args: ParsedArgs) -> list[str]:
    """The read-log flags, named when given to a run that is not a read-log one."""
    given = [
        (args.proof is not None, "--proof"),
        (args.leaf is not None, "--leaf"),
        (bool(args.cosign_keys), "--cosign-key"),
        (args.require_cosignature, "--require-cosignature"),
    ]
    return [flag for on, flag in given if on]


_READ_LOG_OPTION_FLAGS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.ASCII), flag)
    for pattern, flag in (
        (r"\bpublicKeys\b", "--keys"),
        (r"\bpublic_keys\b", "--keys"),
        (r"\bcosignerKeys\b", "--cosign-key"),
        (r"\bcosigner_keys\b", "--cosign-key"),
        (r"\brequireCosignature\b", "--require-cosignature"),
        (r"\brequire_cosignature\b", "--require-cosignature"),
        (r"\btrust_anchors\b", "--trust-anchor"),
        (r"\bdistrusted_keys\b", "--distrusted-key"),
    )
)


def _read_log_wording(text: str) -> str:
    """The option names the read-log details use, as this CLI's flags: the
    library's names and their Python spellings."""
    text = _flag_wording(text).replace(
        "(publicKeys: the /v1/verification-keys document)", "(--keys: the GET /v1/verification-keys document)"
    )
    for pattern, flag in _READ_LOG_OPTION_FLAGS:
        text = pattern.sub(flag, text)
    return text


def _worded(result: _R) -> _R:
    def finding(f: OrgReadFinding) -> OrgReadFinding:
        return dataclasses.replace(f, detail=_read_log_wording(f.detail))

    return dataclasses.replace(
        result,
        findings=[finding(f) for f in result.findings],
        broken_at=None if result.broken_at is None else finding(result.broken_at),
        key_trust=_key_trust_with_flags(result.key_trust),
    )


class _ReadLogInputError(Exception):
    """An input file this run cannot read as what its flag names: no verdict."""


def _read_json(path: str, flag: str) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except OSError as err:
        raise _ReadLogInputError(f"Cannot read {flag} {path}: {_fs_message(err, path)}") from err
    except ValueError as err:
        raise _ReadLogInputError(f"Cannot read {flag} {path}: {err}") from err


def _unwrap_keys(raw: object) -> object:
    """A ``GET /v1/verification-keys`` response as its ``data`` list; any other value as it is."""
    if isinstance(raw, dict):
        body = cast("dict[str, object]", raw)
        data = body.get("data")
        return cast("list[object]", data) if isinstance(data, list) else body
    return raw


def _s(value: object) -> str:
    """``String(value)`` for the values a report prints."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _leaf_of(value: Any, path: str, leaf_index: Any) -> Any:
    """The leaf ``--leaf`` names: one row, or the row at the proof's index on a page."""
    kind = org_read_document_kind(value)
    if kind == "org-read-entry":
        return value
    if kind == "org-read-entries":
        rows = cast("list[Any]", value if isinstance(value, list) else cast("Mapping[str, Any]", value)["data"])
        for r in rows:
            if org_read_document_kind(r) != "org-read-entry":
                continue
            row = cast("Mapping[str, Any]", r)
            index = row.get("leafIndex")
            if index is None:
                index = row.get("leaf_index")
            if strict_eq(index, leaf_index):
                return row
        raise _ReadLogInputError(
            f"--leaf {path} is a page of GET /v1/audit/org-reads with no row at leaf index {_s(leaf_index)}, "
            "the index the proof is for."
        )
    raise _ReadLogInputError(
        f"--leaf {path} is not a row of GET /v1/audit/org-reads (nor a dump's org_admin_reads row), nor a page "
        "of them."
    )


_STATE_WORDS = {
    "verified": "verified",
    "unsigned": "UNSIGNED, written before the install began signing; it holds nothing",
    "failed": "FAILED",
    "not_checked": "NOT CHECKED (this host could not compute its algorithm)",
}


def _tree_head_lines(cp: OrgReadCheckpointReport) -> list[str]:
    cos = cp.cosignature
    if cos.state == "absent":
        cos_line = "none"
    else:
        state = (
            "verified"
            if cos.state == "verified"
            else "FAILED"
            if cos.state == "failed"
            else "not checked (no --cosign-key for its witnessKeyId)"
            if cos.state == "no_key"
            else "NOT CHECKED"
        )
        at = "" if cos.witness_cosigned_at is None else f", co-signed {cos.witness_cosigned_at}"
        cos_line = f"{state} (witness {_s(cos.witness_key_id)}{at})"
    signed = (
        ""
        if cp.signing_key_id is None
        else f" (key {cp.signing_key_id}{'' if cp.signed_iat is None else f', signed iat {_s(cp.signed_iat)}'})"
    )
    return [
        f"  org               : {_s(cp.org_id)}",
        f"  tree head         : {_s(cp.id)}, size {_s(cp.tree_size)}, root {_s(cp.root_hash)}",
        f"  signature         : {_STATE_WORDS[cp.state]}{signed}",
        f"  co-signature      : {cos_line}",
    ]


def _stale_pin(result: _Result) -> bool:
    return result.verdict == "unanchored" and not result.valid and bool(result.key_trust.successor_pins)


def _headline(result: _Result, kind: str) -> list[str]:
    return headline(result.verdict, kind, result.key_trust, result.valid, 0, _stale_pin(result), result.uncomputable)


def _tail_lines(result: _Result) -> list[str]:
    mark = _consequence_mark(result.verdict, _stale_pin(result), result.uncomputable)
    lines = _key_trust_lines(result.key_trust, mark)
    broken = result.broken_at
    if broken is not None:
        lines.extend(_wrapped(f"broken at: [{broken.code}] {broken.detail}", "  "))
    rest = [
        f for f in result.findings if broken is None or not (f.code == broken.code and f.detail == broken.detail)
    ]
    if rest:
        lines.append(f"  findings          : {len(result.findings)}")
        for f in rest:
            lines.extend(_wrapped(f"[{f.code}] {f.detail}", "    "))
    return lines


def format_checkpoint_text(result: VerifyOrgReadCheckpointResult) -> str:
    return "\n".join(
        [*_headline(result, "org-read tree head"), "", *_tree_head_lines(result.checkpoint), *_tail_lines(result)]
    )


def format_proof_text(result: VerifyOrgReadProofResult) -> str:
    leaf = result.leaf
    hash_mismatch = any(f.code == "TENANT_READ_LEAF_HASH_MISMATCH" for f in result.findings)
    if leaf.source == "envelope" and hash_mismatch:
        source = (
            "the dump row's envelope: its bytes do not hash to the leaf hash served beside it, so its signature "
            "was not checked and its columns are NOT bound"
        )
    elif leaf.source == "envelope":
        signature = (
            "verified"
            if leaf.signature == "verified"
            else "absent (written before signing began)"
            if leaf.signature == "unsigned"
            else "FAILED"
            if leaf.signature == "failed"
            else "NOT CHECKED"
        )
        source = (
            f"the dump row's envelope: leaf hash recomputed from its bytes, signature {signature}, columns "
            f"{'held to its signed claim' if leaf.fields_bound else 'NOT bound'}"
        )
    elif leaf.source == "entry":
        source = (
            "the listing row: its leaf hash is placed in the tree, and its other columns (record, reader, time, "
            "context) are bound to nothing signed, since the listing serves no envelope"
        )
    else:
        source = "the proof alone: its leafHash is placed in the tree, and no row was given"
    inclusion = (
        "included: the audit path walks the leaf to the tree head's signed root"
        if result.inclusion == "included"
        else "FAILED"
    )
    return "\n".join(
        [
            *_headline(result, "org-read inclusion proof"),
            "",
            *_tree_head_lines(result.checkpoint),
            f"  leaf              : index {_s(leaf.leaf_index)}, hash {_s(leaf.leaf_hash)}",
            *_wrapped(f"from {source}", " " * 22),
            f"  inclusion         : {inclusion}",
            *_tail_lines(result),
        ]
    )


def format_log_text(result: VerifyOrgReadLogResult) -> str:
    leaves = result.leaves
    held = (
        "none given"
        if leaves.held == 0
        else f"{leaves.held} held, index {_s(leaves.first_index)} to {_s(leaves.last_index)}"
        f"{' (from 0)' if leaves.from_zero else ' (NOT from 0, so no root is recomputed)'}; "
        f"{leaves.with_envelope} with envelope, {leaves.signed} signed"
    )
    columns = (
        "every leaf carried its envelope, and its columns are held to its signed claim"
        if result.fields_bound
        else "bound to nothing signed for a listing row (the listing serves no envelope); a dump row carries one"
    )
    lines = [
        *_headline(result, "org-read log"),
        "",
        f"  org               : {_s(result.org_id)}",
        f"  leaves            : {held}",
        f"  leaf columns      : {columns}",
        f"  tree heads        : {len(result.checkpoints)}",
    ]
    for cp in result.checkpoints:
        compared = (
            "root recomputed from the leaves"
            if cp.leaves == "root_recomputed"
            else "ROOT MISMATCH"
            if cp.leaves == "root_mismatch"
            else "root not compared"
        )
        lines.append(f"    size {_s(cp.tree_size)} {_s(cp.id)}: signature {_STATE_WORDS[cp.state]}; {compared}")
        lines.extend(_wrapped(cp.detail, "      "))
    to = result.held_to
    lines.append(
        "  held to           : "
        + (
            f"signed tree head {_s(to.checkpoint_id)} at size {to.tree_size}"
            if to.by == "signed_checkpoint"
            else "the listing alone"
        )
    )
    lines.extend(_wrapped(to.detail, " " * 22))
    lines.extend(_tail_lines(result))
    return "\n".join(lines)


def verify_read_log_cli(
    files: list[ReadLogFile],
    args: ParsedArgs,
    trust_anchors: list[str],
    distrusted_keys: Sequence[DistrustedKey],
) -> int:
    """Verify the read-log documents named on the command line, print the
    report, and return the exit code. ``trust_anchors`` and
    ``distrusted_keys`` are parsed by the caller, as for every other input."""
    fmt = args.report_format
    stray = _inapplicable_flags(args)
    if stray:
        return _cannot_verify(
            f"{', '.join(stray)} {'does' if len(stray) == 1 else 'do'} not apply to the org-read log. It takes --keys, "
            "--trust-anchor, --distrusted-key, --cosign-key, --require-cosignature, --proof and --leaf.",
            fmt,
        )
    cosigner_keys = parse_cosign_keys(args.cosign_keys)
    if isinstance(cosigner_keys, str):
        return _cannot_verify(cosigner_keys, fmt)

    public_keys: Any = None
    if args.keys is not None:
        try:
            public_keys = _unwrap_keys(_read_json(args.keys, "--keys file"))
        except _ReadLogInputError as err:
            return _cannot_verify(str(err), fmt)
    options: dict[str, Any] = {
        "public_keys": public_keys,
        "trust_anchors": trust_anchors,
        "distrusted_keys": list(distrusted_keys) or None,
        "cosigner_keys": cosigner_keys or None,
        "require_cosignature": args.require_cosignature,
    }
    any_checkpoint = any(f.kind in ("org-read-checkpoint", "org-read-checkpoints") for f in files)
    if any_checkpoint and public_keys is None:
        return _cannot_verify(
            "A tree head of the org-read log carries no key of its own: pass --keys with the GET "
            "/v1/verification-keys document, and pin it with --trust-anchor.",
            fmt,
        )

    proof_file = next((f for f in files if f.kind == "org-read-proof"), None)
    if proof_file is not None:
        return _cannot_verify(
            f"{proof_file.path} is an inclusion proof. Give the tree head it is for as the target and the proof with "
            f"--proof: agledger-verify <checkpoint.json> --proof {proof_file.path} --leaf <entry.json> --keys "
            "<keys.json>.",
            fmt,
        )

    single = files[0] if len(files) == 1 and files[0].kind == "org-read-checkpoint" else None
    if single is None and (args.proof is not None or args.leaf is not None):
        return _cannot_verify(
            "--proof and --leaf go with one tree head as the target: agledger-verify <checkpoint.json> --proof "
            "<proof.json> [--leaf <entry.json>].",
            fmt,
        )
    if args.leaf is not None and args.proof is None:
        return _cannot_verify("--leaf names the leaf an inclusion proof is walked from: give the proof with --proof.", fmt)

    pinned = bool(trust_anchors)
    try:
        if single is not None and args.proof is not None:
            proof = _read_json(args.proof, "--proof")
            if org_read_document_kind(proof) != "org-read-proof":
                return _cannot_verify(
                    f"--proof {args.proof} is not an inclusion proof (GET /v1/audit/org-reads/checkpoints/{{id}}/proof).",
                    fmt,
                )
            leaf_index = cast("Mapping[str, Any]", proof).get("leafIndex")
            leaf = None if args.leaf is None else _leaf_of(_read_json(args.leaf, "--leaf"), args.leaf, leaf_index)
            proved = _worded(verify_org_read_proof(proof, single.value, leaf, **options))
            return _done("org-read-proof", proved, format_proof_text(proved), pinned, fmt)
        if single is not None:
            checked = _worded(verify_org_read_checkpoint(single.value, **options))
            return _done("org-read-checkpoint", checked, format_checkpoint_text(checked), pinned, fmt)
        entries = [f.value for f in files if f.kind in ("org-read-entries", "org-read-entry")]
        checkpoints = [f.value for f in files if f.kind in ("org-read-checkpoints", "org-read-checkpoint")]
        walked = _worded(verify_org_read_log(entries, checkpoints, **options))
        return _done("org-read-log", walked, format_log_text(walked), pinned, fmt)
    except (TypeError, _ReadLogInputError) as err:
        return _cannot_verify(_read_log_wording(str(err)), fmt)


def _done(kind: str, result: _Result, text: str, pinned: bool, fmt: str) -> int:
    if fmt == "json":
        body = result.to_json()
        verdict = body.pop("verdict")
        print(json.dumps({"kind": kind, "verdict": verdict, **body}, indent=2, ensure_ascii=False))
    else:
        print(text)
    return _exit_code_for(result.verdict, pinned)
