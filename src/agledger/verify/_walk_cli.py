"""The walks of the Server's two paged cross-record exports, read from page
files for ``agledger-verify``: ``GET /v1/audit-vault/export`` (verified with
:func:`~agledger.verify.verify_bulk_export`) and
``GET /v1/audit-vault/schema-chain/export``
(:func:`~agledger.verify.verify_schema_chain_export`). A walk is every page
from the first to the one whose nextCursor is null, saved one page per file
as JSON or NDJSON, given as the files or as the directory that holds them.
The reading, ordering, refusals, report and exit codes are
``@agledger/verify``'s."""

from __future__ import annotations

import dataclasses
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, cast

from agledger.verify.anchors import AnchorDocumentInput
from agledger.verify.bulk_export import (
    BulkQueryFilter,
    VerifyBulkExportResult,
    verify_bulk_export,
)
from agledger.verify.cli import (
    _KEYS_SHAPE,  # pyright: ignore[reportPrivateUsage]
    ParsedArgs,
    _cannot_verify,  # pyright: ignore[reportPrivateUsage]
    _consequence_mark,  # pyright: ignore[reportPrivateUsage]
    _exit_code_for,  # pyright: ignore[reportPrivateUsage]
    _export_result_with_flags,  # pyright: ignore[reportPrivateUsage]
    _export_to_json,  # pyright: ignore[reportPrivateUsage]
    _federation_flag_message,  # pyright: ignore[reportPrivateUsage]
    _flag_wording,  # pyright: ignore[reportPrivateUsage]
    _fs_message,  # pyright: ignore[reportPrivateUsage]
    _key_trust_lines,  # pyright: ignore[reportPrivateUsage]
    _verdict_line,  # pyright: ignore[reportPrivateUsage]
    _wrapped,  # pyright: ignore[reportPrivateUsage]
    check_as_of,
    headline,
    load_supplied_keys,
)
from agledger.verify.export_pages import ExportChainResult, decode_cursor
from agledger.verify.schema_chain_export import (
    VerifySchemaChainExportResult,
    verify_schema_chain_export,
)
from agledger.verify.verify_export import audit_vault_export_kind

if TYPE_CHECKING:
    from agledger.verify.key_statements import DistrustedKey
    from agledger.verify.walk_anchors import WalkAnchorsReport

WalkKind = Literal["bulk", "schema-chain"]
WalkResult = VerifyBulkExportResult | VerifySchemaChainExportResult


@dataclass(frozen=True)
class PageFile:
    """One page file of a walk, and where it sorts. ``first``: the first
    entry's id (bulk) or chain position (schema chain); None on a page with no
    entry."""

    path: str
    text: str
    kind: WalkKind
    first: str | int | None
    #: On a page with no entry, where its ``nextCursor`` resumes: the entry id
    #: it resumes after (bulk) or the offset it resumes at (schema chain). A
    #: held-back page can be empty and hand back the cursor it was sent, so it
    #: sits right after the page that issued that cursor. None when it has none.
    resume: str | int | float | None = None


def _first_line(text: str) -> object:
    """The first non-empty line of a text, parsed, or None."""
    line = next((ln for ln in re.split(r"\r?\n", text) if ln.strip()), None)
    if line is None:
        return None
    try:
        return json.loads(line)
    except ValueError:
        return None


def _parsed(text: str) -> object:
    return json.loads(text)


def _is_metadata(value: object) -> bool:
    """Whether a value is the metadata line of an NDJSON page."""
    return isinstance(value, dict) and cast("dict[str, Any]", value).get("kind") == "metadata"


def _first_page(whole: object) -> object:
    """The first page of an array of pages, or the document itself."""
    if isinstance(whole, list):
        pages = cast("list[object]", whole)
        return pages[0] if pages else pages
    return whole


def _first_of(kind: WalkKind, row: object) -> str | int | None:
    if not isinstance(row, dict):
        return None
    r = cast("dict[str, Any]", row)
    if kind == "bulk":
        return r["id"].lower() if isinstance(r.get("id"), str) else None
    position = r.get("chainPosition")
    return position if isinstance(position, int) and not isinstance(position, bool) else None


def _read_page_file(path: str) -> PageFile | None:
    """A page file's kind and first entry, or None when the text is no export page."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return None
    whole: object
    try:
        whole = _parsed(text)
        parsed = True
    except ValueError:
        whole, parsed = None, False
    if parsed and not _is_metadata(whole):
        page = _first_page(whole)
        kind = audit_vault_export_kind(page)
        if kind is None or not isinstance(page, dict):
            return None
        data = cast("dict[str, Any]", page).get("data")
        row = cast("list[Any]", data)[0] if isinstance(data, list) and data else None
        return PageFile(path, text, kind, _first_of(kind, row), _resume_of(kind, cast("dict[str, Any]", page).get("nextCursor")))
    # NDJSON: a metadata line, then the entry lines.
    meta = whole if parsed else _first_line(text)
    if not isinstance(meta, dict):
        return None
    m = cast("dict[str, Any]", meta)
    if m.get("kind") != "metadata" or not isinstance(m.get("chainMetadata"), dict):
        return None
    kind = audit_vault_export_kind({"data": [], "chainMetadata": m["chainMetadata"]})
    if kind is None:
        return None
    entry_line = next((ln for ln in re.split(r"\r?\n", text) if '"kind":"entry"' in ln), None)
    row: object = None
    if entry_line is not None:
        try:
            row = json.loads(entry_line)
        except ValueError:
            row = None
    return PageFile(path, text, kind, _first_of(kind, row), _resume_of(kind, m.get("nextCursor")))


def _resume_of(kind: WalkKind, cursor: object) -> str | int | float | None:
    """Where a page's ``nextCursor`` resumes: the entry id after which (bulk)
    or the offset at which (schema chain); None when it does not decode."""
    value = decode_cursor(cursor)
    if value is None:
        return None
    if kind == "bulk":
        after: object = value.get("after_id")
        return after.lower() if isinstance(after, str) else None
    offset: object = value.get("offset")
    return offset if isinstance(offset, (int, float)) and not isinstance(offset, bool) else None


def _page_files_in(directory: str) -> list[str]:
    """The page files of a directory: every .json and .ndjson file directly in it."""
    return [
        p
        for p in (os.path.join(directory, f) for f in os.listdir(directory) if re.search(r"\.(json|ndjson)$", f, re.IGNORECASE))
        if not os.path.isdir(p)
    ]


def export_walk_files(targets: Sequence[str]) -> list[PageFile] | str | None:
    """The page files a run names, when it names a walk: more than one file, a
    file that holds an export page, or a directory of page files with no
    audit_vault.ndjson. None when the targets are a dump or an /audit-export
    file, and a message when they name a walk that cannot be read as one."""
    if len(targets) == 1:
        target = targets[0]
        if os.path.isdir(target):
            if os.path.exists(os.path.join(target, "audit_vault.ndjson")):
                return None
            read = [_read_page_file(p) for p in _page_files_in(target)]
            pages = [p for p in read if p is not None]
            if not pages:
                return None
            if len(pages) < len(read):
                return (
                    f"{target} holds export page files and {len(read) - len(pages)} .json or .ndjson file(s) "
                    "that are not pages of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. "
                    "Give a directory that holds one walk's pages and nothing else."
                )
            return _ordered(pages)
        page = _read_page_file(target)
        return None if page is None else [page]
    out: list[PageFile] = []
    for target in targets:
        if os.path.isdir(target):
            return f"{target} is a directory. Give the page files of one walk, or the one directory that holds them."
        if not os.path.exists(target):
            return f"Cannot read {target}: no such file or directory."
        page = _read_page_file(target)
        if page is None:
            return (
                f"{target} is not a page of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. "
                "Several targets are read as the pages of one walk."
            )
        out.append(page)
    return _ordered(out)


def _ordered(pages: list[PageFile]) -> list[PageFile] | str:
    """The pages in walk order, taken from what they hold, not from their
    names: the bulk export is served in entry-id order and the schema chain in
    position order. A page with no entry sits where its ``nextCursor``
    resumes, after the page that issued that cursor (a held-back page, empty,
    hands back the cursor it was sent). A page with no entry and no cursor
    sorts last."""
    if len({p.kind for p in pages}) > 1:
        return (
            "The files hold pages of both GET /v1/audit-vault/export and GET /v1/audit-vault/schema-chain/export. "
            "Verify each walk on its own."
        )

    def key(p: PageFile) -> tuple[int, Any, int, str]:
        if p.first is not None:
            return (0, p.first, 0, p.path)
        if p.resume is not None:
            return (0, p.resume, 1, p.path)
        return (1, 0, 0, p.path)

    return sorted(pages, key=key)


@dataclass(frozen=True)
class WalkInputs:
    """What ``run_cli`` has already read and checked from the flags."""

    trust_anchors: list[str]
    distrusted_keys: list[DistrustedKey]
    agent_keys: list[dict[str, Any]] | None
    federation_keys: list[dict[str, Any]] | None
    anchor_documents: list[AnchorDocumentInput] | None


def _load_checkpoint_pages(paths: Sequence[str]) -> list[Mapping[str, Any]] | str:
    """Read each ``--checkpoints`` file (a GET /v1/audit-vault/checkpoints
    page, or an array of pages), or the usage-error message."""
    out: list[Mapping[str, Any]] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                doc: object = json.load(fh)
        except OSError as err:
            return f"Cannot read --checkpoints {path}: {_fs_message(err, path)}"
        except ValueError as err:
            return f"Cannot read --checkpoints {path}: {err}"
        pages = cast("list[Any]", doc) if isinstance(doc, list) else [doc]
        for page in pages:
            if not isinstance(page, dict) or not isinstance(cast("dict[str, Any]", page).get("data"), list):
                return (
                    f"--checkpoints {path} is not a page of GET /v1/audit-vault/checkpoints ({{ data: [...] }}) "
                    "or an array of them."
                )
            out.append(cast("dict[str, Any]", page))
    return out


_EXPORT_DATE = (
    (re.compile(r"\bas exportDate\b"), "with --as-of"),
    # The option is --as-of here; a page's own exportMetadata.exportDate keeps its name.
    (re.compile(r"(?<![.\w])exportDate\b"), "--as-of"),
    (re.compile(r"\bexport_date\b"), "--as-of"),
)


def _walk_wording(text: str) -> str:
    """verify-core's prose for a library caller, worded for this CLI's flags."""
    text = _flag_wording(text)
    for pattern, flag in _EXPORT_DATE:
        text = pattern.sub(flag, text)
    return text


def _walk_with_flags(r: WalkResult) -> WalkResult:
    """A walk result with every prose string in it worded for the flags."""
    w = _walk_wording
    broken = r.broken_at
    out = dataclasses.replace(
        r,
        walk=dataclasses.replace(r.walk, incomplete=[w(s) for s in r.walk.incomplete], notes=[w(s) for s in r.walk.notes]),
        findings=[dataclasses.replace(f, detail=w(f.detail)) for f in r.findings],
        broken_at=None
        if broken is None
        else dataclasses.replace(broken, detail=None if broken.detail is None else w(broken.detail)),
        chains=[
            dataclasses.replace(
                c,
                slice_reason=None if c.slice_reason is None else w(c.slice_reason),
                held_to=dataclasses.replace(
                    c.held_to,
                    detail=w(c.held_to.detail),
                    checkpoints=[dataclasses.replace(o, detail=w(o.detail)) for o in c.held_to.checkpoints],
                ),
                result=_export_result_with_flags(c.result),
            )
            for c in r.chains
        ],
        read_time=dataclasses.replace(r.read_time, detail=None if r.read_time.detail is None else w(r.read_time.detail)),
        anchors=dataclasses.replace(
            r.anchors,
            acknowledgements=dataclasses.replace(
                r.anchors.acknowledgements, detail=w(r.anchors.acknowledgements.detail)
            ),
            verdicts=[dataclasses.replace(v, detail=w(v.detail)) for v in r.anchors.verdicts],
        ),
    )
    if isinstance(out, VerifyBulkExportResult):
        out = dataclasses.replace(out, query=dataclasses.replace(out.query, detail=w(out.query.detail)))
    return out


def verify_walk_cli(pages: list[PageFile], args: ParsedArgs, inputs: WalkInputs) -> int:
    """Verify a walk of page files: print the report, return the exit code."""
    fmt = args.report_format
    kind: WalkKind = pages[0].kind if pages else "bulk"
    what = (
        "the bulk export (GET /v1/audit-vault/export)"
        if kind == "bulk"
        else "the schema-chain export (GET /v1/audit-vault/schema-chain/export)"
    )
    if args.compliance_records:
        return _cannot_verify(
            "--compliance-record applies to /audit-export files only; give the record's "
            "GET /v1/records/{id}/audit-export document.",
            fmt,
        )
    if kind == "bulk" and args.expected_entry_count is not None:
        return _cannot_verify(
            "--expected-entry-count holds one chain's length, and a walk of the bulk export holds many. It "
            "applies to a schema-chain walk and to /audit-export files: hold a record's chain to a count with "
            "its GET /v1/records/{id}/audit-export document.",
            fmt,
        )
    as_of_error = None if args.as_of is None else check_as_of(args.as_of)
    if as_of_error is not None:
        return _cannot_verify(as_of_error, fmt)
    checkpoints: list[Mapping[str, Any]] | None = None
    if args.checkpoints:
        loaded = _load_checkpoint_pages(args.checkpoints)
        if isinstance(loaded, str):
            return _cannot_verify(loaded, fmt)
        checkpoints = loaded

    public_keys: Any = None
    if args.keys is not None:
        loaded_keys = load_supplied_keys(args.keys)
        if isinstance(loaded_keys, str):
            return _cannot_verify(loaded_keys, fmt)
        public_keys = loaded_keys

    options: dict[str, Any] = {
        "public_keys": public_keys,
        "require_key_id": args.require_key_id,
        "require_supplied_keys": args.require_supplied_keys,
        "agent_keys": inputs.agent_keys,
        "federation_keys": inputs.federation_keys,
        "allow_after_retirement": args.allow_after_retirement,
        "trust_anchors": inputs.trust_anchors,
        "distrusted_keys": inputs.distrusted_keys,
        "export_date": args.as_of,
        "anchor_documents": inputs.anchor_documents,
        "checkpoints": checkpoints,
    }
    texts = [p.text for p in pages]
    result: WalkResult
    try:
        if kind == "bulk":
            result = verify_bulk_export(texts, **options)
        else:
            result = verify_schema_chain_export(texts, expected_entry_count=args.expected_entry_count, **options)
    except TypeError as err:
        message = str(err)
        if public_keys is not None and "public_keys" in message:
            return _cannot_verify(f"{message}\n{_KEYS_SHAPE}", fmt)
        return _cannot_verify(_walk_wording(_federation_flag_message(message)), fmt)

    files = [p.path for p in pages]
    result = _walk_with_flags(result)
    if result.verdict is None:
        where = files[0] if len(files) == 1 else f"{len(files)} page files"
        return _cannot_verify(
            f"NO VERDICT: the walk of {what} in {where} holds no entries, so nothing was verified.", fmt
        )
    if fmt == "json":
        body = result.to_json(_export_to_json)
        verdict = body.pop("verdict")
        print(json.dumps({"verdict": verdict, **body, "files": files}, indent=2))
    else:
        print(format_walk_report_text(result, files))
    return _exit_code_for(result.verdict, bool(inputs.trust_anchors))


#: At most this many chains are listed by name in the text report; JSON lists every one.
_LISTED = 20


def _stale_pin(result: WalkResult) -> bool:
    kt = result.key_trust
    return result.verdict == "unanchored" and not result.valid and kt is not None and bool(kt.successor_pins)


def format_walk_report_text(result: WalkResult, files: Sequence[str]) -> str:
    """The text report of a walk."""
    verdict, key_trust = result.verdict, result.key_trust
    if verdict is None or key_trust is None:
        return "NO VERDICT: the walk holds no entries, so nothing was verified."
    label = "bulk export walk" if isinstance(result, VerifyBulkExportResult) else "schema-chain export walk"
    rep = _representative(result)
    unsealed = len(rep.result.history_seal.unsealed_keys) if rep is not None else 0
    stale = _stale_pin(result)
    lines: list[str] = [
        *(
            _walk_headline(result, label)
            or headline(verdict, label, key_trust, result.valid, unsealed, stale, result.uncomputable)
        )
    ]
    mark = _consequence_mark(verdict, stale, result.uncomputable)
    if result.broken_at is not None:
        b = result.broken_at
        where = "the pages" if b.chain_key is None else f"{b.chain_key} pos {b.position}"
        suffix = f" ({mark})" if mark is not None and b.code != "CHAIN_UNSUPPORTED_ALGORITHM" else ""
        lines.append(f"  broken at: [{b.code}] {where}: {b.detail or ''}{suffix}")
    lines.append("")
    lines.append(
        f"  pages             : {result.walk.pages} in {len(files)} file{'' if len(files) == 1 else 's'}, "
        "ordered by their first entry"
    )
    lines.append(
        "  walk              : "
        + (
            "complete, from its first page to the one whose nextCursor is null"
            if result.walk.complete
            else "NOT established as complete"
        )
    )
    for reason in result.walk.incomplete:
        lines.extend(_wrapped(f"- {reason}", "    "))
    for note in result.walk.notes:
        lines.extend(_wrapped(f"note: {note}", "    "))
    lines.append(f"  entries           : {result.verified_entries}/{result.total_entries} verified")
    if isinstance(result, VerifySchemaChainExportResult):
        org = "the Server-wide registrations" if result.org_id is None else f"org {result.org_id}"
        source = (
            "the org id the entries sign" if result.org_id_source == "signed" else "as the pages state it; no entry signs one"
        )
        lines.append(f"  schema chain      : {org} ({source}), checkpoint key {result.checkpoint_key}")
    lines.append(f"  chains            : {_chains_summary(result.chains)}")
    lines.append(f"  chain ends        : {_ends_summary(result.chains)}")
    if isinstance(result, VerifyBulkExportResult):
        q = result.query
        by = "the pages' queryHash" if q.source == "query_hash" else "the walk's cursors"
        text = f"{_query_summary(q.filter)}, established by {by}" if q.established else f"NOT established. {q.detail}"
        first, *rest = _wrapped(text, "", 76) or [""]
        lines.append(f"  query             : {first}")
        lines.extend(f"    {ln}" for ln in rest)
    lines.append(f"  read time         : {_read_time_summary(result)}")
    if result.read_time.detail is not None:
        lines.extend(_wrapped(result.read_time.detail, "    "))
    lines.extend(_key_trust_lines(key_trust, mark))
    lines.extend(_walk_anchor_lines(result.anchors))
    lines.append(f"  page findings     : {len(result.findings)}")
    for f in result.findings:
        lines.extend(_wrapped(f"[{f.code}] {'' if f.page == 0 else f'page {f.page}: '}{f.detail}", "    "))
    # Every chain reads not anchored without a pin, as the headline says; the
    # list names the chains that read worse than the walk's keys explain.
    listed = [
        c
        for c in result.chains
        if c.result.verdict in ("failed", "unverifiable")
        or c.extent == "slice"
        or (c.result.verdict == "unanchored" and key_trust.status != "no_anchor")
    ]
    if listed:
        lines.append(
            f"  chains listed     : {len(listed)} (failed, could not verify, held in part, or not anchored under the pin)"
        )
        for c in listed[:_LISTED]:
            cb = c.result.broken_at
            why = (
                f"[{cb.code}] pos {cb.position}: {cb.detail or ''}"
                if cb is not None
                else c.slice_reason or c.result.key_trust.detail
            )
            lines.extend(
                _wrapped(
                    f"{c.chain_key} pos {c.first_position}-{c.last_position} {c.extent} "
                    f"{_verdict_word(c.result.verdict)}: {why}",
                    "    ",
                )
            )
        if len(listed) > _LISTED:
            lines.append(
                f"    ... and {len(listed) - _LISTED} more not shown (--report-format json lists every chain)"
            )
    lines.append(
        f"  server statement  : {_server_statement(result)} (unsigned; read beside the verdict, not as part of it)"
    )
    projections = [f for f in result.unsigned_projection_fields if f != "evidence"]
    if projections:
        lines.append(
            f"  note              : {len(projections)} unsigned display projection field(s) "
            f"({', '.join(projections)}) are NOT signature-covered; attribution is the signed "
            "actorId/actorOwnerId of each entry."
        )
    return "\n".join(lines)


def _walk_headline(result: WalkResult, label: str) -> list[str] | None:
    """The headline of a walk that passed under a pin the walk's keys answer
    to, and reads not anchored only because of what it holds of some chains:
    a chain held in part, or one with no signature of its own verified yet
    (its only entries waiting for their batch head). None for every other
    result, which reads as an export's would."""
    if (
        result.verdict != "unanchored"
        or not result.valid
        or result.key_trust is None
        or result.key_trust.status != "walked"
    ):
        return None
    below = [c for c in result.chains if c.result.verdict != "trusted"]
    part = sum(1 for c in below if c.extent == "slice")
    unsigned = sum(
        1 for c in below if c.extent == "whole" and c.result.key_trust.status == "no_anchored_signature"
    )
    if part + unsigned != len(below):
        return None
    reasons = [
        f"{part} held only in part" if part > 0 else None,
        (
            f"{unsigned} with no signature of {'its' if unsigned == 1 else 'their'} own verified (each entry "
            "waiting for its batch head, or written before the install began signing)"
        )
        if unsigned > 0
        else None,
    ]
    why = ", and ".join(r for r in reasons if r is not None)
    return [
        f"[VERIFIED, NOT ANCHORED] AGLedger offline verification ({label})",
        *_wrapped(
            "Nothing failed, and every signature checked here verified under a key the --trust-anchor reaches, "
            f"but this is NOT a trusted verdict: {len(below)} of the walk's {len(result.chains)} chains "
            f"{'reads' if len(below) == 1 else 'read'} as not anchored, {why}. Each is listed below with why.",
            "  ",
        ),
    ]


def _representative(result: WalkResult) -> ExportChainResult | None:
    """The chain whose verdict the walk's is."""
    return next((c for c in result.chains if c.result.verdict == result.verdict), None) or (
        result.chains[0] if result.chains else None
    )


def _verdict_word(v: str) -> str:
    return {"unanchored": "NOT ANCHORED", "unverifiable": "COULD NOT VERIFY", "failed": "FAILED"}.get(v, "trusted")


def _chains_summary(chains: Sequence[ExportChainResult]) -> str:
    by: dict[str, int] = {}
    for c in chains:
        by[c.result.verdict] = by.get(c.result.verdict, 0) + 1
    slices = sum(1 for c in chains if c.extent == "slice")
    verdicts = ", ".join(f"{by[v]} {v}" for v in ("trusted", "unanchored", "unverifiable", "failed") if v in by)
    return f"{len(chains)} ({len(chains) - slices} whole, {slices} held in part): {verdicts}"


def _ends_summary(chains: Sequence[ExportChainResult]) -> str:
    signed = sum(1 for c in chains if c.held_to.by == "signed_checkpoint")
    listed = sum(len(c.held_to.checkpoints) for c in chains)
    compared = (
        f" ({listed} listed checkpoint{'' if listed == 1 else 's'} compared)"
        if listed > 0
        else " (--checkpoints holds a chain's end to a signed checkpoint)"
    )
    return (
        f"each verified through the last position the walk holds; {signed} of {len(chains)} held there by a "
        f"signed checkpoint, {len(chains) - signed} by the page content{compared}"
    )


def _query_summary(f: BulkQueryFilter | None) -> str:
    if f is None:
        return "unknown"
    parts = [
        f"from {f.from_}" if f.from_ is not None else None,
        f"to {f.to}" if f.to is not None else "no to bound",
        f"recordId {f.record_id}" if f.record_id is not None else None,
        f"agentId {f.agent_id}" if f.agent_id is not None else None,
    ]
    return ", ".join(p for p in parts if p is not None)


def _iso_of_iat(iat: int) -> str:
    return datetime.fromtimestamp(iat, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _walk_anchor_lines(anchors: WalkAnchorsReport) -> list[str]:
    """The anchor lines of a walk's text report."""
    if anchors.applicability == "skipped_no_input":
        return ["  anchors           : none given (--anchor-doc reads documents from the anchor bucket)"]
    c = anchors.counts
    compared = c.agree + c.disagree + c.accounted
    nothing = "; none was compared with a chain, so this run holds nothing to the bucket" if compared == 0 else ""
    judged = (
        "judged through: no page states its read time and none was given; an anchor at or below a chain's "
        "last entry held is judged, one above it is listed (give --as-of, the time the last page was read, to "
        "judge it)"
        if anchors.judged_through_iat is None
        else f"judged through: iat {anchors.judged_through_iat} ({_iso_of_iat(anchors.judged_through_iat)}), from "
        + _judged_through_from(anchors.judged_through_source)
    )
    lines = [
        *_wrapped(
            f"anchors           : {len(anchors.verdicts)} document(s): agree {c.agree}, disagree {c.disagree}, "
            f"accounted {c.accounted}, not comparable {c.not_comparable}{nothing}",
            "  ",
        ),
        *_wrapped(judged, "    "),
        *_wrapped(f"lost history: {anchors.acknowledgements.detail}", "    "),
    ]
    for v in anchors.verdicts:
        lines.extend(_wrapped(_verdict_line(v, "", v.chain_key), "    "))
    return lines


def _judged_through_from(source: str | None) -> str:
    if source == "pages":
        return "the latest page's own read time (exportMetadata.exportDate), less one second"
    if source == "exportDate":
        return "--as-of, less one second"
    return "the checkpoint block"


def _read_time_summary(result: WalkResult) -> str:
    t = result.read_time
    if t.export_date is None:
        return "none: no page states its read time (exportMetadata.exportDate) and --as-of was not given"
    if t.source == "pages":
        source = "each page read at its own exportMetadata.exportDate"
    elif t.source == "option":
        source = "given with --as-of, for pages that state no read time"
    elif t.source == "checkpoint_evidence":
        source = "the latest checkpointEvidence.evidenceReadAt the pages state, for pages that state no read time"
    else:
        source = "pages that state their read time read at it, and the rest dated by --as-of or the checkpoint block"
    return f"{t.export_date} (latest), {source}"


def _server_statement(result: WalkResult) -> str:
    if isinstance(result, VerifyBulkExportResult):
        s = result.server_statement_hash_chain_valid
        bad = sum(1 for v in s if v is False)
        return (
            f"hashChainValid {'true' if bad == 0 else 'false'} on "
            f"{f'all {len(s)}' if bad == 0 else f'{bad} of {len(s)}'} page{'' if len(s) == 1 else 's'}"
        )
    st = result.server_statement

    def js(v: object) -> str:
        return "null" if v is None else ("true" if v is True else "false" if v is False else str(v))

    reason = (
        f" ({st.chain_integrity_reason}{f' at {st.broken_at_position}' if st.broken_at_position is not None else ''})"
        if st.chain_integrity_reason is not None
        else ""
    )
    return f"chainIntegrity {js(st.chain_integrity)}{reason}, total {js(st.total)}"
