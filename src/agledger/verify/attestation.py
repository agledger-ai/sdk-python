"""COMPLIANCE_ATTESTATION and AI_IMPACT_ASSESSMENT entries bind a body the
chain does not carry: the entry signs ``contentHash``, ``sha256:`` and the hex
SHA-256 of the RFC 8785 form of the stored attestation, beside the fields of
its compliance record (``complianceRecordId``, ``recordId``, ``recordType``,
``attestedBy``, ``attestedAt``). The body is served by
``GET /v1/records/{id}/compliance-records/{complianceRecordId}``; given that
response, it is held to the hash and the fields to the values the entry
signs. The export's ``integrity.contentBinding`` is the Server's own answer
to the same question, unsigned, and is reported beside the verdict.

Mirrors verify-core ``attestation.ts``."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from agledger.verify._base64 import b64decode_lenient
from agledger.verify.anchors import (
    _plain,  # pyright: ignore[reportPrivateUsage]
    js_json,
    js_number,
)
from agledger.verify.failures import FailureCode
from agledger.verify.federation_wire import canonicalize_json
from agledger.verify.key_statements import instant_ms
from agledger.verify.verify_dump import _decode_signed_claim  # pyright: ignore[reportPrivateUsage]
from agledger.verify.verify_export import CheckApplicability, js_text

__all__ = [
    "CONTENT_BOUND_ENTRY_TYPES",
    "CONTENT_HASH_PATTERN",
    "AttestationEntryReport",
    "AttestationEntryView",
    "AttestationFinding",
    "AttestationReport",
    "read_compliance_records",
    "verify_attestations",
]

#: The entry types whose signed payload binds a body by ``contentHash``.
CONTENT_BOUND_ENTRY_TYPES: frozenset[str] = frozenset({"COMPLIANCE_ATTESTATION", "AI_IMPACT_ASSESSMENT"})

#: The form of a signed ``contentHash``.
CONTENT_HASH_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")

_FIELDS = ("recordId", "recordType", "attestedBy", "attestedAt")


@dataclass(frozen=True)
class AttestationEntryView:
    """The fields of one export entry the attestation check reads."""

    chain_position: Any
    cose_sign1: object
    #: The export's ``integrity.contentBinding``: the Server's answer, unsigned.
    content_binding: object = None


BodyState = Literal["matched", "mismatch", "not_supplied", "unbound", "malformed"]


@dataclass(frozen=True)
class AttestationEntryReport:
    """What one content-bound entry showed. ``body``: ``matched`` (a supplied
    body hashes to the signed contentHash and its fields equal the signed
    ones), ``mismatch`` (see the finding), ``not_supplied`` (no body for it
    was given), ``unbound`` (the entry signs no contentHash, so no body is
    bound to it) or ``malformed`` (the signed contentHash or attestedAt is not
    in the form the Server writes)."""

    position: Any
    entry_type: str
    #: The ``complianceRecordId`` the entry signs, or None on one that signs none.
    compliance_record_id: str | None
    #: The signed ``contentHash``, or None when the entry signs none.
    content_hash: str | None
    body: BodyState
    #: The export's ``integrity.contentBinding`` for the entry: the Server's
    #: own statement, unsigned, kept out of the verdict.
    server_content_binding: str | None
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {
            "position": _plain(self.position),
            "entryType": self.entry_type,
            "complianceRecordId": self.compliance_record_id,
            "contentHash": self.content_hash,
            "body": self.body,
            "serverContentBinding": self.server_content_binding,
            "detail": self.detail,
        }


@dataclass
class AttestationReport:
    """What the attestation check found on an export. ``applicability``:
    ``skipped_no_input`` with no compliance records given, ``applied`` once a
    supplied body was held to an entry, ``not_checked`` when bodies were given
    and none belonged to this record."""

    applicability: CheckApplicability = "skipped_no_input"
    entries: list[AttestationEntryReport] = field(default_factory=list[AttestationEntryReport])
    #: Supplied compliance records that belong to another record: listed, never judged.
    other_records: list[dict[str, str]] = field(default_factory=list[dict[str, str]])

    def to_json(self) -> dict[str, Any]:
        return {
            "applicability": self.applicability,
            "entries": [e.to_json() for e in self.entries],
            "otherRecords": [dict(o) for o in self.other_records],
        }


@dataclass(frozen=True)
class AttestationFinding:
    position: Any
    code: FailureCode
    detail: str


def _is_record(value: object) -> bool:
    return isinstance(value, Mapping)


def read_compliance_records(value: object) -> list[Mapping[str, Any]]:
    """The compliance records a caller supplied, in any of the forms they are
    served in: one response, a list of them, or the list endpoint's
    ``{ data: [...] }``. Raises ``TypeError`` on anything else, or on an item
    that is not a compliance record. Mirrors verify-core
    ``readComplianceRecords``."""

    def listed(x: object) -> list[object] | None:
        if _is_record(x):
            m = cast("Mapping[str, Any]", x)
            data = m.get("data")
            if isinstance(data, list) and "attestation" not in m:
                return cast("list[object]", data)
        return None

    if isinstance(value, (list, tuple)):
        items: list[object] = []
        for x in cast("Sequence[object]", value):
            inner = listed(x)
            items.extend(inner if inner is not None else [x])
    else:
        inner = listed(value)
        items = inner if inner is not None else [value]
    out: list[Mapping[str, Any]] = []
    for i, item in enumerate(items):
        m = cast("Mapping[str, Any]", item) if _is_record(item) else None
        if (
            m is None
            or not isinstance(m.get("id"), str)
            or not isinstance(m.get("recordId"), str)
            or not isinstance(m.get("recordType"), str)
            or "attestation" not in m
            or not isinstance(m.get("attestedBy"), str)
            or not isinstance(m.get("attestedAt"), str)
        ):
            raise TypeError(
                f"complianceRecords[{i}] is not a compliance record as GET "
                "/v1/records/{id}/compliance-records/{complianceRecordId} serves it: { id, recordId, recordType, "
                "attestation, attestedBy, attestedAt, ... }."
            )
        out.append(m)
    return out


def _same_instant(a: object, b: object) -> bool:
    """Whether two instants name the same millisecond, or are the same string."""
    if isinstance(a, str) and isinstance(b, str) and a == b:
        return True
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    x = instant_ms(a)
    return x is not None and x == instant_ms(b)


def _sha256_hex_string(text: str) -> str:
    """SHA-256 of a string's UTF-8 bytes, a lone surrogate written as U+FFFD as Node.js writes it."""
    data = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace").encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def verify_attestations(
    record_id: str,
    entries: Sequence[AttestationEntryView],
    supplied: Sequence[Mapping[str, Any]] | None,
) -> tuple[AttestationReport, list[AttestationFinding]]:
    """Check every content-bound entry of an export: the signed
    ``contentHash`` and ``attestedAt`` are in the forms the Server writes
    (CONTENT_BINDING_MALFORMED), and, for each supplied compliance record, the
    body hashes to the signed contentHash (CONTENT_HASH_MISMATCH) and its
    fields equal the signed ones (CONTENT_FIELD_DRIFT). A supplied record of
    this record that no entry names is CONTENT_ROW_UNSIGNED; one of another
    record is listed and not judged. Mirrors verify-core
    ``verifyAttestations``."""
    findings: list[AttestationFinding] = []
    report = AttestationReport(
        applicability="skipped_no_input" if supplied is None or len(supplied) == 0 else "not_checked"
    )
    by_id: dict[str, Mapping[str, Any]] = {}
    for body in supplied or []:
        by_id[cast("str", body["id"]).lower()] = body
    named: set[str] = set()

    for e in entries:
        claim = _decode_signed_claim(b64decode_lenient(e.cose_sign1)) if isinstance(e.cose_sign1, str) else None
        entry_type = claim.predicate.get("entry_type") if claim is not None else None
        if claim is None or not isinstance(entry_type, str) or entry_type not in CONTENT_BOUND_ENTRY_TYPES:
            continue
        raw_payload = claim.predicate.get("payload")
        payload: Mapping[str, Any] = cast("Mapping[str, Any]", raw_payload) if _is_record(raw_payload) else {}
        raw_cr = payload.get("complianceRecordId")
        cr_id = raw_cr if isinstance(raw_cr, str) else None
        if cr_id is not None:
            named.add(cr_id.lower())
        raw_hash = payload.get("contentHash")
        content_hash = raw_hash if isinstance(raw_hash, str) else None
        at = e.chain_position
        server = e.content_binding if isinstance(e.content_binding, str) else None
        label = f"{entry_type} at position {_js_text(at)}"

        def push(
            body: BodyState,
            detail: str,
            at: Any = at,
            entry_type: str = entry_type,
            cr_id: str | None = cr_id,
            content_hash: str | None = content_hash,
            server: str | None = server,
        ) -> None:
            report.entries.append(
                AttestationEntryReport(at, entry_type, cr_id, content_hash, body, server, detail)
            )

        malformed: list[str] = []
        if "contentHash" in payload and (content_hash is None or CONTENT_HASH_PATTERN.fullmatch(content_hash) is None):
            malformed.append(
                f"contentHash {js_json(payload['contentHash'])} is not sha256: and 64 lowercase hex characters"
            )
        if "attestedAt" in payload and (
            not isinstance(payload["attestedAt"], str) or instant_ms(payload["attestedAt"]) is None
        ):
            malformed.append(f"attestedAt {js_json(payload['attestedAt'])} is not an RFC 3339 instant")
        if malformed:
            detail = f"{label}: the signed {', and the signed '.join(malformed)}."
            push("malformed", detail)
            findings.append(AttestationFinding(at, "CONTENT_BINDING_MALFORMED", detail))
            continue
        if content_hash is None:
            push("unbound", f"{label}: signs no contentHash, so no body is bound to it.")
            continue
        body = by_id.get(cr_id.lower()) if cr_id is not None else None
        if body is None:
            push(
                "not_supplied",
                f"{label}: signs contentHash {content_hash} for compliance record "
                f"{cr_id if cr_id is not None else '(none named)'}; its body was not supplied.",
            )
            continue
        report.applicability = "applied"
        actual = f"sha256:{_sha256_hex_string(canonicalize_json(body['attestation']))}"
        if actual != content_hash:
            detail = (
                f"{label}: the supplied body of compliance record {body['id']} hashes to {actual}, and the entry "
                f"signs {content_hash}."
            )
            push("mismatch", detail)
            findings.append(AttestationFinding(at, "CONTENT_HASH_MISMATCH", detail))
            continue
        drift: list[str] = []
        for name in _FIELDS:
            if name not in payload:
                continue
            signed = payload[name]
            if name == "attestedAt":
                same = _same_instant(signed, body[name])
            elif name == "recordId":
                same = isinstance(signed, str) and signed.lower() == cast("str", body["recordId"]).lower()
            else:
                same = isinstance(signed, str) and signed == body[name]
            if not same:
                drift.append(f"{name} {js_json(body[name])} where the entry signs {js_json(signed)}")
        if drift:
            detail = f"{label}: the supplied compliance record {body['id']} has {'; '.join(drift)}."
            push("mismatch", detail)
            findings.append(AttestationFinding(at, "CONTENT_FIELD_DRIFT", detail))
            continue
        push(
            "matched",
            f"{label}: the supplied body of compliance record {body['id']} hashes to the signed contentHash, and "
            "its fields are the signed ones.",
        )

    for body in supplied or []:
        body_id = cast("str", body["id"])
        body_record = cast("str", body["recordId"])
        if body_id.lower() in named:
            continue
        if body_record.lower() != record_id.lower():
            report.other_records.append({"id": body_id, "recordId": body_record})
            continue
        report.applicability = "applied"
        findings.append(
            AttestationFinding(
                0,
                "CONTENT_ROW_UNSIGNED",
                f"Compliance record {body_id} belongs to record {record_id}, and no COMPLIANCE_ATTESTATION entry "
                "of its chain names it.",
            )
        )
    return report, findings


def _js_text(value: object) -> str:
    """A value as a JavaScript template literal prints it."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return js_number(value)
    return js_text(value)
