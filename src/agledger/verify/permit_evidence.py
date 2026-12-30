"""The evidence on one permit, read off its record audit export: who asked for
which exact action, who decided it and when, and every use, with the checks
that hold those entries to each other.

The check names and their meaning are the Server's
(``GET /v1/records/{id}/permit-evidence``), computed here from the export alone.
Two of the Server's checks compare the chain with rows only its database holds
(the record row and the stored redemptions); they are listed under
``not_checked``. Mirrors ``verifyPermitEvidence`` in ``@agledger/verify-core``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, cast

from pydantic import BaseModel

from agledger._canonical_json import digest_of
from agledger.verify.anchors import AnchorDocumentInput
from agledger.verify.key_statements import DistrustedKey, Verdict, rfc3339_ms
from agledger.verify.verify_dump import (
    _decode_signed_claim,  # pyright: ignore[reportPrivateUsage]
    _SignedClaim,  # pyright: ignore[reportPrivateUsage]
)
from agledger.verify.verify_export import (
    VerifyExportResult,
    _b64_or_empty,  # pyright: ignore[reportPrivateUsage]
    _extract_actor_claim,  # pyright: ignore[reportPrivateUsage]
    _iso_of_ms,  # pyright: ignore[reportPrivateUsage]
    decode_cose_parts,
    safe_int,
    verify_export,
)

PermitEvidenceCheckName = Literal[
    "chain_intact",
    "decider_is_separate",
    "action_digest_consistent",
    "redemptions_within_approval",
    "redemption_numbers_complete",
    "no_redemption_after_end",
]

#: The checks this module computes, in report order.
PERMIT_EVIDENCE_CHECKS: Final[tuple[PermitEvidenceCheckName, ...]] = (
    "chain_intact",
    "decider_is_separate",
    "action_digest_consistent",
    "redemptions_within_approval",
    "redemption_numbers_complete",
    "no_redemption_after_end",
)

#: How far the Server host's clock, which dates an entry's signed time, may run
#: ahead of the database's, which judges the deadline. A signed time this far
#: past the deadline still reads as within it.
REDEMPTION_MAX_LEAD_SECONDS: Final = 30


@dataclass
class PermitEvidenceCheck:
    """One named check and what it found."""

    name: PermitEvidenceCheckName
    #: True only for ``outcome`` ``passed``.
    passed: bool
    #: ``failed``: the entries contradict the check. ``not_established``, on
    #: ``chain_intact`` alone: the chain is not refuted and not proven either,
    #: because a pin was not met or this host could not compute a signature.
    outcome: Literal["passed", "failed", "not_established"]
    detail: str


@dataclass(frozen=True)
class PermitEvidenceTail:
    """What holds the export's last entry to the chain's last entry. A chain
    cut from the end still verifies entry by entry, so without one of these a
    later entry (a revocation, say) can be missing from the export unseen."""

    #: True when the caller gave ``expected_entry_count`` and the export holds
    #: exactly that many entries. A signed checkpoint does not pin the tail:
    #: it shows the chain was at least that long when it was signed, and
    #: entries written after it can be cut away under it.
    pinned: bool
    by: Literal["expected_entry_count"] | None
    #: The position of the last entry the export holds.
    last_position: int | None


@dataclass
class PermitEvidenceNotChecked:
    name: Literal[
        "record_matches_chain",
        "redemptions_match_chain",
        "registered_identities",
        "entry_times",
        "action_performed",
    ]
    detail: str


@dataclass(frozen=True)
class PermitEvidenceIdentity:
    """An OIDC identity: the issuer and the subject it names."""

    iss: str
    sub: str


@dataclass
class PermitEvidenceActor:
    """Who wrote an entry, as its envelope signs it."""

    key_id: str | None
    role: str | None
    owner_id: str | None
    oidc_iss: str | None
    oidc_sub: str | None
    #: The party a validated delegation token said the call was for.
    on_behalf_of: PermitEvidenceIdentity | None


@dataclass
class PermitEvidenceRequest:
    """The creation entry of a permit."""

    requested_at: str | None
    actor: PermitEvidenceActor
    deadline: str | None


@dataclass
class PermitEvidenceDecision:
    """What was decided on a permit, by whom and when."""

    outcome: Literal["approved", "denied", "none"]
    decided_at: str | None
    actor: PermitEvidenceActor | None
    #: The approver's note, or its reason for a denial.
    statement: str | None
    #: When the approval ends.
    deadline: str | None
    redemptions_allowed: int | None


@dataclass
class PermitEvidenceRedemption:
    """One use of a permit."""

    redemption_number: int | None
    request_id: str | None
    redeemed_at: str | None
    redeemed_by_key_id: str | None
    chain_position: int


@dataclass
class PermitEvidenceRevocation:
    """Who withdrew a permit, when and why."""

    revoked_at: str | None
    actor: PermitEvidenceActor
    reason: str | None


@dataclass
class PermitEvidenceExpiry:
    """When a permit ran out of time, and from which status."""

    expired_at: str | None
    previous_status: str | None


@dataclass
class PermitEvidence:
    """What a permit's export shows (:func:`verify_permit_evidence`)."""

    record_id: str
    #: The verdict on the export as a permit: ``failed`` when any check fails,
    #: whatever the chain's own verdict, and the chain's verdict otherwise.
    #: Report this one; ``chain.verdict`` speaks for the signatures and links
    #: alone.
    verdict: Verdict
    #: True when the chain is valid and no check failed.
    valid: bool
    #: ``inconsistent`` when a check failed. ``unproven`` when none failed and
    #: the chain under the entries is not established (``chain_intact`` reads
    #: ``not_established``). ``consistent`` otherwise.
    overall: Literal["consistent", "inconsistent", "unproven"]
    #: The names of the checks that failed, in report order.
    failed_checks: list[PermitEvidenceCheckName]
    #: The permit's display status, when the export establishes it:
    #: ``chain_intact`` passed, and either an entry ended the permit (denied,
    #: revoked, expired, or redeemed for the last time; the status is that
    #: entry's) or the tail is pinned and the last entry's status therefore
    #: stands. None otherwise.
    status: str | None
    #: The display status the last entry in this export sets, or None when no
    #: entry names one or ``chain_intact`` did not pass. With an unpinned tail
    #: a later entry is not ruled out.
    last_entry_status: str | None
    tail: PermitEvidenceTail
    action_digest: str | None
    criteria: dict[str, Any] | None
    requested_by: dict[str, Any] | None
    principal_agent_id: str | None
    request: PermitEvidenceRequest | None
    decision: PermitEvidenceDecision
    redemptions: list[PermitEvidenceRedemption]
    revocation: PermitEvidenceRevocation | None
    expiry: PermitEvidenceExpiry | None
    checks: list[PermitEvidenceCheck]
    not_checked: list[PermitEvidenceNotChecked]
    #: The chain verification the checks rest on.
    chain: VerifyExportResult


_Entry = Mapping[str, Any]
#: Whether a check passed, and its detail.
_Finding = tuple[bool, str]


def _mapping(value: object) -> Mapping[str, Any] | None:
    return cast("Mapping[str, Any]", value) if isinstance(value, Mapping) else None


def _dict_or_none(value: object) -> dict[str, Any] | None:
    held = _mapping(value)
    return dict(held) if held is not None else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _lower(value: str | None) -> str | None:
    return value.lower() if value is not None else None


def _iso(value: object) -> str | None:
    ms = rfc3339_ms(value)
    return None if ms is None else _iso_of_ms(ms)


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _at(positions: Sequence[int]) -> str:
    return f"{'entry' if len(positions) == 1 else 'entries'} {', '.join(map(str, positions))}"


def _position_of(entry: _Entry) -> int:
    raw = entry.get("chainPosition")
    return safe_int(raw if raw is not None else entry.get("position")) or 0


def _payload_of(entry: _Entry | None) -> Mapping[str, Any]:
    return (_mapping(entry.get("payload")) if entry is not None else None) or {}


def _is_permit_entry(entry: _Entry) -> bool:
    return (_text(entry.get("entryType")) or "").startswith("PERMIT_")


def _envelope_of(entry: _Entry) -> bytes:
    integrity = _mapping(entry.get("integrity"))
    cose = integrity.get("coseSign1") if integrity is not None else None
    return _b64_or_empty(cose) if isinstance(cose, str) else b""


def _claim_of(entry: _Entry) -> _SignedClaim | None:
    return _decode_signed_claim(_envelope_of(entry))


def _delegated_subject(entry: _Entry) -> PermitEvidenceIdentity | None:
    """The party a validated delegation names, when the entry was not written
    under the actor's own OIDC identity."""
    claim = _claim_of(entry)
    obo = _mapping(claim.predicate.get("on_behalf_of")) if claim is not None else None
    if obo is None or obo.get("validated") is not True or entry.get("actorOidcIss") is not None:
        return None
    oidc = _mapping(obo.get("oidc")) or {}
    iss, sub = _text(oidc.get("iss")), _text(oidc.get("sub"))
    return PermitEvidenceIdentity(iss, sub) if iss is not None and sub is not None else None


def _actor_of(entry: _Entry) -> PermitEvidenceActor:
    parts = decode_cose_parts(_envelope_of(entry))
    signed = _extract_actor_claim(parts[0]) if parts is not None else None
    key_id, role, owner_id = signed or (
        _text(entry.get("actorId")), _text(entry.get("actorRole")), _text(entry.get("actorOwnerId"))
    )
    return PermitEvidenceActor(
        key_id=key_id,
        role=role,
        owner_id=owner_id,
        oidc_iss=_text(entry.get("actorOidcIss")),
        oidc_sub=_text(entry.get("actorOidcSub")),
        on_behalf_of=_delegated_subject(entry),
    )


@dataclass
class _PermitChain:
    created: _Entry | None
    approved: _Entry | None
    denied: _Entry | None
    revoked: _Entry | None
    expired: _Entry | None
    approvals: list[_Entry]
    redeemed: list[_Entry]


def _read_chain(entries: Sequence[_Entry]) -> _PermitChain:
    def first(entry_type: str) -> _Entry | None:
        return next((e for e in entries if e.get("entryType") == entry_type), None)

    return _PermitChain(
        created=first("RECORD_CREATED"),
        approved=first("PERMIT_APPROVED"),
        denied=first("PERMIT_DENIED"),
        revoked=first("PERMIT_REVOKED"),
        expired=next(
            (
                e
                for e in entries
                if e.get("entryType") == "RECORD_STATE_CHANGE" and _payload_of(e).get("newState") == "TIMED_OUT"
            ),
            None,
        ),
        approvals=[e for e in entries if e.get("entryType") == "PERMIT_APPROVED"],
        redeemed=[e for e in entries if e.get("entryType") == "PERMIT_REDEEMED"],
    )


def _chain_intact(chain: VerifyExportResult, total: int) -> _Finding:
    if chain.valid:
        return True, (
            f"{_count(total, 'entry', 'entries')} at consecutive positions, each linked to the hash of the one "
            "before it, and no signature on them fails."
        )
    where = f" (`{chain.broken_at.code}` at position {chain.broken_at.position})" if chain.broken_at else ""
    if chain.verdict == "unanchored":
        return False, (
            f"The trust anchor given reaches none of the keys that signed these entries{where}, so what they say here "
            "is not proven. Nothing fails without the pin."
        )
    if chain.verdict == "unverifiable":
        return False, (
            f"This host could not compute every signature on the chain{where}, so what its entries say here is not "
            "proven."
        )
    return False, f"The chain does not verify{where}, so what its entries say here is not proven."


def _credential_identity(entry: _Entry) -> PermitEvidenceIdentity | None:
    iss, sub = _text(entry.get("actorOidcIss")), _text(entry.get("actorOidcSub"))
    return PermitEvidenceIdentity(iss, sub) if iss is not None and sub is not None else None


def _decider_is_separate(read: _PermitChain) -> _Finding:
    """The approve call's own rule, over the identities the entries record."""
    if read.approved is None:
        return True, (
            "The permit was denied, which the party that asked may do too."
            if read.denied is not None
            else "No approval was given, so there is no approver to compare."
        )
    creation = _payload_of(read.created)
    requester = _mapping(creation.get("requestedBy")) or {}
    subject = _text(requester.get("subject"))
    issuer = _text(requester.get("issuer"))
    agent_id = _lower(_text(requester.get("agentId")))
    if read.created is None or subject is None:
        return False, "The chain does not say who asked, so the approver cannot be compared with them."
    approver = _actor_of(read.approved)
    oidc = _credential_identity(read.approved)
    if approver.role == "admin" and oidc is None:
        return False, (
            "The approval was made with an admin key, whose entry names no person to compare with the party that asked."
        )
    approver_id = _lower(approver.owner_id)
    identities = [identity for identity in (oidc, approver.on_behalf_of) if identity is not None]
    if approver_id is None and not identities:
        return False, "The approval entry names no actor to compare with the party that asked."
    creator_id = _lower(_text(creation.get("principalAgentId")))
    if creator_id is None and _credential_identity(read.created) is None:
        return False, "The creation entry names no creator to compare the approver with."
    if (creator_id is not None and creator_id == approver_id) or _credential_identity(read.created) in identities:
        return False, (
            "The approval was made by the agent that created the permit, or by the identity its creation entry records."
        )
    # An agent is the requester by `agentId`, or by a `subject` that is its own
    # agent id in any letter case.
    is_requester_agent = approver_id is not None and (
        agent_id == approver_id or (approver.role == "agent" and subject.lower() == approver_id)
    )
    if is_requester_agent or any(
        subject == identity.sub and issuer in (None, identity.iss) for identity in identities
    ):
        return False, "The approval was made by the party `requestedBy` names."
    return True, (
        "The approver is neither the creator nor the party `requestedBy` names, by every identity the entries record."
    )


def _action_digest_consistent(entries: Sequence[_Entry], read: _PermitChain) -> _Finding:
    signed = _payload_of(read.created)
    digest = _text(signed.get("actionDigest"))
    criteria = _mapping(signed.get("criteria"))
    if digest is None or criteria is None or digest_of(criteria) != digest:
        return False, "The creation entry does not sign an `actionDigest` over `criteria` that hash to it."
    others = [e for e in entries if _is_permit_entry(e)]
    wrong = [_position_of(e) for e in others if _payload_of(e).get("actionDigest") != digest]
    if wrong:
        return False, f"Chain {_at(wrong)} name another action digest than the creation entry's."
    return True, (
        "The digest recomputed from `criteria` is the one on the creation entry and "
        f"{_count(len(others), 'later permit entry', 'later permit entries')}."
    )


def _redemptions_within_approval(read: _PermitChain) -> _Finding:
    if not read.redeemed:
        return True, "The permit was never redeemed."
    if read.approved is None:
        return False, f"The chain holds no approval, and the permit has {_count(len(read.redeemed), 'redemption')}."
    deadline = rfc3339_ms(_payload_of(read.approved).get("deadline"))
    if deadline is None:
        return False, "The approval entry names no deadline to hold the redemptions to."
    approved_at = _position_of(read.approved)
    early = [_position_of(e) for e in read.redeemed if _position_of(e) < approved_at]
    if early:
        return False, f"Chain {_at(early)} redeem the permit before entry {approved_at} approved it."
    # The envelope's time is a whole second on the host's clock, so the
    # deadline is taken up to one and the clock allowance added.
    last_second = -(-deadline // 1000) + REDEMPTION_MAX_LEAD_SECONDS
    late: list[int] = []
    for entry in read.redeemed:
        claim = _claim_of(entry)
        if claim is not None and claim.iat > last_second:
            late.append(_position_of(entry))
    ended = _iso_of_ms(deadline)
    if late:
        return False, f"Chain {_at(late)}, by the time the envelope signs, came after the approval ended at {ended}."
    return True, (
        f"{_count(len(read.redeemed), 'redemption')} after the approval at entry {approved_at} and within its "
        f"deadline at {ended}, by the time each envelope signs."
    )


def _redemption_numbers_complete(read: _PermitChain) -> _Finding:
    numbers = [safe_int(_payload_of(e).get("redemptionNumber")) for e in read.redeemed]
    used = len(numbers)
    if numbers != list(range(1, used + 1)):
        shown = ", ".join("?" if n is None else str(n) for n in numbers)
        return False, f"The chain's redemptions are numbered {shown}, not 1 to {used} in order."
    if len({_text(_payload_of(e).get("requestId")) for e in read.redeemed}) != used:
        return False, "Two redemptions carry the same `requestId`; each use has its own."
    if used == 0:
        return True, "There is no redemption to number."
    allowed = safe_int(_payload_of(read.approved).get("redemptionsAllowed")) if read.approved is not None else 0
    if allowed is None:
        return False, "The approval entry does not say how many redemptions it allowed."
    if used > allowed:
        return False, f"The permit has {_count(used, 'redemption')}, and its approval allowed {allowed}."
    return True, f"Numbered 1 to {used} with no gap or repeat, of {allowed} allowed."


def _exhausted_by(read: _PermitChain) -> _Entry | None:
    """The redemption that used the last use the approval allowed, after which
    the Server takes no call on the permit."""
    allowed = safe_int(_payload_of(read.approved).get("redemptionsAllowed")) if read.approved is not None else None
    if allowed is None:
        return None
    return next((e for e in read.redeemed if safe_int(_payload_of(e).get("redemptionNumber")) == allowed), None)


def _end_of(read: _PermitChain) -> _Entry | None:
    """The entry after which the permit takes nothing more: a denial,
    revocation or expiry, or the redemption that used its last use."""
    ends = [e for e in (read.denied, read.revoked, read.expired, _exhausted_by(read)) if e is not None]
    return min(ends, key=_position_of, default=None)


def _tail_of(entries: Sequence[_Entry], expected_entry_count: int | None, intact: bool) -> PermitEvidenceTail:
    """A caller-supplied count that an intact chain meets pins the tail.
    Nothing in the export does: its counts are unsigned, and its checkpoint is
    a floor."""
    last = _position_of(entries[-1]) if entries else None
    if intact and expected_entry_count is not None and expected_entry_count == len(entries):
        return PermitEvidenceTail(pinned=True, by="expected_entry_count", last_position=last)
    return PermitEvidenceTail(pinned=False, by=None, last_position=last)


def _no_redemption_after_end(
    read: _PermitChain, tail: PermitEvidenceTail, entries: int, expected: int | None
) -> _Finding:
    ended = _end_of(read)
    if ended is None:
        if tail.pinned:
            return True, "The permit was not denied, revoked, expired or used up."
        unheld = (
            "This export holds no entry that ends the permit (a denial, a revocation, an expiry or its last "
            "redemption), and nothing holds its last entry to the chain's, so a later entry is not ruled out: a "
            "checkpoint shows the chain was at least that long, not that it ends there."
        )
        if expected is None:
            return True, (
                f"{unheld} Verify with expected_entry_count set to the number of entries the Server reports for "
                "this record."
            )
        if expected == entries:
            return True, f"{unheld} The count given is met, and holds nothing while the chain under it is not established."
        return True, f"{unheld} The export holds {_count(entries, 'entry', 'entries')} where expected_entry_count is {expected}."
    end = _position_of(ended)
    after = [_position_of(e) for e in read.redeemed if _position_of(e) > end]
    if after:
        return False, f"Chain {_at(after)} redeem the permit after entry {end} ended it."
    # An ended permit stays ended: an approval written after the end is not one the Server gives.
    approved_after = [_position_of(e) for e in read.approvals if _position_of(e) > end]
    if approved_after:
        return False, f"Chain {_at(approved_after)} approve the permit after entry {end} ended it."
    return True, f"Nothing was redeemed or approved after chain entry {end} ended the permit."


def _entries_of(export_data: Mapping[str, Any]) -> list[_Entry]:
    raw = export_data.get("entries")
    if not isinstance(raw, (list, tuple)):
        return []
    return [entry for entry in map(_mapping, cast("Sequence[object]", raw)) if entry is not None]


def _as_document(export_data: Mapping[str, Any] | BaseModel) -> Mapping[str, Any]:
    return export_data.model_dump(by_alias=True) if isinstance(export_data, BaseModel) else export_data


def is_permit_export(export_data: Mapping[str, Any] | BaseModel) -> bool:
    """Whether a record audit export is a permit's: its creation entry signs an
    action digest, or it holds a permit entry."""
    document = _mapping(_as_document(export_data))
    return document is not None and any(
        _is_permit_entry(e)
        or (e.get("entryType") == "RECORD_CREATED" and isinstance(_payload_of(e).get("actionDigest"), str))
        for e in _entries_of(document)
    )


def verify_permit_evidence(
    export_data: Mapping[str, Any] | BaseModel,
    *,
    public_keys: Mapping[str, str] | Sequence[Any] | BaseModel | None = None,
    require_key_id: str | None = None,
    require_supplied_keys: bool = False,
    agent_keys: Sequence[Mapping[str, Any]] | None = None,
    federation_keys: Mapping[str, str] | Sequence[Mapping[str, Any]] | None = None,
    trust_anchors: str | Sequence[str] | None = None,
    distrusted_keys: str | Sequence[str | DistrustedKey] | None = None,
    allow_after_retirement: bool = False,
    expected_entry_count: int | None = None,
    anchor_documents: Sequence[AnchorDocumentInput | Mapping[str, Any]] | None = None,
    compliance_records: object = None,
    export_date: str | None = None,
    acknowledgements: Sequence[object] | None = None,
) -> PermitEvidence | None:
    """Read a permit's evidence off its record audit export
    (``client.records.get_audit_export()``, or the parsed JSON) and run the
    checks. Returns ``None`` for an export that is not a permit's.

    The options are :func:`~agledger.verify.verify_export`'s: the chain is
    verified with them and ``chain_intact`` reports the result, so pass
    ``trust_anchors`` and keys here as for any export. Report ``verdict`` and
    ``valid`` for a permit's export, in place of the chain's own. Pass
    ``expected_entry_count``, the number of entries the Server reports for the
    record, to hold the export's last entry: ``status`` is given when
    something does."""
    document = _as_document(export_data)
    chain = verify_export(
        document,
        public_keys=public_keys,
        require_key_id=require_key_id,
        require_supplied_keys=require_supplied_keys,
        agent_keys=agent_keys,
        federation_keys=federation_keys,
        trust_anchors=trust_anchors,
        distrusted_keys=distrusted_keys,
        allow_after_retirement=allow_after_retirement,
        expected_entry_count=expected_entry_count,
        anchor_documents=anchor_documents,
        compliance_records=compliance_records,
        export_date=export_date,
        acknowledgements=acknowledgements,
    )
    return read_permit_evidence(document, chain, expected_entry_count)


def read_permit_evidence(
    document: Mapping[str, Any], chain: VerifyExportResult, expected_entry_count: int | None
) -> PermitEvidence | None:
    """:func:`verify_permit_evidence` over a chain already verified, with the
    ``expected_entry_count`` it was verified with."""
    if not is_permit_export(document):
        return None
    entries = sorted(_entries_of(document), key=_position_of)
    read = _read_chain(entries)
    signed = _payload_of(read.created)
    approval = _payload_of(read.approved)
    decided = read.approved if read.approved is not None else read.denied

    intact = _chain_intact(chain, len(entries))
    tail = _tail_of(entries, expected_entry_count, intact[0])
    findings: dict[PermitEvidenceCheckName, _Finding] = {
        "chain_intact": intact,
        "decider_is_separate": _decider_is_separate(read),
        "action_digest_consistent": _action_digest_consistent(entries, read),
        "redemptions_within_approval": _redemptions_within_approval(read),
        "redemption_numbers_complete": _redemption_numbers_complete(read),
        "no_redemption_after_end": _no_redemption_after_end(read, tail, len(entries), expected_entry_count),
    }

    def check_of(name: PermitEvidenceCheckName) -> PermitEvidenceCheck:
        passed, detail = findings[name]
        refuted = name != "chain_intact" or chain.verdict == "failed"
        return PermitEvidenceCheck(
            name, passed, "passed" if passed else "failed" if refuted else "not_established", detail
        )

    checks = [check_of(name) for name in PERMIT_EVIDENCE_CHECKS]
    failed_checks: list[PermitEvidenceCheckName] = [c.name for c in checks if c.outcome == "failed"]

    def status_of(entry: _Entry) -> str | None:
        payload = _payload_of(entry)
        named = _text(payload.get("newStatus"))
        return named if named is not None else _text(payload.get("status"))

    # An entry's status is read off its payload, which is the signed one only when the chain verifies.
    last_status: str | None = None
    for entry in entries if intact[0] else ():
        named = status_of(entry)
        last_status = named if named is not None else last_status
    ended = _end_of(read) if intact[0] else None
    ended_status = (status_of(ended) or last_status) if ended is not None else None

    note = approval.get("note")
    metadata = _mapping(document.get("exportMetadata")) or {}
    record_id = _text(metadata.get("recordId"))
    if record_id is None and read.created is not None:
        record_id = _text(read.created.get("recordId"))

    not_checked = [
        PermitEvidenceNotChecked(
            "record_matches_chain",
            "The record row is in the Server's database, not in the export; "
            "GET /v1/records/{id}/permit-evidence compares it with the chain.",
        ),
        PermitEvidenceNotChecked(
            "redemptions_match_chain",
            "The stored redemption rows are in the Server's database, not in the export; "
            "GET /v1/records/{id}/permit-evidence compares them with the chain.",
        ),
    ]
    if read.approved is not None:
        not_checked.append(
            PermitEvidenceNotChecked(
                "registered_identities",
                "The approve call also compared the identities registered on the agents involved, which the "
                "entries do not record.",
            )
        )
    not_checked += [
        PermitEvidenceNotChecked(
            "entry_times",
            "The time shown for an entry is the database's stamp, which no signature covers. The envelope signs its "
            "own time, to the second, and the deadline check reads that one.",
        ),
        PermitEvidenceNotChecked(
            "action_performed",
            "A redemption says the creator was cleared to act; whether the action was then performed is not in the "
            "ledger.",
        ),
    ]

    return PermitEvidence(
        record_id=record_id or "",
        verdict="failed" if failed_checks else chain.verdict,
        valid=chain.valid and not failed_checks,
        overall="inconsistent" if failed_checks else "consistent" if all(c.passed for c in checks) else "unproven",
        failed_checks=failed_checks,
        status=ended_status if ended is not None else last_status if tail.pinned else None,
        last_entry_status=last_status,
        tail=tail,
        action_digest=_text(signed.get("actionDigest")),
        criteria=_dict_or_none(signed.get("criteria")),
        requested_by=_dict_or_none(signed.get("requestedBy")),
        principal_agent_id=_text(signed.get("principalAgentId")),
        request=PermitEvidenceRequest(
            _iso(read.created.get("createdAt")), _actor_of(read.created), _iso(signed.get("deadline"))
        )
        if read.created is not None
        else None,
        decision=PermitEvidenceDecision(
            outcome="approved" if read.approved is not None else "denied" if read.denied is not None else "none",
            decided_at=_iso(decided.get("createdAt")) if decided is not None else None,
            actor=_actor_of(decided) if decided is not None else None,
            statement=_text(note if note is not None else _payload_of(read.denied).get("reason")),
            deadline=_iso(approval.get("deadline")),
            redemptions_allowed=safe_int(approval.get("redemptionsAllowed")),
        ),
        redemptions=[
            PermitEvidenceRedemption(
                redemption_number=safe_int(_payload_of(e).get("redemptionNumber")),
                request_id=_text(_payload_of(e).get("requestId")),
                redeemed_at=_iso(e.get("createdAt")),
                redeemed_by_key_id=_actor_of(e).key_id,
                chain_position=_position_of(e),
            )
            for e in read.redeemed
        ],
        revocation=PermitEvidenceRevocation(
            _iso(read.revoked.get("createdAt")),
            _actor_of(read.revoked),
            _text(_payload_of(read.revoked).get("reason")),
        )
        if read.revoked is not None
        else None,
        expiry=PermitEvidenceExpiry(
            _iso(read.expired.get("createdAt")), _text(_payload_of(read.expired).get("previousStatus"))
        )
        if read.expired is not None
        else None,
        checks=checks,
        not_checked=not_checked,
        chain=chain,
    )
