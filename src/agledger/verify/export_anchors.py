"""What an export's ``checkpointEvidence`` block says beside its checkpoint,
held to the export itself and to the anchor bucket: the coverage fields
against the entries the export carries, the acknowledgements of lost history
it lists, and anchor documents the caller supplies against the chain.

Mirrors verify-core ``export-anchors.ts``."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from agledger.verify.anchors import (
    AcknowledgementReport,
    AnchorChainView,
    AnchorComparison,
    AnchorDocumentInput,
    AnchorFinding,
    HeldInPart,
    RewindAcknowledgement,
    _b64_bytes,  # pyright: ignore[reportPrivateUsage]
    _is_number,  # pyright: ignore[reportPrivateUsage]
    _is_safe_integer,  # pyright: ignore[reportPrivateUsage]
    _strict_eq,  # pyright: ignore[reportPrivateUsage]
    compare_checkpoint_anchors,
    js_json,
    js_number,
    verify_rewind_acknowledgements,
)
from agledger.verify.failures import FailureCode
from agledger.verify.verify_export import CheckApplicability, KeyCache

__all__ = [
    "CheckpointCoverageReport",
    "EmbeddedCheckpoint",
    "ExportAnchorsReport",
    "ExportAnchorsWalkView",
    "ExportEvidenceFinding",
    "verify_checkpoint_coverage",
    "verify_export_anchors",
]

@dataclass(frozen=True)
class ExportEvidenceFinding:
    position: int | float
    code: FailureCode
    detail: str


@dataclass
class CheckpointCoverageReport:
    """How the coverage fields of ``checkpointEvidence`` stand against the
    entries. ``applicability`` is ``applied`` when the block states at least
    one coverage field; ``checked`` lists the fields held to the entries and
    the embedded checkpoint."""

    applicability: CheckApplicability = "skipped_no_input"
    checked: list[str] = field(default_factory=list[str])

    def to_json(self) -> dict[str, Any]:
        return {"applicability": self.applicability, "checked": list(self.checked)}


@dataclass(frozen=True)
class EmbeddedCheckpoint:
    """Whether a supplied document holds the embedded checkpoint.
    ``same_bytes``: a document at its position carries the same envelope.
    ``same_tip``: one carries a checkpoint re-signed over the same tip, as
    after a restore. ``absent``: documents were supplied and none is at that
    position (``checkpointEvidence.anchor.pending`` says when it has not
    landed yet)."""

    position: int
    #: ``checkpointEvidence.anchor.objectKey``, the Server's unsigned hint of where it lies.
    object_key: str | None
    found: Literal["same_bytes", "same_tip", "absent"]
    source: str | None

    def to_json(self) -> dict[str, Any]:
        return {"position": self.position, "objectKey": self.object_key, "found": self.found, "source": self.source}


@dataclass
class ExportAnchorsReport(AnchorComparison):
    """The export's anchors: the comparison, and where the embedded checkpoint
    stands in the bucket (None with no documents or no embedded checkpoint)."""

    embedded_checkpoint: EmbeddedCheckpoint | None = None

    def to_json(self) -> dict[str, Any]:
        out = super().to_json()
        out["embeddedCheckpoint"] = self.embedded_checkpoint.to_json() if self.embedded_checkpoint is not None else None
        return out


def _max_position(positions: Sequence[object]) -> int | float | None:
    """``Math.max(...positions)``, or None for none; NaN once any is not a number."""
    if len(positions) == 0:
        return None
    if not all(_is_number(p) for p in positions):
        return float("nan")
    return max(cast("Sequence[float]", positions))


def verify_checkpoint_coverage(
    evidence: object, positions: Sequence[object]
) -> tuple[CheckpointCoverageReport, ExportEvidenceFinding | None]:
    """Hold ``lastEntryPosition``, ``coveredThroughPosition``, ``coverage``,
    ``uncoveredFromPosition`` and ``uncoveredEntries`` to the entries the
    export carries and the checkpoint it embeds, by the rule the Server
    computes them with. Each is checked only when the block states it. A
    stated last position above the last entry carried is CHAIN_POSITION_GAP
    (entries were cut); every other disagreement is
    CHECKPOINT_COVERAGE_MISMATCH. Mirrors verify-core
    ``verifyCheckpointCoverage``."""
    report = CheckpointCoverageReport()
    if not isinstance(evidence, Mapping):
        return report, None
    ev = cast("Mapping[str, Any]", evidence)
    held = _max_position(positions)
    cp_raw = ev.get("checkpoint")
    cp = cast("Mapping[str, Any]", cp_raw) if isinstance(cp_raw, Mapping) else None
    cp_at = cast("int", cp["chainPosition"]) if cp is not None and _is_safe_integer(cp.get("chainPosition")) else None
    expected: dict[str, object] = {"lastEntryPosition": held, "coveredThroughPosition": cp_at}
    if cp_at is None:
        expected.update(
            coverage="no_checkpoint",
            uncoveredFromPosition=None if held is None else 1,
            uncoveredEntries=held if held is not None else 0,
        )
    elif held is None or cp_at > held:
        expected.update(coverage="chain_short_of_checkpoint", uncoveredFromPosition=None, uncoveredEntries=0)
    elif cp_at == held:
        expected.update(coverage="tip_covered", uncoveredFromPosition=None, uncoveredEntries=0)
    else:
        expected.update(coverage="tip_uncovered", uncoveredFromPosition=cp_at + 1, uncoveredEntries=held - cp_at)
    differs: list[str] = []
    for name, want in expected.items():
        if name not in ev:
            continue
        report.checked.append(name)
        if not _strict_eq(ev[name], want):
            differs.append(
                f"{name} {js_json(ev[name])} where the export's entries and checkpoint give {js_json(want)}"
            )
    if report.checked:
        report.applicability = "applied"
    stated = ev.get("lastEntryPosition")
    floor = held if held is not None else 0
    if _is_safe_integer(stated) and cast("int", stated) > floor:
        return report, ExportEvidenceFinding(
            floor + 1,
            "CHAIN_POSITION_GAP",
            f"checkpointEvidence.lastEntryPosition is {js_number(cast('int', stated))} and the last entry the export "
            f"carries is at {'no position' if held is None else js_number(held)}: entries {js_number(floor + 1)} "
            f"through {js_number(cast('int', stated))} were cut from the export.",
        )
    if differs:
        return report, ExportEvidenceFinding(
            0, "CHECKPOINT_COVERAGE_MISMATCH", f"checkpointEvidence states {'; '.join(differs)}."
        )
    return report, None


@dataclass(frozen=True)
class ExportAnchorsWalkView:
    """What a page walk adds to one chain's anchor comparison, where the
    chain came from pages rather than from a record export."""

    #: The latest signed iat judged when the evidence block states no
    #: ``anchorsJudgedThroughIat``; None for none.
    judged_through_iat: int | None
    #: ``judged_through_iat`` comes from the caller's read time, and takes
    #: precedence over the evidence block's.
    read_time_given: bool = False
    #: The run the walk holds, when it holds the chain in part.
    held_in_part: HeldInPart | None = None
    #: Acknowledgements of lost history read beside the export's own (a
    #: walk's platform-ops chain).
    acknowledgements: Sequence[RewindAcknowledgement] = ()
    #: ``(chain position, sha256 of coseSign1)`` of checkpoint envelopes the
    #: walk holds for the chain beside the evidence block's.
    checkpoints: Sequence[tuple[object, str]] = ()


def verify_export_anchors(
    chain_key: str,
    evidence: object,
    entries: Sequence[tuple[object, object]],
    documents: Sequence[AnchorDocumentInput] | None,
    keys: KeyCache,
    signing_since: str | None,
    walk: ExportAnchorsWalkView | None = None,
    caller_judged_through_iat: int | None = None,
) -> tuple[ExportAnchorsReport, AcknowledgementReport, list[AnchorFinding]]:
    """Verify the acknowledgements ``checkpointEvidence.acknowledgedRewinds``
    lists, then compare the supplied anchor documents with the export's chain,
    judging only anchors signed at or before ``anchorsJudgedThroughIat`` (or,
    on a walk whose block states none, the walk's own judged-through time).
    ``entries`` is each entry's (chain position, payload hash). Returns the
    anchors report, the acknowledgement report and the findings, the
    acknowledgements' first. ``caller_judged_through_iat``, from the read
    time the caller gave, takes precedence over both, which are unsigned.
    Mirrors verify-core ``verifyExportAnchors``."""
    ev: Mapping[str, Any] = cast("Mapping[str, Any]", evidence) if isinstance(evidence, Mapping) else {}
    ack_report, acknowledgements, ack_findings = verify_rewind_acknowledgements(
        ev.get("acknowledgedRewinds"),
        chain_key,
        keys,
        signing_since,
    )
    stated = ev.get("anchorsJudgedThroughIat")
    # The caller's read time first: the block's and the pages' are unsigned.
    read_time_given = caller_judged_through_iat is not None or (walk is not None and walk.read_time_given)
    judged = (
        caller_judged_through_iat
        if caller_judged_through_iat is not None
        else walk.judged_through_iat
        if walk is not None and walk.read_time_given
        else cast("int", stated)
        if _is_safe_integer(stated)
        else walk.judged_through_iat
        if walk is not None
        else None
    )
    cp_raw = ev.get("checkpoint")
    cp = cast("Mapping[str, Any]", cp_raw) if isinstance(cp_raw, Mapping) else None
    cp_at = cast("int", cp["chainPosition"]) if cp is not None and _is_safe_integer(cp.get("chainPosition")) else None
    cp_sha = (
        hashlib.sha256(_b64_bytes(cp["coseSign1"])).hexdigest()
        if cp is not None and isinstance(cp.get("coseSign1"), str)
        else None
    )
    held = _max_position([e[0] for e in entries])
    comparison = compare_checkpoint_anchors(
        documents or [],
        AnchorChainView(
            chain_key=chain_key,
            entries=entries,
            last_entry_position=held,
            judged_through_iat=judged,
            read_time_given=read_time_given,
            checkpoints=[
                *([(cp_at, cp_sha)] if cp_at is not None and cp_sha is not None else []),
                *(walk.checkpoints if walk is not None else ()),
            ],
            held_in_part=walk.held_in_part if walk is not None else None,
        ),
        keys,
        [*acknowledgements, *(walk.acknowledgements if walk is not None else ())],
    )
    embedded: EmbeddedCheckpoint | None = None
    if cp_at is not None and len(documents or []) > 0:
        anchor_raw = ev.get("anchor")
        anchor = cast("Mapping[str, Any]", anchor_raw) if isinstance(anchor_raw, Mapping) else None
        object_key = anchor["objectKey"] if anchor is not None and isinstance(anchor.get("objectKey"), str) else None
        at = [v for v in comparison.verdicts if _strict_eq(v.position, cp_at) and v.kind == "agree"]
        same = next((v for v in at if v.how == "same_bytes"), at[0] if at else None)
        embedded = EmbeddedCheckpoint(
            position=cp_at,
            object_key=object_key,
            found="absent" if same is None or same.how is None else same.how,
            source=same.source if same is not None else None,
        )
    report = ExportAnchorsReport(
        applicability=comparison.applicability,
        chain_key=comparison.chain_key,
        judged_through_iat=comparison.judged_through_iat,
        verdicts=comparison.verdicts,
        counts=comparison.counts,
        findings=comparison.findings,
        capped=comparison.capped,
        embedded_checkpoint=embedded,
    )
    return report, ack_report, [*ack_findings, *comparison.findings]


def empty_export_anchors(chain_key: str) -> ExportAnchorsReport:
    """The anchors report of an export no check reached."""
    return ExportAnchorsReport(applicability="skipped_no_input", chain_key=chain_key, judged_through_iat=None)
