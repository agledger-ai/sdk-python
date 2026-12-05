"""Dump-format shapes and report types for the offline full-vault verifier.

Dump rows are read straight from NDJSON as plain ``dict`` (snake_case keys, the
DB column names): like the TS ``loader.ts``, the loader does not validate row
shapes beyond what the walk needs; the verifier itself catches semantic
problems. Only the OUTPUT (report) side is typed, so callers get a stable shape.

This module deliberately imports neither ``pydantic`` nor ``httpx``: the dump
verification path's only third-party needs are ``cbor2`` + ``cryptography``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from agledger.verify.failures import FailureCode
from agledger.verify.federation_wire import FederationWireCounts
from agledger.verify.key_statements import (
    KeyTrustReport,
    Verdict as _Verdict,
    no_anchor_report,
)

#: One loaded dump row, keyed by DB column name (snake_case), as parsed from
#: NDJSON. Aliased for readability at call sites.
DumpRow = dict[str, Any]

if TYPE_CHECKING:
    from agledger.verify.dump_anchors import DumpAnchorsReport
    from agledger.verify.verify_export import VerdictCap


def _no_caps() -> list[VerdictCap]:
    return []


@dataclass
class Dump:
    """The six NDJSON files of a full-vault dump, and the two batch files a
    Server that signs entries in batches adds, parsed into row lists."""

    vault_entries: list[DumpRow] = field(default_factory=list[DumpRow])
    vault_checkpoints: list[DumpRow] = field(default_factory=list[DumpRow])
    signing_keys: list[DumpRow] = field(default_factory=list[DumpRow])
    org_admin_reads: list[DumpRow] = field(default_factory=list[DumpRow])
    org_admin_reads_checkpoints: list[DumpRow] = field(default_factory=list[DumpRow])
    key_statements: list[DumpRow] = field(default_factory=list[DumpRow])
    """``vault_key_statements.ndjson``: the signed key statements, with the
    write time the trust walk orders them by."""
    batch_heads: list[DumpRow] = field(default_factory=list[DumpRow])
    """``vault_batch_heads.ndjson``; empty on a dump from a Server that signs
    every entry itself."""
    batch_leaves: list[DumpRow] = field(default_factory=list[DumpRow])
    """``vault_batch_leaves.ndjson``: one row per batched entry in the dump."""
    history_seals: list[DumpRow] = field(default_factory=list[DumpRow])
    """``vault_history_seals.ndjson``: one row per history seal; empty on a
    dump from a Server that never retired a classical key from an ML-DSA one."""
    history_seal_leaves: list[DumpRow] = field(default_factory=list[DumpRow])
    """``vault_history_seal_leaves.ndjson``: one row per seal per chain in the dump."""


@dataclass
class Failure:
    code: FailureCode
    message: str
    #: Record id (or schema chain key) for vault failures, org id for org-reads failures.
    scope_id: str | None = None
    position: int | None = None
    leaf_index: int | None = None
    tree_size: int | None = None
    signing_key_id: str | None = None

    def to_json(self) -> dict[str, Any]:
        """camelCase dict, omitting unset optional fields: byte-compatible with
        the TS ``Failure`` JSON (TS ``JSON.stringify`` drops ``undefined``)."""
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        optional = {
            "scopeId": self.scope_id,
            "position": self.position,
            "leafIndex": self.leaf_index,
            "treeSize": self.tree_size,
            "signingKeyId": self.signing_key_id,
        }
        out.update({k: v for k, v in optional.items() if v is not None})
        return out


#: Failures listed in a report's JSON, as ``@agledger/verify`` caps them: a
#: systemic problem on a large vault yields one per entry. ``failureCount``
#: carries the true total.
MAX_REPORTED_FAILURES = 1000

_PLATFORM_OPS_RECORD_ID = "00000000-0000-0000-0000-000000000000"


def chain_of_scope(scope_id: str) -> tuple[Literal["record", "admin", "schema"], str | None, str | None]:
    """Name a chain scope (a record id or a dump ``chain_key``) as the Server
    does: ``(chain, record_id, org_id)``. Mirrors verify-core ``chainOfScope``."""
    if scope_id.startswith("schema:"):
        org = scope_id[len("schema:") :]
        return ("schema", None, None if org == "__platform__" else org)
    if scope_id.lower() == _PLATFORM_OPS_RECORD_ID:
        return ("admin", None, None)
    return ("record", scope_id, None)


@dataclass
class AccountedEntry:
    """A dump entry whose signature verifies under a key ``distrusted_keys``
    names, that falls outside what the key is trusted for (the key is
    unanchored, or the entry was written at or after its cutoff), and that was
    written before a key the walk trusts retired it. The distrust entry and
    that retirement account for it, as the Server's scan lists it in
    ``distrustedEntries``: listed, not verified, and it fails nothing. Mirrors
    verify-core ``AccountedEntry``, field for field."""

    chain: Literal["record", "admin", "schema"]
    record_id: str | None
    org_id: str | None
    scope_id: str
    position: int
    key_id: str
    detail: str
    code: Literal["CHAIN_SIGNED_BY_DISTRUSTED_KEY"] = "CHAIN_SIGNED_BY_DISTRUSTED_KEY"

    def to_json(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "chain": self.chain,
            "recordId": self.record_id,
            "orgId": self.org_id,
            "scopeId": self.scope_id,
            "position": self.position,
            "keyId": self.key_id,
            "detail": self.detail,
        }


@dataclass
class AccountedReadLogEntry:
    """A read-log leaf or tree head set aside: signed by a ``distrusted_keys``
    key, verifying under it, and written inside what that entry and the
    retirement a trusted key signed account for. The Server's scan lists the
    same rows in ``orgAdminReads.distrustedEntries``. Listed, never verified,
    never a failure. A leaf keeps its index, hash and claim checks; a tree
    head's leaf count and root are not compared. ``at`` is the leaf index or
    the tree size. Mirrors ``@agledger/verify``'s ``AccountedReadLogEntry``,
    field for field."""

    org_id: str
    kind: Literal["leaf", "checkpoint"]
    at: int
    key_id: str
    detail: str
    code: Literal["CHAIN_SIGNED_BY_DISTRUSTED_KEY"] = "CHAIN_SIGNED_BY_DISTRUSTED_KEY"

    def to_json(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "orgId": self.org_id,
            "kind": self.kind,
            "at": self.at,
            "keyId": self.key_id,
            "detail": self.detail,
        }


@dataclass
class AgentSignatureCounts:
    """Agent signatures on the chain.

    ``present`` counts entries that passed every other check and whose signed
    payload carries ``predicate.on_behalf_of.agent_signature``; ``verified``
    counts those re-checked against a key passed as ``agent_keys`` and found
    good. ``present > verified`` on a valid chain means some were not checked
    (no key supplied, or the identity was a caller assertion), never that they
    failed."""

    present: int = 0
    verified: int = 0


@dataclass(frozen=True)
class UnsealedKey:
    """A classical key no history seal covers, with what would seal it."""

    key_id: str
    detail: str

    def to_json(self) -> dict[str, Any]:
        return {"keyId": self.key_id, "detail": self.detail}


@dataclass
class HistorySealCounts:
    """How the entries classical keys signed stand against the artifact's
    history seals; all zero when no seal policy applies. ``unsealed`` entries
    are valid and rest on their classical signature alone; a result that
    carries any reads ``unanchored``, never ``trusted``. Mirrors
    ``HistorySealCounts`` in ``@agledger/verify-core``."""

    sealed: int = 0
    """Entries at or below their chain's leaf in the seal covering their key."""
    unsealed: int = 0
    """Valid entries under a classical key that no seal covers."""
    unsealed_keys: list[UnsealedKey] = field(default_factory=list[UnsealedKey])
    """Each such key, once, with what would seal it."""

    def to_json(self) -> dict[str, Any]:
        return {
            "sealed": self.sealed,
            "unsealed": self.unsealed,
            "unsealedKeys": [k.to_json() for k in self.unsealed_keys],
        }


@dataclass
class VaultChainsReport:
    record_count: int = 0
    entry_count: int = 0
    checkpoint_count: int = 0
    failures: list[Failure] = field(default_factory=list[Failure])
    accounted: list[AccountedEntry] = field(default_factory=list[AccountedEntry])
    """Entries a distrusted key signed that its entry and a trusted key's
    retirement of it account for (see :class:`AccountedEntry`). They fail
    nothing, and a report should list them. The JSON caps them as it caps
    ``failures``; ``accountedCount`` carries the true total."""
    accounted_checkpoints: list[AccountedEntry] = field(default_factory=list[AccountedEntry])
    """Vault checkpoints set aside the same way: signed by a
    ``distrusted_keys`` key, verifying under it, and written inside what the
    entry and the trusted retirement account for, as the Server's scan lists
    them in ``distrustedCheckpoints``. A checkpoint set aside is never
    evidence: its position and hash are not compared with the chain.
    ``position`` is the checkpoint's chain position. The JSON caps them as it
    caps ``failures`` (``accountedCheckpoints``); ``accountedCheckpointCount``
    carries the true total."""
    agent_signatures_present: int = 0
    """Entries that passed every other check and whose signed payload carries
    ``predicate.on_behalf_of.agent_signature``, across every chain."""
    agent_signatures_verified: int = 0
    """Of those, the ones re-checked against a key passed as ``agent_keys`` and
    found good. ``present > verified`` on a clean report means some were not
    checked (no key for their cert, or a caller-asserted identity)."""
    agent_and_federation_keys: list[str] = field(default_factory=list[str])
    """The agent cert keys (supplied, and those taken from the chain) and the
    federation keys this pass held signatures to, as SPKI DER base64: where an
    uncomputable algorithm can come from beside the vault's own keys. Not in
    the JSON."""
    federation_wire: FederationWireCounts = field(default_factory=FederationWireCounts)
    """Federation messages sealed on the vault (``payload.wire`` on a receiving
    Server's FEDERATION_* entries), the shape ``verify_export`` reports:
    ``present`` on entries that passed every other check, each held to its body
    hash and to its entry; ``verified`` also re-checked under a
    ``federation_keys`` entry for the sending hub; ``failed`` those that failed
    a check; ``after_retirement`` verified ones the sender signed under a key
    its history had retired. ``present - verified - failed`` is the messages
    from a hub no key was supplied for."""
    cert_keys_from_chain: int = 0
    """Agent cert public keys taken from the dump itself: the ``publicKeyJwk``
    each ``EPHEMERAL_CERT_ISSUED`` entry signs on the platform-ops chain,
    counted once per key and only from a chain that verified clean. Used
    beside any ``agent_keys`` the caller passed. Zero on an org-scoped dump,
    which leaves that chain out, and for certs a Server older than 1.8.0
    issued."""
    signed_entries: int = 0
    """Vault entries whose signature verified. Under a key walk each verified
    under an anchored key; with none, the report's key trust is
    ``no_anchored_signature`` and a pass is ``unanchored``."""
    batched_entries: int = 0
    """How many of ``signed_entries`` carry no signature of their own and
    verified through a signed batch head."""
    pending_entries: int = 0
    """Batched entries no head in the dump covers yet, each written within 300
    seconds before the newest head. Not verified, and not counted in
    ``signed_entries``; a dump taken again later carries their leaves."""
    batch_head_count: int = 0
    """Rows in ``vault_batch_heads.ndjson``."""
    sealed_entries: int = 0
    """Entries a classical key signed that sit at or below their chain's leaf
    in the history seal covering that key. Zero when the walk reaches no
    ML-DSA key: no seal policy applies."""
    unsealed_entries: int = 0
    """Valid entries under a classical key no history seal covers. They rest
    on their classical signatures alone, so a report with any never reads
    ``trusted``."""
    history_seal_count: int = 0
    """Rows in ``vault_history_seals.ndjson``."""
    unsealed_keys: list[UnsealedKey] = field(default_factory=list[UnsealedKey])
    """Each classical key no seal covers, once, with what would seal it. A key
    lands here through an entry or a vault checkpoint it signed, and a report
    with any never reads ``trusted``."""
    anchors: DumpAnchorsReport | None = None
    """The anchor documents given (``anchor_documents``) against the chains, or
    None when none were given."""
    optional_checks: dict[str, Literal["applied", "skipped_no_input", "not_checked"]] = field(
        default_factory=lambda: dict.fromkeys(
            (
                "payload_binding",
                "oidc_actor",
                "actor_attribution",
                "key_temporal",
                "agent_signature",
                "key_anchoring",
                "federation_wire",
                "evidence_binding",
                "history_seal",
            ),
            "skipped_no_input",
        )
    )
    """Which input-gated checks ran: ``payload_binding``, ``oidc_actor``,
    ``actor_attribution``, ``key_temporal``, ``agent_signature`` and
    ``key_anchoring``, each ``applied`` once it ran on any chain, so "not
    checked anywhere" never reads as "passed". Mirrors the ``@agledger/verify``
    report. ``evidence_binding`` stays ``skipped_no_input``: a dump carries no
    inlined evidence."""
    checkpointed_chain_count: int = 0
    """How many of the ``record_count`` chains were compared with at least one
    checkpoint. A checkpoint is what holds a chain's length: a chain cut below
    one fails CHECKPOINT_ROW_MISSING. The remaining chains have no checkpoint
    the dump was judged against (none written yet, or only ones set aside), so
    their length is the dump's own."""

    @property
    def agent_signatures(self) -> AgentSignatureCounts:
        """``agent_signatures_present`` and ``agent_signatures_verified`` in the
        shape ``verify_export`` reports them."""
        return AgentSignatureCounts(present=self.agent_signatures_present, verified=self.agent_signatures_verified)

    @property
    def first_failure(self) -> Failure | None:
        """The first failure found, listed in the JSON or not; None when none."""
        return self.failures[0] if self.failures else None

    @property
    def first_refutation(self) -> Failure | None:
        """The first failure found that is not ``CHAIN_UNSUPPORTED_ALGORITHM``,
        listed in the JSON or not; None when none."""
        return next((f for f in self.failures if f.code != "CHAIN_UNSUPPORTED_ALGORITHM"), None)

    def to_json(self) -> dict[str, Any]:
        return {
            "recordCount": self.record_count,
            "entryCount": self.entry_count,
            "checkpointCount": self.checkpoint_count,
            "checkpointedChainCount": self.checkpointed_chain_count,
            "failures": [f.to_json() for f in self.failures[:MAX_REPORTED_FAILURES]],
            "failureCount": len(self.failures),
            "firstFailure": None if self.first_failure is None else self.first_failure.to_json(),
            "firstRefutation": None if self.first_refutation is None else self.first_refutation.to_json(),
            "accounted": [a.to_json() for a in self.accounted[:MAX_REPORTED_FAILURES]],
            "accountedCount": len(self.accounted),
            "accountedCheckpoints": [a.to_json() for a in self.accounted_checkpoints[:MAX_REPORTED_FAILURES]],
            "accountedCheckpointCount": len(self.accounted_checkpoints),
            "optionalChecks": dict(self.optional_checks),
            "agentSignatures": {
                "present": self.agent_signatures_present,
                "verified": self.agent_signatures_verified,
            },
            "federationWire": {
                "present": self.federation_wire.present,
                "verified": self.federation_wire.verified,
                "failed": self.federation_wire.failed,
                "afterRetirement": self.federation_wire.after_retirement,
            },
            "certKeysFromChain": self.cert_keys_from_chain,
            "signedEntries": self.signed_entries,
            "batchedEntries": self.batched_entries,
            "pendingEntries": self.pending_entries,
            "batchHeadCount": self.batch_head_count,
            "sealedEntries": self.sealed_entries,
            "unsealedEntries": self.unsealed_entries,
            "unsealedKeys": [k.to_json() for k in self.unsealed_keys],
            "historySealCount": self.history_seal_count,
            "anchors": None if self.anchors is None else self.anchors.to_json(),
        }


@dataclass
class WitnessCosignedCheckpoint:
    checkpoint_id: str
    witness_key_id: str

    def to_json(self) -> dict[str, Any]:
        return {"checkpointId": self.checkpoint_id, "witnessKeyId": self.witness_key_id}


@dataclass
class TenantAdminReadsReport:
    org_count: int = 0
    leaf_count: int = 0
    checkpoint_count: int = 0
    witness_cosigned_checkpoints: list[WitnessCosignedCheckpoint] = field(default_factory=list[WitnessCosignedCheckpoint])
    failures: list[Failure] = field(default_factory=list[Failure])
    accounted: list[AccountedReadLogEntry] = field(default_factory=list[AccountedReadLogEntry])
    """Leaves and tree heads set aside (see :class:`AccountedReadLogEntry`).
    They fail nothing, and a report should list them. The JSON caps them as it
    caps ``failures``; ``accountedCount`` carries the true total."""

    @property
    def first_failure(self) -> Failure | None:
        """The first failure found, listed in the JSON or not; None when none."""
        return self.failures[0] if self.failures else None

    @property
    def first_refutation(self) -> Failure | None:
        """The first failure found that is not ``CHAIN_UNSUPPORTED_ALGORITHM``,
        listed in the JSON or not; None when none."""
        return next((f for f in self.failures if f.code != "CHAIN_UNSUPPORTED_ALGORITHM"), None)

    def to_json(self) -> dict[str, Any]:
        return {
            "orgCount": self.org_count,
            "leafCount": self.leaf_count,
            "checkpointCount": self.checkpoint_count,
            "witnessCosignedCheckpoints": [
                w.to_json() for w in self.witness_cosigned_checkpoints
            ],
            "failures": [f.to_json() for f in self.failures[:MAX_REPORTED_FAILURES]],
            "failureCount": len(self.failures),
            "firstFailure": None if self.first_failure is None else self.first_failure.to_json(),
            "firstRefutation": None if self.first_refutation is None else self.first_refutation.to_json(),
            "accounted": [a.to_json() for a in self.accounted[:MAX_REPORTED_FAILURES]],
            "accountedCount": len(self.accounted),
        }


#: The overall verdict of a dump (see
#: :data:`agledger.verify.key_statements.Verdict`).
#:
#: - ``trusted``: every check ran clean, and every signing key was anchored by
#:   signed key statements to a ``trust_anchors`` pin.
#: - ``unanchored``: nothing failed, but no ``trust_anchors`` were given, so
#:   every key was taken from the dump's own ``vault_signing_keys``. The report
#:   passes (``ok``) and is flagged: a key written into the database alone would
#:   pass too, so it is not a trusted verdict until a pin is given. Also a
#:   pinned dump that failed only because the pin was not met or predates the
#:   move to ML-DSA (``ok`` false).
#: - ``unverifiable``: this host refused signature checks under an algorithm
#:   this build supports, and the dump would pass had exactly those checks
#:   verified. ``ok`` is false and the failures are listed, those that follow
#:   from the refused checks named in ``uncomputable.consequences``: nothing
#:   was found wrong, and the signatures this host refused were not verified.
#: - ``failed``: any other failure, including a signature under an algorithm
#:   this build cannot compute.
Verdict = _Verdict


@dataclass(frozen=True)
class UncomputableAlgorithm:
    """An algorithm a key commits to that could not be computed here, and why:
    ``host`` when this verifier build supports it and the host runtime refused
    to compute it (an active OpenSSL FIPS provider and Ed25519, or a
    ``cryptography`` build without ML-DSA), ``build`` when this verifier build
    cannot compute it. ``algorithm`` is None for a well-formed key of a type
    this build does not recognize at all. Mirrors verify-core
    ``UncomputableAlgorithm``."""

    algorithm: str | None
    cause: Literal["host", "build"]

    def to_json(self) -> dict[str, Any]:
        return {"algorithm": self.algorithm, "cause": self.cause}


@dataclass(frozen=True)
class HostRuntime:
    """Why this host computed none of the checks it refused, when the cause
    is the runtime as a whole rather than one algorithm: ``state``
    ``no-usable-provider`` is a ``cryptography`` build with no usable OpenSSL
    provider under the active OpenSSL configuration, so it computes nothing,
    not even SHA-256 (a pip wheel, which carries its own OpenSSL, under a
    configuration that activates only a FIPS provider that OpenSSL cannot
    load). ``library`` and ``openssl`` name the build; ``openssl_conf`` is
    ``OPENSSL_CONF``, or None when unset. JSON ``hostRuntime`` on
    :class:`Uncomputable`, present only in that state."""

    state: Literal["no-usable-provider"]
    library: str
    openssl: str
    openssl_conf: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "library": self.library,
            "openssl": self.openssl,
            "opensslConf": self.openssl_conf,
        }


@dataclass(frozen=True)
class Uncomputable:
    """The signature checks of a result that could not be computed
    (``CHAIN_UNSUPPORTED_ALGORITHM``, wherever it was reported, and the key
    statements the walk could not check), counted over the whole artifact,
    and the algorithms of its keys this host or build cannot compute. ``count`` 0 means every signature reached was computed.
    :func:`~agledger.verify.unverifiable_detail` gives the sentence to show.
    Mirrors verify-core ``Uncomputable``."""

    count: int = 0
    algorithms: list[UncomputableAlgorithm] = field(default_factory=list[UncomputableAlgorithm])
    consequences: list[str] = field(default_factory=list[str])
    """On an ``unverifiable`` result, the distinct failure codes other than
    ``CHAIN_UNSUPPORTED_ALGORITHM`` that follow from the checks this host
    refused (``KEY_CLOSURE_INVALID`` from a closure the walk could not reach,
    for one). Empty on any other verdict."""
    assumed: Literal["data", "data-and-key-statements"] | None = None
    """On an ``unverifiable`` result, what the rerun behind it assumed
    verified. ``data``: a trust anchor this host computes was given, so every
    key was trusted through signatures this host computed, and only
    signatures over data that this host refused were assumed.
    ``data-and-key-statements``: no such anchor, so the key statements this
    host could not check were assumed too, and the result is the same for an
    artifact and a forgery of it; nothing about its keys was established
    here. None on any other verdict."""
    anchor_algorithms: list[str] = field(default_factory=list[str])
    """With ``assumed`` ``data-and-key-statements``, the algorithms of the
    trust anchors given that name a key here; empty when none was given or
    none names a key here."""
    pin_unmet: bool = False
    """With ``assumed`` ``data-and-key-statements``, True when trust anchors
    were given and none names a key here, and the input would be valid
    without them had the refused checks verified. A host that computes every
    algorithm here reads the same input as ``unanchored``. JSON ``pinUnmet``,
    present only when True."""
    host_runtime: HostRuntime | None = None
    """Set when a check this host refused was refused because its
    ``cryptography`` build computes nothing at all here (see
    :class:`HostRuntime`), so the cause is that build and its OpenSSL
    configuration, never the algorithms listed. None otherwise."""

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "count": self.count,
            "algorithms": [a.to_json() for a in self.algorithms],
            "consequences": list(self.consequences),
        }
        if self.host_runtime is not None:
            out["hostRuntime"] = self.host_runtime.to_json()
        if self.assumed is not None:
            out["assumed"] = self.assumed
            if self.assumed == "data-and-key-statements":
                out["anchorAlgorithms"] = list(self.anchor_algorithms)
                if self.pin_unmet:
                    out["pinUnmet"] = True
        return out


@dataclass
class VerifyReport:
    ok: bool
    """False for the ``failed`` and ``unverifiable`` verdicts, and for an
    ``unanchored`` one whose pin was not met or predates the move to ML-DSA.
    An ``unanchored`` report
    with ``ok`` passes and is flagged; read ``verdict`` (or
    ``key_trust.status``) before treating a pass as trusted."""
    vault: VaultChainsReport
    org_admin_reads: TenantAdminReadsReport
    verdict: Verdict = "unanchored"
    key_trust: KeyTrustReport = field(default_factory=no_anchor_report)
    """The key-statement walk: which keys the ``trust_anchors`` reach, and any
    finding about the statements themselves (``KEY_STATEMENT_INVALID``,
    ``KEY_CLOSURE_INVALID``, ``CHAIN_KEY_WINDOW_DRIFT``), each of which fails
    the dump. ``status`` is ``no_anchor`` when no anchors were given."""
    pin_predates_successors: bool = False
    """Set when the pinned run failed only because its pin predates the move to
    ML-DSA: the dump passes with ``key_trust.successor_pins`` pinned as well.
    The verdict is then ``unanchored`` and ``ok`` stays false;
    :func:`~agledger.verify.pin_predates_detail` gives the sentence to show."""
    uncomputable: Uncomputable = field(default_factory=lambda: Uncomputable())
    """The signature checks that could not be computed on this host or by this
    build, and the algorithms of the dump's keys behind them, each with its
    cause; a ``build`` cause leaves the verdict ``failed``. With the verdict
    ``unverifiable``, :func:`~agledger.verify.unverifiable_detail` gives the
    sentence to show."""

    broken_at: Failure | None = None
    """The failure to name first, None when nothing failed. On a ``failed``
    report, the first failure that is not a check this host or build could not
    compute (vault, then org_admin_reads, then the key statements), so a host
    that refuses an algorithm cannot hide the real break behind its own
    refusals. Otherwise the first failure found."""

    capped: list[VerdictCap] = field(default_factory=lambda: _no_caps())
    """Each reason a dump that would read ``trusted`` reads ``unanchored``
    with nothing failed: an anchor above the last entry held of its chain
    with no ``as_of`` given (reason ``read_time_not_given``). Empty when none
    applies."""

    def to_json(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "brokenAt": None if self.broken_at is None else self.broken_at.to_json(),
            "capped": [c.to_json() for c in self.capped],
            "uncomputable": self.uncomputable.to_json(),
            "keyTrust": self.key_trust.to_json(),
            "vault": self.vault.to_json(),
            "orgAdminReads": self.org_admin_reads.to_json(),
        }
