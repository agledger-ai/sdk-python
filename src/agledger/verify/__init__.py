"""AGLedger SDK: offline audit verification (format 2.0, COSE_Sign1).

Two verifiers share one verification core:

  - :func:`verify_export`: the per-record ``/audit-export`` JSON verifier::

        from agledger.verify import verify_export
        result = verify_export(data)
        if not result.valid:
            print(f"Broken at {result.broken_at.position}: {result.broken_at.code}")

  - :func:`verify_dump`: the full-vault dump verifier (six NDJSON files: the
    audit_vault chain, vault checkpoints, signing keys and their signed key
    statements, and the org_admin_reads Merkle log + signed tree heads)::

        from agledger.verify import load_dump, verify_dump
        report = verify_dump(load_dump("./dump-dir"), trust_anchors=["sha256:<hex>"])
        if not report.ok:
            for f in report.vault.failures + report.org_admin_reads.failures:
                print(f.code, f.message)

Both take ``trust_anchors``: the SPKI digest of a vault key you hold or took
out of band. The signed key statements are walked from it, and anything signed
by a key the walk does not reach fails. Without it a result that passes is
flagged ``no_anchor`` (a dump's ``verdict`` is ``unanchored``): it rests on keys
nobody pinned. The walk itself is :func:`compute_key_trust`.

The turnkey ``agledger-verify`` CLI auto-detects which one to run.

Both verifiers emit the canonical SCREAMING_SNAKE ``FailureCode`` taxonomy shared
with the TS verification core (``@agledger/verify-core``), so the languages agree
byte-for-byte over the shared conformance corpus (``testdata/conformance``).

Requires ``cbor2`` (COSE_Sign1 decode) and ``cryptography`` (signature verification).
Install via ``pip install 'agledger[verify]'``.
"""

from agledger.verify.batch import (
    BATCH_HEAD_CTY,
    BATCH_LEAF_FORMAT,
    BATCH_MARKER_LABEL,
    BATCH_PENDING_GRACE_SECONDS,
    BatchHeadRegistry,
    BatchHeadState,
    BatchHeadVerdict,
    BatchProofInput,
    batch_leaf_bytes,
    check_batch_proof,
    is_batched_protected_header,
)
from agledger.verify.batch_head import (
    BatchHeadInput,
    build_batch_head_registry,
    judge_batch_head,
)
from agledger.verify.dump_batches import DumpBatches, batch_chain_key
from agledger.verify.dump_history_seals import DumpHistorySeals
from agledger.verify.failures import FailureCode, suggestion
from agledger.verify.federation_wire import (
    FEDERATION_ACK_DOMAIN,
    FEDERATION_ACK_KINDS,
    FEDERATION_CO_SIGN_CLAIM_FIELDS,
    FEDERATION_CO_SIGN_DOMAIN,
    FEDERATION_KEY_STATEMENT_DOMAIN,
    FEDERATION_KEY_WINDOW_SKEW_MS,
    FEDERATION_WIRE_SCHEME,
    FederationKeyHistoryError,
    FederationKeyRegistry,
    FederationSignatureOutcome,
    FederationTrustedKey,
    FederationWireCounts,
    FederationWireOutcome,
    build_federation_key_registry,
    canonicalize_json,
    check_federation_wire,
    extract_federation_wire,
    normalize_federation_key,
    verify_federation_ack,
    verify_federation_co_sign,
)
from agledger.verify.history_seal import (
    HISTORY_SEAL_CTY,
    PLATFORM_OPS_CHAIN_KEY,
    HistorySealCheck,
    HistorySealCover,
    HistorySealInput,
    HistorySealLeaf,
    HistorySealPlan,
    HistorySealVerdict,
    judge_history_seal,
    plan_history_seals,
    resolve_history_seal_leaf,
)
from agledger.verify.key_statements import (
    KEY_STATEMENT_CTY,
    ClosureHistory,
    CountedClosure,
    DistrustedKey,
    DistrustSpan,
    KeyRegistryFinding,
    KeyStatementInput,
    KeyTrust,
    KeyTrustEntry,
    KeyTrustNote,
    KeyTrustReport,
    KeyTrustState,
    KeyTrustStatus,
    TrustKeyInput,
    assert_not_pinned_and_distrusted,
    compute_key_trust,
    instant_ms,
    is_post_quantum_key,
    key_statement_from_dump_row,
    key_statements_from_export,
    key_statements_from_verification_keys,
    parse_distrusted_keys,
    parse_trust_anchors,
    pin_predates_detail,
    pin_predates_successors,
    sealed_verdict,
    settle_key_trust,
    spki_sha256,
    trust_key_from_dump_row,
)
from agledger.verify.loader import (
    BATCH_FILENAMES,
    HISTORY_SEAL_FILENAMES,
    DumpLoadError,
    load_dump,
)
from agledger.verify.types import (
    AccountedEntry,
    AccountedReadLogEntry,
    Dump,
    Failure,
    HistorySealCounts,
    TenantAdminReadsReport,
    UnsealedKey,
    VaultChainsReport,
    Verdict,
    VerifyReport,
    chain_of_scope,
)
from agledger.verify.verify_dump import (
    ACCOUNTED_CHECKPOINT_RUN_CAP,
    verify_dump,
    verify_dump_dir,
)
from agledger.verify.verify_export import (
    ACCOUNTED_ENTRY_CODE,
    AGENT_SIGNATURE_CONTEXT,
    NOT_A_RECORD_EXPORT,
    AgentSignatureCounts,
    BrokenAt,
    CheckpointEvidenceReport,
    EntryCount,
    EntryVerificationResult,
    EvidenceBindingCounts,
    KeyProvenance,
    KeySource,
    KeyWindowPlacement,
    ReceiptCounts,
    SignatureCoverage,
    VerifyExportResult,
    agent_jwk_thumbprint,
    agent_jwk_to_spki,
    agent_key_algorithm,
    audit_vault_export_kind,
    distrust_accounts,
    earliest_key_activation,
    ed25519_jwk_thumbprint,
    ed25519_jwk_to_spki,
    org_read_leaf_hash,
    org_read_merkle_root,
    place_in_key_window,
    verify_export,
    verify_org_read_inclusion,
    written_while_signing,
)

__all__ = [
    "ACCOUNTED_CHECKPOINT_RUN_CAP",
    "ACCOUNTED_ENTRY_CODE",
    "AGENT_SIGNATURE_CONTEXT",
    "BATCH_FILENAMES",
    "BATCH_HEAD_CTY",
    "BATCH_LEAF_FORMAT",
    "BATCH_MARKER_LABEL",
    "BATCH_PENDING_GRACE_SECONDS",
    "FEDERATION_ACK_DOMAIN",
    "FEDERATION_ACK_KINDS",
    "FEDERATION_CO_SIGN_CLAIM_FIELDS",
    "FEDERATION_CO_SIGN_DOMAIN",
    "FEDERATION_KEY_STATEMENT_DOMAIN",
    "FEDERATION_KEY_WINDOW_SKEW_MS",
    "FEDERATION_WIRE_SCHEME",
    "HISTORY_SEAL_CTY",
    "HISTORY_SEAL_FILENAMES",
    "KEY_STATEMENT_CTY",
    "NOT_A_RECORD_EXPORT",
    "PLATFORM_OPS_CHAIN_KEY",
    "AccountedEntry",
    "AccountedReadLogEntry",
    "AgentSignatureCounts",
    "BatchHeadInput",
    "BatchHeadRegistry",
    "BatchHeadState",
    "BatchHeadVerdict",
    "BatchProofInput",
    "BrokenAt",
    "CheckpointEvidenceReport",
    "ClosureHistory",
    "CountedClosure",
    "DistrustSpan",
    "DistrustedKey",
    "Dump",
    "DumpBatches",
    "DumpHistorySeals",
    "DumpLoadError",
    "EntryCount",
    "EntryVerificationResult",
    "EvidenceBindingCounts",
    "Failure",
    "FailureCode",
    "FederationKeyHistoryError",
    "FederationKeyRegistry",
    "FederationSignatureOutcome",
    "FederationTrustedKey",
    "FederationWireCounts",
    "FederationWireOutcome",
    "HistorySealCheck",
    "HistorySealCounts",
    "HistorySealCover",
    "HistorySealInput",
    "HistorySealLeaf",
    "HistorySealPlan",
    "HistorySealVerdict",
    "KeyProvenance",
    "KeyRegistryFinding",
    "KeySource",
    "KeyStatementInput",
    "KeyTrust",
    "KeyTrustEntry",
    "KeyTrustNote",
    "KeyTrustReport",
    "KeyTrustState",
    "KeyTrustStatus",
    "KeyWindowPlacement",
    "ReceiptCounts",
    "SignatureCoverage",
    "TenantAdminReadsReport",
    "TrustKeyInput",
    "UnsealedKey",
    "VaultChainsReport",
    "Verdict",
    "VerifyExportResult",
    "VerifyReport",
    "agent_jwk_thumbprint",
    "agent_jwk_to_spki",
    "agent_key_algorithm",
    "assert_not_pinned_and_distrusted",
    "audit_vault_export_kind",
    "batch_chain_key",
    "batch_leaf_bytes",
    "build_batch_head_registry",
    "build_federation_key_registry",
    "canonicalize_json",
    "chain_of_scope",
    "check_batch_proof",
    "check_federation_wire",
    "compute_key_trust",
    "distrust_accounts",
    "earliest_key_activation",
    "ed25519_jwk_thumbprint",
    "ed25519_jwk_to_spki",
    "extract_federation_wire",
    "instant_ms",
    "is_batched_protected_header",
    "is_post_quantum_key",
    "judge_batch_head",
    "judge_history_seal",
    "key_statement_from_dump_row",
    "key_statements_from_export",
    "key_statements_from_verification_keys",
    "load_dump",
    "normalize_federation_key",
    "org_read_leaf_hash",
    "org_read_merkle_root",
    "parse_distrusted_keys",
    "parse_trust_anchors",
    "pin_predates_detail",
    "pin_predates_successors",
    "place_in_key_window",
    "plan_history_seals",
    "resolve_history_seal_leaf",
    "sealed_verdict",
    "settle_key_trust",
    "spki_sha256",
    "suggestion",
    "trust_key_from_dump_row",
    "verify_dump",
    "verify_dump_dir",
    "verify_export",
    "verify_federation_ack",
    "verify_federation_co_sign",
    "verify_org_read_inclusion",
    "written_while_signing",
]
