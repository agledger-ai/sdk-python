# Changelog

All notable changes to the AGLedger Python SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [4.2.0] - 2026-12-24

Permits, on a Server that serves them (`GET /lifecycle` lists `PENDING_APPROVAL`). Everything else works with the same Servers as 4.1.0.

### Added

- Permits, sync and async: `records.approve(id, note)`, `records.deny(id, reason)`, `records.revoke(id, reason)`, `records.redeem(id, action_digest=, request_id=)` and `records.get_permit_evidence(id)`. A permit is a Record of a Type whose `lifecycle` is `permit`: an action proposed before it runs, an approver's signed decision, and each use of the approval.
- `action_digest(criteria)`, from the package root and from `agledger.verify`: the SHA-256 over the RFC 8785 canonical form of an action's `criteria`, the value `redeem` sends and the Server stores.
- `verify_permit_evidence(export)` and `is_permit_export` in `agledger.verify`: the permit evidence checks, offline, over a permit's audit export.
- `admin.get_gate_policy()` and `admin.set_gate_policy(routes=)`: the ordered list of requests an API gateway holds for approval.
- `records.search()` and `records.counts()` take `action_digest` and `awaiting_actor="approver"` (the approver's queue).
- Types: the statuses `PENDING_APPROVAL`, `APPROVED`, `REDEEMED`, `DENIED` and `REVOKED`; `RecordRow.action_digest`; the members of `next_actions`; `requested_by` on a create as `{"subject", "issuer"?, "agentId"?}`; `SchemaLifecycle` and `SchemaApproval` for a Type; the five `record.permit_*` event types; `PermitRedemption`, `PermitEvidenceReport`, `GatePolicy` and their parts.
- The scopes `permits:approve` and `permits:redeem`, and the scope profiles `agent-approver` and `agent-checker`. `admin-standard` holds both scopes, as the Server's does.
- `caller_agent_id` on an org-read log entry, `cooldown_seconds` on an API error, and the break reasons `actor_drift`, `leaf_actor_drift` and `leaf_context_drift`.

- `admin.trusted_issuers.update()` takes `subject_allowlist_add` and `subject_allowlist_remove`, which change single subjects of the list the row holds, so concurrent edits all land.
- `FederationLegErrorReason` names `ack_signature_invalid`: a peer answered with a signature that is absent or does not verify.

### Fixed

- An error on a SCITT route carries the Server's `title`, `detail` and `type`, decoded from its CBOR problem details (RFC 9290) with no extra installed. The error read only the HTTP status text, with the bytes on `raw_body`, where they still are.
- The README's org-read example runs on a Server that has no signed tree head yet. It raised `IndexError` there.
- A permit can be read. `RecordRow` raised `ValidationError` on every one: `requested_by` was typed as a string, and `awaiting_actor` did not name `approver`. `awaiting_actor` now also takes a role a later Server adds.
- `verify_org_read_log` and `verify_org_read_proof` read a leaf written for an agent reader, such as a permit's approver. That leaf signs the agent as its owner, and it was reported `TENANT_READ_CLAIM_MISMATCH` against the org.
- A dump's read-log rows are held to everything their envelopes sign (`agledger-verify` on a dump, `verify_dump`). A leaf row whose `caller_key_id`, `filter_applied`, `read_context`, `export_batch_id` or `org_id` was edited after the leaf was signed verified as genuine, because only the position, the previous hash and the record id were compared; so did a tree head row whose `org_id` or `log_id` named another log. Each now fails `TENANT_READ_CLAIM_MISMATCH` or `TENANT_CHECKPOINT_CLAIM_MISMATCH`, naming the signed value and the row's.
- An OIDC cert is refreshed on time against a Server that starts the cert's validity before its mint. The refresh point was measured from `cert.issuedAt`, which such a Server sets 30 seconds before the mint, so the client counted 30 seconds more lifetime than the cert had; with `refresh_fraction` near 1 a request could go out on an expired cert and cost a 401 and a second exchange. The lifetime is now measured from the `iat` the cert signs.
- Identifier fields in a request body go out in lowercase. A Server that refuses a UUID in a JSON body unless it is lowercase answered 400 to `records.batch_get([id.upper()])` and the like; `criteria`, `metadata` and every other caller value are sent as given.
- `RECORD_TRANSITIONS`, `get_valid_transitions` and `can_transition_to` follow the graph `GET /lifecycle` serves: a performer's decline takes `CREATED`, `ACTIVE` and `REVISION_REQUESTED` to `REJECTED`, `FAILED` can be cancelled, and a dispute can take `FULFILLED` and `REMEDIATED` to `FAILED`.
- The canonical JSON the verifier hashes writes an integer past 2**53 as the double a JSON reader holds, and a lone surrogate as its escape, as the Server does.

### Changed

- The `actorOidcSynthesized` flag of an export is held to the signed `on_behalf_of`: set on an entry that signs none, or that signs a caller's assertion or a delegation, and cleared on an entry that signs the actor's own identity, both report `CHAIN_OIDC_ACTOR_MISMATCH`.
- The README has the permit walk and lists every status a Record can move to.
- The README states what the client retries and that a `Retry-After` over 30 seconds raises; it said a 429 is always waited out. `agledger-verify --help` lists every cause of exit 3.

## [4.1.0] - 2026-12-16

Built for AGLedger Server 4.1.0. It works with the same Servers as 4.0.0.

### Added

- **`agents.list_all()` and `records.list_all_sub_records()`**, sync and async. They walk the org agent directory and the direct sub-Records of a Record across every page, as `@agledger/sdk`'s `agents.listAll` and `records.listAllSubRecords`. Both take `limit` (page size) and `max_pages`; `list_all()` also takes `include_deactivated`, sent with every page.

### Changed

- The remediation text of `CHAIN_PAYLOAD_BINDING_MISMATCH` now ends with what to trust: the signed payload, not the columns.

### Fixed

- A 408 the Server marks `retryable: true` (`REQUEST_BODY_TIMEOUT`, the request body did not finish arriving and nothing ran) is resent, like the 503 earlier Servers answered. A 408 without the flag, such as a proxy's own, is raised as before.
- The README says that an export walk longer than 100 pages raises `PaginationLimitError` unless `max_pages` is passed, and its examples pass it.

## [4.0.0] - 2026-12-05

Built for AGLedger Server 4.0.0. The routes and fields new in this release need a 4.0.0 Server, and so does OIDC cert exchange: a Server before 4.0.0 accepts only an Ed25519 cert key, so against an older Server keep 3.2.0 for cert exchange. API-key use works against a Server 2.0 or later, as before.

### Added

- **The org-read log, verified from what the API serves.** `verify_org_read_checkpoint` verifies a signed tree head of `GET /v1/audit/org-reads/checkpoints`: its signed claim against the tree size, root, org, log, key id and `checkpointAt` served beside it (`TENANT_CHECKPOINT_CLAIM_MISMATCH`), then its signature under the key `public_keys` gives, walked from `trust_anchors` with `distrusted_keys` applied, inside the key's window at `checkpointAt`. `verify_org_read_proof` verifies an inclusion proof (`.../checkpoints/{id}/proof`) against that tree head: leaf index, leaf hash, tree size and root, then the RFC 9162 audit path (new code `TENANT_READ_PROOF_INVALID`). The leaf is a row of `GET /v1/audit/org-reads`, whose hash is placed in the tree and whose other columns no signature binds, or a dump's `org_admin_reads` row, whose leaf hash is recomputed from its envelope bytes and whose columns are held to its signed claim. A row's `read_at` and a tree head's `checkpointAt` are stamped when the row is written, after the Server signed the claim, so each is held to be no more than 300 seconds before the signed `iat` (`READ_LOG_STAMP_SKEW_SECONDS`, `read_log_stamp_disagreement`), as `verify_dump` holds a dump's read-log rows. A leaf's `signature` reads `failed` only when it was computed and did not hold, and `not_checked` when the leaf failed before it (its bytes do not hash to its leaf hash, its claim or key fails). `verify_org_read_log` walks pages of both listings, recomputes the root of every tree head the leaves reach from index 0, and reports in `held_to` the largest tree head that holds them and the leaves after it that only the listing holds. A witness co-signature is verified over the tree head's envelope bytes under `cosigner_keys` (new code `TENANT_CHECKPOINT_COSIGNATURE_INVALID`; `require_cosignature` makes a missing one a failure). Every input may be parsed JSON or the client's typed response (`OrgReadsCheckpoint`, `OrgReadsCheckpointPage`, `OrgReadsInclusionProof`, `Page[OrgAdminRead]`), read with only the fields the Server sent. Results carry `verdict`, `broken_at` and `uncomputable` as `verify_export`'s do, serialize with `to_json()` in verify-core's shape, and match `@agledger/verify-core` field for field. `org_read_document_kind` names which of these documents a value is. New exports: the four functions, `OrgReadCosignerKey`, `OrgReadFinding`, `OrgReadCosignatureReport`, `OrgReadCheckpointReport`, `OrgReadListedCheckpoint`, `OrgReadLeafReport`, `OrgReadLeaves`, `OrgReadHeldTo`, `OrgReadDocumentKind`, `VerifyOrgReadCheckpointResult`, `VerifyOrgReadProofResult` and `VerifyOrgReadLogResult`.
- **Page walks for the verifiers.** `compliance.export_audit_vault_pages()`, `compliance.export_schema_chain_pages()` and `audit.vault_checkpoints.list_pages()` (sync and async) yield every page of a query as the Server sent it, for `verify_bulk_export` and `verify_schema_chain_export` and their `checkpoints`. A held-back page is yielded and its cursor sent again after `retryAfterSeconds`; past 300 seconds, or after 20 held-back pages in a row, the walk raises `StreamHeldBackError`. `max_pages` stops a walk early on purpose. As `@agledger/sdk`'s `exportAuditVaultPages`, `exportSchemaChainPages` and `vaultCheckpoints.listPages`.
- **`StreamHeldBackError.held_by`**: the database session the last held-back page named as holding the stream back (`pid`, `applicationName`, `state`, `backendType`), also named in the message.
- **`agledger-verify` on the org-read log.** It takes a signed tree head of `GET /v1/audit/org-reads/checkpoints` (or the co-sign response) and verifies its claim, signature and key window under `--keys`, walked from `--trust-anchor`. `--proof <file>` verifies an inclusion proof against it, walked from the leaf `--leaf <file>` names: a row of `GET /v1/audit/org-reads`, a page holding it, or a dump's `org_admin_reads` row. Pages of both listings, given together, are walked and every tree head the leaves reach is recomputed from them. `--cosign-key <witnessKeyId>=<key>` verifies a witness co-signature, and `--require-cosignature` fails a tree head without one. The report words, JSON and exit codes are `@agledger/verify`'s.
- **`uncovered_leaves` and `oldest_uncovered_at` on `OrgReadsCheckpointing`**, the block `audit.org_reads_checkpoints.list()` returns beside its page: how many read-log leaves no checkpoint covers yet, and when the first of them was written. An `oldest_uncovered_at` more than two sweep intervals old means sweeps are not completing.
- **A failed vault scan says why.** The scan job status carries `failure`, the reason the queue recorded, when its `state` is `failed`.
- **A vault scan lists the chains its host could not check apart from the breaks.** `VaultScanResult` reads `uncheckedRecords` (`VaultScanUncheckedRecord`: `recordId`, `position`) and `VaultScanGlobalChains` reads `uncheckedChains` (`VaultScanUncheckedChain`: `chain`, `orgId`, `position`): the chains `unsupportedAlgorithm` counts, at most 100 each, with the position of the first entry the host could not check. `brokenRecords` and `brokenChains` hold breaks only, so `VaultScanBreakReason` no longer lists `unsupported_algorithm`; it stays a `VaultScanFirstFindingReason` and an audit export's `AuditChainIntegrityReasonCode` and `AuditChainFailureCode`.
- **`integrityLevel` reads `unverifiable_here`** on a record and on its audit export when the Server's host cannot compute an entry's signature algorithm (Ed25519 or ML-DSA history on a FIPS host) and nothing else is wrong. It is not a tamper signal: verify the export offline on a host that computes the algorithm.
- `GET /v1/conformance` carries `fipsMode`: true when the Server process runs with the OpenSSL FIPS provider active.
- **`agent_keys` takes a key as an agent records it**, `{"publicKeyJwk": {...}}` beside `certId` or any other field, as well as the bare JWK, on `verify_export` and `verify_dump` as on `agledger-verify --agent-keys`. Only the JWK is read.
- **`audit_vault_export_kind` and `NOT_A_RECORD_EXPORT`, and a named refusal.** `verify_export` raises a `TypeError` naming `verify_bulk_export` or `verify_schema_chain_export` when handed a page of `GET /v1/audit-vault/export` or `GET /v1/audit-vault/schema-chain/export`, where it returned `CHAIN_EMPTY`, the verdict of an export with its entries removed. A file that is neither a dump directory nor an `/audit-export` document now gets a one-line pointer to `--help` in place of the whole help text, and its message also arrives as JSON under `--report-format json`; the exit code is unchanged.
- `GET /v1/conformance` under the batched cadence names its batch window: `vaultBatchMaxWaitMs`, `vaultBatchMaxEntries` and `vaultBatchPendingGraceSeconds`. Wait `vaultBatchMaxWaitMs` before reading a `pending_batch` Record again.
- **ML-DSA vault keys (NIST FIPS 204) in the offline verifiers.** `verify_export` and `verify_dump` verify ML-DSA-44, -65 and -87 keys, published as SPKI, under COSE `alg` -48, -49 and -50: pure ML-DSA with an empty context over the `Sig_structure`. The algorithm is taken from the key, a header `alg` that differs is a signature failure, and the unsigned sentinel is all zeros at the parameter set's signature length. Key statements take ML-DSA signatures, so an Ed25519 key can hand over to an ML-DSA key. A `cryptography` build that cannot load or compute ML-DSA reports `CHAIN_UNSUPPORTED_ALGORITHM`, never a failed signature. Same behaviour and known-answer vectors as `@agledger/verify-core`.
- **ES384 vault keys in the offline verifiers.** A P-384 key verifies under COSE `alg` -35: ECDSA over SHA-384 with raw `r||s` signatures of 96 bytes. -35 is the only label taken, on chain entries and on key statements. Before this release a P-384 key read as `CHAIN_UNSUPPORTED_ALGORITHM`.
- **The batched signing cadence in `verify_export`.** An entry that carries the batch marker (protected-header label -65541, value 1) and an empty signature is verified through its RFC 9162 inclusion proof (`integrity.batch`) and the signed batch head it names (`exportMetadata.batchHeads`). The head is held to its key like an entry: resolved, anchored, and inside the key's window at the head's write time. New failure codes `BATCH_UNATTESTED`, `BATCH_LEAF_MISMATCH` and `BATCH_HEAD_INVALID`. A batched entry no head covers yet reads `pending` when it was written within 300 seconds of the export being cut. New exports: `judge_batch_head`, `build_batch_head_registry`, `check_batch_proof`, `batch_leaf_bytes`, `is_batched_protected_header`, `BatchHeadInput`, `BatchProofInput` and `BatchHeadVerdict`. It counts toward `valid` and in `signature_coverage.pending`, and not in `verified_entries`. Same behaviour as `@agledger/verify-core`.
- **Dumps from a Server that signs entries in batches.** `load_dump` reads `vault_batch_heads.ndjson` and `vault_batch_leaves.ndjson` when present, and `verify_dump` verifies an entry that carries the batch marker through its leaf and the signed head (`BATCH_UNATTESTED`, `BATCH_LEAF_MISMATCH` and `BATCH_HEAD_INVALID`). The vault report gains `batched_entries`, `pending_entries` and `batch_head_count`, and the CLI text report a `batched` line. An `/audit-export` file reports `batched` and `pending` on its signature coverage line. New exports: `DumpBatches`, `batch_chain_key` and `BATCH_FILENAMES`. `Dump` gains `batch_heads` and `batch_leaves`, and `verify_vault_chains` an optional `batches` argument.
- **ML-DSA-87 and ES384 federation keys.** `federation_keys` and `--federation-key` take an ML-DSA-87 or ES384 key as base64 SPKI DER, and a sealed peer message or key-history statement signed by one verifies in the form a Server from 4.0.0 writes: base64url without padding at exactly the algorithm's length, ES384 as low-S `r||s`. A key history can link an Ed25519 key to an ML-DSA-87 or ES384 successor. Ed25519 keys and their hex signatures verify as before, for messages sealed by an earlier Server.
- **ML-DSA-87, ML-DSA-65 and ES384 agent cert keys.** `agent_keys` and `--agent-keys` take an AKP JWK (`{"kty": "AKP", "alg", "pub"}`, RFC 9964) or a P-384 EC JWK beside the Ed25519 OKP JWK of a cert a Server before 4.0.0 issued, and a sealed `agent_signature` is verified under the cert key's own algorithm. A sealed `alg` that names another algorithm than the key fails `CHAIN_AGENT_SIGNATURE_INVALID`. A dump's own `EPHEMERAL_CERT_ISSUED` entries supply keys of those forms too. New exports: `agent_jwk_thumbprint`, `agent_jwk_to_spki`, `agent_key_algorithm` and `ed25519_jwk_to_spki`.
- **The history seal.** On a verification whose `trust_anchors` reach an ML-DSA key, `verify_export` holds every entry an Ed25519, ES256 or ES384 key signed to the history seal covering that key (`exportMetadata.historySeals`): the seal verifies under an anchored ML-DSA key and is bound both ways to the closure that retired the key, the chain's inclusion proof reaches the signed root, the entry at the sealed position is the one the leaf names, and no such entry sits above it. New failure codes `HISTORY_SEAL_INVALID`, `HISTORY_SEAL_EXCEEDED` and `HISTORY_SEAL_MISSING_CHAIN`; results carry `history_seal` (`sealed`, `unsealed`, `unsealed_keys`), `optional_checks["history_seal"]`, and each entry's `history_seal`. A classical key retired before any seal is held to the first seal written after its retirement. `plan_history_seals`, `judge_history_seal`, `resolve_history_seal_leaf`, `HistorySealCheck`, `sealed_verdict` and `is_post_quantum_key` are exported. Same behaviour as `@agledger/verify-core`.
- **The history seal in a dump.** `load_dump` reads `vault_history_seals.ndjson` and `vault_history_seal_leaves.ndjson` when present. With a `trust_anchors` pin that reaches an ML-DSA key, `verify_dump` holds every entry and vault checkpoint an Ed25519, ES256 or ES384 key signed to the seal covering that key, each chain under its own leaf (the record id, a schema chain's checkpoint key, the all-zero uuid for the platform-ops chain). The vault report gains `sealed_entries`, `unsealed_entries`, `unsealed_keys` and `history_seal_count`, and the CLI text report a `history seal` line for dumps and exports. New exports: `DumpHistorySeals`, `HISTORY_SEAL_FILENAMES`, `HistorySealCounts` and `UnsealedKey`. `Dump` gains `history_seals` and `history_seal_leaves`, and `verify_vault_chains` an optional `history_seals` argument.
- **`verify_federation_ack` and `verify_federation_co_sign`.** The acknowledgement a receiving Server returns (`serverSignature`) and a co-sign counter-signature verify offline under that Server's ML-DSA-87 or ES384 federation key, each over its own domain, with the failure code `FEDERATION_SIGNATURE_INVALID`. One a Server before 4.0.0 made verifies under its Ed25519 key, in the 128 hex characters that Server wrote. New exports: `FederationSignatureOutcome`, `FEDERATION_ACK_DOMAIN`, `FEDERATION_ACK_KINDS`, `FEDERATION_CO_SIGN_CLAIM_FIELDS` and `FEDERATION_CO_SIGN_DOMAIN`.
- **`FederationKeyHistoryError`**, the `TypeError` `build_federation_key_registry` raises for a key history that does not hold for its pin, carrying `code == "FEDERATION_KEY_HISTORY_INVALID"`.
- **RFC 9421 webhook deliveries under `ecdsa-p384-sha384`, `ml-dsa-65` and `ml-dsa-87`.** `verify_rfc9421` and `construct_event_rfc9421` verify a delivery signed with an ES384 vault key (raw 96-byte `r||s` over SHA-384) or an ML-DSA-65 or ML-DSA-87 key (pure, empty context), the algorithms a Server from 4.0.0 signs with. As before, the algorithm comes from the resolved key, a declared `alg` must be that key's, and a signature of the wrong length fails. A host whose `cryptography` cannot compute ML-DSA raises `SignatureAlgorithmUnavailableError` rather than reporting a failed signature. `WebhookSigningAlg` gains the three names.
- **History seals.** `compliance.list_history_seals()` and `compliance.get_history_seal_proof(seal_id, chain_key=...)`, sync and async, read `GET /v1/audit-vault/history-seals` and its proof route, and `admin.vault.signing_keys.retire()` documents the `historySeal` it returns, and the `historyUnsealedUnder` it returns when the process signs no seal (ES384 on a FIPS-mode host). New models `VaultHistorySeal`, `VaultHistorySealLeaf`, `VaultHistorySealList`, `VaultHistorySealProof`, `AuditExportHistorySeal` and `AuditExportHistorySealProof`.
- **Batched signing and history seals on the API models.** `SignedStatement.attestation` (`SignedStatementAttestation`: `state` of `signed`, `pending_batch` or `unsigned`, and `batch_id`); `AuditExportMetadata.batch_heads` (`VaultBatchHead`) and `history_seals`; `pending_batch` on the export's signature coverage; the new chain-integrity, chain-failure and vault-scan reasons `batch_unattested`, `batch_leaf_mismatch` and `batch_head_invalid`; and a vault scan's `historySeals` block (`VaultScanHistorySeals`, `VaultScanHistorySealFinding`, `VaultScanHistorySealFindingClass`).
- **A performer can hand a Record back or answer a notarized one.** `records.decline(id, reason)` moves a Record to REJECTED with `terminalReason: "PERFORMER_DECLINE"`; `records.performer_response(id, "ACKNOWLEDGED" | "CONTESTED", statement)` signs the answer onto the Record's chain and leaves it RECORDED. `RecordRow` reads `performer_decline` and `performer_response`. The webhook and event types gain `record.declined`, `record.federation_declined` and `record.performer_responded`.
- **Federation operations.** `federation_admin.get_dlq_entry()`, `discard_dlq()`, `list_legs()`, `list_peer_records()`, `pause_peer()`, `resume_peer()` and `resend_to_peer()`. `list_dlq()` and `recover_dlq()` take `peerHubId` and `recordId`. `FederationPeer` reads `held_legs`, `paused_at`, `paused_by`, `pause_reason`, `last_inbound_at` and `last_inbound_kind`, and a peer's status can be `paused`. `records.search()` and `records.counts()` take `shared_with_peer`.
- **Certificates and issuer.** `admin.list_ephemeral_certs()`, `admin.revoke_agent_certs()`, `admin.get_issuer()`, `admin.announce_issuer_change()` and `admin.withdraw_issuer_change()`.
- **Per-version schema retirement.** `schemas.disable_version()` and `schemas.enable_version()`; `schemas.get_manifest()` takes `version`.
- **SCITT monitoring.** `scitt.list_checkpoints()` and `scitt.get_consistency_proof()`.
- **`compliance.export_schema_chain()`** reads an org's schema-registry chain (or the Server-wide one with `serverWide`). An audit export reads `schema_binding`, `schema_ref` and `checkpoint_evidence`, `RecordIntegrity` reads `content_binding` and `schema_binding`, and `AuditChainIntegrityReasonCode` and `AuditChainFailureCode` add `content_field_drift`, `content_hash_mismatch`, `content_row_missing`, `content_row_record_mismatch`, `content_row_unsigned` and `schema_ref_drift`. `AuditChainIntegrityDetail` reads the content-binding fields that name the row.
- `AccountProfile` reads `implied_scopes` and `oidc_bearer`; `Webhook` reads `owner_deactivated`. The `agents:self` scope (implied by `agents:manage`, see `SCOPE_IMPLICATIONS`) is in `Scopes` and held by the `agent-full` profile.
- **`compliance.export_audit_vault_all()`** walks the bulk audit export. A page the Server holds back (`heldBack`, `holdbackSeconds`, `retryAfterSeconds`, which can be empty) is waited out and its cursor resent. `StreamHeldBackError` carries the cursor to resume from when the Server asks for more than 300 seconds or holds the stream back for 20 pages in a row. The generic pagination behind every `list_all` does the same.
- **`verify_export` holds an export to the checkpoint it embeds and verifies its Receipts.** The checkpoint in `exportMetadata.checkpointEvidence` is held to the entry at its position, its signed claim, its key (resolved and anchored like the entries' keys) and its key window; it is signed, so an export cut below it fails `CHECKPOINT_ROW_MISSING` whatever its stated counts say. Each Receipt on a `?receipts=true` export must verify under the key its kid names and prove its entry; one that does not, or one missing from only some entries, fails `RECEIPT_INVALID`. `VerifyExportResult.checkpoint_evidence` (`CheckpointEvidenceReport`) and `receipts` (`ReceiptCounts`) report them, `optional_checks` carries `checkpoint_evidence` and `receipts`, and the `agledger-verify` report prints both. Results match `@agledger/verify-core` field for field.
- **`verify_dump` tracks the issuer entries are signed under.** An issuer that neither began the platform-ops chain nor is reached by an `ISSUER_CHANGE_ANNOUNCED` and `ISSUER_CHANGED` pair on it, or an entry under a successor written before its announcement, fails `CHAIN_ISSUER_CHANGE_UNEXPLAINED`. A dump scoped to one org carries no platform-ops chain and is not checked.
- **`verify_dump` holds `org_admin_reads` rows' `actor_oidc_iss` and `actor_oidc_sub` to the person their leaf signs** as `predicate.on_behalf_of.oidc`; a row that differs fails `TENANT_READ_OIDC_MISMATCH`. Dumps from before the columns are not held to them.
- **Co-sign requests can accept the status the receiver holds.** `federation.submit_co_sign_request(..., held_state="accept")` sends `x-agledger-co-sign-held-state: accept`, and the answer's `state` and `stateCompared` say which status the counter-signature covers and whether it matched the asserted one.
- **`references.add_record_references()` takes `idempotency_key`**, sent as the `Idempotency-Key` header the route now honours (replayed for 7 days).
- **`AuditExportMetadata.checkpoint_evidence` is a `CheckpointEvidence` model** (with `CheckpointEvidenceCheckpoint`, `CheckpointEvidenceAnchor`, `CheckpointEvidenceRewind` and `CheckpointEvidenceCoveredRange`), where it was a dict.
- Docstrings name the fields Server 4.0.0 adds to the bodies these methods return as dicts: `records.batch_get()` (`recordReads`), `schemas.preview()` (`breaksBackward`, `breaksForward`, `recoveryHint`, `incompatibleWith`), `schemas.diff()` (`breaksBackward`, `breaksForward`), `schemas.get()` (`versionDisabled`), `admin.get_ops_summary()` (`backup`, `secretRotation`, the anchoring backlog, `peers.paused`, `legs.held`, `webhooks.ownerDeactivated`), `admin.deactivate_org()` and `deactivate_agent()` (`certsRevoked`), `admin.retry_all_dlq()` (`skippedOwnerDeactivated`), `admin.vault.anchors.verify()` and `reconcile()` (`deleted`, `anchors_missing`, `missingInBucket`, `missingAnchors`, `scitt`), `compliance.export_audit_vault()` (entry `batch`, `exportMetadata.batchHeads`, `exportMetadata.exportDate` on every page and on the NDJSON metadata line beside `hasMore`, the `AGENT_CREATED` and `AGENT_IDENTITY_BINDING_CHANGED` entry types), `compliance.export_schema_chain()` (`exportMetadata.exportDate` on every page, `exportMetadata.historySeals`), `scitt.get_configuration()` and the agent card's capability extensions.
- **`verify_export` takes the time the export was read and acknowledgements it does not carry.** `export_date` judges anchors through it, less one second, before the export's own `anchorsJudgedThroughIat`, which is unsigned; one earlier than the signed `iat` of an entry the export holds raises `TypeError`. A stated `exportDate`, `evidenceReadAt` or `anchorsJudgedThroughIat` earlier than a signed `iat` fails `EXPORT_READ_TIME_INVALID`. `acknowledgements` takes record exports, bulk export pages or `acknowledgedRewinds` items, each verified from its own envelope with only its signed `coveredFindings` read (`supplied_acknowledgements`, JSON `suppliedAcknowledgements`); a `GET /v1/admin/vault/rewind` response, which carries no signed entry, raises `TypeError`.
- **`capped` on every verification result.** A result that would read `trusted` with nothing failed reads `unanchored` when something given cannot be judged without more input, and `capped` (`VerdictCap`: `reason` and `detail`) names each reason: `read_time_not_given` (an anchor or listed checkpoint above the last entry held, with no read time given), `walk_not_read_to_end` and `chain_set_undecided`. `cap_verdict` applies it; `verify_dump` carries it for an anchor above a chain's last entry with no `as_of`.
- **Server 4.0.0 response fields are typed.** `ComplianceExport` gains `holdback_seconds` and `held_by`; the new `HeldBySession` and `VisibilityCeiling` types describe the database session that holds back bulk reads, on exports and on the system health and support bundle responses; and the vault scan result types gain `uncheckedRecordsTruncated` and `uncheckedChainsTruncated`. Walks over the bulk audit export wait up to 300 seconds on a held-back page (a reported wait below 1 second is raised to 1), and the org-reads proof route's terminal 409 is raised at once without retries, while its two distinct 404 causes surface as the Server sends them.
- `agledger-verify <file>` reads the HTML audit export (`?format=html`): it verifies the JSON export the page embeds. A page with no embedded export, or with more than one, cannot be verified (exit 2).
- **The anchor bucket in the offline verifiers.** `verify_export` and `verify_dump` take `anchor_documents`, the documents a Server with anchoring on writes to `vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`, and compare the signed checkpoint in each with the chain it names: one that verifies under the artifact's keys, with its signed `iat` inside the key's window (300 seconds of skew at each edge), agrees, or fails `ANCHOR_CHAIN_CUT` (above the last entry), `ANCHOR_CHAIN_REWRITTEN` (another tip at its position) or `ANCHOR_FORK` (two tips for one position), unless a verified acknowledgement of lost history signed after it covers it (`accounted`). Where more than one failure applies, `broken_at` names the first of: an acknowledgement that does not verify, then a fork, then a cut or a rewrite. Every other document is listed as not comparable with its reason and changes no verdict; one whose signature this host refuses to compute is evidence neither way and reads `unverifiable`. An export judges anchors signed at or before its `anchorsJudgedThroughIat` and verifies the acknowledgements it lists (`acknowledgedRewinds`) from their own envelopes, else `REWIND_ACKNOWLEDGEMENT_INVALID`; a dump takes `as_of`, raises `TypeError` naming the entry or checkpoint when `as_of` is earlier than its signed `iat`, and reads its acknowledgements from its platform-ops chain. Results carry `anchors`, `acknowledged_rewinds` and `optional_checks["anchors"]`, a dump report `vault.anchors`. New exports include `compare_checkpoint_anchors`, `place_signed_iat`, `anchor_object_key_of_path`, `verify_rewind_acknowledgements`, `AnchorDocumentInput`, `AnchorVerdict` and `DumpAnchorsReport`.
- **`verify_export` holds the checkpoint block's coverage fields** (`lastEntryPosition`, `coveredThroughPosition`, `coverage`, `uncoveredFromPosition`, `uncoveredEntries`) to the entries and the embedded checkpoint, else `CHECKPOINT_COVERAGE_MISMATCH`; a `lastEntryPosition` above the last entry carried fails `CHAIN_POSITION_GAP`, so an export cut from the end fails even with its counts deleted. `result.checkpoint_coverage` lists the fields held. The embedded checkpoint is placed in its key's window by the `iat` it signs, no longer by the unsigned `createdAt`, and its signed `count` and `range` must name its position.
- **Compliance attestations in `verify_export`.** A `COMPLIANCE_ATTESTATION` or `AI_IMPACT_ASSESSMENT` entry must sign `contentHash` and `attestedAt` in the Server's forms, else `CONTENT_BINDING_MALFORMED`. `compliance_records` takes the compliance record responses and binds each by its id to the entry that names it: its attestation must hash (SHA-256 over RFC 8785) to the signed `contentHash` (`CONTENT_HASH_MISMATCH`) and its fields must be the signed ones (`CONTENT_FIELD_DRIFT`); a record of this record no entry names fails `CONTENT_ROW_UNSIGNED`. `result.attestations` and `optional_checks["attestation_bodies"]` report them.
- **`verify_bulk_export` and `verify_schema_chain_export` verify a walk of the two cross-record exports.** A walk is the pages of one query of `GET /v1/audit-vault/export` or `GET /v1/audit-vault/schema-chain/export`, the last with a null `nextCursor`, given as parsed pages, page texts (JSON or NDJSON) or one NDJSON text, in any order. Pages that each state the cursor they were requested with (`exportMetadata.cursor`, from Server 4.0.0) are put in walk order by it and must link: the first requested with none, each later one with the `nextCursor` of the page before it; pages that state none are put in walk order by what they hold, and a note says a page missing between them shows only where a chain shows it. `walk.cursors` says which pages state one: `all`, `some` (a reason the walk is incomplete) or `none`. `walk.order` gives the order the pages were read in. Each chain is verified as `verify_export` verifies a record export of its entries, with the key material of every page merged; bytes that differ between pages under one id fail `EXPORT_PAGE_CONFLICT`. A chain held from position 1 in a walk read to its end gets the full verdict; one held from a later position, in a walk that stops early or does not link, or under a query with a `to` bound (read from the cursors, or from a page's `queryHash`) is a slice and reads `unanchored` at best. A listed checkpoint or anchor document of a chain the walk holds no entry of is held to the walk's query (`chain_set`, JSON `chainSet`): inside it and signed before the read it fails `CHECKPOINT_ROW_MISSING` or `ANCHOR_CHAIN_CUT`, outside it (another org's or record's chain, a schema chain) it is not compared, and one the walk cannot place holds the result at `unanchored` (an `agentId` or `from` filter leaves every chain so, the platform-ops chain included). `checkpoints` takes pages of `GET /v1/audit-vault/checkpoints`, as `audit.vault_checkpoints.list()` (typed rows) or `compliance.list_vault_checkpoints()` returns them, and holds each chain's end to the signed checkpoint of that position (`CHECKPOINT_HASH_MISMATCH`, `CHECKPOINT_ROW_MISSING`), each listed checkpoint's `outcome` `agrees`, `disagrees`, `unchecked` (signed under an algorithm this host cannot compute), `not_comparable` or `not_evidence`; `anchor_documents` are judged through the walk's latest read time less one second, a chain held in part only at the positions it holds (`chain_held_in_part`), with acknowledgements read from a platform-ops chain held whole. Each page is read at the instant it states, `exportMetadata.exportDate` (a 4.0.0 Server writes it on every page and on the NDJSON metadata line), and a batched entry served on it with no inclusion proof is judged against that page's read time: written within 300 seconds before it, the entry reads `pending`, and earlier it fails `BATCH_UNATTESTED`. `export_date` dates only the pages that state no read time, and anchors and listed checkpoints are judged through it, less one second, before any read time the pages state; on a schema-chain walk, with no `export_date`, the latest `checkpointEvidence.evidenceReadAt` dates them. An `export_date` earlier than the signed `iat` of an entry the walk holds raises `TypeError` naming the entry, and a page whose stated read time is earlier than one fails `EXPORT_READ_TIME_INVALID`. `acknowledgements` takes acknowledgements of lost history the walk does not carry (record exports, bulk export pages under a platform key, or `acknowledgedRewinds` items), each verified from its own envelope; a bulk page's own `exportMetadata.acknowledgedRewinds` is read without being given, and an item whose unsigned `coveredRanges` are not its signed `coveredFindings` for the chains on that page fails `REWIND_ACKNOWLEDGEMENT_INVALID` and covers nothing. A schema-chain row's payload key that its statement does not sign and the Server does not write unsigned fails `CHAIN_PAYLOAD_BINDING_MISMATCH`, and the unsigned ones are listed as `payload.<key>` under `unsigned_projection_fields`. `read_time` says where each chain's read time came from (`source`: `pages`, `option`, `checkpoint_evidence`, or `mixed`). The schema chain is also held to the org id its entries sign, to `schema_checkpoint_key(org_id)`, and on a whole walk to its first page's total and checkpoint and to `expected_entry_count`. Results serialize with `to_json()` in verify-core's shape, and match its results field for field on the live walks and edited copies of them.
- **`agledger-verify` verifies export walks**: several page files, or a directory holding them and no `audit_vault.ndjson`, in any order: the report says whether they were put in walk order by the cursor each was requested with or by what they hold, and lists the page files in walk order. `--checkpoints <file>` (repeatable) holds chain ends to signed checkpoints (the chain ends line counts those this host could not check), and the chain set line says what held the walk's set of chains. `--anchor-doc` and `--acknowledgements` apply to walks. Each page is read at its own `exportMetadata.exportDate`; `--as-of` gives the time the last page was read. The headline, report, JSON output (with the page files under `files`) and exit codes are `@agledger/verify`'s: a chain held only in part is exit `3` under a pin, and a walk that holds no entries is exit `2`, `NO VERDICT [EMPTY_WALK]`, with `error.code` `EMPTY_WALK` in JSON. Several targets that are not all pages of one walk exit `2` naming each target refused, and targets that do not exist exit `2` naming every one ("Cannot read 2 of the 2 targets"). `--trust-anchor`, `--distrusted-key`, the key-policy flags, `--agent-keys` and the federation-key flags apply to walks as to an `/audit-export` file. Flags a walk does not take (`--compliance-record`, `--expected-entry-count` on a bulk walk, `--checkpoints` on anything else) exit `2`.
- **`agledger-verify --anchor-doc <file|dir>`, `--as-of <instant>`, `--acknowledgements <file|dir>`, `--list-anchors` and `--compliance-record <file>`.** `--anchor-doc`, `--acknowledgements` and `--compliance-record` repeat, and a directory given to `--anchor-doc` or `--acknowledgements` is walked for `.json` files, the bucket key read from each anchor document's path. `--as-of` is the time the dump, the `/audit-export` or the last page of a walk was read. Anchor documents of other chains are counted on one line; `--list-anchors` lists each. A path that cannot be read, a file that is not JSON, a directory that holds no `.json` file, a bad `--as-of` or one earlier than a signed entry, a `GET /v1/admin/vault/rewind` response given as an acknowledgement, `--acknowledgements` on a dump and `--compliance-record` on a dump exit `2`. The text and JSON reports carry the anchor, acknowledgement, coverage and attestation results, and a result held at not anchored lists each reason under "not anchored because" (JSON `capped`). Same checks, failure codes and report fields as `@agledger/verify-core` and `@agledger/verify`.

### Changed

- **`typing-extensions` (4.6.1 or later) is a declared dependency.** pydantic already installs it; `HeldBySession` takes its `TypedDict` from it so `ComplianceExport` validates on Python 3.11.
- **`scitt.entries.register()` returns a `ScittRegistration`** (was the Receipt bytes alone), sync and async: `receipt`, `entry_id` and `location`. `entry_id` is the entry the Server created, read from the response's `Location` header, and is what `scitt.entries.get()` takes; `entry_id` and `location` are None when the response carried no such header. Read `.receipt` where you used the return value.
- **Federation signatures are documented as a Server from 4.0.0 writes them**: ML-DSA-87 by default and ES384 on a FIPS-mode Server, as base64url without padding, with lowercase hex only under the Ed25519 key a Server before 4.0.0 signed with. A relayed or co-sign `counterSignature` is base64url only (6170 characters for ML-DSA-87, 128 for ES384). `CoSignPeerLeg.counter_signature` is verified against the peer's federation key.
- **RFC 9421 webhook algorithms.** `WebhookSigningAlg` and the README say which keys a Server from 4.0.0 signs deliveries with: ML-DSA-87 (the default), ES384 (a FIPS-mode Server) or ML-DSA-65. `ed25519` and `ecdsa-p256-sha256` name the keys a Server before 4.0.0 signed with, and `verify_rfc9421` still verifies those deliveries.
- **A result this host could not compute reads `unverifiable`, not `failed`.** The verdict gains a fourth value. A result is `unverifiable` when it is not valid, this host refused signature checks under an algorithm this verifier supports (an Ed25519 signature on a host whose OpenSSL FIPS provider is active, or an ML-DSA signature on a `cryptography` build without ML-DSA), and it would be valid if the checks this host refused had verified: nothing was found wrong, the signatures this host refused were not verified, and the verdict says so. Under a pin this host can compute (a trust anchor naming a key here whose algorithm this host computes), a key is trusted only through signatures this host computed: the rerun assumes only refused signatures over data, never a key statement; a statement this host refused in part carries only the links whose own half this host computed and found valid, out of a key the walk already trusts, so entries re-signed under another key with a forged succession whose Ed25519 half this host cannot check read `failed`, while the ES384 key of a Server that moved from Ed25519 still links back to its Ed25519 key through its own half. With no such pin (none, or only pins of an algorithm this host refused) the rerun assumes the refused key statements too, and the result says so: `uncomputable.assumed` is `"data"` or `"data-and-key-statements"` (JSON `assumed`), `uncomputable.anchor_algorithms` (JSON `anchorAlgorithms`) names the pins of the second kind, and `unverifiable_detail` then says only that no signature was verified under an established key and names the two ways out (pin the Server's current key of an algorithm this host computes, or verify on a host that computes the algorithm). A pin that names no key in the input (another Server's) anchors nothing on any host: where the input would be valid without it had the refused checks verified, and is not valid without it on this host as is, the result is `unverifiable` rather than `failed`, `uncomputable.pin_unmet` is true (JSON `pinUnmet`, absent otherwise), and the sentence says the pin named no key in the input; a host that computes every algorithm reads the same input `unanchored`, as before. Checks that need no computation (a signature's length, the all-zero sentinel, the header `alg`, and an entry's key window) run before the host's capability is asked, at every signature site, and whether or not this host could establish the entry's key, so they read the same on every host; a failed result names one of those, or the second run's first break, before a could-not-compute. Nothing else is assumed: a key of a type this verifier cannot compute, a signature that was checked and did not verify, and any hash, link or count failure keep the verdict `failed`. The host's refusal is judged by the verifier's own probe, never by the artifact, so on a host that computes every algorithm this verifier supports no artifact reads `unverifiable`. `valid` (or a dump's `ok`) stays false and every failure is still listed, including findings that follow from a refused check (`uncomputable.consequences`); the `unanchored` readings of a failed pinned run apply only to a result that is not `unverifiable`. An Ed25519 history verified on a FIPS-locked host is `unverifiable` with no pin, with the Ed25519 pin from before the move, and with the ES384 pin of a Server that moved to ES384, alone or beside it. On a `failed` result, `broken_at` is the first failure that is not a check this host or verifier could not compute; a dump report gains `broken_at`, and its `vault` and `org_admin_reads` gain `first_failure` and `first_refutation` (JSON `brokenAt`, `firstFailure`, `firstRefutation`). `VerifyExportResult` and `VerifyReport` gain `uncomputable` (how many signature checks could not be computed, key statements included, the algorithms behind them with their cause, `host` or `build`, and the consequences; a dump's algorithms include its agent and federation keys), `unverifiable_detail` gives the sentence to show on an `unverifiable` result and `uncomputable_note` the line to show beside a `failed` one. New exports: `is_unverifiable`, `unverifiable_verdict`, `unverifiable_detail`, `uncomputable_note`, `uncomputable_algorithm`, `uncomputable_algorithms`, `Uncomputable` and `UncomputableAlgorithm`. `agledger-verify` prints it under `[COULD NOT VERIFY]` with that sentence, still lists the failures, marks those that follow from a refused check (or, with no pin this host computes, those that rest on key statements this host could not check), and exits `4`; on `[FAIL]` it names as "broken at" the first failure that is not a check this host could not compute, and sums those up on a line of its own; where the run reaches none (a dump's read log stops at its first leaf this host could not check), it names the second run's first break, which the refused checks do not explain; `2` still means no verdict was reached. Code that switches over the verdict needs the new case. Same behaviour as `@agledger/verify-core`.
- **A pin from before the move to ML-DSA reads `unanchored`, not `failed`.** A classical key that handed over to an ML-DSA key anchors neither that key nor what it signed or retired, so an upgraded Server's exports and dumps used to read `failed` (`KEY_CLOSURE_INVALID` or `CHAIN_SIGNING_KEY_UNANCHORED`) under the pin held since before the upgrade. When the same input verifies with the handed-over keys pinned as well, the verdict is now `unanchored`: `valid` (or a dump's `ok`) stays false and the failures are still listed, `pin_predates_successors` is true, `key_trust.successor_pins` names the keys to confirm and pin, and `pin_predates_detail` gives the sentence to show. Anything else wrong beside it is still `failed`. `agledger-verify` prints it under `[NOT ANCHORED]` with that sentence, names the key under `handed to`, lists the findings as following from the old pin, and exits `3`, with `verdict` `unanchored` and `keyTrust.successorPins` in JSON; anything else wrong beside the old pin still exits `1`. A note that names a key to pin now adds that the key comes from the artifact and is confirmed with the operator first. Same behaviour and text as `@agledger/verify-core` and `@agledger/verify`.
- **A `cryptography` build that computes nothing on the host is named as the cause.** The PyPI wheel of `cryptography` carries its own OpenSSL, and under an OpenSSL configuration that activates only the FIPS provider with `default_properties = fips=yes` it computes no algorithm, not even SHA-256. The verifier read such a run as COULD NOT VERIFY, as it still does, and gave the EdDSA restriction of a FIPS provider as the cause for every algorithm, ES384 included. Each refusal is now put down to what was refused: the verifier probes SHA-256 beside the refused algorithm, and when that fails too, the text names the `cryptography` build, its OpenSSL and `OPENSSL_CONF`, and the next step (the distribution's `python3-cryptography`, kept in a virtual environment created with `--system-site-packages`, or a configuration that build can load). `Uncomputable.host_runtime` (`HostRuntime`, JSON `hostRuntime` with `state` `"no-usable-provider"`) carries it, present only in that state. The EdDSA clause is given only for an Ed25519 refusal with the FIPS provider active, and the `CHAIN_UNSUPPORTED_ALGORITHM` suggestion names no algorithm. `SignatureAlgorithmUnavailableError` from the webhook verifiers follows the same rule.
- **`agledger-verify` piped into a reader that stops early (`| head`) ends quietly** and exits with the code the run earned, where it printed a `BrokenPipeError` traceback and exited `1`.
- **`import agledger.verify` and `agledger-verify` no longer import `httpx`.** The client, its credentials and `RateLimitInfo` load on first use, so the verifier runs on a Python whose `hashlib` has no MD5 (a FIPS-only OpenSSL build), where `httpx` fails to import. `from agledger import AgledgerClient` and every other public name work as before, and `dir(agledger)` lists them all. The client needs `httpx`: on such a host `from agledger import AgledgerClient` raises an `ImportError` that names the missing MD5 and points to the verifier. A host in FIPS mode whose OpenSSL keeps its default provider for non-security digests (the RHEL and UBI configuration) imports `httpx` and runs the client.
- **`oidc_cert_credential` and `async_oidc_cert_credential` bind an ECDSA P-384 key**, the key every Server from 4.0.0 verifies. A Server from 4.0.0 refuses the Ed25519 key earlier releases of this SDK sent, and a Server before 4.0.0 accepts only that Ed25519 key, so cert exchange needs this release against a Server 4.0.0 or later and 3.2.0 against an older one. Pass `key_algorithm="ML-DSA-87"` or `"ML-DSA-65"` for a post-quantum key where the Server lists it in `capabilities["agentKeyAlgorithms"]`. The proof of possession and `X-Agent-Signature` are the raw signature in padded standard base64 (ES384 as the 96-byte `r||s`). `public_key_jwk` on the credential is now an EC or AKP JWK. New export: `AgentKeyAlgorithm`. When a Server refuses the key's algorithm, `OidcCertExchangeError` names the algorithms it binds (`allowed_values`) and the `key_algorithm` to use.
- **`signature_coverage` gains `pending` and `batched`** on `verify_export` results, and an entry's `signature` can be `pending`. A consumer that switches over the signature states needs the new case.
- **An ML-DSA key is reached only through an ML-DSA signature.** A succession from a classical key no longer admits an ML-DSA key on a walk pinned to the classical key; the ML-DSA key's own half of the succession still leads back to its predecessor. A verification that pinned an Ed25519, ES256 or ES384 key and relied on it to anchor a later ML-DSA key now reads that key's entries as unanchored, and `key_trust.notes` names the ML-DSA key to pin.
- **A result with entries under a classical key no seal covers reads `unanchored`**, where the walk reaches an ML-DSA key. The entries stay valid. On a dump, a vault checkpoint under such a key does the same, and the CLI exits 3.
- **A federation key statement that does not verify takes no part in the walk.** `build_federation_key_registry` used to refuse the whole history; it now leaves out that statement and the keys it alone links, as the Server does, and refuses only a history that admits none of the pinned keys. Trusted keys are returned newest first.
- **`KeyTrust` gains `closures`**, each key's counting closures signed by a trusted key (`CountedClosure`), and a closure payload can carry `history`.
- `AGLedger-On-Behalf-Of` rides only the routes the Server takes it on, and `on_behalf_of=` is now accepted by every method for them: Record bulk create, update, cancel, revision, accept and reject; references; disputes (open, evidence, withdraw, resolve); and compliance filings. No other method offers it.
- `OrgAdminRead.caller_key_id` is `str | None`: an OIDC bearer has no key, and `caller_oidc` names it.
- An OIDC cert credential serves one Server. Passed to a client for a second Server, it raises `ConfigurationError` instead of handing that Server the first one's certificate, which was refused and re-exchanged on every alternation. The README says to build one credential per process for each Server, since the Server budgets cert exchanges per source address.
- `LICENSE` section 7 names AGLedger as the only trademark of AGLedger LLC.
- **`RecordType` suggests `work-context-v1`**, the fifth sample Type the Server seeds (Agent Work Context checkpoints). Docstrings for federation counter-signatures, verification keys (`cose_algorithm`, `public_key_raw`), the receiving Server's federation key and the SCITT key set describe the ML-DSA-87 and ES384 keys a Server from 4.0.0 signs with.

## [3.2.0] - 2026-11-23

Targets AGLedger Server 3.0.0.

### Added

- **`agledger-verify` holds checkpoints and the read log to their signing key's window.** A vault checkpoint, read-log leaf or read-log tree head written outside the signed window of the key that signed it used to verify clean in a dump. Each is now placed by the time its row was written (`created_at`, `read_at`, `checkpoint_at`), after its signature verifies, by the rule chain entries are held to: `CHECKPOINT_KEY_NOT_YET_ACTIVE` and `CHECKPOINT_KEY_EXPIRED`, `TENANT_READ_KEY_NOT_YET_ACTIVE` and `TENANT_READ_KEY_EXPIRED`, `TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE` and `TENANT_CHECKPOINT_KEY_EXPIRED`. A row written exactly at the retirement passes. `place_in_key_window` and `distrust_accounts` are exported from `agledger.verify`.
- **Checkpoints, leaves and tree heads a `--distrusted-key` entry accounts for are set aside.** Before this, only chain entries were, so after a leaked-key response every checkpoint, leaf and tree head the old key had signed failed as unanchored. They are now listed and never counted as evidence: `accounted_checkpoints` on the vault report (`accountedCheckpoints`, `accountedCheckpointCount` in JSON) and `accounted` on the read-log report (`AccountedReadLogEntry`). A leaf set aside keeps its index, hash and claim checks. A record or platform-ops chain with no entry whose only checkpoints are set aside is `CHECKPOINT_ACCOUNTED_ONLY`, and more than `ACCOUNTED_CHECKPOINT_RUN_CAP` (1000) set aside above the newest that is not is `CHECKPOINT_ACCOUNTED_RUN_EXCEEDED`.
- `VaultScanResult` carries `distrustedCheckpoints` and `distrustedCheckpointsTotal`, and `VaultScanOrgAdminReads` carries `distrustedEntries` (`VaultScanOrgReadsDistrustedEntry`), `distrustedEntriesTotal` and `distrustedSigned`: what a scan set aside under a `VAULT_DISTRUSTED_KEYS` entry. None of them moves `verified`, `broken` or `healthy`.
- `ComplianceExport.resume_to` (`resumeTo`): on a truncated export, the `filters.to` for the next window. Create the export again with the same filters and `filters.to` set to it, and that export holds exactly the records this one left out.
- Reason codes: `checkpoint_key_expired`, `checkpoint_key_not_yet_active` and `checkpoint_accounted_run_exceeded` on `AuditChainIntegrityReasonCode` and `VaultScanBreakReason`; `accounted_checkpoint_only` on `VaultScanBreakReason`; `leaf_key_expired`, `leaf_key_not_yet_active`, `checkpoint_key_expired` and `checkpoint_key_not_yet_active` on `OrgReadsBreakReason`.
- Python 3.15 is supported and tested in CI.
- **A record export cut from the end fails (`result.entry_count`).** `verify_export` and `agledger-verify` hold the export to the two entry counts it states: fewer entries than `exportMetadata.expectedEntries`, the position of the record's latest checkpoint, is `CHECKPOINT_ROW_MISSING`, and fewer than `exportMetadata.totalEntries` is `CHAIN_POSITION_GAP`. `result.entry_count` (`EntryCount`) carries both, each `None` when the export does not state it; the text report has an `entry count` line and the JSON `entryCount`. An export that verified on 3.1.0 with its tail removed now fails.
- **A dump report counts the chains a checkpoint holds the length of.** `report.vault.checkpointed_chain_count` (`checkpointedChainCount` in JSON, `checkpointed` in the text report) is how many of the chains were compared with at least one checkpoint. The length of a chain with no checkpoint yet is the dump's own, and the report now says how many those are.
- **`produced_by` on `records.create()` and `completions.submit()`**, and `producedBy` on each `records.bulk_create()` item: what produced the work (`modelProvider`, `modelId`, `modelVersion`, `agentSoftware`, `agentSoftwareVersion`, `promptDigest`, `configDigest`), keyed as on the wire (`ProducedByInput`). `RecordRow.produced_by` and `Completion.produced_by` read it back as `ProducedBy`. A completion `idempotency_key` binds it with the evidence.
- **`records.search()` takes `trace_id`, `origin_record_id`, `produced_by` and numeric bounds**: `criteria_gt`, `criteria_gte`, `criteria_lt`, `criteria_lte` and the four `metadata_*` twins, sent as `criteriaGte[amount]=500`. A bound may be an int, a float (written as a plain decimal) or a decimal string.
- **`records.counts()`** (sync and async) for `GET /v1/records/counts`: every search filter, plus `group_by` (one dimension or a list of up to two, sent comma-joined) and `limit`. It returns `RecordCounts` (`data`, `group_by`, `total`, `group_count`, `truncated`).
- **`records.get_audit_export_html()`** (sync and async) returns the HTML audit export as a `str`. `AuditExportFormat` names the five formats; `get_audit_export()` still parses JSON.
- **`signature_meaning` on `records.submit_verdict()`**, `VerdictResult.signature` (`VerdictSignature`: `meaning`, `signer_name`, `signer_iss`, `signer_sub`, `signed_at`, or `None`), and `oidc.name` on `auth.get_me()`. A signed verdict is refused with 422 `signature_requires_oidc_identity` (an API key, or `on_behalf_of`) or `signature_requires_signer_name`; both are on `APIError.reason`.
- **Federation state on a Record**: `trace_id`, `federation_origin` (`FederationOrigin`: `peer_hub_id`, `record_id`) and `federation_legs` (`FederationLeg`), and `attempts`, `last_attempted_at`, `last_error` and `last_error_reason` on each `CoSignPeerLeg`. `origin_agent_id` and `origin_peer_hub_id` on `AgentProfile` and `AgentDirectoryEntry`.
- **`compliance.download_export_text()`** (sync and async) returns a compliance export created with `format="csv"` or `"html"` as the text the Server sent. `download_export()` parses JSON, so it reads only a `json` export.
- `ComplianceExport.next_from` (`nextFrom`): the `filters.from` for the next incremental export. `ConformanceResponse.limits` carries `jsonBodyMaxDepth` and `paginationLimitMaxByRoute`, a mapping.
- The named unions `SignatureMeaning`, `FederationLegKind`, `FederationLegStatus`, `FederationLegErrorReason` and `RecordCountGroupBy`.
- **`expected_entry_count` and `optional_checks["entry_count"]` on `verify_export`.** The counts an export states about its own length sit in unsigned metadata, and deleting them used to switch the length check off without a word. The check is now reported as `entry_count`: `applied` when a count was held, `skipped_no_input` when none was. `expected_entry_count` takes the count from the caller, out of band; an export carrying a different number of entries fails `CHAIN_POSITION_GAP`. A value that is not a non-negative integer raises `TypeError`.
- **`allow_after_retirement` on `verify_export` and `verify_dump`** (and on `check_federation_wire`). See Changed.

### Removed

- **`admin.upload_support_bundle()`**, **`admin.flush_auth_cache()`** and **`admin.flush_schema_cache()`**, whose routes are gone. `admin.get_support_bundle()` stays.
- **`schemas.check_compatibility()`** and **`schemas.export_schema()`**, whose routes are gone. `schemas.preview()` runs the same check and reports each incompatibility as a `COMPATIBILITY` error. `schemas.get_manifest()` with `schemas.import_()` moves a named-publisher Type to another Server; a `local` Type is registered there from `schemas.get_version()`.

### Changed

- **Raised minimum versions:** `pydantic>=2.4.0`, and in the `verify` and `oidc` extras `cryptography>=49.0` and `cbor2>=5.9`. The old floors (pydantic 2.0, cryptography 42, cbor2 5.6) allowed releases with published advisories, among them unbounded recursion in `cbor2.loads`, which decodes the CBOR inside an audit export.
- **`verify_rfc9421` parses `Signature-Input` and `Signature` as RFC 8941 structured fields** and rebuilds `@signature-params` from the parsed value, with the same rules as the TypeScript SDK: a signature must cover exactly `content-digest` and `x-agledger-idempotency-key`, in that order and without component parameters, and name `created` as an Integer and `keyid` as a String; `expires` is enforced when present. A delivery carrying several signatures (an intermediary may add its own) verifies when one of them does; it used to be refused. A delivery the Server signs verifies exactly as before.
- **A query parameter nested below the bracket form raises `ConfigurationError`.** `metadata={"k": "v"}` becomes `metadata[k]=v`; a mapping or list one level deeper was sent as its Python repr (`metadata[k]={'a': 1}`), which the Server read as a filter on that string.
- **`max_retries` must be 0 or more.** A negative value raises `ConfigurationError` at construction, as in the TypeScript SDK.
- The `CHAIN_PAYLOAD_BINDING_MISMATCH` detail on an export entry reads "Denormalised row payload does not match the canonical projection of the signed predicate.", the text `@agledger/verify-core` reports, word for word.
- **A sealed federation message is placed in its key's window with 300 seconds allowed at each edge (`FEDERATION_KEY_WINDOW_SKEW_MS`)**. The message's timestamp is the signing process's clock and the window is the peer's clock, so a message signed within that of a key change was failed or counted as after retirement; it now verifies on the key it names.
- `federation.relay_signal(reason_code=...)` is typed as `FederationSignalReasonCode | None`, the six causes the Server accepts; AGLedger Server 3.0.0 refuses any other with a 400. The docstring states the `failing_rule_ids` limits (at most 220 ids of at most 100 characters) and the `counter_signature` form (128 lowercase hex characters).
- Scope profile descriptions in `agledger.scopes` are the text AGLedger Server 3.0.0 serves. Scope lists are unchanged.
- The read log's orgs are walked in the order the dump lists them, so findings and rows set aside are reported in a stable order.
- The README names the environment variable the client falls back to (`AGLEDGER_API_KEY`), and says that federation key history and schema import with a manifest digest need a Server 2.2 or later.
- The source distribution contains only the package source and its README, LICENSE and CHANGELOG.
- **The client retries a 409 the Server marks `retryable: true`** (`IDEMPOTENCY_KEY_IN_FLIGHT`, `GATE_PASS_IN_FLIGHT`) when the request carries an `Idempotency-Key` or is a read, waiting out `Retry-After` or the body's `retryAfterSeconds`. A 409 `IDEMPOTENT_WRITE_COMMITTED` is raised at once: the first attempt committed, and `refresh_url` on the error reads what it wrote. 429 and 5xx, including 503 `SERVER_SHUTTING_DOWN`, were already retried.
- The `admin-iac` scope profile holds `agents:read` and `webhooks:read`, as the Server serves it, and every profile description is the served text.
- `federation_admin.recover_dlq()` documents that a dry run returns `recovered: 0` and that the eligible count is `inspected`. `federation_admin.list_dlq()` items carry `attempts`, `lastAttemptedAt` and `lastError`; `admin.get_ops_summary()` carries `federation.legs`; webhook deliveries carry `signatureInput` and `idempotencyKey`; a dispute's `autoReadjudication` carries `failingRuleIds`.
- **A federation message signed by a retired key fails unless `allow_after_retirement=True`.** A message signed under a key its sender's history retired more than the 300 second allowance earlier was only counted in `federation_wire.after_retirement`, so a leaked retired key could keep signing. It now fails `CHAIN_FEDERATION_WIRE_INVALID`; pass `allow_after_retirement=True` for the short gap while a sender's publisher restarts onto its new key, and it verifies and is counted as before. `agledger-verify --allow-after-retirement` does the same on a dump directory and on an `/audit-export` file.
- **A federation message must name its record and carry the fields its entry type compares.** A `FEDERATION_STATE_SYNC`, `FEDERATION_SIGNAL_RECEIVED` or `FEDERATION_CO_SIGN_RESPONDED` message whose body names no string `recordId`, or whose entry and body both lack the state or recommendation that type compares, used to skip the comparison. Each now fails `CHAIN_FEDERATION_WIRE_INVALID`, as does a compared field present on only one side. A dispute projection (a state sync with `kind` `dispute`) carries no state; it must carry its `disputeId` and `action` instead.
- **Signed CBOR is decoded strictly.** Duplicate map keys, non-minimal integer and length encodings, indefinite lengths, `undefined`, invalid UTF-8 and bytes after the item are refused wherever the verifier reads signed bytes, as deterministic CBOR (RFC 8949 section 4.2.1) never contains them.
- **Caller-supplied `agent_keys` and `federation_keys` are validated before the export is read**, so a bad key raises `TypeError` whatever the export holds.

### Fixed

- **`agledger-verify` exits 3 when a `--trust-anchor` was given and not met, as `@agledger/verify` does.** It exited 0 for a pinned run that anchored no signature, and 1 for an untampered export or dump checked against another Server's pin. When the pin reaches none of the keys and the target verifies without it, the verdict is now `unanchored` (`valid` false on an export, `ok` false on a dump), the headline `[NOT ANCHORED]`, and the exit code 3. A target in which the pin anchors any key still fails on an entry under a key it does not reach. `agledger-verify` without the `[verify]` extra exits 2 (could not verify) instead of 3.
- **`agledger-verify --expected-entry-count <n>` and `--allow-after-retirement`.** The count holds an `/audit-export` to a number of entries taken out of band, so an export cut from the end with its own (unsigned) counts deleted fails `CHAIN_POSITION_GAP` instead of exiting 0. A dump refuses it.
- **A dump row with a relabelled `record_id` fails `CHAIN_PAYLOAD_BINDING_MISMATCH`, as `@agledger/verify` reports it.** Chains are now grouped and closed by `chain_key`, the order the dump tool writes them in; the walk closed them by `record_id`, so the edit read as rows out of producer order (`UNSUPPORTED_FORMAT`).
- **`idempotency_key_prefix` goes on generated keys, and a caller's key is sent as given**, as in `@agledger/sdk`. The JSON request path prefixed the caller's key and sent its generated UUIDs bare, so a key read from an earlier error did not replay as itself. An empty key is treated as unset.
- **Client options are checked at construction, as `@agledger/sdk` checks them.** `max_retries` must be an int, 0 or more (`nan` switched retries off, `inf` retried forever); `timeout` a finite number of seconds above 0 and at most 2147483.647 (also per request; bad values used to surface as raw `ValueError` or `OverflowError`); `max_pages` an int, 1 or more. An empty or non-string `api_key` raises `ConfigurationError` instead of falling back to `AGLEDGER_API_KEY` (only an omitted one reads the variable), and a `bearer_token` that is not a string, function or credential is refused. All raise `ConfigurationError`.
- **`Retry-After` is read as ASCII decimal seconds only**; `1_0`, `1e3` and other scripts' digits are not a wait.
- **A function or bytes query value raises `ConfigurationError`**; it was sent as its repr.
- **Webhooks: `verify_signature`, `construct_event`, `verify_rfc9421` and `construct_event_rfc9421` take a `bytes` body**, read as UTF-8; a bytes body used to be signed as its `b'...'` repr and never verified. A signed `t` must be ASCII digits; a secret that is not a `str` (`None`, an `int`, `bytes`, or such an entry in a rotation list) raises `ConfigurationError` naming its type, where it raised `TypeError` or `AttributeError` or was reported as empty; a signed body that is JSON but not an object is carried as the event's `data` instead of raising; `sign_payload(timestamp=0)` keeps 0; an RFC 9421 key must be standard padded base64 (base64url used to decode to other bytes).
- **`oidc_cert_credential` checks `get_oidc_token` is callable at construction**, takes `refresh_fraction=None` as the default and refuses a non-number, and treats an empty `agent_id` as none instead of sending `"agentId": ""`.
- **`tolerance_seconds` that is `nan`, infinite or negative raises `ValueError`** from `verify_signature`, `construct_event`, `verify_rfc9421` and `construct_event_rfc9421`. `nan` made every freshness comparison false and so switched the replay window off.

- A path id is percent-encoded as one segment, so `webhooks.get("../admin/x?y=1#z")` requests that literal id instead of another route. An id that is exactly `.` or `..` raises `ValueError`.
- `verify_signature` and `construct_event` return `False` for a `v1=` value that is not ASCII instead of raising `TypeError`, and raise `ConfigurationError` for an empty or blank secret (or an empty list) instead of accepting a signature made with an empty key.
- Transport failures other than a refused connection or a timeout (a reset, a truncated response, a protocol error) are retried like those two and raised as `APIConnectionError`.
- A `Retry-After` that is not finite is ignored, and one above 30 seconds is no longer slept on: the error is raised with `retry_after` set.
- A listing page that reports more rows but carries no cursor raises `PaginationLimitError` instead of ending the walk quietly, and `max_pages` below 1 raises `ConfigurationError`.
- RFC 8941 integers in webhook signature headers accept ASCII digits only.
- `get_ndjson` forwards `auth_override` and `headers`, and a `timeout` of 0 is no longer replaced by the client default.
- **The `agledger-verify` text report on an `?evidence=true` export called the inlined evidence a display projection.** AGLedger Server 3.0.0 lists `evidence` among the export's unsigned fields. Evidence bodies are held to the hash their entry signs; the note now leaves `evidence` out of the projections and points at the line that reports the check.
- `RateLimitInfo.reset` is documented as the seconds until the window resets. It said a Unix timestamp.
- `ComplianceExport.truncated` says how to fetch the rest with `resume_to`, and `get_org_config()` says what the dispute re-check does with `deadlineGraceSeconds`: it is added to the record's `tolerance.graceSeconds`, which `toleranceExpansion` does not multiply.
- **`verify_rfc9421` and `construct_event_rfc9421` hold a delivery to its signing key's window.** Given the list from `client.verification_keys.list()`, a delivery was accepted whenever its `keyid` matched a listed key and its signature verified, including one signed with a retired key long after its retirement. The delivery's `created` time must now fall inside that key's `[activatedAt, retiredAt]` window, with 300 seconds allowed at each edge, as the Server's receiver guidance gives it. `status` is not consulted. A listed key with no readable `activatedAt` verifies nothing. A single key passed as a string carries no window and behaves as before.
- **`agledger.verify`: a federation projection held under a fresh local record id verifies.** From AGLedger Server 3.0.0, a receiving Server that already holds the record id a peer names stores that projection under a new local id, and each entry it writes for a projection signs `origin`: the sending Server and the record id it sent. The sealed message keeps the id the sender named, so the verifier failed every such entry with `CHAIN_FEDERATION_WIRE_INVALID`. When an entry signs `origin`, the sealed message's record id is now compared with `origin.recordId`, and `origin.peerHubId` must be the sealed sender. Entries without `origin` are compared with their own record id, as before.
- **`agledger.verify`: a signed `traceparent` or `on_behalf_of` deleted from an export entry's `payload` fails `CHAIN_PAYLOAD_BINDING_MISMATCH`.** The Server writes every `on_behalf_of` and W3C `traceparent` an entry signed into that entry's export `payload`, so a copy that is missing, or replaced by a value the Server would not have written, was removed after export. A rewritten or added copy already failed; a deleted one verified. A vault dump row never holds either one, so the dump path still holds a row copy only when present.
- **An export's record id is the one its entries sign.** `result.record_id` was copied from the unsigned `exportMetadata.recordId`, so editing it changed what a passing result was about. It is now the id the entries' signed predicates and `recordId` fields name, and a metadata id (or an entry) that disagrees fails `CHAIN_PAYLOAD_BINDING_MISMATCH`.
- **An export that does not state `exportFormatVersion` or `canonicalization` fails `UNSUPPORTED_FORMAT`.** Deleting either used to skip the format gate.
- **Deleting an entry's `payload` or `entryType` no longer turns its checks off.** Once any entry of an export carries them, or `federation_keys` are supplied, an entry without them fails `CHAIN_PAYLOAD_BINDING_MISMATCH` and the `payload_binding` (and, with `federation_keys`, `federation_wire`) check reads `not_checked`.

## [3.1.0] - 2026-11-05

### Added

- **Every field of an error body is on the error.** `APIError` and its subclasses carry the whole served `ErrorResponse`: the 400 fields (`required_fields`, `optional_fields`, `example_payload`, `schema_url`, `record_type`, `validation_errors`), the 404 `hint`, the 422 `attempted_action` / `attempted_transition` / `attempted_state`, `title`, `instance`, `allowed_values`, `allowed_actors`, `constraint_violations`, the license tier fields, `next_steps`, and `body`, the parsed body itself.
- **`retry_after` on every API error.** The client waits it out on any status that sends `Retry-After`, not only 429.
- **`a2a.cancel_task()`** for the `CancelTask` call. `reason` is sent in `metadata["agledger:reason"]` and recorded as the record's `lastTransitionReason`.
- **`federation_keys=` on `verify_export` and `verify_dump`, and `--federation-key <hubId>=<key>` on `agledger-verify`.** Sealed peer messages are checked against their body hash and entry, and re-verified under the hub's key when one is given. Reports count them under `federation_wire` (`present`, `verified`, `failed`); a failure is `CHAIN_FEDERATION_WIRE_INVALID`. `agledger.verify.canonicalize_json` is the RFC 8785 canonical form used for the body hash. After a peer changes its federation key, give a list entry `history` (the peer's `discovery.get_federation_keys()`, or `--federation-key-history <file>`) beside the key you pinned: every key the history links to it through successions both keys signed is trusted inside its window. Each message is placed by its signed `wire.timestamp`, never by the entry's unsigned `createdAt`, and `federation_wire.after_retirement` counts messages the peer signed under a key it had already retired. A hub may be named twice, to pin a key no succession links or one the history does not list. `verify_dump`'s `report.vault.federation_wire` is the same `FederationWireCounts` the export result carries, and `report.vault.agent_signatures` gives the agent-signature counts in the export result's shape.
- **`verify_export` re-binds inlined evidence.** On an export taken with `?evidence=true`, each completion's evidence body and each dispute's filed payload is hashed (SHA-256 over RFC 8785) against the `evidenceHash` or `payloadHash` its entry signs. An edited body fails `CHAIN_EVIDENCE_BINDING_MISMATCH` where it used to pass. `evidence_binding` (`EvidenceBindingCounts`: `present`, `verified`, `client_hashed`, `failed`) joins the result and `evidence_binding` joins `optional_checks`; an encrypted-mode completion is counted as `client_hashed`. `agledger-verify` prints an `evidence bodies` line and a JSON `evidenceBinding`, and on a failed run its count lines say they cover the entries that passed every other check.
- **`schemas.import_()` takes a `get_manifest()` response whole** and sends its `manifestDigest`; the Server refuses the import with 400, writing nothing, when the manifest does not hash to it. `manifest_digest=` sets the digest by hand. A bare manifest imports as before. Sending a digest needs an AGLedger Server 2.2 or later.
- **`discovery.get_federation_keys()`** reads `GET /.well-known/agledger-federation-keys.json` (no auth): every federation signing key the Server has held, with its validity window, and the signed statements linking them. Needs a Server 2.2 or later.
- **`inapplicable_fields`** on `APIError`: the fields a 422 `notarize_only_field` refused on a notarize-only create.
- `FederationPeer.signing_public_key`, the peer's federation key this Server holds.
- **`agledger-verify --version`** (`-V`) prints the verifier's version and exits 0, so an audit record can name the verifier that produced it.
- Types for newly served fields: the per-item fields and `error_code` on `BulkCreateResultItem`, `BulkCreateSummary.replayed`, `ComplianceExport.bulk_export`, `connections_overcommitted` on `StatusComponentReason`, and `standing` on each key-registry finding.

### Fixed

- **`raw_body` on a JSON route's error when the body is not a JSON object.** The response bytes are on `raw_body` and `body` is empty. A JSON error body that is an array no longer raises `AttributeError`.

### Changed

- The `reason` doc on errors lists the thirteen 409 reason codes the Server can send and notes that a 409 does not always carry one.
- The README states that the package needs an AGLedger Server 2.0 or later and names the last release for a 1.x Server.

## [3.0.0] - 2026-10-05

Targets AGLedger API 2.0 only; 1.x wire shapes are not supported. Breaking changes are under Removed and Changed.

There is no 2.x release of this package.

### Removed

- **`offset` on keyset listings.** API 2.0 refuses `?offset=` on cursor-paged listings, so the parameter is removed from `records.list()`, `records.search()`, `events.list()`, `events.list_all()`, `admin.list_api_keys()`, `admin.list_all_api_keys()`, `drift.get_agent_history()` and `audit.org_reads_checkpoints.list()`, sync and async. Page with `cursor`. `RecordRowCompactPage.offset` is removed too. `records.get_sub_records()` and `audit.org_reads_checkpoints.list_reads()` keep `offset`.
- **`APIError.doc_url` and `APIError.docs`, and `PermissionDeniedError.key_scopes`.** API 2.0 error bodies do not carry them. `missing_scopes` is read from the body's top-level `missingScopes`.
- **`-q` / `--quiet` on `agledger-verify`.** It is refused with `Unknown flag: --quiet` and exit `2`. Read the exit code and discard stdout instead.
- **`WebhookTestResult.http_status` and `.latency_ms`.** Read `status_code` and `duration_ms`.
- **`reason=` on `federation.relay_signal()`.** The 2.0 signal body does not accept it.
- **`record.settled`, `record.proposal_counter_proposed` and `dispute.escalated` from `EventType`, and `escalated` from `DisputeProtocolAction`.** The Server refuses them. Use `record.fulfilled` or `signal.emitted` instead.

### Changed

- **The read-log tree is RFC 9162.** `verify_dump` recomputes leaf hashes and tree-head roots as the RFC 9162 section 2.1 SHA-256 tree. New primitives: `org_read_leaf_hash(cose_sign1)`, `org_read_merkle_root(leaf_hashes)` and `verify_org_read_inclusion(leaf_hash, leaf_index, tree_size, path, root)`. The old `merkle_root` is removed. A value that is not 64 lowercase hex characters is refused.
- **"Out-of-band" keys are now "supplied" keys**, as in `@agledger/verify-core` 2.0. `verify_export(require_out_of_band_keys=)` is `require_supplied_keys=`, `KeySource` `"out-of-band"` is `"supplied"`, `KeyProvenance.out_of_band` is `KeyProvenance.supplied`, the CLI's `--require-out-of-band-keys` is `--require-supplied-keys` (and its JSON `keyProvenance.outOfBand` is `supplied`), and `agledger.verify.cli.load_out_of_band_keys` is `load_supplied_keys`. Behavior is unchanged. Trust now comes from the new `trust_anchors`.
- **Results carry the key-trust walk.** `VerifyExportResult` has `key_trust` (a `KeyTrustReport`), `optional_checks` gains `key_anchoring`, and `VerifyReport` gains `verdict` (`"trusted"`, `"unanchored"` or `"failed"`) and `key_trust`. Without trust anchors a passing result stays `valid` / `ok` but is flagged: `key_trust.status` is `"no_anchor"` and the CLI prints `[VERIFIED, NOT ANCHORED]`. A trusted pass is `[PASS]` and a failure `[FAIL]`.
- **A dump is six files.** `load_dump` also reads `vault_key_statements.ndjson` into `Dump.key_statements`; a directory without it raises `DumpLoadError`.
- **`verify_dump` walks the vault in producer order.** A chain whose rows reappear after it closed, or a row without `cose_sign1`, fails with `UNSUPPORTED_FORMAT`.
- A vault checkpoint, read-log leaf or tree head whose `cose_sign1` is null or not base64 fails its claim or leaf-hash check rather than raising.
- `exportMetadata.signingKeyStatements` that is not an object keyed by key id raises `TypeError`.
- An entry that fails `CHAIN_AGENT_SIGNATURE_INVALID` no longer counts toward `key_provenance`.
- **`Completion.agent_id` is `str | None`.** It is None on the completion synthesized for a delegation parent from its children's failure rollup, which carries `rollup_synthesized=True`. A principal cannot accept that completion; reject it, then revise and resubmit.
- **`webhooks.delete()` returns the Server's answer** (`{webhookId, isActive: false, deadLetters, nextSteps}`) instead of None. Dead-lettered deliveries stay in the DLQ until discarded with the new `discard_dlq()`.
- **`admin.create_api_key()` pairs each role with its owner kind**: `admin` with `org`, `agent` with `agent`, `platform` with `platform`. A mismatched literal pair is a type error.
- **`KeyStatement` requires `id` and `created_at`** on `VerificationKey.statements` and `exportMetadata.signingKeyStatements`.
- `StatusComponent.reason` names `database_unavailable`, `signing_key_unusable`, `no_worker_connected`, `worker_not_consuming` and `not_checked`. `schemas.register()` answers 200 with the latest version when the body repeats it.
- **A signed-kid mismatch is reported before an algorithm mismatch.** An entry whose `signingKeyId` field disagrees with its signed kid now reports `CHAIN_SIGNING_KEY_DRIFT` rather than `CHAIN_ALG_MISMATCH`.
- **A dump's vault checkpoints, read-log leaves and read-log tree heads are checked against the claim they sign**, failing `CHECKPOINT_CLAIM_MISMATCH`, `TENANT_READ_CLAIM_MISMATCH` or `TENANT_CHECKPOINT_CLAIM_MISMATCH`. A leaf whose bytes are not an envelope is `TENANT_READ_CLAIM_MISMATCH` (was `TENANT_READ_SIGNATURE_INVALID`).
- **An API error is built from `detail`.** `str(error)` and the new `error.detail` are the body's `detail`; `code` is the body's `error`. The constructor takes `detail=` where it took `message=`.
- **Federation requests carry what API 2.0 requires.** `relay_signal()` requires `schema_ref`, `outcome`, `reason_code` and `failing_rule_ids` (the last three nullable). `submit_state_transition()` requires `schema_ref`, `principal_agent_id`, `performer_agent_id` and `operating_mode`, and takes `platform_ref`, `risk_classification` and `eu_ai_act_domain`. `submit_co_sign_request()` and `submit_dispute_protocol()` take typed keyword arguments instead of `**params`, with `schema_ref` required; the dispute `action` is `DisputeProtocolAction` and there is no `tier`.
- **`admin.vault.anchors.list()` requires `record_id`.**
- **`events.list()` returns `EventPage`**, a `Page[Event]` that adds `visible_before`: pass it as the next window's `since`.
- `Completion.verdict` is the auto gate's verdict in the Record's vocabulary (`accept` / `reject`).
- **`federation_admin.create_peering_token()` requires `peer_hub_id` and `bound_org_id`**, and `label` is optional.
- **`federation.peer_handshake()` no longer takes `bound_org_id`**; the org comes from the token. A bad token is a 401 (was 422), and a `peer_hub_id` other than the one the token was minted for is a 422 and leaves the token unconsumed.
- **The OIDC credential's `agent_id` is an assertion.** A body `agentId` that differs from the agent the token binds, or one sent with a token that binds no agent, is refused with 403 `CERT_AGENT_BINDING_MISMATCH`.
- **Scope profiles follow the Server's:** `agent-full` and `admin-standard` gain `disputes:write`, and `admin-iac` gains `schemas:read`.
- **An all-zero signature on an entry that names a key fails `CHAIN_SIGNATURE_INVALID`**, with or without a key policy.
- **Supplied keys passed as a list carry their `activatedAt` / `retiredAt`**, which take precedence over the export's window for that key. Key-window times compare at millisecond resolution, and a time without an offset reads as UTC.
- **Four request parameters take a closed enum instead of `str`**, sync and async: `webhooks.create(signing_alg=)` takes `WebhookSigningAlg` (`hmac`, `ed25519`, `ecdsa-p256-sha256`), `federation.relay_signal(recommendation=)` takes `FederationSettlementSignal`, its `outcome=` takes `FederationVerdict`, and `schemas.update_version()` takes a `SchemaVersionUpdate` (`{"compatibilityMode": ...}`). A variable typed `str` needs a narrower type or a cast under a strict type checker.
- `AuditChainIntegrityReasonCode` names `signature_missing` and `checkpoint_unsigned`, and `AuditChainFailureCode` names `signature_missing`.
- `relay_signal()` documents that a receiver requiring co-sign refuses a signal without `counter_signature` with 422 `co_sign_required`. `SettlementSignalSummary.reason` is None on an inbound signal.

### Added

- **`VerifyExportResult.verdict`**: `"trusted"`, `"unanchored"` or `"failed"`, as in `@agledger/verify-core` 2.0.0. A valid result with no `trust_anchors`, or none that anchored a signature, is `"unanchored"`. Read `verdict`, not `valid` alone.
- **A pinned key that is also distrusted with no instant is refused.** `verify_export` and `verify_dump` raise `TypeError`, and `agledger-verify` exits `2`. A pin beside a dated distrust entry (`sha256:<hex>@<instant>`) is accepted. `assert_not_pinned_and_distrusted` applies the check for other callers.
- **Writes by a distrusted key are accounted for.** The walk gives each distrusted key a `DistrustSpan` (`KeyTrust.distrust_spans`). What the key signed before its trusted retirement is listed rather than failed: statements in `key_trust.accounted`, chain entries in `vault.accounted` as an `AccountedEntry` (`code` `CHAIN_SIGNED_BY_DISTRUSTED_KEY`, with signature state `accounted`). `-f json` gives `vault.accounted` and `vault.accountedCount`. What the key signed after that retirement still fails, and a distrusted key in the registry that no trusted key has retired is `KEY_CLOSURE_INVALID`.
- **`distrustedFrom` on distrusted keys.** It is read into `TrustKeyInput.distrusted_from` and `KeyRegistryFinding.distrusted_from` and used to word findings about a key window; it never clears a finding. An entry at an earlier instant than the Server's is noted in `key_trust.notes`.
- **`agledger-verify` names flags in its reports.** Advice and details read `--distrusted-key`, `--trust-anchor`, `--require-key-id`, `--require-supplied-keys` and `--agent-keys` in text and `-f json` output.
- `KEY_STATEMENT_INVALID` and `KEY_CLOSURE_INVALID` are reported for untrusted endorsers and for closures by a key that is reached but not anchored.
- **`unsigned_projection_fields` on `VerifyExportResult`**, the export's `verificationGuide.unsignedFields`. `agledger-verify -f json` prints `unsignedProjectionFields`, and the text report notes that those display fields are not signature-covered.
- **`verify_dump_dir(path, ...)`** loads and verifies a dump directory.
- `public_keys` also takes the `/v1/verification-keys` body as served (`{"data": [...]}`) and the `VerificationKeysResponse` returned by `client.verification_keys.list()`.
- `agledger-verify -f json` lists `entries` on an `/audit-export` file and `failureCount` on each dump section; a dump's `failures` are capped at 1000 in JSON.
- The `toggle_api_key` and `update_api_key` docstrings say revocation is one-way for an admin key: re-enabling a revoked key is a 403 `PLATFORM_REQUIRED` unless a platform credential sends it.
- **`webhooks.discard_dlq(webhook_id, dlq_id)` and `admin.discard_dlq(dlq_id)`**, sync and async: drop a dead-lettered delivery without delivering it. The event itself is kept.
- **`KeyOwnerType`**, the `Literal` of API-key owner kinds.
- **Key anchoring (`trust_anchors`).** `verify_export` and `verify_dump` take `trust_anchors` (`sha256:<hex>` SPKI digests, a list or a comma list) and trust a vault key only when signed key statements link it to a pinned key. Statements come from an export's `exportMetadata.signingKeyStatements`, any `statements` on supplied keys, and a dump's `vault_key_statements.ndjson`. An entry signed by a key that is not anchored fails `CHAIN_SIGNING_KEY_UNANCHORED`; on a dump, a checkpoint, read-log leaf or tree head fails `CHECKPOINT_KEY_UNANCHORED`, `TENANT_READ_KEY_UNANCHORED` or `TENANT_CHECKPOINT_KEY_UNANCHORED`. Each anchored key is held to the window its statements sign. Timestamps must be strict RFC 3339; an entry `createdAt` that is not fails `CHAIN_MALFORMED_ENTRY`, and a malformed key window passed in `public_keys` raises `TypeError`. With trust anchors, unsigned entries are held to the earliest signed key activation, so stripping unsigned window data cannot switch `CHAIN_ENTRY_UNSIGNED` (or the checkpoint and tree-head equivalents) off.
- **`distrusted_keys`**, the verifier-side mirror of the Server's `VAULT_DISTRUSTED_KEYS` (`sha256:<hex>`, optionally `@<RFC 3339 instant>`): what such a key stored from the instant on counts for nothing. A note in `key_trust.notes` (`KeyTrustNote`) is added where a distrusted key's statement is voided but dated before the cutoff, and the `agledger-verify` text report lists each note. `verify_dump` refuses it without `trust_anchors`.
- **Registry findings** from the walk, in `key_trust.findings`, which fail the result: `KEY_STATEMENT_INVALID`, `KEY_CLOSURE_INVALID` and `CHAIN_KEY_WINDOW_DRIFT`.
- **Walk primitives**, exported from `agledger.verify`: `compute_key_trust`, `parse_trust_anchors`, `parse_distrusted_keys`, `spki_sha256`, `instant_ms`, `KEY_STATEMENT_CTY`, the adapters `key_statement_from_dump_row`, `trust_key_from_dump_row`, `key_statements_from_export` and `key_statements_from_verification_keys`, and the types `KeyStatementInput`, `TrustKeyInput`, `DistrustedKey`, `KeyTrust`, `KeyTrustEntry`, `KeyTrustReport`, `KeyRegistryFinding`, `KeyTrustState` and `Verdict`.
- **`--trust-anchor` and `--distrusted-key` on `agledger-verify`**, each given once per key, for a dump directory and an `/audit-export` file. Malformed entries, a distrusted key named twice, `--distrusted-key` without `--trust-anchor`, and a missing target are refused with exit `2`. `--distrusted-keys` and `--require-out-of-band-keys` are refused naming the flag that replaced them, and a flag prefix is no longer accepted as that flag.
- **`agledger-verify` parses its command line like `@agledger/verify`**: the same flags, messages and exit codes. An unknown flag, a flag missing its value, a second or missing target, and a file that is not an `/audit-export` document print the message and the help text and exit `2`; a key-policy flag on a dump directory is refused; and `--help` prints the same help text as `@agledger/verify`.
- The failure taxonomy matches verify-core 2.0, including `CHECKPOINT_UNSIGNED`, `TENANT_READ_LEAF_UNSIGNED` and `TENANT_CHECKPOINT_UNSIGNED`.
- **Signed key statements.** `VerificationKey.statements` lists the `KeyStatement`s (`kind`, `cose`) that admit a key, and `VerificationKeysResponse` carries `anchored_from` and `key_statement_format`. `AuditExportMetadata` carries `signing_key_statements` and `anchored_from`.
- **Unanchored-key codes.** `AuditChainIntegrityReasonCode` names `signing_key_unanchored` and `checkpoint_key_unanchored`, `AuditChainFailureCode` and `VaultScanBreakReason` name `signing_key_unanchored` (the scan also `checkpoint_key_unanchored`), and `OrgReadsBreakReason` names `leaf_key_unanchored` and `checkpoint_key_unanchored`. The vault scan result carries the key-trust walk as `keyRegistry` (`VaultScanKeyRegistry`, `VaultScanKeyRegistryFinding`).
- `LicenseValidity` names `marketplace_refused`, and `AcceptanceStatus` names `BYPASSED`.
- `StatusComponent.reason` (why a component is not operational, including `chain_rewind_detected`), `VerdictResult.reporter_role` (`principal` or `org-admin`), `BulkCreateResultItem.constraint_violations`, and `PeerHandshakeResult.server_hub_id`.
- Docs for `admin.vault.signing_keys.retire()` (forced-retirement fields `alreadyRetired`, `unanchoredKeyIds`, `closureDigest`, `retiredSpkiSha256`), `auth.rotate_key()` (the new key's `keyId` and `scopeProfile`), `auth.issue_ephemeral_cert()` (`agent_id` is an assertion) and `admin.records.import_()` (each entry's `advisoryWarnings`).
- **Distrusted keys and key material.** `AuditChainIntegrityReasonCode` names `signing_key_distrusted` and `signing_key_material_invalid`; `AuditChainFailureCode`, `VaultScanBreakReason` and `VaultScanFirstFindingReason` name `signing_key_distrusted`. `VaultScanResult` carries `distrustedSigned`, `distrustedEntries` (`VaultScanDistrustedEntry`) and `distrustedEntriesTotal`, `VaultScanGlobalChains` carries `distrustedSigned`, and `VaultScanKeyRegistry` carries `distrustedStatements`. None of them fails `healthy`.
- **`VaultScanJob.waitingOn`** (`VaultScanWaitingOn`, reason `VaultScanWaitingReason`): why a scan that has not started is waiting.
- `StatusComponent.reason` names `privilege_missing` and `worker_stalled`.
- **The lifecycle table matches `GET /lifecycle`.** `RECORD_TRANSITIONS` gains the dispute edges, the deadline edges and the rollup edges to ACTIVE, and drops FAILED to REMEDIATED, PROCESSING to REVISION_REQUESTED and PROCESSING to DISPUTED. `TERMINAL_STATUSES` and `is_terminal_status` follow the Server's terminal flag. `records.get_valid_transitions(record)` returns the Record's own `valid_transitions` when present.
- `schemas.check_compatibility()` takes `publisher=`. `records.submit_verdict()` takes `message=`, a third alias of `notes`. `BulkCreateResultItem.allowed_values`, and `APIError.valid_transitions` (the targets reachable now, from a 422 refusal).
- **`completions.list()` and `completions.list_all()` take `structural_validation`** (`"ACCEPTED"` or `"INVALID"`), sync and async.
- **`view="compact"` on `records.get()`, `records.list()`, `records.list_all()` and `records.search()`**, sync and async. The compact view leaves out null top-level fields and trims each `nextSteps` entry to `action`, `method` and `href`. It returns `RecordRowCompact` (single read) or `RecordRowCompactPage` (list and search). `RecordView` (`full`, `compact`) moves to `agledger.types` and is exported from the package root.
- **`APIError.reason`, `current_state`, `allowed_actions` and `existing_id`**, taken from the error body. `existing_id` names the row a 409 `TRUSTED_ISSUER_EXISTS` collided with.
- **`ComplianceExport.format`**: the format an export was created in.
- **`admin.vault.scan.status()` returns `VaultScanJob`, and `admin.trusted_issuers.get()`, `create()` and `update()` return `TrustedIssuer`**, sync and async. Both are `TypedDict`s keyed by the wire names, so existing subscripting still works. Break reasons use `VaultScanBreakReason`, `VaultScanFirstFindingReason` and `OrgReadsBreakReason`, and the job `state` is `VaultScanState`. An issuer's `allowedAlgs` is the closed `TrustedIssuerAlg`, which `create(allowed_algs=)` takes along with `applies_to: TrustedIssuerAppliesTo` and `auto_provision_scope_profile: AutoProvisionScopeProfile`. `TrustedIssuer` also carries `jwksLastFetchAt`, `jwksLastFetchOutcome`, `jwksLastFetchError` and `jwksLastSuccessAt`. Code passing one of these results where `dict[str, Any]` is declared needs a `Mapping[str, object]` or a cast under a strict checker.
- **`RecordFederationStatus`** names `RecordRow.federation_status` (`pending`, `delivered`, `partial`, `failed`, `inbound`).
- **Twelve more enums are named and exported**: `ComplianceRecordType`, `DisputeGrounds`, `EvidenceType`, `SchemaCompatibilityMode`, `SchemaVersionStatus`, `SettlementSignal` and `StructuralValidation` (open, with `| str`), and `DisputeProtocolAction`, `FederationSettlementSignal`, `FederationVerdict`, `SchemaFieldMappingValueType` and `WebhookSigningAlg` (closed). `SchemaVersionUpdate` types the body of `schemas.update_version()`.
- **`Scopes.DISPUTES_WRITE`** (`disputes:write`), which opening, evidencing, withdrawing and resolving a dispute require.
- **Unsigned rows are graded by age.** An entry with no `signingKeyId` is reduced coverage only from before the install began signing. After an entry in the same chain that names a key, or written at or after the earliest `activatedAt` across the key set, it fails the new `CHAIN_ENTRY_UNSIGNED`. On a dump the same applies to vault checkpoints (`CHECKPOINT_UNSIGNED`), read-log leaves (`TENANT_READ_LEAF_UNSIGNED`) and tree heads (`TENANT_CHECKPOINT_UNSIGNED`). `earliest_key_activation` and `written_while_signing` are exported from `agledger.verify`.
- **A full dump re-verifies agent signatures from the cert keys it signs itself.** Each `EPHEMERAL_CERT_ISSUED` entry on the platform-ops chain signs its cert's `publicKeyJwk`; the dump verifier uses those keys beside any `agent_keys`. `VaultChainsReport.cert_keys_from_chain` counts them. An org-scoped dump leaves that chain out and still needs `agent_keys`.

### Fixed

- **A CBOR error body is no longer used as the message.** On the SCITT routes, which answer errors as RFC 9290 CBOR problem details, `detail` is the HTTP status text and the body stays on `raw_body`.
- **A 429's `retry-after` is waited out in full.** The wait is the larger of the exponential step and `retry-after`, plus 0 to 25% jitter. Use `max_retries=0` to not wait.
- **`a2a.call()` leaves `params` out when you pass none.**
- **An `/a2a` HTTP 4xx raises an error with a useful message.** `code` is the ErrorInfo `reason` the Server sends (else the JSON-RPC code as a string), `detail`, `recovery_hint`, `request_id` and `retryable` come from `error.data[0].metadata`, `details` holds the JSON-RPC error object, and `raw_body` holds the response bytes.
- **A timeout or connection failure carries the `Idempotency-Key` it sent.** `APIConnectionError.idempotency_key` (and `APITimeoutError`) names the key reused across retries, so you can replay the write with `client.request(..., headers={"Idempotency-Key": key})`. None on a read.
- **`agledger-verify` without the `[verify]` extra prints one line and exits 3.** The line names `pip install 'agledger[verify]'`.
- **The README Async Support example is a complete script.**
- `VerificationKey.distrusted_from` declares the `distrustedFrom` instant published on a distrusted key, and `schemas.preview()` documents the `unchanged` flag of its answer.
- **A copied key-statement row counts once.** A dump row repeating an earlier row's signed payload is counted at its first write; on a key document a copy stays a second statement.
- Distrust accounting: only a retirement signed by a key the walk trusts bounds what a distrust entry accounts for, and a later admission of a trusted key that the key itself signed is always a finding. The admission of a trusted key signed by a distrusted key from its cutoff on is not a finding when it is that key's first admission.
- **The README Quick Start runs.** It uses a principal client and a performer client, and the disputes and vault-checkpoint examples name the key each call takes.
- **A record received from a federation peer parses.** `RecordRow.federation_status` names `inbound`.
- **A read-log leaf's signature is verified.** A leaf that names a key must name one in the dumped registry (`CHAIN_SIGNATURE_MISSING_KEY`) and carry a signature that verifies (`TENANT_READ_SIGNATURE_INVALID`).
- **A pin over an artifact with nothing signed by an anchored key is not a trusted pass.** `key_trust.status` (`KeyTrustStatus`) gains `"no_anchored_signature"`, `verify_dump` gives the verdict `"unanchored"`, and the CLI prints `[VERIFIED, NOT ANCHORED]`. `settle_key_trust(report, anchored_signatures)` makes that call, `VaultChainsReport.signed_entries` counts verified vault entries, and `optional_checks["key_anchoring"]` is `"not_checked"` when anchors were given but no entry reached the check.
- **An entry with no readable `createdAt` fails closed** with `CHAIN_MALFORMED_ENTRY` wherever the walk needs the time, and `written_while_signing` returns True for such a row once signing began.
- **Malformed rows are failure codes, not exceptions.** A null or dropped `payload` fails `CHAIN_PAYLOAD_BINDING_MISMATCH`, a dropped or retyped actor field fails `CHAIN_ACTOR_ATTRIBUTION_MISMATCH` or `CHAIN_OIDC_ACTOR_MISMATCH`, a key row with no `public_key` is `CHAIN_SIGNATURE_MISSING_KEY`, a statement row with no readable `created_at` or `subject_key_id` is `KEY_STATEMENT_INVALID`, and a non-object entry or `integrity` block fails `CHAIN_MALFORMED_ENTRY`. A document with no `exportMetadata` object or `entries` that is not a list raises `TypeError`. Verdicts and codes match `@agledger/verify`.
- **A distrust cutoff is not a retirement.** `distrust_cutoff` is carried apart from `retired_at` on `KeyTrustEntry`, and an entry written after the cutoff fails `CHAIN_KEY_EXPIRED` worded as written after the `distrustedKeys` instant.
- `verify_export` refuses `distrusted_keys` without `trust_anchors` with `TypeError`.
- **A dump failure names the chain it is on.** Failures read `Chain schema:<org> pos N` for schema chains and `Record <id> pos N` for record chains; checkpoint failures use the same labels.

## [1.12.0] - 2026-09-21

Targets AGLedger API 1.8.0. Adds OIDC workload identity: an agent can authenticate with a short-lived certificate obtained from its own identity provider instead of an API key.

### Added

- **`bearer_token=` on `AgledgerClient` and `AsyncAgledgerClient`**, beside `api_key=`. Pass exactly one; both at once raises `ConfigurationError`. It takes a string, a function the client calls before every request (async functions on the async client), or a credential object implementing `BearerCredential` (`AsyncBearerCredential` on the async client). `AGLEDGER_API_KEY` still backs `api_key` only.
- **`oidc_cert_credential(get_oidc_token=..., agent_id=None, refresh_fraction=0.5)`** and **`async_oidc_cert_credential(...)`**. The credential generates an Ed25519 key pair in memory, exchanges a fresh OIDC token at `POST /v1/auth/oidc/cert` for a certificate bound to that key, and sends `Authorization: Bearer <certJws>`. It exchanges again once `refresh_fraction` of the certificate lifetime has passed and when the Server refuses the certificate with a 401. Every request with a body also carries `X-Agent-Signature` and `X-Agent-Signature-Content-Hash`, an Ed25519 signature over the bytes sent, which the Server seals into the chain entry. Needs the new `oidc` extra: `pip install 'agledger[oidc]'`. A refused exchange raises `OidcCertExchangeError` (an `APIError`) carrying the Server's `recovery_hint`, with the OIDC token removed from its message and `details`. `get_oidc_token` must return a new token, with a new `jti`, on every call, since the Server accepts each token id once. If a scheduled refresh fails while the current certificate is still valid, the request goes out on that certificate and the exchange is retried shortly after.
- **`agent_keys=` on `agledger.verify.verify_export` and `verify_dump`, and `--agent-keys` on `agledger-verify`.** Pass the certificate's public key (`credential.public_key_jwk`) and every agent signature sealed in the chain is re-verified offline. A failure is `CHAIN_AGENT_SIGNATURE_INVALID`. `VerifyExportResult` gains `agent_signatures` (present and verified counts) and `agent_signature_check` (`applied` or `skipped_no_input`). The key file may hold one JWK, a list, a `{"keys": [...]}` JWK Set, or entries wrapping a key as `{"publicKeyJwk": ...}`; anything that is not an Ed25519 JWK is exit 2.
- **`--keys`, `--require-key-id` and `--require-out-of-band-keys` on `agledger-verify`.** `--keys` takes a `{keyId: ...}` map, a `[{keyId, publicKey}]` list, or a saved `GET /v1/verification-keys` response. They apply to an `/audit-export` file only; a dump directory rejects them with exit 2. A malformed or unreadable key file is exit 2.
- **The export text report warns when a pass is not independent**, that is, when it verified only against keys embedded in the export.
- **`optional_checks` on `VerifyExportResult`.** The export path runs the OIDC-actor cross-check and the temporal key-validity check whenever the export carries their inputs (`actorOidcSynthesized` and the `actorOidc*` fields, `exportMetadata.signingKeyWindows`).
- **`on_behalf_of=` on `records.create`, `records.transition`, `records.submit_verdict`, `completions.submit`, `a2a.dispatch` and `a2a.call`**, sent as the `AGLedger-On-Behalf-Of` header (an RFC 8693 delegation token). `client.request()` also takes `headers=`.
- **API key administration**: `create_api_key(allowed_ips=)`; `list_api_keys` and `list_all_api_keys` take `last_used_before=` and `never_used=`; `update_api_key(allowed_ips=)` replaces or (with `None`) removes the IP allow-list; and `bulk_revoke_api_keys` takes `owner_id`, `role`, `created_before`, `last_used_before`, `never_used` and `reason` as well as ids. Listed keys carry `revokedAt`, `revokedByKeyId`, `revocationReason` and `rotatedFromKeyId`.
- **Trusted issuers** take `jti_single_use=` and `subject_allowlist=` on create and update.
- **`record_read`** on `Completion`, `GateStatus`, `GateEvaluationResult` and `DisputeResponse`: the inclusion-proof coordinates of the org-admin read the call logged.
- **`Webhook.managed_by`**: `provisioning` on a subscription declared in the operator's provisioning config. Deleting one is refused with 409 (`ConflictError`).
- **`ConformanceResponse.license`** (`ConformanceLicense`: `validity`, `notice`, `escalated`), and **`LicenseTier`** gains `unlicensed`. `LicenseValidity` and `LicenseNoticeKind` name the values the license state carries.
- **`AuditChainIntegrityReasonCode` and `AuditChainFailureCode`** are exported, and both gain `cert_window_drift`.
- **`references.lookup()` returns the page of matches the route serves** (`{"data": [{"entityType", "entityId", "reference"}], "hasMore", "nextCursor"}`) and takes `limit` and `cursor`; `references.lookup_all()` walks every page. `predicates.get()` always requests the literal `v1` path. `RecordAuditExport` gains `verification_guide`, `record_read` and `next_steps`, and `AuditExportMetadata` gains `signing_key_windows`. `next_steps` and `record_read` are added on `AgentCapabilities`, `AiImpactAssessment`, `ComplianceRecord`, `ComplianceExport` and the org-reads checkpoint co-sign.

### Changed

- `LICENSE` section 1 states that AGLedger LLC does not receive, inspect or use the data you process through your deployment and collects no product usage information from it; section 7 names AGLedger and Settlement Signal as trademarks of AGLedger LLC; section 8 refers to issued or pending U.S. patents.
- **The payload binding compares with JSON types kept apart**, as in `@agledger/verify-core`: a row that rewrote `true` as `1` no longer binds. An agent key the host runtime refuses to load (an OpenSSL FIPS provider) is reported per entry as `CHAIN_UNSUPPORTED_ALGORITHM` instead of raising. `Webhook.secret` no longer appears in the model's `repr`.
- **The offline verifier binds the row copy of `on_behalf_of` and `traceparent` to what the entry signed.** A row copy that differs from the signed `predicate.on_behalf_of` / `predicate.traceparent` fails `CHAIN_PAYLOAD_BINDING_MISMATCH`; a row without them is fine.
- **`chainIntegrityReason` and `chainIntegrityDetail.failure` on an audit export are open unions.** A value added by a newer Server reads as a plain string.
- The missing-credential error reads "No credential provided. Pass api_key or bearer_token, or set AGLEDGER_API_KEY." It is still an `AuthenticationError`.
- `get_ndjson` (the SIEM stream) records `last_request_id` and `rate_limit_info` like every other call.

### Removed

- **`admin.get_rate_limit_exemption()`.** The route does not exist. `list_rate_limit_exemptions()` returns `{"data": [ownerId, ...], "total"}`; check one owner with `owner_id in result["data"]`. `set_rate_limit_exemption(owner_id)` no longer takes keyword arguments.
- **`VerificationKeysResponse.hash_algorithm`.** It gains `envelope`, `payload_format` and `cose_algorithm`, and each `VerificationKey` gains `cose_algorithm` and `min_verifier_version`.
- **`HealthResponse.uptime` and `.database`, and `StatusResponse.active_incidents`.** Process uptime and database state are on `admin.get_system_health()`.
- **`ComplianceExport.id` and `.format`.** The export id is `export_id`.
- **`WebhookTestResult.response_time_ms`.** `webhooks.ping()` returns `duration_ms`, `latency_ms`, `http_status`, `body`, `delivery_id` and `next_steps`.
- **`AuditExportEntry.position`, `.timestamp` and `.actor`, and the `AuditActor` model.** Read `chain_position`, `created_at` and the `actor_*` fields. The offline verifier still reads a legacy `position` key in raw export JSON.
- **`create_api_key(environment=)`.** The Server refuses the field.

### Fixed

- **Actor attribution is verified.** `actorId`, `actorOwnerId` and `actorRole` are cross-checked per entry against the signed protected header, and a divergence fails the new `CHAIN_ACTOR_ATTRIBUTION_MISMATCH`. The check runs on `verify_export` and `verify_dump`, and `optional_checks['actor_attribution']` says whether it applied.
- The async `update_api_key` accepts exactly what the sync method does (`expires_at` is no longer sent).
- The README Quick Start reads the performer from `AGLEDGER_PERFORMER_AGENT_ID`, waits for `PROCESSING`, and runs end to end.

## [1.11.0] - 2026-09-10

Replaces agent reputation with agent drift, removes the dispute tier ladder in favour of a single rendered outcome, drops the negotiation counter-offer, and removes commission from the record. There are no deprecation shims: a call to a removed method is an attribute error.

### Removed

- **`records.counter_propose()` and `records.accept_counter()`.** A performer answering a proposal accepts or rejects it. `AcceptanceStatus` loses `COUNTER_PROPOSED`, and `record.proposal_counter_proposed` is no longer a `WebhookEventType` (it stays an `EventType` member for querying past events).
- **`disputes.escalate()` and the tier ladder.** `DisputeStatus` is now `EVIDENCE_WINDOW | PENDING_RESOLUTION | RESOLVED | WITHDRAWN`. Code that branched on `TIER_2_REVIEW`, `ESCALATED` or `TIER_3_ARBITRATION`, or passed one to the `status` filter on `disputes.list()` or the `dispute_status` filter on `records.list()` and `records.search()`, must use the new four. A dispute that would have escalated sits at `PENDING_RESOLUTION` waiting on the principal. `dispute.escalated` is no longer subscribable.
- **`RecordStatus` loses `PENDING_ARBITRATION`**, and `DISPUTED` no longer transitions to it: a disputed Record settles at `FULFILLED` or `FAILED`. It is gone from the record listing `status` filter and the admin import `terminalStatus`. `federation.submit_state_transition()` still accepts it as `state` for one release.
- **`federation_admin.resync_peer()` and `federation.sync_agent_directory()`.**
- **`client.reputation`; `client.drift` replaces it.** `ReputationScore` is removed. Drift reports what the agent did in the current window, the same counts for the window before it, and the difference, with no score or threshold.
- **`Scopes.REPUTATION_READ` is now `Scopes.DRIFT_READ`** (`"drift:read"`). Both profiles that carried the old scope carry the new one.
- **`Scopes.DISPUTES_MANAGE`.** `"disputes:manage"` is not an API scope.
- **`federation.contribute_reputation()` and `federation.get_agent_reputation()`.**
- **`admin.create_agent()` no longer takes `name`, and `display_name` is required.** An agent has one name, `display_name`, unique within its org.
- **Commission fields.** `RecordRow.commission_pct` and `RecordRow.commission_amount`, `records.create(commission_pct=)` and the same key on a `records.bulk_create()` item, and `commissionSourceField` in a contract type's `rulesConfig`.
- **`Dispute` loses `current_tier`, `fee_charged_to`, `fee_amount` and `fee_currency`.**
- **`FederationPeer` loses `agent_directory_hash` and `last_sync_at`.** `FederationPeerStatus` is now `active | revoked`. `federation_admin.get_instance()` no longer returns `encryptionPublicKey`, and the revoke response is `{"revoked": true}`.
- **`PeerHandshakeResult.server_encryption_public_key`**, and `federation.peer_handshake()` no longer sends `encryptionPublicKey` or `agentDirectory`.
- **`AiImpactAssessment.overseer_name`.** Who oversees is in `human_oversight`.
- **`admin.get_ops_summary()` no longer reports `federation.peers.suspended`.**

### Added

- **`disputes.resolve(dispute_id, outcome=, rationale=)`**, sync and async, for `POST /v1/disputes/{id}/resolve`. It takes the dispute id (`filed.id` from `disputes.create()`), unlike the other dispute methods, which take the record id. `outcome` is the new `DisputeOutcome` (`UPHELD` or `OVERTURNED`), exported from the package root. `UPHELD` returns the Record to the status it held before the dispute. `OVERTURNED` settles a Record whose pre-dispute status was FAILED at FULFILLED with the verdict re-rendered as `accept`, restores one already FULFILLED or REMEDIATED, and a RELEASE Settlement Signal follows with reason code `DISPUTE_OVERTURNED`. Accepted while the dispute is at `EVIDENCE_WINDOW` or `PENDING_RESOLUTION`; otherwise it raises `UnprocessableError` carrying `currentState` and `allowedActions`.
- **`records.create(max_revisions=)`**, and the same key on a `records.bulk_create()` item. It caps rework cycles from 1 to 20; omit it to inherit the org default (`enforcement.defaultMaxRevisions`, 3 unless the org set one). It is immutable once created. At the cap, the next resubmit is refused with a 422 and the Record stays where it was.
- **`agents.list(include_deactivated=)`, and `deactivated_at` on agent rows.** Set the flag on the first call of a walk, since it is bound into `next_cursor`.
- **`DisputeOutcome`, `CoSignStatus`, `EnforcementMode` and `EnforcementSource` are exported from the package root.** `CoSignStatus` gains `partial`, for a multi-party co-sign where only some counter-signatures came back, so code that treated `succeeded` and `failed` as the only settled outcomes needs a third case.
- **Two `EventType` members**, `system.cascading_gate_enqueue_failed` and `system.verification_enqueue_failed`: queryable through `events.list()`, not subscribable.
- **`DisputeResponse.next_steps`**, on the envelope `disputes.get()` returns.
- **Org config.** `admin.update_org_config()` accepts `disputes.autoReadjudicate` (`deadlineGraceSeconds`, `toleranceExpansion`, or null to turn it off) and `enforcement.defaultMaxRevisions`, and every `enforcement` field is nullable, where null clears the override. Omitting a key and passing null are different requests. `admin.get_org_config()` gains `enforcement` (values in force), `enforcementDefaults` (install-wide floor) and `enforcementSource` (per field, org or default).
- **`firstFailedAt` on federation DLQ items.**
- **`client.drift`**, sync and async. `get_agent(agent_id, window=..., type=...)` returns `AgentDrift`. `list_fleet(window=..., limit=..., cursor=...)` returns `FleetDriftPage`, and `list_all_fleet(...)` walks it, resending `window` with every cursor. `get_agent_history(agent_id, ...)` returns `Page[AgentHistoryEntry]`, filtered by `type`, `outcome`, `from_` and `to` (`from_` is sent as `from`).
- **New models exported from the package root:** `AgentDrift`, `AgentHistoryEntry`, `DriftWindow`, `DriftBucket`, `DriftChange`, `DriftSeries`, `DriftTypeSeries`, `FleetDriftRow` and `FleetDriftPage`. `acceptance_rate` is null when the window holds no verdict, `median_completion_ms` is null when it holds no completion, and `change` is null wherever either side is.
- **`admin.reactivate_org()` and `admin.reactivate_agent()`**, each taking an optional `reason`. Idempotent: an already-active account returns `wasDeactivated: false`. Reactivation does not restore API keys that deactivation revoked. Platform key only; a provisioning-managed row refuses with 409.
- **`admin.list_api_keys()` and `admin.list_all_api_keys()` take `expires_before` and `never_expires`.**
- **`admin.create_agent()` takes `oidc_iss` and `oidc_sub`**, set together to bind the agent to an external identity for `POST /v1/auth/oidc/cert`.
- **`agents.update()` takes `agent_card_url`, `oidc_iss` and `oidc_sub`, and `AgentProfile` reads back `oidc_iss` and `oidc_sub`.** Passing `None` explicitly sends JSON null and clears the field (also for `owner_ref` and `org_unit`); leaving the keyword off leaves the stored value alone. Set `oidc_iss` and `oidc_sub` together.
- **Trusted-issuer create and update take `auto_provision_agents`, `auto_provision_scope_profile` and `auto_provision_max_agents`.** With auto-provisioning on, the first token exchange from an unknown subject creates the agent under the issuer's org. The scope profile is also the ceiling for certs minted from that issuer. A `None` is dropped; to send a literal null, use `client.request()`.
- **`AgentClass` and `AutoProvisionScopeProfile`** are exported named types.
- **`audit_vault_empty`** is a `chain_integrity_reason` member: the record exists but its chain holds no entries.

### Changed

- **The scope profiles match what the Server grants.** The agent profiles gain `audit:read` and `compliance:read`; `agent-full` also gains `drift:read`. `admin-standard` no longer lists `admin:backfill` or `schemas:admin`. `admin-iac` carries `schemas:write` rather than `schemas:admin`.
- **The `reputationScoring` conformance capability is `agentDrift`.**
- **`federation.peer_handshake()` takes five typed keywords**: `peer_hub_id`, `peer_url`, `signing_public_key`, `peering_token` and `bound_org_id`, all required. The route admits on the single-use `peering_token` in the body.
- **`RecordRow.awaiting_actor` no longer names `arbitration`**, leaving `principal`, `performer`, `system` and `None`.
- **`disputes.list(status=)` takes `DisputeStatus`** rather than a bare `str`.
- **`AgentHistoryEntry.status` is typed as the record-status enum.**
- **The dispute create envelope renames `tier1Result` to `autoReadjudication`**, and its `reason` gains `not_configured`. `disputes.create()` still returns the dispute itself; only a caller reading the raw envelope through `client.request()` sees the change.

## [1.10.0] - 2026-08-30

### Fixed

- **`WebhookEventType` no longer names `record.settled`, `record.released` and `dispute.evidence_window_closed`.** `POST /v1/webhooks` rejects them. They remain `EventType` members for querying through `GET /v1/events`, a larger union that `events.list()` and `events.list_all()` take. Settlement outcomes reach webhooks through `signal.emitted` / `signal.received`. This is a breaking type change for anyone who named one of the three directly.
- **The SIEM audit stream no longer drops events at a page boundary.** `compliance.stream_all()`, sync and async, sends the stream cursor back verbatim. If you wrote your own polling loop on `compliance.stream()`, never split a cursor and never rebuild a `since` from one.
- **A stream page that carries events but no cursor raises `PaginationLimitError`** instead of returning. A bound you set yourself still ends the walk quietly.

### Added

- **`compliance.stream()` and `compliance.stream_all()` take `cursor`.** `since` starts a walk and `cursor` continues one; passing both raises `ValueError`.
- **`AuditStreamResult.holdback_seconds`**, from `X-AGLedger-Stream-Holdback-Seconds`: the whole seconds by which a page stops short of now because rows still being written are not yet visible. `0` means the page runs up to the present, `None` means the Server did not say.
- **`audit.org_reads_checkpoints.list_reads()`** lists the read-transparency log leaves the signed checkpoints cover (`GET /v1/audit/org-reads`). Rows carry `leaf_index` and `leaf_hash`, which `proof()` verifies against a checkpoint.
- **`events.list()` and `events.list_all()` take `until`, `record_id`, `event_type` and `offset`.** `since` is inclusive and `until` is exclusive, so consecutive windows compose without overlap. `event_type` takes the new `EventType` union. `order` is no longer defaulted to `"desc"`; the Server's default (`asc`) applies unless you pass it.
- **`EventType`, `FederationPeer`, `FederationPeerStatus`, `PeerHandshakeResult`, `OrgAdminRead`, `OrgReadsCheckpointing`, `OrgReadsCheckpointingSource` and `OrgReadsCheckpointPage`** are exported from the package root.

### Changed

- **`AuditStreamResult.has_more` reports whether the page produced rows.** A zero-row page means this poll is exhausted.
- **`audit.org_reads_checkpoints.list()` returns a typed page, not a dict.** It gains a `checkpointing` block (`cron`, `interval_minutes`, `last_checkpoint_at`, `next_run_at`, `source`) alongside `data`, `has_more`, `next_cursor` and `total`, and takes `offset` and `cursor`. Read `checkpointing` before reporting missing checkpoints: checkpoints are created on a schedule, so a fresh install returns an empty `data`. Callers subscripting the old dict need to read attributes.
- **`federation_admin.get_peer()` returns `FederationPeer` and `list_peers()` returns `Page[FederationPeer]`.** The row has `peer_id`, `peer_hub_id`, `peer_url`, `status`, `created_at`, `agent_directory_hash`, `consecutive_delivery_failures`, `last_delivery_at`, `last_delivery_error` and `last_sync_at`. Callers subscripting the old dicts need to read attributes.
- **`federation.peer_handshake()` returns `PeerHandshakeResult`.** `peer_hub_id` is the identifier every admin peer path takes; `peer_id` is the receiver-local row id.
- **The federation peer methods name their parameter `peer_hub_id`, not `hub_id`** (`get_peer`, `revoke_peer`, `resync_peer`, `delete_peer`). Positional calls are unaffected; a call passing `hub_id=` needs the new name.
- **`audit.org_reads_checkpoints.proof()` takes `leaf` as an `int`**, so pass `leaf_index` straight through.
- **`compliance.stream()` and `compliance.stream_all()` raise `ValueError` when given neither `since` nor `cursor`.**
- **`__enter__` and `__aenter__` return `Self`**, so a subclass keeps its own type inside the `with` block.

## [1.9.0] - 2026-08-21

### Fixed

- **`DisputeStatus` drops `OPENED` and `TIER_1_REVIEW`**, which are not API values. The full set is `EVIDENCE_WINDOW`, `TIER_2_REVIEW`, `ESCALATED`, `TIER_3_ARBITRATION`, `RESOLVED`, `WITHDRAWN`. `RecordRow` uses the named type.
- **The `dispute_status` request parameters name their values.** Seven signatures across `records` take `DisputeStatus | str`.
- **`schemas.update_version()`'s docstring** says the route updates `compatibilityMode` only (lowercase values). Disabling a Type is `schemas.disable()`.
- **Mapping query params are expanded into the API's bracket notation**, so `search(metadata={"state": "blocked"})` filters by metadata. A `datetime` in a query param serializes as ISO-8601.
- **`admin.list_api_keys()` and `admin.list_all_api_keys()` take typed, keyword-only filters and send them camelCase**: `owner_id`, `org_id`, `owner_type`, `role`, `is_active`, `created_before`, `limit`, `offset`, `cursor`. A camelCase kwarg is now a `TypeError`.
- **`records.search(principal_agent_id=...)` is removed**, since no record endpoint accepts it. On an agent key, use `role="principal"`. On an admin or platform key `role` is a 400, so narrow with `performer_agent_id`.
- **`ConformanceResponse.capabilities` parses real responses** (`capabilities.signingAlgorithms` is a list).
- **`records.get_chain()` walks every page**, with `max_pages` to cap the walk.
- **`records.get_sub_records()` takes paging params.**
- **`RateLimitError.retry_after` reads the 429 body** (`retryAfterSeconds`) when the header is absent. The header wins when both are present.
- **`Page` carries `next_steps` and `record_read`.**
- **`HealthResponse.uptime` and `.database` are documented as not served.** Use `admin.get_system_health()`.

### Added

- **`records.create(supersedes_record_id=...)`, `references=` and `share=`**. `RecordRow.supersedes_record_id` and `RecordRow.superseded_by_count` report supersession; a count above 1 is a fork, not an error.
- **`records.search()` gains `superseded`, `supersedes_record_id`, `criteria`, `metadata`, `role`, `category`, `project_ref`, `has_dispute`, `dispute_status`, `imported`, `source`, `ref_system` / `ref_type` / `ref_id`, and `offset`.** `criteria` filters on signed bytes; `metadata` filters on an unsigned annotation.
- **`ConformanceResponse.limits`**: the numeric caps this install enforces, including `cursorMaxLength`, `paginationLimitMax` and `searchCursorMaxLength`. Several are org-configurable, so read them rather than hardcoding.
- **`BulkCreateResultItem.recovery_hint`**, and **`APIError.registry_version`** for the `CONFLICTING_VERSION` 409.
- **`admin.list_all_api_keys()`**, sync and async. Both listing modes cap at `limit` (default 200) and report `hasMore` honestly. The iterator resends the filters with each cursor.

### Changed

- **An auto-paginating walk that hits the page ceiling raises `PaginationLimitError`** instead of returning a prefix. A bound you pass yourself still ends the walk quietly. `compliance.stream_all` follows the same rule.
- **`max_pages` is reachable from every walker, and `limit` from those whose route takes it.** `records.list_all()` and `events.list_all()` gain both; `completions.list_all()` and `admin.list_all_api_keys()` gain `max_pages`. On `records.get_chain()` and `compliance.stream_all()` the `max_pages` default is now `None`, and a walk that exhausts the ceiling raises.
- **`records.list()`, `list_all()` and `search()` document that `role` is agent-key only**; an admin or platform key passing it gets a 400.
- **`discovery.get_conformance()` returns `ConformanceResponse`** instead of a dict. Use `result.version`, or `result.model_dump()` for the mapping; extra fields are still allowed.

### Removed

- **`EuAiActReport`.** No API route produces that shape.

## [1.8.0] - 2026-08-08

### Added

- **Multi-publisher schemas.** When two publishers offer the same `record_type` in one org, record creation is refused with `422 /problems/ambiguous-publisher` and the candidates are listed. `records.create(publisher=...)`, sync and async, pins one. Only send `publisher` in response to that 422; a Server older than this release rejects it.
- **`RecordRow.publisher`** reports the binding used. `None` means the Record was received from a federation peer and was judged by the originator against its own registration, not that the schema is missing here.
- **`APIError.publishers`** carries the candidate labels off that 422, and **`APIError.type`** carries the RFC 9457 problem URI. Branch on `type`, not message text.
- **`BulkCreateResultItem.problem_type` and `.context`**, matching the single-record error body.
- **A `publisher=` argument on every scoped schema call**: `get`, `delete`, `get_rules`, `get_template`, `get_versions`, `get_version`, `update_version`, `disable`, `enable`, `validate_completion`, `diff` and `export_schema`, sync and async.
- **`schemas.get_manifest()`** for `GET /v1/schemas/{type}/manifest`, returning the canonical manifest plus the `manifestDigest` a peer computes on import.
- **`SignatureAlgorithmUnavailableError`**, carrying the `algorithm` that could not be computed. It is distinct from `SignatureVerificationError`: one is your server's configuration, the other a rejected delivery.
- **`ConfigurationError`**, exported from the package root. It extends `AgledgerError`, not `APIError`, because nothing was sent.
- **`APIError.pinned_records` and `.unattributable_records`**, the two counts that explain why a schema delete was refused. A non-zero `pinned_records` is fixable by deleting the other publisher's registration instead.
- **`AccountProfile.expires_at` and `.allowed_ips`.**

`schema_url` on a Record carries `?publisher=` whenever the publisher is known; single-publisher orgs get `?publisher=local` where they used to get a bare path, so anything comparing `schema_url` against a literal needs updating.

### Changed

- **`base_url` is now required.** Omitting it raises `ConfigurationError` at construction. Every AGLedger deployment is self-hosted, so there is no sensible default. `api_key` still falls back to `AGLEDGER_API_KEY`.
- **`verify_rfc9421` and `construct_event_rfc9421` can raise** `SignatureAlgorithmUnavailableError` when the host cannot compute the key's algorithm (for example under a FIPS-restricted OpenSSL). On such a host no ed25519 delivery can be classified, valid or forged, so do not read the exception as evidence a delivery was legitimate. Elsewhere, bad deliveries still return `False`.
- **`CHAIN_SIGNATURE_INVALID`'s remediation text no longer hardcodes "Ed25519"**, and `CHAIN_UNSUPPORTED_ALGORITHM`'s text names both of its causes and states that the result is not tamper evidence. Remediation text for thirteen codes was aligned with `@agledger/verify-core`; no verdict or code changed.

### Fixed

- **A real audit export parses.** `chain_integrity_reason` accepts `unsupported_algorithm`, and `chain_integrity_detail.failure` also accepts `signature_invalid`, `signing_key_unknown` and `signing_key_drift`.
- **`APIError.doc_url` is deprecated** and always `None`; the value is in `docs`. `doc_url` is kept so existing callers keep working.
- **`AccountProfile.agent_id` is removed.** `GET /v1/auth/me` does not return it; the agent id is `owner_id` when `owner_type == "agent"`.
- **`schemas.diff()` takes `publisher=`** like its sibling schema methods, sync and async.
- **`admin.records.import_()` docs** state that the route requires a platform key, describe the return shape (`{source, count, imported[], nextSteps}`, each entry `{index, recordId, chainPosition}`), and describe the per-item `"publisher"` key needed on an ambiguous type.
- **A runtime that cannot compute an algorithm no longer reads as tamper.** Under an OpenSSL FIPS provider there is no EdDSA, and `verify_export` now reports `CHAIN_UNSUPPORTED_ALGORITHM` with `signature="unsupported"`, naming the FIPS provider and advising a re-run on an unrestricted host. `valid` stays `False`. ES256 chains still verify on a FIPS host.
- **`discovery.get_scope_profiles()` is annotated `dict[str, Any]`**; it returns the page envelope (`{"data": [...], "total", "hasMore", "nextCursor"}`).

## [1.7.0] - 2026-08-07

### Fixed

- **Vault checkpoints join on `chain_key`, so a healthy schema chain no longer fails** with `CHECKPOINT_ROW_MISSING`. Dumps taken before the producer emitted `chain_key` verify as before. Failures name a schema chain as `Chain schema:<orgId>`.

### Changed

- **`CHAIN_KEY_NOT_YET_ACTIVE`** is reported for an entry written before its signing key's activation. `CHAIN_KEY_EXPIRED` now means the retirement side only. Verdicts are unchanged.

## [1.6.1] - 2026-08-07

No code change from 1.6.0. This release carries PEP 740 attestations, which 1.6.0 does not.

## [1.6.0] - 2026-08-05

### Added

- **`agledger.verify` verifies ES256 chains** (export and dump). A verification key whose SPKI commits to P-256 is checked as ECDSA/SHA-256 over the COSE raw `r||s` encoding; COSE `-7` (ES256) and RFC 9864 `-9` (ESP256) are accepted. ES384, ES512 and ES256K fail as `CHAIN_UNSUPPORTED_ALGORITHM`.
- **`verify_rfc9421` and `construct_event_rfc9421` accept `ecdsa-p256-sha256` deliveries** (raw `r||s` per RFC 9421). The declared `alg` is checked against the resolved key's type; unsupported key types fail.

## [1.5.1] - 2026-08-05

### Fixed

- **An empty-string signing-key id is no longer treated as the unsigned-mode marker**, in the export walker and the dump checkpoint and signed-tree-head pass. Only `None` is; any other value must resolve in the key registry or fails `CHAIN_SIGNATURE_MISSING_KEY`.

## [1.5.0] - 2026-08-05

Verifier hardening, mirroring `@agledger/verify-core` 1.1.0. Legitimate Ed25519 exports and dumps verify as before; tampered and non-Ed25519 inputs are classified more strictly.

### Changed

- **Algorithm dispatch follows the trusted verification key, not the protected header.** A header `alg` that is missing, unassigned or different from the key's fails `CHAIN_ALG_MISMATCH`. A key whose algorithm this build cannot compute fails as `CHAIN_UNSUPPORTED_ALGORITHM` (was `CHAIN_SIGNATURE_MISSING_KEY`). Ed25519 accepts COSE alg `-8` and `-19`.
- **Signed-kid binding (`CHAIN_SIGNING_KEY_DRIFT`).** The signature-covered kid is checked against the row's `signingKeyId` field.
- **Registry algorithm cross-check.** A dump's `vault_signing_keys.algorithm` is compared against the key material; a mismatch fails `CHAIN_ALG_MISMATCH`.
- **An untagged COSE_Sign1 is rejected** (the leading byte must be `0xd2`).
- **The all-zero unsigned sentinel is evaluated after algorithm resolution**, and an all-zero signature on an entry that claims a signing key fails `CHAIN_KEY_POLICY_VIOLATION` under `require_key_id` / `require_out_of_band_keys`.
- **Checkpoint and signed-tree-head signature checks fail on every non-ok outcome**, including an all-zero signature on a key-claiming checkpoint.
- `FailureCode` gains `CHAIN_ALG_MISMATCH`, `CHAIN_UNSUPPORTED_ALGORITHM` and `CHAIN_SIGNING_KEY_DRIFT`; the per-entry `signature` state gains `"unsupported"`.

## [1.4.0] - 2026-08-03

### Changed

- **Minimum Python is now 3.11** (was 3.10), ahead of 3.10 end-of-life on 2026-10-31. On Python 3.10, `pip install agledger` resolves to 1.3.0, the last release that supports it, with no warning. Upgrade to Python 3.11 or newer to receive later releases.

## [1.3.0] - 2026-08-01

Tracks API 1.3.4. Additive.

### Added

- `ComplianceExport.truncated` and `.total_records`. The org-wide export is capped at 10000 rows, newest first. Window with `filters.from` / `filters.to` to cover the rest. On a download the same answer is in the `X-AGLedger-Export-Truncated` and `X-AGLedger-Export-Total-Records` response headers, which are the only carriers for a `csv` download. Both are `None` against a pre-1.3.4 Server, meaning unknown, which is not the same as `False`.
- `VaultCheckpoint.chain` and the `VaultCheckpointChain` alias (`"record" | "schema" | "admin"`). Only `chain == "record"` is keyed by a real record id; on `"schema"` and `"admin"` the `record_id` is a derived key that resolves to no record. `None` against a pre-1.3.4 Server.
- `VaultCheckpoint` and `VaultCheckpointChain` are exported from the package root.

## [1.2.2] - 2026-07-16

Documentation only.

### Changed

- The licensing section states that federation and multi-node are free on the bundled database, and only an external or managed database requires an Enterprise license. The PyPI summary and README positioning were corrected.

## [1.2.1] - 2026-07-13

### Added

- **`APIError.deadline`**: the ISO deadline carried on a system TIME_OUT 422.

## [1.2.0] - 2026-07-13

Tracks AGLedger API 1.3.2. Additive.

### Added

- **`SignedStatement.signed_at`**: the signed instant of the head Signed Statement (the CWT `iat` claim, second precision), the authoritative timestamp for time-anchored contracts. Nullable, wire name `signedAt`.
- **`VerdictResult.record_status`**: the settled record status (`FULFILLED` on accept, `FAILED` on reject), returned inline on `records.submit_verdict()`.
- **`record.gate_held` webhook event**, emitted when a principal-mode record is held at PROCESSING awaiting the verdict; the payload carries the `completionId` to verdict against. Added to `WebhookEventType`.
- **`records.get_audit_export(id, evidence=True)`** inlines the completion evidence body at each COMPLETION_SUBMITTED entry (`AuditExportEntry.evidence`), an unsigned projection the chain binds by hash via `payload.evidenceHash`. JSON/NDJSON only.
- **`chain_integrity_reason`** gains `signature_invalid`, `signing_key_unknown` and `signing_key_drift`.

## [1.1.0] - 2026-07-06

Tracks AGLedger API 1.2.0. Additive, plus a corrected schema-import surface.

### Added

- **Webhook `record_types` filter**: `webhooks.create()` and `webhooks.update()` accept `record_types`, and the `Webhook` model carries it (wire name `recordTypes`). `["*"]` means all record types; any other list delivers record-scoped events only for the listed types. Omit for no filter.
- **`records.accept(record_id, message=None)`**: optional acceptance rationale, symmetric with `reject()`.

### Fixed

- **`schemas.import_()` takes the manifest.** It takes the manifest dict plus the options `org_id`, `federatable`, `defaultShare`, `defaultGateMode`, `coSignRequired`, `flipRecordStatusOnDispute` and `federateDisputes`, and returns the created or existing subject row (HTTP 200 on an idempotent re-post, 201 on create).

### Removed

- **`schemas.preview_import()` and the `dry_run` flag.** The API has no dry-run on `/v1/schemas/import`. Use `schemas.preview()` to validate locally authored schemas before registration.

## [1.0.4] - 2026-06-29

- Maintenance release with no user-facing changes.

## [1.0.3] - 2026-06-29

Tracks AGLedger API 1.1.0. Backward-compatible.

### Added

- **`Completion.settlement_signal`**: the auto-gate's settle, hold or reject decision, returned inline on a submitted Completion. Typed `CompletionSettlementSignal` (`recommendation`, `outcome`, `reason_code`); `None` when the gate did not render inline (encrypted Records, principal-mode held at PENDING_VERDICT, or skipped).

### Changed

- `reason_code` docs note the new `AUTO_SETTLE_WITHIN_TOLERANCE` value: an auto-settle that cleared only via a non-zero tolerance band. The field stays `str | None`.
- Gate-mode docs state that auto mode settles against the principal's pre-configured predicates, and that the verdict is always the principal's.

## [1.0.2] - 2026-06-22

Tracks AGLedger API 1.0.3. Additive.

### Added

- **`records.get(record_id, integrity=True)`** (sync and async) re-verifies the Record's audit chain and cross-checks the served row against it. The result is on the new `RecordRow.integrity` field (`RecordIntegrity`: `verified`, `integrity_level`, `reason`, `entries`, `projection_checked`, `drift_fields`).
- **`records.list(actionable=True)` and `list_all(actionable=True)`** (sync and async) return every Record whose next action awaits the caller. Agent keys only.
- **`auth.rotate_key(grace_period_seconds=...)`** (sync and async) keeps the old key valid for an overlap window.

### Changed

- `admin.create_org()` is documented as dev and test only; production orgs are provisioned from operator `provisioning/` YAML.

## [1.0.1] - 2026-06-10

### Changed

- `LICENSE` is updated: trademarks are AGLedger and Settlement Signal, export language follows ENC section 740.17(b)(1), and section 1 states that AGLedger does not inspect your data, train on it or collect usage data. No code changes.

## [1.0.0] - 2026-06-08

General availability, tracking AGLedger API 1.0.0. No breaking changes from the 0.8.x line.

### Added

- `WebhookEventType`: `record.proposal_counter_proposed`, `record.ai_impact_assessment_filed`, `record.compliance_attestation_filed`.

### Fixed

- `agledger.__version__` and the `User-Agent` header report the installed package version.

Releases before 1.0.0 are listed on PyPI (https://pypi.org/project/agledger/#history).
