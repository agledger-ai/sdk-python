# AGLedger Python SDK

The official Python SDK for [AGLedger](https://agledger.ai): change control for AI agents. Agent memory, approvals, notifications, and audit trail: one API, one signed ledger, self-hosted.

API-key use works against an AGLedger Server 2.0 or later; the fields and methods that need 3.0.0 or 4.0.0 say so below. OIDC cert exchange (`oidc_cert_credential`) needs a Server 4.0.0 or later: against an older Server, keep `agledger` 3.2.0 for cert exchange. For a 1.x Server, use `pip install "agledger==1.12.0"`, the last release that supports it.

**Learn more**

- [agledger.ai](https://agledger.ai): what AGLedger is and who needs it
- [How it works](https://agledger.ai/how-it-works) walks the lifecycle: Record, Completion, Verdict
- [Glossary](https://agledger.ai/glossary): canonical definitions of Record, Completion, SCITT Receipt, Verdict, Settlement Signal
- [Documentation](https://agledger.ai/docs): installation, integration guides, API reference

## Install

```bash
pip install agledger              # the API client
pip install 'agledger[verify]'    # with the offline verifier: agledger.verify and agledger-verify
```

The client runs on Python 3.11 or later wherever `httpx` imports, which
includes a host whose OpenSSL is in FIPS mode with its default provider
available for non-security digests (the RHEL and UBI FIPS configuration). A
Python whose OpenSSL loads the FIPS provider alone has no `hashlib.md5`, which
`httpx` reads at import; there `from agledger import AgledgerClient` raises an
`ImportError` saying so. The offline verifier (`agledger.verify`,
`agledger-verify`) runs there with a `cryptography` that uses the host's own
OpenSSL (see "On a FIPS host" under Offline Audit Export Verification).

## Quick Start

A Record has two sides: the principal that asks for the work and renders the
verdict, and the performer that does it and submits the completion. Each is an
agent with its own key, so the walk-through below runs two clients.

```python
import os
import time

from agledger import AgledgerClient

base_url = os.environ["AGLEDGER_API_URL"]  # your AGLedger instance URL
principal = AgledgerClient(api_key=os.environ["AGLEDGER_API_KEY"], base_url=base_url)
performer = AgledgerClient(api_key=os.environ["AGLEDGER_PERFORMER_API_KEY"], base_url=base_url)

# Create a Record. An agent key defaults the principal to itself; an admin
# key names the principal explicitly via principal_agent_id.
record = principal.records.create(
    type="principal-gate-generic-v1",
    contract_version="1",
    platform="internal-etl",
    # Agent ids are uuids of agents you provisioned, so there is no id you can
    # invent here: read one from your config.
    performer_agent_id=os.environ["AGLEDGER_PERFORMER_AGENT_ID"],
    auto_activate=True,
    criteria={
        # `summary` is the one field the seeded contract requires. The schema is
        # permissive, so your own domain fields ride alongside it.
        "summary": "Nightly warehouse export",
        "output_format": "parquet",
        "row_count_min": 500_000,
    },
)

# The performer submits the completion (what it reports back).
completion = performer.completions.submit(
    record.id,
    evidence={
        # `summary` is required by the seeded completion schema; the rest is yours.
        "summary": "Exported 512,408 rows to the nightly parquet target",
        "deliverable": "/data/exports/2026-03-10.parquet",
        "deliverable_type": "file_ref",
        "row_count": 512_408,
    },
)

# The Server validates the completion, then holds the Record at PROCESSING
# until the principal renders its verdict.
for _ in range(30):
    if principal.records.get(record.id).status == "PROCESSING":
        break
    time.sleep(1)

# The principal renders the verdict (in "auto" gate mode, the Gate applies the
# rules registered on the type instead). AGLedger signs it into the record.
verdict = principal.records.submit_verdict(record.id, completion_id=completion.id, verdict="accept")
print(verdict.record_status)  # FULFILLED
```

## Configuration

```python
client = AgledgerClient(
    api_key="agl_agt_...",                              # omit to read the AGLEDGER_API_KEY env var
    base_url="https://agledger.internal.example.com",   # your instance URL. Required.
    max_retries=3,                                      # default: 3
    timeout=30.0,                                       # default: 30s
    idempotency_key_prefix="my-app-",                   # default: ""
)
```

The client retries 429 and 5xx responses, transport errors and timeouts, with exponential backoff and jitter. It retries a 408 or 409 only when the Server marks it `retryable: true` (`REQUEST_BODY_TIMEOUT`, `IDEMPOTENCY_KEY_IN_FLIGHT`, `GATE_PASS_IN_FLIGHT`). It honors `Retry-After` up to 30 seconds; a longer one raises the error instead of sleeping.

`base_url` is required: every AGLedger deployment is self-hosted, so there is no
default server to call. Omitting it raises `ConfigurationError` at construction,
where the mistake is, rather than failing every subsequent call against a host
you never named. The client falls back to the `AGLEDGER_API_KEY` environment variable
when neither `api_key` nor `bearer_token` is passed. Pass `base_url` yourself,
for example `base_url=os.environ["AGLEDGER_API_URL"]`. The examples below use `client` for a
client built this way.

Pass `bearer_token=` instead of `api_key=` to authenticate with a token your
identity provider issued. It takes a string, a function the client calls before
every request, or a credential object such as the OIDC cert credential below.
Pass one or the other: both at once raises `ConfigurationError`. The function
form caches nothing, so when the operator registers your issuer with
`jti_single_use=True` (each token accepted once), have the function mint a
fresh token on every call.

## OIDC workload identity

Needs AGLedger Server 4.0.0 or later; against an older Server, keep `agledger`
3.2.0 for cert exchange. An agent can run with no AGLedger secret at rest. The operator registers your
identity provider as a trusted issuer; the agent then trades a short-lived token
from that provider for a certificate the Server signs, bound to a key pair the
SDK generates in memory. `oidc_cert_credential` does the exchange, renews the
certificate at half its lifetime (and once more if the Server refuses it), and
signs every request body with the bound key, so each chain entry the agent
writes carries the agent's signature as well as the Server's.

```bash
pip install 'agledger[oidc]'
```

```python
import os
from pathlib import Path

from agledger import AgledgerClient, oidc_cert_credential

def read_token() -> str:
    # Kubernetes rotates a projected service-account token on disk; read it on
    # every call rather than caching it.
    return Path(os.environ["AGLEDGER_OIDC_TOKEN_FILE"]).read_text().strip()

credential = oidc_cert_credential(get_oidc_token=read_token)
client = AgledgerClient(bearer_token=credential, base_url=os.environ["AGLEDGER_API_URL"])

me = client.auth.get_me()
print(me.auth_type, me.owner_id)  # ephemeral_cert <agent id>
```

The function is called once per exchange and must return a new token, with a
new `jti`, each time: the Server accepts a token id once and refuses it again
with 409. A projected token file changes only when the platform rotates it, so
if a scheduled renewal gets back the token already used, the credential keeps
its current certificate while it is still valid and tries again on a later
request. The same holds for any failed renewal (the provider down, a 5xx or
429 from the Server): the request goes out on the certificate still in hand.
Once the certificate has expired, an unchanged token raises
`OidcCertExchangeError` saying the token source must mint a new token. If your
platform rotates the file less often than the certificate lifetime, have the
function request a fresh token from your provider instead.
The token decides which agent the certificate binds to: the trusted issuer's
`claimMapping.agent_id`, or the agent carrying the token's `oidcIss`/`oidcSub`
(set with `client.agents.update(agent_id, oidc_iss=..., oidc_sub=...)` or in
provisioning), or, if the issuer allows it, a newly created agent. `agent_id=`
is only an assertion: when it names a different agent, or the token binds to
none, the exchange raises `OidcCertExchangeError` (403
`CERT_AGENT_BINDING_MISMATCH`). A refused exchange carries the Server's
`recovery_hint`, with the token scrubbed out. `AsyncAgledgerClient` takes
`async_oidc_cert_credential`, whose token function may be a coroutine.

The credential generates one key pair in memory and never writes it anywhere.
The key is ECDSA P-384 unless you pass `key_algorithm="ML-DSA-87"` or
`"ML-DSA-65"`; `capabilities["agentKeyAlgorithms"]` on `GET /v1/conformance`
lists what the Server binds, and a FIPS-mode Server binds P-384 only. An
ML-DSA-87 key puts a 6172-character signature header and a cert of about 12 KB
on every request, so check the header limits of any proxy in between. A
`cryptography` build that cannot generate an ML-DSA key raises
`ConfigurationError`; ES384 works on every runtime and every Server from 4.0.0.

Build one credential per process for each Server and pass it to every client
for that Server: each credential makes its own exchanges, and the Server
budgets exchanges per source address (30 a minute by default), shared by every
OIDC caller behind that address. A credential used with a second Server raises
`ConfigurationError`, since a certificate is good only where it was issued.

To verify an agent's own signatures offline later, keep `credential.public_key_jwk`
and pass it to `verify_export(..., agent_keys=[jwk])` (see below).

Work done for a person or another party rather than for the agent itself takes
`on_behalf_of=`: an RFC 8693 delegation token your provider issued, sent as the
`AGLedger-On-Behalf-Of` header on the methods for the routes the Server takes
it on, and only those: `records.create`, `bulk_create`, `update`, `transition`,
`cancel`, `request_revision`, `accept`, `reject`, `decline`,
`performer_response` and `submit_verdict`; `references.add_record_references`;
`completions.submit`; `disputes.create`, `submit_evidence`, `withdraw` and
`resolve`; `compliance.create_record` and `create_assessment`; and the `a2a`
calls. The Server refuses it with a 400 anywhere else.

## Async Support

```python
import asyncio
import os

from agledger import AsyncAgledgerClient


async def main() -> None:
    async with AsyncAgledgerClient(
        api_key=os.environ["AGLEDGER_API_KEY"],
        base_url=os.environ["AGLEDGER_API_URL"],
    ) as client:
        record = await client.records.create(
            type="notarize-generic-v1",
            criteria={"summary": "Async hello"},
        )
        fetched = await client.records.get(record.id)
        print(fetched.id, fetched.status)


asyncio.run(main())
```

## Resources

`records`, `completions`, `gate`, `disputes`,
`webhooks`, `drift`, `events`, `schemas`, `compliance`, `health`, `admin`
(with `admin.records` + `admin.vault` sub-resources), `a2a`, `agents`, `audit`
(with `audit.org_reads_checkpoints` and `audit.vault_checkpoints`), `auth`,
`capabilities`, `discovery`, `references`, `federation`, `federation_admin`,
`verification_keys`, `scitt` (SCITT/SCRAPI entries + Transparency Service keys),
`predicates` (predicate schema discovery).

`records` also works a permit (`approve`, `deny`, `revoke`, `redeem`,
`get_permit_evidence`; see [Permits](#permits)), and `admin` holds the gate
policy (`get_gate_policy`, `set_gate_policy`).

Needs AGLedger Server 4.0.0. A performer hands a Record back with `records.decline(id, reason)` or answers a
notarized one with `records.performer_response(id, "ACKNOWLEDGED" | "CONTESTED")`;
`record.performer_decline` and `record.performer_response` read the result.
Federation operators have `federation_admin.get_dlq_entry`, `discard_dlq`,
`list_legs`, `list_peer_records`, `pause_peer`, `resume_peer` and
`resend_to_peer`. `schemas.disable_version` and `enable_version` retire one
version of a type, `scitt.list_checkpoints` and `get_consistency_proof` serve a
monitor, and `compliance.export_schema_chain` reads an org's schema-registry
chain.

`compliance.export_audit_vault_all()` walks the bulk audit export. A page a
Server 4.0.0 holds back (`heldBack`, `retryAfterSeconds`, possibly empty) is waited
out and its cursor resent. When the Server asks for more than 300 seconds, or
holds the stream back for 20 pages in a row, the walk raises
`StreamHeldBackError`, whose `cursor` is where to resume. Every `list_all`
walk behaves the same way. `agents.list_all()` walks the org agent directory and
`records.list_all_sub_records(record_id)` walks the direct sub-Records of a Record.

### Provenance, search bounds and counts

Needs AGLedger Server 3.0.0. `records.create()` and `completions.submit()` take `produced_by`, a dict of what produced the work, keyed as on the wire (`modelProvider`, `modelId`, `modelVersion`, `agentSoftware`, `agentSoftwareVersion`, `promptDigest`, `configDigest`; a digest is `sha256:`, `sha384:` or `sha512:` plus hex). It is signed into the entry, and read back as `record.produced_by`.

```python
record = principal.records.create(
    type="notarize-generic-v1",
    criteria={"summary": "Quarterly close", "amount": 1250},
    produced_by={"modelProvider": "example", "modelId": "model-1", "agentSoftware": "close-bot"},
)

# Search by trace id, producer, or a numeric window on a criteria key.
page = principal.records.search(
    type="notarize-generic-v1",
    produced_by={"modelId": "model-1"},
    criteria_gte={"amount": 500},
    criteria_lt={"amount": 5000},
)

# Count instead of paging: how many Records of each type ended in each status.
counts = principal.records.counts(group_by=["type", "status"], from_date="2026-10-01T00:00:00Z")
for group in counts.data:
    print(group.type, group.status, group.count)
if counts.truncated:
    print(f"{counts.group_count} groups, showing {len(counts.data)}")
```

A verdict sent on an ephemeral cert from the OIDC exchange can carry an electronic signature: `records.submit_verdict(..., signature_meaning="approval")` returns it as `result.signature` (`meaning`, `signer_name`, `signer_iss`, `signer_sub`, `signed_at`). `records.get_audit_export_html(record.id)` returns the readable HTML copy of the audit export as a `str`; it embeds the full JSON export.

### When two publishers offer the same Type

Importing a peer's manifest (`schemas.import_()`) can leave your org with two registrations of one `type`: theirs and your local one. That is supported, and it means a bare `type` no longer names a schema. The API refuses to guess, because the guess would change the moment the other publisher shipped a higher version:

```python
from agledger import AgledgerClient, UnprocessableError

client = AgledgerClient(api_key="agl_agt_...", base_url="https://agledger.internal.example.com")

try:
    client.records.create(type="acme-po-v1", criteria={"poNumber": "PO-1"})
except UnprocessableError as err:
    if err.type == "/problems/ambiguous-publisher":
        # err.publishers is the candidate list, e.g. ["acme-corp", "local"].
        client.records.create(
            type="acme-po-v1",
            criteria={"poNumber": "PO-1"},
            publisher="acme-corp",
        )
```

`import_()` also takes the peer's `manifest_digest`, and the Server refuses a manifest that does not hash to it (Server 2.2 or later).

Branch on `err.type`, not on `str(err)`, which is the body's human-readable `detail`. Schema reads take the same pin (`client.schemas.get("acme-po-v1", publisher="acme-corp")`), and `client.schemas.list()` returns one row per (publisher, type) so you can choose before reading.

Every Record reports the binding the Server used, whether or not you pinned it:

```python
record = client.records.get(record_id)
record.publisher   # "acme-corp", or None (see below)
record.schema_url  # "/v1/schemas/acme-po-v1?publisher=acme-corp". Follow it verbatim.
```

`publisher` is `None` on Records the Server never validated against a local registration: federation-received ones (the originator ran the gate against its own registration) and ones backfilled through admin import. Read that as "ask the originator", not as "the schema is missing here".

Single-publisher orgs, which is nearly every install, never pass `publisher` and read their one label (usually `local`) back.

### Disputes

`client.disputes` lists, files, resolves and withdraws disputes. Filing, withdrawing, reading and submitting evidence all take the **record** id. Resolving takes the **dispute** id, because the outcome is rendered on the dispute itself. Each call is made by the party the Server expects: here the principal has rejected the completion (the Quick Start with `verdict="reject"`), the performer disputes that verdict, the principal renders the outcome, and the org-wide listing takes an org admin key:

```python
import os
import sys

from agledger import AgledgerClient

base_url = os.environ["AGLEDGER_API_URL"]
principal = AgledgerClient(api_key=os.environ["AGLEDGER_API_KEY"], base_url=base_url)
performer = AgledgerClient(api_key=os.environ["AGLEDGER_PERFORMER_API_KEY"], base_url=base_url)
admin = AgledgerClient(api_key=os.environ["AGLEDGER_ADMIN_API_KEY"], base_url=base_url)

record = principal.records.get(sys.argv[1])  # the id of a Record the principal rejected

filed = performer.disputes.create(record.id, grounds="quality_issue")

# The dispute id, not the record id. `filed.id` is the one to pass.
resolved = principal.disputes.resolve(
    filed.id,
    outcome="OVERTURNED",
    rationale="The completion met the tolerance band on re-read.",
)

page = admin.disputes.list(status="RESOLVED")
```

`UPHELD` leaves the disputed verdict standing and returns the Record to the status it held before the dispute. `OVERTURNED` says the verdict does not stand: a Record that had failed settles at FULFILLED with the verdict re-rendered as `accept`, and a RELEASE Settlement Signal follows. The rendering is the caller's; AGLedger holds and serves the signed decision and never makes it.

## Webhook Verification

Webhooks ship in two signing schemes, selected per subscription via `signing_alg`.

**HMAC** (`signing_alg="hmac"`, the default) is shared-secret HMAC-SHA256:

```python
from agledger.webhooks import verify_signature

is_valid = verify_signature(raw_body, request.headers["x-agledger-signature"], webhook_secret)
```

**Asymmetric** is RFC 9421 HTTP Message Signatures signed with the Server's
active vault key, named for that key's algorithm. From Server 4.0.0 the key is
ML-DSA-87 (`signing_alg="ml-dsa-87"`, the default), ES384
(`"ecdsa-p384-sha384"`, what a FIPS-mode Server generates) or ML-DSA-65
(`"ml-dsa-65"`). The Server accepts only its active key's name, listed in
`capabilities.signingAlgorithms` on `GET /v1/conformance`. The receiver holds no
secret and verifies against the Server's published public key. Settlement-event
subscriptions default to this when the Server has a vault signing key. The wire
`alg` reflects the Server's active key; `verify_rfc9421` handles those three and
the `ed25519` and `ecdsa-p256-sha256` deliveries a Server before 4.0.0 signed.

```python
from collections.abc import Mapping

from agledger.webhooks import verify_rfc9421, SignatureAlgorithmUnavailableError

# Resolve the Server's published keys once (cache them); the delivery's
# keyid is matched against them automatically.
keys = client.verification_keys.list().data


def webhook_status(headers: Mapping[str, str], raw_body: bytes) -> int:
    """The HTTP status to answer a delivery with."""
    try:
        is_valid = verify_rfc9421(
            headers,   # must include content-digest, signature-input, signature, x-agledger-idempotency-key
            raw_body,  # the bytes as received, before any JSON parsing
            keys,      # or a single base64 public key string
        )
    except SignatureAlgorithmUnavailableError:
        # This host cannot compute the algorithm, so nothing was checked. Your
        # configuration, not the sender's: 401 would blame the wrong party.
        return 500
    return 200 if is_valid else 401
```

`verify_rfc9421` recomputes the RFC 9530 Content-Digest, reconstructs the RFC 9421
signature base, verifies the signature under the algorithm the resolved key
commits to (Ed25519, ES256, ES384, ML-DSA-65 or ML-DSA-87; ECDSA as raw `r||s`,
ML-DSA pure with an empty context), and enforces the `created` replay
window (default/max 300s). Given the key list, it also holds `created` to the
signing key's `[activatedAt, retiredAt]` window, with 300s allowed at each
edge, so a key retired between signing and your fetch still verifies what it
signed while active and nothing it signs afterwards. `construct_event_rfc9421`
verifies and parses in one step. This path needs the `cryptography` extra (`pip install 'agledger[verify]'`).

If the host runtime cannot compute the key's algorithm, both functions raise
`SignatureAlgorithmUnavailableError` instead of returning `False`. The usual
causes are an active OpenSSL FIPS provider, which carries no EdDSA, and a
`cryptography` build or OpenSSL without ML-DSA. A `cryptography` build that
computes nothing on the host (the PyPI wheel under the FIPS-only configuration
described under Offline Audit Export Verification) raises it for every
algorithm, with a message that names that build. This is
deliberately not a verification failure: returning `False` would make the
standard `if not ok: return 401` reject every legitimate delivery as forged,
when the fault is in the receiver's configuration rather than the sender's
signature. Terminate the signature on a host that computes the algorithm, or
have the sender sign under an ES384 vault key (`ecdsa-p384-sha384`), which a
FIPS provider computes.

Note that on such a host **no** delivery can be classified, valid or forged. The
check has to run before signature verification, so a genuine forgery raises too.
Treat the exception as "nothing is known about this delivery", never as evidence
it was legitimate.

## Offline Audit Export Verification

Verify a Record's hash-chained, signed audit export without calling the API. The
examples here use `client` from Configuration and `record` from the Quick Start.
The verifier needs the `[verify]` extra:

```bash
pip install 'agledger[verify]'
```

```python
from agledger.verify import verify_export

export_data = client.records.get_audit_export(record.id)
result = verify_export(export_data)

if result.verdict == "failed" and result.broken_at:
    print(f"Broken at position {result.broken_at.position}: {result.broken_at.code}")
print(result.verdict)  # "unanchored" here: pass trust_anchors for a trusted verdict
```

Read `result.verdict` rather than `result.valid` alone: a valid result with no
`trust_anchors` is `"unanchored"`, which is not a trusted verdict. The four
verdicts:

- `"trusted"`: every check passed, and the walk from your `trust_anchors`
  anchored the keys the signatures verified under.
- `"unanchored"`: every check passed, but nothing you pinned backs it. Also a
  pinned result that fails only because the pin was not met, or only because
  the pin predates the move to ML-DSA.
- `"unverifiable"`: `valid` is false, this host refused to compute signatures
  under an algorithm this verifier supports, and the result would be valid if
  the checks this host refused had verified. Under a pin this host can
  compute, a key is trusted only through signatures this host computed.
  The signatures this host refused were not verified, so this is not a
  verified result (see "FIPS-locked host" below).
- `"failed"`: anything else that failed. A real failure anywhere (a hash
  mismatch, a signature that was checked and did not verify, a key-statement
  finding, a count that does not hold) is `"failed"`, whatever else is
  uncomputed beside it, and so is a key of a type this verifier cannot
  compute.

The chain's length is held to the two counts the export states: fewer entries
than `exportMetadata.expectedEntries` (the position of the record's latest
checkpoint) fails `CHECKPOINT_ROW_MISSING`, and fewer than
`exportMetadata.totalEntries` (what the Server wrote) fails
`CHAIN_POSITION_GAP`. `result.entry_count` reports both, each `None` when the
export does not state it. Both counts are unsigned, so an export cut from the
end with them deleted passes on its own: pass `expected_entry_count=` with a
count taken out of band, and a different number of entries fails
`CHAIN_POSITION_GAP`.

Records written with the OIDC cert credential also carry the agent's own
signature over each request body. Pass the certificate's public key to check
those too; without it they are counted in `result.agent_signatures.present` and
left unchecked. The key is the JWK the agent sent to `POST /v1/auth/oidc/cert`
(the same key is the `cnf.jwk` claim inside the `certJws` it got back). A cert
key is ML-DSA-87 or ML-DSA-65 (`{"kty": "AKP", "alg": ..., "pub": ...}`, RFC
9964) or P-384 (`{"kty": "EC", "crv": "P-384", "x": ..., "y": ...}`). A cert a
Server before 4.0.0 issued holds an Ed25519 key
(`{"kty": "OKP", "crv": "Ed25519", "x": ...}`), which still verifies:

```python
import os
from pathlib import Path

from agledger import AgledgerClient, oidc_cert_credential
from agledger.verify import verify_export


def read_token() -> str:
    return Path(os.environ["AGLEDGER_OIDC_TOKEN_FILE"]).read_text().strip()


credential = oidc_cert_credential(get_oidc_token=read_token)
agent = AgledgerClient(bearer_token=credential, base_url=os.environ["AGLEDGER_API_URL"])
written = agent.records.create(
    type="notarize-generic-v1",
    criteria={"summary": "Rotated the staging database credentials"},
)

export_data = agent.records.get_audit_export(written.id)
result = verify_export(
    export_data,
    agent_keys=[credential.public_key_jwk],  # the JWK sent at cert exchange
)
print(result.agent_signature_check, result.agent_signatures)
# applied AgentSignatureCounts(present=1, verified=1)
```

`agent_keys` takes each key bare, as above, or as an agent records it,
`{"certId": ..., "publicKeyJwk": {...}}`: only `publicKeyJwk` is read. The file
`agledger-verify --agent-keys` reads holds the same entries, and `verify_dump`
takes them too.

A signature that does not verify fails as `CHAIN_AGENT_SIGNATURE_INVALID`. The
algorithm is the cert key's own: a sealed `alg` that names another one fails the
same way, and never chooses how the signature is checked. A key is matched to an
entry only through the certificate thumbprint the entry signed, so a key for
another certificate is simply never used.

### History seal

A Server that moves to ML-DSA keeps the records its Ed25519, ES256 or ES384
keys signed. When it retires such a key from a process that signs with ML-DSA,
it writes one history seal: an ML-DSA signature over an RFC 9162 Merkle root
with one leaf per chain, each leaf that chain's tip at the retirement. The
retirement waits out every write under the retired key first. The closure that
retires the key names the seal (`history: {seal, root, treeSize}`), and the
seal names the closure, both signed by one key.

An export carries every seal in `exportMetadata.historySeals`, each with the
record chain's inclusion proof. On a verification whose `trust_anchors` reach
an ML-DSA key, `verify_export` holds every entry a classical key signed to the
seal that covers that key:

- the seal verifies under an anchored ML-DSA key inside its window, and it and
  the closure name each other (`HISTORY_SEAL_INVALID` otherwise);
- the chain's proof reaches the signed root, and the entry at the sealed
  position is the one the leaf names (`HISTORY_SEAL_INVALID`);
- the entry sits at or below the sealed position (`HISTORY_SEAL_EXCEEDED`);
- the seal has a leaf for the chain (`HISTORY_SEAL_MISSING_CHAIN`).

So the ML-DSA-signed root, through the hash chain below the sealed tip, is what
vouches for those entries. A chain rewritten and re-signed under the classical
key no longer matches the leaf.

The seal that covers a key is its own. A key retired before any seal was
written is held to the first seal written after its retirement, since every
seal covers every chain's tip.

```python
result = verify_export(export_data, trust_anchors=["sha256:<the ML-DSA key>"])
result.history_seal.to_json()  # {"sealed": 12, "unsealed": 0, "unsealedKeys": []}
result.optional_checks["history_seal"]  # "applied"
```

`compliance.list_history_seals()` lists every seal the Server holds, and
`compliance.get_history_seal_proof(seal_id, chain_key=...)` returns one chain's
leaf and inclusion proof, for a chain whose export you do not have. A
retirement that wrote a seal returns it as `historySeal`.

A dump carries the seals in `vault_history_seals.ndjson` and their leaves in
`vault_history_seal_leaves.ndjson`; `verify_dump` holds entries and vault
checkpoints to them the same way, and reports `sealed_entries`,
`unsealed_entries`, `unsealed_keys` and `history_seal_count` on `vault`.

**Unsealed keys.** A classical key that no seal covers (it is still signing
between the succession and its retirement, or the artifact carries no seal for
it) leaves its entries valid and resting on their classical signatures alone.
Such a result reads `unanchored`, never `trusted`, and
`history_seal.unsealed_keys` names each key and what seals it: retire the key on
the Server and take the export again.

**Which pin.** An ML-DSA key is reached only through an ML-DSA signature. A
succession from a classical key to an ML-DSA key is signed by both; the walk
takes the ML-DSA key's half, which leads back to the classical key, and gives
the classical key's half no power to admit the ML-DSA key. Pin the ML-DSA key:
from it the walk reaches every key before it, except past a key retired with
`force`, which voids every edge out of that key. Where the history holds a
forced retirement, pin the key it retired as well, once you have confirmed
it with the Server's operator.

**A pin held since before the upgrade.** A walk pinned to a classical key
stops at the handover: the ML-DSA key, what it signed and the retirement it
signed for the old key are not anchored, and those read as failures
(`CHAIN_SIGNING_KEY_UNANCHORED`, `KEY_CLOSURE_INVALID`). When the same input
verifies with the handed-over key pinned as well, nothing else is wrong, and
the result says so: `verdict` is `unanchored`, `valid` stays false,
`pin_predates_successors` is true, `key_trust.successor_pins` lists the keys to
pin, and `pin_predates_detail(result.key_trust.successor_pins)` is the sentence
to show. Confirm the current pin with the Server's operator before using it;
the keys named come from the artifact. Anything else wrong beside the stale pin
still reads `failed`. `verify_dump` reads a dump the same way.

A Server that signs with ES384 throughout (a FIPS host) writes no seal, and a
verification that reaches no ML-DSA key is held to none.

`plan_history_seals`, `judge_history_seal`, `resolve_history_seal_leaf` and
`HistorySealCheck` are exported for a verifier that reads seals from another
artifact.

### Anchoring keys

A vault key the Server publishes comes from its database, and anything with
write access to that database can add a key row and entries signed with it.
What it cannot add is a key statement: a COSE_Sign1 signed by a key the Server
already trusted (and, for a new key, by the new key too), unless it also holds
the private half of a key you trust. Pass the SPKI digest
of a vault key you hold or took out of band as `trust_anchors`, and the
verifier walks the statements from it. The installer prints the digest of the
first vault key, and the Server's `signing-key-digest.js` derives one from any
key you hold. The export's own `exportMetadata.anchoredFrom` names the Server's
key and is reported against your anchors (`key_trust.anchored_from_pinned`),
but it is the export's word and never counts as an anchor.

```python
import json

from agledger.verify import verify_export

with open("audit-export.json") as fh:
    export_data = json.load(fh)

result = verify_export(
    export_data,
    trust_anchors=["sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"],
    # The same entries the operator sets in the Server's VAULT_DISTRUSTED_KEYS,
    # when a key leaked: what it signed
    # from the instant on (or, with none, from its retirement) counts for nothing.
    distrusted_keys=[],
)
trust = result.key_trust
print(result.verdict, trust.status, trust.anchored_key_ids, trust.unanchored_key_ids)
for finding in trust.findings:
    print(finding.code, finding.key_id, finding.detail)
```

An entry signed by a key the walk does not anchor fails
`CHAIN_SIGNING_KEY_UNANCHORED`, and each anchored key is held to the window its
statements sign. The statements walked are the export's own
(`exportMetadata.signingKeyStatements`) plus any `statements` on keys you pass
as `public_keys` (`client.verification_keys.list()` carries them; pass its
result, its `.data` list, or the `GET /v1/verification-keys` body as served). Findings about the statements themselves make the result invalid, at
position 0: `KEY_STATEMENT_INVALID` (a statement that does not verify, disagrees
with what it is filed under, touches no anchored key, was signed after a
closure or a second admission, or admits a trusted key under an endorser the
walk does not trust), `KEY_CLOSURE_INVALID` (a retired key with no closure that
counts for it, a closure that should not count, any counting closure of a
published key by a key the walk reaches but does not anchor, or a closure dated
after the time it was stored, as the Server's scan grades them), and
`CHAIN_KEY_WINDOW_DRIFT` (a listed window or status that differs from the
signed value).

A key the Server's `VAULT_DISTRUSTED_KEYS` names is listed with
`distrustedFrom`, the instant its entry gives (in an export's
`signingKeyWindows` and on `/v1/verification-keys`), and where that instant is
earlier than the retirement the key's closures sign, the listed `retiredAt` is
that instant. A walk not given the same entry still fails on that window, but
the finding names the entry the listing says the Server applied
(`distrustedKeys sha256:<hex>@<distrustedFrom>`, `--distrusted-key` in
`agledger-verify`) rather than reading as a rewritten column, and says so when
the entry it was given carries another instant; an entry at an earlier
instant, which fails nothing on the window, is said in `key_trust.notes`.
`distrustedFrom` is the source's unsigned word and only changes that wording:
it never ends, opens or widens a window and never clears a finding. Confirm
the instant with the Server's operator before giving that entry: off a dump an
entry also voids every admission the key signed, so a key it admitted that
nothing else reaches is no longer trusted and its window no longer graded.

A pinned key distrusted with no instant raises `TypeError`, as the Server
refuses to start with that pair. A pin beside a dated entry
(`sha256:<hex>@<instant>`) is taken: the pin vouches for what the key stored
before the instant, and the entry withdraws what it stored from then on. A
dump row repeating an earlier row's signed payload counts once, so a row
copied in the database under a new id and time says nothing new.

On a dump, a distrusted key that a key the walk trusts has retired (with force,
as in a key-compromise response) is bounded by that retirement, and what it
signed before then is accounted for rather than failed, as the Server's scan
lists it: a statement it signed is listed in `key_trust.accounted`, and a chain
entry whose signature verifies under it, outside what the key is trusted for,
is listed in `vault.accounted` as `CHAIN_SIGNED_BY_DISTRUSTED_KEY` (each an
`AccountedEntry` naming its chain, record or org, position and key). Neither
fails the dump, and `agledger-verify` prints both. What the key signed after
that retirement fails as before, and a distrusted key the dump's registry lists
that no trusted key has retired is `KEY_CLOSURE_INVALID`, naming the forced
retire call that bounds it. `verify_dump_dir(path, ...)` loads and verifies a
dump directory, refusing its key options before it reads anything.

Vault checkpoints, read-log leaves and read-log tree heads are set aside by the
same rule, as the Server's scan lists them in `distrustedCheckpoints` and
`orgAdminReads.distrustedEntries`. A row set aside is never evidence: no chain
is compared with a checkpoint set aside, no root is compared and no fork is
read from a tree head set aside, so whoever holds the leaked key cannot use one
to raise a finding on an intact chain or log. A leaf set aside keeps its index,
hash and claim checks. They are listed in `vault.accounted_checkpoints` (each
an `AccountedEntry`, `position` being the checkpoint's) and
`org_admin_reads.accounted` (each an `AccountedReadLogEntry`: `org_id`, `kind`
`"leaf"` or `"checkpoint"`, `at` the leaf index or tree size, `key_id`,
`detail`); `agledger-verify` prints them as `checkpoints set aside` and
`accounted for`, and its JSON carries `accountedCheckpoints` with
`accountedCheckpointCount` and `orgAdminReads.accounted` with
`accountedCount`. Two findings keep that from hiding a chain: a record or
platform-ops chain with no entry in the dump whose only checkpoints are set
aside is `CHECKPOINT_ACCOUNTED_ONLY`, and more than 1000
(`ACCOUNTED_CHECKPOINT_RUN_CAP`) checkpoints set aside above the newest one
that is not is `CHECKPOINT_ACCOUNTED_RUN_EXCEEDED`.

`distrusted_keys` on an export is stricter than on a dump. A dump's
`vault_key_statements` rows date what a distrusted key stored before its cutoff,
as the Server does. An export's statements, and those on keys you pass, carry
an `id` and `createdAt` nothing signs, so a leaked key's holder can backdate
them at will: there a statement a distrusted key signed admits no key, whatever
time it carries. It still does everything that can only narrow trust (it dates
its subject's window, cuts that key's edge back as a later admission, and a
closure it signed still retires its subject). Where the document dates such a
statement before the cutoff, so the Server would have counted it, voiding it is
a note in `key_trust.notes`, never a finding, so an honest rotation away from a
key you later distrust still passes pinned on its successor.

Every instant is read as strict RFC 3339 (a `T`, a `Z` or numeric offset, a real
calendar date and time of day). A key window you pass in `public_keys` that is
not raises `TypeError` naming the key; one the export embeds in
`signingKeyWindows` fails the entries under that key `CHAIN_MALFORMED_ENTRY`
rather than skipping that edge.

Without `trust_anchors` the result still passes when nothing failed, flagged:
`result.key_trust.status` is `"no_anchor"` and
`result.optional_checks["key_anchoring"]` is `"skipped_no_input"`. That is not a
trusted verdict, because a key written into the Server's database alone would
pass too.

Statements are walked in the order the Server wrote them, never by an instant
a statement signs: a dump carries each row's `created_at`, and an API 2.0
export or `GET /v1/verification-keys` publishes each statement's row `id` and
`createdAt`, ordered by `createdAt` then `id` (`key_trust.order` is
`"written"`). Within such a document, a statement with no readable write time
is `KEY_STATEMENT_INVALID`, and so is one that is not strict RFC 3339 (a `T`,
a `Z` or numeric offset, a real calendar date). A document from a Server that published neither
field is walked in the order of the instants its statements sign
(`key_trust.order` is `"signed"`), which agrees with the write order for a
document the Server served but cannot hold a leaked key to when it actually
wrote a statement. A trusted key's document lists every admission it signed,
so the walk opens its window where the Server does; where it cannot (a later
succession whose endorser is not itself published, which the walk cannot
check), the key's listed window is reported as `CHAIN_KEY_WINDOW_DRIFT`. A dump
carries that endorser and agrees with the Server. The walk
is `agledger.verify.compute_key_trust`, with
`key_statements_from_verification_keys()` for a saved `GET
/v1/verification-keys` response.

`broken_at.code` is a canonical SCREAMING_SNAKE `FailureCode` (e.g.
`CHAIN_HASH_MISMATCH`, `CHAIN_SIGNATURE_INVALID`) shared with the TypeScript
verification core, so both languages report the same verdict on every vector of the shared
conformance corpus.

Requires `cbor2` (for COSE_Sign1 decoding) and `cryptography` (for signature
verification):

```bash
pip install 'agledger[verify]'
```

`import agledger.verify` and `agledger-verify` load neither the HTTP client nor
`httpx`, so they run on a Python whose OpenSSL loads the FIPS provider alone
and whose `hashlib` therefore has no MD5 (see Install).

**On a FIPS host** the verifier computes signatures with a `cryptography`
that uses the host's own OpenSSL and its FIPS provider. On RHEL and UBI that is
the distribution's package: `dnf install python3-cryptography`, then, in a
virtual environment, create it with `--system-site-packages` so that
`pip install 'agledger[verify]'` keeps that build. With it, ES256 and ES384
chains verify. The `cryptography` wheel from PyPI carries its own OpenSSL.
Under an OpenSSL configuration that activates only the FIPS provider and sets
`default_properties = fips=yes` (the Server's FIPS configuration), that OpenSSL
is left with no provider it can use, so the wheel computes no algorithm, not
even SHA-256. The verifier then reads COULD NOT VERIFY (exit 4), never a
failure: every signature check reads `CHAIN_UNSUPPORTED_ALGORITHM`, the text
names the `cryptography` build and the `OPENSSL_CONF` in use, and
`uncomputable.hostRuntime` in the JSON report is
`{"state": "no-usable-provider", "library": ..., "openssl": ..., "opensslConf": ...}`.
With `OPENSSL_CONF` unset, the same wheel computes every algorithm this
verifier supports.

Decodes canonical COSE_Sign1 envelopes (RFC 9052), walks the hash chain, and
verifies each signature under the algorithm the verification key commits to
(Ed25519, ES256, ES384 or ML-DSA). It reads exports whose `exportFormatVersion`
is 2.0. Pass `public_keys={...}` to supply keys yourself (these override the
export's embedded keys), `require_key_id="key-id"` to reject exports signed by an
unexpected key, or `require_supplied_keys=True` to refuse the export's own
embedded keys. `result.key_provenance` reports how many signatures were checked
against supplied vs embedded keys. That says where a key came from, not that it
is trusted: a key fetched from the Server comes from its database too, and
`trust_anchors` is what establishes trust.

On a **FIPS-locked host** there is no EdDSA, so an Ed25519 chain cannot be
verified there (ES256 and ES384 chains can, with the `cryptography` build
above). That is reported as
`CHAIN_UNSUPPORTED_ALGORITHM`, never as a signature failure: "I could not check
this" and "I checked this and it failed" lead to opposite conclusions, and only
one is grounds for a tamper investigation.

When this host refused signature checks under an algorithm this verifier
supports, the verifier runs the same input again with the same options, as
though those checks had verified. If that run is valid, the `verdict` is
`"unverifiable"`. Nothing else is assumed in that run: a key of a type this
verifier cannot compute still cannot be computed, a signature that was checked
and did not verify still fails, and hash, link and count checks run as they
are, so any of those makes the verdict `"failed"`. `valid` (or a dump's `ok`)
stays false, because an unverified chain is not a verified one, and every
failure is still listed. On a host that computes every algorithm this verifier
supports, the second run never starts.

What that run assumes depends on the pin:

- **A trust anchor this host computes** (one of `trust_anchors` is the digest
  of a key in the export or dump whose algorithm this host computes): under a
  pin this host can compute, a key is trusted only through signatures this
  host computed. The run assumes only the refused signatures over data
  (entries, batch heads, checkpoints, receipts, agent signatures, peer
  messages, history seals). A key statement whose signatures this host
  refused in part carries only the links whose own half this host computed
  and found valid, and only out of a key the walk already trusts; nothing is
  assumed about the refused half, and a refused closure is not assumed. So a
  pinned ES384 key reaches the Ed25519 key it succeeded through its own half
  of the succession, while entries re-signed under a key of someone else's,
  with a forged succession whose Ed25519 endorsement this host cannot check,
  still read `"failed"`.
  `result.uncomputable.assumed` is `"data"`: nothing was found wrong, and only
  signatures over data were left unchecked.
- **No such anchor** (no `trust_anchors`, or every one that names a key here
  is of an algorithm this host refused, such as the pre-move Ed25519 pin on a
  FIPS-locked host): this host cannot establish any key itself, so the run
  assumes the refused key statements too, and the verdict reads the same for
  an export and a forgery of it. `result.uncomputable.assumed` is
  `"data-and-key-statements"`, `result.uncomputable.anchor_algorithms` names
  the algorithms of the pins given that name a key here, and the sentence says
  only what is true: no signature was verified under an established key, and
  the two ways out are to pin the
  Server's current key of an algorithm this host computes (confirm it with the
  Server's operator) or to verify on a host that computes the algorithm.
  A pin that names no key here at all (another Server's) anchors nothing on
  any host: where the input would be valid without it had the refused checks
  verified, and is not valid without it on this host as is, the verdict is
  `"unverifiable"`, `result.uncomputable.pin_unmet` is true (JSON
  `pinUnmet`), and the sentence says the pin named no key in the input. A
  host that computes every algorithm reads the same input `"unanchored"`.

A finding that follows from a refused check is listed too: pinned on an
Ed25519 key on a FIPS-locked host, the key statements that key signed cannot
be checked, so the walk does not reach the keys after it, and their closures
and entries read `KEY_CLOSURE_INVALID` or `CHAIN_SIGNING_KEY_UNANCHORED`.
`result.uncomputable.consequences` names those codes on an `"unverifiable"`
result.

Checks that need no computation run before the host is asked whether it
computes the algorithm, so they read the same on every host: a signature of
the wrong length is `CHAIN_SIGNATURE_INVALID`, an all-zero signature is the
unsigned sentinel, and a protected-header `alg` the key cannot produce is
`CHAIN_ALG_MISMATCH`. They run on an entry whose key this host could not
establish too, and so does the key's window: an entry written after its key
retired reads `CHAIN_KEY_EXPIRED` whatever this host can compute. Where this
run finds no failure but could-not-compute ones and the second run fails,
`broken_at` is the second run's first break, which the refused checks do not
explain. A dump's checkpoints, read-log leaves and read-log tree heads are held
to their signature's shape and their key's window the same way.

`result.uncomputable` counts the signature checks that could not be computed
(entries, batch heads, checkpoints, receipts, agent signatures, peer
messages, and key statements) and names the algorithms behind them, each with
its cause (`"host"`: this build supports it and the runtime refused it,
judged by the verifier's own probe on vectors it carries; `"build"`: this
build cannot compute it), on any verdict. On a `"failed"` result,
`broken_at` is the first failure that is not one of these, and
`uncomputable_note(result.uncomputable)` gives the line to show beside it.
Where the verdict is `"unverifiable"`, `broken_at` is the first check that
could not be computed, and `unverifiable_detail(result.uncomputable)` gives
the sentence to show:

```python
from agledger.verify import unverifiable_detail, verify_export

result = verify_export(export_document)
if result.verdict == "unverifiable":
    # "3 signature checks under Ed25519 could not be computed on this host. ..."
    print(unverifiable_detail(result.uncomputable))
```

A Server that moved from Ed25519 to ES384 keeps its Ed25519 history, and a
pin on the ES384 key reaches that history through the succession both keys
signed. On a FIPS-locked host the Ed25519 half of it cannot be checked, so
the Ed25519 key is undecided rather than anchored or unanchored, and its
entries are `CHAIN_UNSUPPORTED_ALGORITHM`. Under the ES384 pin, alone or with
the Ed25519 pin, that history reads `"unverifiable"` with `assumed` `"data"`:
the ES384 key's own half of the succession, which this host computes, links
it back to the Ed25519 key. Under the Ed25519 pin alone, the one an installer
before the move printed, and unpinned, it reads `"unverifiable"` with every
key statement assumed. On a host that computes
Ed25519 the same export reads `"trusted"` under each of those pins. `verify_dump` reads a dump the same way;
its report's `broken_at` is the failure to name first (on a `"failed"` report,
the first that is not a check this host or build could not compute), and its
`vault` and `org_admin_reads` carry `first_failure` and `first_refutation`.

To verify an Ed25519 chain, re-run on a host without the restriction;
verification is entirely offline, so the export and keys are portable.

A vault key can be a **post-quantum ML-DSA key** (NIST FIPS 204): ML-DSA-44,
-65 or -87, published as SPKI, with COSE `alg` -48, -49 or -50. ML-DSA is
designed to resist forgery by a quantum computer; Ed25519, ES256 and ES384
are not. A chain can mix both kinds of history. The Python verifier
checks ML-DSA through `cryptography`, and needs a build whose OpenSSL carries
it and a host whose active provider computes it. On a host that does not, an
ML-DSA chain is `CHAIN_UNSUPPORTED_ALGORITHM`, never a signature failure: the
detail says the active OpenSSL FIPS provider did not compute it when one is
active, and to upgrade cryptography otherwise. Its verdict follows the rule
above, the same way an Ed25519 chain reads on a FIPS-locked host.

A key of a type this verifier cannot compute at all (P-521, secp256k1, RSA,
X25519, Ed448) also reports `CHAIN_UNSUPPORTED_ALGORITHM`, and a result whose
checks under one fail reads `"failed"`: a key in an export is material anyone
holding the file can replace, so a key of a type no AGLedger Server signs
with is no reason to read a result as anything but failed. `uncomputable_algorithm(spki_base64)` gives the same
answer as data: `None` when this build and this host can both compute the
key, and otherwise its algorithm and whether the `"host"` or the `"build"` is
the cause.

A vault key can also be an **ES384 key** (ECDSA P-384), the algorithm a Server
on a FIPS host signs with: COSE `alg` -35, SHA-384, raw `r||s` signatures of
96 bytes.

A Server can sign chain entries in **batches**. A batched entry carries the
batch marker (protected-header label -65541, value 1) and an empty signature,
and a signed batch head covers it: one COSE_Sign1 under a vault key over an
RFC 9162 Merkle root. `verify_export` holds the entry's own key to the usual
checks, then requires its inclusion proof (`integrity.batch`) to reach the
head's signed root from the entry's leaf (the record id, the chain position and
the entry's `payloadHash`), else `BATCH_LEAF_MISMATCH`. The head in
`exportMetadata.batchHeads` must be signed by an anchored key inside its window
at the head's `createdAt`, else `BATCH_HEAD_INVALID`. Such an entry counts in
`signature_coverage.signed` and `signature_coverage.batched`. A batched entry
with no proof, written within 300 seconds before `exportMetadata.exportDate`,
reads `pending` and counts in `signature_coverage.pending`, not as signed; an
older one, or one in an export that does not say when it was cut, fails
`BATCH_UNATTESTED`. Export the record again to get the proof.
`build_batch_head_registry` and `check_batch_proof` check a head or a proof
yourself. `capabilities["vaultSigningCadence"]` on `GET /v1/conformance` says
whether the Server signs `per-entry` or `batched`, and a Record's
`signed_statement.attestation.state` reads `pending_batch` until a head covers
its newest entry.

### The anchor bucket

A Server with anchoring on writes each checkpoint to its anchor bucket, once
per position for the life of the install, at
`vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`. The bucket sits
outside the database, so it holds a chain to what the Server signed even after
the database was restored or rewritten. Read the documents from the bucket (or
a copy of it) and pass them as `anchor_documents`, each as
`AnchorDocumentInput(source, document, object_key)` or the mapping
`{"source", "document", "objectKey"}`, with `document` the parsed JSON and the
key the bucket stored it under:

```python
import json
from pathlib import Path

from agledger.verify import AnchorDocumentInput, anchor_object_key_of_path, verify_export

root = Path("anchors")  # aws s3 cp --recursive s3://<bucket>/vault-anchors/ ./anchors
documents = [
    AnchorDocumentInput(str(p), json.loads(p.read_text()), anchor_object_key_of_path(str(p.relative_to(root))))
    for p in sorted(root.rglob("*.json"))
]
result = verify_export(export_data, anchor_documents=documents)
print(result.anchors.counts)  # AnchorCounts(agree=..., disagree=..., accounted=..., not_comparable=...)
```

Only the signed checkpoint inside a document is evidence. A document is
compared when that checkpoint verifies under one of the export's keys,
resolved and anchored like the entries' keys, with its signed `iat` inside the
key's window (300 seconds of skew at each edge). Each verdict in
`result.anchors.verdicts` reads:

- `agree`: its signed tip is the `payloadHash` of the entry at its position
  (`how` is `same_bytes` when it holds the very envelope the export embeds).
- `disagree`, which fails the verdict: `ANCHOR_CHAIN_CUT` when its position is
  above the last entry, `ANCHOR_CHAIN_REWRITTEN` when the entry there has
  another `payloadHash`, `ANCHOR_FORK` when two compared documents sign
  different tips for one position.
- `accounted`: a disagreement an acknowledgement of lost history covers: a
  RESTORE_EPOCH entry on the platform-ops chain, written by
  `POST /v1/admin/vault/rewind/acknowledge` and signed after the anchor, whose
  signed `coveredFindings` name the chain with `lo < position <= hi` and `lo`
  at or below the last entry. An export lists the ones naming its chain in
  `checkpointEvidence.acknowledgedRewinds`; each is verified from its own
  envelope and its unsigned `coveredRanges` held to the signed findings, else
  `REWIND_ACKNOWLEDGEMENT_INVALID`. `result.acknowledged_rewinds` reports
  them, with `link_checked` false: an acknowledgement's link in the
  platform-ops chain is established by a dump of that chain.
- `not_comparable`, with a `reason`, for everything else: a file that is no
  version 2 anchor document, a SCITT tree-head anchor, a checkpoint of another
  chain, one that is unsigned, under an unknown, unanchored or distrusted key,
  whose signature fails, or outside its key's window. These change no verdict.
  Nor does an anchor signed after the read time (`signed_after_read`), which
  may cover entries written since the export was read.

The read time is `export_date`, the RFC 3339 instant you read the export,
less one second; without it, the export's own
`checkpointEvidence.anchorsJudgedThroughIat`. That one is unsigned, so an
anchor above the last entry that it sets aside, or any such anchor when the
export states no read time, holds the result at `unanchored` and is named in
`result.capped` (reason `read_time_not_given`) until you give `export_date`.
An `export_date` earlier than the signed `iat` of an entry the export holds
raises `TypeError`, and a stated read time earlier than one fails
`EXPORT_READ_TIME_INVALID`.

An export of one record carries only the acknowledgements naming its chain.
Give others as `acknowledgements`: record exports of a record the rewind
covers, pages of a bulk export walk under a platform key, or lists of
`acknowledgedRewinds` items. Each is verified from its own envelope, as the
export's own are, and only its signed `coveredFindings` are read;
`result.supplied_acknowledgements` reports them. A `GET
/v1/admin/vault/rewind` response carries no signed entry and raises
`TypeError`.

Where more than one failure applies, `broken_at` names the first in this
order: an acknowledgement that does not verify
(`REWIND_ACKNOWLEDGEMENT_INVALID`), then a fork (`ANCHOR_FORK`), then a cut
or a rewrite. Two documents of one position over different tips are a fork
whichever of them the export agrees with, though either alone may read as a
rewrite.

An anchor whose signature this host refuses to compute (an Ed25519 key on a
FIPS-locked host) reads `not_comparable` with reason `unsupported_algorithm`
and `if_verified` naming what it would show, and the result reads
`unverifiable`: such an anchor is evidence neither way. A cut shown by an
anchor this host verified still fails. Each document's unsigned fields that
differ from its signed claim are listed in its `unsigned_disagreements`, and
`result.anchors.embedded_checkpoint` says whether a supplied document holds
the checkpoint the export embeds. A plain sync of the bucket copies the
current version of each key; supply every object version of a key to see a
fork. `compare_checkpoint_anchors` runs the same comparison on a chain you
hold some other way.

`verify_dump` takes `anchor_documents` too, with `as_of`, the RFC 3339 instant
the dump was taken: anchors signed after it are listed and not judged, and
without it an anchor above a chain's last entry is listed as `no_read_time`
and holds the report at `unanchored` (`report.capped`). An `as_of` earlier
than the signed `iat` of an entry or checkpoint the dump holds raises
`TypeError` naming it, as on an export or a walk.
A dump reads its acknowledgements from its own platform-ops chain, verified
with their links. A dump scoped to one org holds no platform-ops chain, so no
acknowledgement accounts for anything there and an anchor of a chain outside
the dump reads `chain_not_held`. `report.vault.anchors` reports the comparison.

The checkpoint block's coverage fields (`lastEntryPosition`,
`coveredThroughPosition`, `coverage`, `uncoveredFromPosition` and
`uncoveredEntries`) must be the values the entries and the embedded checkpoint
give, else `CHECKPOINT_COVERAGE_MISMATCH`; a `lastEntryPosition` above the
last entry carried fails `CHAIN_POSITION_GAP`. `result.checkpoint_coverage`
lists the fields held.

A `COMPLIANCE_ATTESTATION` or `AI_IMPACT_ASSESSMENT` entry that signs
`contentHash` or `attestedAt` must sign them in the Server's forms (`sha256:`
and 64 lowercase hex characters; an RFC 3339 instant), else
`CONTENT_BINDING_MALFORMED`. Pass the responses of
`GET /v1/records/{id}/compliance-records/{complianceRecordId}` as
`compliance_records` (one, a list, or the list body `{"data": [...]}`) and
each is bound by its `id` to the entry that names it: its `attestation` must
hash, as SHA-256 over its RFC 8785 form, to the signed `contentHash` (else
`CONTENT_HASH_MISMATCH`), and its `recordId`, `recordType`, `attestedBy` and
`attestedAt` must be the signed values (else `CONTENT_FIELD_DRIFT`). A
supplied record of this record that no entry names fails
`CONTENT_ROW_UNSIGNED`; one of another record is listed in
`result.attestations.other_records`. Each entry's `server_content_binding` is
the export's `integrity.contentBinding`: the Server's own answer, unsigned,
reported beside the verdict and kept out of it.

### Cross-record exports

`verify_export` reads one record's audit export
(`GET /v1/records/{id}/audit-export`). The two exports that span chains are
read by their own functions, and handing a page of either to `verify_export`
raises a `TypeError` naming the one to call. `audit_vault_export_kind(doc)`
answers `"bulk"`, `"schema-chain"` or `None`.

Both are paged, and the unit they verify is the walk: the pages of one
query, the last with a null `nextCursor`. Give the pages as parsed JSON, as
the text of each page (JSON, or NDJSON with `format="ndjson"`), or as one
NDJSON text holding them all, in any order. The Server ends a page's last
line with no newline, so join page texts with one.

Each page from Server 4.0.0 states the cursor it was requested with
(`exportMetadata.cursor`: null on the first page, the previous page's
`nextCursor` on each later one). Pages that all state it are put in walk
order by it and must link; `walk.incomplete` names a first page requested
with a cursor, a cursor that is not the previous page's `nextCursor`, or a
page that states none beside pages that do. Pages that state none (a Server
before 4.0.0) are put in walk order by what they hold, and `walk.notes` says
a page missing between them shows only where a chain shows it.
`walk.order` gives the order, as indexes into the pages given. The cursors
are unsigned: a page removed with every cursor rewritten to hide it shows
where something signed names what it held.

Both exports take an org admin key, and `admin` below is a client built with
one. A platform key's bulk walk also carries the platform-ops chain, and a
platform key names the org on the schema chain (`orgId=`).

`compliance.export_audit_vault_pages()` and
`compliance.export_schema_chain_pages()` walk a query a page at a time and
yield each page as the Server sent it; `audit.vault_checkpoints.list_pages()`
does the same for the checkpoint listing `checkpoints` takes. A held-back page
(`heldBack`) is yielded and its cursor sent again after `retryAfterSeconds`;
past 300 seconds, or after 20 held-back pages in a row, the walk raises
`StreamHeldBackError`, which carries the cursor to resume from and `held_by`,
the database session the Server named as holding it back. A walk longer than
100 pages raises `PaginationLimitError` unless you pass `max_pages=`; `limit=500`,
the most the Server accepts, makes the pages fewer. `max_pages=` is also where the
walk stops, and the verifier reads a walk it cut short as incomplete.

```python
from agledger.verify import verify_bulk_export, verify_schema_chain_export

pin = "sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"
# Every page from the first to the one whose nextCursor is null. A held-back
# page is yielded, then its cursor is sent again after retryAfterSeconds.
bulk_pages = list(admin.compliance.export_audit_vault_pages(limit=500, max_pages=10_000))
# Each page dates itself (exportMetadata.exportDate). For pages that carry none,
# add export_date="<when the last page was read>".
bulk = verify_bulk_export(bulk_pages, trust_anchors=[pin])
print(bulk.verdict)    # the worst chain's verdict, or None on a walk that holds no entry
print(bulk.walk)       # pages, entries, ends_at_null_cursor, incomplete (reasons), notes, order, cursors (all, some or none state one)
print(bulk.read_time)  # export_date, source, chains (chain_key, export_date, source), undated, detail
for chain in bulk.chains:
    # held_to: the last position verified, held by the page content or a signed checkpoint
    print(chain.chain_key, chain.extent, chain.held_to.position, chain.held_to.by, chain.result.verdict)

schema = verify_schema_chain_export(list(admin.compliance.export_schema_chain_pages()), trust_anchors=[pin])
print(schema.org_id, schema.checkpoint_key)  # the org the entries sign (None: the Server-wide chain), and the chain id
```

`verify_bulk_export` groups the rows by `recordId`, puts each group in chain
order, and verifies it as `verify_export` verifies a record export of those
entries: keys and their trust walk, signatures, links, batch proofs, the
payload against the signed predicate (with `on_behalf_of` and `traceparent`),
and the signed record id. The key material of every page is merged; a key,
window, key statement, batch head or entry that differs between pages fails
`EXPORT_PAGE_CONFLICT`. Each chain's `result` is a full `VerifyExportResult`.

A chain the walk holds from position 1, in a walk read to its end, is
`whole` and gets that verdict. A chain is a `slice` when the walk holds it
from a later position (a `from` filter, or a walk begun past its first page),
when the walk does not reach its end (`walk.incomplete` says why: a last page
with a `nextCursor`, a held-back page, pages that do not link by their
cursors, overlap, or come from another query), or when the query's `to` bound ends every chain at an instant. The
walk's cursors carry the bound; a walk of one page carries no cursor, and its
`bulkExport.queryHash` (the hash of the query's filter) is matched against
the filters the page makes possible. `query` reports the filter the pages
establish, and on a walk whose pages establish none every chain is a slice. A
slice's entries and the links between them are verified, and its verdict
reads at best `unanchored`. A missing position inside a chain fails
`CHAIN_POSITION_GAP`.

A walk verifies each chain through the last position it holds of it, and
`chains[].held_to` says what holds the chain there: `page_content`, or
`signed_checkpoint` when a signed checkpoint of that position is given. Pass
pages of `GET /v1/audit-vault/checkpoints`
(`admin.audit.vault_checkpoints.list()` or
`admin.compliance.list_vault_checkpoints()`) as `checkpoints`: each
checkpoint filed under a chain the walk holds is verified (its claim, key,
signature and key window) and held to the entry at its position, so a
disagreement fails `CHECKPOINT_HASH_MISMATCH`. One signed before the walk's
read time above the last entry of a chain whose tip the walk establishes
fails `CHECKPOINT_ROW_MISSING`. A slice from position 1 whose last position a
checkpoint signs is `whole` through that position. Each listed checkpoint is
reported under `chains[].held_to.checkpoints` with its `outcome`: `agrees`,
`disagrees`, `unchecked` (signed under an algorithm this host cannot compute,
so the chain reads `unverifiable`), `not_comparable` or `not_evidence`.

A listed checkpoint or anchor document of a chain the walk holds no entry of
is held to the walk's query (`chain_set`): one inside it (the walk's org or
the whole Server, its `recordId` and `agentId` filters, its `from` and `to`
bounds; an `agentId` or `from` filter leaves every chain undecided, the
platform-ops chain included) signed before the read fails `CHECKPOINT_ROW_MISSING` or
`ANCHOR_CHAIN_CUT`, since the walk should have held its chain; one outside it
(another org's or record's chain, a schema chain) is not compared; and one
the walk cannot place either way holds the result at `unanchored`.
`chain_set.state` is `pages_only` with nothing given to hold the set to,
`held_to_listing`, or `undecided`, with the chains `missing`, `undecided` and
`outside`.

Anchor documents (`anchor_documents`) are compared with the chain each signs,
as on a record export, judged through `export_date`, else the walk's latest
page read time, less one second, and `anchors.judged_through_source` says
where it came from. The pages' read times are unsigned, so an anchor or listed
checkpoint above a chain's last entry that one sets aside, or any such one
with no read time at all, holds the result at `unanchored` until you give
`export_date` (`capped`, reason `read_time_not_given`). On a slice, an
anchor of a position outside the run the walk holds reads
`chain_held_in_part`; two anchors of one position over different tips fail
`ANCHOR_FORK` wherever they sit. The acknowledgements of lost history are the
RESTORE_EPOCH entries of the platform-ops chain, when the walk holds it whole
(a walk under a platform key); a bulk page from Server 4.0.0 also carries the
ones naming its chains (`exportMetadata.acknowledgedRewinds`), and
`acknowledgements` takes others, as on a record export. A page's item is held
to its envelope as a record export's is: unsigned `coveredRanges` that are
not its signed `coveredFindings` for the chains on that page fail
`REWIND_ACKNOWLEDGEMENT_INVALID`, and it covers nothing. `anchors` reports
every document's verdict and where the acknowledgements came from.

Each page states the instant the Server read it, `exportMetadata.exportDate`
(on NDJSON, the metadata line's `exportDate`), taken after its entries and
their batch proofs. A batched entry served with no inclusion proof is judged
against the read time of its own page: written within 300 seconds before it,
the entry is waiting for its batch head and reads `pending`; written
earlier, it fails `BATCH_UNATTESTED`. Pages from a Server before 4.0.0 state
no read time: for those, give the time the last page was read as
`export_date`. A page that states its own read time is read at it, and the
option dates only the pages that state none (`walk.notes` says when every
page stated its own). `read_time` reports the latest read time, where the
read times came from (`source`: `pages`, `option`, or `mixed` when pages
were dated from both), the same for each chain (`read_time.chains`), and in
`undated` each batched entry no read time dated, which fails
`BATCH_UNATTESTED`. An `export_date` earlier than the signed `iat` of an
entry the walk holds raises `TypeError` naming the entry, and a page whose
stated read time is earlier than one fails `EXPORT_READ_TIME_INVALID`.
`expected_entry_count` holds one chain's length, so `verify_bulk_export`
refuses it.

A result that would read `trusted` with nothing failed reads `unanchored`
when something given cannot be judged without more input, and `capped` lists
each reason (`walk_not_read_to_end`, `chain_set_undecided`,
`read_time_not_given`).

`verify_schema_chain_export` verifies the schema-registry chain the same way,
filed under `checkpoint_key` (the uuid `schema_checkpoint_key(org_id)`
derives from the org id). It also holds each entry to being a schema-registry
entry of that org: no record id, a SCHEMA_REGISTERED, SCHEMA_IMPORTED or
SCHEMA_DIGEST_MISMATCH entry type whose outcome the entry signs, the
schema-event predicate and its subject, and the `org_id` it signs equal to
`chainMetadata.orgId`. A stated `checkpointKey` that is not the derived one
fails the walk. A walk read from position 1 to its end is held to the first
page's `total`, `expectedEntries` and `checkpointEvidence`, taken whole from
that page, and to `expected_entry_count` when you give one. A walk that starts
above position 1 or stops early is a slice. Each page is read at its own
`exportDate`, as on a bulk walk; a page that states none, with no
`export_date` option, is dated by the latest
`checkpointEvidence.evidenceReadAt` the pages state (source
`checkpoint_evidence`). Anchor documents are judged through `export_date`
when you give one, else through the block's `anchorsJudgedThroughIat`, with
its `acknowledgedRewinds`, when the walk applies the block, and through the
read time otherwise. A row's payload key that its statement does not sign and
the Server does not write unsigned fails `CHAIN_PAYLOAD_BINDING_MISMATCH`; the
unsigned ones are listed as `payload.<key>` in `unsigned_projection_fields`.

The Server's own fields (`chainMetadata.hashChainValid` on a bulk page,
`chainIntegrity` and its reason on a schema page) are reported under
`server_statement_hash_chain_valid` and `server_statement` and take no part in
the verdict. A walk that holds no entry has `verdict` None and `empty` True:
nothing was verified. Both results serialize with `to_json(result_json)` in
verify-core's JSON shape, where `result_json` is the function you pass to
write each chain's `VerifyExportResult` (`dataclasses.asdict` will do). Options are keyword arguments under their Python names, and an unknown
one raises a `TypeError`.

## Offline Full-Vault Dump Verification

For a whole-instance audit (not just one Record), verify a six-file NDJSON dump
produced by the Server's vault dump tool. This walks the signed key statements
from your trust anchors, walks every per-record and per-org schema-event chain,
cross-checks the signed vault checkpoints against the live chain, and verifies
the `org_admin_reads` log: each leaf's RFC 9162 leaf hash, signed claim and
signature, and each signed tree head's RFC 9162 root, claim and signature
(including fork detection):

```python
from agledger.verify import load_dump, verify_dump

report = verify_dump(
    load_dump("./vault-dump-dir"),
    trust_anchors=["sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"],
)
print(report.verdict)  # "trusted", "unanchored" (no trust_anchors), "unverifiable" or "failed"
for finding in report.key_trust.findings:
    print(f"[{finding.code}] key {finding.key_id}: {finding.detail}")
for f in report.vault.failures + report.org_admin_reads.failures:
    print(f"[{f.code}] {f.message}")
```

A dump walks `vault_key_statements.ndjson` in write order. Entries, vault
checkpoints, read-log leaves and read-log tree heads signed by a key the walk
does not anchor fail `CHAIN_SIGNING_KEY_UNANCHORED`, `CHECKPOINT_KEY_UNANCHORED`,
`TENANT_READ_KEY_UNANCHORED` and `TENANT_CHECKPOINT_KEY_UNANCHORED`. The signed
claim inside each checkpoint, leaf and tree head is held to its row
(`CHECKPOINT_CLAIM_MISMATCH`, `TENANT_READ_CLAIM_MISMATCH`,
`TENANT_CHECKPOINT_CLAIM_MISMATCH`). `report.ok` is false only for the `failed`
verdict: an `unanchored` report passes, and is not a trusted verdict until you
give it a pin.

A dump from a Server that signs entries in batches also carries
`vault_batch_heads.ndjson` (the signed batch heads) and
`vault_batch_leaves.ndjson` (one leaf per batched entry, with its inclusion
path to a head). `load_dump` reads them when present. An entry signed in a
batch carries a marker in its signed header and no signature of its own. It is
verified through its leaf (the chain, the position and the entry hash, proved
into the head's Merkle root) and the head, which is held to its key like an
entry. A leaf that does not reach the signed root is `BATCH_LEAF_MISMATCH`, a
head that does not hold is `BATCH_HEAD_INVALID`, and a marked entry with no
leaf is `BATCH_UNATTESTED`, so a dump with the two files removed fails. The one
exception is an entry written within 300 seconds before the newest head in the
dump: the Server has not covered it yet, the report counts it as not yet
covered (`report.vault.pending_entries`), and it is not counted as verified.
Take the dump again to get its leaf. `report.vault.batched_entries` and
`report.vault.batch_head_count` count the rest.

A dump from a Server that has retired an Ed25519, ES256 or ES384 vault key from
a process that signs with ML-DSA also carries `vault_history_seals.ndjson` and
`vault_history_seal_leaves.ndjson`, read when present. With a pin that reaches
an ML-DSA key, every entry and vault checkpoint such a key signed is held to the
seal covering it (see "History seal" above), each chain under its own leaf. A
key no seal covers leaves its entries valid and listed in
`report.vault.unsealed_keys`, and the verdict is `unanchored`; leaving the two
files out of a dump does the same, never a pass.

A vault checkpoint, a read-log leaf and a read-log tree head whose signature
verifies is held to the window of its key by the time its row was written
(`created_at`, `read_at`, `checkpoint_at`), by the rule entries are held to.
One written before the key's activation is `CHECKPOINT_KEY_NOT_YET_ACTIVE`,
`TENANT_READ_KEY_NOT_YET_ACTIVE` or `TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE`; one
written after its retirement is `CHECKPOINT_KEY_EXPIRED`,
`TENANT_READ_KEY_EXPIRED` or `TENANT_CHECKPOINT_KEY_EXPIRED`. A row written
exactly at the retirement passes, and a signature that does not verify is
reported ahead of the window. With `trust_anchors` the window is the one the
key's statements sign; without, the one its registry row lists.

The org-read tree primitives are exported for checking an inclusion proof from
`GET /v1/audit/org-reads/checkpoints/{id}/proof`:

```python
from agledger.verify import org_read_leaf_hash, org_read_merkle_root, verify_org_read_inclusion

# leaf_hash = hex(sha256(0x00 || cose_sign1)); a checkpoint's root is the RFC 9162 root over them.
leaf = org_read_leaf_hash(b"cose-sign1-bytes")
root = org_read_merkle_root([leaf])
assert root is not None  # None only for a leaf hash that is not 64 lowercase hex characters
# A one-leaf tree has an empty path.
print(root == leaf, verify_org_read_inclusion(leaf, 0, 1, [], root))  # True True
```

### `agledger-verify` CLI (turnkey)

The `[verify]` extra installs an `agledger-verify` console script that
auto-detects its argument: a **directory** is a full-vault dump, a **file** is a
single `/audit-export` document (JSON, or the HTML export, read from the JSON it
embeds), and the **page files of a walk** of the bulk or schema-chain export
(or the directory holding them and no `audit_vault.ndjson`) are verified with
`verify_bulk_export` or `verify_schema_chain_export`, so one command covers
every verifier, with no network calls:

```bash
pip install 'agledger[verify]'

PIN=sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e
agledger-verify ./vault-dump-dir --trust-anchor "$PIN"      # full-vault dump
agledger-verify audit-export.json --trust-anchor "$PIN"     # single record export
agledger-verify ./vault-dump-dir -f json      # machine-readable report (unanchored)
agledger-verify ./vault-dump-dir --agent-keys agent-keys.json   # also re-check agent signatures
agledger-verify ./vault-dump-dir --federation-key hub-b=MCowBQYDK2VwAyEA...   # also re-check a peer's sealed messages
agledger-verify audit-export.json --keys verification-keys.json --require-supplied-keys
agledger-verify bulk-walk/ --trust-anchor "$PIN"   # every page of the bulk export, one file each
agledger-verify schema-page-1.json schema-page-2.json --trust-anchor "$PIN"
```

For a permit's export (see [Permits](#permits)) the report goes on to the
permit, read off the same entries: the action digest, who asked, who decided and
when, each use of the approval, and the named checks
`GET /v1/records/{id}/permit-evidence` runs. It is the `permit` object under
`--report-format json`. A permit's export is judged as a permit: a failed check
reads `[FAIL]` (`verdict: "failed"`, `valid: false`) and exits `1`, on a chain
whose every signature verifies under your pin too, and a pin that is not met
exits `3` as on any export, with `permit.overall: "unproven"`. The permit's
status is reported when the export's end is held, by `--expected-entry-count <n>`
(the number of entries the Server reports for the record) that the export meets,
or when an entry ended the permit. A signed checkpoint shows the chain was at
least that long, not that it ends there. A chain
cut from its end still verifies entry by entry, so otherwise the report gives the
status at the last entry it holds and says a later entry, such as a revocation,
is not ruled out: `permit.status` is `null` and `permit.lastEntryStatus` carries
that last status. An entry that ends a permit is a denial, a revocation, an
expiry or its last redemption. A status is read from a chain that verifies: on
one that does not, both fields are `null`.

The pages of a walk are put in walk order whatever the files are named or the
order they are given in (by the cursor each was requested with, or by what
they hold on pages from a Server before 4.0.0), and verified as
"Cross-record exports" above describes. The walk line says whether the walk
ends at a null `nextCursor` and holds together up to it, and the chain set
line what held the walk's set of chains. A chain held
only in part reads VERIFIED, NOT ANCHORED at best, exit `3` under a
`--trust-anchor`, and the report lists each such chain and why.
`--checkpoints <file>` (repeatable) takes a page of
`GET /v1/audit-vault/checkpoints` or a JSON array of its pages and holds each
chain's end to the signed checkpoint of that position. Each page is read at
its own `exportMetadata.exportDate`; `--as-of` gives the time the last page
was read, `--anchor-doc` compares anchor documents with the chains the walk
holds, `--acknowledgements` gives acknowledgements of lost history, and
`--expected-entry-count` applies to a schema-chain walk. A result held at
not anchored lists each reason under "not anchored because". A walk that
holds no entries exits `2` as `NO VERDICT [EMPTY_WALK]` (JSON `error.code`
`EMPTY_WALK`): nothing was verified. Several targets that are not all pages of
one walk exit `2`, naming each target refused and each one missing. JSON
output is the walk result with the page files under `files`, in walk order.

`--agent-keys` takes a JSON file of agent certificate keys (ML-DSA-87, ML-DSA-65
or P-384, or Ed25519 for a cert issued before Server 4.0.0): one JWK, a list, a
`{"keys": [...]}` JWK Set, or entries wrapping a key as `{"publicKeyJwk": ...}`
(what `credential.public_key_jwk` gives you). It works on a dump directory, an
`/audit-export` file and an export walk; in code, pass `agent_keys=` to
`verify_dump`, `verify_export` or a walk verifier. The reports say which input-gated checks ran
(`optional_checks`) and how many agent signatures were present and verified.

`--federation-key <hubId>=<key>` takes a peer Server's federation key as its
operator gives it, once per peer. A federation key is ML-DSA-87 or ES384, as
base64 SPKI DER. A Server before 4.0.0 held an Ed25519 key, which is taken as
base64 SPKI DER or base64 of the raw 32 bytes, so the messages it sealed still
verify. A receiving Server seals each peer message it accepts on the chain entry
it writes (`payload.wire`), as the peer signed it; every sealed message is held
to its body hash and to its entry, and one from a hub you gave a key for also
has its signature re-verified, which checks the peer's signature over what it asserted, from this
Server's export alone. A failure is `CHAIN_FEDERATION_WIRE_INVALID`; the
reports count them under `federation_wire`. In code, pass `federation_keys=`
(`{hub_id: key}` or `[{"hubId": ..., "publicKey": ...}]`) to `verify_dump` or
`verify_export`. After a peer changes its federation key, give the peer's key
history (`discovery.get_federation_keys()` on the peer, or
`--federation-key-history <file>`) beside the key you pinned; each message is
placed in its key's window by its signed `wire.timestamp`, with 300 seconds
(`FEDERATION_KEY_WINDOW_SKEW_MS`) allowed at each edge: one signed earlier
than that before its key's activation fails, and one signed later than that
after its retirement fails too, since a retired key signing is what a leaked
key does. Pass `allow_after_retirement=True` for the short gap while a peer's
publisher restarts onto its new key: the message then verifies and is counted
under `federation_wire.after_retirement`. Needs a Server 2.2 or later.

The signature's algorithm is the key's. Under ML-DSA-87 or ES384 it is
base64url without padding, at exactly the algorithm's length (4627 bytes, or
the 96-byte `r||s` of ES384 with low S); under an Ed25519 key it is 128 hex
characters. Any other spelling fails, as it does on the Server. A key history
can cross algorithms: each half of a succession is signed in its own key's
form.

In a key history, a statement that does not verify takes no part in the walk:
the keys it alone would link are not trusted, and the rest of the history
stands. `build_federation_key_registry` raises `FederationKeyHistoryError` (a
`TypeError` with `code == "FEDERATION_KEY_HISTORY_INVALID"`) when no key pinned
for a hub is a key its history admits, which is also what a pin reads when the
statement admitting it does not verify. Trusted keys are listed newest first.

A Server answers a federated message with a signature of its own, and
counter-signs a co-sign request. Both verify offline under that Server's
ML-DSA-87 or ES384 federation key, in the same one spelling a sealed message's
signature takes:

```python
from agledger.verify import verify_federation_ack, verify_federation_co_sign

verify_federation_ack({
    "kind": "ack", "recordId": record_id, "value": "FULFILLED", "serverTimestamp": server_timestamp,
    "serverSignature": server_signature, "signerPublicKey": signer_public_key,
})
verify_federation_co_sign({"claim": claim, "counterSignature": counter_signature, "signerPublicKey": signer_public_key})
# FederationSignatureOutcome(state="ok"), or state="invalid" with code
# "FEDERATION_SIGNATURE_INVALID" and a detail, or state="unsupported" with a detail
```

A signature a Server before 4.0.0 made verifies the same way under its Ed25519
key, in 128 hex characters.

An acknowledgement covers
`agledger.federation.ack.v1:<kind>:<recordId>:<value>:<serverTimestamp>`, with
`kind` one of `ack` (a state transition, `value` the state), `signal` (`value`
the recommendation) or `dispute` (`value` the action). A counter-signature
covers `agledger.federation.co-sign.v1:` followed by the RFC 8785 form of the
claim, which holds exactly `recordId`, `outcome`, `recommendation`,
`outcomeHash`, `state`, `performerHubId` and `validUntil`. Each signature
covers its own domain, so one made for a sealed message, or for another
acknowledgement kind, does not verify here.

On an `/audit-export` taken with `evidence=True`, `verify_export` hashes each
inlined evidence body (SHA-256 over its RFC 8785 form) against the
`evidenceHash` or `payloadHash` its entry signs. An edited body fails
`CHAIN_EVIDENCE_BINDING_MISMATCH`; `evidence_binding` counts them, and an
encrypted-mode completion, whose signed hash covers a cleartext the export
does not carry, is counted as `client_hashed`.
A dump not scoped to one org carries the certificate keys itself: each
`EPHEMERAL_CERT_ISSUED` entry on the platform-ops chain signs its
certificate's `publicKeyJwk` (Servers from 1.8.0 on), and a key is used once
that chain has verified clean (`cert_keys_from_chain` counts them). An
org-scoped dump and an `/audit-export` carry none, so for those pass the keys.

A row with no signing key is reduced coverage only from before the install
began signing. An unsigned chain entry after a signed one, or any unsigned
entry, checkpoint or read-log row written at or after the earliest
`activatedAt` in the key set (retired keys included), fails
`CHAIN_ENTRY_UNSIGNED`, `CHECKPOINT_UNSIGNED`, `TENANT_READ_LEAF_UNSIGNED` or
`TENANT_CHECKPOINT_UNSIGNED`, as the Server grades it. Each read-log leaf's
signature is verified too.

`--trust-anchor` (repeat it once per key) pins the SPKI digest of a vault key
you hold, on a dump directory, an `/audit-export` file and an export walk alike, and
`--distrusted-key` (once per key: `sha256:<hex>`, optionally `@<RFC 3339
instant>`) passes the same entries the operator sets in the Server's
`VAULT_DISTRUSTED_KEYS`. A pass
anchored to a pin is `[PASS]`. Without a pin the headline reads `[VERIFIED,
NOT ANCHORED]` and says plainly that the pass is not a trusted verdict: anyone
who re-signs the chain with a key of their own, and writes that key into the
registry, also passes. A pin that anchors no signature in the target (every
entry is unsigned history from before the install began signing) reads
`[VERIFIED, NOT ANCHORED]` too, saying so. A pin that reaches none of the
keys, on a target that verifies without it, reads `[NOT ANCHORED]`: check the
pin. A failure is `[FAIL]`. `--expected-entry-count <n>` holds an
`/audit-export` to an entry count taken out of band (the counts an export
states are unsigned), and `--allow-after-retirement` accepts a peer message
signed after its key's retirement. `--anchor-doc <file|dir>` (repeatable; a
directory is walked for `.json` files) compares the anchor bucket's documents
with a dump, an `/audit-export` or an export walk (documents of other chains
are counted on one line; `--list-anchors` lists each), `--as-of <instant>`
gives the time the dump, the `/audit-export` or the last page of a walk was
read, `--acknowledgements <file|dir>` (repeatable) gives acknowledgements of
lost history to an `/audit-export` or a walk, and `--compliance-record
<file>` (repeatable) holds an
`/audit-export`'s compliance record bodies to the entries that sign them (see
"The anchor bucket" above). A path that cannot be read, a file that is not
JSON, a directory that holds no `.json` file, or a flag given to the wrong
kind of target is exit `2`.

The exit code is `0` for a pass with no `--trust-anchor` (read the verdict),
or one anchored to the pin; `1` for a failed verification, a failed check on a
permit's export included; `3` when a
`--trust-anchor` was given and not met (`[VERIFIED, NOT ANCHORED]` with a pin,
or `[NOT ANCHORED]`: the pin reaches none of the keys, but nothing fails
without it, as for an artifact from another Server than the one pinned, or
the pin is an Ed25519, ES256 or ES384 key from before the Server moved to
ML-DSA and everything verifies with the key it handed over to pinned as well:
the headline says so, the key anchoring lines name the key under `handed to`,
the findings are listed as following from the old pin, and the advice is to
confirm the current pin with the Server's operator and run again with it); `4`
for `[COULD NOT VERIFY]` (JSON verdict `unverifiable`): the input was read,
this host refused to compute signatures under an algorithm this verifier
supports, and with those checks verified nothing fails. Nothing was found
wrong, and the signatures this host refused were not verified, so this is not
a verified result; the failures are still listed (a finding that follows from
a refused check is marked as such) and the remedy is in the headline (re-run
on a host whose runtime computes the algorithm); a check under a key
of a type this verifier cannot compute exits `1`, and so does any other
failure, where "broken at" names the first that is not a check this host could
not compute and the headline sums those up on a line of its own; and `2`
when no verdict was reached: the `[verify]` extra is not installed (the
command prints one line naming `pip install 'agledger[verify]'`), an unknown flag, a flag
missing its value, a malformed pin or distrusted key, a key named twice,
`--distrusted-key` without `--trust-anchor`, a key given to both with no instant, a key-policy flag on a dump
directory, a target that does not exist, a file that cannot be read or does
not parse, or an export walk that holds no entries. The flags, these refusals and their messages, `--help`, the
headlines and the exit codes are the same as `@agledger/verify`'s
`agledger-verify`. Where a message quotes
the JSON parser or the library's own `TypeError` about a key file, that part
is in Python's words. The help leaves out `@agledger/verify`'s note on
streaming `audit_vault.ndjson`, which this verifier reads whole, and its
Node.js version floor, which this verifier has no counterpart of. The key
anchoring lines of the text report are this verifier's own layout, as on a
dump or an `/audit-export`.

`--keys` supplies keys for an `/audit-export` file: save `GET
/v1/verification-keys` and pass it (the `{keyId: ...}` map, a `[{keyId,
publicKey}]` list, or the raw response envelope all work; the statements the
response carries are walked with the export's own). `--require-supplied-keys`
refuses the export's embedded keys outright and `--require-key-id <id>` pins
the key every entry must reference. The three key-policy flags apply to an
`/audit-export` file and an export walk; a dump directory carries its own key registry and
rejects them. In code they are the `public_keys`, `require_supplied_keys` and
`require_key_id` arguments to `verify_export`.

Every failure carries an actionable next step
via `agledger.verify.suggestion(code)`. The dump verifier emits the same
canonical `FailureCode` taxonomy as the TypeScript `@agledger/verify` and is held
to the same shared conformance corpus, so the two agree on every vector of the shared conformance corpus.

## Offline Org-Read Log Verification

Every read an org admin makes of another party's Record is a leaf of a
per-org RFC 9162 Merkle tree, under tree heads the Server signs. The API
serves the leaves (`GET /v1/audit/org-reads`), the tree heads
(`GET /v1/audit/org-reads/checkpoints`) and inclusion proofs against them, and
`agledger.verify` checks all three offline. A tree head carries no key of its
own, so pass the `GET /v1/verification-keys` document as `public_keys` and pin
it with `trust_anchors`:

```python
import os

from agledger import AgledgerClient
from agledger.verify import verify_org_read_checkpoint, verify_org_read_log, verify_org_read_proof

client = AgledgerClient(api_key=os.environ["AGLEDGER_API_KEY"], base_url=os.environ["AGLEDGER_API_URL"])
PIN = "sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"
keys = client.verification_keys.list()
reads = client.audit.org_reads_checkpoints

heads = reads.list()
leaves = reads.list_reads(limit=200)

if heads.data:  # empty until the Server signs its first tree head
    head = heads.data[0]
    r = verify_org_read_checkpoint(head, public_keys=keys, trust_anchors=[PIN])
    print(r.verdict, r.checkpoint.state)  # trusted verified

    leaf = next((row for row in leaves.data if row.leaf_index < head.tree_size), None)
    if leaf is not None:
        proof = reads.proof(head.id, leaf.leaf_index)
        r = verify_org_read_proof(proof, head, leaf, public_keys=keys, trust_anchors=[PIN])
        print(r.verdict, r.inclusion)  # trusted included

r = verify_org_read_log(leaves, heads, public_keys=keys, trust_anchors=[PIN])
print(r.verdict, r.held_to.by, r.held_to.tree_size)  # trusted signed_checkpoint <its tree size>
```

The readers take the client's typed responses as they are, or the JSON the
Server served, parsed:

```python
import json
from typing import Any

from agledger.verify import verify_org_read_checkpoint


def load(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


r = verify_org_read_checkpoint(
    load("checkpoint.json"),
    public_keys=load("verification-keys.json"),
    trust_anchors=["sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"],
)
print(r.verdict)  # trusted
```

- **A tree head** (`verify_org_read_checkpoint`): its signed claim is held to
  the tree size, root, org, log, key id and `checkpointAt` served beside it
  (`TENANT_CHECKPOINT_CLAIM_MISMATCH`), and its signature to the key
  `public_keys` gives, walked from `trust_anchors` with `distrusted_keys`
  applied, inside the key's window at `checkpointAt`.
- **An inclusion proof** (`verify_org_read_proof`): the proof is held to its
  tree head and its audit path walked from the leaf to the signed root
  (`TENANT_READ_PROOF_INVALID`). A row of `GET /v1/audit/org-reads` places its
  leaf hash in the tree; the listing serves no envelope, so its other columns
  are bound to nothing signed (`result.leaf.fields_bound` is false). A dump's
  `org_admin_reads` row carries the envelope: its leaf hash is recomputed from
  the bytes and its columns are held to its signed claim. Its `read_at` is
  stamped when the row is written, after the claim was signed (seconds after,
  on a large batch read), so it is held to be no more than 300 seconds before
  the signed `iat` (`READ_LOG_STAMP_SKEW_SECONDS`), as a whole dump holds its
  rows and tree heads. A leaf's `signature` reads `failed` only when it was
  computed and did not hold, and `not_checked` when the leaf failed before
  it. With no leaf, the
  proof's own `leafHash` is walked.
- **A walk** (`verify_org_read_log`): pages or rows of both listings, in any
  order. The root of every tree head the leaves reach from index 0 is
  recomputed and held to its signed root (`TENANT_CHECKPOINT_ROOT_MISMATCH`);
  `held_to` names the largest tree head that holds the leaves, and the leaves
  after it that only the listing holds.
- **A witness co-signature**: `cosigner_keys` maps each `witnessKeyId` to the
  witness's public key (base64 SPKI DER; or a list of `OrgReadCosignerKey`),
  and the co-signature is verified over the tree head's envelope bytes, read
  as hex or base64 (ECDSA as raw `r||s` or DER). Take those keys from the
  witness: the Server stores the witness fields as given. One that does not
  verify fails `TENANT_CHECKPOINT_COSIGNATURE_INVALID`, and
  `require_cosignature=True` fails a tree head without one.

`org_read_document_kind(value)` names which of these documents a value is.
Results read `verdict` as every verifier here does, and `to_json()` gives
`@agledger/verify-core`'s shape, field for field. On the command line:

```bash
PIN=sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e
agledger-verify checkpoint.json --keys verification-keys.json --trust-anchor "$PIN"
agledger-verify checkpoint.json --keys verification-keys.json --trust-anchor "$PIN" \
  --proof proof.json --leaf entry.json
agledger-verify org-reads.json checkpoints.json --keys verification-keys.json --trust-anchor "$PIN"
# WITNESS_KEY: the witness's public key, base64 SPKI DER, taken from the witness
agledger-verify checkpoint.json --keys verification-keys.json --trust-anchor "$PIN" \
  --cosign-key "auditor-1=$WITNESS_KEY" --require-cosignature
```

`--leaf` takes a row of `GET /v1/audit/org-reads`, a page holding the row at
the proof's index, or a dump's `org_admin_reads` row as JSON. The exit codes
are the ones every other input takes, and `-f json` prints the result with its
`kind` (`org-read-checkpoint`, `org-read-proof` or `org-read-log`).

## SCITT / SCRAPI

Register Signed Statements with the Transparency Service and retrieve Transparent
Statements (Signed Statement + Receipt(s)):

```python
registration = client.scitt.entries.register(signed_statement)
# registration.receipt: COSE_Sign1 Merkle inclusion proof per
# draft-ietf-cose-merkle-tree-proofs-18
# registration.entry_id: the entry the Server created, read from the response's
# Location header (None only if something between you and the Server removed it)

if registration.entry_id is not None:
    transparent = client.scitt.entries.get(registration.entry_id)
    # Transparent Statement: Signed Statement with one or more Receipts embedded

keys = client.scitt.keys.list()
# COSE_KeySet of the Transparency Service's signing keys (ML-DSA by default,
# ES384 on a FIPS host)
```

Wire format is binary `application/cose`. The Server's own errors here are RFC
9290 CBOR problem details, which the client decodes with no extra installed:
`detail`, `title` and `type` on the error are the Server's, and the bytes stay on
`raw_body`. They carry no code (`code` is `"unknown"`), so branch on `type`. A
request refused before the
handler, such as a malformed entry id, is answered in JSON and maps like any
other error, `code` and `detail` included.

## Predicate Schemas

Fetch the canonical JSON Schemas for each predicate kind (record-state,
settlement-signal, vault-checkpoint, schema-event, org-read,
counter-attestation, federation-projection):

```python
kinds = client.predicates.list()
schema = client.predicates.get("settlement-signal")
```

## Attestation Export

Pull a Record's chain as a tagged COSE_Sign1 stream or a sigstore-bundle v0.3.2
projection for Rekor / in-toto / sigstore-policy-controller ingest:

```python
cose_sequence = client.records.get_attestation(record_id)
# application/cose-sequence bytes (tagged COSE_Sign1 stream)

bundle = client.records.get_attestation_bundle(record_id)
# sigstore-bundle v0.3.2 projection
```

## Vault Checkpoints

The Server periodically writes per-record signed Merkle anchors, letting an
auditor detect removed or rewritten chain entries offline. Listing them takes an org admin key:

```python
import os
import sys

from agledger import AgledgerClient

admin = AgledgerClient(
    api_key=os.environ["AGLEDGER_ADMIN_API_KEY"],
    base_url=os.environ["AGLEDGER_API_URL"],
)
record_id = sys.argv[1]  # the id of a Record

checkpoints = admin.audit.vault_checkpoints.list(record_id=record_id)
```

## Permits

A permit is a Record of a Type whose lifecycle is `permit`: an action proposed
before it runs, an approver's signed decision on it, and each use of the
approval. The agent in front of the action (a gateway, a tool wrapper) creates
the permit and names the party that asked; an approver that is neither of them
approves or denies it; the creating agent redeems it just before the action
runs. Every step is a signed entry on the permit's chain. Permits need
AGLedger Server 4.2.0 or later.

```python
import os

from agledger import AgledgerClient, action_digest

base_url = os.environ["AGLEDGER_API_URL"]
checker = AgledgerClient(api_key=os.environ["AGLEDGER_CHECKER_KEY"], base_url=base_url)  # scope profile agent-checker
approver = AgledgerClient(api_key=os.environ["AGLEDGER_APPROVER_KEY"], base_url=base_url)  # scope profile agent-approver

criteria = {
    "action": "payments.refund",
    "target": "order:4711",
    "parameters": {"amountMinor": 12500, "currency": "EUR"},
    "reason": "Goods returned undamaged",
}

# 1. Propose the action. `requested_by` is the party the checker authenticated.
permit = checker.records.create(
    type="permit-generic-v1",
    requested_by={"subject": "user:alice@example.com", "issuer": "https://idp.example.com"},
    criteria=criteria,
)
print(permit.status, permit.awaiting_actor)  # PENDING_APPROVAL approver

# 2. The approver reads its queue and decides.
queue = approver.records.search(awaiting_actor="approver")
print([waiting.id for waiting in queue.data])
approver.records.approve(permit.id, "Return confirmed by the warehouse")
# or: approver.records.deny(permit.id, "Out of policy")

# 3. Just before the action runs, use the approval. `request_id` names this
#    use: sending the same one again returns the same answer (`replayed`).
use = checker.records.redeem(
    permit.id,
    action_digest=action_digest(criteria),
    request_id="refund-4711-attempt-1",
)
print(use.redemption_number, use.redemptions_remaining, use.status)  # 1 0 REDEEMED
```

`action_digest(criteria)` is the SHA-256, in lowercase hex, of the RFC 8785
canonical form of `criteria`, which is what the Server stores as the permit's
`action_digest`. Compute it from the action you are about to run: a redeem whose
digest differs from the approved one is refused, so an approval covers exactly
the action the approver read. JSON numbers are read as doubles, so an `int` that no
double is to the digits it is written in, such as `2**53 + 1`, raises `ValueError`
naming the member, as the Server refuses it on create: send digits that must all
be kept as a string. Two keys sent under one member name, such as `1` and
`"1"`, raise `ValueError` too. `records.search(action_digest=..., status="APPROVED")`
finds an approval that already covers an action.

A permit Type declares `approval`: how long a request waits for a decision
(`pendingTtlSeconds`), how long an approval lasts (`approvedTtlSeconds`) and
how many uses it allows (`maxRedemptions`). A request or approval that runs out
of time reads `EXPIRED`. `records.revoke(id, reason)` ends a pending or approved
permit early, from the agent that created it or from an approver. `next_actions`
on a permit lists the calls its current status allows the caller.

`records.get_permit_evidence(id)` returns the whole story in one read: the exact
action, who asked, who decided and when, every use, and named checks over the
signed chain (`overall` is `consistent` when every one passed). It needs
`audit:read`, as an admin key has. The same checks run offline over the permit's
audit export, with the `[verify]` extra:

```bash
pip install 'agledger[verify]'
```

```python
import os
import sys

from agledger import AgledgerClient
from agledger.verify import verify_permit_evidence

permit_id = sys.argv[1]
admin = AgledgerClient(api_key=os.environ["AGLEDGER_ADMIN_API_KEY"], base_url=os.environ["AGLEDGER_API_URL"])

print(admin.records.get_permit_evidence(permit_id).overall)

exported = admin.records.get_audit_export(permit_id)
# Takes verify_export's options. Pin the Server's key, and give the entry count you hold for
# this record from the Server, not the export's own: 3 for a permit approved and used once.
evidence = verify_permit_evidence(
    exported,
    trust_anchors=["sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"],
    expected_entry_count=3,
)
if evidence is not None:  # None when the export is not a permit's
    print(evidence.verdict, evidence.overall, evidence.status)
    print(evidence.decision.outcome, len(evidence.redemptions))
    for check in evidence.checks:
        print(check.name, check.outcome, check.detail)
```

Report `evidence.verdict` and `evidence.valid` for a permit's export, in place of
the chain's own (`evidence.chain`). The verdict is `failed` when any check fails,
on a chain whose signatures verify under your pin too, and the chain's verdict
otherwise. `overall` is `consistent`, `inconsistent` (`failed_checks` names what
failed) or `unproven`: a pin that is not met reads `unanchored` and `unproven`,
with `chain_intact` at `outcome` `not_established`.

`evidence.tail` says whether something holds the export's last entry: an
`expected_entry_count` the export meets, on a chain that verifies. A signed
checkpoint shows the chain was at least that long, not that it ends there.
`status` is set when the tail is `pinned` or an entry ended the permit (denied,
revoked, expired, or redeemed for the last time). A chain cut from its end
still verifies entry by entry, so otherwise `status` is `None` and
`last_entry_status` is the last one the export holds. Both are `None` on a
chain that does not verify. `agledger-verify permit-export.json` prints the same evidence.

An API gateway can ask the Server whether a request needs an approval before
forwarding it. Which requests it holds is the org's gate policy:
`admin.get_gate_policy()` and `admin.set_gate_policy(routes=[...])`, an ordered
list in which the first matching route names the permit Type its approval is
asked under. A request no route matches is forwarded with nothing recorded.

The Server refuses a UUID in a JSON body that is not lowercase. The client sends
identifier fields (`principal_agent_id`, `ids`, `completion_id` and the like) in
lowercase whatever you pass; `criteria`, `metadata` and every other value of
yours goes out as given.

## Record Lifecycle

| Status | Can move to |
|---|---|
| `CREATED` | `ACTIVE`, `PROPOSED`, `REJECTED` (the performer declined), `CANCELLED`, `EXPIRED` |
| `PROPOSED` | `CREATED` (the performer accepted), `REJECTED`, `CANCELLED`, `EXPIRED` |
| `ACTIVE` | `PROCESSING`, `REJECTED` (the performer declined), `CANCELLED`, `EXPIRED` |
| `PROCESSING` | `FULFILLED`, `FAILED`, `ACTIVE`, `CANCELLED`, `EXPIRED` |
| `FAILED` | `REVISION_REQUESTED`, `DISPUTED`, `FULFILLED`, `CANCELLED` |
| `REVISION_REQUESTED` | `PROCESSING` (resubmitted), `ACTIVE`, `REJECTED`, `CANCELLED`, `EXPIRED` |
| `FULFILLED`, `REMEDIATED` | `DISPUTED`, `FAILED` |
| `DISPUTED` | `FULFILLED`, `FAILED`, `REMEDIATED` |
| `PENDING_APPROVAL` (a permit awaiting its approver) | `APPROVED`, `DENIED`, `REVOKED`, `EXPIRED` |
| `APPROVED` | `REDEEMED` (its last use), `REVOKED`, `EXPIRED` |
| `CANCELLED`, `EXPIRED`, `REJECTED`, `RECORDED`, `REDEEMED`, `DENIED`, `REVOKED` | none |

A given Record can reach fewer of these; its own `valid_transitions` is the
answer for that Record.

## Licensing

Running AGLedger in production requires a license. Get a [Developer Edition License Key](https://agledger.ai/register/), or read the terms at https://agledger.ai/license and the editions at https://agledger.ai/pricing.

## SDK License

Proprietary. Copyright (c) 2026 AGLedger LLC. All rights reserved.

AGLedger is a trademark of AGLedger LLC. All other trademarks are the property of their respective owners. Patent pending.
