"""``agledger-verify``: offline verifier for AGLedger audit chains.

Auto-detects the single positional argument:
  - a directory  -> full-vault NDJSON dump  -> load_dump + verify_dump
  - a file       -> a single /audit-export JSON document (object with
                    exportMetadata + entries), or the HTML export, read
                    from the JSON it embeds -> verify_export, and on a
                    permit's export the permit's evidence, which the result
                    is then judged by

The key-policy flags (``--keys``, ``--require-key-id``,
``--require-supplied-keys``) apply to an ``/audit-export`` file only; a dump
directory carries its own key registry and rejects them.

``--trust-anchor`` applies to both: the signed key statements the target
carries are walked from the pinned SPKI digest, and anything signed by a key
the walk does not reach fails. Without it the target is verified against keys
nobody pinned, and a pass is reported as UNANCHORED: it passes, and it is not a
trusted verdict, because a key written into the Server's database alone would
pass too.

Exit codes: 0 pass (trusted, or unanchored when no ``--trust-anchor`` was
given or it anchored no signature), 1 verification failure, 2 usage / IO
error, so a missing file or bad argument is never mistaken for a tamper
finding, 3 not anchored to a ``--trust-anchor`` given, and 4 could not verify:
nothing fails once the signatures this host refused to compute are set
aside. The flags, the refusals and their messages, the headlines and the
exit codes are ``@agledger/verify``'s; where a message quotes the JSON parser
or the library's own ``TypeError``, that part is Python's. No network calls
are made.
"""

from __future__ import annotations

import dataclasses
import errno
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from agledger._canonical_json import js_string
from agledger._version import SDK_VERSION
from agledger.verify.anchors import (
    AnchorDocumentInput,
    AnchorVerdict,
    anchor_object_key_of_path,
    js_json,
    js_number,
)
from agledger.verify.attestation import read_compliance_records
from agledger.verify.dump_anchors import DumpAnchorsReport
from agledger.verify.failures import suggestion
from agledger.verify.federation_wire import normalize_federation_key
from agledger.verify.html_export import embedded_audit_export_json, looks_like_html
from agledger.verify.key_statements import (
    KeyTrustReport,
    assert_not_pinned_and_distrusted,
    instant_ms,
    parse_distrusted_keys,
    parse_trust_anchors,
    pin_predates_detail,
)
from agledger.verify.loader import DumpLoadError, load_dump
from agledger.verify.permit_evidence import (
    PermitEvidence,
    PermitEvidenceActor,
    read_permit_evidence,
)
from agledger.verify.types import (
    AccountedEntry,
    Failure,
    Uncomputable,
    UnsealedKey,
    VerifyReport,
)
from agledger.verify.verify_dump import verify_dump
from agledger.verify.verify_export import (
    NOT_A_RECORD_EXPORT,
    AgentSignatureCounts,
    CheckApplicability,
    CheckpointEvidenceReport,
    EntryCount,
    EvidenceBindingCounts,
    ReceiptCounts,
    VerdictCap,
    VerifyExportResult,
    audit_vault_export_kind,
    build_agent_key_registry,
    uncomputable_note,
    unverifiable_detail,
    verify_export,
)

# Exit codes.
_EXIT_OK = 0
_EXIT_VERIFICATION_FAILED = 1
_EXIT_USAGE = 2
#: Nothing failed (or nothing that fails without the pin), but a --trust-anchor
#: was given and the run did not anchor to it. Not tampering evidence, and not
#: a pass: the pin the caller asked for was not met.
_EXIT_NOT_ANCHORED = 3
#: The input was read, and it would be valid had the signature checks this
#: host refused, under algorithms this build supports, verified: nothing was
#: refuted, and the signatures this host refused were not verified. Not
#: tampering evidence, and not a pass.
_EXIT_UNVERIFIABLE = 4


@dataclass
class ParsedArgs:
    """The parsed command line, as ``@agledger/verify``'s ``parseArgs`` gives it."""

    target: str | None = None
    """The first target named."""
    targets: list[str] = field(default_factory=list[str])
    """Every target named, in order: one dump directory or /audit-export file, or
    the page files of one export walk (or the directory that holds them)."""
    report_format: str = "text"
    show_help: bool = False
    show_version: bool = False
    keys: str | None = None
    require_key_id: str | None = None
    require_supplied_keys: bool = False
    agent_keys: str | None = None
    trust_anchors: list[str] = field(default_factory=list[str])
    """``--trust-anchor`` values, in the order given."""
    distrusted_keys: list[str] = field(default_factory=list[str])
    """``--distrusted-key`` values, one entry each, in the order given."""
    federation_keys: list[str] = field(default_factory=list[str])
    """``--federation-key`` values, ``<hubId>=<key>`` each, in the order given."""
    federation_key_histories: list[str] = field(default_factory=list[str])
    """``--federation-key-history`` paths, each a peer's key-history document."""
    allow_after_retirement: bool = False
    """``--allow-after-retirement``: accept and count a peer message signed after its key retired."""
    expected_entry_count: int | None = None
    """``--expected-entry-count``: the number of entries an /audit-export must hold, supplied out of band."""
    anchor_docs: list[str] = field(default_factory=list[str])
    """``--anchor-doc`` paths, each an anchor document file or a directory of them."""
    as_of: str | None = None
    """``--as-of``: when the dump, export or last page of a walk was read, RFC 3339."""
    acknowledgements: list[str] = field(default_factory=list[str])
    """``--acknowledgements`` paths, each a file or directory holding acknowledgements of lost history."""
    list_anchors: bool = False
    """``--list-anchors``: list every anchor document's line, those of other chains included."""
    checkpoints: list[str] = field(default_factory=list[str])
    """``--checkpoints`` paths, each a GET /v1/audit-vault/checkpoints page or an array of pages."""
    compliance_records: list[str] = field(default_factory=list[str])
    """``--compliance-record`` paths, each a compliance record response."""
    proof: str | None = None
    """``--proof``: an org-read inclusion proof, verified against the tree head given as the target."""
    leaf: str | None = None
    """``--leaf``: the org-read leaf the proof is walked from (a listing row, a dump row, or a page holding it)."""
    cosign_keys: list[str] = field(default_factory=list[str])
    """``--cosign-key`` values, ``<witnessKeyId>=<base64 SPKI>`` each, in the order given."""
    require_cosignature: bool = False
    """``--require-cosignature``: a tree head with no verified witness co-signature fails."""


class UsageError(Exception):
    """A command line ``parse_args`` refuses; the message is the CLI's."""


_PLURAL_DISTRUSTED = (
    "--distrusted-keys is now --distrusted-key, given once per key: "
    "--distrusted-key sha256:<hex>[@<RFC 3339 instant>]."
)


def parse_args(argv: Sequence[str]) -> ParsedArgs:
    """Parse the command line exactly as ``@agledger/verify`` does: whole flag
    names only, a flag's value is the next argument unless that starts with
    ``-``, and every refusal carries ``@agledger/verify``'s message. Raises
    :class:`UsageError`."""
    out = ParsedArgs()

    def entry_count(value: str) -> int:
        if not re.fullmatch(r"[0-9]+", value) or int(value) > 2**53 - 1:
            raise UsageError(f"--expected-entry-count must be a non-negative integer (got {value})")
        return int(value)

    def take_value(flag: str, nxt: str | None) -> str:
        if nxt is None or nxt.startswith("-"):
            raise UsageError(f"{flag} requires a value (got {nxt if nxt is not None else 'nothing'})")
        return nxt

    i = 0
    while i < len(argv):
        arg = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if not arg:
            pass
        elif arg in ("--help", "-h"):
            out.show_help = True
        elif arg in ("--version", "-V"):
            out.show_version = True
        elif arg in ("--report-format", "-f"):
            if nxt not in ("json", "text"):
                raise UsageError(f'--report-format must be "json" or "text" (got {nxt if nxt is not None else "nothing"})')
            out.report_format = nxt
            i += 1
        elif arg.startswith("--report-format="):
            value = arg[len("--report-format=") :]
            if value not in ("json", "text"):
                raise UsageError(f'--report-format must be "json" or "text" (got {value})')
            out.report_format = value
        elif arg in ("--keys", "-k"):
            out.keys = take_value("--keys", nxt)
            i += 1
        elif arg.startswith("--keys="):
            out.keys = arg[len("--keys=") :]
            if not out.keys:
                raise UsageError("--keys requires a value")
        elif arg == "--require-key-id":
            out.require_key_id = take_value("--require-key-id", nxt)
            i += 1
        elif arg.startswith("--require-key-id="):
            out.require_key_id = arg[len("--require-key-id=") :]
            if not out.require_key_id:
                raise UsageError("--require-key-id requires a value")
        elif arg == "--agent-keys":
            out.agent_keys = take_value("--agent-keys", nxt)
            i += 1
        elif arg.startswith("--agent-keys="):
            out.agent_keys = arg[len("--agent-keys=") :]
            if not out.agent_keys:
                raise UsageError("--agent-keys requires a value")
        elif arg == "--trust-anchor":
            out.trust_anchors.append(take_value("--trust-anchor", nxt))
            i += 1
        elif arg.startswith("--trust-anchor="):
            value = arg[len("--trust-anchor=") :]
            if not value:
                raise UsageError("--trust-anchor requires a value")
            out.trust_anchors.append(value)
        elif arg == "--distrusted-key":
            out.distrusted_keys.append(take_value("--distrusted-key", nxt))
            i += 1
        elif arg.startswith("--distrusted-key="):
            value = arg[len("--distrusted-key=") :]
            if not value:
                raise UsageError("--distrusted-key requires a value")
            out.distrusted_keys.append(value)
        elif arg == "--distrusted-keys" or arg.startswith("--distrusted-keys="):
            raise UsageError(_PLURAL_DISTRUSTED)
        elif arg == "--federation-key-history":
            out.federation_key_histories.append(take_value("--federation-key-history", nxt))
            i += 1
        elif arg.startswith("--federation-key-history="):
            value = arg[len("--federation-key-history=") :]
            if not value:
                raise UsageError("--federation-key-history requires a value")
            out.federation_key_histories.append(value)
        elif arg == "--federation-key":
            out.federation_keys.append(take_value("--federation-key", nxt))
            i += 1
        elif arg.startswith("--federation-key="):
            value = arg[len("--federation-key=") :]
            if not value:
                raise UsageError("--federation-key requires a value")
            out.federation_keys.append(value)
        elif arg == "--allow-after-retirement":
            out.allow_after_retirement = True
        elif arg == "--expected-entry-count":
            out.expected_entry_count = entry_count(take_value("--expected-entry-count", nxt))
            i += 1
        elif arg.startswith("--expected-entry-count="):
            out.expected_entry_count = entry_count(arg[len("--expected-entry-count=") :])
        elif arg == "--list-anchors":
            out.list_anchors = True
        elif arg in ("--anchor-doc", "--as-of", "--compliance-record", "--checkpoints", "--acknowledgements") or arg.startswith(
            ("--anchor-doc=", "--as-of=", "--compliance-record=", "--checkpoints=", "--acknowledgements=")
        ):
            name, eq, inline = arg.partition("=")
            if eq:
                value = inline
            else:
                value = take_value(name, nxt)
                i += 1
            if not value:
                raise UsageError(f"{name} requires a value")
            if name == "--anchor-doc":
                out.anchor_docs.append(value)
            elif name == "--as-of":
                out.as_of = value
            elif name == "--checkpoints":
                out.checkpoints.append(value)
            elif name == "--acknowledgements":
                out.acknowledgements.append(value)
            else:
                out.compliance_records.append(value)
        elif arg in ("--proof", "--leaf", "--cosign-key") or arg.startswith(("--proof=", "--leaf=", "--cosign-key=")):
            name, eq, inline = arg.partition("=")
            if eq:
                value = inline
            else:
                value = take_value(name, nxt)
                i += 1
            if not value:
                raise UsageError(f"{name} requires a value")
            if name == "--proof":
                out.proof = value
            elif name == "--leaf":
                out.leaf = value
            else:
                out.cosign_keys.append(value)
        elif arg == "--require-cosignature":
            out.require_cosignature = True
        elif arg == "--require-supplied-keys":
            out.require_supplied_keys = True
        elif arg == "--require-out-of-band-keys":
            raise UsageError(
                "--require-out-of-band-keys is now --require-supplied-keys: a key fetched from the "
                "Server is supplied, not independent of it. Pin --trust-anchor for that."
            )
        elif arg.startswith("-"):
            raise UsageError(f"Unknown flag: {arg}")
        else:
            out.targets.append(arg)
            if out.target is None:
                out.target = arg
        i += 1
    return out


HELP_TEXT = """agledger-verify: offline verifier for AGLedger audit chains

Usage:
  agledger-verify <target>... [--trust-anchor sha256:<hex>]...
                  [--distrusted-key sha256:<hex>[@<instant>]]...
                  [--agent-keys <file>]
                  [--federation-key <hubId>=<key>]...
                  [--federation-key-history <file>]...
                  [--allow-after-retirement]
                  [--expected-entry-count <n>]
                  [--anchor-doc <file|dir>]... [--as-of <instant>]
                  [--acknowledgements <file|dir>]... [--list-anchors]
                  [--checkpoints <file>]...
                  [--compliance-record <file>]...
                  [--report-format text|json]
                  [--keys <file>] [--require-key-id <id>]
                  [--require-supplied-keys]
  agledger-verify <checkpoint.json> --keys <file> [--trust-anchor sha256:<hex>]...
                  [--proof <proof.json> [--leaf <entry.json>]]
                  [--cosign-key <witnessKeyId>=<key>]... [--require-cosignature]
  agledger-verify <org-reads.json>... <checkpoints.json>... --keys <file>
                  [--trust-anchor sha256:<hex>]...

<target> is auto-detected:
  - a directory: a full-vault NDJSON dump (audit_vault.ndjson + the five
    companion files) verified with the full-installation dump verifier.
  - a file: a single /audit-export document (object with exportMetadata +
    entries) verified with the per-record export verifier. The HTML export
    (?format=html) is read from the JSON it embeds.
  - the pages of a walk of GET /v1/audit-vault/export (the bulk export) or
    GET /v1/audit-vault/schema-chain/export: one or more page files, JSON or
    NDJSON (?format=ndjson), or a directory holding them and no
    audit_vault.ndjson. A walk is the pages of one query, the last with a
    null nextCursor; save each page to its own file. The pages are put in
    walk order whatever the files are named or the order they are given in
    (see below).
  - the org-read log, as GET /v1/audit/org-reads and its checkpoints serve
    it (see "The org-read log" below).
Several targets are read only as the pages of one walk. Record exports and
dumps are verified one per run; a run given several of them, or a mix, is
exit 2 naming every target it refuses and every one that is missing.

A walk is verified chain by chain, each chain as a per-record export of its
entries would be, with the keys every page carries merged; bytes that differ
between pages under one id fail EXPORT_PAGE_CONFLICT. A chain the walk holds
from position 1 to the end of the walk gets the full verdict. A chain it
holds from a later position (a from filter, or a walk begun past its first
page), one in a walk that stops before its end (a last page with a
nextCursor, a held-back page, pages missing or from another query), and
every chain of a query with a to bound, is held in part: its entries and
links are verified and it reads VERIFIED, NOT ANCHORED at best.

Each page from Server 4.0.0 states the cursor it was requested with
(exportMetadata.cursor: null on the first page, page N's nextCursor on page
N+1), and pages that all state it are put in walk order by it. Pages that
state none (a Server before 4.0.0) are put in walk order by what they hold
(entry id on the bulk export, chain position on the schema chain; a page
with no entry, as a held-back retry can be, after the page whose nextCursor
it carries). The walk line says whether the walk ends at a null nextCursor
and holds together up to it: the first page requested with no cursor, each
later one with the nextCursor of the page before it, no page overlapping
another, no chain starting above position 1 on a walk with no from bound.
One that does not reads VERIFIED, NOT ANCHORED at best, whatever holds its
chains, and each reason is listed. The cursors are unsigned: a page removed
with every cursor rewritten to hide it shows where something signed names
what it held: a chain that starts above position 1, a gap inside a chain,
or a --checkpoints listing or --anchor-doc document of a chain the walk
holds no entry of. On a bulk walk such a checkpoint is held to the walk's
query (the chain set line): inside it and signed before the read, it fails
CHECKPOINT_ROW_MISSING or ANCHOR_CHAIN_CUT; outside it (another org's or
record's chain, a schema chain) it is not compared; one the walk cannot
place either way holds it at VERIFIED, NOT ANCHORED. The schema
chain is also held to the org id its entries sign and to the checkpoint key
derived from it, and a whole walk to its first page's total and checkpoint.
Each page states when the Server read it (exportMetadata.exportDate): a
batched entry served on a page without its inclusion proof reads as waiting
for its batch head when written within 300 seconds before that page's read
time, and fails BATCH_UNATTESTED when written earlier. A schema-chain row's
payload key that its statement does not sign and the Server does not write
unsigned fails CHAIN_PAYLOAD_BINDING_MISMATCH; the unsigned ones are listed
in a note. The verdict is the worst chain's. A walk that holds no entries is
exit 2 (EMPTY_WALK).

A result that would read trusted with nothing failed reads VERIFIED, NOT
ANCHORED when something given cannot be judged without more input; the
report lists each reason under "not anchored because" (JSON capped):
walk_not_read_to_end, chain_set_undecided, or read_time_not_given (an
anchor or listed checkpoint above the last entry held, with no --as-of).

The org-read log (every read an org admin makes of another party's record,
a leaf of a per-org RFC 9162 Merkle tree under signed tree heads):
  - one tree head (an item of GET /v1/audit/org-reads/checkpoints, or the
    POST .../checkpoints/{id}/cosign response): its signed claim is held to
    the tree size, root, org, log, key id and checkpointAt served beside it,
    and its signature to the key --keys gives, walked from --trust-anchor,
    inside the key's window at checkpointAt.
  - with --proof (GET .../checkpoints/{id}/proof?leaf=<n>): the proof is
    held to that tree head, and its audit path walked from the leaf to the
    signed root. --leaf names the leaf: a row of GET /v1/audit/org-reads (or a
    page holding the row at the proof's index), whose leaf hash is placed in
    the tree and whose other columns are bound to nothing signed, since the
    listing serves no envelope; or a dump's org_admin_reads row as JSON, whose
    leaf hash is recomputed from its envelope bytes and whose columns are held
    to its signed claim. Without --leaf the proof's own leafHash is walked.
  - pages of GET /v1/audit/org-reads and of .../checkpoints, any number, in
    any order: the root of every tree head the leaves reach from index 0 is
    recomputed and held to its signed root, and the report names the largest
    tree head that holds the leaves and the leaves after it that only the
    listing holds.
A tree head carries no key of its own, so --keys (GET /v1/verification-keys)
is required. The exit codes are the ones below.

Options:
  --trust-anchor              SPKI digest of a vault key you hold or took out
                              of band, as sha256:<64 hex>. Repeatable. The
                              installer prints the first key's digest, and the
                              Server's signing-key-digest.js derives one from
                              any key. The signed key statements are walked
                              from the pins, and an entry, checkpoint or
                              read-log row signed by a key they do not reach
                              fails (CHAIN_SIGNING_KEY_UNANCHORED and its
                              checkpoint and read-log counterparts). Applies
                              to a dump directory, an /audit-export file, an
                              export walk and the org-read log.
  --distrusted-key            A key the operator distrusts, as in the Server's
                              VAULT_DISTRUSTED_KEYS: sha256:<64 hex>,
                              optionally @<RFC 3339 instant>. Repeat it once
                              per key. What such a key stored from the
                              instant on (or, with none, from its retirement)
                              counts for nothing in the walk. Requires
                              --trust-anchor. A dated entry may name a pinned
                              key: the pin then vouches for what the key
                              stored before the instant. On a dump, entries
                              it signed before a trusted key retired it are
                              listed as accounted for and do not fail. Where
                              an export lists a key retired at the instant the
                              Server distrusts it from (distrustedFrom),
                              earlier than its signed retirement, a run without
                              the same entry fails on that window, and the
                              finding names the --distrusted-key to confirm
                              with the Server's operator.
  --report-format, -f         Output format. Default: text.
  --federation-key            <hubId>=<key>: a peer Server's federation key,
                              as its operator gives it: ML-DSA-87 or ES384 as
                              base64 SPKI DER, or the Ed25519 key of a Server
                              before 4.0.0 (base64 SPKI DER, or base64 of the
                              raw 32 bytes). Repeat it once per peer.
                              A receiving Server seals each peer message it
                              accepts on the chain entry it writes
                              (payload.wire), as the peer signed it. Every
                              sealed message is held to its body hash and to
                              its entry; one from a hub given here also has
                              its signature re-verified under that key, which
                              checks what the peer asserted from this
                              Server's export alone. A failure is
                              CHAIN_FEDERATION_WIRE_INVALID. Applies to a dump
                              directory, an /audit-export file and an export
                              walk. Name a
                              hub twice to pin a second key no succession
                              links to the first: one listed linked: false, or
                              one its history does not list at all.
  --federation-key-history    Path to a peer's key history, the JSON its
                              GET /.well-known/agledger-federation-keys.json
                              serves (no auth). Repeatable. Needs a
                              --federation-key for the same hub: every key the
                              history links to that key through successions
                              both keys signed is trusted inside its window,
                              so entries sealed before the peer changed its
                              federation key verify. Each message is placed
                              by its signed wire.timestamp, never by the
                              unsigned createdAt, with 300 seconds allowed
                              at each edge of the window. One signed under a
                              key earlier than that before the key's
                              activation fails, and so does one signed later
                              than that after its retirement unless
                              --allow-after-retirement is given.
  --allow-after-retirement    A sealed peer message signed under a key after
                              that key's retirement fails by default. This
                              flag accepts it and counts it as after
                              retirement, for a peer that kept signing
                              briefly after rotating because its process had
                              not restarted. Applies to a dump directory, an
                              /audit-export file and an export walk.
  --agent-keys                Path to a JSON file holding the public keys of
                              agent certs (ML-DSA-87, ML-DSA-65 or P-384; Ed25519
                              for a cert issued before Server 4.0.0): a JWK, a list of JWKs, or a
                              {keys:[...]} JWK Set. An entry may wrap its key
                              as {publicKeyJwk:{...}}. Each is the
                              publicKeyJwk an agent sent at cert exchange (also
                              the cnf.jwk claim in its certJws). An entry whose
                              sealed agent signature names one of them by
                              thumbprint has that signature re-verified
                              offline, and fails CHAIN_AGENT_SIGNATURE_INVALID
                              if it does not verify. Applies to a dump
                              directory (added to the cert keys the dump
                              itself signs), an /audit-export file and an
                              export walk.
  --keys, -k                  Path to a JSON file holding supplied public
                              keys, for an /audit-export file, an export
                              walk or the org-read log. Accepts a
                              {keyId: SPKI-DER-base64} map, a
                              [{keyId, publicKey, ...}] list, or the raw
                              GET /v1/verification-keys response envelope
                              (the .data array is unwrapped automatically, and
                              the key statements it carries are walked with
                              the export's). Merged over any keys embedded in
                              the export.
  --require-key-id            Require every entry to reference this keyId.
                              Rejects otherwise-valid exports signed by a
                              retired or unexpected key.
  --expected-entry-count <n>  The number of entries the /audit-export must
                              hold, taken out of band (the record's entry
                              count from the Server or an earlier export).
                              The counts an export states about itself are
                              unsigned, so a chain cut from the end with
                              them deleted verifies; with this flag it fails
                              CHAIN_POSITION_GAP. /audit-export files and
                              schema-chain walks.
  --anchor-doc <file|dir>     An anchor document from the Server's anchor
                              bucket, or a directory of them, walked for
                              .json files (aws s3 cp --recursive of
                              s3://<bucket>/vault-anchors/ gives one).
                              Repeatable. The checkpoint each document signs
                              is compared with its chain when its signature
                              verifies under the artifact's keys, with its
                              signed iat inside the key's window (300 seconds
                              of skew at each edge). A document above the
                              last entry fails ANCHOR_CHAIN_CUT, one whose tip
                              is not the entry at its position fails
                              ANCHOR_CHAIN_REWRITTEN, and two documents at one
                              position over different tips fail ANCHOR_FORK,
                              unless a verified acknowledgement of lost
                              history (a RESTORE_EPOCH entry on the
                              platform-ops chain, signed after the anchor)
                              covers it. Every other document is listed as
                              not comparable with its reason and changes no
                              verdict; those of other chains are counted on
                              one line (--list-anchors lists each). Anchors
                              are judged through --as-of less one second,
                              else the artifact's own read time (an export's
                              anchorsJudgedThroughIat, a walk's latest page
                              read time), which is unsigned: an anchor above
                              the last entry held that is set aside on it, or
                              with no read time, reads VERIFIED, NOT ANCHORED
                              at best until --as-of is given. A walk judges a
                              chain it holds in part only at the positions it
                              holds (chain_held_in_part), reads
                              acknowledgements from the platform-ops chain
                              when it holds that chain whole, and holds a
                              document of a chain it holds no entry of to its
                              query. A directory that holds no .json file is
                              exit 2. The
                              bucket key a document was stored under is read
                              from its path, and the document must name it. A
                              plain sync copies the current version of each
                              key; fetch every object version to see a fork.
                              A path that cannot be read, or a file that is
                              not JSON, is exit 2.
  --as-of <instant>           When you read the dump, the /audit-export, or
                              the last page of a walk, as RFC 3339. Anchors
                              and listed checkpoints signed after it are
                              listed and not judged; one signed before it
                              above a chain's last entry fails unless an
                              acknowledgement accounts for it. It takes
                              precedence over the read time the artifact
                              states about itself, which is unsigned; without
                              it, such an anchor holds the result at
                              VERIFIED, NOT ANCHORED (read_time_not_given). A
                              time
                              earlier than the signed iat of an entry the
                              artifact holds is exit 2, naming the entry. On
                              an export walk, a page that states its own
                              exportMetadata.exportDate dates its batched
                              entries by it, and --as-of dates the pages
                              that state none (a Server before 4.0.0 serves
                              those). A batched entry with no
                              inclusion proof on such a page, written within
                              300 seconds before it, reads as waiting for its
                              batch head; with neither, every such entry
                              fails BATCH_UNATTESTED, and the report lists
                              them. A schema-chain page that states no read
                              time is dated by the pages' checkpoint blocks
                              when --as-of is not given.
  --acknowledgements <file|dir>
                              Acknowledgements of lost history the artifact
                              does not carry: a record export (its
                              checkpointEvidence.acknowledgedRewinds, for a
                              record the rewind covers), the pages of a bulk
                              export walk under a platform key (the
                              RESTORE_EPOCH entries of its platform-ops
                              chain), or a JSON array of acknowledgedRewinds
                              items; a directory is read for .json files.
                              Repeatable. Each is verified from its own
                              envelope, as an export's own are, and only its
                              signed coveredFindings are read, and each is
                              counted once beside those the artifact carries
                              (a bulk page from Server 4.0.0 carries the ones
                              naming its chains). A GET /v1/admin/vault/rewind
                              response carries no signed entry and is exit 2.
                              /audit-export files and export walks.
  --list-anchors              List every anchor document's line, those of
                              chains other than the artifact's included.
  --checkpoints <file>        A page of GET /v1/audit-vault/checkpoints, or a
                              JSON array of its pages. Repeatable. Export
                              walks only. Each signed checkpoint filed under a
                              chain the walk holds is verified (claim, key,
                              signature, key window) and held to the entry at
                              its position: a different payloadHash fails
                              CHECKPOINT_HASH_MISMATCH, and one signed before
                              the walk's read time above the last entry of a
                              chain the walk holds to its tip fails
                              CHECKPOINT_ROW_MISSING. One of a chain the walk
                              holds no entry of is held to the walk's query
                              (see the walk paragraph above). A
                              walk verifies each chain through the last
                              position it holds; a checkpoint of that position
                              holds the chain's end there, and a chain held
                              from position 1 to it is whole through it.
  --compliance-record <file>  A compliance record as GET /v1/records/{id}/
                              compliance-records/{complianceRecordId} serves
                              it, an array of them, or the list response.
                              Repeatable. Each is bound by its id to the
                              COMPLIANCE_ATTESTATION entry that names it: its
                              attestation must hash (SHA-256 over RFC 8785) to
                              the contentHash the entry signs
                              (CONTENT_HASH_MISMATCH), and its fields must be
                              the signed ones (CONTENT_FIELD_DRIFT). A record
                              of this record that no entry names fails
                              CONTENT_ROW_UNSIGNED. /audit-export files only.
  --proof <file>              An org-read inclusion proof, verified against
                              the tree head given as the target.
  --leaf <file>               The org-read leaf the --proof is walked from: a
                              row of GET /v1/audit/org-reads, a page of them,
                              or a dump's org_admin_reads row as JSON.
  --cosign-key <id>=<key>     A witness's public key for the witnessKeyId a
                              tree head carries, as base64 SPKI DER (Ed25519,
                              ECDSA P-256 or P-384, or ML-DSA). Repeatable.
                              The co-signature is verified over the tree
                              head's envelope bytes (the decoded
                              coseSign1Base64), read as hex or base64; ECDSA
                              as raw r||s or DER. One that does not verify
                              fails TENANT_CHECKPOINT_COSIGNATURE_INVALID.
  --require-cosignature       A tree head without a co-signature verified
                              under a --cosign-key fails
                              TENANT_CHECKPOINT_COSIGNATURE_INVALID.
  --require-supplied-keys     Refuse keys embedded in the export: an entry
                              whose only key is the export's own fails. This
                              says where a key came from, not that it is
                              trusted; pin --trust-anchor for that.
  --version, -V               Print this verifier's version.
  --help, -h                  Show this help.

Without --trust-anchor no key is anchored. Every key is taken from the
artifact itself (the dump's signing keys, the export's embedded keys, or
keys fetched from the same Server), and a key added to the Server alone
would verify. Such a run still finds tampering and still exits
0 when nothing fails, but it reports VERIFIED, NOT ANCHORED (JSON verdict
"unanchored"), never a trusted verdict. Ask the operator for the digest of a
vault key: the installer prints it, and signing-key-digest.js derives it.

The key-policy flags (--keys, --require-key-id, --require-supplied-keys)
apply to /audit-export files and export walks; a dump directory carries its
own signed key history and rejects them.

A dump not scoped to one org carries the cert keys itself: each
EPHEMERAL_CERT_ISSUED entry on the platform-ops chain signs its cert's
publicKeyJwk, and a key is used once that chain has
verified clean. An org-scoped dump leaves the platform-ops chain out, and a
per-record /audit-export carries no cert keys, so for those pass --agent-keys.
Where no key is at hand the agent-signature check reports "not checked" and
changes no verdict.

A dump directory must contain:
  audit_vault.ndjson
  vault_checkpoints.ndjson
  vault_signing_keys.ndjson
  vault_key_statements.ndjson
  org_admin_reads.ndjson
  org_admin_reads_checkpoints.ndjson

A dump from a Server that signs entries in batches also carries, and the
verifier reads when present:
  vault_batch_heads.ndjson
  vault_batch_leaves.ndjson
An entry signed that way is verified through its leaf and the signed head the
leaf names. One written after the newest head has no leaf yet: it is reported
as not yet covered, and is not counted as verified.

A dump from a Server that has retired an Ed25519, ES256 or ES384 vault key
from a process that signs with ML-DSA also carries, and the verifier reads
when present:
  vault_history_seals.ndjson
  vault_history_seal_leaves.ndjson
With a --trust-anchor that reaches an ML-DSA key (pin the newest ML-DSA key,
and a key retired with force as well: a forced retirement voids every edge out
of its key), every entry and checkpoint such a key signed is held to the seal
an ML-DSA key signed at its retirement: at or below its chain's sealed tip,
and the sealed tip is the entry the chain holds. A key no seal covers leaves
its entries valid but unsealed, and the verdict reads VERIFIED, NOT ANCHORED.

Exit codes:
  0  verified, no failures (read the verdict: trusted with a --trust-anchor,
     unanchored without one)
  1  verification FAILED (the chain, log, or key statements do not hold up)
  2  no verdict (input missing, unreadable, or malformed, or an export walk
     that holds no entries)
  3  NOT ANCHORED: a --trust-anchor was given and nothing anchored to it
     (nothing fails without the pin, but the pin was not met: an artifact
     from another Server, or a forged one carrying its own keys, ends here),
     or the pin is an Ed25519, ES256 or ES384 key from before the Server moved
     to ML-DSA, and everything verifies once the ML-DSA key it handed over to
     is pinned as well (the findings that follow from the old pin are listed,
     and none is evidence of tampering: confirm the current pin with the
     operator and run again with it), or entries rest on an Ed25519, ES256 or
     ES384 key no history seal covers, or an export walk holds a chain only
     in part or a chain whose entries all still wait for their batch head
     (the report lists each such chain and why), or a result is held
     at not anchored for a reason it lists under "not anchored because" (a
     walk not read to its end, a chain set it cannot place, an anchor above
     the last entry held with no --as-of)
  4  COULD NOT VERIFY: the input was read, this host refused to compute
     some of its signatures, and it would be valid if the checks this host
     refused had verified; no entry was refuted (JSON verdict
     "unverifiable"). "Refused" is this verifier's own test of the host: an
     Ed25519 signature on a host whose OpenSSL FIPS provider is active, or an
     ML-DSA signature on a cryptography build without ML-DSA. Findings that follow
     from those checks (a closure or an entry the walk could not reach past
     them) are listed and marked so. Under a --trust-anchor this host
     computes, a key is trusted only through signatures this host computed,
     and only signatures over data are assumed. With no such pin (none, one
     that names no key in the input, or only one of an algorithm this host
     refused) the key statements this host could not check are assumed too,
     so a forgery reads the same: pin the Server's current key of an
     algorithm this host computes (confirm it with the operator), or run on
     a host whose runtime computes the algorithm.
     Either way the signatures this host refused were not verified, so this
     is not a verified result. Anything else failing is 1, and so is a
     check under a key of a type this verifier cannot compute, which the
     input alone asserts.

Codes 1, 2 and 4 mean different things. Treat only 1 as evidence of tampering.
"""
"""The ``--help`` text: ``@agledger/verify``'s, less its line on streaming
``audit_vault.ndjson``, which this verifier reads whole, and its Node.js
version floor, which this verifier has no counterpart of."""


def _fs_message(err: OSError, path: str) -> str:
    """A file that cannot be read, in the words Node's ``readFileSync`` uses, so
    the message reads as ``@agledger/verify``'s."""
    code = errno.errorcode.get(err.errno) if err.errno is not None else None
    if code == "EISDIR":
        return "EISDIR: illegal operation on a directory, read"
    if code is None or not err.strerror:
        return str(err)
    return f"{code}: {err.strerror[:1].lower()}{err.strerror[1:]}, open '{path}'"


_AGENT_KEYS_SHAPE = (
    'The --agent-keys file must hold agent cert key JWKs ({"kty":"AKP","alg":"ML-DSA-87","pub":"..."}, '
    '{"kty":"EC","crv":"P-384","x":"...","y":"..."}, or for a cert issued before Server 4.0.0 '
    '{"kty":"OKP","crv":"Ed25519","x":"..."}): one JWK, a list of them, or a {"keys":[...]} JWK Set, '
    'where an entry may wrap its key as {"publicKeyJwk":{...}}.'
)


def load_agent_keys(path: str) -> list[dict[str, Any]] | str:
    """Read an ``--agent-keys`` file into a list of JWKs, or return the
    usage-error message. Accepts a single JWK, a list of JWKs, or a
    ``{keys: [...]}`` JWK Set, where an entry that wraps its key as
    ``{"publicKeyJwk": {...}}`` is unwrapped. Every key is validated here,
    before any verification runs, so a bad file is reported as a bad file
    rather than as a verdict. Mirrors ``@agledger/verify``."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw: Any = json.load(fh)
    except OSError as err:
        return f"Cannot read --agent-keys file {path}: {_fs_message(err, path)}"
    except ValueError as err:
        return f"Cannot read --agent-keys file {path}: {err}"
    if isinstance(raw, list):
        entries: list[Any] = list(cast("list[Any]", raw))
    elif isinstance(raw, dict) and isinstance(
        cast("dict[str, Any]", raw).get("keys"), list
    ):
        entries = list(cast("dict[str, Any]", raw)["keys"])
    else:
        entries = [raw]
    if not entries:
        return f"The --agent-keys file {path} holds no keys. {_AGENT_KEYS_SHAPE}"
    jwks: list[Any] = [
        cast("dict[str, Any]", e)["publicKeyJwk"]
        if isinstance(e, dict) and "publicKeyJwk" in e
        else e
        for e in entries
    ]
    try:
        build_agent_key_registry(jwks)
    except TypeError as err:
        message = (
            str(err)
            .replace("agent_keys[", "entry ", 1)
            .replace("] is not", " is not", 1)
        )
        return f"Invalid --agent-keys file {path}: {message}\n{_AGENT_KEYS_SHAPE}"
    return cast("list[dict[str, Any]]", jwks)


_KEYS_SHAPE = (
    "The --keys file must be a {keyId: SPKI-DER-base64} map or a list of {keyId, publicKey, ...} "
    "entries (the .data list from /v1/verification-keys)."
)


def load_supplied_keys(path: str) -> Mapping[str, Any] | list[Any] | str:
    """Read a ``--keys`` file into the shape ``verify_export`` accepts, or
    return the usage-error message. A ``GET /v1/verification-keys`` response is
    unwrapped to its ``data`` list so the file can be saved verbatim; every
    other shape passes through, and ``verify_export`` validates it at the
    supplied-key boundary. Mirrors ``unwrapKeys`` in ``@agledger/verify``, and
    its messages: a file that cannot be read in the words Node gives, JSON
    that does not parse as ``Invalid JSON in <path>: ...``, and a value that is
    no key set at all as the supplied-key ``TypeError`` and the shape the file
    must have."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw: Any = json.load(fh)
    except OSError as err:
        return _fs_message(err, path)
    except ValueError as err:
        return f"Invalid JSON in {path}: {err}"
    if isinstance(raw, dict) and isinstance(
        cast("dict[str, Any]", raw).get("data"), list
    ):
        return cast("list[Any]", cast("dict[str, Any]", raw)["data"])
    if isinstance(raw, (dict, list)):
        return cast("Mapping[str, Any] | list[Any]", raw)
    return (
        "verify_export: public_keys must be a {keyId: base64SpkiDer} mapping or a sequence of "
        f"{{keyId, publicKey}} entries (got {type(raw).__name__}).\n{_KEYS_SHAPE}"
    )


_FEDERATION_KEY_SHAPE = (
    "Each --federation-key is <hubId>=<key>: the peer's hub id, then its federation key as its operator "
    "gives it: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key of a Server before 4.0.0 as "
    "base64 SPKI DER or base64 of the raw 32 bytes."
)


def parse_federation_keys(values: Sequence[str]) -> list[dict[str, Any]] | str:
    """``--federation-key`` values into the ``[{hubId, publicKey}]`` list the
    verifiers take, or the usage-error message. Each value is checked here,
    before any verification runs, so a bad key is reported as a bad key rather
    than as a verdict. A hub named twice pins two keys. Mirrors
    ``@agledger/verify``."""
    out: list[dict[str, Any]] = []
    for value in values:
        hub_id, sep, key = value.partition("=")
        hub_id, key = hub_id.strip(), key.strip()
        if not sep or not hub_id or not key:
            return f"Invalid --federation-key {json.dumps(value)}: {_FEDERATION_KEY_SHAPE}"
        if normalize_federation_key(key) is None:
            return (
                f"Invalid --federation-key for hub {hub_id}: the key is not a federation public key. "
                f"{_FEDERATION_KEY_SHAPE}"
            )
        out.append({"hubId": hub_id, "publicKey": key})
    return out


def attach_federation_key_histories(keys: list[dict[str, Any]], paths: Sequence[str]) -> list[dict[str, Any]] | str:
    """Each ``--federation-key-history`` file attached to the
    ``--federation-key`` entry for the hub it names, or the usage-error
    message. A history needs a key for its hub: alone it is the peer's word.
    Mirrors ``@agledger/verify``."""
    out = [dict(k) for k in keys]
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                doc: object = json.load(fh)
        except (OSError, ValueError) as err:
            return f"Cannot read --federation-key-history {path}: {err}"
        hub_id = cast("Mapping[str, Any]", doc).get("hubId") if isinstance(doc, Mapping) else None
        if not isinstance(hub_id, str) or not hub_id:
            return (
                f"--federation-key-history {path} is not a key-history document naming its hub "
                "(GET /.well-known/agledger-federation-keys.json on the peer, with federation configured)."
            )
        entry = next((k for k in out if k["hubId"] == hub_id and "history" not in k), None) or next(
            (k for k in out if k["hubId"] == hub_id), None
        )
        if entry is None:
            return (
                f"--federation-key-history {path} is hub {hub_id}'s, and no --federation-key names that hub. "
                "Give the key you hold for it (the signingPublicKey your peer row holds, or one its operator "
                "confirmed): the history is trusted only from a key you pinned."
            )
        if "history" in entry:
            out.append({"hubId": hub_id, "publicKey": entry["publicKey"], "history": doc})
        else:
            entry["history"] = doc
    return out


#: Said on a failed run: the walk reads every entry past a break, and each
#: count covers the entries that passed every other check, not the chain.
_COUNTED_ON_SOUND_ENTRIES = ", counted on the entries that passed every other check"


def _entry_count_summary(
    count: EntryCount, held: int, supplied: int | None = None, checkpoint: CheckpointEvidenceReport | None = None
) -> str:
    """What the export's entry count was held to. A chain cut from the end
    still verifies entry by entry, so the reader is told which stated count, if
    any, stood behind the number above. Mirrors ``entryCountSummary`` in
    ``@agledger/verify``."""
    if supplied is not None:
        if held == supplied:
            return f"held to the {supplied} given with --expected-entry-count"
        return f"{held} where --expected-entry-count gives {supplied}"
    # Only a signed checkpoint holds a count; the export's own expectedEntries is unsigned.
    if checkpoint is not None and checkpoint.state == "verified" and checkpoint.position is not None:
        at = checkpoint.position
        if held < at:
            return f"{held} where the signed checkpoint at position {at} anchors {at}"
        return (
            f"at least {at}, held by the signed checkpoint at position {at}; {held - at} here newer than it. "
            "A checkpoint is a floor: entries written after the last one here are not ruled out"
        )
    if count.expected_entries is not None:
        expected = count.expected_entries
        unheld = "no signed checkpoint here holds the count"
        if checkpoint is not None and checkpoint.state == "failed":
            unheld = f"the checkpoint here at position {checkpoint.position if checkpoint.position is not None else '?'} failed"
        if held < expected:
            return f"{held} where the export states expectedEntries {expected}, unsigned: {unheld}"
        return (
            f"{held}; the export states expectedEntries {expected}, unsigned: {unheld}, "
            "so a chain cut from the end with it edited would pass. Hold it to a count you took out of band with "
            "--expected-entry-count"
        )
    if count.stated_entries is not None:
        stated = count.stated_entries
        if held < stated:
            return f"{held} where the export states {stated}; it names no checkpoint for this record yet"
        return (
            f"{held}, as the export states, unsigned; it names no checkpoint for this record yet, so a chain cut from "
            "the end with the count edited would pass. Hold it to a count you took out of band with "
            "--expected-entry-count"
        )
    return (
        "the file's own; the export states no count and names no checkpoint, so a chain cut from the end "
        "would pass. Hold it to a count you took out of band with --expected-entry-count"
    )


def _fs_op_message(err: OSError, path: str, op: str) -> str:
    """An ``OSError`` in the words Node's ``fs`` uses for ``op`` (``stat``, ``open``, ``scandir``)."""
    code = errno.errorcode.get(err.errno) if err.errno is not None else None
    if code is None or not err.strerror:
        return str(err)
    return f"{code}: {err.strerror[:1].lower()}{err.strerror[1:]}, {op} '{path}'"


def _json_files_under(directory: str) -> list[str]:
    """Every ``.json`` file under ``directory``, in name order, depth first."""
    out: list[str] = []
    with os.scandir(directory) as it:
        entries = sorted(it, key=lambda e: e.name)
    for e in entries:
        path = os.path.join(directory, e.name)
        if e.is_dir(follow_symlinks=False):
            out.extend(_json_files_under(path))
        elif e.is_file(follow_symlinks=False) and e.name.endswith(".json"):
            out.append(path)
    return out


def load_anchor_documents(paths: Sequence[str]) -> list[AnchorDocumentInput] | str:
    """Read each ``--anchor-doc`` path: a file is one anchor document, a
    directory is walked for ``.json`` files, and the bucket key each was
    stored under is recovered from its path
    (``.../vault-anchors/<instanceId>/<chainKey>/<P>.json``, or
    ``<instanceId>/<chainKey>/<P>.json`` under a copy of the
    ``vault-anchors/`` prefix). Returns the usage-error message for a path
    that cannot be read, a file that is not JSON, or a directory that holds
    no ``.json`` file: a directory given and holding no document is not
    "none given". Mirrors
    ``@agledger/verify``'s ``loadAnchorDocuments``."""
    out: list[AnchorDocumentInput] = []
    for path in paths:
        try:
            if os.path.isdir(path):
                files = [(f, anchor_object_key_of_path(os.path.relpath(f, path))) for f in _json_files_under(path)]
            else:
                os.stat(path)
                files = [(path, anchor_object_key_of_path(path))]
        except OSError as err:
            return f"Cannot read --anchor-doc {path}: {_fs_op_message(err, path, 'stat')}"
        if not files:
            return (
                f"--anchor-doc {path} is a directory that holds no .json file, so no anchor document was read. Give a "
                "copy of the anchor bucket's vault-anchors/ prefix (aws s3 cp --recursive s3://<bucket>/vault-anchors/ "
                "<dir>) or an anchor document file."
            )
        for file, key in files:
            try:
                with open(file, encoding="utf-8") as fh:
                    document: Any = json.load(fh)
            except OSError as err:
                return f"Cannot read --anchor-doc {file}: {_fs_message(err, file)}"
            except ValueError as err:
                return f"Cannot read --anchor-doc {file}: {err}"
            out.append(AnchorDocumentInput(file, document, key))
    return out


@dataclass
class AcknowledgementFiles:
    """The ``--acknowledgements`` documents, read, and the file each came from."""

    documents: list[Any] = field(default_factory=list[Any])
    files: list[str] = field(default_factory=list[str])


def load_acknowledgements(paths: Sequence[str]) -> AcknowledgementFiles | str:
    """Read each ``--acknowledgements`` path: a JSON file, or a directory
    walked for ``.json`` files, each parsed whole (a record export, a bulk
    export page, or an array of ``acknowledgedRewinds`` items). The library
    judges what each holds; this only reads them. Returns the usage-error
    message for a path that cannot be read, a file that is not JSON, or a
    directory with none. Mirrors ``@agledger/verify``'s ``loadAcknowledgements``."""
    out = AcknowledgementFiles()
    for path in paths:
        try:
            files = _json_files_under(path) if os.path.isdir(path) else [path]
            if not os.path.isdir(path):
                os.stat(path)
        except OSError as err:
            return f"Cannot read --acknowledgements {path}: {_fs_op_message(err, path, 'stat')}"
        if not files:
            return f"--acknowledgements {path} is a directory that holds no .json file, so no acknowledgement was read."
        for file in files:
            try:
                with open(file, encoding="utf-8") as fh:
                    out.documents.append(json.load(fh))
            except OSError as err:
                return f"Cannot read --acknowledgements {file}: {_fs_message(err, file)}"
            except ValueError as err:
                return f"Cannot read --acknowledgements {file}: {err}"
            out.files.append(file)
    return out


def acknowledgement_refusal(message: str, files: Sequence[str] | None) -> str | None:
    """The library's refusal of an acknowledgements source, naming the file it
    came from: ``<fn>: acknowledgements[i]...`` reads ``--acknowledgements
    <file>...``. None when the message is about something else."""
    m = re.match(r"^\w+: acknowledgements\[(\d+)\](.*)$", message, re.DOTALL)
    if m is None or files is None:
        return None
    i = int(m.group(1))
    return None if i >= len(files) else f"--acknowledgements {files[i]}{m.group(2)}"


def load_compliance_records(paths: Sequence[str]) -> list[Mapping[str, Any]] | str:
    """Read each ``--compliance-record`` file (a GET response, an array of
    them, or the list body), or return the usage-error message. Mirrors
    ``@agledger/verify``'s ``loadComplianceRecords``."""
    out: list[Mapping[str, Any]] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                doc: Any = json.load(fh)
        except OSError as err:
            return f"Cannot read --compliance-record {path}: {_fs_message(err, path)}"
        except ValueError as err:
            return f"Cannot read --compliance-record {path}: {err}"
        try:
            out.extend(read_compliance_records(doc))
        except TypeError as err:
            return f"--compliance-record {path}: {err}"
    return out


def check_as_of(value: str) -> str | None:
    """The ``--as-of`` usage-error message, or None for an RFC 3339 instant."""
    if instant_ms(value) is None:
        return f"--as-of must be an RFC 3339 instant, such as 2026-12-04T09:30:00Z (got {value})."
    return None


def _iat_iso(iat: int | float | None) -> str:
    if iat is None:
        return "unknown"
    from agledger.verify.verify_export import _iso_of_ms  # pyright: ignore[reportPrivateUsage]

    return _iso_of_ms(int(iat * 1000))


def _verdict_line(v: AnchorVerdict, indent: str, chain_key: str | None = None) -> str:
    where = f"{f'{chain_key} ' if chain_key else ''}{'' if v.position is None else f'pos {js_number(v.position)} '}"
    if v.kind == "agree":
        tag = f"agree, {'same envelope' if v.how == 'same_bytes' else 'same tip'}"
    elif v.kind == "disagree":
        tag = str(v.code)
    elif v.kind == "accounted":
        tag = f"accounted, {v.code}"
    else:
        tag = f"not comparable, {v.reason}"
    unsigned = (
        " Unsigned fields that differ from the signed checkpoint (listed, not judged): "
        f"{'; '.join(v.unsigned_disagreements)}."
        if v.unsigned_disagreements
        else ""
    )
    return f"{indent}[{tag}] {where}{_flag_wording(v.detail)}{unsigned}"


def _counted(agree: int, disagree: int, accounted: int, not_comparable: int) -> str:
    return f"agree {agree}, disagree {disagree}, accounted {accounted}, not comparable {not_comparable}"


def _elsewhere(v: AnchorVerdict) -> bool:
    """A document of another chain, which only ``--list-anchors`` lists one by one."""
    return v.kind == "not_comparable" and v.reason == "other_chain"


def _anchor_verdict_lines(verdicts: Sequence[AnchorVerdict], indent: str, list_all: bool) -> list[str]:
    """The verdict lines, with the documents of other chains counted on one
    line unless ``list_all``. A bucket copy holds a document for every chain,
    so one line each would bury the ones about this chain."""
    other = [] if list_all else [v for v in verdicts if _elsewhere(v)]
    lines = [_verdict_line(v, indent, v.chain_key) for v in verdicts if list_all or not _elsewhere(v)]
    if other:
        chains = len({
            (m.group(1) if (m := re.search(r"a checkpoint of chain ([0-9a-f-]{36})", v.detail, re.IGNORECASE)) else v.source)
            for v in other
        })
        lines.append(
            f"{indent}[not comparable, other_chain] {len(other)} document(s) are checkpoints of {chains} other chain(s), "
            "not compared with this one (--list-anchors lists each)"
        )
    return lines


def _dump_anchor_lines(anchors: DumpAnchorsReport | None, list_all: bool = False) -> list[str]:
    """The anchor-bucket section of a dump's text report; empty when no ``--anchor-doc`` was given."""
    if anchors is None:
        return []
    c = anchors.counts
    lines = ["", "anchor bucket", f"  documents   : {len(anchors.verdicts)} ({_counted(c.agree, c.disagree, c.accounted, c.not_comparable)})"]
    if c.agree + c.disagree + c.accounted == 0:
        lines.append("  compared    : none: no document was compared with a chain, so this run holds nothing to the bucket")
    lines.append(
        "  read time   : none given; an anchor at or below a chain's last entry is judged, and one above it holds the "
        "verdict at not anchored (give --as-of, the time the dump was read, to judge it)"
        if anchors.as_of is None
        else f"  read time   : --as-of {anchors.as_of}; anchors signed after {_iat_iso(anchors.judged_through_iat)} "
        "are listed and not judged"
    )
    if anchors.platform_ops_held:
        verified = sum(1 for a in anchors.acknowledgements if a.state == "verified")
        lines.append(
            f"  lost history: {len(anchors.acknowledgements)} acknowledgement(s) on the platform-ops chain, {verified} "
            "verified with their link by the walk"
        )
    else:
        lines.append(
            "  lost history: this dump holds no platform-ops chain (an org-scoped dump leaves it out), so no "
            "acknowledgement of lost history accounts for anything here, and anchors of chains outside the dump are "
            "not compared"
        )
    lines.extend(_anchor_verdict_lines(anchors.verdicts, "    ", list_all))
    return lines


def _export_evidence_lines(result: VerifyExportResult, list_all: bool = False) -> list[str]:
    """The checkpoint-coverage, acknowledgement, anchor and attestation lines of an export's text report."""
    lines: list[str] = []
    cov = result.checkpoint_coverage
    embedded = result.checkpoint_evidence.position is not None
    against = "the entries and the checkpoint" if embedded else "the entries (the export embeds no checkpoint)"
    lines.append(
        "  coverage          : "
        + (
            f"{', '.join(cov.checked)} held to {against}"
            if cov.applicability == "applied"
            else "the export states none"
        )
    )
    acks = result.acknowledged_rewinds
    if acks.present > 0:
        lines.append(
            f"  lost history      : {acks.verified}/{acks.present} acknowledgement(s) verified from their own envelopes; "
            "an acknowledgement's link in the platform-ops chain is established only by a dump of that chain"
        )
        lines.extend(f"    [{a.state}] {a.detail}" for a in acks.items)
    given = result.supplied_acknowledgements
    if given.present > 0:
        lines.append(
            f"  acknowledgements  : {given.verified}/{given.present} given with --acknowledgements verified from their own "
            "envelopes; an acknowledgement's link in the platform-ops chain is established only by a dump of that chain"
        )
        lines.extend(f"    [{a.state}] {a.detail}" for a in given.items)
    anchors = result.anchors
    if anchors.applicability == "skipped_no_input":
        lines.append("  anchors           : none given (--anchor-doc reads documents from the anchor bucket)")
    else:
        c = anchors.counts
        compared = c.agree + c.disagree + c.accounted
        lines.append(
            f"  anchors           : {len(anchors.verdicts)} document(s): "
            f"{_counted(c.agree, c.disagree, c.accounted, c.not_comparable)}"
            f"{'; none was compared with the chain, so this run holds nothing to the bucket' if compared == 0 else ''}"
            f"; judged through iat {_iat_iso(anchors.judged_through_iat)}"
        )
        e = anchors.embedded_checkpoint
        if e is not None:
            held = (
                "no document given holds it"
                if e.found == "absent"
                else f"held by {e.source if e.source is not None else 'a document'} "
                f"({'same envelope' if e.found == 'same_bytes' else 'same tip, re-signed'})"
            )
            hint = "" if e.object_key is None else f"; the Server's unsigned hint names {e.object_key}"
            lines.append(f"    embedded checkpoint at pos {e.position}: {held}{hint}")
        lines.extend(_anchor_verdict_lines(anchors.verdicts, "    ", list_all))
        if anchors.counts.disagree > 0 and acks.present == 0 and given.present == 0:
            lines.append(
                "    lost history: no acknowledgement is in reach. A rewind the operator acknowledged is a RESTORE_EPOCH "
                "entry on the platform-ops chain: give --acknowledgements with an /audit-export of a record the rewind "
                "covers (its checkpointEvidence lists it) or the pages of a bulk export walk under a platform key."
            )
    att = result.attestations
    if att.entries or att.other_records:
        held_count = sum(1 for e in att.entries if e.body == "matched")
        n = len(att.entries)
        lines.append(
            f"  attestations      : {n} content-bound entr{'y' if n == 1 else 'ies'}, {held_count} body held to its "
            "signed contentHash"
            f"{' (--compliance-record supplies a body)' if att.applicability == 'skipped_no_input' else ''}"
        )
        for entry in att.entries:
            server = (
                ""
                if entry.server_content_binding is None
                else " The Server's own answer, unsigned and outside this verdict: contentBinding "
                f"{entry.server_content_binding}."
            )
            lines.append(f"    [{entry.body}] {entry.detail}{server}")
        if att.other_records:
            lines.append(
                f"    {len(att.other_records)} compliance record(s) given with --compliance-record belong to another "
                "record, and were not held to this one:"
            )
        lines.extend(
            f"    [other record] compliance record {o['id']} belongs to record {o['recordId']}; not judged here"
            for o in att.other_records
        )
    return lines


def _checkpoint_summary(cp: CheckpointEvidenceReport) -> str:
    """What the checkpoint the export embeds showed. Mirrors ``@agledger/verify``."""
    if cp.state == "absent":
        return "none embedded, so nothing signed holds the chain's length"
    if cp.state == "verified":
        return f"signed checkpoint at position {cp.position} verified; the chain is held to it"
    if cp.state == "unsigned":
        return f"unsigned checkpoint at position {cp.position}, written before the install began signing"
    if cp.state == "accounted":
        return f"checkpoint at position {cp.position} is signed by a key distrustedKeys sets aside; not evidence"
    return f"checkpoint at position {cp.position} failed; see broken at"


def _receipts_summary(r: ReceiptCounts) -> str:
    """Receipts on a ``?receipts=true`` export. Mirrors ``@agledger/verify``."""
    if r.present == 0:
        return "none (an export taken with ?receipts=true carries them)"
    return f"{r.verified}/{r.present} verified"


def _checkpointed_chains_summary(checkpointed: int, chains: int) -> str:
    """How many chains a checkpoint holds the length of, and what the rest
    rest on. Mirrors ``checkpointedChainsSummary`` in ``@agledger/verify``."""
    rest = chains - checkpointed
    if chains == 0:
        return "0 of 0 chains"
    if rest <= 0:
        return f"{checkpointed} of {chains} chains, each held to a checkpoint"
    return f"{checkpointed} of {chains} chains held to a checkpoint; the length of the other {rest} is the dump's own"


def _evidence_binding_summary(counts: EvidenceBindingCounts, run_failed: bool = False) -> str:
    """One line on the evidence bodies an ``?evidence=true`` export inlines,
    worded so an export taken without them never reads as evidence that was
    checked."""
    hashed = f" client-hashed={counts.client_hashed}" if counts.client_hashed > 0 else ""
    base = f"present={counts.present} verified={counts.verified} failed={counts.failed}{hashed}"
    base += _COUNTED_ON_SOUND_ENTRIES if run_failed else ""
    if counts.present == 0:
        if run_failed:
            return f"{base} (none among them)"
        return f"{base} (none inlined: the export was taken without ?evidence=true, so it carries hashes only)"
    parts: list[str] = []
    if counts.verified > 0:
        parts.append(f"{counts.verified} hashed (RFC 8785, SHA-256) to the evidenceHash or payloadHash its entry signs")
    if counts.client_hashed > 0:
        parts.append(
            f"{counts.client_hashed} on an encrypted-mode completion, whose signed hash covers a cleartext this "
            "export does not carry, so it was NOT re-bound"
        )
    if counts.failed > 0:
        parts.append(f"{counts.failed} failed: see the failures below")
    return f"{base} ({'; '.join(parts)})"


def _batched_summary(batch_head_count: int, batched_entries: int, pending_entries: int) -> str:
    """The dump report's line for entries signed through batch heads."""
    heads = f"{batch_head_count} batch head{'' if batch_head_count == 1 else 's'}"
    signed = f"{batched_entries} entr{'y' if batched_entries == 1 else 'ies'} signed through {heads}"
    if pending_entries == 0:
        return signed
    return (
        f"{signed}; {pending_entries} written after the newest head and NOT yet covered by one "
        "(not verified: take the dump again to get their leaves)"
    )


def _unsealed_key_line(key: UnsealedKey, indent: str, artifact: Literal["dump", "export"]) -> str:
    """What would seal a key, when the verifier's detail does not already say it."""
    nxt = (
        ""
        if "Retire it" in key.detail
        else " If the Server wrote a seal at or after that retirement, take the dump again with "
        "vault_history_seals.ndjson and vault_history_seal_leaves.ndjson."
        if artifact == "dump"
        else " If the Server wrote a seal at or after that retirement, take the export again from a Server that "
        "lists it in exportMetadata.historySeals."
    )
    # The detail words its next step for an export; a dump is taken again the same way.
    detail = key.detail.replace("take the export again", "take the dump again", 1) if artifact == "dump" else key.detail
    return f"{indent}unsealed key {key.key_id}: {detail}{nxt}"


def _history_seal_summary(
    sealed: int,
    unsealed: int,
    unsealed_key_count: int,
    seal_count: int | None,
    check: str,
    key_trust: KeyTrustReport,
    failed: bool,
) -> str | None:
    """The history-seal line: how the entries an Ed25519, ES256 or ES384 key
    signed stand against the seals an ML-DSA key signed. ``seal_count`` is
    ``None`` on an export, which does not count its seals apart from its
    proofs."""
    seals = "" if seal_count is None else f" seals={seal_count}"
    if check != "applied":
        if seal_count is None or seal_count == 0:
            return None
        return (
            f"{seals.strip()} (not checked: no --trust-anchor was given; pin an ML-DSA vault key to hold entries to them)"
            if key_trust.status == "no_anchor"
            else f"{seals.strip()} (no entry was held to one: the --trust-anchor reaches no ML-DSA key, or no entry "
            "here is signed by a key a seal covers)"
        )
    base = f"sealed={sealed} unsealed={unsealed}{seals}{_COUNTED_ON_SOUND_ENTRIES if failed else ''}"
    parts: list[str] = []
    keys = "a key" if unsealed_key_count == 1 else f"{unsealed_key_count} keys"
    if sealed > 0:
        parts.append(
            f"{sealed} signed by an Ed25519, ES256 or ES384 key, each at or below its chain's tip in the history "
            "seal an ML-DSA key signed at that key's retirement"
        )
    if unsealed > 0:
        parts.append(
            f"{unsealed} signed by {keys} no seal covers, each resting on its classical signature alone and NOT "
            "vouched for by an ML-DSA key: see below"
        )
    elif unsealed_key_count > 0:
        parts.append(f"a checkpoint is signed by {keys} no seal covers: see below")
    if not parts:
        return f"{base} (none among them)" if failed else base
    return f"{base} ({'; '.join(parts)})"


def _export_batched_suffix(batched: int, pending: int) -> str:
    """What an export's coverage line adds on a Server that signs in batches."""
    if batched == 0 and pending == 0:
        return ""
    pending_text = "" if pending == 0 else f" pending={pending} (batched, NOT yet covered by a batch head: export again)"
    return f" batched={batched}{pending_text}"


def _federation_wire_summary(
    present: int,
    verified: int,
    failed: int,
    keys_given: bool,
    after_retirement: int = 0,
    run_failed: bool = False,
) -> str:
    """One line on the sealed federation messages. Each is held to its body
    hash and to its entry, then checked under the peer key given for its hub,
    if one was. ``verified`` passed under a key, ``failed`` failed a check
    (listed below), and the rest came from a hub with no key, which is not a
    failure."""
    retired = f" after-retirement={after_retirement}" if after_retirement > 0 else ""
    base = f"present={present} verified={verified} failed={failed}{retired}"
    base += _COUNTED_ON_SOUND_ENTRIES if run_failed else ""
    if present == 0:
        return f"{base} (none among them)" if run_failed else f"{base} (none on the chain)"
    no_key = present - verified - failed
    retired_note = (
        f"{after_retirement} signed by the peer under a key it had already retired: "
        "accepted because --allow-after-retirement was given"
    )
    if no_key == 0 and failed == 0:
        every = "(each hashed, matched to its entry, and signed by the peer key given for its hub"
        return f"{base} {every}; {retired_note})" if after_retirement > 0 else f"{base} {every})"
    parts: list[str] = []
    if failed > 0:
        parts.append(f"{failed} failed: see the failures below")
    if after_retirement > 0:
        parts.append(retired_note)
    if no_key > 0:
        parts.append(
            f"{no_key} hashed and matched to its entry, from a hub with no --federation-key, "
            "so the peer's signature was not checked"
            if keys_given
            else f"{no_key} hashed and matched to its entry; the peer signatures were NOT checked: "
            "pass --federation-key <hubId>=<key> for each peer"
        )
    return f"{base} ({'; '.join(parts)})"


def _agent_signature_summary(
    counts: AgentSignatureCounts,
    check: CheckApplicability,
    keys_given: bool,
    keys_from_chain: int = 0,
    run_failed: bool = False,
) -> str:
    """One line on the agent-signature check. ``present > verified`` on a
    passing report means some signatures were not re-checked, never that they
    failed; the line says so rather than leaving a bare ratio to be misread.
    ``keys_from_chain`` counts the cert keys a dump signs itself (always 0 for
    an export)."""
    base = f"present={counts.present} verified={counts.verified}"
    base += _COUNTED_ON_SOUND_ENTRIES if run_failed else ""
    on_chain = f"{keys_from_chain} cert key{'' if keys_from_chain == 1 else 's'} the dump signs"
    if check == "applied":
        if counts.present > counts.verified:
            return (
                f"{base} (checked; {counts.present - counts.verified} not verified: no key "
                "for their cert, a caller-asserted identity, or a failure listed "
                "in this report)"
            )
        if keys_from_chain == 0:
            return f"{base} (checked)"
        against = f"the supplied keys and the {on_chain}" if keys_given else f"the {on_chain}"
        return f"{base} (checked against {against})"
    if counts.present == 0:
        return f"{base} (none among them)" if run_failed else f"{base} (none on the chain)"
    if keys_given:
        extra = f" or the {on_chain}" if keys_from_chain else ""
        return (
            f"{base} (NOT checked: no supplied key{extra} matches their certs, or each is a "
            "caller-asserted identity)"
        )
    if keys_from_chain:
        return (
            f"{base} (NOT checked: none of the {on_chain} matches; pass --agent-keys with "
            "the agent cert keys to re-verify them)"
        )
    return f"{base} (NOT checked: pass --agent-keys with the agent cert keys to re-verify them)"


#: What a stale-pin report says beside each finding that follows from the pin.
_FROM_STALE_PIN = "follows from the old pin, as the headline says; not evidence of tampering"

#: What an unverifiable report says beside the findings that follow from the
#: checks this host refused.
_FROM_REFUSED = "follows from the checks this host could not compute, as the headline says; not evidence of tampering"

#: The same, where no pin this host computes was given and the key statements
#: this host could not check were assumed.
_ON_UNCHECKED_STATEMENTS = "rests on key statements this host could not check, as the headline says"

_UNSUPPORTED = "CHAIN_UNSUPPORTED_ALGORITHM"


def _consequence_mark(verdict: str, stale_pin: bool, uncomputable: Uncomputable) -> str | None:
    """The mark a report puts beside a finding that is not one on its own, or
    None: one that follows from a stale pin, or, on an ``unverifiable``
    report, from the checks this host refused, or, where the rerun assumed
    the key statements too, one that rests on them. As ``@agledger/verify``
    marks it."""
    if stale_pin:
        return _FROM_STALE_PIN
    if verdict != "unverifiable":
        return None
    return _ON_UNCHECKED_STATEMENTS if uncomputable.assumed == "data-and-key-statements" else _FROM_REFUSED


def _marked(code: str, mark: str | None) -> str:
    """`` (mark)`` beside a finding that is not a could-not-compute."""
    return f" ({mark})" if mark is not None and code != _UNSUPPORTED else ""


def _wrapped(text: str, indent: str, width: int = 96) -> list[str]:
    """Prose wrapped to the report's width, each line indented. As
    ``@agledger/verify`` wraps it."""
    lines: list[str] = []
    line = ""
    for word in text.split():
        if line and len(indent) + len(line) + 1 + len(word) > width:
            lines.append(indent + line)
            line = word
        else:
            line = f"{line} {word}" if line else word
    if line:
        lines.append(indent + line)
    return lines


_PIN_ADVICE = re.compile(r"\bPin sha256:[0-9a-f]{64}\b")


def _confirm_before_pinning(detail: str) -> str:
    """A note that tells the reader to pin a key names a key the artifact
    itself carries, and an artifact re-signed under someone else's keys names
    theirs. The report adds that the key is confirmed with the operator first.
    As ``@agledger/verify`` says it."""
    if _PIN_ADVICE.search(detail):
        return (
            f"{detail} That key is named by the artifact: confirm it is the Server's pin with its operator "
            "before pinning it."
        )
    return detail


def headline(
    verdict: str,
    kind: str,
    key_trust: KeyTrustReport | None = None,
    valid: bool = True,
    unsealed_key_count: int = 0,
    pin_predates: bool = False,
    uncomputable: Uncomputable | None = None,
    capped: Sequence[VerdictCap] = (),
) -> list[str]:
    """The headline and the lines saying what it means, as ``@agledger/verify``
    prints them. ``unanchored`` gets its own words so that a run which found
    nothing wrong but anchored nothing can never be read, or grepped, as a
    trusted PASS; a pin that anchored no signature says so in its own."""
    if verdict == "unverifiable":
        held = uncomputable or Uncomputable()
        marked_as = (
            "resting on key statements this host could not check"
            if held.assumed == "data-and-key-statements"
            else "following from them"
        )
        return [
            f"[COULD NOT VERIFY] AGLedger offline verification ({kind})",
            *_wrapped(
                f"{unverifiable_detail(held)} Each failure is listed below; the "
                f"could-not-compute ones read CHAIN_UNSUPPORTED_ALGORITHM, and any other is marked as {marked_as}.",
                "  ",
            ),
        ]
    if verdict == "trusted":
        return [
            f"[PASS] AGLedger offline verification ({kind})",
            "  Nothing failed, and every Server signature was checked under a key the signed key statements",
            "  link to a --trust-anchor you gave.",
        ]
    if verdict == "failed":
        note = uncomputable_note(uncomputable or Uncomputable())
        return [
            f"[FAIL] AGLedger offline verification ({kind})",
            "  Verification FAILED: the chain, the read log or the key statements do not hold up.",
            '  Each finding is listed below, and "broken at" names the first that is not a check this',
            "  host could not compute.",
            *(_wrapped(note, "  ") if note else []),
        ]
    if not valid and pin_predates and key_trust is not None:
        return [
            f"[NOT ANCHORED] AGLedger offline verification ({kind})",
            *_wrapped(
                f"{pin_predates_detail(key_trust.successor_pins)} The findings below follow from the old pin "
                "alone and are listed as such.",
                "  ",
            ),
        ]
    if not valid:
        return [
            f"[NOT ANCHORED] AGLedger offline verification ({kind})",
            "  The --trust-anchor you gave reaches none of the signing keys here, so every signed entry",
            "  reads as unanchored. Without the pin, nothing fails: this is the result for an artifact",
            "  from another Server than the one pinned, and equally for one re-signed wholesale under",
            "  keys of its own. NOT a trusted verdict. Check that the pin is this Server's vault key.",
        ]
    if capped and key_trust is not None and key_trust.status == "walked":
        return [
            f"[VERIFIED, NOT ANCHORED] AGLedger offline verification ({kind})",
            *_wrapped(
                "Nothing failed, and every signature checked here verified under a key the --trust-anchor reaches, "
                f"but this is NOT a trusted verdict: {cap_summary(capped)} Each is listed under \"not anchored "
                "because\" below.",
                "  ",
            ),
        ]
    if unsealed_key_count > 0:
        keys = (
            "an Ed25519, ES256 or ES384 key"
            if unsealed_key_count == 1
            else f"{unsealed_key_count} Ed25519, ES256 or ES384 keys"
        )
        return [
            f"[VERIFIED, NOT ANCHORED] AGLedger offline verification ({kind})",
            "  Nothing failed, but this is NOT a trusted verdict: the --trust-anchor reaches an ML-DSA key,",
            f"  and rows here are signed by {keys} that no history seal",
            "  covers, so they rest on their classical signatures alone. Each such key is listed under",
            '  "history seal" below, with what seals it.',
        ]
    if key_trust is not None and key_trust.status == "no_anchored_signature":
        return [
            f"[VERIFIED, NOT ANCHORED] AGLedger offline verification ({kind})",
            "  Nothing failed, but this is NOT a trusted verdict: the --trust-anchor was walked, but no",
            "  signature here verified under a key it anchors. An entry written before the install",
            "  began signing carries no signature, and proves nothing about who wrote it.",
        ]
    return [
        f"[VERIFIED, NOT ANCHORED] AGLedger offline verification ({kind})",
        "  Nothing failed, but this is NOT a trusted verdict: no --trust-anchor was given, so every",
        "  signing key was taken on the word of the artifact itself, and a key written into the",
        "  Server's database alone would verify. Ask the operator for the SPKI digest of a vault",
        "  key (the installer prints it; signing-key-digest.js derives it from any key) and",
        "  re-run with --trust-anchor sha256:<hex>.",
    ]


def cap_summary(capped: Sequence[VerdictCap]) -> str:
    """One sentence naming what holds a result at not anchored."""
    by = {c.reason for c in capped}
    parts = [
        p
        for p in (
            "the walk does not end at a null nextCursor, or shows a page missing"
            if "walk_not_read_to_end" in by
            else None,
            "a checkpoint names a chain the walk holds no entry of, and the walk cannot place it inside or outside "
            "its query"
            if "chain_set_undecided" in by
            else None,
            "an anchor or listed checkpoint signs a position above the last entry held, and only the time you read "
            "the artifact (--as-of) tells entries written since from a cut"
            if "read_time_not_given" in by
            else None,
        )
        if p is not None
    ]
    return f"{'; and '.join(parts)}."


def _hanging(text: str, indent: str, width: int = 96) -> list[str]:
    """A list item wrapped with a hanging indent: continuation lines sit under its text."""
    first, *rest = _wrapped(text, indent, width) or [""]
    if not rest:
        return [first]
    return [first, *_wrapped(" ".join(line.strip() for line in rest), f"{indent}  ", width)]


def cap_lines(capped: Sequence[VerdictCap], indent: str = "  ") -> list[str]:
    """The "not anchored because" lines of a report: each cap's sentence.
    Callers pass none unless the verdict is unanchored."""
    if not capped:
        return []
    shown = capped[:20]
    out = [
        (
            f"{indent}not anchored because: "
            f"{'1 reason holds' if len(capped) == 1 else f'{len(capped)} reasons hold'} this result at VERIFIED, NOT ANCHORED"
        ),
        *(line for c in shown for line in _hanging(f"- [{c.reason}] {_flag_wording(c.detail)}", f"{indent}  ")),
    ]
    if len(capped) > len(shown):
        out.append(f"{indent}  ... and {len(capped) - len(shown)} more not shown (--report-format json lists every one)")
    return out


_TAMPER_ADVICE = (
    " Treat the registry as tampered and compare it with the Server's own scan"
)


def _remedy(code: str, distrusted_from: str | None = None) -> str:
    """The next step printed under a finding, naming the flags. A finding the
    walk reads as the Server's own distrust entry (its ``distrusted_from`` set)
    already says to confirm that entry with the operator, so the advice to
    treat the registry as tampered is left off it; the pointer to the Server's
    scan and the rest of the code's suggestion stand."""
    text = suggestion(code)
    if distrusted_from is not None:
        text = text.replace(_TAMPER_ADVICE, " Compare it with the Server's own scan")
    return _flag_wording(text)


def _key_trust_lines(key_trust: KeyTrustReport, mark: str | None = None) -> list[str]:
    """What the key-statement walk concluded, in the text report. A report with
    no anchor says in plain words that its pass is not a trusted verdict."""
    if key_trust.status == "no_anchor":
        return ["  key anchoring     : NOT RUN (no --trust-anchor given; no key is anchored)"]
    lines = [
        (
            f"  key anchoring     : walked from {', '.join(key_trust.anchors)} ({key_trust.order} order); "
            f"anchored {len(key_trust.anchored_key_ids)}, unanchored {len(key_trust.unanchored_key_ids)}, "
            f"undecided {len(key_trust.undecided_key_ids)}"
            + ("; NO signature verified under an anchored key" if key_trust.status == "no_anchored_signature" else "")
        )
    ]
    if key_trust.anchored_from is not None:
        pinned = "is" if key_trust.anchored_from_pinned else "is NOT"
        lines.append(f"  anchored from     : {key_trust.anchored_from} ({pinned} one of your anchors)")
    if key_trust.successor_pins:
        lines.append(
            f"  handed to         : {', '.join(key_trust.successor_pins)} "
            "(ML-DSA, from a pinned key; a classical pin does not reach it)"
        )
    for f in key_trust.findings:
        if mark is not None:
            # A consequence of the old pin, or of a check this host refused:
            # the remedy for a tampered registry does not apply.
            lines.append(f"    [{f.code}] key {f.key_id or '-'}: {f.detail} ({mark})")
            continue
        lines.append(f"    [{f.code}] key {f.key_id or '-'}: {f.detail}")
        lines.append(f"      -> {_remedy(f.code, f.distrusted_from)}")
    lines.extend(
        f"    note: key {n.key_id or '-'}: {_confirm_before_pinning(n.detail)}" for n in key_trust.notes
    )
    lines.extend(f"    accounted for: key {n.key_id or '-'}: {n.detail}" for n in key_trust.accounted)
    return lines


def _looks_like_audit_export(value: Any) -> bool:
    return isinstance(value, dict) and "exportMetadata" in value and "entries" in value


def _chain_name(a: AccountedEntry) -> str:
    if a.chain == "record":
        return f"Record {a.record_id}"
    if a.chain == "admin":
        return "Chain admin"
    return f"Chain schema:{a.org_id or '__platform__'}"


def _failure_lines(failures: Sequence[Failure], mark: str | None) -> list[str]:
    """A section's failures as the text report lists them: a finding that
    follows from a stale pin or a refused check is marked so, without the
    remedy for a tampered chain."""
    lines: list[str] = []
    for f in failures:
        marked = _marked(f.code, mark)
        lines.append(f"    [{f.code}] {f.message}{marked}")
        if not marked:
            lines.append(f"      -> {suggestion(f.code)}")
    return lines


def _dump_broken_at_line(broken: Failure, mark: str | None) -> str:
    where = " ".join(
        x
        for x in (
            broken.scope_id,
            None if broken.position is None else f"pos {broken.position}",
            None if broken.leaf_index is None else f"leaf {broken.leaf_index}",
        )
        if x is not None
    )
    return f"  broken at: [{broken.code}] {f'{where}: ' if where and f'{where}: ' not in broken.message else ''}{broken.message}{_marked(broken.code, mark)}"


def _format_dump_text(
    report: VerifyReport, keys_given: bool = False, federation_keys_given: bool = False, list_anchors: bool = False
) -> str:
    lines: list[str] = [
        *headline(
            report.verdict,
            "dump",
            report.key_trust,
            report.ok,
            len(report.vault.unsealed_keys),
            report.pin_predates_successors,
            report.uncomputable,
            report.capped,
        ),
        *cap_lines(report.capped if report.verdict == "unanchored" else []),
    ]
    stale = report.pin_predates_successors
    mark = _consequence_mark(report.verdict, stale, report.uncomputable)
    # Counts already say each follows from a stale pin; then the lines do not.
    list_mark = None if stale else mark
    if report.broken_at is not None:
        lines.append(_dump_broken_at_line(report.broken_at, mark))
    lines.append("")

    def from_stale_pin(count: int) -> str:
        return f" (each {_FROM_STALE_PIN})" if stale and count > 0 else ""

    lines.extend(_key_trust_lines(report.key_trust, mark))
    lines.append("")
    lines.append("audit_vault chain")
    lines.append(f"  records     : {report.vault.record_count}")
    lines.append(f"  entries     : {report.vault.entry_count}")
    lines.append(f"  checkpoints : {report.vault.checkpoint_count}")
    lines.append(
        f"  checkpointed: {_checkpointed_chains_summary(report.vault.checkpointed_chain_count, report.vault.record_count)}"
    )
    lines.append(
        f"  agent sigs  : {_agent_signature_summary(report.vault.agent_signatures, report.vault.optional_checks['agent_signature'], keys_given, report.vault.cert_keys_from_chain, run_failed=bool(report.vault.failures))}"
    )
    lines.append(
        f"  peer msgs   : {_federation_wire_summary(report.vault.federation_wire.present, report.vault.federation_wire.verified, report.vault.federation_wire.failed, federation_keys_given, report.vault.federation_wire.after_retirement, run_failed=bool(report.vault.failures))}"
    )
    v = report.vault
    if v.batch_head_count > 0 or v.batched_entries > 0 or v.pending_entries > 0:
        lines.append(
            f"  batched     : {_batched_summary(v.batch_head_count, v.batched_entries, v.pending_entries)}"
        )
    seal_line = _history_seal_summary(
        v.sealed_entries,
        v.unsealed_entries,
        len(v.unsealed_keys),
        v.history_seal_count,
        v.optional_checks.get("history_seal", "skipped_no_input"),
        report.key_trust,
        bool(v.failures),
    )
    if seal_line is not None:
        lines.append(f"  history seal: {seal_line}")
    lines.extend(_unsealed_key_line(k, "    ", "dump") for k in v.unsealed_keys)
    lines.append(f"  failures    : {len(report.vault.failures)}{from_stale_pin(len(report.vault.failures))}")
    lines.extend(_failure_lines(report.vault.failures, list_mark))
    if report.vault.accounted:
        # Signed by a key the operator distrusts, before a key the walk trusts
        # retired it: the distrust entry accounts for them. Not verified, and
        # not failures; listed so nobody reads them as vouched for.
        lines.append(f"  accounted for: {len(report.vault.accounted)} (signed by a distrusted key before its retirement; not verified)")
        lines.extend(
            f"    [{a.code}] {_chain_name(a)} pos {a.position} key {a.key_id}: {a.detail}" for a in report.vault.accounted
        )
    if report.vault.accounted_checkpoints:
        # Set aside the same way, and never evidence: no chain was compared with
        # one of these.
        lines.append(
            f"  checkpoints set aside: {len(report.vault.accounted_checkpoints)} (signed by a distrusted key before "
            "its retirement; not verified, and no chain was judged against them)"
        )
        lines.extend(
            f"    [{a.code}] {_chain_name(a)} checkpoint pos {a.position} key {a.key_id}: {a.detail}"
            for a in report.vault.accounted_checkpoints
        )
    lines.extend(_dump_anchor_lines(report.vault.anchors, list_anchors))
    lines.append("")
    lines.append("org_admin_reads chain")
    lines.append(f"  orgs             : {report.org_admin_reads.org_count}")
    lines.append(f"  leaves           : {report.org_admin_reads.leaf_count}")
    lines.append(f"  checkpoints      : {report.org_admin_reads.checkpoint_count}")
    lines.append(
        f"  witness cosigned : {len(report.org_admin_reads.witness_cosigned_checkpoints)}"
    )
    lines.extend(
        f"    checkpoint={w.checkpoint_id} witnessKeyId={w.witness_key_id} "
        f"(signature recorded, not verified)"
        for w in report.org_admin_reads.witness_cosigned_checkpoints
    )
    lines.append(
        f"  failures         : {len(report.org_admin_reads.failures)}"
        f"{from_stale_pin(len(report.org_admin_reads.failures))}"
    )
    lines.extend(_failure_lines(report.org_admin_reads.failures, list_mark))
    if report.org_admin_reads.accounted:
        lines.append(
            f"  accounted for    : {len(report.org_admin_reads.accounted)} (signed by a distrusted key before its "
            "retirement; not verified, and no root was compared for a tree head)"
        )
        lines.extend(
            f"    [{a.code}] Org {a.org_id} {f'leaf {a.at}' if a.kind == 'leaf' else f'tree head at size {a.at}'} "
            f"key {a.key_id}: {a.detail}"
            for a in report.org_admin_reads.accounted
        )
    return "\n".join(lines)


def _export_to_json(result: VerifyExportResult) -> dict[str, Any]:
    out: dict[str, Any] = {
        "verdict": result.verdict,
        "valid": result.valid,
        "recordId": result.record_id,
        "totalEntries": result.total_entries,
        "verifiedEntries": result.verified_entries,
        "signatureCoverage": {
            "signed": result.signature_coverage.signed,
            "unsigned": result.signature_coverage.unsigned,
            "skipped": result.signature_coverage.skipped,
            "total": result.signature_coverage.total,
            "pending": result.signature_coverage.pending,
            "batched": result.signature_coverage.batched,
        },
        "keyProvenance": {
            "supplied": result.key_provenance.supplied,
            "embedded": result.key_provenance.embedded,
        },
        "keyTrust": result.key_trust.to_json(),
        "optionalChecks": dict(result.optional_checks),
        "agentSignatures": {
            "present": result.agent_signatures.present,
            "verified": result.agent_signatures.verified,
        },
        "federationWire": {
            "present": result.federation_wire.present,
            "verified": result.federation_wire.verified,
            "failed": result.federation_wire.failed,
            "afterRetirement": result.federation_wire.after_retirement,
        },
        "evidenceBinding": {
            "present": result.evidence_binding.present,
            "verified": result.evidence_binding.verified,
            "clientHashed": result.evidence_binding.client_hashed,
            "failed": result.evidence_binding.failed,
        },
        "historySeal": result.history_seal.to_json(),
        "unsignedProjectionFields": list(result.unsigned_projection_fields),
        "entryCount": {
            "expectedEntries": result.entry_count.expected_entries,
            "statedEntries": result.entry_count.stated_entries,
        },
        "checkpointEvidence": {
            "position": result.checkpoint_evidence.position,
            "state": result.checkpoint_evidence.state,
        },
        "receipts": {"present": result.receipts.present, "verified": result.receipts.verified},
        "checkpointCoverage": result.checkpoint_coverage.to_json(),
        "acknowledgedRewinds": result.acknowledged_rewinds.to_json(),
        "anchors": result.anchors.to_json(),
        "suppliedAcknowledgements": result.supplied_acknowledgements.to_json(),
        "capped": [c.to_json() for c in result.capped],
        "attestations": result.attestations.to_json(),
        "uncomputable": result.uncomputable.to_json(),
    }
    if result.broken_at is not None:
        out["brokenAt"] = {
            "position": result.broken_at.position,
            "code": result.broken_at.code,
            "detail": result.broken_at.detail,
        }
    # Per entry as @agledger/verify prints them, unset fields left out.
    out["entries"] = [
        {
            k: v
            for k, v in (
                ("position", e.position),
                ("valid", e.valid),
                ("code", e.code),
                ("detail", e.detail),
                ("signature", e.signature),
            )
            if v is not None
        }
        for e in result.entries
    ]
    return out


def _format_export_text(
    result: VerifyExportResult,
    keys_given: bool = False,
    federation_keys_given: bool = False,
    expected_entry_count: int | None = None,
    list_anchors: bool = False,
    permit_failed_checks: Sequence[str] = (),
) -> str:
    lines: list[str] = [
        *headline(
            result.verdict,
            "audit-export",
            result.key_trust,
            result.valid,
            len(result.history_seal.unsealed_keys),
            result.pin_predates_successors,
            result.uncomputable,
            result.capped,
        ),
        *(_wrapped(_permit_failure_line(permit_failed_checks), "  ") if permit_failed_checks else []),
        "",
    ]
    lines.append(f"  record            : {result.record_id}")
    lines.append(
        f"  entries           : {result.verified_entries}/{result.total_entries} verified"
    )
    lines.append(
        "  entry count       : "
        f"{_entry_count_summary(result.entry_count, result.total_entries, expected_entry_count, result.checkpoint_evidence)}"
    )
    lines.append(f"  checkpoint        : {_checkpoint_summary(result.checkpoint_evidence)}")
    lines.append(f"  receipts          : {_receipts_summary(result.receipts)}")
    lines.extend(_export_evidence_lines(result, list_anchors))
    lines.extend(cap_lines(result.capped if result.verdict == "unanchored" else []))
    cov = result.signature_coverage
    lines.append(
        f"  signature coverage: signed={cov.signed} unsigned={cov.unsigned} "
        f"skipped={cov.skipped}{_export_batched_suffix(cov.batched, cov.pending)}"
    )
    prov = result.key_provenance
    lines.append(f"  key provenance    : supplied={prov.supplied} embedded={prov.embedded}")
    stale = result.pin_predates_successors
    mark = _consequence_mark(result.verdict, stale, result.uncomputable)
    lines.extend(_key_trust_lines(result.key_trust, mark))
    lines.append(
        "  agent signatures  : "
        f"{_agent_signature_summary(result.agent_signatures, result.agent_signature_check, keys_given, run_failed=not result.valid)}"
    )
    lines.append(
        "  peer messages     : "
        f"{_federation_wire_summary(result.federation_wire.present, result.federation_wire.verified, result.federation_wire.failed, federation_keys_given, result.federation_wire.after_retirement, run_failed=not result.valid)}"
    )
    lines.append(f"  evidence bodies   : {_evidence_binding_summary(result.evidence_binding, run_failed=not result.valid)}")
    hs = result.history_seal
    seal_line = _history_seal_summary(
        hs.sealed,
        hs.unsealed,
        len(hs.unsealed_keys),
        None,
        result.optional_checks.get("history_seal", "skipped_no_input"),
        result.key_trust,
        not result.valid,
    )
    if seal_line is not None:
        lines.append(f"  history seal      : {seal_line}")
    lines.extend(_unsealed_key_line(k, "    ", "export") for k in hs.unsealed_keys)
    if result.broken_at is not None:
        lines.append(
            f"  broken at pos {result.broken_at.position}: [{result.broken_at.code}] "
            f"{result.broken_at.detail or ''}{_marked(result.broken_at.code, mark)}"
        )
        # A key-registry finding is reported at position 0; it keeps its own wording.
        from_listing = next(
            (
                f.distrusted_from
                for f in result.key_trust.findings
                if result.broken_at.position == 0
                and (f.code, f.detail)
                == (result.broken_at.code, result.broken_at.detail)
            ),
            None,
        )
        if not _marked(result.broken_at.code, mark):
            lines.append(f"      -> {_remedy(result.broken_at.code, from_listing)}")
    # A PASS must not be read as vouching for unsigned display projections
    # (e.g. actorDisplayName). The attribution the export's guide points at
    # instead, actorOwnerId/actorId, IS signature-covered, so say whether this
    # run checked it. ``applied`` says the check ran, not that it passed, so a
    # failed run is not told its attribution agrees. As @agledger/verify says it.
    # An export taken with ?evidence=true lists `evidence` among its unsigned
    # fields. It is no display projection: each body is held to the hash its
    # entry signs, and the evidence-bodies line above carries that result.
    fields = [f for f in result.unsigned_projection_fields if f != "evidence"]
    if fields:
        if result.optional_checks.get("actor_attribution") != "applied":
            attribution = (
                "Attribution (actorId/actorOwnerId) carries no signed actor claim in this export, so it was NOT "
                "cross-checked."
            )
        elif result.valid:
            attribution = (
                "Attribution (actorId/actorOwnerId/actorRole) was cross-checked against the signed actor claim and agrees."
            )
        else:
            attribution = (
                "Attribution (actorId/actorOwnerId/actorRole) is cross-checked against the signed actor claim, and "
                "this run did not verify, so nothing above is vouched for."
            )
        lines.append(
            f"  note              : {len(fields)} unsigned display projection field(s) ({', '.join(fields)}) are NOT "
            f"signature-covered. {attribution}"
        )
    if len(fields) < len(result.unsigned_projection_fields):
        lines.append(
            "  note              : inlined evidence bodies sit outside the signature and count only as far as each "
            'was held to the hash its entry signs; see "evidence bodies" above.'
        )
    return "\n".join(lines)


def _camel_json(value: object, leave_out: Sequence[str] = ()) -> Any:
    """A dataclass as the JSON report prints it, its field names in camelCase,
    less the fields ``leave_out`` names. A mapping the export carries
    (``criteria``, ``requestedBy``) keeps its own keys."""
    if dataclasses.is_dataclass(value):
        return {
            re.sub(r"_([a-z])", lambda m: m.group(1).upper(), f.name): _camel_json(getattr(value, f.name))
            for f in dataclasses.fields(value)
            if f.name not in leave_out
        }
    if isinstance(value, list):
        return [_camel_json(v) for v in cast("list[object]", value)]
    return value


def _permit_failure_line(failed_checks: Sequence[str]) -> str:
    """The line under a FAIL headline when a permit check is what failed."""
    evidence_checks = [name for name in failed_checks if name != "chain_intact"]
    if not evidence_checks:
        return "The permit's chain does not verify, so what its entries say is not proven."
    return (
        f"What the entries say about the permit does not hold: {', '.join(evidence_checks)} failed. Each is listed "
        'under "Permit" below.'
    )


_PERMIT_OVERALL = {"consistent": "CONSISTENT", "inconsistent": "INCONSISTENT", "unproven": "NOT PROVEN"}
_PERMIT_MARK = {"passed": "ok  ", "failed": "FAIL", "not_established": "?   "}


def _permit_headline(permit: PermitEvidence) -> str:
    """The permit headline: its consistency, then its status where the export
    establishes one."""
    overall = _PERMIT_OVERALL[permit.overall]
    if permit.status is not None:
        return f"Permit: {overall}, {permit.status}"
    if permit.last_entry_status is None:
        return f"Permit: {overall}"
    last = "" if permit.tail.last_position is None else f" (entry {permit.tail.last_position})"
    return (
        f"Permit: {overall}, {permit.last_entry_status} at the last entry this export holds{last}; "
        "a later entry is not ruled out"
    )


def _actor_phrase(actor: PermitEvidenceActor | None) -> str:
    """Who wrote a permit entry, in one phrase."""
    if actor is None:
        return "an actor the entry does not name"
    if actor.oidc_sub is not None:
        who = actor.oidc_sub + (f" ({actor.oidc_iss})" if actor.oidc_iss is not None else "")
    else:
        named = actor.owner_id if actor.owner_id is not None else actor.key_id
        who = f"{'key' if actor.role is None else actor.role} {'unknown' if named is None else named}"
    party = actor.on_behalf_of
    return who if party is None else f"{who}, on behalf of {party.sub} ({party.iss})"


def _permit_lines(permit: PermitEvidence) -> list[str]:
    """The permit section of the text report: the action, who asked, who
    decided, each use, and the named checks over the chain, with the same check
    names as ``GET /v1/records/{id}/permit-evidence``. As ``@agledger/verify``
    prints it."""
    no_time = "at a time the entry does not give"
    lines = ["", _permit_headline(permit)]
    if permit.action_digest is not None:
        lines.append(f"       Action digest: {permit.action_digest}")
    requester = permit.requested_by
    if requester is not None:
        subject, issuer = requester.get("subject"), requester.get("issuer")
        lines.append(
            f"       Requested by: {subject if isinstance(subject, str) else js_json(requester)}"
            + (f" ({issuer})" if isinstance(issuer, str) else "")
        )
    if permit.request is not None:
        lines.append(f"       Created: {permit.request.requested_at or no_time} by {_actor_phrase(permit.request.actor)}")
    d = permit.decision
    if d.outcome == "none":
        lines.append("       Decision: none")
    else:
        lines.append(
            f"       Decision: {d.outcome}{f' {d.decided_at}' if d.decided_at else ''} by {_actor_phrase(d.actor)}"
            + (f": {js_string(d.statement)}" if d.statement is not None else "")
        )
    if d.outcome == "approved":
        uses = "an unstated number of" if d.redemptions_allowed is None else d.redemptions_allowed
        lines.append(f"       Approval: {uses} use(s){f', until {d.deadline}' if d.deadline else ''}")
    for r in permit.redemptions:
        number = "?" if r.redemption_number is None else r.redemption_number
        request = "unnamed" if r.request_id is None else r.request_id
        lines.append(f"       Use {number}: {r.redeemed_at or no_time}, request {request}")
    revoked = permit.revocation
    if revoked is not None:
        lines.append(
            f"       Revoked:{f' {revoked.revoked_at}' if revoked.revoked_at else ''} by {_actor_phrase(revoked.actor)}"
            + (f": {js_string(revoked.reason)}" if revoked.reason is not None else "")
        )
    expiry = permit.expiry
    if expiry is not None:
        lines.append(
            f"       Expired:{f' {expiry.expired_at}' if expiry.expired_at else ''}"
            + (f" (was {expiry.previous_status})" if expiry.previous_status is not None else "")
        )
    lines.extend(f"       {_PERMIT_MARK[c.outcome]}  {c.name}: {c.detail}" for c in permit.checks)
    lines.extend(f"       --    {n.name}: {n.detail}" for n in permit.not_checked)
    return lines


def _federation_flag_message(message: str) -> str:
    """A federation-key refusal, named by the flag that carried the value."""
    message = re.sub(r"\bfederation_keys\[\d+\]\.history\b", "--federation-key-history", message)
    return re.sub(r"\bfederation_keys\[\d+\]", "--federation-key", message)


def _flag_message(message: str) -> str:
    """A pin parser's message, named by the flag that carried the value."""
    for prefix, flag in (
        ("trust_anchors entry ", "--trust-anchor "),
        ("federation_keys[", "--federation-key ["),
        ("distrusted_keys entry ", "--distrusted-key "),
        ("distrusted_keys names ", "--distrusted-key names "),
    ):
        if message.startswith(prefix):
            return flag + message[len(prefix) :]
    return re.sub(
        r"^(sha256:[0-9a-f]{64}) is a trust anchor and a distrusted key with no instant,",
        r"\1 is a --trust-anchor and a --distrusted-key with no instant,",
        message,
    )


#: verify-core words a finding, note, failure or suggestion for a library
#: caller, so its advice names options (``give distrustedKeys sha256:<hex>@<instant>``,
#: ``pin it (trustAnchors)``). A CLI user gives those as flags, so the report
#: names the flag; the library's own result objects are left as they are. As
#: ``@agledger/verify``'s ``flagWording``.
_OPTION_FLAGS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.ASCII), flag)
    for pattern, flag in (
        (
            r"\badd (sha256:[0-9a-f]{64}) to distrustedKeys\b",
            r"add --distrusted-key \1",
        ),
        (r"\bis in distrustedKeys\b", "is given as a --distrusted-key"),
        (r"\bin trustAnchors\b", "with --trust-anchor"),
        (r"\bNo trustAnchors were given\b", "No --trust-anchor was given"),
        (r"\bdistrustedKeys\b", "--distrusted-key"),
        (r"\btrustAnchors\b", "--trust-anchor"),
        (r"\brequireSuppliedKeys\b", "--require-supplied-keys"),
        (r"\brequireKeyId\b", "--require-key-id"),
        (r"\bagentKeys\b", "--agent-keys"),
        (r"\ballowAfterRetirement\b", "--allow-after-retirement"),
        (r"\ballow_after_retirement\b", "--allow-after-retirement"),
        (r"\bexpectedEntryCount\b", "--expected-entry-count"),
        (r"\bexpected_entry_count\b", "--expected-entry-count"),
        (r"\banchorDocuments\b", "--anchor-doc"),
        (r"\banchor_documents\b", "--anchor-doc"),
        (r"\bas exportDate\b", "with --as-of"),
        (r"(?<![.\w])exportDate\b", "--as-of"),
        (r"\bas export_date\b", "with --as-of"),
        (r"(?<![.\w])export_date\b", "--as-of"),
        (r"(?<![.\w])asOf\b", "--as-of"),
        (r"(?<![.\w])as_of\b", "--as-of"),
        (r"\(acknowledgements\)", "(--acknowledgements)"),
        (r"\bcomplianceRecords\b", "--compliance-record"),
        (r"\bcompliance_records\b", "--compliance-record"),
    )
)


def _flag_wording(text: str) -> str:
    """One prose string from a report, its option names given as this CLI's flags."""
    for pattern, flag in _OPTION_FLAGS:
        text = pattern.sub(flag, text)
    return text


def _key_trust_with_flags(key_trust: KeyTrustReport) -> KeyTrustReport:
    """The prose a key-trust report carries, worded by :func:`_flag_wording`:
    its detail and each finding, note and accounted-for detail. Ids, digests
    and instants are data and pass through as they are."""
    return dataclasses.replace(
        key_trust,
        detail=_flag_wording(key_trust.detail),
        findings=[
            dataclasses.replace(f, detail=_flag_wording(f.detail))
            for f in key_trust.findings
        ],
        notes=[
            dataclasses.replace(n, detail=_flag_wording(n.detail))
            for n in key_trust.notes
        ],
        accounted=[
            dataclasses.replace(n, detail=_flag_wording(n.detail))
            for n in key_trust.accounted
        ],
    )


def _export_result_with_flags(result: VerifyExportResult) -> VerifyExportResult:
    """An export result with its prose (the details verify_export writes)
    worded by :func:`_flag_wording`. As ``@agledger/verify``'s ``exportResultWithFlags``."""
    broken = result.broken_at
    return dataclasses.replace(
        result,
        broken_at=None
        if broken is None
        else dataclasses.replace(
            broken,
            detail=None if broken.detail is None else _flag_wording(broken.detail),
        ),
        entries=[
            dataclasses.replace(
                e, detail=None if e.detail is None else _flag_wording(e.detail)
            )
            for e in result.entries
        ],
        key_trust=_key_trust_with_flags(result.key_trust),
        capped=[dataclasses.replace(c, detail=_flag_wording(c.detail)) for c in result.capped],
        anchors=dataclasses.replace(
            result.anchors,
            verdicts=[dataclasses.replace(v, detail=_flag_wording(v.detail)) for v in result.anchors.verdicts],
            findings=[dataclasses.replace(f, detail=_flag_wording(f.detail)) for f in result.anchors.findings],
        ),
        acknowledged_rewinds=dataclasses.replace(
            result.acknowledged_rewinds,
            items=[dataclasses.replace(a, detail=_flag_wording(a.detail)) for a in result.acknowledged_rewinds.items],
        ),
        supplied_acknowledgements=dataclasses.replace(
            result.supplied_acknowledgements,
            items=[dataclasses.replace(a, detail=_flag_wording(a.detail)) for a in result.supplied_acknowledgements.items],
        ),
    )


def _dump_report_with_flags(report: VerifyReport) -> VerifyReport:
    """A dump report with its prose (failure messages and details) worded by
    :func:`_flag_wording`. As ``@agledger/verify``'s ``dumpReportWithFlags``."""
    return dataclasses.replace(
        report,
        key_trust=_key_trust_with_flags(report.key_trust),
        capped=[dataclasses.replace(c, detail=_flag_wording(c.detail)) for c in report.capped],
        vault=dataclasses.replace(
            report.vault,
            anchors=None
            if report.vault.anchors is None
            else dataclasses.replace(
                report.vault.anchors,
                verdicts=[dataclasses.replace(v, detail=_flag_wording(v.detail)) for v in report.vault.anchors.verdicts],
                capped=[_flag_wording(c) for c in report.vault.anchors.capped],
            ),
            failures=[
                dataclasses.replace(f, message=_flag_wording(f.message))
                for f in report.vault.failures
            ],
            accounted=[
                dataclasses.replace(a, detail=_flag_wording(a.detail))
                for a in report.vault.accounted
            ],
            accounted_checkpoints=[
                dataclasses.replace(a, detail=_flag_wording(a.detail))
                for a in report.vault.accounted_checkpoints
            ],
            unsealed_keys=[
                dataclasses.replace(k, detail=_flag_wording(k.detail)) for k in report.vault.unsealed_keys
            ],
        ),
        org_admin_reads=dataclasses.replace(
            report.org_admin_reads,
            failures=[
                dataclasses.replace(f, message=_flag_wording(f.message))
                for f in report.org_admin_reads.failures
            ],
            accounted=[
                dataclasses.replace(a, detail=_flag_wording(a.detail))
                for a in report.org_admin_reads.accounted
            ],
        ),
    )


def _cannot_verify(message: str, report_format: str, code: Literal["EMPTY_WALK"] | None = None) -> int:
    """Report "no verdict was reached" in the format the caller asked for:
    under ``--report-format json`` it is still JSON, so a machine consumer can
    tell an unreadable target from a broken chain. ``code`` names the reason
    where it has one: ``EMPTY_WALK`` for an export walk that holds no entries."""
    if report_format == "json":
        error: dict[str, Any] = {"kind": "input", **({"code": code} if code is not None else {}), "message": message}
        print(json.dumps({"ok": False, "error": error}, indent=2))
    else:
        print(message, file=sys.stderr)
    return _EXIT_USAGE


def _usage(message: str) -> int:
    """A refusal before the report format is known: plain text and the help."""
    print(f"{message}\n\n{HELP_TEXT}", file=sys.stderr, end="")
    return _EXIT_USAGE


_EXIT_BY_VERDICT = {
    "trusted": _EXIT_OK,
    "unanchored": _EXIT_OK,
    "unverifiable": _EXIT_UNVERIFIABLE,
    "failed": _EXIT_VERIFICATION_FAILED,
}


def _exit_code_for(verdict: str, trust_anchors_given: bool) -> int:
    """A plain run with no pin keeps exiting 0 when unanchored; one that
    supplied a pin and did not anchor to it exits 3. As ``@agledger/verify``."""
    if verdict == "unanchored" and trust_anchors_given:
        return _EXIT_NOT_ANCHORED
    return _EXIT_BY_VERDICT[verdict]


def run_cli(argv: Sequence[str]) -> int:
    """Parse args, verify the target, and return an exit code. Stdout/stderr are
    written directly so the function is also a clean unit-test seam. The
    flags, the refusals and their messages, the headlines and the exit codes
    are ``@agledger/verify``'s ``runCli``'s."""
    try:
        args = parse_args(argv)
    except UsageError as err:
        # The format is not known yet, so a usage error stays plain text.
        return _usage(str(err))
    if args.show_help:
        print(HELP_TEXT, end="")
        return _EXIT_OK
    if args.show_version:
        # Names the verifier for the audit record.
        print(f"agledger-verify {SDK_VERSION} (agledger, Python)")
        return _EXIT_OK
    if args.target is None:
        return _usage("Missing <target>.")

    target = args.target
    report_format = args.report_format
    has_key_policy_flags = (
        args.keys is not None or args.require_key_id is not None or args.require_supplied_keys
    )
    # Parsed before anything is read, so a mistyped pin is a usage error and
    # never a verdict: a run that silently dropped it would read as unanchored.
    try:
        trust_anchors = [f"sha256:{d}" for d in parse_trust_anchors(args.trust_anchors)]
        distrusted_keys = parse_distrusted_keys(args.distrusted_keys)
    except TypeError as err:
        return _cannot_verify(_flag_message(str(err)), report_format)
    if distrusted_keys and not trust_anchors:
        return _cannot_verify(
            "--distrusted-key acts only inside the key-statement walk, which runs from "
            "--trust-anchor; pass the pin as well.",
            report_format,
        )
    try:
        assert_not_pinned_and_distrusted(trust_anchors, distrusted_keys)
    except TypeError as err:
        return _cannot_verify(_flag_message(str(err)), report_format)
    missing = [t for t in args.targets if not os.path.exists(t)]
    if len(missing) == 1:
        return _cannot_verify(f"Cannot read {missing[0]}: no such file or directory.", report_format)
    if missing:
        listed = "\n".join(f"  {m}" for m in missing)
        return _cannot_verify(
            f"Cannot read {len(missing)} of the {len(args.targets)} targets, no such file or directory:\n{listed}",
            report_format,
        )

    agent_keys: list[dict[str, Any]] | None = None
    if args.agent_keys is not None:
        loaded = load_agent_keys(args.agent_keys)
        if isinstance(loaded, str):
            return _cannot_verify(loaded, report_format)
        agent_keys = loaded

    federation_keys: list[dict[str, Any]] | None = None
    if args.federation_keys or args.federation_key_histories:
        parsed_keys = parse_federation_keys(args.federation_keys)
        if isinstance(parsed_keys, str):
            return _cannot_verify(parsed_keys, report_format)
        with_history = attach_federation_key_histories(parsed_keys, args.federation_key_histories)
        if isinstance(with_history, str):
            return _cannot_verify(with_history, report_format)
        federation_keys = with_history

    anchor_documents: list[AnchorDocumentInput] | None = None
    if args.anchor_docs:
        loaded_docs = load_anchor_documents(args.anchor_docs)
        if isinstance(loaded_docs, str):
            return _cannot_verify(loaded_docs, report_format)
        anchor_documents = loaded_docs

    acknowledgements: AcknowledgementFiles | None = None
    if args.acknowledgements:
        loaded_acks = load_acknowledgements(args.acknowledgements)
        if isinstance(loaded_acks, str):
            return _cannot_verify(loaded_acks, report_format)
        acknowledgements = loaded_acks

    # The org-read log: a tree head, an inclusion proof against one, or pages
    # of its two listings.
    from agledger.verify._read_log_cli import (
        read_log_files,
        read_log_flags_given,
        verify_read_log_cli,
    )

    read_log = read_log_files(args.targets)
    if read_log is not None:
        return verify_read_log_cli(read_log, args, trust_anchors, distrusted_keys)
    read_log_flags = read_log_flags_given(args)
    if read_log_flags:
        return _cannot_verify(
            f"{', '.join(read_log_flags)} {'applies' if len(read_log_flags) == 1 else 'apply'} to the org-read log: "
            "a tree head of GET /v1/audit/org-reads/checkpoints as the target.",
            report_format,
        )

    # Page files of the bulk or schema-chain export, or a directory of them.
    from agledger.verify._walk_cli import WalkInputs, export_walk_files, verify_walk_cli

    walk = export_walk_files(args.targets)
    if isinstance(walk, str):
        return _cannot_verify(walk, report_format)
    if walk is not None:
        return verify_walk_cli(
            walk,
            args,
            WalkInputs(trust_anchors, distrusted_keys, agent_keys, federation_keys, anchor_documents, acknowledgements),
        )
    if args.checkpoints:
        return _cannot_verify(
            "--checkpoints applies to export walks (pages of GET /v1/audit-vault/export or GET "
            "/v1/audit-vault/schema-chain/export); a dump carries its own checkpoints, and an /audit-export "
            "embeds its chain's latest.",
            report_format,
        )
    if len(args.targets) > 1:
        return _cannot_verify(
            f"Unexpected positional argument: {args.targets[1]}. More than one target names the page files of "
            "one export walk.",
            report_format,
        )

    # Directory -> full-vault dump.
    if os.path.isdir(target):
        if args.compliance_records:
            return _cannot_verify(
                "--compliance-record applies to /audit-export files only; a dump carries no compliance record "
                "bodies to hold one to.",
                report_format,
            )
        as_of_error = None if args.as_of is None else check_as_of(args.as_of)
        if as_of_error is not None:
            return _cannot_verify(as_of_error, report_format)
        if args.acknowledgements:
            return _cannot_verify(
                "--acknowledgements applies to /audit-export files and export walks; a dump holds the platform-ops "
                "chain whose RESTORE_EPOCH entries are the acknowledgements, verified with their links.",
                report_format,
            )
        # A dump carries its own key registry, so a supplied key set has
        # nothing to override and a silent no-op would read as an audit that
        # honoured the policy.
        if args.expected_entry_count is not None:
            return _cannot_verify(
                "--expected-entry-count applies to /audit-export files and schema-chain walks; a dump holds every chain of "
                "the installation, each held to its own checkpoints.",
                report_format,
            )
        if has_key_policy_flags:
            return _cannot_verify(
                "--keys / --require-key-id / --require-supplied-keys apply to /audit-export files "
                "and export walks; a dump directory carries its own signed key history (vault_signing_keys.ndjson "
                "and vault_key_statements.ndjson). Pin it with --trust-anchor.",
                report_format,
            )
        try:
            report = verify_dump(
                load_dump(target),
                agent_keys=agent_keys,
                federation_keys=federation_keys,
                allow_after_retirement=args.allow_after_retirement,
                trust_anchors=trust_anchors,
                distrusted_keys=distrusted_keys,
                anchor_documents=anchor_documents,
                as_of=args.as_of,
            )
        except DumpLoadError as err:
            return _cannot_verify(_federation_flag_message(str(err)), report_format)
        except TypeError as err:
            # The walk refusing a statement file it cannot order (rows with and
            # without created_at), or an --as-of earlier than a row the dump
            # holds: no verdict was reached.
            message = _flag_wording(_flag_message(_federation_flag_message(str(err))))
            return _cannot_verify(f"{target}: {re.sub(r'^verify_dump: ', '', message)}", report_format)
        report = _dump_report_with_flags(report)
        if report_format == "json":
            print(json.dumps(report.to_json(), indent=2))
        else:
            print(_format_dump_text(report, agent_keys is not None, federation_keys is not None, args.list_anchors))
        return _exit_code_for(report.verdict, bool(trust_anchors))

    export_as_of_error = None if args.as_of is None else check_as_of(args.as_of)
    if export_as_of_error is not None:
        return _cannot_verify(export_as_of_error, report_format)
    compliance_records: list[Mapping[str, Any]] | None = None
    if args.compliance_records:
        loaded_records = load_compliance_records(args.compliance_records)
        if isinstance(loaded_records, str):
            return _cannot_verify(loaded_records, report_format)
        compliance_records = loaded_records

    # File -> parse JSON (from the embedded element when it is the HTML export), branch on exportMetadata.
    try:
        with open(target, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as err:
        return _cannot_verify(_fs_message(err, target), report_format)
    if looks_like_html(raw):
        try:
            raw = embedded_audit_export_json(raw)
        except ValueError as err:
            return _cannot_verify(f"Cannot read {target}: {err}.", report_format)
    try:
        parsed = json.loads(raw)
    except ValueError as err:
        return _cannot_verify(f"Invalid JSON in {target}: {err}", report_format)
    # A page of the cross-record exports is refused by name: it holds part of
    # each chain it touches, so no verdict is reached on it.
    other_export = audit_vault_export_kind(parsed)
    if other_export is not None:
        return _cannot_verify(f"{target}: {NOT_A_RECORD_EXPORT[other_export]}", report_format)
    if not _looks_like_audit_export(parsed):
        return _cannot_verify(
            f"{target} is not a dump directory, a record's audit export (exportMetadata + entries), "
            "nor a page of a walk of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. "
            "Run agledger-verify --help for usage.",
            report_format,
        )

    public_keys: Any = None
    if args.keys is not None:
        loaded_keys = load_supplied_keys(args.keys)
        if isinstance(loaded_keys, str):
            return _cannot_verify(loaded_keys, report_format)
        public_keys = loaded_keys

    # verify_export raises TypeError at the supplied-key boundary when the
    # file's shape is wrong ({keyId: 42}, [null]). Surface it as a usage error
    # rather than an uncaught traceback, so a bad input never reads as a verdict.
    try:
        result = verify_export(
            parsed,
            public_keys=public_keys,
            require_key_id=args.require_key_id,
            require_supplied_keys=args.require_supplied_keys,
            agent_keys=agent_keys,
            federation_keys=federation_keys,
            allow_after_retirement=args.allow_after_retirement,
            trust_anchors=trust_anchors,
            distrusted_keys=distrusted_keys,
            expected_entry_count=args.expected_entry_count,
            anchor_documents=anchor_documents,
            compliance_records=compliance_records,
            export_date=args.as_of,
            acknowledgements=None if acknowledgements is None else acknowledgements.documents,
        )
    except TypeError as err:
        message = _federation_flag_message(str(err))
        if message != str(err):
            return _cannot_verify(message, report_format)
        if public_keys is not None and str(err).startswith("verify_export: public_keys"):
            return _cannot_verify(f"{err}\n{_KEYS_SHAPE}", report_format)
        refusal = acknowledgement_refusal(str(err), None if acknowledgements is None else acknowledgements.files)
        if refusal is not None:
            return _cannot_verify(refusal, report_format)
        return _cannot_verify(
            f"{target}: {re.sub(r'^verify_export: ', '', _flag_wording(_flag_message(str(err))))}", report_format
        )
    # A permit's export also answers who asked for the action, who decided and
    # each use, read off the same verified chain.
    permit = read_permit_evidence(cast("Mapping[str, Any]", parsed), result, args.expected_entry_count)
    # verify_export's result, with its advice naming the flags.
    result = _export_result_with_flags(result)
    if permit is not None:
        permit = dataclasses.replace(
            permit, checks=[dataclasses.replace(c, detail=_flag_wording(c.detail)) for c in permit.checks]
        )
        if permit.failed_checks:
            # A permit's export is judged as a permit: the chain can hold while
            # what it says about the permit does not, and that reads FAIL.
            result = dataclasses.replace(
                result, valid=False, unverifiable=False, pin_not_met=False, pin_predates_successors=False
            )
    if report_format == "json":
        report = _export_to_json(result)
        if permit is not None:
            # The chain result and the verdict are the report's own top level.
            report["permit"] = _camel_json(permit, leave_out=("chain", "verdict", "valid"))
        print(json.dumps(report, indent=2))
    else:
        print(
            _format_export_text(
                result,
                agent_keys is not None,
                federation_keys is not None,
                args.expected_entry_count,
                args.list_anchors,
                () if permit is None else permit.failed_checks,
            )
        )
        if permit is not None:
            print("\n".join(_permit_lines(permit)))
    return _exit_code_for(result.verdict, bool(trust_anchors))


class _ClosedPipeTolerantStdout:
    """``sys.stdout`` for the console script. Once the reader of a pipe has
    gone (``agledger-verify ... | head``), the rest of the report has nowhere
    to go: drop it, rather than raise mid-report, which printed a traceback
    and lost the exit code the run earned."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self.closed_by_reader = False

    def write(self, text: str) -> int:
        if not self.closed_by_reader:
            try:
                self._stream.write(text)
            except BrokenPipeError:
                self._reader_gone()
        return len(text)

    def flush(self) -> None:
        if not self.closed_by_reader:
            try:
                self._stream.flush()
            except BrokenPipeError:
                self._reader_gone()

    def _reader_gone(self) -> None:
        self.closed_by_reader = True
        # The interpreter flushes stdout again at exit; point the descriptor at
        # the null device so that flush has somewhere to go and says nothing.
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, self._stream.fileno())
        finally:
            os.close(devnull)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def main(argv: Sequence[str] | None = None) -> None:
    """Console-script entry point (``agledger-verify``). A reader that closes
    the pipe early ends the output quietly; the exit code is still the one the
    run earned."""
    stdout = _ClosedPipeTolerantStdout(sys.stdout)
    sys.stdout = stdout  # pyright: ignore[reportAttributeAccessIssue]
    try:
        code = run_cli(sys.argv[1:] if argv is None else argv)
        stdout.flush()
    finally:
        sys.stdout = stdout._stream  # pyright: ignore[reportPrivateUsage]
    sys.exit(code)


if __name__ == "__main__":
    main()
