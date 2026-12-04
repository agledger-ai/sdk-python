"""Writes ``fixtures/read-log-4.0.0/inputs.json``: the read-log documents and
the cases that verify them, for ``scripts/record-verify-core-exports.mjs`` to
run through verify-core and ``test_verify_read_log_parity.py`` to hold the
Python read-log readers to.

``docs`` maps a name to a document. A case is ``{"fn", "args", "options",
"host"}``: ``fn`` is ``checkpoint``, ``proof``, ``log`` or ``kind``; every
string ``"@<name>"`` in ``args`` or ``options`` stands for ``docs[<name>]``;
options are named as verify-core names them; ``host`` is null, or the host
both sides simulate: ``fips-verify`` (Ed25519 refused at verify),
``fips-key-load`` (Ed25519 refused at key load) or ``below-floor`` (a
Node.js build below the floor that cannot load ML-DSA). A case whose call
raises records ``{"throws": "TypeError"}``. The cases are the ones
verify-core's read-log tests cover. Regenerate with
``uv run --extra verify python -m tests.read_log_parity_inputs``, then
re-record."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from .key_statement_helpers import T0, T1, make_key, statement
from .read_log_fixtures import (
    CHECKPOINT_AT,
    REAL,
    checkpoint_under,
    fixed_key,
    key_document,
    leaves_under,
    make_log,
    proof_of,
    root_of,
    server_read_log,
)

OUT = Path(__file__).parent / "fixtures" / "read-log-4.0.0" / "inputs.json"
MANIFEST = Path(__file__).parent / "fixtures" / "server-3.0.0" / "manifest-dump.json"
COSIGNED_AT = "2026-12-03T09:00:00.000Z"


def _flip(b64: str, at: int) -> str:
    data = bytearray(base64.b64decode(b64))
    data[at] ^= 0x01
    return base64.b64encode(bytes(data)).decode()


def _without(doc: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != key}


def build() -> dict[str, Any]:
    docs: dict[str, Any] = {}
    cases: dict[str, Any] = {}

    def doc(name: str, value: Any) -> str:
        docs[name] = copy.deepcopy(value)
        return f"@{name}"

    def case(cid: str, fn: str, args: list[Any], options: dict[str, Any] | None = None, host: str | None = None) -> None:
        assert cid not in cases, cid
        cases[cid] = {"fn": fn, "args": args, "options": options or {}, "host": host}

    # --- The read log a Server served ---
    real = REAL
    cp = doc("real.cp", real.checkpoints[0])
    keys = doc("real.keys", real.keys)
    pinned = {"publicKeys": keys, "trustAnchors": [real.pin]}
    hashes = [e["leafHash"] for e in real.entries]
    case("real/checkpoint/pinned", "checkpoint", [cp], pinned)
    case("real/checkpoint/unpinned", "checkpoint", [cp], {"publicKeys": keys})
    for m in (0, 1):
        proof = doc(f"real.proof.{m}", proof_of(hashes, m))
        row = doc(f"real.row.{m}", real.dump_rows[m])
        entry = doc(f"real.entry.{m}", real.entries[m])
        for name, leaf in (("row", row), ("entry", entry), ("none", None)):
            case(f"real/proof/{m}/{name}", "proof", [proof, cp, leaf], pinned)
    entries_page = doc("real.entries.page", {"data": real.entries, "total": 2, "hasMore": False, "nextCursor": None})
    cps_page = doc("real.checkpoints.page", {"checkpointing": {}, "data": real.checkpoints})
    rows = doc("real.rows", real.dump_rows)
    cps = doc("real.checkpoints", real.checkpoints)
    case("real/log/listing", "log", [entries_page, cps_page], pinned)
    case("real/log/listing-unpinned", "log", [entries_page, cps_page], {"publicKeys": keys})
    case("real/log/rows", "log", [rows, cps], pinned)
    case("real/log/rows-only", "log", [rows, None], pinned)
    case("real/log/checkpoints-only", "log", [None, cps], pinned)
    case("real/log/nothing", "log", [[], []], {})
    for name, value in {
        "checkpoint": real.checkpoints[0],
        "checkpoint-next-steps": {**real.checkpoints[0], "nextSteps": []},
        "checkpoints": {"checkpointing": {}, "data": real.checkpoints, "total": 1, "hasMore": False, "nextCursor": None},
        "checkpoints-empty": {"checkpointing": {}, "data": [], "total": 0, "hasMore": False, "nextCursor": None},
        "proof": proof_of([real.entries[0]["leafHash"]], 0),
        "entries": {"data": real.entries, "total": 2, "hasMore": False, "nextCursor": None},
        "entries-empty": {"data": [], "total": 0, "hasMore": False, "nextCursor": None},
        "entry": real.entries[0],
        "dump-row": real.dump_rows[0],
        "export": {"exportMetadata": {}, "entries": []},
        "keys": real.keys,
        "array": [real.checkpoints[0]],
        "string": "not a document",
    }.items():
        case(f"kind/{name}", "kind", [doc(f"kind.{name}", value)])

    # --- Every frozen dump vector with a read log, walked as documents ---
    manifest = json.loads(MANIFEST.read_text())
    for v in manifest["vectors"]:
        file: str = v["file"]
        vector = file.removeprefix("dump/")
        if not file.startswith(("dump/valid", "dump/tenant-", "dump/valid-tenant-")):
            continue
        if any(w in file for w in ("distrust", "identity", "history")):
            continue
        try:
            log = server_read_log(vector)
        except (FileNotFoundError, StopIteration):
            continue
        options: dict[str, Any] = {"publicKeys": doc(f"vector.{vector}.keys", log.keys)}
        anchors = (v.get("options") or {}).get("trustAnchors")
        if anchors is not None:
            options["trustAnchors"] = anchors
        cid = f"vector/{vector}"
        cid = cid if cid not in cases else f"{cid}/{len([c for c in cases if c.startswith(cid)]) + 1}"
        case(
            cid,
            "log",
            [doc(f"vector.{vector}.rows", log.dump_rows), doc(f"vector.{vector}.checkpoints", log.checkpoints)],
            options,
        )

    # --- A tree head ---
    key = fixed_key("Ed25519", "log")
    t = make_log(5, key)
    t_cp = doc("t5.cp", t.checkpoint)
    t_keys = doc("t5.keys", t.keys)
    t_opts = {"publicKeys": t_keys, "trustAnchors": [t.pin]}
    case("head/genuine", "checkpoint", [t_cp], t_opts)
    case("head/genuine-unpinned", "checkpoint", [t_cp], {"publicKeys": t_keys})
    case("head/no-keys", "checkpoint", [t_cp], {})
    case("head/root", "checkpoint", [doc("t5.cp.root", {**t.checkpoint, "rootHash": "00" * 32})], t_opts)
    case("head/size", "checkpoint", [doc("t5.cp.size", {**t.checkpoint, "treeSize": 4})], t_opts)
    envelope = t.checkpoint["coseSign1Base64"]
    case(
        "head/signature-byte",
        "checkpoint",
        [doc("t5.cp.sig", {**t.checkpoint, "coseSign1Base64": _flip(envelope, len(base64.b64decode(envelope)) - 1)})],
        t_opts,
    )
    case(
        "head/payload-byte",
        "checkpoint",
        [doc("t5.cp.payload", {**t.checkpoint, "coseSign1Base64": _flip(envelope, 40)})],
        t_opts,
    )
    other = fixed_key("Ed25519", "other")
    wrong = checkpoint_under(other, tree_size=5, root_hash=t.checkpoint["rootHash"], kid=key.kid)
    case("head/signed-by-another-key", "checkpoint", [doc("t5.cp.wrong", wrong)], t_opts)
    unreached = doc("t5.cp.unreached", checkpoint_under(other, tree_size=5, root_hash=t.checkpoint["rootHash"]))
    other_doc = key_document([(other, T0, None, [statement("genesis", other, signers=[other], activated_at=T0)])])
    both = doc("t5.keys.both", {"data": [*t.keys["data"], *other_doc["data"]]})
    case("head/key-unanchored", "checkpoint", [unreached], {"publicKeys": both, "trustAnchors": [t.pin]})
    case("head/key-missing", "checkpoint", [unreached], t_opts)
    case("head/both-unpinned", "checkpoint", [unreached], {"publicKeys": both})
    case("head/pin-reaches-no-key", "checkpoint", [t_cp], {"publicKeys": t_keys, "trustAnchors": [f"sha256:{other.digest}"]})
    for name, edit in {
        "org": {"orgId": "00000000-0000-0000-0000-000000000001"},
        "log": {"logId": "another-log"},
        "time": {"checkpointAt": "2026-12-01T00:00:00.000Z"},
        "unsigned-field": {"signingKeyId": None},
        "kid-number": {"signingKeyId": 7},
        "size-negative": {"treeSize": -1},
        "size-string": {"treeSize": "5"},
        "root-upper": {"rootHash": t.checkpoint["rootHash"].upper()},
        "envelope-garbage": {"coseSign1Base64": "bm90IGNib3I="},
    }.items():
        case(f"head/field/{name}", "checkpoint", [doc(f"t5.cp.field.{name}", {**t.checkpoint, **edit})], t_opts)
    case("head/field/no-log-id", "checkpoint", [doc("t5.cp.nolog", _without(t.checkpoint, "logId"))], t_opts)
    case("head/field/no-key-id", "checkpoint", [doc("t5.cp.nokid", _without(t.checkpoint, "signingKeyId"))], t_opts)
    case("head/throws/no-envelope", "checkpoint", [doc("t5.cp.noenv", _without(t.checkpoint, "coseSign1Base64"))], t_opts)
    case("head/throws/page", "checkpoint", [doc("page.empty", {"data": []})], {})
    case(
        "head/throws/distrust-without-anchors",
        "checkpoint",
        [t_cp],
        {"publicKeys": t_keys, "distrustedKeys": [f"sha256:{'a' * 64}"]},
    )

    # Its key window, at the signed time.
    t0_s = int(_ms(T0) / 1000)
    early = checkpoint_under(key, tree_size=5, root_hash=t.checkpoint["rootHash"], iat=t0_s - 3600)
    case("window/not-yet-active", "checkpoint", [doc("t5.cp.early", early)], t_opts)
    g = fixed_key("Ed25519", "g")
    k = fixed_key("Ed25519", "k")
    genesis = statement("genesis", g, signers=[g], activated_at=T0)
    closure = statement("closure", g, endorser=k, signers=[k], activated_at=T0, retired_at=T1, created_at=T1)
    succ = statement("succession", k, endorser=g, signers=[g, k], activated_at=T1)
    retired_doc = doc("gk.keys.retired", key_document([(g, T0, T1, [genesis, closure]), (k, T1, None, [succ])]))
    late = checkpoint_under(g, tree_size=5, root_hash=t.checkpoint["rootHash"])
    case("window/expired", "checkpoint", [doc("gk.cp.late", late)], {"publicKeys": retired_doc, "trustAnchors": [f"sha256:{g.digest}"]})

    # distrustedKeys.
    succ_open = statement("succession", k, endorser=g, signers=[g, k], activated_at=T1)
    gk_doc = doc("gk.keys", key_document([(g, T0, None, [genesis]), (k, T1, None, [succ_open])]))
    k_rows = leaves_under(k, 3)
    head = doc("gk.cp", checkpoint_under(k, tree_size=3, root_hash=root_of([r["leaf_hash"] for r in k_rows])))
    g_pin = f"sha256:{g.digest}"
    case("distrust/none", "checkpoint", [head], {"publicKeys": gk_doc, "trustAnchors": [g_pin]})
    case(
        "distrust/before",
        "checkpoint",
        [head],
        {"publicKeys": gk_doc, "trustAnchors": [g_pin], "distrustedKeys": [f"sha256:{k.digest}@2026-10-01T00:00:00.000000Z"]},
    )
    case(
        "distrust/after",
        "checkpoint",
        [head],
        {"publicKeys": gk_doc, "trustAnchors": [g_pin], "distrustedKeys": [f"sha256:{k.digest}@2026-12-31T00:00:00.000000Z"]},
    )
    case(
        "distrust/whole-key",
        "checkpoint",
        [head],
        {"publicKeys": gk_doc, "trustAnchors": [g_pin], "distrustedKeys": [f"sha256:{k.digest}"]},
    )
    case(
        "distrust/log",
        "log",
        [doc("gk.rows", k_rows), [head]],
        {"publicKeys": gk_doc, "trustAnchors": [g_pin], "distrustedKeys": [f"sha256:{k.digest}@2026-10-01T00:00:00.000000Z"]},
    )

    # Unsigned.
    unsigned = {**checkpoint_under(key, tree_size=5, root_hash=t.checkpoint["rootHash"], kid="0000000000000000"), "signingKeyId": None}
    unsigned_ref = doc("t5.cp.unsigned", unsigned)
    case("unsigned/after-signing", "checkpoint", [unsigned_ref], t_opts)
    case("unsigned/no-keys", "checkpoint", [unsigned_ref], {})

    # --- A witness co-signature ---
    witness = fixed_key("Ed25519", "witness")
    es = fixed_key("ES256", "witness-es")
    env_bytes = base64.b64decode(envelope)
    raw = witness.private_key.sign(env_bytes)

    def cosigned(name: str, sig: str | None, key_id: str | None = "auditor-1", base: dict[str, Any] | None = None) -> str:
        return doc(
            f"cosigned.{name}",
            {**(base or t.checkpoint), "witnessKeyId": key_id, "witnessSignature": sig, "witnessCosignedAt": COSIGNED_AT},
        )

    w_opts = {**t_opts, "cosignerKeys": {"auditor-1": witness.public_key}}
    case("cosign/base64", "checkpoint", [cosigned("base64", base64.b64encode(raw).decode())], w_opts)
    case("cosign/base64url", "checkpoint", [cosigned("base64url", base64.urlsafe_b64encode(raw).decode().rstrip("="))], w_opts)
    case("cosign/hex", "checkpoint", [cosigned("hex", raw.hex())], w_opts)
    case("cosign/hex-padded", "checkpoint", [cosigned("hex-padded", f"  {raw.hex().upper()}\n")], w_opts)
    altered = bytearray(raw)
    altered[0] ^= 0x01
    case("cosign/altered", "checkpoint", [cosigned("altered", base64.b64encode(bytes(altered)).decode())], w_opts)
    case("cosign/garbage", "checkpoint", [cosigned("garbage", "not a signature!")], w_opts)
    case("cosign/altered-unpinned", "checkpoint", ["@cosigned.altered"], {"publicKeys": t_keys, "cosignerKeys": {"auditor-1": witness.public_key}})
    case(
        "cosign/list-form",
        "checkpoint",
        ["@cosigned.base64"],
        {**t_opts, "cosignerKeys": [{"keyId": "auditor-1", "publicKey": witness.public_key}]},
    )
    for encoding in ("raw", "der"):
        der = es.private_key.sign(env_bytes, ec.ECDSA(SHA256()))
        r_, s_ = decode_dss_signature(der)
        sig = der if encoding == "der" else r_.to_bytes(32, "big") + s_.to_bytes(32, "big")
        case(
            f"cosign/ecdsa-{encoding}",
            "checkpoint",
            [cosigned(f"ecdsa-{encoding}", base64.b64encode(sig).decode(), "auditor-es")],
            {"publicKeys": t_keys, "cosignerKeys": [{"keyId": "auditor-es", "publicKey": es.public_key}]},
        )
    case("cosign/no-key", "checkpoint", ["@cosigned.base64"], t_opts)
    case("cosign/no-key-required", "checkpoint", ["@cosigned.base64"], {**t_opts, "requireCosignature": True})
    case("cosign/absent-required", "checkpoint", [t_cp], {**w_opts, "requireCosignature": True})
    case("cosign/verified-required", "checkpoint", ["@cosigned.base64"], {**w_opts, "requireCosignature": True})
    case("cosign/half", "checkpoint", [cosigned("half", None)], w_opts)
    case(
        "cosign/on-failed-head",
        "checkpoint",
        [cosigned("on-failed-head", base64.b64encode(raw).decode(), base={**t.checkpoint, "rootHash": "00" * 32})],
        w_opts,
    )
    case("cosign/unsigned-head", "checkpoint", [cosigned("unsigned", base64.b64encode(raw).decode(), base=unsigned)], {"cosignerKeys": {"auditor-1": witness.public_key}})
    case("cosign/throws/not-a-key", "checkpoint", [t_cp], {"cosignerKeys": {"w": "bm90IGEga2V5"}})
    case("cosign/throws/entry-shape", "checkpoint", [t_cp], {"cosignerKeys": [{"keyId": "w"}]})
    case("cosign/throws/require-not-boolean", "checkpoint", [t_cp], {"requireCosignature": "yes"})

    # --- An inclusion proof ---
    t7 = make_log(7, fixed_key("Ed25519", "log7"))
    t7_cp = doc("t7.cp", t7.checkpoint)
    t7_opts = {"publicKeys": doc("t7.keys", t7.keys), "trustAnchors": [t7.pin]}
    for m in range(7):
        p = doc(f"t7.proof.{m}", proof_of(t7.hashes, m))
        case(f"proof/t7/{m}/row", "proof", [p, t7_cp, doc(f"t7.row.{m}", t7.rows[m])], t7_opts)
        case(f"proof/t7/{m}/entry", "proof", [p, t7_cp, doc(f"t7.entry.{m}", t7.entries[m])], t7_opts)
    proof2 = proof_of(t.hashes, 2)
    p2 = doc("t5.proof.2", proof2)
    case("proof/index", "proof", [doc("t5.proof.index", {**proof2, "leafIndex": 3}), t_cp, None], t_opts)
    case("proof/other-leaf", "proof", [p2, t_cp, doc("t5.entry.3", t.entries[3])], t_opts)
    path = list(proof2["path"])
    path[0] = f"{path[0][:62]}{'01' if path[0].endswith('00') else '00'}"
    case("proof/path-byte", "proof", [doc("t5.proof.path", {**proof2, "path": path}), t_cp, doc("t5.row.2", t.rows[2])], t_opts)
    case("proof/smaller-tree", "proof", [doc("t5.proof.smaller", proof_of(t.hashes[:4], 2)), t_cp, "@t5.row.2"], t_opts)
    case("proof/leaf-hash", "proof", [doc("t5.proof.leafhash", {**proof2, "leafHash": "ab" * 32}), t_cp, None], t_opts)
    case("proof/path-not-strings", "proof", [doc("t5.proof.pathnum", {**proof2, "path": [1, 2, 3]}), t_cp, None], t_opts)
    case("proof/other-org", "proof", [p2, t_cp, doc("t5.entry.2.org", {**t.entries[2], "orgId": "00000000-0000-0000-0000-000000000009"})], t_opts)
    case("proof/on-failed-head", "proof", [p2, "@t5.cp.root", "@t5.row.2"], t_opts)
    case("proof/unpinned", "proof", [p2, t_cp, "@t5.row.2"], {"publicKeys": t_keys})
    t3 = make_log(3, fixed_key("Ed25519", "log3"))
    t3_cp = doc("t3.cp", t3.checkpoint)
    t3_opts = {"publicKeys": doc("t3.keys", t3.keys), "trustAnchors": [t3.pin]}
    case("proof/no-tree-size", "proof", [doc("t3.proof.nosize", _without(proof_of(t3.hashes, 1), "treeSize")), t3_cp, None], t3_opts)
    case("proof/throws/not-a-proof", "proof", [t3_cp, t3_cp, None], t3_opts)
    case("proof/throws/not-a-leaf", "proof", [doc("t3.proof.1", proof_of(t3.hashes, 1)), t3_cp, {"leafIndex": 1}], t3_opts)
    row1 = dict(t.rows[1])
    row1["cose_sign1"] = _flip(row1["cose_sign1"], len(base64.b64decode(row1["cose_sign1"])) - 3)
    p1 = doc("t5.proof.1", proof_of(t.hashes, 1))
    case("proof/leaf-bytes", "proof", [p1, t_cp, doc("t5.row.1.bytes", row1)], t_opts)
    t3_p1 = "@t3.proof.1"
    for name, edit in {
        "record": {"record_id": "13c0d09f-e5f4-4543-9481-999999999999"},
        "context": {"read_context": "interactive:graph"},
        "filter": {"filter_applied": "party-full"},
        "time": {"read_at": "2026-12-01T00:00:00.000Z"},
        "caller": {"caller_key_id": "16089b1c-b45b-483c-b16f-000000000000"},
        "org": {"org_id": "00000000-0000-0000-0000-000000000009"},
        "batch": {"export_batch_id": "00000000-0000-0000-0000-00000000000b"},
        "oidc": {"actor_oidc_iss": "https://idp.example", "actor_oidc_sub": "someone"},
        "oidc-iss-only": {"actor_oidc_iss": "https://idp.example"},
        "oidc-null": {"actor_oidc_iss": None, "actor_oidc_sub": None},
        "leaf-hash-upper": {"leaf_hash": t3.rows[1]["leaf_hash"].upper()},
    }.items():
        case(f"proof/column/{name}", "proof", [t3_p1, t3_cp, doc(f"t3.row.1.{name}", {**t3.rows[1], **edit})], t3_opts)

    # --- A walk over the log ---
    t6 = make_log(6, fixed_key("Ed25519", "log6"))
    t6_opts = {"publicKeys": doc("t6.keys", t6.keys), "trustAnchors": [t6.pin]}
    small = checkpoint_under(
        t6.key,
        id="01a23af5-a06d-7378-9720-000000000004",
        tree_size=4,
        root_hash=root_of(t6.hashes[:4]),
        iat=int(_ms(CHECKPOINT_AT) / 1000) - 60,
    )
    t6_cp = doc("t6.cp", t6.checkpoint)
    t6_small = doc("t6.cp.small", small)
    case("walk/partial", "log", [doc("t6.entries.0-5", t6.entries[:5]), [t6_cp, t6_small]], t6_opts)
    case("walk/middle", "log", [doc("t6.entries.2-", t6.entries[2:]), [t6_cp]], t6_opts)
    case("walk/full", "log", [doc("t6.entries", t6.entries), [t6_cp, t6_small]], t6_opts)
    case("walk/rows-and-entries", "log", [[doc("t6.rows.0-3", t6.rows[:3]), doc("t6.entries.3-", {"data": t6.entries[3:]})], [t6_cp]], t6_opts)
    case("walk/rows-over-entries", "log", [["@t6.entries", doc("t6.rows", t6.rows)], [t6_cp]], t6_opts)
    case("walk/no-checkpoints", "log", ["@t6.rows", []], t6_opts)
    case("walk/unpinned", "log", ["@t6.entries", ["@t6.cp", "@t6.cp.small"]], {"publicKeys": "@t6.keys"})
    t4 = make_log(4, fixed_key("Ed25519", "log4"))
    t4_cp = doc("t4.cp", t4.checkpoint)
    t4_opts = {"publicKeys": doc("t4.keys", t4.keys), "trustAnchors": [t4.pin]}
    swapped = [({**e, "leafHash": "ab" * 32} if i == 2 else e) for i, e in enumerate(t4.entries)]
    case("walk/root-mismatch", "log", [doc("t4.entries.swapped", swapped), [t4_cp]], t4_opts)
    case("walk/gap", "log", [doc("t4.entries.gap", [t4.entries[0], t4.entries[1], t4.entries[3]]), [t4_cp]], t4_opts)
    fork = checkpoint_under(t4.key, id="01a23af5-a06d-7378-9720-0000000000ff", tree_size=4, root_hash="cd" * 32)
    case("walk/fork", "log", [doc("t4.entries", t4.entries), [t4_cp, doc("t4.cp.fork", fork)]], t4_opts)
    case("walk/page-conflict", "log", [doc("t4.entries.conflict", [*t4.entries, swapped[2]]), [t4_cp]], t4_opts)
    case("walk/page-twice", "log", [[{"data": "@t4.entries"}, {"data": "@t4.entries"}], [t4_cp]], t4_opts)
    case("walk/row-conflict", "log", [doc("t4.rows.conflict", [*t4.rows, {**t4.rows[1], "cose_sign1": _flip(t4.rows[1]["cose_sign1"], 30)}]), [t4_cp]], t4_opts)
    case("walk/hash-not-hex", "log", [doc("t4.entries.badhash", [t4.entries[0], {**t4.entries[1], "leafHash": "xyz"}]), [t4_cp]], t4_opts)
    case("walk/index-negative", "log", [doc("t4.entries.negative", [{**t4.entries[0], "leafIndex": -1}, *t4.entries[1:]]), [t4_cp]], t4_opts)
    case("walk/leaf-failed", "log", [doc("t4.rows.bad", [t4.rows[0], {**t4.rows[1], "read_context": "x"}, *t4.rows[2:]]), [t4_cp]], t4_opts)
    case("walk/head-above", "log", [doc("t4.entries.0-2", t4.entries[:2]), [t4_cp]], t4_opts)
    t3b = t3
    other3 = leaves_under(t3b.key, 3, 60)
    case(
        "walk/link",
        "log",
        [doc("t3.rows.linked", [t3b.rows[0], other3[1], t3b.rows[2]]), []],
        {"publicKeys": "@t3.keys", "trustAnchors": [t3b.pin]},
    )
    case("walk/link-from-one", "log", [doc("t3.rows.1-", t3b.rows[1:]), []], {"publicKeys": "@t3.keys", "trustAnchors": [t3b.pin]})
    case("walk/throws/two-orgs", "log", [doc("t2.entries", make_log(2, key).entries), [{**t.checkpoint, "orgId": "00000000-0000-0000-0000-000000000009"}]], {})
    case("walk/throws/not-rows", "log", ["not a page", []], {})
    case("walk/throws/not-a-leaf", "log", [[{"leafIndex": 0}], []], {})
    case("walk/throws/not-a-checkpoint", "log", [[], [{"treeSize": 1}]], {})

    # --- A host that refuses Ed25519 (at verify, or at key load) ---
    es_log = make_log(3, fixed_key("ES256", "es-log"))
    es_raw = witness.private_key.sign(base64.b64decode(es_log.checkpoint["coseSign1Base64"]))
    es_cosigned = doc(
        "es3.cp.cosigned",
        {**es_log.checkpoint, "witnessKeyId": "auditor", "witnessSignature": base64.b64encode(es_raw).decode(), "witnessCosignedAt": COSIGNED_AT},
    )
    es_opts = {"publicKeys": doc("es3.keys", es_log.keys), "trustAnchors": [es_log.pin], "cosignerKeys": {"auditor": witness.public_key}}
    bad_path = doc("real.proof.0.badpath", {**proof_of(hashes, 0), "path": ["00" * 32]})
    row0 = dict(real.dump_rows[0])
    row0["cose_sign1"] = _flip(row0["cose_sign1"], len(base64.b64decode(row0["cose_sign1"])) - 2)
    row0_ref = doc("real.row.0.bytes", row0)
    for host in ("fips-verify", "fips-key-load"):
        for label, options in (("pinned", pinned), ("unpinned", {"publicKeys": keys})):
            case(f"{host}/{label}/checkpoint", "checkpoint", [cp], options, host)
            case(f"{host}/{label}/proof-row", "proof", ["@real.proof.1", cp, "@real.row.1"], options, host)
            case(f"{host}/{label}/proof-entry", "proof", ["@real.proof.1", cp, "@real.entry.1"], options, host)
            case(f"{host}/{label}/log", "log", [rows, cps], options, host)
            case(f"{host}/{label}/listing", "log", [entries_page, cps_page], options, host)
        case(f"{host}/root", "checkpoint", [doc("real.cp.root", {**real.checkpoints[0], "rootHash": "00" * 32})], pinned, host)
        case(f"{host}/bad-path", "proof", [bad_path, cp, "@real.entry.0"], pinned, host)
        case(f"{host}/leaf-bytes", "proof", ["@real.proof.0", cp, row0_ref], pinned, host)
        case(f"{host}/pin-reaches-no-key", "checkpoint", [cp], {"publicKeys": keys, "trustAnchors": [f"sha256:{other.digest}"]}, host)
        case(f"{host}/cosign-seen", "checkpoint", [es_cosigned], es_opts, host)
        case(f"{host}/cosign-required", "checkpoint", [es_cosigned], {**es_opts, "requireCosignature": True}, host)
        case(f"{host}/cosign-required-unpinned", "checkpoint", [es_cosigned], {**_without(es_opts, "trustAnchors"), "requireCosignature": True}, host)

    # --- A Node.js build below the floor, which cannot load ML-DSA ---
    pq = make_log(3, make_key("ML-DSA-87"))
    pq_cp = doc("pq3.cp", pq.checkpoint)
    pq_opts = {"publicKeys": doc("pq3.keys", pq.keys), "trustAnchors": [pq.pin]}
    case("below-floor/checkpoint", "checkpoint", [pq_cp], pq_opts, "below-floor")
    case("below-floor/proof", "proof", [doc("pq3.proof.1", proof_of(pq.hashes, 1)), pq_cp, doc("pq3.row.1", pq.rows[1])], pq_opts, "below-floor")
    case("below-floor/log", "log", [doc("pq3.rows", pq.rows), [pq_cp]], pq_opts, "below-floor")
    case("below-floor/unpinned", "checkpoint", [pq_cp], {"publicKeys": "@pq3.keys"}, "below-floor")
    case("pq/checkpoint", "checkpoint", [pq_cp], pq_opts)
    case("pq/log", "log", ["@pq3.rows", [pq_cp]], pq_opts)

    return {"docs": docs, "cases": cases}


def _ms(instant: str) -> int:
    from agledger.verify.key_statements import rfc3339_ms

    value = rfc3339_ms(instant)
    assert value is not None
    return value


def resolve(value: Any, docs: dict[str, Any]) -> Any:
    """``value`` with every ``"@<name>"`` replaced by a copy of ``docs[<name>]``."""
    if isinstance(value, str) and value.startswith("@"):
        return copy.deepcopy(docs[value[1:]])
    if isinstance(value, list):
        return [resolve(v, docs) for v in value]  # pyright: ignore[reportUnknownVariableType]
    if isinstance(value, dict):
        return {k: resolve(v, docs) for k, v in value.items()}  # pyright: ignore[reportUnknownVariableType]
    return value


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), indent=1) + "\n")
    print(f"wrote {OUT}")
