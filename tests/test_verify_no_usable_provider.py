"""A ``cryptography`` build that computes nothing on this host reads
COULD NOT VERIFY, and says so: its cause is that build and the OpenSSL
configuration, never an algorithm.

The state, measured: a pip wheel of ``cryptography`` carries its own
OpenSSL. Under an OpenSSL configuration that activates only a FIPS provider
and sets ``default_properties = fips=yes``, where that OpenSSL cannot
activate the module (it is absent, or the host's own OpenSSL loaded the same
``fips.so`` into the process first, as Python's ``hashlib`` does before the
verifier touches ``cryptography``), nothing it fetches resolves. Every
operation fails, with these exceptions:

- SHA-256 and SHA-384 hashing, and ECDSA verify under P-256 and P-384:
  ``cryptography.exceptions.InternalError`` ("Unknown OpenSSL error ...
  inner_evp_generic_fetch:unsupported ... Algorithm (SHA384 : 95)");
- loading an Ed25519 or ML-DSA SubjectPublicKeyInfo: ``ValueError("Invalid
  key")``; loading a P-256 or P-384 point succeeds;
- ``cryptography`` still reports FIPS enabled.

Simulated here the way ``test_verify_fips_runtime.py`` simulates a FIPS
provider, by raising those exceptions from the ``cryptography`` entry points,
so the known-answer probes and the real dispatch meet the same refusal. The
last test produces the real state where this host can, in a subprocess.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from agledger._runtime_crypto import declared_key_algorithm
from agledger.verify import verify_dump, verify_export
from agledger.verify.cli import run_cli

from .key_statement_helpers import (
    T0,
    TestKey,
    ed25519_history_es384_successor,
    make_key,
    ms,
    pub,
    resigned_under,
    statement,
)
from .walk_fixtures import LIVE, live_pin

verify_export_module = importlib.import_module("agledger.verify.verify_export")
read_log_module = importlib.import_module("agledger.verify.read_log")
runtime_crypto = importlib.import_module("agledger._runtime_crypto")

LIVE_DUMP = Path(__file__).parent / "fixtures" / "live-2.0.0" / "dump"

ALGORITHMS = ("ES384", "ES256", "Ed25519", "ML-DSA-65")
#: Every algorithm name a sentence could wrongly put a refusal down to.
NAMES = ("Ed25519", "EdDSA", "ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

_FETCH = (
    "Unknown OpenSSL error. This error is commonly encountered\n                    when another library is "
    "not cleaning up the OpenSSL error\n                    stack. If you are using cryptography with another "
    "library\n                    that uses OpenSSL try disabling it before reporting a bug.\n                    "
    "Otherwise please file an issue at\n                    https://github.com/pyca/cryptography/issues with\n"
    "                    information on how to reproduce this. (error:0308010C:digital envelope routines:"
    "inner_evp_generic_fetch:unsupported:crypto/evp/evp_fetch.c:476:Global default library context, Algorithm "
    "({digest}), Properties (), error:03000086:digital envelope routines:evp_md_init_internal:initialization "
    "error:crypto/evp/digest.c:192:)"
)


def _internal_error(digest: str) -> Exception:
    from cryptography.exceptions import InternalError

    return InternalError(_FETCH.format(digest=digest), [])


def _clear_caches() -> None:
    runtime_crypto._CACHE.clear()
    verify_export_module._KEY_ALG_CACHE.clear()


@pytest.fixture(autouse=True)
def _clean_caches() -> Any:
    """The probes memoize per process: each test starts and ends clean, so no
    answer from a broken host outlives its test."""
    _clear_caches()
    yield
    _clear_caches()


def _no_provider_on(mp: pytest.MonkeyPatch) -> None:
    """Make ``cryptography`` a build with no usable OpenSSL provider. Applied
    after a test has made and signed its keys, which needs the real library."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def no_hash(*_args: Any, **_kwargs: Any) -> Any:
        raise _internal_error("SHA256 : 103")

    def no_ecdsa(self: Any, signature: bytes, data: bytes, algorithm: Any) -> None:
        raise _internal_error("SHA384 : 95" if self.curve.name == "secp384r1" else "SHA256 : 103")

    real_load = serialization.load_der_public_key

    def load(data: bytes, *args: Any, **kwargs: Any) -> Any:
        if declared_key_algorithm(bytes(data)) is not None:
            raise ValueError("Invalid key")
        return real_load(data, *args, **kwargs)

    concrete_ec = type(ec.generate_private_key(ec.SECP384R1()).public_key())
    mp.setattr(hashes, "Hash", no_hash)
    mp.setattr(concrete_ec, "verify", no_ecdsa)
    mp.setattr(serialization, "load_der_public_key", load)
    mp.setattr(verify_export_module, "_load_der_public_key", load)
    mp.setattr(read_log_module, "_load_der_public_key", load)
    # The build still reports FIPS enabled in this state.
    mp.setattr(verify_export_module, "_openssl_fips_active", lambda: True)
    mp.setattr(runtime_crypto, "openssl_fips_active", lambda: True)
    mp.setenv("OPENSSL_CONF", "/etc/agledger/openssl-fips/openssl-fips.cnf")
    _clear_caches()


@pytest.fixture
def no_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """A ``cryptography`` build with no usable OpenSSL provider."""
    _no_provider_on(monkeypatch)


@pytest.fixture
def es384_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A host that computes everything but P-384 ECDSA: one algorithm refused."""
    from cryptography.hazmat.primitives.asymmetric import ec

    concrete_ec = type(ec.generate_private_key(ec.SECP384R1()).public_key())
    real_verify = concrete_ec.verify

    def refuse_p384(self: Any, signature: bytes, data: bytes, algorithm: Any) -> None:
        if self.curve.name == "secp384r1":
            raise _internal_error("SHA384 : 95")
        real_verify(self, signature, data, algorithm)

    monkeypatch.setattr(concrete_ec, "verify", refuse_p384)
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: True)
    _clear_caches()


def _genesis_export(k: TestKey) -> dict[str, Any]:
    """valid.json re-signed under ``k``, with its genesis statement: pin
    ``sha256:<k.digest>`` and a host that computes ``k``'s algorithm reads
    it trusted."""
    genesis = statement("genesis", k, signers=[k], activated_at=T0)
    exp = resigned_under(k)
    m = exp["exportMetadata"]
    m.pop("checkpointEvidence", None)
    m["signingPublicKeys"] = {k.kid: k.public_key}
    m["signingKeyWindows"] = {k.kid: {"activatedAt": ms(T0), "retiredAt": None}}
    m["anchoredFrom"] = f"sha256:{k.digest}"
    m["signingKeyStatements"] = {k.kid: [pub(genesis, "2026-09-01T00:00:00.000100Z")]}
    return exp


def _names_only(text: str, allowed: set[str]) -> None:
    """``text`` names no algorithm outside ``allowed``."""
    for name in NAMES:
        if name not in allowed:
            assert name not in text, f"{name} named in: {text}"


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


# --- the library ---


@pytest.mark.parametrize("alg", ALGORITHMS)
@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "unpinned"])
def test_an_export_reads_could_not_verify_and_names_the_build_not_an_algorithm(alg: Any, pinned: bool) -> None:
    k = make_key(alg)
    exp = _genesis_export(k)
    with pytest.MonkeyPatch.context() as mp:
        # Built before the host is broken: signing needs the real library.
        _no_provider_on(mp)
        r = verify_export(exp, trust_anchors=[f"sha256:{k.digest}"] if pinned else None)

        assert (r.verdict, r.valid) == ("unverifiable", False)
        assert r.broken_at is not None and r.broken_at.code == "CHAIN_UNSUPPORTED_ALGORITHM"
        assert all(e.code in (None, "CHAIN_UNSUPPORTED_ALGORITHM") for e in r.entries)
        u = r.uncomputable
        assert [(a.algorithm, a.cause) for a in u.algorithms] == [(alg, "host")]
        assert u.host_runtime is not None and u.host_runtime.state == "no-usable-provider"
        hr = u.to_json()["hostRuntime"]
        assert hr["state"] == "no-usable-provider"
        assert hr["library"].startswith("cryptography ")
        assert hr["opensslConf"] == "/etc/agledger/openssl-fips/openssl-fips.cnf"

        detail = r.broken_at.detail
        assert f"commits to {alg}" in detail
        assert "has no usable OpenSSL provider" in detail
        assert "python3-cryptography" in detail
        _names_only(detail, {alg})
        text = verify_export_module.unverifiable_detail(u)
        assert "has no usable OpenSSL provider" in text
        assert "python3-cryptography" in text
        assert "create it with --system-site-packages before installing agledger" in _flat(text)
        assert "pin the Server's current key of an algorithm this host computes" not in text
        _names_only(text, {alg})


def test_an_es384_record_with_ed25519_history_names_neither_algorithm_as_the_cause() -> None:
    """An ES384 record whose key history starts under Ed25519, pinned at the
    ES384 key: the run that blamed EdDSA for an ES384 key."""
    exp, pin, _, _ = ed25519_history_es384_successor(entries_under="ES384")
    with pytest.MonkeyPatch.context() as mp:
        _no_provider_on(mp)
        r = verify_export(exp, trust_anchors=[pin])
        assert r.verdict == "unverifiable"
        assert {a.algorithm for a in r.uncomputable.algorithms} == {"Ed25519", "ES384"}
        assert r.broken_at is not None
        assert "EdDSA" not in r.broken_at.detail
        _names_only(r.broken_at.detail, {"ES384"})
        text = verify_export_module.unverifiable_detail(r.uncomputable)
        assert "EdDSA" not in text
        assert "refused to compute any of them, because this cryptography build" in text


def test_one_refused_algorithm_is_named_as_itself_and_no_build_is_blamed(es384_refused: Any) -> None:
    """The baseline still computes, so the refusal is ES384's own: no
    ``hostRuntime``, no EdDSA, the usual remedy."""
    assert runtime_crypto.runtime_computes_nothing() is False
    k = make_key("ES384")
    r = verify_export(_genesis_export(k), trust_anchors=[f"sha256:{k.digest}"])
    assert r.verdict == "unverifiable"
    assert r.uncomputable.host_runtime is None
    assert "hostRuntime" not in r.uncomputable.to_json()
    assert r.broken_at is not None
    detail = r.broken_at.detail
    assert "commits to ES384, which this verifier build supports but this HOST RUNTIME refused to compute." in detail
    assert "no usable OpenSSL provider" not in detail
    _names_only(detail, {"ES384"})
    text = verify_export_module.unverifiable_detail(r.uncomputable)
    assert "This verifier build supports ES384, but this HOST RUNTIME refused to compute it." in text
    _names_only(text, {"ES384"})


def test_a_healthy_host_computes_the_baseline() -> None:
    _clear_caches()
    assert runtime_crypto.runtime_computes_nothing() is False
    k = make_key("ES384")
    r = verify_export(_genesis_export(k), trust_anchors=[f"sha256:{k.digest}"])
    assert r.verdict == "trusted"
    assert r.uncomputable.host_runtime is None


def test_a_dump_reads_could_not_verify_with_the_build_named(no_provider: Any) -> None:
    from agledger.verify import load_dump

    report = verify_dump(load_dump(LIVE_DUMP))
    assert (report.verdict, report.ok) == ("unverifiable", False)
    assert report.uncomputable.host_runtime is not None
    assert report.uncomputable.to_json()["hostRuntime"]["state"] == "no-usable-provider"
    text = verify_export_module.unverifiable_detail(report.uncomputable)
    assert "EdDSA" not in text
    assert "has no usable OpenSSL provider" in text


def test_a_webhook_refusal_names_the_build_not_an_algorithm(no_provider: Any) -> None:
    from agledger._errors import SignatureAlgorithmUnavailableError
    from agledger.webhooks.verify import (
        _assert_runtime_can_compute,  # pyright: ignore[reportPrivateUsage]
    )

    for alg in ALGORITHMS:
        with pytest.raises(SignatureAlgorithmUnavailableError) as raised:
            _assert_runtime_can_compute(alg)
        message = str(raised.value)
        assert "has no usable OpenSSL provider" in message
        assert "python3-cryptography" in message
        assert "run the receiver under an OpenSSL configuration" in message
        _names_only(message, {alg})


# --- the CLI ---


def _cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = run_cli(argv)
    return code, capsys.readouterr().out


@pytest.mark.parametrize("alg", ALGORITHMS)
@pytest.mark.parametrize("pinned", [True, False], ids=["pinned", "unpinned"])
def test_the_cli_reads_could_not_verify_exits_4_and_names_the_build(
    alg: Any, pinned: bool, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    k = make_key(alg)
    target = tmp_path / "export.json"
    target.write_text(json.dumps(_genesis_export(k)))
    pin = ["--trust-anchor", f"sha256:{k.digest}"] if pinned else []
    with pytest.MonkeyPatch.context() as mp:
        _no_provider_on(mp)
        code, out = _cli([str(target), *pin], capsys)
        assert code == 4
        assert out.splitlines()[0] == "[COULD NOT VERIFY] AGLedger offline verification (audit-export)"
        flat = _flat(out)
        assert "has no usable OpenSSL provider" in flat
        assert "python3-cryptography" in flat
        assert "[FAIL]" not in out
        _names_only(flat, {alg})

        code, out = _cli([str(target), *pin, "--report-format", "json"], capsys)
        assert code == 4
        parsed = json.loads(out)
        assert (parsed["verdict"], parsed["valid"]) == ("unverifiable", False)
        assert parsed["uncomputable"]["algorithms"] == [{"algorithm": alg, "cause": "host"}]
        assert parsed["uncomputable"]["hostRuntime"]["state"] == "no-usable-provider"


def test_a_bulk_walk_reads_could_not_verify_and_names_the_build(
    no_provider: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _cli([str(LIVE / "bulk-ndjson"), "--trust-anchor", live_pin()], capsys)
    assert code == 4
    assert out.startswith("[COULD NOT VERIFY] AGLedger offline verification (bulk export walk)")
    flat = _flat(out)
    assert "has no usable OpenSSL provider" in flat
    _names_only(flat, {"ML-DSA-87"})
    code, out = _cli([str(LIVE / "bulk-ndjson"), "--trust-anchor", live_pin(), "-f", "json"], capsys)
    assert code == 4
    parsed = json.loads(out)
    assert parsed["verdict"] == "unverifiable"
    assert parsed["uncomputable"]["hostRuntime"]["state"] == "no-usable-provider"


# --- the real state, where this host can produce it ---

# A FIPS provider at a path that holds none, the only provider activated, and
# only FIPS-approved implementations fetched: a cryptography build that
# carries its own OpenSSL is left with nothing it can fetch.
_CONF = textwrap.dedent(
    """\
    config_diagnostics = 1
    openssl_conf = openssl_init
    [openssl_init]
    providers = provider_sect
    alg_section = algorithm_sect
    [provider_sect]
    fips = fips_sect
    [fips_sect]
    module = {module}
    activate = 1
    [algorithm_sect]
    default_properties = fips=yes
    """
)

_PROBE = (
    "import hashlib; hashlib.sha256(b'x')\n"
    "from cryptography.hazmat.primitives import hashes\n"
    "try:\n"
    "    hashes.Hash(hashes.SHA256())\n"
    "except Exception:\n"
    "    print('no-usable-provider')\n"
)


def test_the_real_state_reads_could_not_verify_where_this_host_produces_it(tmp_path: Path) -> None:
    conf = tmp_path / "openssl-fips.cnf"
    conf.write_text(_CONF.format(module=tmp_path / "absent" / "fips.so"))
    env = {**os.environ, "OPENSSL_CONF": str(conf)}
    probe = subprocess.run([sys.executable, "-c", _PROBE], env=env, capture_output=True, text=True, timeout=60)
    if probe.returncode != 0 or probe.stdout.strip() != "no-usable-provider":
        pytest.skip("this Python and cryptography build cannot produce the state (hashlib or the probe failed)")

    k = make_key("ES384")
    target = tmp_path / "export.json"
    target.write_text(json.dumps(_genesis_export(k)))
    run = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from agledger._verify_entry import main; sys.exit(main())",
            str(target),
            "--trust-anchor",
            f"sha256:{k.digest}",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert run.returncode == 4, run.stdout + run.stderr
    assert run.stdout.startswith("[COULD NOT VERIFY]")
    flat = _flat(run.stdout)
    assert "has no usable OpenSSL provider" in flat
    assert f"OPENSSL_CONF={conf}" in flat
    _names_only(flat, {"ES384"})


def test_the_unsupported_algorithm_suggestion_names_no_algorithm() -> None:
    """The finding names the algorithm refused and why; the suggestion
    printed under it names none, so it never gives EdDSA as the cause of
    another algorithm's refusal."""
    from agledger.verify.failures import suggestion

    _names_only(suggestion("CHAIN_UNSUPPORTED_ALGORITHM"), set())


@pytest.mark.parametrize("alg", ["ES384", "ES256"])
@pytest.mark.parametrize("fips", [False, True], ids=["fips-off", "fips-on"])
def test_an_ecdsa_refusal_never_names_eddsa(alg: str, fips: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """One ECDSA curve refused, with or without a FIPS provider active: no
    line names EdDSA or Ed25519, and the suggestion names no algorithm."""
    from cryptography.hazmat.primitives.asymmetric import ec

    from agledger.verify.failures import suggestion

    k = make_key(alg)
    exp = _genesis_export(k)
    curve = "secp384r1" if alg == "ES384" else "secp256r1"
    concrete_ec = type(ec.generate_private_key(ec.SECP384R1()).public_key())
    real_verify = concrete_ec.verify

    def refuse(self: Any, signature: bytes, data: bytes, algorithm: Any) -> None:
        if self.curve.name == curve:
            raise _internal_error("SHA384 : 95")
        real_verify(self, signature, data, algorithm)

    monkeypatch.setattr(concrete_ec, "verify", refuse)
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: fips)
    _clear_caches()
    r = verify_export(exp, trust_anchors=[f"sha256:{k.digest}"])
    assert r.verdict == "unverifiable"
    texts = [r.broken_at.detail if r.broken_at else "", *(e.detail or "" for e in r.entries)]
    texts += [suggestion(e.code) for e in r.entries if e.code is not None]  # type: ignore[arg-type]
    joined = "\n".join(texts)
    assert alg in joined
    assert "EdDSA" not in joined and "Ed25519" not in joined


def test_the_refusal_reason_is_given_only_when_known(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal_reason = verify_export_module._refusal_reason  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: False)
    assert refusal_reason("Ed25519") is None
    assert refusal_reason("ES384") is None
    assert refusal_reason("ES256") is None
    monkeypatch.setattr(verify_export_module, "_openssl_fips_active", lambda: True)
    assert refusal_reason("Ed25519") == "the OpenSSL FIPS provider is active, and it carries no EdDSA"
    assert refusal_reason("ES384") is None
    assert refusal_reason("ML-DSA-87") == "the OpenSSL FIPS provider active on this host did not compute it"
