"""The offline verifier imports and runs without httpx, which some hosts
cannot import (on a FIPS-only OpenSSL build of Python, ``hashlib`` has no
``md5``, and httpx reads it at import). The SDK's public names still load on
first use."""

from __future__ import annotations

import pickle
import subprocess
import sys
from pathlib import Path

import agledger

EXPORT = Path(__file__).resolve().parent / "fixtures" / "server-3.0.0" / "export" / "valid.json"


def _run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=False)


def test_importing_the_verifier_leaves_httpx_unimported() -> None:
    done = _run("import sys, agledger.verify, agledger.verify.cli; print('httpx' in sys.modules)")
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "False"


def test_the_cli_runs_to_exit_0_where_httpx_cannot_be_imported() -> None:
    done = _run(
        "import sys; sys.modules['httpx'] = None\n"
        "sys.argv = ['agledger-verify', " + repr(str(EXPORT)) + "]\n"
        "from agledger._verify_entry import main\n"
        "main()\n"
    )
    assert done.returncode == 0, done.stderr
    assert "[VERIFIED, NOT ANCHORED]" in done.stdout


def test_the_cli_runs_where_hashlib_has_no_md5_and_httpx_does_not_import_there() -> None:
    """As on a host whose OpenSSL is FIPS-only: the verifier runs, and the
    HTTP client's dependency does not import."""
    done = _run(
        "import hashlib, sys\n"
        "del hashlib.md5\n"
        "sys.argv = ['agledger-verify', " + repr(str(EXPORT)) + "]\n"
        "from agledger._verify_entry import main\n"
        "try:\n"
        "    main()\n"
        "except SystemExit as e:\n"
        "    code = e.code\n"
        "else:\n"
        "    code = 0\n"
        "try:\n"
        "    import httpx\n"
        "except AttributeError:\n"
        "    print('httpx: no import')\n"
        "sys.exit(code)\n"
    )
    assert done.returncode == 0, done.stderr
    assert "httpx: no import" in done.stdout


def test_the_lazy_names_load_on_use_and_are_listed() -> None:
    from agledger import (
        AgledgerClient,
        AsyncAgledgerClient,
        OidcCertExchangeError,
        RateLimitInfo,
    )

    assert AgledgerClient.__module__ == "agledger._client"
    assert AsyncAgledgerClient.__name__ == "AsyncAgledgerClient"
    assert RateLimitInfo.__module__ == "agledger._http"
    assert issubclass(OidcCertExchangeError, agledger.APIError)
    names = dir(agledger)
    assert {"AgledgerClient", "oidc_cert_credential", "BearerToken", "__version__"} <= set(names)
    assert all(hasattr(agledger, n) for n in agledger.__all__)
    try:
        _ = agledger.NoSuchName  # type: ignore[attr-defined]  # pyright: ignore[reportAttributeAccessIssue]
    except AttributeError as err:
        assert "NoSuchName" in str(err)
    else:
        raise AssertionError("an unknown name resolved")


def test_classes_and_errors_pickle_through_their_defining_modules() -> None:
    assert pickle.loads(pickle.dumps(agledger.AgledgerClient)) is agledger.AgledgerClient
    assert pickle.loads(pickle.dumps(agledger.OidcCertExchangeError)) is agledger.OidcCertExchangeError
    err = agledger.APIConnectionError("unreachable")
    back = pickle.loads(pickle.dumps(err))
    assert type(back) is agledger.APIConnectionError
    assert str(back) == "unreachable"


def test_the_client_import_names_the_missing_md5_where_httpx_cannot_be_imported() -> None:
    """``from agledger import AgledgerClient`` says why, rather than only
    "cannot import name"."""
    done = _run(
        "import hashlib, sys\n"
        "del hashlib.md5\n"
        "try:\n"
        "    from agledger import AgledgerClient\n"
        "except ImportError as e:\n"
        "    print(type(e.__cause__).__name__, '|', e)\n"
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("AttributeError | agledger.AgledgerClient needs httpx"), done.stdout
    assert "agledger-verify" in done.stdout
