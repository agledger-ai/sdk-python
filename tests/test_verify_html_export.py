"""``agledger-verify`` reads the HTML audit export (``?format=html``) from the
JSON export the page embeds, so the saved page verifies as it is."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agledger.verify.cli import run_cli

_REPO_ROOT = Path(__file__).resolve().parents[1]
# Server 3.0.0 output, frozen: these tests are written against its files, keys and pins.
_CORPUS = Path(__file__).resolve().parent / "fixtures" / "server-3.0.0" / "export"
_HTML = Path(__file__).resolve().parent / "fixtures" / "html-export"
_KEYS = str(_CORPUS / "keys-oob.json")
_PIN = "sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e"


def test_the_page_the_server_rendered_verifies_as_the_json_it_embeds(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["--keys", _KEYS, "--trust-anchor", _PIN, "--report-format", "json"]
    assert run_cli([str(_HTML / "valid.html"), *args]) == 0
    from_html = capsys.readouterr().out
    assert run_cli([str(_CORPUS / "valid.json"), *args]) == 0
    assert from_html == capsys.readouterr().out


def test_a_tampered_page_fails_as_the_tampered_json_does(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli([str(_HTML / "hash-mismatch.html"), "--keys", _KEYS]) == 1
    assert "CHAIN_HASH_MISMATCH" in capsys.readouterr().out


def test_a_page_with_no_embedded_export_or_with_two_cannot_be_verified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    none = tmp_path / "none.html"
    none.write_text("<!DOCTYPE html><html><body></body></html>")
    assert run_cli([str(none)]) == 2
    assert 'no <script id="agledger-audit-export"> element' in capsys.readouterr().err

    page = (_HTML / "valid.html").read_text()
    match = re.search(r'<script type="application/json" id="agledger-audit-export">[^\n]*</script>', page)
    assert match is not None
    two = tmp_path / "two.html"
    two.write_text(page.replace(match.group(0), match.group(0) * 2))
    assert run_cli([str(two), "--report-format", "json"]) == 2
    message = json.loads(capsys.readouterr().out)["error"]["message"]
    assert '2 <script id="agledger-audit-export"> elements' in message
