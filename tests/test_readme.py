"""README examples that have to run against a Server in any state."""

import ast
import re
from pathlib import Path

import httpx
import respx

BASE = "https://agledger.example.com"
README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
BLOCKS = re.findall(r"```python\n(.*?)```", README, re.DOTALL)


@respx.mock
def test_the_org_read_example_runs_on_a_server_with_no_tree_head_yet(monkeypatch, capsys):
    monkeypatch.setenv("AGLEDGER_API_KEY", "k")
    monkeypatch.setenv("AGLEDGER_API_URL", BASE)
    empty = {"data": [], "hasMore": False, "nextCursor": None}
    keys = {
        **empty, "canonicalization": "RFC8949-CDE", "anchoredFrom": None,
        "keyStatementFormat": "application/vnd.agledger.key-statement+cbor",
    }
    respx.get(f"{BASE}/v1/verification-keys").mock(return_value=httpx.Response(200, json=keys))
    sweep = {
        "cron": "0 */6 * * *", "intervalMinutes": 360, "nextRunAt": "2026-04-27T06:00:00Z",
        "lastCheckpointAt": None, "source": "worker",
    }
    respx.get(f"{BASE}/v1/audit/org-reads").mock(return_value=httpx.Response(200, json=empty))
    respx.get(f"{BASE}/v1/audit/org-reads/checkpoints").mock(
        return_value=httpx.Response(200, json={**empty, "checkpointing": sweep})
    )
    [block] = [b for b in BLOCKS if "verify_org_read_log(leaves, heads" in b]
    exec(compile(block, "README.md", "exec"), {})
    assert capsys.readouterr().out.count("\n") == 1  # the walk's own line


def test_every_example_client_names_its_base_url():
    calls = [
        node
        for block in BLOCKS
        if "AgledgerClient(" in block
        for node in ast.walk(ast.parse(block))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id.endswith("AgledgerClient")
    ]
    assert len(calls) > 5
    for call in calls:
        assert "base_url" in {keyword.arg for keyword in call.keywords}, ast.unparse(call)
