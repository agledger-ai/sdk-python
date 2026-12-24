"""Identifier fields of a request body go out in lowercase, and nothing else in
the body changes."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import respx

from agledger import AgledgerClient, AsyncAgledgerClient
from agledger._body_uuids import UUID_BODY_FIELDS, with_lowercase_ids

BASE = "https://agledger.example.com"
ID = "01a2a98b-4511-7737-b880-6955d4267fea"
UPPER = ID.upper()


def test_the_table_is_exactly_the_body_fields_the_spec_types_as_a_uuid() -> None:
    manifest = json.loads((Path(__file__).parent / "parity" / "routes.json").read_text())
    spec = {
        (r["method"], r["path"]): sorted(r["uuidBodyFields"]) for r in manifest["routes"] if r.get("uuidBodyFields")
    }
    assert spec
    table: dict[tuple[str, str], list[str]] = {}
    for method, pattern, fields in UUID_BODY_FIELDS:
        paths = [
            r["path"]
            for r in manifest["routes"]
            if r["method"] == method and pattern.fullmatch(re.sub(r"\{[^}]+\}", "x", r["path"]))
        ]
        assert len(paths) == 1, (method, pattern.pattern, paths)
        table[(method, paths[0])] = sorted(fields)
    assert table == spec


@respx.mock
async def test_identifiers_go_out_in_lowercase_and_caller_values_as_given() -> None:
    route = respx.post(f"{BASE}/v1/records").mock(return_value=httpx.Response(201, json={}))
    body: dict[str, Any] = {
        "type": "t",
        "principalAgentId": UPPER,
        "dependsOn": [UPPER],
        "requestedBy": {"subject": UPPER, "agentId": UPPER},
        "criteria": {"target": UPPER, "principalAgentId": UPPER},
        "metadata": {"ref": UPPER},
    }
    given = json.loads(json.dumps(body))
    expected = {
        **given, "principalAgentId": ID, "dependsOn": [ID], "requestedBy": {"subject": UPPER, "agentId": ID},
    }
    AgledgerClient(api_key="k", base_url=BASE).request("POST", "/v1/records", json=body)
    assert json.loads(route.calls.last.request.content) == expected
    await AsyncAgledgerClient(api_key="k", base_url=BASE).request("POST", "/v1/records", json=body)
    assert json.loads(route.calls.last.request.content) == expected
    assert body == given


def test_a_body_with_nothing_to_fold_is_returned_as_it_is() -> None:
    same = {"ids": [ID]}
    assert with_lowercase_ids("POST", "/v1/records/batch", same) is same
    other = {"reason": UPPER}
    assert with_lowercase_ids("POST", f"/v1/records/{ID}/cancel", other) is other
    loose: dict[str, Any] = {"requestedBy": "alice", "performerAgentId": "NOT-A-UUID", "dependsOn": None}
    assert with_lowercase_ids("POST", "/v1/records", loose) is loose
    assert with_lowercase_ids("POST", "/v1/records", None) is None
    bulk = {"records": [{"principalAgentId": UPPER}, {"principalAgentId": ID}]}
    assert with_lowercase_ids("post", "/v1/records/bulk?x=1", bulk) == {
        "records": [{"principalAgentId": ID}, {"principalAgentId": ID}]
    }
