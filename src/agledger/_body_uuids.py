"""The request-body fields that name a row by UUID, per route.

The Server folds a UUID in a path, a query or a header to lowercase and refuses
one in a JSON body that is not lowercase (400, with the lowercase id in its
``recoveryHint``), so the SDK sends these fields in the spelling the API
returns. Only identifier fields are listed: ``criteria``, ``metadata`` and every
other caller-owned value go out exactly as given. A test holds this table to
the body fields the spec types as a UUID.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, Final, cast

# Method, the route's path, and its fields: dotted paths, with ``[]`` after a
# name whose value is an array.
UUID_BODY_FIELDS: Final[tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...]] = (
    (
        "POST",
        re.compile(r"/v1/records"),
        (
            "dependsOn[]", "orgId", "parentRecordId", "performerAgentId", "principalAgentId",
            "requestedBy.agentId", "supersedesRecordId",
        ),
    ),
    (
        "POST",
        re.compile(r"/v1/records/bulk"),
        (
            "records[].dependsOn[]", "records[].orgId", "records[].parentRecordId",
            "records[].performerAgentId", "records[].principalAgentId", "records[].supersedesRecordId",
        ),
    ),
    ("POST", re.compile(r"/v1/records/batch"), ("ids[]",)),
    ("POST", re.compile(r"/v1/records/[^/]+/verdict"), ("completionId",)),
    ("POST", re.compile(r"/v1/records/[^/]+/evaluate"), ("completionIds[]",)),
    ("POST", re.compile(r"/v1/compliance/export"), ("filters.orgId", "filters.recordIds[]", "filters.rootRecordId")),
    ("POST", re.compile(r"/v1/schemas/import"), ("orgId",)),
    ("POST", re.compile(r"/v1/auth/oidc/cert"), ("agentId",)),
    ("POST", re.compile(r"/v1/admin/agents"), ("orgId",)),
    ("POST", re.compile(r"/v1/admin/api-keys"), ("ownerId",)),
    ("POST", re.compile(r"/v1/admin/api-keys/bulk-revoke"), ("keyIds[]", "ownerId")),
    ("POST", re.compile(r"/v1/admin/vault/anchors/verify"), ("recordId",)),
    ("POST", re.compile(r"/v1/admin/vault/scan"), ("recordId", "recordIds[]")),
    (
        "POST",
        re.compile(r"/v1/admin/records/import"),
        ("orgId", "records[].performerAgentId", "records[].principalAgentId"),
    ),
    ("POST", re.compile(r"/v1/admin/trusted-issuers"), ("orgId",)),
    ("POST", re.compile(r"/federation/v1/admin/peering-tokens"), ("boundOrgId", "peerHubId")),
    ("POST", re.compile(r"/federation/v1/admin/peers/[^/]+/resend"), ("recordId",)),
    ("POST", re.compile(r"/federation/v1/admin/dlq/recover"), ("peerHubId", "recordId")),
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE | re.ASCII)


def _fold(value: Any, segments: Sequence[str]) -> Any:
    """``value`` with the field at ``segments`` lowercased where it is a UUID,
    copying only what changes."""
    if not segments:
        if not isinstance(value, str) or not _UUID.fullmatch(value):
            return value
        lowered = value.lower()
        return value if lowered == value else lowered
    if not isinstance(value, dict):
        return value
    held = cast("dict[str, Any]", value)
    head, rest = segments[0], segments[1:]
    key = head.removesuffix("[]")
    if key not in held:
        return held
    child: Any = held[key]
    if head == key:
        folded = _fold(child, rest)
        return held if folded is child else {**held, key: folded}
    if not isinstance(child, (list, tuple)):
        return held
    items = cast("Sequence[Any]", child)
    folded_items = [_fold(item, rest) for item in items]
    if all(after is before for after, before in zip(folded_items, items, strict=True)):
        return held
    return {**held, key: folded_items}


def with_lowercase_ids(method: str, path: str, body: Any) -> Any:
    """The body to send for ``method`` on ``path``: ``body`` itself, or a copy
    with its identifier fields in lowercase when one was not. The caller's
    object is never changed."""
    route = path.split("?", 1)[0].rstrip("/")
    for verb, pattern, fields in UUID_BODY_FIELDS:
        if verb == method.upper() and pattern.fullmatch(route):
            for field in fields:
                body = _fold(body, field.split("."))
            return body
    return body
