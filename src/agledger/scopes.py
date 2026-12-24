"""
AGLedger SDK: API Key Scopes

Mirrors the Server's scope profiles, as served by ``GET /v1/scope-profiles``.
A scope or profile the Server adds appears here only in a later release of
this SDK.
"""

from __future__ import annotations

from typing import Literal, TypedDict

ApiKeyRole = Literal["admin", "agent", "platform"]


class Scopes:
    """API key scope constants."""

    # Record lifecycle
    RECORDS_READ: str = "records:read"
    RECORDS_WRITE: str = "records:write"

    # Completions
    COMPLETIONS_READ: str = "completions:read"
    COMPLETIONS_WRITE: str = "completions:write"

    # Permits. ``permits:approve`` decides a permit (approve, deny, revoke);
    # ``permits:redeem`` lets the agent that created one use it.
    PERMITS_APPROVE: str = "permits:approve"
    PERMITS_REDEEM: str = "permits:redeem"

    # Webhooks
    WEBHOOKS_READ: str = "webhooks:read"
    WEBHOOKS_MANAGE: str = "webhooks:manage"

    # Audit & compliance
    AUDIT_READ: str = "audit:read"
    COMPLIANCE_READ: str = "compliance:read"
    COMPLIANCE_WRITE: str = "compliance:write"

    # Agents
    AGENTS_READ: str = "agents:read"
    # Writes the caller's own agent row: its descriptive fields, external
    # references and capability declaration. ``agents:manage`` implies it
    # (see ``SCOPE_IMPLICATIONS``).
    AGENTS_SELF: str = "agents:self"
    AGENTS_MANAGE: str = "agents:manage"

    # Disputes. ``disputes:read`` views a dispute; ``disputes:write`` opens one,
    # adds evidence, withdraws and resolves.
    DISPUTES_READ: str = "disputes:read"
    DISPUTES_WRITE: str = "disputes:write"

    # Events & drift
    EVENTS_READ: str = "events:read"
    DRIFT_READ: str = "drift:read"

    # Schemas
    SCHEMAS_READ: str = "schemas:read"
    SCHEMAS_WRITE: str = "schemas:write"
    SCHEMAS_ADMIN: str = "schemas:admin"

    # Administration
    ADMIN_KEYS: str = "admin:keys"
    ADMIN_SYSTEM: str = "admin:system"
    ADMIN_BACKFILL: str = "admin:backfill"


SCOPE_IMPLICATIONS: dict[str, tuple[str, ...]] = {
    Scopes.AGENTS_MANAGE: (Scopes.AGENTS_SELF,),
}
"""Scopes a held scope carries with it (``scopeImplications`` on
``GET /v1/scope-profiles``). A key holding the key of an entry holds every
scope it lists on every scope check, though its stored list does not name
them."""


class ScopeProfile(TypedDict):
    """Scope profile definition. Mirrors an entry of the Server's scope profiles."""

    name: str
    description: str
    allowed_roles: tuple[ApiKeyRole, ...]
    scopes: tuple[str, ...]


ScopeProfileName = Literal[
    "admin-observer",
    "admin-standard",
    "admin-iac",
    "admin-schema",
    "agent-full",
    "agent-readonly",
    "agent-performer-only",
    "agent-approver",
    "agent-checker",
]

SCOPE_PROFILES: dict[ScopeProfileName, ScopeProfile] = {
    "admin-observer": {
        "name": "admin-observer",
        "description": "Read-only admin; audit, compliance, events, disputes, drift, schemas, webhooks, records, completions",
        "allowed_roles": ("admin",),
        "scopes": (
            Scopes.AUDIT_READ,
            Scopes.COMPLIANCE_READ,
            Scopes.EVENTS_READ,
            Scopes.DISPUTES_READ,
            Scopes.DRIFT_READ,
            Scopes.SCHEMAS_READ,
            Scopes.WEBHOOKS_READ,
            Scopes.RECORDS_READ,
            Scopes.COMPLETIONS_READ,
        ),
    },
    "admin-standard": {
        "name": "admin-standard",
        "description": (
            "Default admin for an org: manages agents, webhooks, API keys and the org's own Types, acts on any "
            "record in the org, and reads audit and compliance data. Cannot manage platform-level Types or other "
            "orgs; use admin-schema for platform-level Type authority. It holds permits:approve and permits:redeem so "
            "that it can mint approver and checker keys; permits:approve also lets the admin key itself deny and "
            "revoke any permit in the org, but not approve one: an admin key carries no identity to compare with the "
            "party that asked, so an approval takes an agent-approver key or an admin OIDC bearer; and "
            "permits:redeem gives it nothing to call, because only the agent that created a permit redeems it."
        ),
        "allowed_roles": ("admin",),
        "scopes": (
            Scopes.AUDIT_READ,
            Scopes.COMPLIANCE_READ,
            Scopes.COMPLIANCE_WRITE,
            Scopes.EVENTS_READ,
            Scopes.DISPUTES_READ,
            Scopes.DISPUTES_WRITE,
            Scopes.DRIFT_READ,
            Scopes.SCHEMAS_READ,
            Scopes.SCHEMAS_WRITE,
            Scopes.WEBHOOKS_READ,
            Scopes.WEBHOOKS_MANAGE,
            Scopes.AGENTS_READ,
            Scopes.AGENTS_MANAGE,
            Scopes.ADMIN_KEYS,
            Scopes.ADMIN_SYSTEM,
            Scopes.RECORDS_READ,
            Scopes.RECORDS_WRITE,
            Scopes.COMPLETIONS_READ,
            Scopes.COMPLETIONS_WRITE,
            Scopes.PERMITS_APPROVE,
            Scopes.PERMITS_REDEEM,
        ),
    },
    "admin-iac": {
        "name": "admin-iac",
        "description": (
            "Infrastructure provisioning for a pipeline: manages agents, webhooks and API keys, and registers and "
            "manages the org's own Types, including testing a payload against a Type. Cannot reach "
            "platform-level Types or other orgs."
        ),
        "allowed_roles": ("admin",),
        "scopes": (
            Scopes.ADMIN_KEYS,
            Scopes.AGENTS_READ,
            Scopes.AGENTS_MANAGE,
            Scopes.WEBHOOKS_READ,
            Scopes.WEBHOOKS_MANAGE,
            Scopes.SCHEMAS_READ,
            Scopes.SCHEMAS_WRITE,
        ),
    },
    "admin-schema": {
        "name": "admin-schema",
        "description": (
            "Type registry management: create, version, disable and enable Types, including platform-level "
            "Types. For operators who manage the Type catalogue and need nothing else."
        ),
        "allowed_roles": ("admin",),
        "scopes": (
            Scopes.SCHEMAS_READ,
            Scopes.SCHEMAS_WRITE,
            Scopes.SCHEMAS_ADMIN,
        ),
    },
    "agent-full": {
        "name": "agent-full",
        "description": (
            "Full agent; record lifecycle, completions, disputes, events, schemas, self-audit of own records, "
            "self-introspection of own drift, and writes to its own agent row (agentClass, ownerRef, orgUnit, "
            "description, agentCardUrl; external references; capability declaration; never the oidcIss/oidcSub binding)"
        ),
        "allowed_roles": ("agent",),
        "scopes": (
            Scopes.RECORDS_READ,
            Scopes.RECORDS_WRITE,
            Scopes.COMPLETIONS_READ,
            Scopes.COMPLETIONS_WRITE,
            Scopes.AGENTS_READ,
            Scopes.AGENTS_SELF,
            Scopes.DISPUTES_READ,
            Scopes.DISPUTES_WRITE,
            Scopes.EVENTS_READ,
            Scopes.SCHEMAS_READ,
            Scopes.AUDIT_READ,
            Scopes.COMPLIANCE_READ,
            Scopes.DRIFT_READ,
        ),
    },
    "agent-readonly": {
        "name": "agent-readonly",
        "description": "Read-only agent; view own records, completions, and audit trail",
        "allowed_roles": ("agent",),
        "scopes": (
            Scopes.RECORDS_READ,
            Scopes.COMPLETIONS_READ,
            Scopes.AUDIT_READ,
            Scopes.COMPLIANCE_READ,
        ),
    },
    "agent-performer-only": {
        "name": "agent-performer-only",
        "description": (
            "Performer agent; can deliver completions, read records, and self-audit, but cannot be principal "
            "of new records. It does not carry records:write, so it cannot accept or reject a proposal "
            "(POST /v1/records/{id}/accept or /reject): it performs records that reach it already ACTIVE "
            "(autoActivate, or activated by the principal). A performer that must consent to proposals needs "
            "agent-full, or custom scopes that add records:write."
        ),
        "allowed_roles": ("agent",),
        "scopes": (
            Scopes.RECORDS_READ,
            Scopes.COMPLETIONS_READ,
            Scopes.COMPLETIONS_WRITE,
            Scopes.SCHEMAS_READ,
            Scopes.AUDIT_READ,
            Scopes.COMPLIANCE_READ,
        ),
    },
    "agent-approver": {
        "name": "agent-approver",
        "description": (
            "Approver; reads and lists the permits of its org (GET /v1/records/search?awaitingActor=approver is its "
            "queue, or ListTasks over A2A with the filter `awaitingActor = \"approver\"`) and approves, denies or "
            "revokes them, over REST or A2A. It is party to none of them, and reads no record that is not a permit. "
            "It cannot approve a permit its own agent created or asked for. Each permit it opens is logged as a read "
            "by a non-party."
        ),
        "allowed_roles": ("agent",),
        "scopes": (Scopes.RECORDS_READ, Scopes.PERMITS_APPROVE),
    },
    "agent-checker": {
        "name": "agent-checker",
        "description": (
            "Checker in front of an action, such as a gateway; creates a permit for each action a requester "
            "proposes, reads and searches the records it created, redeems an approved permit just before the action "
            "runs, and revokes one it no longer needs. It cannot approve."
        ),
        "allowed_roles": ("agent",),
        "scopes": (Scopes.RECORDS_READ, Scopes.RECORDS_WRITE, Scopes.PERMITS_REDEEM),
    },
}


def default_profile_for(role: ApiKeyRole) -> ScopeProfileName | None:
    """Default profile for a role when the caller does not pick one (mirrors API)."""
    if role == "admin":
        return "admin-standard"
    if role == "agent":
        return "agent-full"
    return None
