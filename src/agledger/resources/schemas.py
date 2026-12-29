"""Schemas resource: Type schema registry, custom Type authoring, version management."""

from __future__ import annotations

from typing import Any

from agledger._http import AsyncHttpClient, HttpClient
from agledger._paths import seg
from agledger.types import Page, SchemaVersionUpdate


def _import_body(
    source: dict[str, Any], org_id: str | None, manifest_digest: str | None, options: dict[str, Any]
) -> dict[str, Any]:
    """Body for ``POST /v1/schemas/import`` from a bare manifest or a whole
    ``get_manifest()`` response (``{"manifest", "manifestDigest", ...}``)."""
    if "manifest" in source and "manifestVersion" not in source:
        body: dict[str, Any] = {"manifest": source["manifest"]}
        if source.get("manifestDigest") is not None:
            body["manifestDigest"] = source["manifestDigest"]
    else:
        body = {"manifest": source}
    body.update(options)
    if manifest_digest is not None:
        body["manifestDigest"] = manifest_digest
    if org_id is not None:
        body["orgId"] = org_id
    return body


def _scope(publisher: str | None) -> dict[str, Any] | None:
    """The publisher scope as a query param, or None when unpinned.

    A bare ``type`` names a schema only while one publisher offers it. Once two
    do (an imported peer manifest alongside a local registration), these routes
    return 422 ``/problems/ambiguous-publisher`` with the candidate list rather
    than picking one.
    """
    return None if publisher is None else {"publisher": publisher}


def _manifest_params(publisher: str | None, version: int | None) -> dict[str, Any] | None:
    params: dict[str, Any] = {}
    if publisher is not None:
        params["publisher"] = publisher
    if version is not None:
        params["version"] = version
    return params or None


def _version_scope(publisher: str | None, org_id: str | None) -> dict[str, Any] | None:
    """Like :func:`_scope`, with the ``orgId`` a platform key names."""
    params: dict[str, Any] = {}
    if publisher is not None:
        params["publisher"] = publisher
    if org_id is not None:
        params["orgId"] = org_id
    return params or None


class SchemasResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def list(self, *, org_id: str | None = None) -> Page[dict[str, Any]]:
        """List available Type schemas, one row per (publisher, type).

        Two rows sharing a ``type`` under different ``publisher`` labels is the
        state that makes every other call on this resource ambiguous. Read
        ``publisher`` off the row you want and pass it back.

        ``lifecycle`` (:data:`~agledger.types.SchemaLifecycle`) on a row says
        what Records of the Type do, and ``approval``
        (:class:`~agledger.types.SchemaApproval`) holds a permit Type's approval
        terms, None on any other. ``defaultGateMode`` is the gate mode the Type
        declares, or None when it declares none, which a gated Type may too.
        """
        params: dict[str, Any] = {}
        if org_id is not None: params["orgId"] = org_id
        return Page[dict[str, Any]].model_validate(self._http.get_page("/v1/schemas", params=params))

    def get(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Get the full JSON Schema for a Type.

        ``publisher`` scopes the read when two publishers offer the same type in
        this org; without it that case is a 422 ``/problems/ambiguous-publisher``
        listing the candidates. See ``list()``. ``versionDisabled`` is True when
        this version is retired on its own (:meth:`disable_version`); it stays
        DISABLED through a type-level enable. ``lifecycle``
        (:data:`~agledger.types.SchemaLifecycle`) says what Records of the Type
        do, and ``approval`` (:class:`~agledger.types.SchemaApproval`) holds a
        permit Type's approval terms. ``quickStart`` holds example payloads to
        copy; on a permit Type its ``requestedBy`` is the object the create
        requires beside ``criteria``, with a placeholder ``subject``.
        """
        return self._http.get(f"/v1/schemas/{seg(type)}", params=_scope(publisher))

    def delete(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Delete a custom Type schema."""
        return self._http.delete(f"/v1/schemas/{seg(type)}", params=_scope(publisher))

    def get_rules(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Get the verification rules for a Type."""
        return self._http.get(f"/v1/schemas/{seg(type)}/rules", params=_scope(publisher))

    def get_manifest(
        self, type: str, *, publisher: str | None = None, version: int | None = None
    ) -> dict[str, Any]:
        """Get this Server's canonical manifest for a Type.

        Returns ``{"manifest": ..., "manifestDigest": ...}``, shaped exactly as
        ``import_()`` accepts: pass it whole to a peer's ``import_()`` and the
        peer's Server checks the digest. The bytes are JCS-canonicalized before
        hashing, so the digest matches what a peer computes on import. Pass
        ``version`` to export that registered version rather than the latest.
        """
        return self._http.get(f"/v1/schemas/{seg(type)}/manifest", params=_manifest_params(publisher, version))

    def validate_completion(
        self, type: str, evidence: dict[str, Any], *, publisher: str | None = None
    ) -> dict[str, Any]:
        """Dry-run completion validation against a Type's schema. Unlike the
        schema reads this is not public: the key needs ``schemas:read``, which
        every scope profile except ``agent-readonly`` carries."""
        return self._http.post(
            f"/v1/schemas/{seg(type)}/validate", json={"evidence": evidence}, params=_scope(publisher)
        )

    def meta_schema(self) -> dict[str, Any]:
        """Get the meta-schema describing constraints and limits for custom schema authoring."""
        return self._http.get("/v1/schemas/meta-schema")

    def get_template(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Get a template for creating a new schema based on an existing Type."""
        return self._http.get(f"/v1/schemas/{seg(type)}/template", params=_scope(publisher))

    def blank(self) -> dict[str, Any]:
        """Get a blank template for creating a custom Type from scratch."""
        return self._http.get("/v1/schemas/_blank")

    def preview(self, schema_input: dict[str, Any]) -> dict[str, Any]:
        """Preview a schema before registration.

        The result is the Server's body verbatim. ``unchanged`` is ``True`` when
        the input repeats the latest version: ``schemas.register`` would then
        answer with that version and register nothing, and
        ``compiled.compatibilityCheck`` is ``None``.

        ``compiled.compatibilityCheck`` holds ``record`` and ``completion``,
        each ``{"compatible", "changes"}``; a change carries ``path``, ``type``,
        ``breaking`` (it fails the mode the check ran under), ``breaksBackward``
        (Records written under the earlier version can fail this one),
        ``breaksForward`` (the reverse) and ``detail``. Each entry of
        ``errors`` carries ``code``, ``message``, ``path`` and, where the error
        has a specific remedy, ``recoveryHint``; every ``COMPATIBILITY`` error
        has one. On a ``COMPATIBILITY`` error ``incompatibleWith`` names the
        version the body would follow: ``version``, its ``compatibilityMode``,
        its ``status`` (``ACTIVE``, or ``DISABLED`` when every version of the
        type in scope is disabled) and ``versionsInScope``."""
        return self._http.post("/v1/schemas/preview", json=schema_input)

    def diff(
        self, type: str, *, from_version: int, to_version: int, publisher: str | None = None
    ) -> dict[str, Any]:
        """Diff two versions of a Type schema.

        Pin ``publisher`` on a type two publishers offer. Unpinned, the call
        answers 422 rather than resolving each side independently, which could
        otherwise compare two unrelated publishers' schemas and report the
        difference as a breaking change.

        ``record.changes`` and ``completion.changes`` list each change with
        ``breaking`` (under ``full``, true when it breaks in either direction),
        ``breaksBackward`` (Records written under ``from_version`` can fail
        ``to_version``) and ``breaksForward`` (the reverse).
        """
        return self._http.get(
            f"/v1/schemas/{seg(type)}/diff",
            params={"from": from_version, "to": to_version, **(_scope(publisher) or {})},
        )

    def import_(
        self,
        manifest: dict[str, Any],
        *,
        org_id: str | None = None,
        manifest_digest: str | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        """Import a third-party schema manifest.

        ``manifest`` is the bare manifest (``manifestVersion``, ``publisher``,
        ``type``, ``version`` and ``recordSchema`` required) or a peer's whole
        ``get_manifest()`` response, whose ``manifestDigest`` is sent with it.
        With a digest, from either source (``manifest_digest`` wins), the
        Server refuses the import with 400 before writing anything when the
        manifest does not hash to it; sending one needs a Server 2.2 or later.
        Row-only metadata options (``federatable``, ``defaultShare``,
        ``defaultGateMode``, ``coSignRequired``, ``flipRecordStatusOnDispute``,
        ``federateDisputes``) ride alongside the manifest in the body.
        Idempotent on full-tuple match (publisher, type, version, org,
        digest): re-posting the same manifest returns the existing row (HTTP
        200 instead of 201); same identity with different bytes is a 409.
        Requires the ``schemas:admin`` scope.
        """
        return self._http.post(
            "/v1/schemas/import", json=_import_body(manifest, org_id, manifest_digest, options)
        )

    def register(self, schema_input: dict[str, Any]) -> dict[str, Any]:
        """Register a new custom Type schema.

        A body that repeats the latest version of the type registers nothing:
        the Server answers 200 with that version rather than 201 with a new
        one, so a retried registration is safe.

        ``approval`` (:class:`~agledger.types.SchemaApproval`) declares a permit
        Type: a Record of it is one proposed action that waits for an approver,
        and is then redeemed before the action runs."""
        return self._http.post("/v1/schemas", json=schema_input)

    def get_versions(self, type: str, *, publisher: str | None = None) -> Page[dict[str, Any]]:
        """List all versions of a Type schema."""
        raw = self._http.get_page(f"/v1/schemas/{seg(type)}/versions", params=_scope(publisher))
        return Page[dict[str, Any]].model_validate(raw)

    def get_version(self, type: str, version: int, *, publisher: str | None = None) -> dict[str, Any]:
        """Get a specific version of a Type schema.

        The version counter is per (publisher, type) and shared across
        publishers, so a second publisher's v2 reflects registration order, not a
        newer schema. Pin ``publisher`` before comparing across the two.
        """
        return self._http.get(
            f"/v1/schemas/{seg(type)}/versions/{seg(version)}", params=_scope(publisher)
        )

    def update_version(
        self, type: str, version: int, params: SchemaVersionUpdate, *, publisher: str | None = None
    ) -> dict[str, Any]:
        """Change a schema version's compatibility mode, which is all this route updates.

        The body takes ``compatibilityMode`` and nothing else (it declares
        ``additionalProperties: false``), and the values are lowercase:
        ``none``, ``backward``, ``forward``, ``full``. There is no deprecate
        here; disabling a Type is :meth:`disable`.
        """
        return self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(version)}", json=params, params=_scope(publisher)
        )

    def disable(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Disable a Type. Records of this Type can no longer be created."""
        return self._http.patch(
            f"/v1/schemas/{seg(type)}/disable", json={}, params=_scope(publisher)
        )

    def enable(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        """Re-enable a previously disabled Type."""
        return self._http.patch(
            f"/v1/schemas/{seg(type)}/enable", json={}, params=_scope(publisher)
        )

    def disable_version(
        self, type: str, version: int, *, publisher: str | None = None, org_id: str | None = None
    ) -> dict[str, Any]:
        """Retire one version of a Type, leaving its other versions as they are.
        A create that pins the version (``contract_version``) is refused; one
        that omits it binds the highest ACTIVE version. Records already created
        under it are unaffected. The retirement outlasts a type-level
        :meth:`disable` and :meth:`enable`: only :meth:`enable_version` ends it.
        Pin ``publisher`` on a type two publishers offer; platform keys name the
        owning org with ``org_id``. Returns ``type``, ``version``, ``publisher``,
        ``status``, ``versionDisabled``, ``typeStatus``, ``activeVersions`` and
        ``defaultVersion``."""
        return self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(str(version))}/disable",
            json={},
            params=_version_scope(publisher, org_id),
        )

    def enable_version(
        self, type: str, version: int, *, publisher: str | None = None, org_id: str | None = None
    ) -> dict[str, Any]:
        """End the retirement :meth:`disable_version` made, so creates may pin the version again."""
        return self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(str(version))}/enable",
            json={},
            params=_version_scope(publisher, org_id),
        )


class AsyncSchemasResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def list(self, *, org_id: str | None = None) -> Page[dict[str, Any]]:
        params: dict[str, Any] = {}
        if org_id is not None: params["orgId"] = org_id
        return Page[dict[str, Any]].model_validate(await self._http.get_page("/v1/schemas", params=params))

    async def get(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.get(f"/v1/schemas/{seg(type)}", params=_scope(publisher))

    async def delete(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.delete(f"/v1/schemas/{seg(type)}", params=_scope(publisher))

    async def get_rules(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.get(f"/v1/schemas/{seg(type)}/rules", params=_scope(publisher))

    async def get_manifest(
        self, type: str, *, publisher: str | None = None, version: int | None = None
    ) -> dict[str, Any]:
        """See the sync ``get_manifest`` docstring."""
        return await self._http.get(
            f"/v1/schemas/{seg(type)}/manifest", params=_manifest_params(publisher, version)
        )

    async def validate_completion(
        self, type: str, evidence: dict[str, Any], *, publisher: str | None = None
    ) -> dict[str, Any]:
        return await self._http.post(
            f"/v1/schemas/{seg(type)}/validate", json={"evidence": evidence}, params=_scope(publisher)
        )

    async def meta_schema(self) -> dict[str, Any]:
        return await self._http.get("/v1/schemas/meta-schema")

    async def get_template(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.get(f"/v1/schemas/{seg(type)}/template", params=_scope(publisher))

    async def blank(self) -> dict[str, Any]:
        return await self._http.get("/v1/schemas/_blank")

    async def preview(self, schema_input: dict[str, Any]) -> dict[str, Any]:
        """See :meth:`SchemasResource.preview`."""
        return await self._http.post("/v1/schemas/preview", json=schema_input)

    async def diff(
        self, type: str, *, from_version: int, to_version: int, publisher: str | None = None
    ) -> dict[str, Any]:
        """See :meth:`SchemasResource.diff`."""
        return await self._http.get(
            f"/v1/schemas/{seg(type)}/diff",
            params={"from": from_version, "to": to_version, **(_scope(publisher) or {})},
        )

    async def import_(
        self,
        manifest: dict[str, Any],
        *,
        org_id: str | None = None,
        manifest_digest: str | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        """Import a third-party schema manifest: see the sync ``import_`` docstring."""
        return await self._http.post(
            "/v1/schemas/import", json=_import_body(manifest, org_id, manifest_digest, options)
        )

    async def register(self, schema_input: dict[str, Any]) -> dict[str, Any]:
        return await self._http.post("/v1/schemas", json=schema_input)

    async def get_versions(
        self, type: str, *, publisher: str | None = None
    ) -> Page[dict[str, Any]]:
        raw = await self._http.get_page(f"/v1/schemas/{seg(type)}/versions", params=_scope(publisher))
        return Page[dict[str, Any]].model_validate(raw)

    async def get_version(
        self, type: str, version: int, *, publisher: str | None = None
    ) -> dict[str, Any]:
        return await self._http.get(
            f"/v1/schemas/{seg(type)}/versions/{seg(version)}", params=_scope(publisher)
        )

    async def update_version(
        self, type: str, version: int, params: SchemaVersionUpdate, *, publisher: str | None = None
    ) -> dict[str, Any]:
        return await self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(version)}", json=params, params=_scope(publisher)
        )

    async def disable(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.patch(
            f"/v1/schemas/{seg(type)}/disable", json={}, params=_scope(publisher)
        )

    async def enable(self, type: str, *, publisher: str | None = None) -> dict[str, Any]:
        return await self._http.patch(
            f"/v1/schemas/{seg(type)}/enable", json={}, params=_scope(publisher)
        )

    async def disable_version(
        self, type: str, version: int, *, publisher: str | None = None, org_id: str | None = None
    ) -> dict[str, Any]:
        """See the sync ``disable_version`` docstring."""
        return await self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(str(version))}/disable",
            json={},
            params=_version_scope(publisher, org_id),
        )

    async def enable_version(
        self, type: str, version: int, *, publisher: str | None = None, org_id: str | None = None
    ) -> dict[str, Any]:
        return await self._http.patch(
            f"/v1/schemas/{seg(type)}/versions/{seg(str(version))}/enable",
            json={},
            params=_version_scope(publisher, org_id),
        )
