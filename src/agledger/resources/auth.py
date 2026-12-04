"""
Authentication resource: `GET /v1/auth/me` (identity + scopes),
`POST /v1/auth/keys/rotate` (atomic key rotation), and
`POST /v1/auth/oidc/cert` (OIDC-token → ephemeral signing cert exchange).
Account provisioning happens via the admin endpoints.
"""

from __future__ import annotations

from typing import Any

from agledger._http import AsyncHttpClient, HttpClient
from agledger.types import AccountProfile


class AuthResource:
    def __init__(self, http: HttpClient) -> None:
        self._http = http

    def get_me(self) -> AccountProfile:
        """Get the authenticated account profile (identity, role, scopes)."""
        return AccountProfile.model_validate(self._http.get("/v1/auth/me"))

    def rotate_key(self, *, grace_period_seconds: int | None = None) -> dict[str, Any]:
        """Rotate the current API key.

        The old key is revoked immediately unless ``grace_period_seconds`` is
        given, which keeps it valid for an overlap window so in-flight callers
        can swap without a hard cutover.

        The result carries the new key's ``keyId`` (the id the admin API-key
        routes take) and ``scopeProfile``, the profile carried over from the
        rotated key, or None where its scopes were named explicitly.
        """
        body = {"gracePeriodSeconds": grace_period_seconds} if grace_period_seconds is not None else None
        return self._http.post("/v1/auth/keys/rotate", json=body)

    def issue_ephemeral_cert(
        self,
        *,
        oidc_token: str,
        public_key_jwk: dict[str, Any],
        proof_of_possession: str,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        """Exchange an OIDC token for a short-lived ephemeral signing cert bound
        to a caller-supplied public key. The issuer must be registered as a
        trusted issuer (``admin.trusted_issuers.create``).

        The token decides the agent the cert binds to: a mapped ``agent_id``
        claim on the trusted issuer, else the agent carrying the token's
        ``oidcIss``/``oidcSub``. ``agent_id`` never chooses one. It is an
        assertion: when sent it must equal that agent, or the exchange is
        refused with 403 ``CERT_AGENT_BINDING_MISMATCH``.

        ``public_key_jwk`` is a P-384 EC JWK (``{"kty": "EC", "crv": "P-384",
        "x", "y"}``) or an AKP JWK for ML-DSA-87 or ML-DSA-65 (``{"kty":
        "AKP", "alg", "pub"}``). ``proof_of_possession`` is the key's raw
        signature over the UTF-8 bytes of ``agledger.oidc.cert.v1\\n<token
        sub>``, in standard base64 (not base64url): ES384 as the 96-byte
        ``r||s``, not DER. :func:`~agledger.oidc_cert_credential` does the
        whole exchange for you."""
        body: dict[str, Any] = {
            "oidcToken": oidc_token,
            "publicKeyJwk": public_key_jwk,
            "proofOfPossession": proof_of_possession,
        }
        if agent_id is not None:
            body["agentId"] = agent_id
        return self._http.post("/v1/auth/oidc/cert", json=body)


class AsyncAuthResource:
    def __init__(self, http: AsyncHttpClient) -> None:
        self._http = http

    async def get_me(self) -> AccountProfile:
        """Get the authenticated account profile (identity, role, scopes)."""
        return AccountProfile.model_validate(await self._http.get("/v1/auth/me"))

    async def rotate_key(self, *, grace_period_seconds: int | None = None) -> dict[str, Any]:
        """Rotate the current API key.

        The old key is revoked immediately unless ``grace_period_seconds`` is given
, which keeps the old key valid for an overlap window.
        """
        body = {"gracePeriodSeconds": grace_period_seconds} if grace_period_seconds is not None else None
        return await self._http.post("/v1/auth/keys/rotate", json=body)

    async def issue_ephemeral_cert(
        self,
        *,
        oidc_token: str,
        public_key_jwk: dict[str, Any],
        proof_of_possession: str,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        """Exchange an OIDC token for a short-lived ephemeral signing cert bound
        to a caller-supplied public key. The issuer must be registered as a
        trusted issuer (``admin.trusted_issuers.create``).

        The token decides the agent the cert binds to: a mapped ``agent_id``
        claim on the trusted issuer, else the agent carrying the token's
        ``oidcIss``/``oidcSub``. ``agent_id`` never chooses one. It is an
        assertion: when sent it must equal that agent, or the exchange is
        refused with 403 ``CERT_AGENT_BINDING_MISMATCH``.

        ``public_key_jwk`` is a P-384 EC JWK (``{"kty": "EC", "crv": "P-384",
        "x", "y"}``) or an AKP JWK for ML-DSA-87 or ML-DSA-65 (``{"kty":
        "AKP", "alg", "pub"}``). ``proof_of_possession`` is the key's raw
        signature over the UTF-8 bytes of ``agledger.oidc.cert.v1\\n<token
        sub>``, in standard base64 (not base64url): ES384 as the 96-byte
        ``r||s``, not DER. :func:`~agledger.oidc_cert_credential` does the
        whole exchange for you."""
        body: dict[str, Any] = {
            "oidcToken": oidc_token,
            "publicKeyJwk": public_key_jwk,
            "proofOfPossession": proof_of_possession,
        }
        if agent_id is not None:
            body["agentId"] = agent_id
        return await self._http.post("/v1/auth/oidc/cert", json=body)
