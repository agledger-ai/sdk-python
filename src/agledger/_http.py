"""
AGLedger SDK: HTTP client with retry, idempotency, and error mapping.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
import random
import re
import time
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

import httpx

from agledger._body_uuids import with_lowercase_ids
from agledger._credentials import (
    AsyncBearerCredential,
    AsyncBearerToken,
    AsyncCredentialContext,
    BearerCredential,
    BearerToken,
    BodySigner,
    CredentialContext,
)
from agledger._errors import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    AuthenticationError,
    BadRequestError,
    ConfigurationError,
    ConflictError,
    NotFoundError,
    PaginationLimitError,
    PermissionDeniedError,
    RateLimitError,
    StreamHeldBackError,
    UnprocessableError,
)
from agledger._problem_details import (
    CONCISE_PROBLEM_DETAILS,
    read_concise_problem_details,
)
from agledger._version import SDK_VERSION

# No default base URL. A placeholder resolved nowhere, so a client built
# without one constructed fine and then failed every call against a host the
# caller never named and could only find by reading the SDK source. Every
# AGLedger deployment is self-hosted, so there was never a sensible default
# (fixed in the TypeScript SDK at 1.7.0 and mirrored here).
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 3
MAX_BACKOFF = 30.0
# Longest server-stated ``Retry-After`` the client waits out. A server asking
# for more is answered with its own error (``retry_after`` set) instead.
MAX_RETRY_AFTER = MAX_BACKOFF
# Runaway guard on an unbounded auto-paginating walk. Hitting it is an error,
# not a stopping point: see HttpClient.paginate.
DEFAULT_MAX_PAGES = 100
# A walk waits out a held-back page (``heldBack: true``, the bulk audit export)
# and resends its cursor. It raises StreamHeldBackError, carrying the cursor to
# resume from, when the Server asks for more than this many seconds or when
# this many held-back pages have arrived in a row. As @agledger/sdk does.
HELD_BACK_MAX_WAIT_SECONDS = 300
HELD_BACK_MAX_PAGES = 20
HELD_BACK_DEFAULT_WAIT_SECONDS = 5
HELD_BACK_MIN_WAIT_SECONDS = 1

# Aligned with @agledger/sdk (isRetryableStatus in http.ts). Neither 408 nor 409
# is retried by status: a 408 may be a proxy's own, and most 409s are
# structural ("this idempotency key was already used with a different request
# body"). Only one whose body says ``retryable: true`` is, see
# :func:`_should_retry`. 503 covers ``SERVER_SHUTTING_DOWN``.
_RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


def _should_retry(status: int, error: APIError, method: str, headers: Mapping[str, str]) -> bool:
    """Whether a failed attempt is worth another try.

    429 and 5xx always are. A 409 is when the Server marks it ``retryable: true``
    (``IDEMPOTENCY_KEY_IN_FLIGHT``, ``GATE_PASS_IN_FLIGHT``: the same request
    succeeds once the first attempt or the gate pass finishes) and resending is
    safe: the request carries an ``Idempotency-Key`` or is a read. A 409 with
    ``retryable: false`` such as ``IDEMPOTENT_WRITE_COMMITTED`` is raised at
    once; the first attempt committed, and ``refresh_url`` reads what it wrote.

    A 408 is when the Server marks it ``retryable: true``
    (``REQUEST_BODY_TIMEOUT``: the body did not finish arriving and nothing
    ran, so resending is safe for every method).
    """
    if status in _RETRYABLE_STATUSES:
        return True
    if status == 408:
        return error.retryable is True
    return (
        status == 409
        and error.retryable is True
        and ("Idempotency-Key" in headers or method.upper() in ("GET", "HEAD"))
    )


@dataclass(frozen=True)
class RateLimitInfo:
    """Snapshot of the ``X-RateLimit-*`` headers from a single API response.

    Captured on every response; readable via ``client.rate_limit_info`` (or
    ``client._http.rate_limit_info``) for the most recent call. Mirrors the TS
    SDK's ``RateLimitInfo`` shape exactly.
    """

    limit: int
    """Max requests allowed in the current window."""
    remaining: int
    """Requests remaining in the current window."""
    reset: int
    """Seconds until the window resets (the ``X-RateLimit-Reset`` header), not
    a Unix timestamp."""


def _parse_rate_limit_headers(headers: httpx.Headers) -> RateLimitInfo | None:
    limit = headers.get("x-ratelimit-limit")
    remaining = headers.get("x-ratelimit-remaining")
    reset = headers.get("x-ratelimit-reset")
    if limit is None or remaining is None or reset is None:
        return None
    try:
        return RateLimitInfo(int(limit), int(remaining), int(reset))
    except (TypeError, ValueError):
        return None
_ERROR_MAP: dict[int, type[APIError]] = {
    400: BadRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    422: UnprocessableError,
    429: RateLimitError,
}


def _parse_holdback_seconds(headers: httpx.Headers) -> int | None:
    """Seconds by which a SIEM stream page stops short of now.

    ``X-AGLedger-Stream-Holdback-Seconds`` rides every 200, including an empty
    one, and a non-zero value is why an empty page is not evidence that nothing
    has happened. Absent (a pre-1.6.0 Server) is reported as ``None`` rather
    than 0, because "no holdback" and "the Server did not say" are different
    answers for a caller deciding whether to keep polling.
    """
    raw = headers.get("x-agledger-stream-holdback-seconds")
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _jsonrpc_error_body(parsed: Any) -> dict[str, Any] | None:
    """Map an ``/a2a`` JSON-RPC error envelope onto the problem-body fields.

    An ``/a2a`` HTTP 4xx answers ``{"jsonrpc": "2.0", "error": {...}}``: the
    human text and recovery guidance sit in ``error.data[0].metadata`` (a
    ``google.rpc.ErrorInfo``) and ``error.code`` is the numeric JSON-RPC code.
    ``code`` stays a string: the ErrorInfo ``reason`` (the machine code a REST
    ``error`` carries), else the JSON-RPC number as a string. The raw error
    object is kept on ``details``. Same rule as the TypeScript SDK.
    """
    if not isinstance(parsed, dict):
        return None
    envelope = cast("dict[str, Any]", parsed)
    err = envelope.get("error")
    if envelope.get("jsonrpc") != "2.0" or not isinstance(err, dict):
        return None
    rpc = cast("dict[str, Any]", err)
    data = rpc.get("data")
    items = cast("list[Any]", data) if isinstance(data, list) else []
    first: Any = items[0] if items else None
    info: dict[str, Any] = cast("dict[str, Any]", first) if isinstance(first, dict) else {}
    meta_raw = info.get("metadata")
    meta: dict[str, Any] = cast("dict[str, Any]", meta_raw) if isinstance(meta_raw, dict) else {}
    message = _str_or_none(rpc.get("message"))
    reason = _str_or_none(info.get("reason"))
    code = rpc.get("code")
    retryable = meta.get("retryable")
    return {
        "error": reason or ("unknown" if code is None else str(code)),
        "title": message,
        "detail": _str_or_none(meta.get("detail")) or message,
        "recoveryHint": _str_or_none(meta.get("recoveryHint")),
        "requestId": _str_or_none(meta.get("requestId")),
        # ErrorInfo metadata is a string map, so a boolean arrives as "false".
        "retryable": True if retryable == "true" else False if retryable == "false" else None,
        "details": rpc,
    }


def _media_type(response: httpx.Response) -> str:
    """The response's media type, lowercase and without parameters."""
    return response.headers.get("content-type", "").split(";")[0].strip().lower()


def _parse_error_body(response: httpx.Response) -> dict[str, Any] | None:
    """The error body when it is a JSON object or CBOR problem details (the
    SCITT routes), else None."""
    if _media_type(response) == CONCISE_PROBLEM_DETAILS:
        return read_concise_problem_details(response.content)
    try:
        parsed = response.json()
    except Exception:
        return None
    return cast("dict[str, Any]", parsed) if isinstance(parsed, dict) else None


def _fallback_error_body(response: httpx.Response) -> dict[str, Any]:
    # A text body (a proxy's error page) is the best message there is. A
    # binary one is not text: the status names the error.
    content_type = _media_type(response)
    if response.text and (not content_type or content_type.startswith("text/")):
        return {"detail": response.text}
    return {"detail": response.reason_phrase or f"HTTP {response.status_code}"}


def _str_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _str_list_or_none(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    items = cast("list[object]", value)
    return [item for item in items if isinstance(item, str)]


def _list_or_none(value: object) -> list[Any] | None:
    return cast("list[Any]", value) if isinstance(value, list) else None


def _dict_or_none(value: object) -> dict[str, Any] | None:
    return cast("dict[str, Any]", value) if isinstance(value, dict) else None


def _dict_list_or_none(value: object) -> list[dict[str, Any]] | None:
    if not isinstance(value, list):
        return None
    items = cast("list[object]", value)
    return [cast("dict[str, Any]", item) for item in items if isinstance(item, dict)]


def _retry_after_seconds(header: str | None, body_seconds: object) -> float | None:
    """``Retry-After`` as seconds: the header's delay-seconds form when it
    parses as a finite non-negative number, else a 429 body's ``retryAfterSeconds``,
    else None. An HTTP-date, which nothing in front of the Server sends, reads
    as None rather than raising."""
    # delay-seconds is 1*DIGIT (RFC 9110 section 10.2.3); a decimal fraction
    # from a proxy is taken too. ASCII only: float() would also take "1_0",
    # "1e3" and other scripts' digits. The same rule as @agledger/sdk.
    if header and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", header.strip()):
        return float(header.strip())
    if (
        isinstance(body_seconds, (int, float))
        and not isinstance(body_seconds, bool)
        and math.isfinite(body_seconds)
        and body_seconds >= 0
    ):
        return float(body_seconds)
    return None


def build_error(response: httpx.Response) -> APIError:
    parsed = _parse_error_body(response)
    raw = parsed if parsed is not None else {}
    mapped = _jsonrpc_error_body(raw)
    body = mapped if mapped is not None else parsed if parsed is not None else _fallback_error_body(response)
    rpc_error = mapped is not None
    status = response.status_code
    cls = _ERROR_MAP.get(status, APIError)

    kwargs: dict[str, Any] = {
        "detail": _str_or_none(body.get("detail")) or _str_or_none(body.get("title")) or f"API error {status}",
        "code": _str_or_none(body.get("error")) or "unknown",
        "request_id": body.get("requestId") or response.headers.get("x-request-id"),
        "details": body.get("details"),
        "retryable": body.get("retryable"),
        "suggestion": body.get("suggestion"),
        "recovery_hint": body.get("recoveryHint"),
        "refresh_url": body.get("refreshUrl"),
        "deadline": body.get("deadline"),
        # RFC 9457 problem URI + the ambiguous-publisher candidate list. Both
        # are kept: the recovery hint names a list the caller must be able to
        # read.
        "type": body.get("type"),
        "publishers": body.get("publishers"),
        "registry_version": body.get("registryVersion"),
        # Delete-precondition counts. Same trap as `publishers` above: the
        # recovery hint says the type is still referenced, and without these
        # the caller cannot tell a fixable pin from an unattributable Record
        # that blocks the delete under every label.
        "pinned_records": body.get("pinnedRecords"),
        "unattributable_records": body.get("unattributableRecords"),
        "reason": _str_or_none(body.get("reason")),
        "current_state": _str_or_none(body.get("currentState")),
        "allowed_actions": _str_list_or_none(body.get("allowedActions")),
        "valid_transitions": _str_list_or_none(body.get("validTransitions")),
        "existing_id": _str_or_none(body.get("existingId")),
        # The rest of the served ErrorResponse. Each is a typed view; `body`
        # keeps the whole thing so a field added later is still readable.
        "title": _str_or_none(body.get("title")),
        "instance": _str_or_none(body.get("instance")),
        "errors": _list_or_none(body.get("errors")),
        "validation_errors": _dict_list_or_none(body.get("validationErrors")),
        "hint": _str_or_none(body.get("hint")),
        "required_fields": _str_list_or_none(body.get("requiredFields")),
        "optional_fields": _str_list_or_none(body.get("optionalFields")),
        "example_payload": _dict_or_none(body.get("examplePayload")),
        "schema_url": _str_or_none(body.get("schemaUrl")),
        "record_type": _str_or_none(body.get("recordType")),
        "attempted_action": _str_or_none(body.get("attemptedAction")),
        "attempted_transition": _str_or_none(body.get("attemptedTransition")),
        "attempted_state": _str_or_none(body.get("attemptedState")),
        "allowed_values": _list_or_none(body.get("allowedValues")),
        "allowed_actors": _str_list_or_none(body.get("allowedActors")),
        "constraint_violations": _dict_list_or_none(body.get("constraintViolations")),
        "inapplicable_fields": _str_list_or_none(body.get("inapplicableFields")),
        "missing_features": _str_list_or_none(body.get("missingFeatures")),
        "current_tier": _str_or_none(body.get("currentTier")),
        "required_tier": _str_or_none(body.get("requiredTier")),
        "next_steps": _dict_list_or_none(body.get("nextSteps")),
        "terminal_reason": _str_or_none(body.get("terminalReason")),
        "previous_status": _str_or_none(body.get("previousStatus")),
        "current_status": _str_or_none(body.get("currentStatus")),
        # Read on every status, not only 429: a load balancer or proxy answers
        # 503 with a Retry-After of its own, and a retry that ignores it lands
        # inside the window it named. The header is the primary source; a 429
        # body also carries `retryAfterSeconds`, which covers a proxy that
        # strips headers. Only the delay-seconds form is read.
        "retry_after": _retry_after_seconds(response.headers.get("retry-after"), body.get("retryAfterSeconds")),
        "cooldown_seconds": _int_or_none(body.get("cooldownSeconds")),
        "body": raw,
    }

    if cls is PermissionDeniedError:
        kwargs["missing_scopes"] = _str_list_or_none(body.get("missingScopes")) or []

    error = cls(status, **kwargs) if cls is APIError else cls(**kwargs)
    if rpc_error or (parsed is None and response.content) or _media_type(response) == CONCISE_PROBLEM_DETAILS:
        # A JSON-RPC envelope carries more than the mapped fields, a body that
        # is not a JSON object (a load balancer's 502 page) has no parsed form
        # at all, and CBOR problem details are binary: keep each whole.
        error.raw_body = response.content
    return error


def _backoff(attempt: int, retry_after: float | None = None) -> float:
    """Seconds to wait before the next attempt.

    The exponential step is capped at ``MAX_BACKOFF``. A server's ``retry-after``
    up to ``MAX_RETRY_AFTER`` is waited out in full, since waiting less only buys
    another 429; a longer one is not waited on (see :func:`_retry_delay`). The
    0-25% jitter applies to the result.
    """
    delay = min(0.5 * (2**attempt), MAX_BACKOFF)
    if retry_after and retry_after > 0:
        delay = max(delay, retry_after)
    return delay + random.uniform(0, delay * 0.25)


def _query_params(params: dict[str, Any] | None) -> dict[str, Any]:
    """Drop empty values and expand mappings into the API's bracket notation.

    ``httpx`` serializes a dict parameter as its Python repr, so
    ``search(metadata={"state": "blocked"})`` went out as
    ``metadata={'state': 'blocked'}`` and came back 400. The Server wants
    ``metadata[state]=blocked``, which is what the ``criteria`` and ``metadata``
    filters on ``GET /v1/records/search`` are documented to take.

    ``datetime`` becomes ISO-8601 rather than ``str(dt)``, whose space separator
    the date-time query params reject.
    """
    out: dict[str, Any] = {}
    for key, value in (params or {}).items():
        if value is None:
            continue
        if isinstance(value, Mapping):
            nested = cast("Mapping[str, Any]", value)
            for sub, sub_value in nested.items():
                if sub_value is None:
                    continue
                out[f"{key}[{sub}]"] = _query_scalar(f"{key}[{sub}]", sub_value)
        elif isinstance(value, (list, tuple)):
            items = cast("Sequence[Any]", value)
            out[key] = [_query_scalar(key, item) for item in items if item is not None]
        else:
            out[key] = _query_scalar(key, value)
    return out


def _query_scalar(name: str, value: object) -> object:
    """A query value the wire can carry. The bracket form goes one level deep
    (``criteriaGte[amount]=500``), so a mapping or list below that has no
    query-string form and is refused, as the TypeScript SDK refuses it; httpx
    would send a mapping as its Python repr. A ``datetime`` becomes ISO-8601,
    and anything else (``str``, numbers, ``UUID``, ``Decimal``) goes to httpx,
    which writes it with ``str()``."""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        raise ConfigurationError(
            f"Query parameter {name} must be a string, number or boolean; "
            "nested mappings and lists have no query-string form."
        )
    if callable(value) or isinstance(value, (bytes, bytearray)):
        # str() would send the repr: a function as "<function ...>", bytes as "b'...'".
        raise ConfigurationError(f"Query parameter {name} must be a string, number or boolean.")
    return value



def resolve_api_key(api_key: str | None) -> str:
    """Resolve API key from argument or AGLEDGER_API_KEY env var. Only an
    omitted ``api_key`` reads the env var: an empty or non-string one is a
    mistake, refused as ``@agledger/sdk`` refuses it."""
    if api_key is not None and (not isinstance(api_key, str) or not api_key.strip()):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ConfigurationError("api_key must be a non-empty string.")
    key = api_key or os.environ.get("AGLEDGER_API_KEY")
    if not key:
        raise AuthenticationError(
            detail=(
                "No credential provided. Pass api_key or bearer_token, or set AGLEDGER_API_KEY."
            )
        )
    return key


def _resolve_credential(api_key: str | None, bearer_token: object | None) -> object:
    """Exactly one of ``api_key`` / ``bearer_token``; the env var backs ``api_key`` only."""
    if api_key is not None and bearer_token is not None:
        raise ConfigurationError(
            "Pass api_key or bearer_token, not both. They are two ways of saying who "
            "is calling, and the SDK will not pick one for you."
        )
    if bearer_token is None:
        return resolve_api_key(api_key)
    if isinstance(bearer_token, str) and not bearer_token:
        raise ConfigurationError("bearer_token is an empty string.")
    if not isinstance(bearer_token, str) and not callable(bearer_token) and not callable(getattr(bearer_token, "get_token", None)):
        raise ConfigurationError(
            f"bearer_token is a {type(bearer_token).__name__}; pass a string, a function returning one, "
            "or a credential such as oidc_cert_credential()."
        )
    return bearer_token


def on_behalf_of_headers(on_behalf_of: str | None) -> dict[str, str]:
    """The ``AGLedger-On-Behalf-Of`` header for a delegation token, or none."""
    return {"AGLedger-On-Behalf-Of": on_behalf_of} if on_behalf_of else {}


def _checked_token(token: object) -> str:
    if not isinstance(token, str) or not token:
        raise ConfigurationError(
            # The type only, never the value: a wrong type is often the token
            # itself (bytes read off a file), and this message ends up in logs.
            f"bearer_token produced {type(token).__name__}; expected a non-empty string."
        )
    return token


def _retry_delay(attempt: int, error: APIError) -> float | None:
    """Seconds to wait before resending after ``error``, or None when the Server
    asks for longer than :data:`MAX_RETRY_AFTER`. None means raise ``error``
    as it stands: a caller is better served by the 429 than by a client that
    sleeps for minutes without saying why."""
    retry_after = getattr(error, "retry_after", None)
    if retry_after is not None and retry_after > MAX_RETRY_AFTER:
        return None
    return _backoff(attempt, retry_after)


def _transport_error(error: httpx.TransportError, headers: Mapping[str, str]) -> APIConnectionError:
    """The SDK error for a request that failed below HTTP: a timeout, or any
    other transport failure (refused connection, reset, truncated response)."""
    key = headers.get("Idempotency-Key")
    if isinstance(error, httpx.TimeoutException):
        return APITimeoutError(str(error), idempotency_key=key)
    return APIConnectionError(str(error), idempotency_key=key)


def _ndjson_headers(extra: Mapping[str, str] | None) -> dict[str, str]:
    headers = _base_headers("GET")
    headers["Accept"] = "application/x-ndjson"
    headers.update(extra or {})
    return headers


def _held_back(
    page: Mapping[str, Any], cursor: str | None, path: str, held_pages: int, yielded: int
) -> tuple[str | None, float]:
    """For a held-back page: the cursor to resend and the seconds to wait first.

    Raises :class:`StreamHeldBackError` instead when the Server asks for more
    than :data:`HELD_BACK_MAX_WAIT_SECONDS`, or when this page is the
    :data:`HELD_BACK_MAX_PAGES`-th held-back page in a row. An empty held-back
    page hands back the cursor it was sent, so it is not the end of the walk."""
    next_cursor = page.get("nextCursor")
    resume = str(next_cursor) if next_cursor else cursor
    raw = page.get("retryAfterSeconds")
    wait = max(HELD_BACK_MIN_WAIT_SECONDS, float(raw)) if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw >= 0 else float(
        HELD_BACK_DEFAULT_WAIT_SECONDS
    )
    if wait > HELD_BACK_MAX_WAIT_SECONDS or held_pages >= HELD_BACK_MAX_PAGES:
        held_by = page.get("heldBy")
        raise StreamHeldBackError(
            path, resume, wait, held_pages, yielded, cast("Mapping[str, Any]", held_by) if isinstance(held_by, Mapping) else None
        )
    return resume, wait


def _next_cursor(page: Mapping[str, Any], path: str, pages_read: int, yielded: int) -> str | None:
    """The cursor that continues a walk, or None when the listing is complete.

    A page that says more is coming but carries no cursor leaves the walk
    nowhere to go; returning quietly would read as the end of the data."""
    if not page.get("hasMore"):
        return None
    cursor = page.get("nextCursor") or page.get("next_cursor")
    if not cursor:
        raise PaginationLimitError(
            path,
            pages_read,
            yielded,
            pages_read,
            message=(
                f"Pagination of {path} stopped after {yielded} item(s): the page said more rows "
                "exist but carried no cursor to continue from."
            ),
        )
    return str(cursor)


#: The longest timeout, in seconds, @agledger/sdk can arm (2^31 - 1 ms); held
#: here too so one configuration means the same in both SDKs.
MAX_TIMEOUT_SECONDS = 2_147_483.647


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_max_retries(max_retries: object) -> int:
    """``max_retries`` as an int, 0 or more. ``nan`` used to switch retries off
    and ``inf`` retry forever; both are refused, as ``@agledger/sdk`` refuses them."""
    if not _is_int(max_retries) or cast(int, max_retries) < 0:
        raise ConfigurationError("max_retries must be an integer, 0 or more.")
    return cast(int, max_retries)


def check_timeout(timeout: object) -> float:
    """A request timeout in seconds: a finite number above 0, at most
    :data:`MAX_TIMEOUT_SECONDS`. Refused at construction rather than as a raw
    ``ValueError`` or ``OverflowError`` from the first request."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > MAX_TIMEOUT_SECONDS
    ):
        raise ConfigurationError(
            f"timeout must be a number of seconds above 0 and at most {MAX_TIMEOUT_SECONDS} (got {timeout!r})."
        )
    return float(timeout)


def _check_max_pages(max_pages: object) -> int:
    if max_pages is not None and (not _is_int(max_pages) or cast(int, max_pages) < 1):
        raise ConfigurationError("max_pages must be an integer, 1 or more.")
    return DEFAULT_MAX_PAGES if max_pages is None else cast(int, max_pages)


def encode_json(body: Any) -> bytes:
    """The request body, serialized once.

    Serialized here rather than by httpx so that the bytes a credential signs
    are, by construction, the bytes that go on the wire."""
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _base_headers(method: str, idempotency_key: str | None = None) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": f"agledger-python/{SDK_VERSION}",
    }
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        headers["Content-Type"] = "application/json"
        headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
    return headers


def _parse_ndjson(response: httpx.Response) -> dict[str, Any]:
    lines = [line for line in response.text.split("\n") if line.strip()]
    return {
        "data": [json.loads(line) for line in lines],
        "cursor": response.headers.get("x-agledger-stream-cursor"),
        "holdbackSeconds": _parse_holdback_seconds(response.headers),
    }


def _page(raw: Any) -> dict[str, Any]:
    if isinstance(raw, list):
        return {"data": raw, "hasMore": False}
    if isinstance(raw, dict) and "data" in raw:
        return cast("dict[str, Any]", raw)
    if isinstance(raw, dict):
        return {"data": [raw], "hasMore": False}
    return {"data": [], "hasMore": False}


class HttpClient:
    """Synchronous HTTP client for AGLedger API."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        timeout: float = DEFAULT_TIMEOUT,
        idempotency_key_prefix: str = "",
        http_client: httpx.Client | None = None,
        *,
        bearer_token: BearerToken | None = None,
    ) -> None:
        credential = _resolve_credential(api_key, bearer_token)
        if isinstance(credential, BearerCredential) and inspect.iscoroutinefunction(credential.get_token):
            raise ConfigurationError(
                "This credential is asynchronous. Use it with AsyncAgledgerClient, or build "
                "a synchronous one (oidc_cert_credential rather than async_oidc_cert_credential)."
            )
        self._credential = cast("BearerToken", credential)
        if not base_url:
            raise ConfigurationError(
                "base_url is required. AGLedger is self-hosted, so the SDK cannot guess "
                "your Server: pass the base URL of your instance, e.g. "
                'AgledgerClient(api_key=..., base_url="https://agledger.internal").'
            )
        self._base_url = base_url.rstrip("/")
        self._max_retries = check_max_retries(max_retries)
        self._timeout = check_timeout(timeout)
        self._idempotency_key_prefix = idempotency_key_prefix
        self._client = http_client or httpx.Client(timeout=timeout)
        self._owns_client = http_client is None
        self.last_request_id: str | None = None
        """Request ID from the most recent API response (``X-Request-Id`` header)."""
        self.rate_limit_info: RateLimitInfo | None = None
        """Rate-limit headers from the most recent response (``X-RateLimit-*``).
        ``None`` until the first response that carries them."""

    def _capture_response_meta(self, response: httpx.Response) -> None:
        """Pull ``X-Request-Id`` + ``X-RateLimit-*`` headers off a response onto
        ``self``. Called from every request path so observability fields stay in
        sync. Missing rate-limit headers leave the previous snapshot intact."""
        self.last_request_id = response.headers.get("x-request-id")
        self.rate_limit_info = _parse_rate_limit_headers(response.headers) or self.rate_limit_info

    def _token(self, force_refresh: bool, rejected_token: str | None = None) -> str:
        credential = self._credential
        if isinstance(credential, str):
            return credential
        if isinstance(credential, BearerCredential):
            context = CredentialContext(self._base_url, self._client, force_refresh, rejected_token)
            return _checked_token(credential.get_token(context))
        return _checked_token(credential())

    def _signature_headers(self, body: bytes | None, auth_override: str | None) -> Mapping[str, str]:
        if not body or auth_override is not None or not isinstance(self._credential, BodySigner):
            return {}
        return self._credential.sign_body(body)

    def _cert_still_accepted(self, token: str | None) -> bool:
        """Whether the Server still accepts the bearer a request was just
        refused with. A 401 is not always about the credential: the Server also
        answers 401 for an ``AGLedger-On-Behalf-Of`` token that does not
        validate and for an ``X-Agent-Signature`` that does not verify, and a
        re-exchange fixes neither. One ``GET /v1/auth/me`` with the same bearer
        tells them apart; the 401 then surfaces as the Server sent it. Any
        answer other than a 2xx, or no answer, reads as the cert refused."""
        if token is None:
            return False
        try:
            probe = self._client.get(
                f"{self._base_url}/v1/auth/me",
                headers={**_base_headers("GET"), "Authorization": f"Bearer {token}"},
                timeout=self._timeout,
            )
        except httpx.HTTPError:
            return False
        return 200 <= probe.status_code < 300

    def close(self) -> None:
        """Close the underlying HTTP client if we own it."""
        if self._owns_client:
            self._client.close()

    def _send(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str],
        content: bytes | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        auth_override: str | None = None,
        keep_error_body: bool = False,
    ) -> httpx.Response:
        """Send one logical request: retries, the credential, and error mapping.

        The Authorization header is rebuilt on every attempt, because a
        function-form bearer is called per request and a credential may have
        refreshed since the last one. A 401 on a :class:`BearerCredential`
        asks it for a fresh token exactly once and resends; a second 401 is
        raised as it stands.
        """
        url = f"{self._base_url}{path}"
        refreshable = auth_override is None and isinstance(self._credential, BearerCredential)
        force_refresh = False
        refreshed = False
        sent_token: str | None = None
        rejected_token: str | None = None
        attempt = 0
        while True:
            try:
                request_headers = dict(headers)
                if auth_override is None:
                    sent_token = self._token(force_refresh, rejected_token)
                    request_headers["Authorization"] = f"Bearer {sent_token}"
                elif auth_override != "none":
                    request_headers["Authorization"] = f"Bearer {auth_override}"
                force_refresh = False
                response = self._client.request(
                    method,
                    url,
                    headers=request_headers,
                    content=content,
                    params=_query_params(params),
                    timeout=self._timeout if timeout is None else check_timeout(timeout),
                )
            except httpx.TransportError as e:
                if attempt < self._max_retries:
                    time.sleep(_backoff(attempt))
                    attempt += 1
                    continue
                raise _transport_error(e, headers) from e

            self._capture_response_meta(response)

            if (
                response.status_code == 401
                and refreshable
                and not refreshed
                and not self._cert_still_accepted(sent_token)
            ):
                refreshed = True
                force_refresh = True
                rejected_token = sent_token
                continue

            if response.status_code >= 400:
                error = build_error(response)
                if keep_error_body:
                    error.raw_body = response.content
                if attempt < self._max_retries and _should_retry(response.status_code, error, method, headers):
                    delay = _retry_delay(attempt, error)
                    if delay is not None:
                        time.sleep(delay)
                        attempt += 1
                        continue
                raise error
            return response

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any | None = None,
        params: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        timeout: float | None = None,
        auth_override: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:
        # A caller's key is sent as given, so a key read from an earlier error
        # replays exactly; the prefix goes on the keys the SDK generates. An
        # empty key is no key. As @agledger/sdk does.
        key = idempotency_key or f"{self._idempotency_key_prefix}{uuid.uuid4()}"
        request_headers = _base_headers(method, key)
        request_headers.update(headers or {})
        content = encode_json(with_lowercase_ids(method, path, json)) if json is not None else None
        request_headers.update(self._signature_headers(content, auth_override))
        response = self._send(
            method, path, headers=request_headers, content=content, params=params,
            timeout=timeout, auth_override=auth_override,
        )
        if response.status_code == 204:
            return None
        return response.json()

    def get(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        return self.request("GET", path, params=params, **kwargs)

    def post(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return self.request("POST", path, json=json, **kwargs)

    def patch(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return self.request("PATCH", path, json=json, **kwargs)

    def put(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return self.request("PUT", path, json=json, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self.request("DELETE", path, **kwargs)

    def get_bytes(
        self,
        path: str,
        *,
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
    ) -> bytes:
        """Binary GET. Returns raw response bytes (no JSON parse). Use for SCITT
        ``application/cose`` / ``application/cose-sequence`` flows.

        Errors: the response body is captured on the raised ``APIError.raw_body``
        attribute, and a JSON or CBOR problem body
        (``application/concise-problem-details+cbor``, RFC 9290, on SCITT
        routes) also fills the error's fields.
        """
        return self._request_bytes("GET", path, accept=accept, params=params, auth_override=auth_override)

    def post_bytes_response(
        self,
        path: str,
        *,
        body: bytes,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
    ) -> tuple[bytes, httpx.Headers]:
        """Binary POST. Sends ``body`` with ``content_type`` and returns the
        raw response bytes with the response headers."""
        response = self._send_bytes("POST", path, body=body, content_type=content_type, accept=accept)
        return response.content, response.headers

    def _request_bytes(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
        timeout: float | None = None,
    ) -> bytes:
        return self._send_bytes(
            method, path, body=body, content_type=content_type, accept=accept,
            params=params, auth_override=auth_override, timeout=timeout,
        ).content

    def _send_bytes(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        idempotency_key = f"{self._idempotency_key_prefix}{uuid.uuid4()}" if method == "POST" else None
        headers = _base_headers(method, idempotency_key)
        headers["Accept"] = accept
        if body is not None:
            headers["Content-Type"] = content_type
        else:
            headers.pop("Content-Type", None)
        headers.update(self._signature_headers(body, auth_override))
        return self._send(
            method, path, headers=headers, content=body, params=params, timeout=timeout,
            auth_override=auth_override, keep_error_body=True,
        )

    def get_ndjson(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        """Fetch an NDJSON endpoint.

        Returns ``{"data": [...], "cursor": ..., "holdbackSeconds": ...}``.
        """
        auth_override = kwargs.get("auth_override")
        headers = _ndjson_headers(kwargs.get("headers"))
        headers.update(self._signature_headers(None, auth_override))
        response = self._send(
            "GET", path, headers=headers, params=params,
            timeout=kwargs.get("timeout"), auth_override=auth_override,
        )
        return _parse_ndjson(response)

    def get_page(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return _page(self.get(path, params=params, **kwargs))

    def paginate(
        self, path: str, *, params: dict[str, Any] | None = None, max_pages: int | None = None
    ) -> Iterator[dict[str, Any]]:
        """Walk every page of a listing, yielding rows.

        Unbounded, the walk runs to the end of the listing behind
        :data:`DEFAULT_MAX_PAGES` as a runaway guard, and hitting that guard
        raises :class:`PaginationLimitError` rather than returning a prefix that
        looks like the whole listing. Pass ``max_pages`` to stop early on
        purpose: that bound is yours, so the walk ends at it quietly.
        """
        for page in self.paginate_pages(path, params=params, max_pages=max_pages):
            yield from page.get("data", [])

    def paginate_pages(
        self, path: str, *, params: dict[str, Any] | None = None, max_pages: int | None = None
    ) -> Iterator[dict[str, Any]]:
        """Walk every page of a listing, yielding each page as the Server sent
        it. :meth:`paginate` is built on it, so the walk follows the same rules:
        ``max_pages`` and the runaway guard, :class:`PaginationLimitError` on a
        page that says more rows exist with no cursor, and the held-back pages
        of the bulk audit export, each yielded as it came, then the same cursor
        resent after ``retryAfterSeconds``, or :class:`StreamHeldBackError`
        past 300 seconds or 20 held-back pages in a row.
        """
        ceiling = _check_max_pages(max_pages)
        p = dict(params or {})
        pages_read = 0
        held_pages = 0
        items = 0
        while pages_read < ceiling:
            page = self.get_page(path, params=p)
            rows = page.get("data", [])
            if page.get("heldBack") is True:
                # Stopped short of entries a long transaction still holds: not
                # the end of the listing, and not a page against the ceiling.
                held_pages += 1
                yield page
                items += len(rows)
                resume, wait = _held_back(page, p.get("cursor"), path, held_pages, items)
                time.sleep(wait)
                if resume is not None:
                    p["cursor"] = resume
                continue
            held_pages = 0
            pages_read += 1
            yield page
            items += len(rows)
            cursor = _next_cursor(page, path, pages_read, items)
            if cursor is None:
                return
            p["cursor"] = cursor
        if max_pages is None:
            raise PaginationLimitError(path, pages_read, items, ceiling)


class AsyncHttpClient:
    """Async HTTP client for AGLedger API."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        timeout: float = DEFAULT_TIMEOUT,
        idempotency_key_prefix: str = "",
        http_client: httpx.AsyncClient | None = None,
        *,
        bearer_token: AsyncBearerToken | None = None,
    ) -> None:
        credential = _resolve_credential(api_key, bearer_token)
        if isinstance(credential, AsyncBearerCredential) and not inspect.iscoroutinefunction(
            credential.get_token
        ):
            raise ConfigurationError(
                "This credential is synchronous. Use it with AgledgerClient, or build an "
                "asynchronous one (async_oidc_cert_credential rather than oidc_cert_credential)."
            )
        self._credential = cast("AsyncBearerToken", credential)
        if not base_url:
            raise ConfigurationError(
                "base_url is required. AGLedger is self-hosted, so the SDK cannot guess "
                "your Server: pass the base URL of your instance, e.g. "
                'AgledgerClient(api_key=..., base_url="https://agledger.internal").'
            )
        self._base_url = base_url.rstrip("/")
        self._max_retries = check_max_retries(max_retries)
        self._timeout = check_timeout(timeout)
        self._idempotency_key_prefix = idempotency_key_prefix
        self._client = http_client or httpx.AsyncClient(timeout=timeout)
        self._owns_client = http_client is None
        self.last_request_id: str | None = None
        """Request ID from the most recent API response (``X-Request-Id`` header)."""
        self.rate_limit_info: RateLimitInfo | None = None
        """Rate-limit headers from the most recent response (``X-RateLimit-*``).
        ``None`` until the first response that carries them."""

    def _capture_response_meta(self, response: httpx.Response) -> None:
        """Pull ``X-Request-Id`` + ``X-RateLimit-*`` headers off a response onto
        ``self``. Called from every request path so observability fields stay in
        sync. Missing rate-limit headers leave the previous snapshot intact."""
        self.last_request_id = response.headers.get("x-request-id")
        self.rate_limit_info = _parse_rate_limit_headers(response.headers) or self.rate_limit_info

    async def _token(self, force_refresh: bool, rejected_token: str | None = None) -> str:
        credential = self._credential
        if isinstance(credential, str):
            return credential
        if isinstance(credential, AsyncBearerCredential):
            context = AsyncCredentialContext(self._base_url, self._client, force_refresh, rejected_token)
            return _checked_token(await credential.get_token(context))
        token = credential()
        if inspect.isawaitable(token):
            token = await token
        return _checked_token(token)

    def _signature_headers(self, body: bytes | None, auth_override: str | None) -> Mapping[str, str]:
        if not body or auth_override is not None or not isinstance(self._credential, BodySigner):
            return {}
        return self._credential.sign_body(body)

    async def _cert_still_accepted(self, token: str | None) -> bool:
        """Async twin of :meth:`HttpClient._cert_still_accepted`."""
        if token is None:
            return False
        try:
            probe = await self._client.get(
                f"{self._base_url}/v1/auth/me",
                headers={**_base_headers("GET"), "Authorization": f"Bearer {token}"},
                timeout=self._timeout,
            )
        except httpx.HTTPError:
            return False
        return 200 <= probe.status_code < 300

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _send(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str],
        content: bytes | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        auth_override: str | None = None,
        keep_error_body: bool = False,
    ) -> httpx.Response:
        """Async twin of :meth:`HttpClient._send`."""
        url = f"{self._base_url}{path}"
        refreshable = auth_override is None and isinstance(self._credential, AsyncBearerCredential)
        force_refresh = False
        refreshed = False
        sent_token: str | None = None
        rejected_token: str | None = None
        attempt = 0
        while True:
            try:
                request_headers = dict(headers)
                if auth_override is None:
                    sent_token = await self._token(force_refresh, rejected_token)
                    request_headers["Authorization"] = f"Bearer {sent_token}"
                elif auth_override != "none":
                    request_headers["Authorization"] = f"Bearer {auth_override}"
                force_refresh = False
                response = await self._client.request(
                    method,
                    url,
                    headers=request_headers,
                    content=content,
                    params=_query_params(params),
                    timeout=self._timeout if timeout is None else check_timeout(timeout),
                )
            except httpx.TransportError as e:
                if attempt < self._max_retries:
                    await asyncio.sleep(_backoff(attempt))
                    attempt += 1
                    continue
                raise _transport_error(e, headers) from e

            self._capture_response_meta(response)

            if (
                response.status_code == 401
                and refreshable
                and not refreshed
                and not await self._cert_still_accepted(sent_token)
            ):
                refreshed = True
                force_refresh = True
                rejected_token = sent_token
                continue

            if response.status_code >= 400:
                error = build_error(response)
                if keep_error_body:
                    error.raw_body = response.content
                if attempt < self._max_retries and _should_retry(response.status_code, error, method, headers):
                    delay = _retry_delay(attempt, error)
                    if delay is not None:
                        await asyncio.sleep(delay)
                        attempt += 1
                        continue
                raise error
            return response

    async def request(
        self,
        method: str,
        path: str,
        *,
        json: Any | None = None,
        params: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        timeout: float | None = None,
        auth_override: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:
        # A caller's key is sent as given, so a key read from an earlier error
        # replays exactly; the prefix goes on the keys the SDK generates. An
        # empty key is no key. As @agledger/sdk does.
        key = idempotency_key or f"{self._idempotency_key_prefix}{uuid.uuid4()}"
        request_headers = _base_headers(method, key)
        request_headers.update(headers or {})
        content = encode_json(with_lowercase_ids(method, path, json)) if json is not None else None
        request_headers.update(self._signature_headers(content, auth_override))
        response = await self._send(
            method, path, headers=request_headers, content=content, params=params,
            timeout=timeout, auth_override=auth_override,
        )
        if response.status_code == 204:
            return None
        return response.json()

    async def get(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        return await self.request("GET", path, params=params, **kwargs)

    async def post(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return await self.request("POST", path, json=json, **kwargs)

    async def patch(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return await self.request("PATCH", path, json=json, **kwargs)

    async def put(self, path: str, *, json: Any | None = None, **kwargs: Any) -> Any:
        return await self.request("PUT", path, json=json, **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> Any:
        return await self.request("DELETE", path, **kwargs)

    async def get_bytes(
        self,
        path: str,
        *,
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
    ) -> bytes:
        return await self._request_bytes(
            "GET", path, accept=accept, params=params, auth_override=auth_override,
        )

    async def post_bytes_response(
        self,
        path: str,
        *,
        body: bytes,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
    ) -> tuple[bytes, httpx.Headers]:
        """Binary POST that also returns the response headers."""
        response = await self._send_bytes("POST", path, body=body, content_type=content_type, accept=accept)
        return response.content, response.headers

    async def _request_bytes(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
        timeout: float | None = None,
    ) -> bytes:
        return (await self._send_bytes(
            method, path, body=body, content_type=content_type, accept=accept,
            params=params, auth_override=auth_override, timeout=timeout,
        )).content

    async def _send_bytes(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        auth_override: str | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        idempotency_key = f"{self._idempotency_key_prefix}{uuid.uuid4()}" if method == "POST" else None
        headers = _base_headers(method, idempotency_key)
        headers["Accept"] = accept
        if body is not None:
            headers["Content-Type"] = content_type
        else:
            headers.pop("Content-Type", None)
        headers.update(self._signature_headers(body, auth_override))
        return await self._send(
            method, path, headers=headers, content=body, params=params, timeout=timeout,
            auth_override=auth_override, keep_error_body=True,
        )

    async def get_ndjson(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        """Fetch an NDJSON endpoint.

        Returns ``{"data": [...], "cursor": ..., "holdbackSeconds": ...}``.
        """
        auth_override = kwargs.get("auth_override")
        headers = _ndjson_headers(kwargs.get("headers"))
        headers.update(self._signature_headers(None, auth_override))
        response = await self._send(
            "GET", path, headers=headers, params=params,
            timeout=kwargs.get("timeout"), auth_override=auth_override,
        )
        return _parse_ndjson(response)

    async def get_page(self, path: str, *, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return _page(await self.get(path, params=params, **kwargs))

    async def paginate(
        self, path: str, *, params: dict[str, Any] | None = None, max_pages: int | None = None
    ) -> AsyncIterator[dict[str, Any]]:
        """Walk every page of a listing, yielding rows.

        Unbounded, the walk runs to the end of the listing behind
        :data:`DEFAULT_MAX_PAGES` as a runaway guard, and hitting that guard
        raises :class:`PaginationLimitError` rather than returning a prefix that
        looks like the whole listing. Pass ``max_pages`` to stop early on
        purpose: that bound is yours, so the walk ends at it quietly.
        """
        async for page in self.paginate_pages(path, params=params, max_pages=max_pages):
            for item in page.get("data", []):
                yield item

    async def paginate_pages(
        self, path: str, *, params: dict[str, Any] | None = None, max_pages: int | None = None
    ) -> AsyncIterator[dict[str, Any]]:
        """Walk every page of a listing, yielding each page as the Server sent
        it, under the rules of :meth:`HttpClient.paginate_pages`."""
        ceiling = _check_max_pages(max_pages)
        p = dict(params or {})
        pages_read = 0
        held_pages = 0
        items = 0
        while pages_read < ceiling:
            page = await self.get_page(path, params=p)
            rows = page.get("data", [])
            if page.get("heldBack") is True:
                held_pages += 1
                yield page
                items += len(rows)
                resume, wait = _held_back(page, p.get("cursor"), path, held_pages, items)
                await asyncio.sleep(wait)
                if resume is not None:
                    p["cursor"] = resume
                continue
            held_pages = 0
            pages_read += 1
            yield page
            items += len(rows)
            cursor = _next_cursor(page, path, pages_read, items)
            if cursor is None:
                return
            p["cursor"] = cursor
        if max_pages is None:
            raise PaginationLimitError(path, pages_read, items, ceiling)
