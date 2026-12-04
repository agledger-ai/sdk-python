"""Signature checks this host refused, and the one rerun that sets them aside.

A check is host-refused when this build supports its algorithm and the
host's runtime will not compute it, as the library's own known-answer probe
(:func:`agledger._runtime_crypto.runtime_can_compute`) establishes. Nothing in
the artifact decides that.

Every place a signature check meets such a refusal calls :func:`host_refused`.
It records the refusal for the run in progress, and answers whether the check
is to be taken as verified. That is true only inside the counterfactual rerun
``verify_export`` and ``verify_dump`` make (:func:`holds_with_host_refusals_verified`)
to ask whether the input would be valid had those checks verified.

The rerun assumes key statement signatures only when it is told to: under a
trust anchor this host can compute (:func:`has_computable_anchor`), a key
reaches trust only through signatures this host computed, so a refused check
judged inside :func:`judging_key_statements` reads exactly as it does outside
the rerun. Every site that decides key trust from a signature runs inside
that scope. A statement this host refused only in part still carries, in that
rerun, the edges whose own half this host computed and found valid.

All three switches are context variables, set and reset in a
``try``/``finally`` around synchronous code, so none outlives the call that
set it, and a run outside the rerun never sees a refused check as verified.

Internal: not part of the public API. Mirrors verify-core's
``verifyAsIfHostComputed``, ``judgingKeyStatements`` and
``hasComputableAnchor``.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable, Generator, Iterable, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True)
class _Rerun:
    statements: bool
    """Whether refused checks over key statements are assumed too."""


_RERUN: ContextVar[_Rerun | None] = ContextVar("agledger_host_refusal_rerun", default=None)
_JUDGING_STATEMENTS: ContextVar[bool] = ContextVar("agledger_judging_key_statements", default=False)
_REFUSALS: ContextVar[list[str] | None] = ContextVar("agledger_host_refusals", default=None)


def _assuming_here() -> bool:
    rerun = _RERUN.get()
    return rerun is not None and (rerun.statements or not _JUDGING_STATEMENTS.get())


def host_refused(algorithm: str) -> bool:
    """Record that a signature check under ``algorithm`` was refused by this
    host, and return True when the check is to be taken as verified: inside
    the rerun, except over a key statement in a rerun that assumes none. Call
    it only where this build supports ``algorithm``, the runtime probe says
    the host refuses it, and every check that needs no algorithm (the
    signature's length, the unsigned sentinel) has already run."""
    refusals = _REFUSALS.get()
    if refusals is not None:
        refusals.append(algorithm)
    return _assuming_here()


def assuming() -> bool:
    """Whether the run in progress is the counterfactual rerun."""
    return _RERUN.get() is not None


def is_data_only_rerun() -> bool:
    """Whether this is a rerun that assumes only the refused signatures over
    data: one under a trust anchor this host computes, where a key is trusted
    only through signatures this host computed. Mirrors verify-core
    ``isDataOnlyRerun``."""
    rerun = _RERUN.get()
    return rerun is not None and not rerun.statements


def assuming_here() -> bool:
    """Whether a check this host refused counts as verified at this point."""
    return _assuming_here()


@contextmanager
def recording_host_refusals() -> Generator[list[str]]:
    """Collect the host refusals one run meets, and only that run's: a nested
    run (a rerun the verdict makes) collects its own."""
    refusals: list[str] = []
    token = _REFUSALS.set(refusals)
    try:
        yield refusals
    finally:
        _REFUSALS.reset(token)


@contextmanager
def assuming_host_refusals_verify(*, statements: bool = True) -> Generator[None]:
    """Take host-refused checks as verified, for the duration of one
    synchronous rerun; those over key statements only with ``statements``."""
    token = _RERUN.set(_Rerun(statements))
    try:
        yield
    finally:
        _RERUN.reset(token)


@contextmanager
def judging_key_statements() -> Generator[None]:
    """The scope a key statement's signature is judged in: a rerun that does
    not assume key statements reads each one as this host does."""
    token = _JUDGING_STATEMENTS.set(True)
    try:
        yield
    finally:
        _JUDGING_STATEMENTS.reset(token)


def refusals_met() -> list[str]:
    """The host refusals the run in progress has met so far, one algorithm
    name per refused check."""
    return list(_REFUSALS.get() or [])


def holds_with_host_refusals_verified(rerun: Callable[[], bool], *, statements: bool = True) -> bool:
    """Whether the run in progress would be valid had the checks this host
    refused verified (those over key statements only with ``statements``):
    ``rerun`` repeats it with the same input and options and answers
    ``valid``. It runs only when the run met a host refusal and is not itself
    the rerun, so on a host that computes every algorithm this build supports
    it never runs."""
    if _RERUN.get() is not None or not _REFUSALS.get():
        return False
    with assuming_host_refusals_verify(statements=statements):
        return rerun()


def anchored_among(anchors: Sequence[str] | None, public_keys: Iterable[str]) -> list[str]:
    """The keys among ``public_keys`` (SPKI DER base64) whose digest is one of
    ``anchors`` (``sha256:<hex>`` or bare hex), each once."""
    wanted = {a.lower().removeprefix("sha256:") for a in anchors or ()}
    out: dict[str, None] = {}
    if not wanted:
        return []
    for spki in public_keys:
        try:
            raw = base64.b64decode(spki)
        except Exception:
            continue
        if hashlib.sha256(raw).hexdigest() in wanted:
            out[spki] = None
    return list(out)


def has_computable_anchor(
    anchors: Sequence[str] | None,
    public_keys: Iterable[str],
    host_computes: Callable[[str], bool],
) -> bool:
    """Whether one of ``anchors`` is the digest of one of ``public_keys``
    whose algorithm this host computes (``host_computes``, the host's own
    answer, never the rerun's). An anchor that matches no key here is not
    one. With such an anchor this host can establish key trust itself, and
    the rerun assumes no key statement."""
    return any(host_computes(spki) for spki in anchored_among(anchors, public_keys))
