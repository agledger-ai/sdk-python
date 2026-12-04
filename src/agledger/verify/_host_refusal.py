"""Signature checks this host refused, and the one rerun that sets them aside.

A check is host-refused when this build supports its algorithm and the
host's runtime will not compute it, as the library's own known-answer probe
(:func:`agledger._runtime_crypto.runtime_can_compute`) establishes. Nothing in
the artifact decides that.

Every place a signature check meets such a refusal calls :func:`host_refused`.
It records the refusal for the run in progress, and answers whether the check
is to be taken as verified. That is true only inside
:func:`assuming_host_refusals_verify`, the counterfactual rerun ``verify_export``
and ``verify_dump`` make to ask whether the input would be valid had exactly
those checks verified. Both switches are context variables, set and reset in a
``try``/``finally`` around synchronous code, so neither outlives the call that
set it, and a run outside them never sees a refused check as verified.

Internal: not part of the public API.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar

_ASSUME_VERIFIED: ContextVar[bool] = ContextVar("agledger_assume_host_refusals_verify", default=False)
_REFUSALS: ContextVar[list[str] | None] = ContextVar("agledger_host_refusals", default=None)


def host_refused(algorithm: str) -> bool:
    """Record that a signature check under ``algorithm`` was refused by this
    host, and return True when the check is to be taken as verified (only
    inside :func:`assuming_host_refusals_verify`). Call it only where this
    build supports ``algorithm`` and the runtime probe says the host refuses
    it."""
    refusals = _REFUSALS.get()
    if refusals is not None:
        refusals.append(algorithm)
    return _ASSUME_VERIFIED.get()


def assuming() -> bool:
    """Whether the run in progress is the counterfactual rerun."""
    return _ASSUME_VERIFIED.get()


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
def assuming_host_refusals_verify() -> Generator[None]:
    """Take every host-refused check as verified, for the duration of one
    synchronous rerun."""
    token = _ASSUME_VERIFIED.set(True)
    try:
        yield
    finally:
        _ASSUME_VERIFIED.reset(token)


def refusals_met() -> list[str]:
    """The host refusals the run in progress has met so far, one algorithm
    name per refused check."""
    return list(_REFUSALS.get() or [])


def holds_with_host_refusals_verified(rerun: Callable[[], bool]) -> bool:
    """Whether the run in progress would be valid had exactly the checks this
    host refused verified: ``rerun`` repeats it with the same input and
    options and answers ``valid``. It runs only when the run met a host
    refusal and is not itself the rerun, so on a host that computes every
    algorithm this build supports it never runs."""
    if _ASSUME_VERIFIED.get() or not _REFUSALS.get():
        return False
    with assuming_host_refusals_verify():
        return rerun()
