"""The SDK version, with nothing else imported: the offline verifier reads it
on hosts where the HTTP client cannot be imported."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as _pkg_version


# Single source of truth for the SDK version: the installed package metadata
# (pyproject `version`). Used in the User-Agent header and re-exported as
# `agledger.__version__`, so neither can drift from the published distribution.
def _resolve_sdk_version() -> str:
    try:
        return _pkg_version("agledger")
    except PackageNotFoundError:  # pragma: no cover - source tree without install
        return "0.0.0+unknown"


SDK_VERSION = _resolve_sdk_version()
