"""The HTML form of a record's audit export (``?format=html``).

The page carries the whole JSON export in one ``<script type="application/json"
id="agledger-audit-export">`` element. The Server writes every ``<`` inside it
as ``\\u003c``, so the element's text is the JSON export as served and parses
back to the same value.
"""

from __future__ import annotations

import re

EMBEDDED_EXPORT_ELEMENT_ID = "agledger-audit-export"

_EMBEDDED_EXPORT = re.compile(
    r"""<script\b[^>]*\bid\s*=\s*["']?agledger-audit-export["']?[^>]*>(.*?)</script\s*>""",
    re.IGNORECASE | re.DOTALL,
)
_HTML_START = re.compile(r"\A﻿?\s*<")


def looks_like_html(text: str) -> bool:
    """True when the text is markup rather than JSON: its first character,
    past a BOM and whitespace, is ``<``."""
    return _HTML_START.match(text) is not None


def embedded_audit_export_json(html: str) -> str:
    """The JSON text of the export embedded in an HTML audit export.

    Raises ``ValueError`` when the page holds no such element, or more than
    one: a page with two would leave the verdict depending on which one was
    read.
    """
    found = _EMBEDDED_EXPORT.findall(html)
    if not found:
        raise ValueError(
            f'it is HTML with no <script id="{EMBEDDED_EXPORT_ELEMENT_ID}"> element holding an export'
        )
    if len(found) > 1:
        raise ValueError(
            f'it is HTML with {len(found)} <script id="{EMBEDDED_EXPORT_ELEMENT_ID}"> elements; '
            "an export page carries one"
        )
    return str(found[0])
