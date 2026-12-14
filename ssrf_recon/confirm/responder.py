"""Content-type-aware non-blind confirmation helper. Pairs with
workers/oob_responder.js, which serves a body shaped (and, for the
text-bearing extensions, token-bearing) to match whatever MIME type the
URL's extension suffix requests.

Needed because a render/preview sink that expects an image back will
reject, blank out, or error on a plain-text OOB hit — masking a real finding
even though the fetch itself succeeded. Same split as SSRF-Sheriff's
"Content-specific responses": JSON/XML/HTML/CSV/TXT carry a visible secret
token in the body; PNG/JPEG/GIF don't (there's nothing meaningful to assert
about raw image bytes — the correct content-type being served back through
the target IS the signal for that sink type).
"""
from __future__ import annotations

CONTENT_TYPE_FOR_EXTENSION = {
    "json": "application/json",
    "xml": "application/xml",
    "html": "text/html",
    "csv": "text/csv",
    "txt": "text/plain",
    "png": "image/png",
    "jpg": "image/jpeg",
    "gif": "image/gif",
}

TOKEN_BEARING_EXTENSIONS = {"json", "xml", "html", "csv", "txt"}


def expected_content_type(extension: str) -> str | None:
    return CONTENT_TYPE_FOR_EXTENSION.get(extension)


def responder_url_for(oob_host: str, correlation_id: str, extension: str) -> str:
    if extension not in CONTENT_TYPE_FOR_EXTENSION:
        raise ValueError(f"unsupported extension for responder: {extension}")
    return f"https://{oob_host}/c/{correlation_id}.{extension}"
