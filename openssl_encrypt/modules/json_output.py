#!/usr/bin/env python3
"""Shared JSON envelope for machine-readable command output (gitlab#268).

Every NEW ``--json`` endpoint prints exactly one document on stdout:

    {"status": "ok",    "data":  {...}}          on success
    {"status": "error", "error": {"message": ...}} on failure

Rules (docs/total-json-output-plan.md): the document is emitted once, on
stdout only; progress/prompts/human reports stay on stderr; exit codes are
unchanged; secrets may appear in the stdout document and nowhere else; the
content is deliberately NOT display-sanitized (gitlab#183 — display safety is
the consumer's decode-boundary job). Endpoints that predate the envelope
(e.g. ``list-available-algorithms``) keep their historical shape.
"""

import json
from typing import Any

# One document per invocation (gitlab#270 F4): the emitters record that a
# document went out so the CLI's exit path can add a fallback error envelope
# when a JSON-mode operation fails without ever reaching an emitter.
_document_emitted = False


def document_emitted() -> bool:
    """True once emit_json/emit_json_error has printed a document."""
    return _document_emitted


def reset_emitted() -> None:
    """Reset the emitted flag (start of an invocation; in-process tests)."""
    global _document_emitted
    _document_emitted = False
    del _warnings[:]
    del _error_reason[:]


def mark_emitted() -> None:
    """Record that a document went out via a bare print().

    Endpoints that predate the envelope print their document themselves
    (keeping the exact payload inside the stdout-whitelist call text) and
    must call this right after the print — otherwise the dispatch-level
    ``document_emitted()`` guard against a second (error) document is inert
    by construction (gitlab#280 confirmation review).
    """
    global _document_emitted
    _document_emitted = True


_warnings: list = []


def add_warning(message: str) -> None:
    """Record a warning for the document of this run (gitlab#409).

    A machine caller does not see stderr; a warning about what a result is
    worth has to travel in the document. The envelope gets a top-level
    ``warnings`` list when there is at least one.

    Args:
        message: Human-readable warning (no secrets).
    """
    text = str(message)
    if text not in _warnings:
        _warnings.append(text)


_error_reason: list = []


def note_error_reason(message: str) -> None:
    """Record why this run is about to fail, for its error document (gitlab#409).

    Only for reasons that are safe to show: facts of the request or of a
    public file header, the same for every password. The final error
    document of a ``--json`` run carries the first one instead of the generic
    text.

    Args:
        message: Human-readable reason (no secrets).
    """
    if not _error_reason:
        _error_reason.append(str(message))


def pending_error_reason() -> str:
    """Return the recorded reason for the failure of this run, or ``""``."""
    return _error_reason[0] if _error_reason else ""


def pending_warnings() -> list:
    """Return the warnings recorded for the document of this run."""
    return list(_warnings)


def emit_json(data: Any) -> None:
    """Print the success envelope for ``data`` as one stdout JSON document.

    Args:
        data: JSON-serializable payload for the ``data`` field.
    """
    global _document_emitted
    _document_emitted = True
    document = {"status": "ok", "data": data}
    if _warnings:
        document["warnings"] = list(_warnings)
    print(json.dumps(document), flush=True)


def emit_json_error(message: str) -> None:
    """Print the error envelope with ``message`` as one stdout JSON document.

    Args:
        message: Human-readable error description (no secrets).
    """
    global _document_emitted
    _document_emitted = True
    document = {"status": "error", "error": {"message": str(message)}}
    if _warnings:
        document["warnings"] = list(_warnings)
    print(json.dumps(document), flush=True)
