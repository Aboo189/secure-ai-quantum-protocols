"""Strict wire format: canonical JSON with base64url binary fields.

Every message travels as bytes. The decoder accepts *only* the canonical
encoding of a JSON object, so two parsers can never disagree about what a
message means (no duplicate keys, no alternative spellings, no NaN, no
whitespace tricks, no oversized input).
"""

from __future__ import annotations

import base64
import json


MAX_MESSAGE = 16_384  # bytes; the largest legitimate message is ~7 KB


class ProtocolError(ValueError):
    """Any protocol violation. ``code`` is a short machine-readable reason
    that is safe to log (it never contains secrets)."""

    def __init__(self, message: str, code: str = "malformed"):
        super().__init__(message)
        self.code = code


def encode(obj: dict) -> bytes:
    """Canonical encoding: sorted keys, no whitespace, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON key", "malformed")
        result[key] = value
    return result


def _reject_constant(name: str) -> None:
    raise ProtocolError(f"non-standard JSON constant {name}", "malformed")


def decode(data: bytes) -> dict:
    """Parse a message, rejecting anything that is not canonical."""
    if not isinstance(data, (bytes, bytearray)):
        raise ProtocolError("message must be bytes", "malformed")
    if len(data) > MAX_MESSAGE:
        raise ProtocolError("message too large", "malformed")
    try:
        text = bytes(data).decode("ascii")
        obj = json.loads(text, object_pairs_hook=_no_duplicates,
                         parse_constant=_reject_constant)
    except ProtocolError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("malformed JSON", "malformed") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("message must be a JSON object", "malformed")
    if encode(obj) != bytes(data):
        raise ProtocolError("non-canonical encoding", "malformed")
    return obj


def require_fields(obj: dict, fields: set[str]) -> None:
    if set(obj) != fields:
        raise ProtocolError("message has missing or unknown fields", "malformed")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(value: object, expected_len: int) -> bytes:
    """Strict base64url decoding with an exact expected length."""
    if not isinstance(value, str) or len(value) > MAX_MESSAGE:
        raise ProtocolError("invalid base64 field", "malformed")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except Exception as exc:
        raise ProtocolError("malformed base64", "malformed") from exc
    if len(raw) != expected_len or b64(raw) != value:
        raise ProtocolError("unexpected field length or encoding", "malformed")
    return raw
