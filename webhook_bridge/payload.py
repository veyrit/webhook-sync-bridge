"""Schema admission and canonical semantic hashing of authenticated events."""

import hashlib
import re
from dataclasses import dataclass

from .policy import MAX_INT, canonical, closed, integer, strict_json, token

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
CONTROL_OR_SURROGATE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufdd0-\ufdef]")


class PayloadError(ValueError):
    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class Envelope:
    idempotency_key: str
    event_type: str
    entity_type: str
    entity_id: str
    source_sequence: int
    occurred_at_unix: int
    payload_sha256: str
    canonical_data_json: str


def _valid_strings(value):
    if type(value) is str:
        return not CONTROL_OR_SURROGATE.search(value) and all(
            ord(char) & 0xffff < 0xfffe for char in value
        )
    if type(value) is dict:
        return all(_valid_strings(k) and _valid_strings(v) for k, v in value.items())
    if type(value) is list:
        return all(_valid_strings(item) for item in value)
    return True


def decode_body(raw_body):
    """Decode one authenticated JSON document with the common wire limits."""
    if b"\x00" in raw_body or raw_body.startswith(b"\xef\xbb\xbf"):
        raise PayloadError("INVALID_UTF8_OR_FRAMING")
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        raise PayloadError("INVALID_UTF8_OR_FRAMING") from None
    try:
        return strict_json(text, 16)
    except ValueError:
        raise PayloadError("INVALID_JSON_SYNTAX_OR_DEPTH") from None


def parse_payload(raw_body, source_spec):
    return validate_envelope_obj(decode_body(raw_body), source_spec)


def validate_envelope_obj(obj, source_spec):
    """Validate one event from a depth-bounded, integer-only strict JSON document."""
    if not closed(obj, "idempotency_key", "entity_id", "event_type", "entity_type",
                  "source_sequence", "occurred_at_unix", "data"):
        raise PayloadError("INVALID_EVENT_ENVELOPE")
    if (not token(obj["idempotency_key"], IDENTIFIER) or not token(obj["entity_id"], IDENTIFIER)
            or not integer(obj["source_sequence"], 1, MAX_INT)
            or not integer(obj["occurred_at_unix"], 0, MAX_INT)
            or type(obj["data"]) is not dict or not _valid_strings(obj["data"])
            or type(obj["event_type"]) is not str or type(obj["entity_type"]) is not str):
        raise PayloadError("INVALID_EVENT_ENVELOPE")
    if (obj["event_type"] not in source_spec.allowed_event_types
            or obj["entity_type"] not in source_spec.allowed_entity_types):
        raise PayloadError("UNSUPPORTED_EVENT_OR_ENTITY_TYPE")
    semantic = dict(obj, source_id=source_spec.source_id)
    digest = hashlib.sha256(canonical(semantic).encode("ascii")).hexdigest()
    return Envelope(obj["idempotency_key"], obj["event_type"], obj["entity_type"], obj["entity_id"],
                    obj["source_sequence"], obj["occurred_at_unix"], digest, canonical(obj["data"]))
