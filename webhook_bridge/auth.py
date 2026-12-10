"""Private key-ring admission and source-bound authentication of unparsed bytes."""

import hmac
import re
import struct
from dataclasses import dataclass, field

from .policy import MAX_INT, closed, integer, read_regular, strict_json, token

HEADER = re.compile(r"t=(0|[1-9][0-9]{0,18}),kid=([a-z0-9][a-z0-9._-]{0,63}),v1=([0-9a-f]{64})")
SECRET_HEX = re.compile(r"[0-9a-f]{64,128}")


class AuthConfigError(ValueError):
    pass


@dataclass(frozen=True)
class KeyEntry:
    status: str
    secret_bytes: bytes = field(repr=False)


@dataclass(frozen=True)
class Verification:
    reason_code: str | None
    key_id: str = ""
    timestamp: int | None = None


# Webhook and poll verification have the same result contract.
AuthResult = Verification


def load_secrets(path):
    try:
        raw = read_regular(path, 65_536, private=True)
        obj = strict_json(raw.decode("utf-8"), 8)
    except (ValueError, OSError):
        raise AuthConfigError("cannot read private secret-ring JSON") from None
    if not closed(obj, "format_version", "sources") or not integer(obj["format_version"], 1, 1):
        raise AuthConfigError("invalid ring fields or version")
    sources = obj["sources"]
    if type(sources) is not dict or not 1 <= len(sources) <= 32:
        raise AuthConfigError("invalid ring source count")
    ring = {}
    seen = set()
    for source_id, entries in sources.items():
        if not token(source_id) or type(entries) is not list or not 1 <= len(entries) <= 8:
            raise AuthConfigError("invalid key list")
        keys = {}
        for entry in entries:
            if not closed(entry, "key_id", "status", "secret_hex"):
                raise AuthConfigError("invalid key fields")
            key_id, status, secret_hex = entry["key_id"], entry["status"], entry["secret_hex"]
            if not token(key_id) or key_id in keys:
                raise AuthConfigError("invalid or repeated key ID")
            if status not in ("active", "retiring"):
                raise AuthConfigError("invalid key status")
            if not token(secret_hex, SECRET_HEX) or len(secret_hex) % 2:
                raise AuthConfigError("invalid key encoding")
            secret = bytes.fromhex(secret_hex)
            if len(set(secret)) < 8 or secret in seen:
                raise AuthConfigError("insufficiently varied or reused key material")
            seen.add(secret)
            keys[key_id] = KeyEntry(status, secret)
        if not any(key.status == "active" for key in keys.values()):
            raise AuthConfigError("source requires an active key")
        ring[source_id] = keys
    return ring


def require_coverage(policy, secrets):
    if not policy.sources.keys() <= secrets.keys():
        raise AuthConfigError("secret ring must cover every policy source")


def _mac(secret, domain, source_id, key_id, timestamp, fields):
    parts = (domain, source_id.encode("ascii"), key_id.encode("ascii"),
             str(timestamp).encode("ascii"), *fields)
    framed = b"".join(struct.pack(">I", len(part)) + part for part in parts)
    return hmac.digest(secret, framed, "sha256").hex()


def _sign(secrets, domain, source_id, key_id, timestamp, fields):
    key = secrets.get(source_id, {}).get(key_id)
    if key is None or key.status != "active":
        raise AuthConfigError("signing requires an active key")
    if not integer(timestamp, 0, MAX_INT):
        raise AuthConfigError("invalid timestamp")
    mac = _mac(key.secret_bytes, domain, source_id, key_id, timestamp, fields)
    return f"t={timestamp},kid={key_id},v1={mac}"


def sign_webhook(secrets, source_id, key_id, timestamp, raw_body):
    return _sign(secrets, b"webhook-bridge:v1:sig", source_id, key_id, timestamp, (raw_body,))


def sign_poll_request(ring, source_id, timestamp, path_and_query) -> tuple[str, str]:
    entries = ring.get(source_id, {})
    active = [kid for kid, entry in entries.items() if entry.status == "active"]
    if not active:
        raise AuthConfigError("poll requests require an active source key")
    key_id = min(active)
    header = _sign(ring, b"webhook-bridge:v1:poll-req", source_id, key_id, timestamp,
                   (path_and_query.encode("ascii"),))
    return key_id, header


def _response_fields(request_cursor, raw_page_bytes):
    return ((request_cursor or "").encode("ascii"), raw_page_bytes)


def sign_poll_response(ring, source_id, key_id, timestamp, request_cursor, raw_page_bytes) -> str:
    return _sign(ring, b"webhook-bridge:v1:poll-resp", source_id, key_id, timestamp,
                 _response_fields(request_cursor, raw_page_bytes))


def _audit_key_id(header):
    """Keep only an unambiguous slug from a bounded header on denial."""
    if type(header) is not str or len(header) > 256:
        return ""
    kids = [part[4:] for part in header.split(",") if part.startswith("kid=")]
    return kids[0] if len(kids) == 1 and token(kids[0]) else ""


def _verify(policy, secrets, source_id, header, now_unix, domain, fields):
    source = policy.sources.get(source_id)
    if source is None:
        return Verification("UNKNOWN_SOURCE", _audit_key_id(header))
    if source_id not in secrets:
        raise AuthConfigError("missing policy source in secret ring")
    match = HEADER.fullmatch(header) if type(header) is str and len(header) <= 256 else None
    if match is None or int(match[1]) > MAX_INT:
        return Verification("MALFORMED_SIGNATURE_HEADER", _audit_key_id(header))
    timestamp, key_id, claimed = int(match[1]), match[2], match[3]
    key = secrets[source_id].get(key_id)
    secret = key.secret_bytes if key is not None else b"\x5a" * 32
    expected = _mac(secret, domain, source_id, key_id, timestamp, fields)
    valid = hmac.compare_digest(expected, claimed)
    if key is None:
        return Verification("UNKNOWN_KEY_ID", key_id, timestamp)
    if not valid:
        return Verification("SIGNATURE_INVALID", key_id, timestamp)
    if abs(now_unix - timestamp) > source.max_skew_seconds:
        return Verification("TIMESTAMP_OUT_OF_SKEW", key_id, timestamp)
    return Verification(None, key_id, timestamp)


def verify_webhook_signature(policy, secrets, source_id, header, raw_body, now_unix):
    return _verify(policy, secrets, source_id, header, now_unix, b"webhook-bridge:v1:sig",
                   (raw_body,))


def verify_poll_response(policy, ring, source_id, header, request_cursor, raw_page_bytes,
                         now_unix) -> AuthResult:
    return _verify(policy, ring, source_id, header, now_unix, b"webhook-bridge:v1:poll-resp",
                   _response_fields(request_cursor, raw_page_bytes))
