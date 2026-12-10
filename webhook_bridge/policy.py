"""Bounded file reads, strict JSON and the closed bridge policy contract."""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass

MAX_INT = (1 << 63) - 1
SLUG = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
EVENT_TYPE = re.compile(r"[a-z0-9][a-z0-9._:-]{0,63}")


class PolicyError(ValueError):
    pass


def integer(value, low, high):
    return type(value) is int and low <= value <= high


_DELIVERY_BOUNDS = {
    "max_attempts": (1, 20),
    "base_backoff_seconds": (1, 3_600),
    "max_backoff_seconds": (1, 86_400),
    "lease_seconds": (1, 3_600),
    "batch_limit": (1, 500),
    "target_timeout_ms": (100, 30_000),
}


@dataclass(frozen=True)
class DeliverySpec:
    max_attempts: int = 5
    base_backoff_seconds: int = 2
    max_backoff_seconds: int = 300
    lease_seconds: int = 30
    batch_limit: int = 50
    target_timeout_ms: int = 5_000

    def __post_init__(self):
        for name, (low, high) in _DELIVERY_BOUNDS.items():
            if not integer(getattr(self, name), low, high):
                raise PolicyError(f"invalid delivery {name}")
        if self.max_backoff_seconds < self.base_backoff_seconds:
            raise PolicyError("maximum backoff must cover the base delay")

    def backoff_seconds(self, attempt_number: int) -> int:
        if type(attempt_number) is not int or attempt_number < 1:
            raise PolicyError("attempt number must be a positive integer")
        # Larger exponents already exceed the configured cap.
        exponent = min(attempt_number - 1, self.max_backoff_seconds.bit_length())
        return min(self.max_backoff_seconds, self.base_backoff_seconds << exponent)


@dataclass(frozen=True)
class PollSpec:
    max_page_bytes: int
    max_events_per_page: int
    max_pages_per_run: int
    timeout_ms: int


@dataclass(frozen=True)
class SourceSpec:
    source_id: str
    max_skew_seconds: int
    allowed_event_types: frozenset[str]
    allowed_entity_types: frozenset[str]
    ordering_namespace: str | None = None
    poll: PollSpec | None = None

    def __post_init__(self):
        if self.ordering_namespace is None:
            object.__setattr__(self, "ordering_namespace", self.source_id)


@dataclass(frozen=True)
class Policy:
    bridge_id: str
    max_body_bytes: int
    sources: dict[str, SourceSpec]
    policy_sha256: str
    delivery: DeliverySpec = DeliverySpec()


def read_regular(path, limit, *, private=False):
    """Check the open descriptor and bound the read even if the file grows."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("regular file required")
        if private and (info.st_uid != os.geteuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise ValueError("secret ring must be privately owned, single-link, mode 0400 or 0600")
        if info.st_size > limit:
            raise ValueError("file exceeds byte limit")
        raw = bytearray()
        while len(raw) <= limit:
            chunk = os.read(fd, limit + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > limit:
            raise ValueError("file exceeds byte limit")
        return bytes(raw)
    finally:
        os.close(fd)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_number(_):
    raise ValueError("only integer JSON numbers are allowed")


def _check_depth(value, depth, limit):
    if type(value) not in (list, dict):
        return
    if depth > limit:
        raise ValueError("JSON nesting limit exceeded")
    items = value.values() if type(value) is dict else value
    for item in items:
        _check_depth(item, depth + 1, limit)


def strict_json(text, limit):
    try:
        value = json.loads(text, object_pairs_hook=_unique_pairs, parse_float=_reject_number,
                           parse_constant=_reject_number)
    except RecursionError:
        raise ValueError("JSON nesting limit exceeded") from None
    _check_depth(value, 1, limit)
    return value


def closed(obj, *keys):
    return type(obj) is dict and obj.keys() == set(keys)


def token(value, pattern=SLUG):
    return type(value) is str and pattern.fullmatch(value) is not None


def _allowlist(values, pattern, count):
    if type(values) is not list or not 1 <= len(values) <= count:
        raise PolicyError("invalid allowlist size")
    if not all(token(value, pattern) for value in values):
        raise PolicyError("invalid allowlist token")
    unique = frozenset(values)
    if len(unique) != len(values):
        raise PolicyError("duplicate allowlist token")
    return unique


_SOURCE_FIELDS = {"source_id", "max_skew_seconds", "allowed_event_types", "allowed_entity_types"}
_POLL_BOUNDS = {
    "max_page_bytes": (1, 4_194_304),
    "max_events_per_page": (1, 1_000),
    "max_pages_per_run": (1, 100),
    "timeout_ms": (100, 30_000),
}


def _poll_spec(obj):
    if not closed(obj, *_POLL_BOUNDS):
        raise PolicyError("invalid poll fields")
    for name, (low, high) in _POLL_BOUNDS.items():
        if not integer(obj[name], low, high):
            raise PolicyError(f"invalid poll {name}")
    return PollSpec(**obj)


def load_policy(path):
    try:
        raw = read_regular(path, 256 * 1024)
        obj = strict_json(raw.decode("utf-8"), 16)
    except (ValueError, OSError):
        raise PolicyError("cannot read strict policy JSON") from None
    required = ("format_version", "bridge_id", "max_body_bytes", "sources")
    if not closed(obj, *required) and not closed(obj, *required, "delivery"):
        raise PolicyError("invalid policy fields")
    if not integer(obj["format_version"], 1, 1) or not token(obj["bridge_id"]):
        raise PolicyError("invalid policy version or bridge ID")
    if not integer(obj["max_body_bytes"], 1, 1_048_576):
        raise PolicyError("invalid body byte limit")
    if type(obj["sources"]) is not list or not 1 <= len(obj["sources"]) <= 32:
        raise PolicyError("invalid policy source count")
    sources = {}
    for item in obj["sources"]:
        if (type(item) is not dict or not _SOURCE_FIELDS <= item.keys()
                or item.keys() - _SOURCE_FIELDS - {"ordering_namespace", "poll"}):
            raise PolicyError("invalid source fields")
        source = item["source_id"]
        if not token(source) or source in sources:
            raise PolicyError("invalid or repeated source ID")
        if not integer(item["max_skew_seconds"], 1, 86_400):
            raise PolicyError("invalid source clock skew")
        namespace = item.get("ordering_namespace", source)
        if not token(namespace):
            raise PolicyError("invalid ordering namespace")
        sources[source] = SourceSpec(
            source, item["max_skew_seconds"],
            _allowlist(item["allowed_event_types"], EVENT_TYPE, 64),
            _allowlist(item["allowed_entity_types"], SLUG, 32),
            ordering_namespace=namespace, poll=_poll_spec(item["poll"]) if "poll" in item else None,
        )
    delivery = DeliverySpec()
    if "delivery" in obj:
        if not closed(obj["delivery"], *_DELIVERY_BOUNDS):
            raise PolicyError("invalid delivery fields")
        delivery = DeliverySpec(**obj["delivery"])
    digest = hashlib.sha256(canonical(obj).encode("ascii")).hexdigest()
    return Policy(obj["bridge_id"], obj["max_body_bytes"], sources, digest, delivery)
