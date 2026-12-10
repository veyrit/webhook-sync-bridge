"""Transactional SQLite inbox and admission history on an operator-owned filesystem."""

import hashlib
import json
import os
import re
import sqlite3
import stat
import struct
import threading
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote_from_bytes

from .auth import require_coverage, verify_poll_response, verify_webhook_signature
from .payload import IDENTIFIER, PayloadError, parse_payload
from .policy import MAX_INT, canonical, token


class StoreError(ValueError):
    """Database admission, integrity or reconciliation failed."""


class StaleLeaseError(StoreError):
    """The claimed attempt no longer owns this event."""


@dataclass(frozen=True)
class ClaimedDelivery:
    event_seq: int
    attempt_number: int
    lease_token: str
    lease_expires_at_unix: int
    envelope: dict


SCHEMA = {
    "bridge_meta": """CREATE TABLE bridge_meta (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        bridge_id TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
        created_at_unix INTEGER NOT NULL
    ) STRICT""",
    "inbox_events": """CREATE TABLE inbox_events (
        event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, key_id TEXT NOT NULL,
        signature_timestamp INTEGER NOT NULL, event_type TEXT NOT NULL,
        entity_type TEXT NOT NULL, entity_id TEXT NOT NULL,
        source_sequence INTEGER NOT NULL CHECK (source_sequence >= 1),
        occurred_at_unix INTEGER NOT NULL CHECK (occurred_at_unix >= 0),
        admitted_at_unix INTEGER NOT NULL CHECK (admitted_at_unix >= 0),
        payload_sha256 TEXT NOT NULL, canonical_data_json TEXT NOT NULL,
        ingress_kind TEXT NOT NULL CHECK (ingress_kind IN ('webhook', 'poll')),
        ordering_namespace TEXT NOT NULL,
        delivery_state TEXT NOT NULL CHECK (delivery_state IN (
            'pending', 'in_flight', 'retry_scheduled', 'delivered', 'dead_lettered', 'superseded'
        )),
        duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
        attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
        next_attempt_at_unix INTEGER NOT NULL DEFAULT 0 CHECK (next_attempt_at_unix >= 0),
        lease_owner TEXT NOT NULL DEFAULT '',
        lease_token TEXT NOT NULL DEFAULT '',
        lease_expires_at_unix INTEGER NOT NULL DEFAULT 0 CHECK (lease_expires_at_unix >= 0),
        delivered_at_unix INTEGER NOT NULL DEFAULT 0 CHECK (delivered_at_unix >= 0),
        last_error_code TEXT NOT NULL DEFAULT '',
        last_http_status INTEGER NOT NULL DEFAULT 0 CHECK (last_http_status >= 0),
        dlq_count INTEGER NOT NULL DEFAULT 0 CHECK (dlq_count >= 0),
        UNIQUE (source_id, idempotency_key)
    ) STRICT""",
    "entity_watermarks": """CREATE TABLE entity_watermarks (
        ordering_namespace TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL,
        max_source_sequence INTEGER NOT NULL CHECK (max_source_sequence >= 1),
        last_event_seq INTEGER NOT NULL CHECK (last_event_seq >= 1),
        updated_at_unix INTEGER NOT NULL CHECK (updated_at_unix >= 0),
        PRIMARY KEY (ordering_namespace, entity_type, entity_id)
    ) STRICT""",
    "source_cursors": """CREATE TABLE source_cursors (
        source_id TEXT PRIMARY KEY, cursor TEXT NOT NULL,
        pages_committed INTEGER NOT NULL CHECK (pages_committed >= 1),
        events_examined INTEGER NOT NULL CHECK (events_examined >= 1),
        updated_at_unix INTEGER NOT NULL CHECK (updated_at_unix >= 0),
        last_audit_seq INTEGER NOT NULL CHECK (last_audit_seq >= 1)
    ) STRICT""",
    "dead_letter_queue": """CREATE TABLE dead_letter_queue (
        event_seq INTEGER PRIMARY KEY,
        dead_lettered_at_unix INTEGER NOT NULL CHECK (dead_lettered_at_unix >= 0),
        attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1),
        terminal_reason_code TEXT NOT NULL CHECK (terminal_reason_code IN (
            'MAX_ATTEMPTS_EXHAUSTED', 'PERMANENT_TARGET_REJECTION'
        )),
        last_error_code TEXT NOT NULL,
        last_http_status INTEGER NOT NULL CHECK (last_http_status >= 0),
        replay_generation INTEGER NOT NULL CHECK (replay_generation >= 1)
    ) STRICT""",
    "delivery_audit": """CREATE TABLE delivery_audit (
        delivery_audit_seq INTEGER PRIMARY KEY,
        recorded_at_unix INTEGER NOT NULL CHECK (recorded_at_unix >= 0),
        event_seq INTEGER NOT NULL CHECK (event_seq >= 1),
        transition TEXT NOT NULL CHECK (transition IN (
            'leased', 'delivered', 'retry_scheduled', 'dead_lettered', 'lease_recovered', 'dlq_replayed'
        )),
        attempt_number INTEGER NOT NULL CHECK (attempt_number >= 0),
        worker_id TEXT NOT NULL, lease_token TEXT NOT NULL, reason_code TEXT NOT NULL,
        http_status INTEGER NOT NULL CHECK (http_status >= 0),
        next_attempt_at_unix INTEGER NOT NULL CHECK (next_attempt_at_unix >= 0),
        lease_expires_at_unix INTEGER NOT NULL CHECK (lease_expires_at_unix >= 0),
        prev_chain_sha256 TEXT NOT NULL, chain_sha256 TEXT NOT NULL
    ) STRICT""",
    "admission_audit": """CREATE TABLE admission_audit (
        audit_seq INTEGER PRIMARY KEY,
        recorded_at_unix INTEGER NOT NULL CHECK (recorded_at_unix >= 0),
        source_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, key_id TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN (
            'admitted', 'duplicate_ignored', 'conflict_rejected', 'auth_denied', 'schema_denied'
        )),
        reason_code TEXT NOT NULL, raw_body_sha256 TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL, prev_chain_sha256 TEXT NOT NULL,
        chain_sha256 TEXT NOT NULL
    ) STRICT""",
}

GENESIS = "0" * 64
LEASE_TOKEN = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{64}")
REASONS = {
    "admitted": {"ACCEPTED", "SUPERSEDED_BY_NEWER_SEQUENCE"},
    "duplicate_ignored": {"DUPLICATE_IDEMPOTENT_REPLAY"},
    "conflict_rejected": {"IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"},
    "auth_denied": {
        "UNKNOWN_SOURCE", "MALFORMED_SIGNATURE_HEADER", "UNKNOWN_KEY_ID",
        "SIGNATURE_INVALID", "TIMESTAMP_OUT_OF_SKEW",
    },
    "schema_denied": {
        "INVALID_UTF8_OR_FRAMING", "INVALID_JSON_SYNTAX_OR_DEPTH",
        "INVALID_EVENT_ENVELOPE", "UNSUPPORTED_EVENT_OR_ENTITY_TYPE",
        "INVALID_POLL_PAGE", "DUPLICATE_PAGE_EVENT_KEY",
    },
}
# POSIX record locks are process-scoped: closing a separate inspection fd while
# another thread holds SQLite locks on the same inode would release its locks.
_LOCAL_LOCK = threading.Lock()


@contextmanager
def _parent(path):
    parts = Path(path)
    if not parts.name or parts.name == "..":
        raise StoreError("database filename required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(parts.anchor or ".", flags)
    try:
        for component in parts.parent.parts:
            if component == parts.anchor:
                continue
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        yield parent, parts.name
    finally:
        os.close(parent)


def _check_sidecars(parent, name, creating):
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            info = os.stat(name + suffix, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (creating or suffix != "-journal" or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise StoreError("unsafe database sidecar")


def _check_database(fd, readonly):
    info = os.fstat(fd)
    modes = (0o400, 0o600) if readonly else (0o600,)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) not in modes or info.st_nlink != 1):
        raise StoreError("unsafe database file")
    header = os.pread(fd, 20, 0)
    if header[:16] != b"SQLite format 3\x00":
        raise StoreError("invalid database header")
    # WAL read/write format flags can cause SQLite to create sidecars on open.
    if header[18:20] != b"\x01\x01":
        raise StoreError("rollback-journal format required")


def _configure(conn, readonly):
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA cell_size_check = ON")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA busy_timeout = 5000")
    if readonly:
        conn.execute("PRAGMA query_only = ON")
    pragma = "PRAGMA journal_mode" if readonly else "PRAGMA journal_mode = DELETE"
    if conn.execute(pragma).fetchone()[0] != "delete":
        raise StoreError("rollback journal required")


@contextmanager
def _connection(path, *, creating=False, readonly=False):
    if sqlite3.sqlite_version_info < (3, 37, 0):
        raise StoreError("SQLite 3.37.0 or newer required")
    with _LOCAL_LOCK, _parent(path) as (parent, name):
        _check_sidecars(parent, name, creating)
        access = os.O_RDONLY if readonly else os.O_RDWR
        if creating:
            access = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(name, access | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
        try:
            if creating:
                os.fchmod(fd, 0o600)
            else:
                _check_database(fd, readonly)
            encoded = quote_from_bytes(os.fsencode(name), safe="")
            mode = "ro" if readonly else "rw"
            uri = f"file:/proc/self/fd/{parent}/{encoded}?mode={mode}"
            with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as conn:
                if not os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent,
                                                              follow_symlinks=False)):
                    raise StoreError("database path changed during open")
                _configure(conn, readonly)
                yield conn
            if creating:
                os.fsync(fd)
                os.fsync(parent)
        except BaseException:
            if creating:
                # Remove only the inode reserved by this initialization.
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if os.path.samestat(info, os.fstat(fd)):
                    os.unlink(name, dir_fd=parent)
                    os.fsync(parent)
            raise
        finally:
            os.close(fd)


def _timestamp(value):
    if type(value) is not int or not 0 <= value <= MAX_INT:
        raise StoreError("invalid Unix timestamp")


def init_db(db, policy, now_unix):
    _timestamp(now_unix)
    with _connection(db, creating=True) as conn:
        conn.execute("BEGIN IMMEDIATE")
        for ddl in SCHEMA.values():
            conn.execute(ddl)
        conn.execute("INSERT INTO bridge_meta VALUES (1, ?, ?, ?)",
                     (policy.bridge_id, policy.policy_sha256, now_unix))
        conn.execute("PRAGMA user_version = 1")
        conn.execute("COMMIT")
    return {"bridge_id": policy.bridge_id, "policy_sha256": policy.policy_sha256,
            "schema_version": 1}


def _verify_schema(conn, policy):
    if conn.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise StoreError("unsupported database version")
    objects = {tuple(row) for row in conn.execute(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_master"
    )}
    expected = {("table", name, name, ddl) for name, ddl in SCHEMA.items()}
    expected.update({
        ("table", "sqlite_sequence", "sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)"),
        ("index", "sqlite_autoindex_inbox_events_1", "inbox_events", None),
        ("index", "sqlite_autoindex_entity_watermarks_1", "entity_watermarks", None),
        ("index", "sqlite_autoindex_source_cursors_1", "source_cursors", None),
    })
    if objects != expected:
        raise StoreError("unexpected database schema")
    strict = {r["name"] for r in conn.execute("PRAGMA main.table_list") if r["strict"]}
    if strict != SCHEMA.keys():
        raise StoreError("unexpected STRICT table inventory")
    meta = conn.execute("SELECT * FROM bridge_meta").fetchall()
    if len(meta) != 1 or meta[0]["singleton"] != 1:
        raise StoreError("invalid bridge metadata")
    bridge_id = meta[0]["bridge_id"]
    if (not token(bridge_id) or not token(meta[0]["policy_sha256"], DIGEST)
            or meta[0]["created_at_unix"] < 0):
        raise StoreError("invalid bridge metadata")
    if policy is not None and bridge_id != policy.bridge_id:
        raise StoreError("bridge identity mismatch")
    return bridge_id


def _chain(fields, domain=b"webhook-bridge:v1:audit"):
    digest = hashlib.sha256()
    for part in (domain, *(str(x).encode("utf-8") for x in fields)):
        digest.update(struct.pack(">I", len(part)))
        digest.update(part)
    return digest.hexdigest()


def _head(conn):
    row = conn.execute(
        "SELECT audit_seq, chain_sha256 FROM admission_audit ORDER BY audit_seq DESC LIMIT 1"
    ).fetchone()
    return (row[0], row[1]) if row else (0, GENESIS)


def _append(conn, recorded, source, key_id, decision, reason, raw_hash,
            event=None, event_seq=None):
    last, previous = _head(conn)
    seq = last + 1
    idem = event.idempotency_key if event else ""
    fields = (seq, recorded, source, idem, key_id, decision, reason, raw_hash,
              event.payload_sha256 if event else "", previous)
    chain = _chain(fields)
    conn.execute("INSERT INTO admission_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (*fields, chain))
    return {"audit_seq": seq, "chain_sha256": chain, "decision": decision,
            "event_seq": event_seq, "idempotency_key": idem, "reason_code": reason,
            "source_id": source}


def _check_namespace(conn, source_spec):
    prior = conn.execute(
        "SELECT ordering_namespace FROM inbox_events WHERE source_id=? LIMIT 1",
        (source_spec.source_id,),
    ).fetchone()
    if prior is not None and prior[0] != source_spec.ordering_namespace:
        raise StoreError("source ordering_namespace changed")


def _lookup(conn, source, event):
    return conn.execute(
        "SELECT event_seq, payload_sha256 FROM inbox_events WHERE source_id=? AND idempotency_key=?",
        (source, event.idempotency_key),
    ).fetchone()


def _admit_event(conn, source_spec, key_id, timestamp, now, event, ingress_kind):
    source = source_spec.source_id
    row = _lookup(conn, source, event)
    if row is not None:
        if row["payload_sha256"] == event.payload_sha256:
            conn.execute("UPDATE inbox_events SET duplicate_count = duplicate_count + 1 WHERE event_seq=?",
                         (row["event_seq"],))
            return "duplicate_ignored", "DUPLICATE_IDEMPOTENT_REPLAY", row["event_seq"], None
        return "conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT", None, None

    entity = (source_spec.ordering_namespace, event.entity_type, event.entity_id)
    watermark = conn.execute(
        "SELECT max_source_sequence FROM entity_watermarks "
        "WHERE ordering_namespace=? AND entity_type=? AND entity_id=?", entity,
    ).fetchone()
    advances = watermark is None or event.source_sequence > watermark[0]
    state = "pending" if advances else "superseded"
    inserted = conn.execute("""
        INSERT INTO inbox_events
        (source_id, idempotency_key, key_id, signature_timestamp, event_type, entity_type,
         entity_id, source_sequence, occurred_at_unix, admitted_at_unix, payload_sha256,
         canonical_data_json, ingress_kind, ordering_namespace, delivery_state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (source, event.idempotency_key, key_id, timestamp, event.event_type, event.entity_type,
         event.entity_id, event.source_sequence, event.occurred_at_unix, now, event.payload_sha256,
         event.canonical_data_json, ingress_kind, source_spec.ordering_namespace, state))
    if advances:
        conn.execute("""
            INSERT INTO entity_watermarks VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (ordering_namespace, entity_type, entity_id) DO UPDATE SET
                max_source_sequence = excluded.max_source_sequence,
                last_event_seq = excluded.last_event_seq, updated_at_unix = excluded.updated_at_unix
            """, (*entity, event.source_sequence, inserted.lastrowid, now))
    reason = "ACCEPTED" if advances else "SUPERSEDED_BY_NEWER_SEQUENCE"
    return "admitted", reason, inserted.lastrowid, state


def ingest_webhook(db, policy, secrets, source_id, signature, raw_body, now_unix):
    _timestamp(now_unix)
    if len(raw_body) > policy.max_body_bytes:
        raise StoreError("payload exceeds policy limit")
    require_coverage(policy, secrets)
    raw_hash = hashlib.sha256(raw_body).hexdigest()
    with _connection(db) as conn:
        conn.execute("BEGIN IMMEDIATE")
        _verify_schema(conn, policy)
        auth = verify_webhook_signature(policy, secrets, source_id, signature, raw_body, now_unix)
        event = event_seq = None
        if auth.reason_code:
            decision, reason = "auth_denied", auth.reason_code
        else:
            try:
                event = parse_payload(raw_body, policy.sources[source_id])
            except PayloadError as exc:
                decision, reason = "schema_denied", exc.reason_code
            else:
                source_spec = policy.sources[source_id]
                _check_namespace(conn, source_spec)
                decision, reason, event_seq, _ = _admit_event(
                    conn, source_spec, auth.key_id, auth.timestamp, now_unix, event, "webhook")
        safe_source = source_id if token(source_id) else ""
        receipt = _append(conn, now_unix, safe_source, auth.key_id, decision,
                          reason, raw_hash, event, event_seq)
        conn.execute("COMMIT")
    return receipt


def _checkpoint(conn, source_id):
    from .poll import CURSOR_TOKEN

    row = conn.execute("SELECT cursor, pages_committed FROM source_cursors WHERE source_id=?",
                       (source_id,)).fetchone()
    if row is None:
        return None, 0
    if not token(row[0], CURSOR_TOKEN):
        raise StoreError("invalid source cursor")
    return row[0], row[1]


def poll_position(db, policy, source_id):
    with _connection(db) as conn:
        conn.execute("BEGIN")
        _verify_schema(conn, policy)
        cursor, generation = _checkpoint(conn, source_id)
        return cursor, generation, _head(conn)[1]


def apply_poll_page(db, policy, ring, source_id, current_cursor, seen_cursors, raw, sig, now_unix,
                    *, expected_pages=None):
    _timestamp(now_unix)
    require_coverage(policy, ring)
    spec = policy.sources.get(source_id)
    if spec is None or spec.poll is None:
        raise StoreError("source requires a poll policy")
    if len(raw) > spec.poll.max_page_bytes:
        raise StoreError("page exceeds policy limit")
    with _connection(db) as conn:
        conn.execute("BEGIN IMMEDIATE")
        _verify_schema(conn, policy)
        stored_cursor, generation = _checkpoint(conn, source_id)
        if stored_cursor != current_cursor or (expected_pages is not None and generation != expected_pages):
            raise StoreError("concurrent cursor modification")
        result = _apply_page(conn, policy, ring, spec, current_cursor, seen_cursors, raw, sig, now_unix)
        conn.execute("COMMIT")
    return result


def _apply_page(conn, policy, ring, spec, cursor, seen, raw, sig, now):
    from .poll import parse_page

    source = spec.source_id
    auth = verify_poll_response(policy, ring, source, sig or "", cursor, raw, now)
    raw_hash = hashlib.sha256(raw).hexdigest()
    result = {"status": "ok", "reason_code": "OK", "cursor_after": cursor, "pages_committed": 0,
              "admitted_pending": 0, "admitted_superseded": 0, "duplicates_ignored": 0,
              "has_more": False, "head_chain_sha256": _head(conn)[1]}

    def deny(decision, reason, event=None):
        receipt = _append(conn, now, source, auth.key_id, decision, reason, raw_hash, event)
        result.update(status="denied", reason_code=reason, head_chain_sha256=receipt["chain_sha256"])
        return result

    if auth.reason_code is not None:
        return deny("auth_denied", auth.reason_code)
    try:
        events, has_more, next_cursor = parse_page(raw, spec, cursor, seen)
    except PayloadError as exc:
        return deny("schema_denied", exc.reason_code)
    if not events:
        return result

    _check_namespace(conn, spec)
    for event in events:
        existing = _lookup(conn, source, event)
        if existing is not None and existing["payload_sha256"] != event.payload_sha256:
            return deny("conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT", event)

    for event in events:
        decision, reason, event_seq, state = _admit_event(
            conn, spec, auth.key_id, auth.timestamp, now, event, "poll")
        receipt = _append(conn, now, source, auth.key_id, decision, reason, raw_hash, event, event_seq)
        counter = "duplicates_ignored" if state is None else "admitted_" + state
        result[counter] += 1
    conn.execute("""
        INSERT INTO source_cursors VALUES (?, ?, 1, ?, ?, ?)
        ON CONFLICT (source_id) DO UPDATE SET cursor = excluded.cursor,
            pages_committed = pages_committed + 1, events_examined = events_examined + excluded.events_examined,
            updated_at_unix = excluded.updated_at_unix, last_audit_seq = excluded.last_audit_seq
        """, (source, next_cursor, len(events), now, receipt["audit_seq"]))
    result.update(cursor_after=next_cursor, pages_committed=1, head_chain_sha256=receipt["chain_sha256"],
                  has_more=has_more)
    return result


@contextmanager
def _delivery_transaction(db, policy, *, readonly=False):
    with _connection(db, readonly=readonly) as conn:
        conn.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
        _verify_schema(conn, policy)
        yield conn
        conn.execute("COMMIT")


def _delivery_head(conn):
    row = conn.execute(
        "SELECT delivery_audit_seq, chain_sha256 FROM delivery_audit "
        "ORDER BY delivery_audit_seq DESC LIMIT 1"
    ).fetchone()
    return (row[0], row[1]) if row else (0, GENESIS)


def delivery_head(db, policy):
    with _delivery_transaction(db, policy, readonly=True) as conn:
        return _delivery_head(conn)[1]


def _audit_delivery(conn, now, event_seq, transition, attempt, worker_id, lease_token,
                    reason, status, next_at, expires):
    last, previous = _delivery_head(conn)
    fields = (last + 1, now, event_seq, transition, attempt, worker_id, lease_token,
              reason, status, next_at, expires, previous)
    digest = _chain(fields, domain=b"webhook-bridge:v1:delivery-audit")
    conn.execute("INSERT INTO delivery_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (*fields, digest))
    return last + 1, digest


def _worker_time(worker_id, now_unix):
    if not token(worker_id):
        raise StoreError("invalid worker ID")
    _timestamp(now_unix)


def _event_number(value):
    if type(value) is not int or not 1 <= value <= MAX_INT:
        raise StoreError("invalid event sequence")


def claim_next_delivery(db, policy, worker_id, now_unix, seen_in_run=()):
    _worker_time(worker_id, now_unix)
    exclusion = ""
    seen = tuple(seen_in_run)
    if seen:
        slots = ",".join("?" for _ in seen)
        exclusion = f" AND e.event_seq NOT IN ({slots})"
    with _delivery_transaction(db, policy) as conn:
        row = conn.execute("""
            SELECT e.* FROM inbox_events AS e
            WHERE e.delivery_state IN ('pending', 'retry_scheduled') AND e.next_attempt_at_unix <= ?
              AND NOT EXISTS (
                  SELECT 1 FROM inbox_events AS earlier
                  WHERE earlier.ordering_namespace = e.ordering_namespace
                    AND earlier.entity_type = e.entity_type AND earlier.entity_id = e.entity_id
                    AND earlier.event_seq < e.event_seq
                    AND earlier.delivery_state NOT IN ('delivered', 'superseded')
              )""" + exclusion + " ORDER BY e.event_seq LIMIT 1", (now_unix, *seen)).fetchone()
        if row is None:
            return None
        if row["attempt_count"] >= policy.delivery.max_attempts:
            raise StoreError("eligible event exhausted its attempts")
        event_seq = row["event_seq"]
        attempt = row["attempt_count"] + 1
        lease_token = os.urandom(16).hex()
        expires = now_unix + policy.delivery.lease_seconds
        _timestamp(expires)
        if attempt < policy.delivery.max_attempts:
            # A retry must be representable even if this lease needs crash recovery.
            _timestamp(expires + policy.delivery.backoff_seconds(attempt))
        envelope = {name: row[name] for name in (
            "entity_id", "entity_type", "event_seq", "event_type", "idempotency_key", "ingress_kind",
            "occurred_at_unix", "ordering_namespace", "payload_sha256", "source_id", "source_sequence",
        )}
        envelope.update(bridge_id=policy.bridge_id, data=json.loads(row["canonical_data_json"]))
        conn.execute("""
            UPDATE inbox_events SET delivery_state='in_flight', attempt_count=?, lease_owner=?,
                lease_token=?, lease_expires_at_unix=? WHERE event_seq=?""",
            (attempt, worker_id, lease_token, expires, event_seq))
        _audit_delivery(conn, now_unix, event_seq, "leased", attempt, worker_id, lease_token,
                        "LEASE_ACQUIRED", 0, row["next_attempt_at_unix"], expires)
        return ClaimedDelivery(event_seq, attempt, lease_token, expires, envelope)


def target_result(status):
    if status in (200, 201, 202, 204):
        return "delivered", ""
    if status in (301, 302, 303, 307, 308):
        return "permanent", "TARGET_REDIRECT_FORBIDDEN"
    if status in (408, 425, 429):
        return "retryable", f"TARGET_HTTP_{status}"
    if 400 <= status <= 499:
        return "permanent", "TARGET_HTTP_4XX"
    if 500 <= status <= 599:
        return "retryable", "TARGET_HTTP_5XX"
    return "retryable", "TARGET_TRANSPORT_ERROR"


def _validate_outcome(outcome, error_code, http_status):
    if type(http_status) is not int:
        raise StoreError("invalid target status")
    if http_status == 0:
        valid = outcome == "retryable" and error_code in ("TARGET_TIMEOUT", "TARGET_TRANSPORT_ERROR")
    else:
        valid = (outcome, error_code) == target_result(http_status) and error_code != "TARGET_TRANSPORT_ERROR"
    if not valid:
        raise StoreError("invalid delivery outcome")


def _finish_attempt(conn, spec, row, worker_id, now, outcome, error, status):
    """Settle or recover a fenced attempt and append evidence in the same transaction."""
    seq = row["event_seq"]
    attempt = row["attempt_count"]
    next_at = delivered_at = 0
    generation = row["dlq_count"]
    if outcome == "delivered":
        state = transition = "delivered"
        reason = "DELIVERED_HTTP_2XX"
        delivered_at = now
    elif outcome != "permanent" and attempt < spec.max_attempts:
        state = "retry_scheduled"
        transition = "lease_recovered" if outcome == "expired" else state
        reason = error
        next_at = now + spec.backoff_seconds(attempt)
        _timestamp(next_at)
    else:
        state = transition = "dead_lettered"
        generation += 1
        if outcome == "expired":
            error = "LEASE_EXPIRED_MAX_ATTEMPTS"
        reason = error
        terminal = "PERMANENT_TARGET_REJECTION" if outcome == "permanent" else "MAX_ATTEMPTS_EXHAUSTED"
        conn.execute("INSERT INTO dead_letter_queue VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (seq, now, attempt, terminal, error, status, generation))
    conn.execute("""
        UPDATE inbox_events SET delivery_state=?, next_attempt_at_unix=?, lease_owner='',
            lease_token='', lease_expires_at_unix=0, delivered_at_unix=?, last_error_code=?,
            last_http_status=?, dlq_count=? WHERE event_seq=?""",
        (state, next_at, delivered_at, error, status, generation, seq))
    _, head = _audit_delivery(conn, now, seq, transition, attempt, worker_id, row["lease_token"],
                              reason, status, next_at, 0)
    return {"state_after": state, "delivery_head_chain_sha256": head}


def settle_delivery(db, policy, event_seq, worker_id, lease_token, attempt_number, now_unix,
                    outcome, http_status, error_code=""):
    _worker_time(worker_id, now_unix)
    _event_number(event_seq)
    with _delivery_transaction(db, policy) as conn:
        row = conn.execute("""
            SELECT event_seq, delivery_state, lease_token, lease_owner, attempt_count, dlq_count
            FROM inbox_events WHERE event_seq=?""", (event_seq,)).fetchone()
        if (row is None or row["delivery_state"] != "in_flight" or row["lease_token"] != lease_token
                or row["lease_owner"] != worker_id or type(attempt_number) is not int
                or row["attempt_count"] != attempt_number):
            raise StaleLeaseError("delivery lease lost or expired")
        _validate_outcome(outcome, error_code, http_status)
        return _finish_attempt(conn, policy.delivery, row, worker_id, now_unix, outcome,
                               error_code, http_status)


def recover_expired_leases(db, policy, worker_id, now_unix):
    _worker_time(worker_id, now_unix)
    with _delivery_transaction(db, policy) as conn:
        expired = conn.execute("""
            SELECT event_seq, attempt_count, dlq_count, lease_token FROM inbox_events
            WHERE delivery_state='in_flight' AND lease_expires_at_unix <= ?
            ORDER BY event_seq""", (now_unix,)).fetchall()
        retry = dead = 0
        head = _delivery_head(conn)[1]
        for row in expired:
            result = _finish_attempt(conn, policy.delivery, row, worker_id, now_unix, "expired",
                                     "LEASE_EXPIRED", 0)
            head = result["delivery_head_chain_sha256"]
            if result["state_after"] == "dead_lettered":
                dead += 1
            else:
                retry += 1
        return {"dead_lettered": dead, "delivery_head_chain_sha256": head,
                "recovered_to_retry": retry, "worker_id": worker_id}


_DLQ_JOIN = " FROM dead_letter_queue AS d JOIN inbox_events AS e ON e.event_seq=d.event_seq"


def list_dlq(db, policy=None, source_id=None, limit=50):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise StoreError("invalid DLQ result limit")
    if source_id is not None and (not token(source_id) or (policy is not None and source_id not in policy.sources)):
        raise StoreError("invalid DLQ source filter")
    where, args = ("", ()) if source_id is None else (" WHERE e.source_id=?", (source_id,))
    with _delivery_transaction(db, policy, readonly=True) as conn:
        total = conn.execute("SELECT COUNT(*)" + _DLQ_JOIN + where, args).fetchone()[0]
        items = conn.execute("""
            SELECT d.*, e.entity_id, e.entity_type, e.event_type, e.idempotency_key,
                e.source_id, e.source_sequence""" + _DLQ_JOIN + where + " ORDER BY d.event_seq LIMIT ?",
            (*args, limit))
        return {"items": [dict(row) for row in items], "total_dlq_events": total,
                "truncated": total > limit}


def inspect_dlq(db, event_seq, policy=None):
    _event_number(event_seq)
    with _delivery_transaction(db, policy, readonly=True) as conn:
        row = conn.execute("SELECT e.*, d.*" + _DLQ_JOIN + " WHERE d.event_seq=?", (event_seq,)).fetchone()
        if row is None:
            raise StoreError("event is not in dead_letter_queue")
        item = dict(row)
        item["data"] = json.loads(item.pop("canonical_data_json"))
        history = conn.execute("SELECT * FROM delivery_audit WHERE event_seq=? ORDER BY delivery_audit_seq",
                               (event_seq,))
        item["delivery_history"] = [dict(record) for record in history]
        return item


def replay_dlq(db, policy, event_seq, worker_id, now_unix):
    _worker_time(worker_id, now_unix)
    _event_number(event_seq)
    with _delivery_transaction(db, policy) as conn:
        row = conn.execute("SELECT e.dlq_count" + _DLQ_JOIN +
                           " WHERE d.event_seq=? AND e.delivery_state='dead_lettered'", (event_seq,)).fetchone()
        if row is None:
            raise StoreError("event is not in dead_letter_queue")
        conn.execute("DELETE FROM dead_letter_queue WHERE event_seq=?", (event_seq,))
        conn.execute("""
            UPDATE inbox_events SET delivery_state='pending', attempt_count=0, next_attempt_at_unix=?,
                lease_owner='', lease_token='', lease_expires_at_unix=0, last_error_code='', last_http_status=0
            WHERE event_seq=?""", (now_unix, event_seq))
        audit_seq, head = _audit_delivery(conn, now_unix, event_seq, "dlq_replayed", 0, worker_id, "",
                                          "DLQ_MANUAL_REPLAY", 0, now_unix, 0)
        return {"delivery_audit_seq": audit_seq, "delivery_head_chain_sha256": head,
                "dlq_count": row["dlq_count"], "event_seq": event_seq, "state_after": "pending"}


def _read_history(conn):
    decisions = dict.fromkeys(REASONS, 0)
    admitted = {}
    duplicates = Counter()
    previous = GENESIS
    audit_count = 0
    for audit_count, row in enumerate(conn.execute(
            "SELECT * FROM admission_audit ORDER BY audit_seq"), start=1):
        if (row["audit_seq"] != audit_count or row["prev_chain_sha256"] != previous
                or row["chain_sha256"] != _chain(tuple(row)[:-1])):
            raise StoreError("broken audit chain")
        previous = row["chain_sha256"]
        decision = row["decision"]
        reason = row["reason_code"]
        if decision not in REASONS or reason not in REASONS[decision]:
            raise StoreError("inconsistent audit reason")
        if not token(row["raw_body_sha256"], DIGEST):
            raise StoreError("invalid raw-body digest")
        if not token(row["source_id"]) and (row["source_id"] or reason != "UNKNOWN_SOURCE"):
            raise StoreError("invalid audit source")
        if not token(row["key_id"]) and (row["key_id"] or decision != "auth_denied"):
            raise StoreError("invalid audit key ID")
        decisions[decision] += 1
        key = (row["source_id"], row["idempotency_key"])
        payload = row["payload_sha256"]
        if decision in {"auth_denied", "schema_denied"}:
            if key[1] or payload:
                raise StoreError("unvalidated event fields in denied audit row")
            continue
        if not token(key[1], IDENTIFIER) or not token(payload, DIGEST):
            raise StoreError("missing validated event fields")
        if decision == "admitted":
            if key in admitted:
                raise StoreError("multiple admissions for one idempotency key")
            admitted[key] = (payload, row["key_id"], row["recorded_at_unix"], reason, audit_count)
        else:
            if key not in admitted:
                raise StoreError("replay precedes admission")
            matches = payload == admitted[key][0]
            if matches != (decision == "duplicate_ignored"):
                raise StoreError("inconsistent replay decision")
            if matches:
                duplicates[key] += 1
    return decisions, admitted, duplicates, previous, audit_count


def _payload_digest(row):
    semantic = {name: row[name] for name in (
        "entity_id", "entity_type", "event_type", "idempotency_key",
        "occurred_at_unix", "source_id", "source_sequence",
    )}
    try:
        data = json.loads(row["canonical_data_json"])
        if not isinstance(data, dict) or canonical(data) != row["canonical_data_json"]:
            raise StoreError("invalid canonical inbox data")
        semantic["data"] = data
        return hashlib.sha256(canonical(semantic).encode("ascii")).hexdigest()
    except (ValueError, RecursionError) as exc:
        raise StoreError("invalid inbox payload") from exc


def _replay_inbox(conn, policy, admitted, duplicates):
    watermarks = {}
    namespaces = {}
    last_poll = {}
    poll_admissions = Counter()
    previous_seq = previous_admission = 0
    deliveries = {}
    # Project each event onto its state at admission for ordering replay. The
    # delivery pass separately reads and compares all ten current state fields.
    for row in conn.execute("""
            SELECT event_seq, source_id, idempotency_key, key_id, admitted_at_unix,
                   payload_sha256, duplicate_count, ingress_kind, ordering_namespace,
                   entity_type, entity_id, event_type, occurred_at_unix, source_sequence,
                   canonical_data_json,
                   CASE WHEN delivery_state='superseded' THEN 'superseded' ELSE 'pending' END AS delivery_state
            FROM inbox_events ORDER BY event_seq"""):
        source = row["source_id"]
        seq = row["event_seq"]
        key = (source, row["idempotency_key"])
        audit = admitted.pop(key, None)
        if audit is None or audit[:3] != (row["payload_sha256"], row["key_id"], row["admitted_at_unix"]):
            raise StoreError("inbox event does not match admission")
        reason, admission_seq = audit[3:]
        if seq <= previous_seq or admission_seq <= previous_admission:
            raise StoreError("invalid inbox event sequence")
        previous_seq, previous_admission = seq, admission_seq
        if row["duplicate_count"] != duplicates[key]:
            raise StoreError("inbox duplicate count mismatch")
        if row["payload_sha256"] != _payload_digest(row):
            raise StoreError("inbox semantic digest mismatch")

        namespace = row["ordering_namespace"]
        if not token(namespace) or namespace != namespaces.setdefault(source, namespace):
            raise StoreError("inconsistent ordering namespace")
        if policy is not None:
            spec = policy.sources.get(source)
            if spec is None or namespace != spec.ordering_namespace:
                raise StoreError("ordering namespace does not match policy")

        entity = (namespace, row["entity_type"], row["entity_id"])
        source_seq = row["source_sequence"]
        prior = watermarks.get(entity)
        if prior is None or source_seq > prior[0]:
            if row["delivery_state"] != "pending" or reason != "ACCEPTED":
                raise StoreError("inconsistent advancing event")
            watermarks[entity] = (source_seq, seq, row["admitted_at_unix"])
        elif row["delivery_state"] != "superseded" or reason != "SUPERSEDED_BY_NEWER_SEQUENCE":
            raise StoreError("inconsistent superseded event")
        deliveries[seq] = _DeliveryState(row["delivery_state"], prior[1] if prior is not None else None)

        if row["ingress_kind"] == "poll":
            last_poll[source] = admission_seq
            poll_admissions[source] += 1
    if admitted:
        raise StoreError("missing admitted inbox event")
    persisted = {tuple(row[:3]): tuple(row[3:]) for row in conn.execute("SELECT * FROM entity_watermarks")}
    if persisted != watermarks:
        raise StoreError("entity watermarks do not match inbox")
    return deliveries, len(watermarks), last_poll, poll_admissions


def _verify_cursors(conn, policy, count, last_poll, poll_admissions):
    from .poll import CURSOR_TOKEN

    cursors = {}
    for row in conn.execute("SELECT * FROM source_cursors"):
        source, cursor = row["source_id"], row["cursor"]
        if not token(source) or not token(cursor, CURSOR_TOKEN):
            raise StoreError("invalid source checkpoint")
        if policy is not None and (source not in policy.sources or policy.sources[source].poll is None):
            raise StoreError("source checkpoint does not match policy")
        seq = row["last_audit_seq"]
        if not max(1, last_poll.get(source, 0)) <= seq <= count:
            raise StoreError("checkpoint outside source audit history")
        tail = conn.execute("SELECT source_id, recorded_at_unix, decision FROM admission_audit WHERE audit_seq=?",
                            (seq,)).fetchone()
        if (tail is None or tail[0] != source or tail[1] != row["updated_at_unix"]
                or tail[2] not in {"admitted", "duplicate_ignored"}):
            raise StoreError("checkpoint does not reference a successful source audit")
        successes = conn.execute(
            "SELECT COUNT(*) FROM admission_audit WHERE source_id=? AND audit_seq<=? "
            "AND decision IN ('admitted','duplicate_ignored')", (source, seq)).fetchone()[0]
        if not max(row["pages_committed"], poll_admissions[source]) <= row["events_examined"] <= successes:
            raise StoreError("inconsistent source checkpoint counts")
        cursors[source] = cursor
    if not last_poll.keys() <= cursors.keys():
        raise StoreError("missing poll source checkpoint")
    return cursors


_DELIVERY_COLUMNS = (
    "delivery_state", "attempt_count", "next_attempt_at_unix", "lease_owner", "lease_token",
    "lease_expires_at_unix", "delivered_at_unix", "last_error_code", "last_http_status", "dlq_count",
)
_DELIVERY_STATES = ("pending", "in_flight", "retry_scheduled", "delivered", "dead_lettered", "superseded")


@dataclass
class _DeliveryState:
    delivery_state: str
    predecessor: int | None
    attempt_count: int = 0
    next_attempt_at_unix: int = 0
    lease_owner: str = ""
    lease_token: str = ""
    lease_expires_at_unix: int = 0
    delivered_at_unix: int = 0
    last_error_code: str = ""
    last_http_status: int = 0
    dlq_count: int = 0


def _replay_claim(row, event, states, spec):
    now = row["recorded_at_unix"]
    attempt = row["attempt_number"]
    expires = row["lease_expires_at_unix"]
    if event.delivery_state not in ("pending", "retry_scheduled") or now < event.next_attempt_at_unix:
        raise StoreError("event was ineligible for lease")
    # The immediate advancing predecessor can only reach delivered after its own
    # predecessor, and delivered is terminal. This checks the full entity order.
    if event.predecessor is not None and states[event.predecessor].delivery_state != "delivered":
        raise StoreError("lease bypassed an earlier event for this entity")
    if (attempt != event.attempt_count + 1 or attempt > (spec.max_attempts if spec else 20)
            or not token(row["lease_token"], LEASE_TOKEN)
            or row["next_attempt_at_unix"] != event.next_attempt_at_unix
            or row["reason_code"] != "LEASE_ACQUIRED" or row["http_status"] != 0):
        raise StoreError("invalid lease acquisition")
    duration = expires - now
    if not 1 <= duration <= 3600 or (spec is not None and duration != spec.lease_seconds):
        raise StoreError("invalid lease duration")
    event.delivery_state = "in_flight"
    event.attempt_count = attempt
    event.lease_owner = row["worker_id"]
    event.lease_token = row["lease_token"]
    event.lease_expires_at_unix = expires


def _replay_settlement(row, event, active_dlq, spec):
    transition = row["transition"]
    reason = row["reason_code"]
    status = row["http_status"]
    now = row["recorded_at_unix"]
    next_at = row["next_attempt_at_unix"]
    if (event.delivery_state != "in_flight" or row["attempt_number"] != event.attempt_count
            or event.lease_token != row["lease_token"] or row["lease_expires_at_unix"] != 0):
        raise StoreError("settlement does not match an outstanding lease")
    recovered = transition == "lease_recovered" or reason == "LEASE_EXPIRED_MAX_ATTEMPTS"
    if recovered:
        if now < event.lease_expires_at_unix or status != 0:
            raise StoreError("invalid expired lease recovery")
        recovery_reason = {"dead_lettered": "LEASE_EXPIRED_MAX_ATTEMPTS", "lease_recovered": "LEASE_EXPIRED"}
        if recovery_reason.get(transition) != reason:
            raise StoreError("invalid recovery reason")
    elif event.lease_owner != row["worker_id"]:
        raise StoreError("settlement worker does not own lease")

    if transition == "delivered":
        if reason != "DELIVERED_HTTP_2XX" or next_at != 0:
            raise StoreError("invalid delivered transition")
        _validate_outcome("delivered", "", status)
        event.delivery_state = "delivered"
        event.delivered_at_unix = now
    elif transition in ("retry_scheduled", "lease_recovered"):
        if not recovered:
            _validate_outcome("retryable", reason, status)
        wait = next_at - now
        maximum_wait = min(86400, 3600 << (event.attempt_count - 1))
        if (event.attempt_count >= (spec.max_attempts if spec else 20) or not 1 <= wait <= maximum_wait
                or (spec is not None and wait != spec.backoff_seconds(event.attempt_count))):
            raise StoreError("invalid retry schedule")
        event.delivery_state = "retry_scheduled"
    elif transition == "dead_lettered":
        permanent = reason in ("TARGET_HTTP_4XX", "TARGET_REDIRECT_FORBIDDEN")
        if not recovered:
            _validate_outcome("permanent" if permanent else "retryable", reason, status)
        if next_at != 0 or (not permanent and spec is not None and event.attempt_count != spec.max_attempts):
            raise StoreError("invalid dead-letter transition")
        event.delivery_state = "dead_lettered"
        event.dlq_count += 1
        terminal = "PERMANENT_TARGET_REJECTION" if permanent else "MAX_ATTEMPTS_EXHAUSTED"
        active_dlq[row["event_seq"]] = (now, event.attempt_count, terminal, reason, status, event.dlq_count)
    else:
        raise StoreError("unknown delivery transition")

    event.lease_owner = event.lease_token = ""
    event.lease_expires_at_unix = 0
    event.next_attempt_at_unix = next_at
    event.last_error_code = "" if transition == "delivered" else reason
    event.last_http_status = status


def _replay_manual_replay(row, event, active_dlq):
    if (event.delivery_state != "dead_lettered" or row["attempt_number"] != 0
            or row["lease_token"] != "" or row["reason_code"] != "DLQ_MANUAL_REPLAY"
            or row["http_status"] != 0 or row["lease_expires_at_unix"] != 0
            or row["next_attempt_at_unix"] != row["recorded_at_unix"]):
        raise StoreError("invalid manual DLQ replay")
    del active_dlq[row["event_seq"]]
    event.delivery_state = "pending"
    event.attempt_count = 0
    event.next_attempt_at_unix = row["next_attempt_at_unix"]
    event.last_http_status = 0
    event.last_error_code = ""


def _verify_delivery_history(conn, policy, states):
    previous = GENESIS
    records = 0
    active_dlq = {}
    spec = policy.delivery if policy is not None else None
    for records, row in enumerate(conn.execute(
            "SELECT * FROM delivery_audit ORDER BY delivery_audit_seq"), start=1):
        if (row["delivery_audit_seq"] != records or row["prev_chain_sha256"] != previous
                or row["chain_sha256"] != _chain(tuple(row)[:-1], domain=b"webhook-bridge:v1:delivery-audit")):
            raise StoreError("broken delivery audit chain")
        previous = row["chain_sha256"]
        event = states.get(row["event_seq"])
        if event is None or not token(row["worker_id"]):
            raise StoreError("invalid delivery audit event or worker")
        if row["transition"] == "leased":
            _replay_claim(row, event, states, spec)
        elif row["transition"] == "dlq_replayed":
            _replay_manual_replay(row, event, active_dlq)
        else:
            _replay_settlement(row, event, active_dlq, spec)

    counts = dict.fromkeys(_DELIVERY_STATES, 0)
    columns = ", ".join(_DELIVERY_COLUMNS)
    for row in conn.execute(f"SELECT event_seq, {columns} FROM inbox_events"):
        event = states[row["event_seq"]]
        if tuple(row)[1:] != tuple(getattr(event, field) for field in _DELIVERY_COLUMNS):
            raise StoreError("inbox delivery fields do not match delivery history")
        counts[event.delivery_state] += 1
    stored_dlq = {row[0]: tuple(row)[1:] for row in conn.execute("SELECT * FROM dead_letter_queue")}
    if stored_dlq != active_dlq:
        raise StoreError("dead-letter queue does not match delivery history")
    return {"delivery_audit_records": records, "delivery_head_chain_sha256": previous,
            "delivery_states": counts, "dlq_events": len(active_dlq)}


def verify_ledger(db, policy=None):
    with _connection(db, readonly=True) as conn:
        conn.execute("BEGIN")
        bridge_id = _verify_schema(conn, policy)
        if [r[0] for r in conn.execute("PRAGMA quick_check")] != ["ok"]:
            raise StoreError("database quick_check failed")
        decisions, admitted, duplicates, head, count = _read_history(conn)
        deliveries, entities, last_poll, poll_admissions = _replay_inbox(conn, policy, admitted, duplicates)
        cursors = _verify_cursors(conn, policy, count, last_poll, poll_admissions)
        delivery = _verify_delivery_history(conn, policy, deliveries)
    return {"audit_records": count, "bridge_id": bridge_id, "decisions": decisions,
            "duplicate_replays": decisions["duplicate_ignored"], "head_chain_sha256": head,
            "inbox_events": len(deliveries), "schema_version": 1,
            "pending_events": delivery["delivery_states"]["pending"],
            "superseded_events": delivery["delivery_states"]["superseded"], "tracked_entities": entities,
            "source_cursors": cursors, **delivery}
