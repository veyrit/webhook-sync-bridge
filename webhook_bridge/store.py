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
from pathlib import Path
from urllib.parse import quote_from_bytes

from .auth import require_coverage, verify_webhook_signature
from .payload import IDENTIFIER, PayloadError, parse_payload
from .policy import MAX_INT, canonical, token


class StoreError(ValueError):
    """Database admission, integrity or reconciliation failed."""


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
        delivery_state TEXT NOT NULL CHECK (delivery_state IN ('pending')),
        duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
        UNIQUE (source_id, idempotency_key)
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
DIGEST = re.compile(r"[0-9a-f]{64}")
REASONS = {
    "admitted": {"ACCEPTED"},
    "duplicate_ignored": {"DUPLICATE_IDEMPOTENT_REPLAY"},
    "conflict_rejected": {"IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"},
    "auth_denied": {
        "UNKNOWN_SOURCE", "MALFORMED_SIGNATURE_HEADER", "UNKNOWN_KEY_ID",
        "SIGNATURE_INVALID", "TIMESTAMP_OUT_OF_SKEW",
    },
    "schema_denied": {
        "INVALID_UTF8_OR_FRAMING", "INVALID_JSON_SYNTAX_OR_DEPTH",
        "INVALID_EVENT_ENVELOPE", "UNSUPPORTED_EVENT_OR_ENTITY_TYPE",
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
    if sqlite3.sqlite_version_info < (3, 46, 1):
        raise StoreError("SQLite 3.46.1 or newer required")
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


def _chain(fields):
    digest = hashlib.sha256()
    for part in (b"webhook-bridge:v1:audit", *(str(x).encode("utf-8") for x in fields)):
        digest.update(struct.pack(">I", len(part)))
        digest.update(part)
    return digest.hexdigest()


def _append(conn, recorded, source, key_id, decision, reason, raw_hash,
            event=None, event_seq=None):
    head = conn.execute(
        "SELECT audit_seq, chain_sha256 FROM admission_audit ORDER BY audit_seq DESC LIMIT 1"
    ).fetchone()
    seq, previous = (head[0] + 1, head[1]) if head else (1, GENESIS)
    idem = event.idempotency_key if event else ""
    fields = (seq, recorded, source, idem, key_id, decision, reason, raw_hash,
              event.payload_sha256 if event else "", previous)
    chain = _chain(fields)
    conn.execute("INSERT INTO admission_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (*fields, chain))
    return {"audit_seq": seq, "chain_sha256": chain, "decision": decision,
            "event_seq": event_seq, "idempotency_key": idem, "reason_code": reason,
            "source_id": source}


def _admit_event(conn, source, key_id, timestamp, now, event):
    row = conn.execute(
        "SELECT event_seq, payload_sha256 FROM inbox_events WHERE source_id=? AND idempotency_key=?",
        (source, event.idempotency_key),
    ).fetchone()
    if row is None:
        inserted = conn.execute("""
            INSERT INTO inbox_events
            (source_id, idempotency_key, key_id, signature_timestamp, event_type, entity_type,
             entity_id, source_sequence, occurred_at_unix, admitted_at_unix,
             payload_sha256, canonical_data_json, delivery_state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')""",
            (source, event.idempotency_key, key_id, timestamp, event.event_type, event.entity_type,
             event.entity_id, event.source_sequence, event.occurred_at_unix, now,
             event.payload_sha256, event.canonical_data_json))
        return "admitted", "ACCEPTED", inserted.lastrowid
    if row["payload_sha256"] == event.payload_sha256:
        conn.execute("UPDATE inbox_events SET duplicate_count = duplicate_count + 1 WHERE event_seq=?",
                     (row["event_seq"],))
        return "duplicate_ignored", "DUPLICATE_IDEMPOTENT_REPLAY", row["event_seq"]
    return "conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT", None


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
                decision, reason, event_seq = _admit_event(
                    conn, source_id, auth.key_id, auth.timestamp, now_unix, event)
        safe_source = source_id if token(source_id) else ""
        receipt = _append(conn, now_unix, safe_source, auth.key_id, decision,
                          reason, raw_hash, event, event_seq)
        conn.execute("COMMIT")
    return receipt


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
            admitted[key] = (payload, row["key_id"], row["recorded_at_unix"])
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


def verify_ledger(db, policy=None):
    with _connection(db, readonly=True) as conn:
        conn.execute("BEGIN")
        bridge_id = _verify_schema(conn, policy)
        if [r[0] for r in conn.execute("PRAGMA quick_check")] != ["ok"]:
            raise StoreError("database quick_check failed")
        decisions, admitted, duplicates, head, count = _read_history(conn)
        events = 0
        for row in conn.execute("SELECT * FROM inbox_events"):
            events += 1
            key = (row["source_id"], row["idempotency_key"])
            if admitted.pop(key, None) != (row["payload_sha256"], row["key_id"], row["admitted_at_unix"]):
                raise StoreError("inbox event does not match admission")
            if row["duplicate_count"] != duplicates[key]:
                raise StoreError("inbox duplicate count mismatch")
            if row["payload_sha256"] != _payload_digest(row):
                raise StoreError("inbox semantic digest mismatch")
        if admitted:
            raise StoreError("missing admitted inbox event")
    return {"audit_records": count, "bridge_id": bridge_id, "decisions": decisions,
            "duplicate_replays": decisions["duplicate_ignored"], "head_chain_sha256": head,
            "inbox_events": events, "schema_version": 1}
