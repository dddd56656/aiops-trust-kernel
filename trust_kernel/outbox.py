"""Atomic SQLite WAL persistence: TransactionalOutbox, IdempotencyStore, optimistic lock, and commit-safe AuditLog.

Single-host durability primitives distilled across the flagship repos:
- SQLite WAL mode with ``BEGIN IMMEDIATE`` explicit transaction control and savepoint nesting.
- ``AuditLog`` that commits independently outside failing rollback boundaries (including
  deferred flushing if invoked with ``conn=None`` inside an active transaction that rolls back).
- ``IdempotencyStore`` with atomic claim, payload-fingerprint conflict detection, and lease expiry.
- ``TransactionalOutbox`` with zero-double-claim leasing, exponential backoff with bounded jitter,
  stale-worker fencing, ``DEAD_LETTER`` isolation, manual DLQ replay, and ``inbox_applied`` dedup.
- ``optimistic_update`` helper with strict SQL identifier validation.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import random
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, TypeVar

T = TypeVar("T")

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

KERNEL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT,
    tenant_id TEXT,
    resource_type TEXT,
    resource_id TEXT,
    outcome TEXT NOT NULL DEFAULT 'ok',
    trace_id TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant
    ON audit_logs (tenant_id, id DESC);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    payload_hash TEXT,
    status TEXT NOT NULL CHECK (status IN ('IN_PROGRESS', 'COMPLETED')),
    owner_token TEXT,
    lease_until REAL,
    result_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL
);

CREATE INDEX IF NOT EXISTS idx_idem_expires
    ON idempotency_keys (expires_at);

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id TEXT PRIMARY KEY,
    aggregate_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'IN_FLIGHT', 'DELIVERED', 'DEAD_LETTER')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 4,
    replay_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at REAL NOT NULL,
    lease_owner TEXT,
    lease_until REAL,
    last_error TEXT,
    trace_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    delivered_at REAL
);

CREATE INDEX IF NOT EXISTS idx_outbox_status_retry
    ON outbox_events (status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_outbox_inflight_lease
    ON outbox_events (status, lease_until);
CREATE INDEX IF NOT EXISTS idx_outbox_tenant_status
    ON outbox_events (tenant_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS inbox_applied (
    idempotency_key TEXT PRIMARY KEY,
    event_id TEXT,
    event_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    payload_json TEXT NOT NULL DEFAULT '{}',
    handler_result_json TEXT NOT NULL DEFAULT 'null',
    applied_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inbox_tenant_applied
    ON inbox_applied (tenant_id, applied_at DESC);
"""


class OutboxError(RuntimeError):
    """Base error for outbox, idempotency, and persistence operations."""


class IdempotencyConflictError(OutboxError):
    """Same idempotency key was reused with a different request payload fingerprint."""


class OptimisticLockError(OutboxError):
    """Optimistic-lock version check failed or target row was missing."""


def validate_sql_identifier(name: str, *, kind: str = "identifier") -> str:
    """Validate SQL table or column identifier against strict allowlist regex."""
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL {kind}: {name!r}")
    return name


def compute_backoff_seconds(
    attempts: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
    jitter_ratio: float = 0.0,
    rng: random.Random | None = None,
) -> float:
    """Compute bounded exponential backoff with optional symmetric jitter cap.

    The returned delay is always within ``[0.0, max_seconds]``.
    """
    if attempts < 1:
        return 0.0
    if base_seconds < 0 or max_seconds < 0:
        raise ValueError("base_seconds and max_seconds must be >= 0")
    if not (0.0 <= jitter_ratio <= 1.0):
        raise ValueError("jitter_ratio must be in [0.0, 1.0]")
    raw = float(base_seconds) * (2 ** (attempts - 1))
    capped = min(float(max_seconds), raw)
    if jitter_ratio == 0.0 or capped == 0.0:
        return capped
    gen = rng if rng is not None else random
    spread = capped * jitter_ratio
    jittered = capped + gen.uniform(-spread, spread)
    return max(0.0, min(float(max_seconds), jittered))


def fingerprint_payload(payload: Any) -> str:
    """Return deterministic SHA-256 hex digest for canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class KernelDB:
    """Thread-safe SQLite WAL database manager with explicit ``BEGIN IMMEDIATE`` transactions."""

    def __init__(
        self,
        path: str = ":memory:",
        *,
        busy_timeout_ms: int = 5000,
        init_schema: bool = True,
    ) -> None:
        self.path = str(path)
        self.busy_timeout_ms = int(busy_timeout_ms)
        self.lock = threading.RLock()
        self._tls = threading.local()
        self._closed = False
        self.conn = sqlite3.connect(
            self.path,
            timeout=max(1.0, self.busy_timeout_ms / 1000.0),
            isolation_level=None,  # explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
            check_same_thread=False,
        )
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self.conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms};")
            if init_schema:
                self.conn.executescript(KERNEL_SCHEMA_SQL)

    @property
    def journal_mode(self) -> str:
        with self.lock:
            row = self.conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    def _get_tx_depth(self) -> int:
        return int(getattr(self._tls, "tx_depth", 0))

    def _get_deferred_audits(self) -> list[tuple[Any, ...]]:
        deferred = getattr(self._tls, "deferred_audits", None)
        if deferred is None:
            deferred = []
            self._tls.deferred_audits = deferred
        return deferred

    def _begin_immediate_locked(self) -> None:
        deadline = time.monotonic() + max(0.5, self.busy_timeout_ms / 1000.0)
        while True:
            try:
                self.conn.execute("BEGIN IMMEDIATE;")
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and time.monotonic() < deadline:
                    time.sleep(0.005)
                    continue
                raise

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run an atomic ``BEGIN IMMEDIATE`` transaction (nested calls use savepoints).

        Deferred commit-safe audit entries recorded with ``conn=None`` inside this block are
        flushed in an independent committed transaction right after the outermost block exits,
        even if the outer transaction rolls back.
        """
        with self.lock:
            depth = self._get_tx_depth()
            savepoint = f"tk_sp_{depth}"
            if depth == 0:
                self._begin_immediate_locked()
            else:
                self.conn.execute(f"SAVEPOINT {savepoint};")
            self._tls.tx_depth = depth + 1
            rolled_back = False
            try:
                yield self.conn
            except BaseException:
                rolled_back = True
                if depth == 0:
                    if self.conn.in_transaction:
                        self.conn.execute("ROLLBACK;")
                else:
                    self.conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint};")
                    self.conn.execute(f"RELEASE SAVEPOINT {savepoint};")
                raise
            else:
                if depth == 0:
                    if self.conn.in_transaction:
                        self.conn.execute("COMMIT;")
                else:
                    self.conn.execute(f"RELEASE SAVEPOINT {savepoint};")
            finally:
                self._tls.tx_depth = depth
                if depth == 0:
                    pending = self._get_deferred_audits()
                    if pending:
                        batch = list(pending)
                        pending.clear()
                        self._flush_audit_batch_locked(batch)
            # suppress unused variable linter notice
            _ = rolled_back

    def _flush_audit_batch_locked(self, batch: list[tuple[Any, ...]]) -> None:
        self._begin_immediate_locked()
        try:
            self.conn.executemany(
                """
                INSERT INTO audit_logs
                    (event_type, actor, tenant_id, resource_type, resource_id,
                     outcome, trace_id, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                batch,
            )
            self.conn.execute("COMMIT;")
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK;")
            raise

    def enqueue_deferred_audit(self, row: tuple[Any, ...]) -> None:
        """Queue an audit tuple to be committed outside the current rollback boundary."""
        self._get_deferred_audits().append(row)

    def in_transaction_on_thread(self) -> bool:
        """Return whether the current thread is inside ``self.transaction()``."""
        return self._get_tx_depth() > 0

    def execute_script(self, sql: str) -> None:
        with self.lock:
            self.conn.executescript(sql)

    def close(self) -> None:
        with self.lock:
            if not self._closed:
                self._closed = True
                self.conn.close()

    def __enter__(self) -> KernelDB:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class AuditLog:
    """Commit-safe audit writer that survives business transaction rollbacks."""

    def __init__(self, db: KernelDB) -> None:
        self.db = db

    def record(
        self,
        event_type: str,
        *,
        actor: str | None = None,
        tenant_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        outcome: str = "ok",
        trace_id: str | None = None,
        detail: Mapping[str, Any] | None = None,
        now: float | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> int | None:
        """Write an audit log row.

        - If ``conn`` is supplied, writes inside the caller's transaction (rolls back with it).
        - If ``conn`` is ``None`` outside a transaction, commits immediately in its own
          ``BEGIN IMMEDIATE`` transaction and returns the inserted row ID.
        - If ``conn`` is ``None`` *inside* an active transaction on this thread, defers the row
          and commits it in a separate transaction immediately after the outer transaction exits
          (surviving rollbacks without SQLite self-lock contention!). Returns ``None`` when deferred.
        """
        ts = time.time() if now is None else float(now)
        detail_json = json.dumps(dict(detail or {}), ensure_ascii=False, sort_keys=True)
        params = (
            str(event_type),
            actor,
            tenant_id,
            resource_type,
            resource_id,
            str(outcome),
            trace_id,
            detail_json,
            ts,
        )
        if conn is not None:
            cur = conn.execute(
                """
                INSERT INTO audit_logs
                    (event_type, actor, tenant_id, resource_type, resource_id,
                     outcome, trace_id, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params,
            )
            return int(cur.lastrowid) if cur.lastrowid is not None else None

        if self.db.in_transaction_on_thread():
            self.db.enqueue_deferred_audit(params)
            return None

        with self.db.transaction() as own_conn:
            cur = own_conn.execute(
                """
                INSERT INTO audit_logs
                    (event_type, actor, tenant_id, resource_type, resource_id,
                     outcome, trace_id, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params,
            )
            return int(cur.lastrowid) if cur.lastrowid is not None else None

    def list_events(
        self,
        *,
        tenant_id: str | None = None,
        event_type: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 1000)))
        with self.db.lock:
            rows = self.db.conn.execute(
                f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json"))
            out.append(item)
        return out


def optimistic_update(
    conn: sqlite3.Connection,
    table: str,
    pk_col: str,
    pk_val: Any,
    expected_version: int,
    updates: Mapping[str, Any],
    *,
    version_col: str = "version",
    extra_where: Mapping[str, Any] | None = None,
) -> int:
    """Perform version-checked optimistic-lock UPDATE, returning ``expected_version + 1``.

    Raises ``OptimisticLockError`` if no row matched ``(pk, expected_version, extra_where)``.
    """
    tbl = validate_sql_identifier(table, kind="table")
    pk = validate_sql_identifier(pk_col, kind="column")
    ver = validate_sql_identifier(version_col, kind="column")
    if not updates:
        raise ValueError("updates must be non-empty")

    set_parts: list[str] = []
    params: list[Any] = []
    for col, val in updates.items():
        ident = validate_sql_identifier(col, kind="column")
        set_parts.append(f"{ident} = ?")
        params.append(val)
    next_version = int(expected_version) + 1
    set_parts.append(f"{ver} = ?")
    params.append(next_version)

    where_parts = [f"{pk} = ?", f"{ver} = ?"]
    params.extend([pk_val, int(expected_version)])
    if extra_where:
        for col, val in extra_where.items():
            ident = validate_sql_identifier(col, kind="column")
            where_parts.append(f"{ident} = ?")
            params.append(val)

    sql = f"UPDATE {tbl} SET {', '.join(set_parts)} WHERE {' AND '.join(where_parts)}"
    cur = conn.execute(sql, params)
    if cur.rowcount != 1:
        raise OptimisticLockError(
            f"Optimistic lock conflict on {tbl}({pk}={pk_val!r}, expected {ver}={expected_version})"
        )
    return next_version


@dataclass(frozen=True)
class IdempotencyClaim:
    """Outcome of an atomic ``IdempotencyStore.claim()`` call."""

    acquired: bool
    status: str  # 'ACQUIRED' | 'COMPLETED' | 'IN_PROGRESS'
    key: str
    owner_token: str | None = None
    cached_result: Any = None


class IdempotencyStore:
    """Atomic SQLite WAL idempotency key store with lease recovery and payload conflict checks."""

    def __init__(self, db: KernelDB) -> None:
        self.db = db

    def claim(
        self,
        key: str,
        *,
        tenant_id: str = "default",
        payload_hash: str | None = None,
        ttl_seconds: float | None = None,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> IdempotencyClaim:
        """Atomically claim ``key`` inside ``BEGIN IMMEDIATE``."""
        clean_key = key.strip()
        if not clean_key:
            raise ValueError("idempotency key must be non-empty")
        ts = time.time() if now is None else float(now)
        expires_at = (ts + float(ttl_seconds)) if ttl_seconds is not None else None
        lease_until = ts + max(0.01, float(lease_seconds))
        owner = secrets.token_hex(8)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM idempotency_keys WHERE idempotency_key = ?",
                (clean_key,),
            ).fetchone()

            if row is not None:
                row_exp = row["expires_at"]
                if row_exp is not None and float(row_exp) <= ts:
                    conn.execute(
                        "DELETE FROM idempotency_keys WHERE idempotency_key = ?",
                        (clean_key,),
                    )
                    row = None

            if row is not None:
                stored_hash = row["payload_hash"]
                if payload_hash is not None and stored_hash is not None and stored_hash != payload_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency key '{clean_key}' reused with different payload hash"
                    )
                if row["status"] == "COMPLETED":
                    cached = json.loads(row["result_json"]) if row["result_json"] is not None else None
                    return IdempotencyClaim(
                        acquired=False,
                        status="COMPLETED",
                        key=clean_key,
                        cached_result=cached,
                    )
                # IN_PROGRESS: allow takeover only if lease expired
                row_lease = row["lease_until"]
                if row_lease is not None and float(row_lease) <= ts:
                    conn.execute(
                        """
                        UPDATE idempotency_keys
                        SET owner_token = ?, lease_until = ?, updated_at = ?, expires_at = ?
                        WHERE idempotency_key = ?
                        """,
                        (owner, lease_until, ts, expires_at, clean_key),
                    )
                    return IdempotencyClaim(
                        acquired=True,
                        status="ACQUIRED",
                        key=clean_key,
                        owner_token=owner,
                    )
                return IdempotencyClaim(
                    acquired=False,
                    status="IN_PROGRESS",
                    key=clean_key,
                )

            conn.execute(
                """
                INSERT INTO idempotency_keys
                    (idempotency_key, tenant_id, payload_hash, status, owner_token,
                     lease_until, result_json, created_at, updated_at, expires_at)
                VALUES (?, ?, ?, 'IN_PROGRESS', ?, ?, NULL, ?, ?, ?)
                """,
                (clean_key, tenant_id, payload_hash, owner, lease_until, ts, ts, expires_at),
            )
            return IdempotencyClaim(
                acquired=True,
                status="ACQUIRED",
                key=clean_key,
                owner_token=owner,
            )

    def complete(
        self,
        key: str,
        result: Any,
        *,
        owner_token: str | None = None,
        now: float | None = None,
    ) -> bool:
        ts = time.time() if now is None else float(now)
        res_json = json.dumps(result, ensure_ascii=False, sort_keys=True)
        with self.db.transaction() as conn:
            if owner_token is not None:
                cur = conn.execute(
                    """
                    UPDATE idempotency_keys
                    SET status = 'COMPLETED', result_json = ?, lease_until = NULL,
                        owner_token = NULL, updated_at = ?
                    WHERE idempotency_key = ? AND owner_token = ?
                    """,
                    (res_json, ts, key.strip(), owner_token),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE idempotency_keys
                    SET status = 'COMPLETED', result_json = ?, lease_until = NULL,
                        owner_token = NULL, updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (res_json, ts, key.strip()),
                )
            return cur.rowcount == 1

    def release(self, key: str, *, owner_token: str | None = None) -> bool:
        with self.db.transaction() as conn:
            if owner_token is not None:
                cur = conn.execute(
                    "DELETE FROM idempotency_keys WHERE idempotency_key = ? AND owner_token = ? AND status = 'IN_PROGRESS'",
                    (key.strip(), owner_token),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM idempotency_keys WHERE idempotency_key = ? AND status = 'IN_PROGRESS'",
                    (key.strip(),),
                )
            return cur.rowcount == 1

    def execute_once(
        self,
        key: str,
        fn: Callable[[], T],
        *,
        tenant_id: str = "default",
        payload: Any = None,
        ttl_seconds: float | None = None,
        lease_seconds: float = 30.0,
        wait_for_result: bool = True,
        wait_timeout_s: float = 5.0,
    ) -> tuple[T | Any, bool]:
        """Run ``fn()`` strictly once for ``key``, returning ``(result, deduplicated)``."""
        p_hash = fingerprint_payload(payload) if payload is not None else None
        deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
        while True:
            claim = self.claim(
                key,
                tenant_id=tenant_id,
                payload_hash=p_hash,
                ttl_seconds=ttl_seconds,
                lease_seconds=lease_seconds,
            )
            if claim.acquired:
                try:
                    value = fn()
                except BaseException:
                    self.release(key, owner_token=claim.owner_token)
                    raise
                self.complete(key, value, owner_token=claim.owner_token)
                return value, False
            if claim.status == "COMPLETED":
                return claim.cached_result, True
            if not wait_for_result or time.monotonic() >= deadline:
                return None, True
            time.sleep(0.005)


class TransactionalOutbox:
    """Atomic SQLite WAL transactional outbox with leasing, backoff, DLQ, and idempotent inbox."""

    def __init__(
        self,
        db: KernelDB,
        *,
        audit_log: AuditLog | None = None,
        base_backoff_s: float = 0.5,
        max_backoff_s: float = 60.0,
        jitter_ratio: float = 0.2,
    ) -> None:
        self.db = db
        self.audit_log = audit_log if audit_log is not None else AuditLog(db)
        self.base_backoff_s = float(base_backoff_s)
        self.max_backoff_s = float(max_backoff_s)
        self.jitter_ratio = float(jitter_ratio)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json"))
        return item

    def enqueue(
        self,
        *,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        idempotency_key: str,
        payload: Mapping[str, Any],
        tenant_id: str = "default",
        max_attempts: int = 4,
        trace_id: str | None = None,
        available_at: float | None = None,
        now: float | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Insert a ``PENDING`` outbox event (atomically inside caller ``conn`` if supplied)."""
        idem_key = idempotency_key.strip()
        if not idem_key:
            raise ValueError("idempotency_key is required")
        ts = time.time() if now is None else float(now)
        next_retry = ts if available_at is None else float(available_at)
        event_id = f"evt_{secrets.token_hex(8)}"
        payload_json = json.dumps(dict(payload), ensure_ascii=False, sort_keys=True)

        def _do(c: sqlite3.Connection) -> dict[str, Any]:
            existing = c.execute(
                "SELECT * FROM outbox_events WHERE idempotency_key = ?",
                (idem_key,),
            ).fetchone()
            if existing is not None:
                return {"event": self._row_to_dict(existing), "deduplicated": True}

            c.execute(
                """
                INSERT INTO outbox_events
                    (event_id, aggregate_type, aggregate_id, event_type, idempotency_key,
                     tenant_id, payload_json, status, attempts, max_attempts, replay_count,
                     next_retry_at, lease_owner, lease_until, last_error, trace_id,
                     created_at, updated_at, delivered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, 0, ?, NULL, NULL, NULL, ?, ?, ?, NULL)
                """,
                (
                    event_id,
                    aggregate_type,
                    aggregate_id,
                    event_type,
                    idem_key,
                    tenant_id,
                    payload_json,
                    max(1, int(max_attempts)),
                    next_retry,
                    trace_id,
                    ts,
                    ts,
                ),
            )
            row = c.execute(
                "SELECT * FROM outbox_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            return {"event": self._row_to_dict(row), "deduplicated": False}

        if conn is not None:
            return _do(conn)
        with self.db.transaction() as own_conn:
            return _do(own_conn)

    def claim_batch(
        self,
        worker_id: str,
        *,
        limit: int = 10,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically lease up to ``limit`` due ``PENDING`` or expired ``IN_FLIGHT`` events."""
        if not worker_id.strip():
            raise ValueError("worker_id is required")
        ts = time.time() if now is None else float(now)
        lease_until = ts + max(0.01, float(lease_seconds))
        batch_limit = max(1, int(limit))

        with self.db.transaction() as conn:
            candidates = conn.execute(
                """
                SELECT event_id FROM outbox_events
                WHERE (status = 'PENDING' AND next_retry_at <= ?)
                   OR (status = 'IN_FLIGHT' AND lease_until <= ?)
                ORDER BY created_at ASC, event_id ASC
                LIMIT ?
                """,
                (ts, ts, batch_limit),
            ).fetchall()
            if not candidates:
                return []

            claimed_ids: list[str] = []
            for row in candidates:
                eid = str(row["event_id"])
                cur = conn.execute(
                    """
                    UPDATE outbox_events
                    SET status = 'IN_FLIGHT',
                        attempts = attempts + 1,
                        lease_owner = ?,
                        lease_until = ?,
                        updated_at = ?
                    WHERE event_id = ?
                      AND ((status = 'PENDING' AND next_retry_at <= ?)
                        OR (status = 'IN_FLIGHT' AND lease_until <= ?))
                    """,
                    (worker_id, lease_until, ts, eid, ts, ts),
                )
                if cur.rowcount == 1:
                    claimed_ids.append(eid)

            if not claimed_ids:
                return []
            placeholders = ",".join("?" for _ in claimed_ids)
            rows = conn.execute(
                f"SELECT * FROM outbox_events WHERE event_id IN ({placeholders}) ORDER BY created_at ASC, event_id ASC",
                claimed_ids,
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def mark_delivered(
        self,
        event_id: str,
        worker_id: str,
        *,
        now: float | None = None,
    ) -> bool:
        """Mark event ``DELIVERED`` only if ``worker_id`` still holds its active lease."""
        ts = time.time() if now is None else float(now)
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE outbox_events
                SET status = 'DELIVERED',
                    lease_owner = NULL,
                    lease_until = NULL,
                    last_error = NULL,
                    delivered_at = ?,
                    updated_at = ?
                WHERE event_id = ? AND status = 'IN_FLIGHT' AND lease_owner = ?
                """,
                (ts, ts, event_id, worker_id),
            )
            return cur.rowcount == 1

    def mark_failed(
        self,
        event_id: str,
        worker_id: str,
        error: str,
        *,
        now: float | None = None,
        rng: random.Random | None = None,
    ) -> str | None:
        """Record delivery failure; retries with jittered backoff or isolates in ``DEAD_LETTER``."""
        ts = time.time() if now is None else float(now)
        err_text = str(error)[:500]
        transitioned: str | None = None
        row_info: dict[str, Any] | None = None

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM outbox_events WHERE event_id = ? AND status = 'IN_FLIGHT' AND lease_owner = ?",
                (event_id, worker_id),
            ).fetchone()
            if row is None:
                return None

            attempts = int(row["attempts"])
            max_attempts = int(row["max_attempts"])
            row_info = dict(row)
            if attempts >= max_attempts:
                transitioned = "DEAD_LETTER"
                conn.execute(
                    """
                    UPDATE outbox_events
                    SET status = 'DEAD_LETTER',
                        lease_owner = NULL,
                        lease_until = NULL,
                        last_error = ?,
                        updated_at = ?
                    WHERE event_id = ? AND status = 'IN_FLIGHT' AND lease_owner = ?
                    """,
                    (err_text, ts, event_id, worker_id),
                )
            else:
                transitioned = "PENDING"
                delay = compute_backoff_seconds(
                    attempts,
                    base_seconds=self.base_backoff_s,
                    max_seconds=self.max_backoff_s,
                    jitter_ratio=self.jitter_ratio,
                    rng=rng,
                )
                conn.execute(
                    """
                    UPDATE outbox_events
                    SET status = 'PENDING',
                        next_retry_at = ?,
                        lease_owner = NULL,
                        lease_until = NULL,
                        last_error = ?,
                        updated_at = ?
                    WHERE event_id = ? AND status = 'IN_FLIGHT' AND lease_owner = ?
                    """,
                    (ts + delay, err_text, ts, event_id, worker_id),
                )

        if transitioned == "DEAD_LETTER" and row_info is not None:
            self.audit_log.record(
                "outbox.dead_lettered",
                actor=worker_id,
                tenant_id=row_info["tenant_id"],
                resource_type="outbox_event",
                resource_id=event_id,
                outcome="error",
                trace_id=row_info["trace_id"],
                detail={"attempts": row_info["attempts"], "error": err_text},
                now=ts,
            )
        return transitioned

    def apply_inbox_idempotent(
        self,
        *,
        idempotency_key: str,
        handler: Callable[[], Any],
        event_id: str | None = None,
        event_type: str = "event",
        aggregate_id: str = "",
        tenant_id: str = "default",
        payload: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> tuple[Any, bool]:
        """Execute ``handler()`` at most once per ``idempotency_key`` using ``inbox_applied``."""
        ts = time.time() if now is None else float(now)
        idem = idempotency_key.strip()
        if not idem:
            raise ValueError("idempotency_key is required")
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT handler_result_json FROM inbox_applied WHERE idempotency_key = ?",
                (idem,),
            ).fetchone()
            if existing is not None:
                return json.loads(existing["handler_result_json"]), True
            result = handler()
            conn.execute(
                """
                INSERT INTO inbox_applied
                    (idempotency_key, event_id, event_type, aggregate_id, tenant_id,
                     payload_json, handler_result_json, applied_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    idem,
                    event_id,
                    event_type,
                    aggregate_id,
                    tenant_id,
                    json.dumps(dict(payload or {}), ensure_ascii=False, sort_keys=True),
                    json.dumps(result, ensure_ascii=False, sort_keys=True),
                    ts,
                ),
            )
            return result, False

    def dispatch_once(
        self,
        worker_id: str,
        handler: Callable[[dict[str, Any]], Any],
        *,
        limit: int = 10,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> dict[str, int]:
        """Claim a batch, invoke ``handler(event)``, and transition each event atomically."""
        claimed = self.claim_batch(worker_id, limit=limit, lease_seconds=lease_seconds, now=now)
        summary = {"claimed": len(claimed), "delivered": 0, "retried": 0, "dead_lettered": 0}
        for event in claimed:
            eid = event["event_id"]
            try:
                handler(event)
            except Exception as exc:
                next_state = self.mark_failed(eid, worker_id, f"{type(exc).__name__}: {exc}", now=now)
                if next_state == "DEAD_LETTER":
                    summary["dead_lettered"] += 1
                elif next_state == "PENDING":
                    summary["retried"] += 1
            else:
                if self.mark_delivered(eid, worker_id, now=now):
                    summary["delivered"] += 1
        return summary

    def replay_dead_letter(
        self,
        event_id: str,
        *,
        actor: str = "operator",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Manually move a ``DEAD_LETTER`` event back to ``PENDING`` with reset attempts."""
        ts = time.time() if now is None else float(now)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM outbox_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                raise OutboxError(f"Outbox event '{event_id}' not found")
            if row["status"] != "DEAD_LETTER":
                raise OutboxError(f"Outbox event '{event_id}' is '{row['status']}', not DEAD_LETTER")
            conn.execute(
                """
                UPDATE outbox_events
                SET status = 'PENDING',
                    attempts = 0,
                    replay_count = replay_count + 1,
                    next_retry_at = ?,
                    lease_owner = NULL,
                    lease_until = NULL,
                    updated_at = ?
                WHERE event_id = ? AND status = 'DEAD_LETTER'
                """,
                (ts, ts, event_id),
            )
            updated = conn.execute(
                "SELECT * FROM outbox_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            self.audit_log.record(
                "outbox.dlq_replayed",
                actor=actor,
                tenant_id=row["tenant_id"],
                resource_type="outbox_event",
                resource_id=event_id,
                outcome="ok",
                trace_id=row["trace_id"],
                detail={"replay_count": int(updated["replay_count"])},
                now=ts,
                conn=conn,
            )
            return self._row_to_dict(updated)

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT * FROM outbox_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def stats(self, *, tenant_id: str | None = None) -> dict[str, int]:
        where = "WHERE tenant_id = ?" if tenant_id is not None else ""
        params = (tenant_id,) if tenant_id is not None else ()
        with self.db.lock:
            rows = self.db.conn.execute(
                f"SELECT status, COUNT(*) AS cnt, COALESCE(SUM(replay_count), 0) AS replays FROM outbox_events {where} GROUP BY status",
                params,
            ).fetchall()
            inbox_cnt = int(
                self.db.conn.execute(
                    f"SELECT COUNT(*) FROM inbox_applied {where}",
                    params,
                ).fetchone()[0]
            )
        counts = {"PENDING": 0, "IN_FLIGHT": 0, "DELIVERED": 0, "DEAD_LETTER": 0}
        total_replays = 0
        for r in rows:
            counts[str(r["status"])] = int(r["cnt"])
            total_replays += int(r["replays"])
        return {
            "pending": counts["PENDING"],
            "in_flight": counts["IN_FLIGHT"],
            "delivered": counts["DELIVERED"],
            "dead_letter": counts["DEAD_LETTER"],
            "total": sum(counts.values()),
            "total_replays": total_replays,
            "inbox_applied": inbox_cnt,
        }
