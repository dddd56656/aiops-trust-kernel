"""Generic, table-agnostic SCD Type 2 (拉链表) engine, time-travel query, and integrity auditor.

Supports both daily ISO-date intervals (``YYYY-MM-DD``, open ``9999-12-31``) and UTC timestamp
intervals (``YYYY-MM-DDTHH:MM:SSZ``, open ``9999-12-31T23:59:59Z``) using half-open intervals
``[valid_from, valid_to)`` so lexicographical ordering equals chronological ordering.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
import hashlib
import json
import sqlite3
from typing import Any

from .outbox import KernelDB, validate_sql_identifier

OPEN_END_DATE = "9999-12-31"
OPEN_END_TS = "9999-12-31T23:59:59Z"


class SCD2ConflictError(RuntimeError):
    """Raised on non-monotonic effective timestamp or invalid SCD2 transition."""


@dataclass(frozen=True)
class SCD2AuditReport:
    """Automated interval integrity audit result for an SCD2 table."""

    table: str
    is_valid: bool
    total_rows: int
    current_rows: int
    distinct_keys: int
    multiple_current_keys: int
    invalid_intervals: int
    open_flag_mismatches: int
    overlapping_intervals: int
    history_gaps: int
    allow_gaps: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_effective(value: str, *, mode: str = "timestamp") -> str:
    """Validate and canonicalize an effective date or UTC ISO-8601 timestamp."""
    if mode == "date":
        try:
            return date.fromisoformat(value.strip()).isoformat()
        except ValueError as exc:
            raise ValueError(f"Expected ISO date YYYY-MM-DD, got {value!r}") from exc
    if mode == "timestamp":
        raw = value.strip()
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(f"Expected ISO-8601 timestamp, got {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    raise ValueError(f"Unsupported SCD2 mode: {mode!r} (expected 'date' or 'timestamp')")


def compute_row_hash(attrs: Mapping[str, Any]) -> str:
    canonical = json.dumps(dict(attrs), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit_scd2_table(
    db: KernelDB,
    table: str,
    key_col: str,
    open_sentinel: str,
    *,
    tenant_col: str = "tenant_id",
    sk_col: str = "sk",
    tenant_id: str | None = None,
    allow_gaps: bool = False,
) -> SCD2AuditReport:
    """Run table-agnostic integrity checks on ANY SCD2 table following ``(tenant, key, valid_from, valid_to, is_current)``."""
    tbl = validate_sql_identifier(table, kind="table")
    key = validate_sql_identifier(key_col, kind="column")
    tcol = validate_sql_identifier(tenant_col, kind="column")
    sk = validate_sql_identifier(sk_col, kind="column")

    where_t = f"WHERE {tcol} = ?" if tenant_id is not None else ""
    and_t = f"AND {tcol} = ?" if tenant_id is not None else ""
    t_params: tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()

    with db.lock:
        stats = db.conn.execute(
            f"""
            SELECT COUNT(*) AS total_rows,
                   COALESCE(SUM(is_current), 0) AS current_rows,
                   COUNT(DISTINCT {tcol} || '|' || {key}) AS distinct_keys
            FROM {tbl} {where_t}
            """,
            t_params,
        ).fetchone()
        multi_cur = int(
            db.conn.execute(
                f"""
                SELECT COUNT(*) FROM (
                    SELECT {tcol}, {key} FROM {tbl}
                    WHERE is_current = 1 {and_t}
                    GROUP BY {tcol}, {key}
                    HAVING COUNT(*) > 1
                )
                """,
                t_params,
            ).fetchone()[0]
        )
        invalid_iv = int(
            db.conn.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE valid_from >= valid_to {and_t}",
                t_params,
            ).fetchone()[0]
        )
        open_mismatch = int(
            db.conn.execute(
                f"""
                SELECT COUNT(*) FROM {tbl}
                WHERE ((is_current = 1 AND valid_to != ?)
                    OR (is_current = 0 AND valid_to = ?)) {and_t}
                """,
                (open_sentinel, open_sentinel, *t_params),
            ).fetchone()[0]
        )
        overlap_where = f"AND a.{tcol} = ?" if tenant_id is not None else ""
        overlaps = int(
            db.conn.execute(
                f"""
                SELECT COUNT(*) FROM {tbl} a
                JOIN {tbl} b
                  ON a.{tcol} = b.{tcol}
                 AND a.{key} = b.{key}
                 AND a.{sk} < b.{sk}
                 AND a.valid_from < b.valid_to
                 AND b.valid_from < a.valid_to
                WHERE 1=1 {overlap_where}
                """,
                t_params,
            ).fetchone()[0]
        )
        rows = db.conn.execute(
            f"""
            SELECT {tcol} AS tid, {key} AS bk, valid_from, valid_to
            FROM {tbl} {where_t}
            ORDER BY {tcol}, {key}, valid_from, {sk}
            """,
            t_params,
        ).fetchall()

    gaps = 0
    prev_key: tuple[str, str] | None = None
    prev_to: str | None = None
    for r in rows:
        cur_key = (str(r["tid"]), str(r["bk"]))
        if cur_key == prev_key and prev_to is not None and prev_to < str(r["valid_from"]):
            gaps += 1
        prev_key = cur_key
        prev_to = str(r["valid_to"])

    is_valid = (
        multi_cur == 0
        and invalid_iv == 0
        and open_mismatch == 0
        and overlaps == 0
        and (allow_gaps or gaps == 0)
    )
    return SCD2AuditReport(
        table=tbl,
        is_valid=is_valid,
        total_rows=int(stats["total_rows"]),
        current_rows=int(stats["current_rows"]),
        distinct_keys=int(stats["distinct_keys"]),
        multiple_current_keys=multi_cur,
        invalid_intervals=invalid_iv,
        open_flag_mismatches=open_mismatch,
        overlapping_intervals=overlaps,
        history_gaps=gaps,
        allow_gaps=allow_gaps,
    )


class SCD2Engine:
    """Generic SQLite WAL SCD Type 2 (拉链表) dimension engine."""

    def __init__(
        self,
        db: KernelDB,
        table: str = "dim_entity_scd2",
        *,
        key_col: str = "entity_id",
        tenant_col: str = "tenant_id",
        mode: str = "timestamp",
        init_table: bool = True,
    ) -> None:
        self.db = db
        self.table = validate_sql_identifier(table, kind="table")
        self.key_col = validate_sql_identifier(key_col, kind="column")
        self.tenant_col = validate_sql_identifier(tenant_col, kind="column")
        if mode not in ("date", "timestamp"):
            raise ValueError(f"Unsupported SCD2 mode: {mode!r}")
        self.mode = mode
        self.open_sentinel = OPEN_END_DATE if mode == "date" else OPEN_END_TS
        if init_table:
            self.ensure_table()

    def ensure_table(self) -> None:
        sql = f"""
        CREATE TABLE IF NOT EXISTS {self.table} (
            sk INTEGER PRIMARY KEY AUTOINCREMENT,
            {self.tenant_col} TEXT NOT NULL DEFAULT 'default',
            {self.key_col} TEXT NOT NULL,
            attrs_json TEXT NOT NULL,
            row_hash TEXT NOT NULL,
            valid_from TEXT NOT NULL,
            valid_to TEXT NOT NULL,
            is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
            updated_reason TEXT NOT NULL DEFAULT 'upsert',
            CHECK (valid_from < valid_to)
        );
        CREATE INDEX IF NOT EXISTS idx_{self.table}_lookup
            ON {self.table} ({self.tenant_col}, {self.key_col}, valid_from, valid_to);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_{self.table}_single_current
            ON {self.table} ({self.tenant_col}, {self.key_col})
            WHERE is_current = 1;
        """
        self.db.execute_script(sql)

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["attrs"] = json.loads(item.pop("attrs_json"))
        item["is_current"] = bool(item["is_current"])
        return item

    def _upsert_locked(
        self,
        conn: sqlite3.Connection,
        key: str,
        attrs: Mapping[str, Any],
        effective_at: str,
        tenant_id: str,
        reason: str,
    ) -> str:
        rhash = compute_row_hash(attrs)
        attrs_json = json.dumps(dict(attrs), ensure_ascii=False, sort_keys=True)
        current = conn.execute(
            f"""
            SELECT * FROM {self.table}
            WHERE {self.tenant_col} = ? AND {self.key_col} = ? AND is_current = 1
            """,
            (tenant_id, key),
        ).fetchone()

        if current is None:
            if effective_at >= self.open_sentinel:
                raise SCD2ConflictError(f"effective_at {effective_at!r} must be < open sentinel {self.open_sentinel!r}")
            conn.execute(
                f"""
                INSERT INTO {self.table}
                    ({self.tenant_col}, {self.key_col}, attrs_json, row_hash,
                     valid_from, valid_to, is_current, updated_reason)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (tenant_id, key, attrs_json, rhash, effective_at, self.open_sentinel, reason),
            )
            return "inserted"

        if str(current["row_hash"]) == rhash:
            return "unchanged"

        if effective_at <= str(current["valid_from"]):
            raise SCD2ConflictError(
                f"Non-monotonic SCD2 transition for {key!r}: effective_at={effective_at!r} <= valid_from={current['valid_from']!r}"
            )
        if effective_at >= self.open_sentinel:
            raise SCD2ConflictError(f"effective_at {effective_at!r} must be < open sentinel {self.open_sentinel!r}")

        conn.execute(
            f"UPDATE {self.table} SET valid_to = ?, is_current = 0 WHERE sk = ?",
            (effective_at, current["sk"]),
        )
        conn.execute(
            f"""
            INSERT INTO {self.table}
                ({self.tenant_col}, {self.key_col}, attrs_json, row_hash,
                 valid_from, valid_to, is_current, updated_reason)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (tenant_id, key, attrs_json, rhash, effective_at, self.open_sentinel, reason),
        )
        return "updated"

    def upsert(
        self,
        key: str,
        attrs: Mapping[str, Any],
        *,
        effective_at: str,
        tenant_id: str = "default",
        reason: str = "upsert",
        conn: sqlite3.Connection | None = None,
    ) -> str:
        """Apply a single-key SCD2 transition returning ``'inserted' | 'updated' | 'unchanged'``."""
        eff = normalize_effective(effective_at, mode=self.mode)
        if conn is not None:
            return self._upsert_locked(conn, key, attrs, eff, tenant_id, reason)
        with self.db.transaction() as own_conn:
            return self._upsert_locked(own_conn, key, attrs, eff, tenant_id, reason)

    def close(
        self,
        key: str,
        *,
        effective_at: str,
        tenant_id: str = "default",
        reason: str = "closed",
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        """Close the currently active version for ``key`` without opening a replacement."""
        eff = normalize_effective(effective_at, mode=self.mode)

        def _do(c: sqlite3.Connection) -> bool:
            current = c.execute(
                f"""
                SELECT sk, valid_from FROM {self.table}
                WHERE {self.tenant_col} = ? AND {self.key_col} = ? AND is_current = 1
                """,
                (tenant_id, key),
            ).fetchone()
            if current is None:
                return False
            if eff <= str(current["valid_from"]):
                raise SCD2ConflictError(
                    f"Cannot close {key!r}: effective_at={eff!r} <= valid_from={current['valid_from']!r}"
                )
            c.execute(
                f"UPDATE {self.table} SET valid_to = ?, is_current = 0, updated_reason = ? WHERE sk = ?",
                (eff, reason, current["sk"]),
            )
            return True

        if conn is not None:
            return _do(conn)
        with self.db.transaction() as own_conn:
            return _do(own_conn)

    def apply_snapshot(
        self,
        records: Mapping[str, Mapping[str, Any]],
        *,
        effective_at: str,
        tenant_id: str = "default",
        close_missing: bool = False,
        reason: str = "batch_snapshot",
    ) -> dict[str, int]:
        """Atomically merge a full key -> attributes snapshot into the SCD2 table."""
        eff = normalize_effective(effective_at, mode=self.mode)
        summary = {"inserted": 0, "updated": 0, "unchanged": 0, "closed": 0}
        with self.db.transaction() as conn:
            for key, attrs in records.items():
                outcome = self._upsert_locked(conn, str(key), attrs, eff, tenant_id, reason)
                summary[outcome] += 1
            if close_missing:
                active_rows = conn.execute(
                    f"""
                    SELECT sk, {self.key_col} AS bk, valid_from FROM {self.table}
                    WHERE {self.tenant_col} = ? AND is_current = 1
                    """,
                    (tenant_id,),
                ).fetchall()
                incoming_keys = set(str(k) for k in records.keys())
                for r in active_rows:
                    bk = str(r["bk"])
                    if bk not in incoming_keys:
                        if eff <= str(r["valid_from"]):
                            raise SCD2ConflictError(
                                f"Cannot close missing key {bk!r}: effective_at={eff!r} <= valid_from={r['valid_from']!r}"
                            )
                        conn.execute(
                            f"UPDATE {self.table} SET valid_to = ?, is_current = 0, updated_reason = ? WHERE sk = ?",
                            (eff, f"{reason}:deleted", r["sk"]),
                        )
                        summary["closed"] += 1
        return summary

    def as_of(
        self,
        ts: str,
        *,
        key: str | None = None,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Point-in-time query over half-open intervals ``[valid_from, valid_to)``."""
        point = normalize_effective(ts, mode=self.mode)
        clauses = ["valid_from <= ?", "? < valid_to"]
        params: list[Any] = [point, point]
        if tenant_id is not None:
            clauses.append(f"{self.tenant_col} = ?")
            params.append(tenant_id)
        if key is not None:
            clauses.append(f"{self.key_col} = ?")
            params.append(key)
        sql = f"SELECT * FROM {self.table} WHERE {' AND '.join(clauses)} ORDER BY {self.tenant_col}, {self.key_col}, sk"
        with self.db.lock:
            rows = self.db.conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def history(self, key: str, *, tenant_id: str = "default") -> list[dict[str, Any]]:
        with self.db.lock:
            rows = self.db.conn.execute(
                f"""
                SELECT * FROM {self.table}
                WHERE {self.tenant_col} = ? AND {self.key_col} = ?
                ORDER BY valid_from ASC, sk ASC
                """,
                (tenant_id, key),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def audit(self, *, tenant_id: str | None = None, allow_gaps: bool = False) -> SCD2AuditReport:
        return audit_scd2_table(
            self.db,
            self.table,
            self.key_col,
            self.open_sentinel,
            tenant_col=self.tenant_col,
            tenant_id=tenant_id,
            allow_gaps=allow_gaps,
        )
