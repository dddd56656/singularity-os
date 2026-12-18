"""Atomic SQLite WAL durability: TransactionalOutbox, IdempotencyStore, DLQ, optimistic lock, and AuditLog.

Single-host durability primitives unified on ``SingularityDB``:
- ``AuditLog`` commits independently outside failing rollback boundaries (including
  deferred flushing when invoked with ``conn=None`` inside an active transaction).
- ``IdempotencyStore`` enforces atomic claims, payload-fingerprint conflict checks, and lease recovery.
- ``TransactionalOutbox`` provides zero-double-claim leasing, jittered exponential backoff,
  ``DEAD_LETTER`` isolation mirrored into ``dead_letters``, manual DLQ replay, and ``inbox_applied`` dedup.
- ``optimistic_update`` performs version-checked updates with strict SQL identifier validation.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import random
import secrets
import sqlite3
import time
from typing import Any, TypeVar

from .db import SingularityDB, validate_sql_identifier

T = TypeVar("T")


class OutboxError(RuntimeError):
    """Base error for outbox, idempotency, and persistence operations."""


class IdempotencyConflictError(OutboxError):
    """Raised when an idempotency key is reused with a different payload fingerprint."""


class OptimisticLockError(OutboxError):
    """Raised when an optimistic-lock version check fails or the target row is missing."""


def compute_backoff_seconds(
    attempts: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
    jitter_ratio: float = 0.0,
    rng: random.Random | None = None,
) -> float:
    """Compute bounded exponential backoff with optional symmetric jitter cap."""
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
    """Return a deterministic SHA-256 hex digest for a canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLog:
    """Commit-safe audit writer that survives business transaction rollbacks."""

    def __init__(self, db: SingularityDB) -> None:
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
        """Record an audit log row.

        - If ``conn`` is supplied, writes inside the caller's transaction.
        - If ``conn`` is ``None`` outside a transaction, commits immediately in its own transaction.
        - If ``conn`` is ``None`` inside an active transaction on this thread, defers the row
          and commits it independently immediately after the outer transaction exits (surviving rollback).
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
        """Query audit log rows newest-first with decoded ``detail`` dicts."""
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
        rows = self.db.query_all(
            f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ?",
            params,
        )
        for item in rows:
            item["detail"] = json.loads(item.pop("detail_json"))
        return rows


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
    """Perform a version-checked optimistic-lock UPDATE, returning ``expected_version + 1``."""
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

    def __init__(self, db: SingularityDB) -> None:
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
    """Atomic SQLite WAL transactional outbox with leasing, backoff, DLQ mirroring, and inbox dedup."""

    def __init__(
        self,
        db: SingularityDB,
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
    def _row_to_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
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
        """Mark an event ``DELIVERED`` only if ``worker_id`` holds its active lease."""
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
            if cur.rowcount == 1:
                conn.execute(
                    "UPDATE dead_letters SET status = 'RESOLVED' WHERE event_id = ? AND status = 'REPLAYED'",
                    (event_id,),
                )
                return True
            return False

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
                dlq_id = f"dlq_{secrets.token_hex(8)}"
                conn.execute(
                    """
                    INSERT INTO dead_letters
                        (dlq_id, event_id, source, topic, idempotency_key, tenant_id,
                         payload_json, error_message, attempts, status, replay_count,
                         trace_id, created_at, replayed_at)
                    VALUES (?, ?, 'outbox', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, NULL)
                    """,
                    (
                        dlq_id,
                        event_id,
                        row_info["event_type"],
                        row_info["idempotency_key"],
                        row_info["tenant_id"],
                        row_info["payload_json"],
                        err_text,
                        attempts,
                        int(row_info["replay_count"]),
                        row_info["trace_id"],
                        ts,
                    ),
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
        """Execute ``handler()`` at most once per ``idempotency_key`` via ``inbox_applied``."""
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
            conn.execute(
                """
                UPDATE dead_letters
                SET status = 'REPLAYED', replay_count = replay_count + 1, replayed_at = ?
                WHERE event_id = ? AND status = 'OPEN'
                """,
                (ts, event_id),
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
        row = self.db.query_one("SELECT * FROM outbox_events WHERE event_id = ?", (event_id,))
        return self._row_to_dict(row) if row is not None else None

    def list_events(
        self,
        *,
        status: str | None = None,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 1000)))
        rows = self.db.query_all(
            f"SELECT * FROM outbox_events {where} ORDER BY created_at DESC, event_id DESC LIMIT ?",
            params,
        )
        return [self._row_to_dict(r) for r in rows]

    def list_dead_letters(
        self,
        *,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where = "WHERE status = ?" if status is not None else ""
        params: tuple[Any, ...] = (status, max(1, min(int(limit), 1000))) if status is not None else (max(1, min(int(limit), 1000)),)
        rows = self.db.query_all(
            f"SELECT * FROM dead_letters {where} ORDER BY created_at DESC LIMIT ?",
            params,
        )
        for item in rows:
            item["payload"] = json.loads(item.pop("payload_json"))
        return rows

    def stats(self, *, tenant_id: str | None = None) -> dict[str, int]:
        where = "WHERE tenant_id = ?" if tenant_id is not None else ""
        params: tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()
        rows = self.db.query_all(
            f"SELECT status, COUNT(*) AS cnt, COALESCE(SUM(replay_count), 0) AS replays FROM outbox_events {where} GROUP BY status",
            params,
        )
        inbox_row = self.db.query_one(
            f"SELECT COUNT(*) AS cnt FROM inbox_applied {where}",
            params,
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
            "inbox_applied": int(inbox_row["cnt"]) if inbox_row else 0,
        }
