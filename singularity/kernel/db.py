"""Unified thread-safe WAL SQLite database (``SingularityDB``) for singularity-os.

Provides a single ACID persistence substrate across Auth/Audit, Transactional Outbox/DLQ,
SCD Type 2 dimensions, Telemetry/Alerts/Orders/Inventory/Saga, RecSys, Knowledge/AI/RAG/KG,
Workflow DAGs, ReAct runs, Sentinel radar, Digital Twin incidents, and the SHA-256
hash-chained Evidence Ledger.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

SINGULARITY_SCHEMA_SQL = """
-- ---------------------------------------------------------------------------
-- 1. Auth & Audit
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    department TEXT NOT NULL DEFAULT 'default',
    roles_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    jti TEXT PRIMARY KEY,
    family_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    issued_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    rotated_at REAL,
    replaced_by_jti TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family
    ON refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS revoked_jtis (
    jti TEXT PRIMARY KEY,
    token_type TEXT NOT NULL,
    user_id TEXT NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL NOT NULL,
    reason TEXT NOT NULL
);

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

-- ---------------------------------------------------------------------------
-- 2. Durability (Idempotency, Outbox, Inbox, DLQ, Webhooks)
-- ---------------------------------------------------------------------------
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

CREATE TABLE IF NOT EXISTS dead_letters (
    dlq_id TEXT PRIMARY KEY,
    event_id TEXT,
    source TEXT NOT NULL DEFAULT 'outbox',
    topic TEXT NOT NULL DEFAULT 'default',
    idempotency_key TEXT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    payload_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'REPLAYED', 'RESOLVED')),
    replay_count INTEGER NOT NULL DEFAULT 0,
    trace_id TEXT,
    created_at REAL NOT NULL,
    replayed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_dead_letters_status
    ON dead_letters (status, created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_events (
    webhook_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    signature_scheme TEXT NOT NULL,
    delivery_id TEXT NOT NULL UNIQUE,
    nonce TEXT,
    event_type TEXT NOT NULL DEFAULT 'webhook',
    payload_json TEXT NOT NULL DEFAULT '{}',
    verified INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT 'ok',
    trace_id TEXT,
    received_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_events_source
    ON webhook_events (source, received_at DESC);

-- ---------------------------------------------------------------------------
-- 3. Time-Series, SCD Type 2 & Operations
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL DEFAULT 'default',
    tick INTEGER NOT NULL DEFAULT 0,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    entity_id TEXT,
    severity TEXT NOT NULL DEFAULT 'INFO',
    state TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    trace_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_timeline_run_tick
    ON timeline_events (run_id, tick, id);

CREATE TABLE IF NOT EXISTS dim_entity_scd2 (
    sk INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'ACTIVE',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    row_hash TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT NOT NULL,
    is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
    updated_reason TEXT NOT NULL DEFAULT 'upsert',
    CHECK (valid_from < valid_to)
);
CREATE INDEX IF NOT EXISTS idx_dim_entity_scd2_lookup
    ON dim_entity_scd2 (tenant_id, entity_key, valid_from, valid_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dim_entity_scd2_single_current
    ON dim_entity_scd2 (tenant_id, entity_key) WHERE is_current = 1;

CREATE TABLE IF NOT EXISTS dim_truck_scd2 (
    sk INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'HEALTHY',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    row_hash TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT NOT NULL,
    is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
    updated_reason TEXT NOT NULL DEFAULT 'upsert',
    CHECK (valid_from < valid_to)
);
CREATE INDEX IF NOT EXISTS idx_dim_truck_scd2_lookup
    ON dim_truck_scd2 (tenant_id, entity_key, valid_from, valid_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dim_truck_scd2_single_current
    ON dim_truck_scd2 (tenant_id, entity_key) WHERE is_current = 1;

CREATE TABLE IF NOT EXISTS dim_shipment_scd2 (
    sk INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    entity_key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'PENDING',
    attrs_json TEXT NOT NULL DEFAULT '{}',
    row_hash TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT NOT NULL,
    is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
    updated_reason TEXT NOT NULL DEFAULT 'upsert',
    CHECK (valid_from < valid_to)
);
CREATE INDEX IF NOT EXISTS idx_dim_shipment_scd2_lookup
    ON dim_shipment_scd2 (tenant_id, entity_key, valid_from, valid_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dim_shipment_scd2_single_current
    ON dim_shipment_scd2 (tenant_id, entity_key) WHERE is_current = 1;

CREATE TABLE IF NOT EXISTS telemetry_events (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    asset_id TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'truck',
    ts TEXT NOT NULL,
    lat REAL,
    lon REAL,
    x REAL,
    y REAL,
    speed REAL NOT NULL DEFAULT 0.0,
    fuel_pct REAL,
    battery_pct REAL,
    heading REAL,
    status TEXT NOT NULL DEFAULT 'OK',
    payload_json TEXT NOT NULL DEFAULT '{}',
    trace_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_telemetry_asset_ts
    ON telemetry_events (asset_id, ts DESC);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    asset_id TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'WARN',
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACK', 'RESOLVED')),
    message TEXT NOT NULL,
    dedup_key TEXT UNIQUE,
    metric_value REAL,
    threshold_value REAL,
    trace_id TEXT,
    created_at REAL NOT NULL,
    acked_at REAL,
    resolved_at REAL,
    payload_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_status_created
    ON alerts (status, created_at DESC);

CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    customer_id TEXT NOT NULL DEFAULT 'cust_default',
    sku TEXT NOT NULL,
    qty INTEGER NOT NULL DEFAULT 1,
    amount REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'PROCESSING', 'DELAYED', 'CONFIRMED', 'CANCELLED')),
    assigned_asset_id TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    idempotency_key TEXT UNIQUE,
    trace_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_orders_asset_status
    ON orders (assigned_asset_id, status);

CREATE TABLE IF NOT EXISTS inventory_items (
    sku TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    stock INTEGER NOT NULL CHECK (stock >= 0),
    reserved INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0),
    price REAL NOT NULL DEFAULT 0.0,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS saga_runs (
    saga_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    order_id TEXT,
    sku TEXT NOT NULL,
    qty INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('STARTED', 'RESERVED', 'CONFIRMED', 'COMPENSATED', 'FAILED')),
    steps_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT,
    trace_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_saga_runs_sku_status
    ON saga_runs (sku, status);

-- ---------------------------------------------------------------------------
-- 4. Recommender System
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rec_items (
    item_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    tags_json TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    price REAL NOT NULL DEFAULT 0.0,
    popularity_hint REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS rec_interactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    interaction_type TEXT NOT NULL DEFAULT 'click',
    weight REAL NOT NULL DEFAULT 1.0,
    rating REAL,
    ts REAL NOT NULL,
    split TEXT NOT NULL DEFAULT 'train'
);
CREATE INDEX IF NOT EXISTS idx_rec_interactions_user
    ON rec_interactions (user_id, ts);
CREATE INDEX IF NOT EXISTS idx_rec_interactions_item
    ON rec_interactions (item_id);

-- ---------------------------------------------------------------------------
-- 5. Knowledge, AI Brain, Agents, Sentinel & Evals
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    source_path TEXT,
    doc_type TEXT NOT NULL DEFAULT 'markdown',
    version INTEGER NOT NULL DEFAULT 1,
    content_hash TEXT NOT NULL,
    page_count INTEGER NOT NULL DEFAULT 1,
    raw_text TEXT NOT NULL,
    cleaned_text TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS document_chunks (
    chunk_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    page_num INTEGER NOT NULL DEFAULT 1,
    section TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    token_count INTEGER NOT NULL DEFAULT 0,
    content_hash TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (doc_id) REFERENCES documents (doc_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_doc_chunks_doc
    ON document_chunks (doc_id, chunk_index);

CREATE TABLE IF NOT EXISTS doc_diffs (
    diff_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL,
    from_version INTEGER NOT NULL,
    to_version INTEGER NOT NULL,
    added_lines INTEGER NOT NULL DEFAULT 0,
    removed_lines INTEGER NOT NULL DEFAULT 0,
    similarity REAL NOT NULL DEFAULT 1.0,
    diff_text TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_triples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id TEXT,
    subject TEXT NOT NULL,
    relation TEXT NOT NULL,
    object TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    evidence_chunk_id TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kg_triples_subj
    ON kg_triples (subject, relation);
CREATE INDEX IF NOT EXISTS idx_kg_triples_obj
    ON kg_triples (object);

CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    spec_json TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_runs (
    run_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    trigger TEXT NOT NULL DEFAULT 'manual',
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', 'DLQ')),
    context_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT,
    trace_id TEXT,
    started_at REAL NOT NULL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_workflow_runs_wf
    ON workflow_runs (workflow_id, started_at DESC);

CREATE TABLE IF NOT EXISTS workflow_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', 'SKIPPED')),
    attempts INTEGER NOT NULL DEFAULT 0,
    input_json TEXT NOT NULL DEFAULT '{}',
    output_json TEXT NOT NULL DEFAULT '{}',
    error_message TEXT,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    started_at REAL NOT NULL,
    finished_at REAL,
    FOREIGN KEY (run_id) REFERENCES workflow_runs (run_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_workflow_steps_run
    ON workflow_steps (run_id, id);

CREATE TABLE IF NOT EXISTS react_runs (
    run_id TEXT PRIMARY KEY,
    incident_id TEXT,
    query TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'SUCCEEDED',
    model_provider TEXT NOT NULL DEFAULT 'local_deterministic',
    injected_detected INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0.0,
    steps_json TEXT NOT NULL DEFAULT '[]',
    answer TEXT NOT NULL DEFAULT '',
    citations_json TEXT NOT NULL DEFAULT '[]',
    tool_calls_json TEXT NOT NULL DEFAULT '[]',
    pii_redactions INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    trace_id TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sentinel_items (
    item_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    stars INTEGER NOT NULL DEFAULT 0,
    score REAL NOT NULL DEFAULT 0.0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    wave TEXT NOT NULL DEFAULT 'wave1',
    fetched_at REAL NOT NULL,
    UNIQUE (source, external_id)
);

CREATE TABLE IF NOT EXISTS sentinel_reports (
    report_id TEXT PRIMARY KEY,
    wave_from TEXT,
    wave_to TEXT NOT NULL,
    new_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    report_md TEXT NOT NULL,
    email_eml TEXT,
    sent_status TEXT NOT NULL DEFAULT 'dry_run',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS vocab_book (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    word TEXT NOT NULL UNIQUE,
    definition TEXT NOT NULL DEFAULT '',
    example TEXT NOT NULL DEFAULT '',
    ef REAL NOT NULL DEFAULT 2.5,
    interval_days INTEGER NOT NULL DEFAULT 1,
    repetitions INTEGER NOT NULL DEFAULT 0,
    next_review_at REAL NOT NULL,
    last_grade INTEGER,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    product_id TEXT PRIMARY KEY,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    price REAL NOT NULL DEFAULT 0.0,
    stock INTEGER NOT NULL DEFAULT 0,
    specs_json TEXT NOT NULL DEFAULT '{}',
    warranty_days INTEGER NOT NULL DEFAULT 365,
    faq_json TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_runs (
    eval_id TEXT PRIMARY KEY,
    suite_name TEXT NOT NULL,
    domain TEXT NOT NULL,
    model_name TEXT NOT NULL,
    metrics_json TEXT NOT NULL,
    baseline_json TEXT NOT NULL DEFAULT '{}',
    deltas_json TEXT NOT NULL DEFAULT '{}',
    gate_status TEXT NOT NULL DEFAULT 'VERIFIED',
    trace_id TEXT,
    created_at REAL NOT NULL
);

-- ---------------------------------------------------------------------------
-- 6. Digital Twin & Cryptographic Evidence Ledger
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL DEFAULT 'default',
    tenant_id TEXT NOT NULL DEFAULT 'default',
    source TEXT NOT NULL DEFAULT 'twin',
    fault_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'WARN',
    entity_id TEXT,
    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'DIAGNOSED', 'REMEDIATED', 'BLOCKED', 'CLOSED')),
    title TEXT NOT NULL,
    scrubbed_detail TEXT NOT NULL DEFAULT '',
    original_tick INTEGER,
    trace_id TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    resolved_at REAL
);
CREATE INDEX IF NOT EXISTS idx_incidents_run_status
    ON incidents (run_id, status);

CREATE TABLE IF NOT EXISTS remediation_actions (
    action_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.0,
    approved INTEGER NOT NULL DEFAULT 0,
    executed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    result_json TEXT NOT NULL DEFAULT '{}',
    actor TEXT NOT NULL DEFAULT 'commander',
    trace_id TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remediation_incident
    ON remediation_actions (incident_id);

CREATE TABLE IF NOT EXISTS evidence_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

ALL_TABLES: tuple[str, ...] = (
    # Auth / Audit
    "users",
    "refresh_tokens",
    "revoked_jtis",
    "audit_logs",
    # Durability
    "idempotency_keys",
    "outbox_events",
    "inbox_applied",
    "dead_letters",
    "webhook_events",
    # Time-Series / SCD2 / Ops
    "timeline_events",
    "dim_entity_scd2",
    "dim_truck_scd2",
    "dim_shipment_scd2",
    "telemetry_events",
    "alerts",
    "orders",
    "inventory_items",
    "saga_runs",
    # RecSys
    "rec_items",
    "rec_interactions",
    # Knowledge / AI
    "documents",
    "document_chunks",
    "doc_diffs",
    "kg_triples",
    "workflows",
    "workflow_runs",
    "workflow_steps",
    "react_runs",
    "sentinel_items",
    "sentinel_reports",
    "vocab_book",
    "products",
    "eval_runs",
    # Twin / Truth
    "incidents",
    "remediation_actions",
    "evidence_ledger",
)


def validate_sql_identifier(name: str, *, kind: str = "identifier") -> str:
    """Validate SQL table or column identifier against a strict allowlist regex."""
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL {kind}: {name!r}")
    return name


class SingularityDB:
    """Thread-safe SQLite WAL database manager with explicit ``BEGIN IMMEDIATE`` transactions.

    All subsystem modules share one ``SingularityDB`` instance so cross-domain writes
    (e.g., telemetry alert + SCD2 transition + order escalation + transactional outbox +
    evidence ledger) can commit atomically in a single ACID transaction.
    """

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        busy_timeout_ms: int = 5000,
        init_schema: bool = True,
    ) -> None:
        self.path = ":memory:" if str(path) == ":memory:" else str(Path(path))
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = max(100, int(busy_timeout_ms))
        self.lock = threading.RLock()
        self._tls = threading.local()
        self._closed = False
        self._conn = sqlite3.connect(
            self.path,
            timeout=max(1.0, self.busy_timeout_ms / 1000.0),
            isolation_level=None,  # explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self.lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms};")
            if init_schema:
                self._conn.executescript(SINGULARITY_SCHEMA_SQL)

    def journal_mode(self) -> str:
        """Return the active SQLite journal mode (``'wal'`` for file DBs, ``'memory'`` for ``:memory:``)."""
        with self.lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    @contextmanager
    def conn(self) -> Iterator[sqlite3.Connection]:
        """Yield the underlying ``sqlite3.Connection`` while holding the reentrant DB lock."""
        with self.lock:
            yield self._conn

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
                self._conn.execute("BEGIN IMMEDIATE;")
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and time.monotonic() < deadline:
                    time.sleep(0.005)
                    continue
                raise

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute an atomic ``BEGIN IMMEDIATE`` transaction (nested calls use savepoints).

        Deferred commit-safe audit entries recorded via ``AuditLog.record(..., conn=None)``
        inside this block are flushed in an independent committed transaction right after the
        outermost block exits, even if the outer transaction rolled back.
        """
        with self.lock:
            depth = self._get_tx_depth()
            savepoint = f"sg_sp_{depth}"
            if depth == 0:
                self._begin_immediate_locked()
            else:
                self._conn.execute(f"SAVEPOINT {savepoint};")
            self._tls.tx_depth = depth + 1
            try:
                yield self._conn
            except BaseException:
                if depth == 0:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK;")
                else:
                    self._conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint};")
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint};")
                raise
            else:
                if depth == 0:
                    if self._conn.in_transaction:
                        self._conn.execute("COMMIT;")
                else:
                    self._conn.execute(f"RELEASE SAVEPOINT {savepoint};")
            finally:
                self._tls.tx_depth = depth
                if depth == 0:
                    pending = self._get_deferred_audits()
                    if pending:
                        batch = list(pending)
                        pending.clear()
                        self._flush_audit_batch_locked(batch)

    def _flush_audit_batch_locked(self, batch: list[tuple[Any, ...]]) -> None:
        self._begin_immediate_locked()
        try:
            self._conn.executemany(
                """
                INSERT INTO audit_logs
                    (event_type, actor, tenant_id, resource_type, resource_id,
                     outcome, trace_id, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                batch,
            )
            self._conn.execute("COMMIT;")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
            raise

    def enqueue_deferred_audit(self, row: tuple[Any, ...]) -> None:
        """Queue an audit tuple to commit independently outside the active transaction."""
        self._get_deferred_audits().append(row)

    def in_transaction_on_thread(self) -> bool:
        """Return whether the calling thread is currently inside ``self.transaction()``."""
        return self._get_tx_depth() > 0

    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        """Execute a single SQL statement under the DB lock."""
        with self.lock:
            return self._conn.execute(sql, tuple(params))

    def executemany(self, sql: str, seq_of_params: Sequence[Sequence[Any]]) -> sqlite3.Cursor:
        """Execute a parameterized SQL statement across many parameter rows under the DB lock."""
        with self.lock:
            return self._conn.executemany(sql, seq_of_params)

    def execute_script(self, sql: str) -> None:
        """Execute a multi-statement SQL DDL/seed script under the DB lock."""
        with self.lock:
            self._conn.executescript(sql)

    def query_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Execute a SELECT statement and return all matching rows as dicts."""
        with self.lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        """Execute a SELECT statement and return the first row as a dict, or ``None``."""
        with self.lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
            return dict(row) if row is not None else None

    def table_counts(self) -> dict[str, int]:
        """Return row counts for every user table in the database."""
        with self.lock:
            tables = [
                str(r[0])
                for r in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            counts: dict[str, int] = {}
            for tbl in tables:
                safe = validate_sql_identifier(tbl, kind="table")
                row = self._conn.execute(f"SELECT COUNT(*) FROM {safe}").fetchone()
                counts[tbl] = int(row[0]) if row else 0
            return counts

    def close(self) -> None:
        """Close the underlying SQLite connection idempotently."""
        with self.lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    def __enter__(self) -> SingularityDB:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
