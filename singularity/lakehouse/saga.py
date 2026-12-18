"""Atomic Inventory Reservation Saga & Compensation engine (zero-oversell).

Distributed multi-step order saga unified onto `SingularityDB` (`inventory_items`,
`saga_runs`, `orders`, `outbox_events`, `idempotency_keys`, `audit_logs`):
  Step 1: RESERVE_STOCK         (atomic conditional UPDATE guarding `stock >= qty`)
  Step 2: CREATE_PAYMENT_INTENT (guarded by `CircuitBreaker`; supports fault injection)
  Step 3: CONFIRM_ORDER         (finalize reserved deduction + create order + atomic outbox)
  Compensate: COMPENSATE_RELEASE_STOCK (restores `reserved -> stock` on payment/circuit failure)

Under concurrent bursts (e.g., 20 threads competing for 5 units), `BEGIN IMMEDIATE` +
conditional `WHERE stock >= ?` strictly guarantees zero oversell and zero negative stock.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import threading
import time
from typing import Any, Callable, Sequence

from singularity.kernel.db import SingularityDB
from singularity.kernel.outbox import AuditLog, IdempotencyStore, TransactionalOutbox, fingerprint_payload
from singularity.kernel.resilience import CircuitBreaker, CircuitBreakerOpenError
from singularity.kernel.telemetry import Tracer, generate_trace_id

DEFAULT_INVENTORY: tuple[tuple[str, str, int, float], ...] = (
    ("COLD-VAX-500", "冷链生物制剂标准箱", 25, 258.0),
    ("CHIP-BOX-200", "精密车规芯片防震盒", 18, 480.0),
    ("MED-KIT-100", "应急医疗配送包", 40, 96.0),
    ("FLASH-DEAL-SKU", "限量秒杀调度资源包", 5, 199.0),
)


class SagaError(RuntimeError):
    """Base inventory saga error."""


class OutOfStockError(SagaError):
    """Insufficient available stock for reservation."""


class PaymentSagaError(SagaError):
    """Payment authorization failed; reserved stock was compensated."""


class InventorySagaService:
    """Thread-safe multi-step inventory reservation saga with compensating rollback."""

    def __init__(
        self,
        db: SingularityDB,
        breaker: CircuitBreaker | None = None,
        *,
        outbox: TransactionalOutbox | None = None,
        audit_log: AuditLog | None = None,
        idempotency_store: IdempotencyStore | None = None,
    ) -> None:
        self.db = db
        self.breaker = (
            breaker
            if breaker is not None
            else CircuitBreaker(name="payment-gateway", failure_threshold=3, recovery_timeout_s=15.0)
        )
        self.audit_log = audit_log if audit_log is not None else AuditLog(db)
        self.outbox = (
            outbox if outbox is not None else TransactionalOutbox(db, audit_log=self.audit_log)
        )
        self.idempotency = (
            idempotency_store if idempotency_store is not None else IdempotencyStore(db)
        )

    def ensure_seeded(self, tenant_id: str = "default") -> int:
        row = self.db.query_one("SELECT COUNT(*) AS cnt FROM inventory_items")
        if row and int(row["cnt"]) > 0:
            return int(row["cnt"])
        ts = time.time()
        with self.db.transaction() as conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO inventory_items
                    (sku, tenant_id, name, stock, reserved, price, version, updated_at)
                VALUES (?, ?, ?, ?, 0, ?, 1, ?)
                """,
                [(sku, tenant_id, name, qty, price, ts) for sku, name, qty, price in DEFAULT_INVENTORY],
            )
        return len(DEFAULT_INVENTORY)

    def list_inventory(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if tenant_id is not None:
            return self.db.query_all(
                "SELECT * FROM inventory_items WHERE tenant_id = ? ORDER BY sku",
                (tenant_id,),
            )
        return self.db.query_all("SELECT * FROM inventory_items ORDER BY tenant_id, sku")

    def get_item(self, sku: str) -> dict[str, Any] | None:
        return self.db.query_one("SELECT * FROM inventory_items WHERE sku = ?", (sku,))

    def set_stock(
        self,
        *,
        sku: str,
        name: str,
        stock: int,
        price: float = 100.0,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        if int(stock) < 0:
            raise ValueError("stock must be >= 0")
        if float(price) < 0:
            raise ValueError("price must be >= 0")
        ts = time.time()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO inventory_items
                    (sku, tenant_id, name, stock, reserved, price, version, updated_at)
                VALUES (?, ?, ?, ?, 0, ?, 1, ?)
                ON CONFLICT(sku) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    name = excluded.name,
                    stock = excluded.stock,
                    reserved = 0,
                    price = excluded.price,
                    version = inventory_items.version + 1,
                    updated_at = excluded.updated_at
                """,
                (sku, tenant_id, name, int(stock), float(price), ts),
            )
            row = conn.execute("SELECT * FROM inventory_items WHERE sku = ?", (sku,)).fetchone()
        return dict(row)

    @staticmethod
    def _saga_dict(row: Any) -> dict[str, Any]:
        item = dict(row)
        item["steps"] = json.loads(item.pop("steps_json", "[]") or "[]")
        return item

    def list_sagas(
        self,
        *,
        tenant_id: str | None = None,
        sku: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if sku is not None:
            clauses.append("sku = ?")
            params.append(sku)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query_all(
            f"SELECT * FROM saga_runs {where} ORDER BY created_at DESC, saga_id DESC LIMIT ?",
            params,
        )
        return [self._saga_dict(r) for r in rows]

    @staticmethod
    def _resolve_trace(explicit: str | None) -> str:
        if explicit and explicit.strip():
            return explicit.strip()
        active = Tracer.current_span()
        return active.trace_id if active is not None else generate_trace_id()

    def execute_order_saga(
        self,
        *,
        idempotency_key: str,
        sku: str,
        qty: int = 1,
        tenant_id: str = "default",
        customer_id: str = "cust_online",
        assigned_asset_id: str | None = None,
        simulate_payment_fail: bool = False,
        payment_fn: Callable[[float, str], str] | None = None,
        actor: str = "saga-client",
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Run `RESERVE_STOCK -> CREATE_PAYMENT_INTENT -> CONFIRM_ORDER` (or compensate)."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        order_qty = int(qty)
        if order_qty <= 0:
            raise ValueError("qty must be > 0")

        eff_trace = self._resolve_trace(trace_id)
        idem_key = f"saga:{key}"
        payload_fp = fingerprint_payload(
            {
                "sku": sku,
                "qty": order_qty,
                "tenant_id": tenant_id,
                "simulate_payment_fail": bool(simulate_payment_fail),
            }
        )

        # Idempotent claim (handles duplicate retries safely across threads).
        deadline = time.monotonic() + 3.0
        while True:
            claim = self.idempotency.claim(
                idem_key,
                tenant_id=tenant_id,
                payload_hash=payload_fp,
                lease_seconds=30.0,
            )
            if claim.acquired:
                break
            if claim.status == "COMPLETED":
                return {"saga": claim.cached_result, "deduplicated": True}
            if time.monotonic() >= deadline:
                return {"saga": None, "deduplicated": True, "in_progress": True}
            time.sleep(0.005)

        saga_id = f"saga_{secrets.token_hex(8)}"
        steps: list[dict[str, Any]] = []
        reserved_ok = False
        completed = False

        try:
            # Step 1: Atomic conditional stock reservation
            ts = time.time()
            with self.db.transaction() as conn:
                inv = conn.execute(
                    "SELECT * FROM inventory_items WHERE sku = ?",
                    (sku,),
                ).fetchone()
                if inv is None:
                    raise ValueError(f"Unknown SKU '{sku}'")
                amount = round(float(inv["price"]) * order_qty, 2)

                upd = conn.execute(
                    """
                    UPDATE inventory_items
                    SET stock = stock - ?,
                        reserved = reserved + ?,
                        version = version + 1,
                        updated_at = ?
                    WHERE sku = ? AND stock >= ?
                    """,
                    (order_qty, order_qty, ts, sku, order_qty),
                )
                if upd.rowcount != 1:
                    steps.append(
                        {
                            "step": "RESERVE_STOCK",
                            "status": "FAILED",
                            "reason": "insufficient_stock",
                            "ts": ts,
                        }
                    )
                    err = (
                        f"Insufficient stock for {sku} "
                        f"(requested={order_qty}, available={inv['stock']})"
                    )
                    conn.execute(
                        """
                        INSERT INTO saga_runs
                            (saga_id, tenant_id, order_id, sku, qty, status, steps_json,
                             error_message, trace_id, created_at, updated_at)
                        VALUES (?, ?, NULL, ?, ?, 'FAILED', ?, ?, ?, ?, ?)
                        """,
                        (
                            saga_id,
                            tenant_id,
                            sku,
                            order_qty,
                            json.dumps(steps, ensure_ascii=False),
                            err,
                            eff_trace,
                            ts,
                            ts,
                        ),
                    )
                    self.audit_log.record(
                        "saga.out_of_stock",
                        actor=actor,
                        tenant_id=tenant_id,
                        resource_type="saga",
                        resource_id=saga_id,
                        outcome="denied",
                        trace_id=eff_trace,
                        detail={"sku": sku, "qty": order_qty, "available": int(inv["stock"])},
                        now=ts,
                        conn=conn,
                    )
                    row = conn.execute(
                        "SELECT * FROM saga_runs WHERE saga_id = ?", (saga_id,)
                    ).fetchone()
                    saga_out = self._saga_dict(row)
                    self.idempotency.complete(idem_key, saga_out, owner_token=claim.owner_token, now=ts)
                    completed = True
                    return {"saga": saga_out, "deduplicated": False}

                reserved_ok = True
                steps.append({"step": "RESERVE_STOCK", "status": "OK", "qty": order_qty, "ts": ts})
                conn.execute(
                    """
                    INSERT INTO saga_runs
                        (saga_id, tenant_id, order_id, sku, qty, status, steps_json,
                         error_message, trace_id, created_at, updated_at)
                    VALUES (?, ?, NULL, ?, ?, 'RESERVED', ?, NULL, ?, ?, ?)
                    """,
                    (
                        saga_id,
                        tenant_id,
                        sku,
                        order_qty,
                        json.dumps(steps, ensure_ascii=False),
                        eff_trace,
                        ts,
                        ts,
                    ),
                )

            # Step 2: Payment authorization guarded by CircuitBreaker (outside DB write lock)
            payment_ref: str | None = None
            pay_err: str | None = None
            ts2 = time.time()
            try:
                def _charge() -> str:
                    if simulate_payment_fail:
                        raise RuntimeError("simulated payment declined / gateway 502")
                    if payment_fn is not None:
                        return str(payment_fn(amount, saga_id))
                    return f"pay_{secrets.token_hex(6)}"

                payment_ref = self.breaker.call(_charge)
                steps.append(
                    {
                        "step": "CREATE_PAYMENT_INTENT",
                        "status": "OK",
                        "payment_ref": payment_ref,
                        "amount": amount,
                        "ts": ts2,
                    }
                )
            except (CircuitBreakerOpenError, Exception) as exc:
                pay_err = f"{type(exc).__name__}: {exc}"
                steps.append(
                    {
                        "step": "CREATE_PAYMENT_INTENT",
                        "status": "FAILED",
                        "error": pay_err,
                        "ts": ts2,
                    }
                )

            # Compensation branch: atomically release reserved stock back to available stock
            if pay_err is not None:
                ts_comp = time.time()
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE inventory_items
                        SET stock = stock + ?,
                            reserved = reserved - ?,
                            version = version + 1,
                            updated_at = ?
                        WHERE sku = ? AND reserved >= ?
                        """,
                        (order_qty, order_qty, ts_comp, sku, order_qty),
                    )
                    reserved_ok = False
                    steps.append(
                        {
                            "step": "COMPENSATE_RELEASE_STOCK",
                            "status": "OK",
                            "qty": order_qty,
                            "ts": ts_comp,
                        }
                    )
                    conn.execute(
                        """
                        UPDATE saga_runs
                        SET status = 'COMPENSATED',
                            error_message = ?,
                            steps_json = ?,
                            updated_at = ?
                        WHERE saga_id = ?
                        """,
                        (pay_err, json.dumps(steps, ensure_ascii=False), ts_comp, saga_id),
                    )
                    self.audit_log.record(
                        "saga.compensated",
                        actor=actor,
                        tenant_id=tenant_id,
                        resource_type="saga",
                        resource_id=saga_id,
                        outcome="error",
                        trace_id=eff_trace,
                        detail={"sku": sku, "qty": order_qty, "error": pay_err},
                        now=ts_comp,
                        conn=conn,
                    )
                    row = conn.execute(
                        "SELECT * FROM saga_runs WHERE saga_id = ?", (saga_id,)
                    ).fetchone()
                saga_out = self._saga_dict(row)
                self.idempotency.complete(idem_key, saga_out, owner_token=claim.owner_token, now=ts_comp)
                completed = True
                return {"saga": saga_out, "deduplicated": False}

            # Step 3: CONFIRM_ORDER — finalize reserved deduction + create order + atomic outbox
            ts3 = time.time()
            order_id = f"ord_{secrets.token_hex(8)}"
            meta_json = json.dumps(
                {
                    "saga_id": saga_id,
                    "payment_ref": payment_ref,
                    "history": [
                        {
                            "from_state": None,
                            "to_state": "CONFIRMED",
                            "actor": actor,
                            "reason": f"saga_confirmed:{saga_id}",
                            "version": 1,
                            "ts": ts3,
                            "trace_id": eff_trace,
                        }
                    ],
                },
                ensure_ascii=False,
                sort_keys=True,
            )
            with self.db.transaction() as conn:
                upd_fin = conn.execute(
                    """
                    UPDATE inventory_items
                    SET reserved = reserved - ?,
                        version = version + 1,
                        updated_at = ?
                    WHERE sku = ? AND reserved >= ?
                    """,
                    (order_qty, ts3, sku, order_qty),
                )
                if upd_fin.rowcount != 1:
                    raise SagaError(f"Reserved stock inconsistency while confirming '{sku}'")
                reserved_ok = False
                conn.execute(
                    """
                    INSERT INTO orders
                        (order_id, tenant_id, customer_id, sku, qty, amount, status,
                         assigned_asset_id, version, idempotency_key, trace_id,
                         created_at, updated_at, meta_json)
                    VALUES (?, ?, ?, ?, ?, ?, 'CONFIRMED', ?, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        order_id,
                        tenant_id,
                        customer_id,
                        sku,
                        order_qty,
                        amount,
                        assigned_asset_id,
                        f"saga-ord:{key}",
                        eff_trace,
                        ts3,
                        ts3,
                        meta_json,
                    ),
                )
                self.outbox.enqueue(
                    aggregate_type="saga",
                    aggregate_id=saga_id,
                    event_type="saga.order_confirmed",
                    idempotency_key=f"saga:{saga_id}:confirmed",
                    tenant_id=tenant_id,
                    payload={
                        "saga_id": saga_id,
                        "order_id": order_id,
                        "sku": sku,
                        "qty": order_qty,
                        "payment_ref": payment_ref,
                        "amount": amount,
                        "assigned_asset_id": assigned_asset_id,
                    },
                    trace_id=eff_trace,
                    now=ts3,
                    conn=conn,
                )
                steps.append(
                    {"step": "CONFIRM_ORDER", "status": "OK", "order_id": order_id, "ts": ts3}
                )
                conn.execute(
                    """
                    UPDATE saga_runs
                    SET status = 'CONFIRMED',
                        order_id = ?,
                        steps_json = ?,
                        updated_at = ?
                    WHERE saga_id = ?
                    """,
                    (order_id, json.dumps(steps, ensure_ascii=False), ts3, saga_id),
                )
                self.audit_log.record(
                    "saga.confirmed",
                    actor=actor,
                    tenant_id=tenant_id,
                    resource_type="saga",
                    resource_id=saga_id,
                    trace_id=eff_trace,
                    detail={
                        "order_id": order_id,
                        "sku": sku,
                        "qty": order_qty,
                        "payment_ref": payment_ref,
                    },
                    now=ts3,
                    conn=conn,
                )
                row = conn.execute(
                    "SELECT * FROM saga_runs WHERE saga_id = ?", (saga_id,)
                ).fetchone()
            saga_out = self._saga_dict(row)
            self.idempotency.complete(idem_key, saga_out, owner_token=claim.owner_token, now=ts3)
            completed = True
            return {"saga": saga_out, "deduplicated": False}
        finally:
            if reserved_ok:
                # Best-effort emergency release if an unexpected error bypassed Step 2/3.
                ts_emg = time.time()
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE inventory_items
                        SET stock = stock + ?, reserved = reserved - ?,
                            version = version + 1, updated_at = ?
                        WHERE sku = ? AND reserved >= ?
                        """,
                        (order_qty, order_qty, ts_emg, sku, order_qty),
                    )
            if not completed:
                self.idempotency.release(idem_key, owner_token=claim.owner_token)

    def run_flash_sale_race(
        self,
        *,
        sku: str = "FLASH-DEAL-SKU",
        initial_stock: int = 5,
        threads: int = 20,
        qty_per_thread: int = 1,
        tenant_id: str = "default",
        fail_indices: Sequence[int] = (),
        run_tag: str | None = None,
    ) -> dict[str, Any]:
        """Fire `threads` concurrent sagas simultaneously against `initial_stock` units."""
        self.set_stock(
            sku=sku,
            name="限量秒杀调度资源包",
            stock=initial_stock,
            price=199.0,
            tenant_id=tenant_id,
        )
        self.breaker.reset()
        tag = run_tag or secrets.token_hex(4)
        fail_set = set(int(i) for i in fail_indices)
        barrier = threading.Barrier(threads)

        def _worker(idx: int) -> dict[str, Any]:
            barrier.wait(timeout=5.0)
            return self.execute_order_saga(
                idempotency_key=f"flash:{tag}:{idx:03d}",
                sku=sku,
                qty=qty_per_thread,
                tenant_id=tenant_id,
                customer_id=f"cust_{idx:03d}",
                simulate_payment_fail=(idx in fail_set),
                actor="flash-sale-race",
            )

        with ThreadPoolExecutor(max_workers=threads) as pool:
            results = list(pool.map(_worker, range(threads)))

        statuses = [r["saga"]["status"] for r in results]
        confirmed = statuses.count("CONFIRMED")
        compensated = statuses.count("COMPENSATED")
        failed = statuses.count("FAILED")
        item = self.get_item(sku)
        final_stock = int(item["stock"]) if item else -1
        final_reserved = int(item["reserved"]) if item else -1
        sold_units = confirmed * qty_per_thread
        return {
            "sku": sku,
            "threads": threads,
            "initial_stock": initial_stock,
            "confirmed": confirmed,
            "compensated": compensated,
            "failed_out_of_stock": failed,
            "sold_units": sold_units,
            "final_stock": final_stock,
            "final_reserved": final_reserved,
            "oversold": max(0, sold_units - initial_stock),
            "inventory_conserved": (sold_units + final_stock + final_reserved) == initial_stock,
        }
