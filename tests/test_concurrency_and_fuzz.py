"""Concurrency, stress, fuzz, parity, and anti-leakage tests for Singularity OS.

Covers:
- 20-thread TransactionalOutbox double-claim prevention (60 events / 0 dup / 0 lost)
- 20-thread IdempotencyStore race (1 exec / 19 dedup) + payload conflict rejection
- 20-thread refresh_tokens replay race (1 rotated / 19 family-revoked)
- 20-thread / 5-stock flash-sale InventorySagaService (5 confirmed, 15 OOS, 0 oversold)
  + payment-failure compensation & circuit breaker trip
- 20-thread TokenBucketLimiter, Bulkhead, and CircuitBreaker state machine transitions
- 200-transition randomized SCD2 fuzz vs reference oracle + corrupted-table detection probes
- 60 randomized UniformGridSpatialIndex queries vs brute-force exact Haversine parity
- HybridRecommender NumPy vs pure-Python bit-for-bit parity + zero target leakage checks
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import random
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from singularity.kernel import (
    AuthService,
    Bulkhead,
    BulkheadFullError,
    CircuitBreaker,
    CircuitBreakerOpenError,
    IdempotencyConflictError,
    IdempotencyStore,
    OPEN_END_TS,
    SCD2Engine,
    SingularityDB,
    TokenBucketLimiter,
    TokenRevokedError,
    TransactionalOutbox,
    audit_scd2_table,
)
from singularity.lakehouse import (
    HAS_NUMPY,
    HybridRecommender,
    InventorySagaService,
    UniformGridSpatialIndex,
    haversine_m,
)


class _ManualClock:
    def __init__(self, start: float = 1000.0) -> None:
        self._now = float(start)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += float(seconds)
            return self._now


class TestConcurrencyRaces(unittest.TestCase):
    def test_20_thread_outbox_zero_double_claim_zero_loss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SingularityDB(Path(tmp) / "outbox_race.db")
            try:
                outbox = TransactionalOutbox(db)
                total_events = 60
                expected_ids: set[str] = set()
                for i in range(total_events):
                    res = outbox.enqueue(
                        aggregate_type="order",
                        aggregate_id=f"ord-{i:03d}",
                        event_type="order.created",
                        idempotency_key=f"idem-outbox-{i:03d}",
                        payload={"seq": i},
                    )
                    expected_ids.add(res["event"]["event_id"])

                barrier = threading.Barrier(20)
                claimed_lists: list[list[str]] = []
                lock = threading.Lock()

                def _worker(wid: int) -> None:
                    worker_id = f"worker-{wid:02d}"
                    local: list[str] = []
                    barrier.wait()
                    while True:
                        batch = outbox.claim_batch(worker_id, limit=5, lease_seconds=60.0)
                        if not batch:
                            break
                        for ev in batch:
                            local.append(ev["event_id"])
                            ok = outbox.mark_delivered(ev["event_id"], worker_id)
                            assert ok, f"Worker {worker_id} lost lease for {ev['event_id']}"
                    with lock:
                        claimed_lists.append(local)

                with ThreadPoolExecutor(max_workers=20) as ex:
                    futs = [ex.submit(_worker, i) for i in range(20)]
                    for f in futs:
                        f.result()

                all_claimed = [eid for sub in claimed_lists for eid in sub]
                self.assertEqual(len(all_claimed), total_events, f"Expected 60 claims, got {len(all_claimed)}")
                self.assertEqual(len(set(all_claimed)), total_events, "Duplicate claim detected!")
                self.assertEqual(set(all_claimed), expected_ids, "Lost events detected!")

                remaining = db.query_one(
                    "SELECT COUNT(*) AS cnt FROM outbox_events WHERE status != 'DELIVERED'"
                )
                self.assertEqual(int(remaining["cnt"]), 0)
            finally:
                db.close()

    def test_20_thread_idempotency_store_single_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SingularityDB(Path(tmp) / "idem_race.db")
            try:
                store = IdempotencyStore(db)
                exec_count = 0
                count_lock = threading.Lock()
                barrier = threading.Barrier(20)

                def _side_effect() -> dict[str, int]:
                    nonlocal exec_count
                    time.sleep(0.02)
                    with count_lock:
                        exec_count += 1
                        return {"order_seq": exec_count}

                def _call(_idx: int) -> tuple[dict[str, int], bool]:
                    barrier.wait()
                    return store.execute_once(
                        "idem:checkout-99",
                        _side_effect,
                        payload={"sku": "KB-87-PRO", "qty": 1},
                        wait_for_result=True,
                        wait_timeout_s=5.0,
                    )

                with ThreadPoolExecutor(max_workers=20) as ex:
                    outcomes = list(ex.map(_call, range(20)))

                self.assertEqual(exec_count, 1)
                fresh = sum(1 for _res, dedup in outcomes if not dedup)
                deduped = sum(1 for _res, dedup in outcomes if dedup)
                self.assertEqual(fresh, 1)
                self.assertEqual(deduped, 19)
                self.assertTrue(all(res == {"order_seq": 1} for res, _ in outcomes))

                # Reusing the same key with a different payload must raise conflict.
                with self.assertRaises(IdempotencyConflictError):
                    store.execute_once(
                        "idem:checkout-99",
                        lambda: {"order_seq": 999},
                        payload={"sku": "OTHER-SKU", "qty": 2},
                    )
            finally:
                db.close()

    def test_20_thread_refresh_token_replay_revokes_family(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SingularityDB(Path(tmp) / "refresh_race.db")
            try:
                auth = AuthService(db, jwt_secret="jwt-secret-race-test-123456", pbkdf2_iterations=10_000)
                auth.register_user("alice", "StrongPass#2026!", tenant_id="tenant_a", roles=("viewer",))
                pair = auth.authenticate("alice", "StrongPass#2026!")

                barrier = threading.Barrier(20)

                def _race(_idx: int) -> str:
                    barrier.wait()
                    try:
                        rotated = auth.rotate_refresh_token(pair.refresh_token)
                        return f"OK:{rotated.refresh_token}"
                    except TokenRevokedError:
                        return "REVOKED"

                with ThreadPoolExecutor(max_workers=20) as ex:
                    results = list(ex.map(_race, range(20)))

                ok_results = [r for r in results if r.startswith("OK:")]
                revoked_results = [r for r in results if r == "REVOKED"]
                self.assertEqual(len(ok_results), 1)
                self.assertEqual(len(revoked_results), 19)
                # Replay storm must have revoked the entire session family, incl. the newly issued token.
                self.assertEqual(auth.active_family_tokens(pair.family_id), 0)
                new_rt = ok_results[0][3:]
                with self.assertRaises(TokenRevokedError):
                    auth.rotate_refresh_token(new_rt)
            finally:
                db.close()

    def test_20_thread_5_stock_flash_sale_saga_and_compensation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SingularityDB(Path(tmp) / "saga_race.db")
            try:
                breaker = CircuitBreaker("saga-pay", failure_threshold=3, recovery_timeout_s=30.0)
                saga = InventorySagaService(db, breaker=breaker)
                report = saga.run_flash_sale_race(
                    sku="FLASH-DEAL-SKU",
                    initial_stock=5,
                    threads=20,
                    run_tag="fuzz-race",
                )
                self.assertEqual(report["confirmed"], 5, report)
                self.assertEqual(report["failed_out_of_stock"], 15, report)
                self.assertEqual(report["oversold"], 0, report)
                self.assertEqual(report["final_stock"], 0, report)
                self.assertEqual(report["final_reserved"], 0, report)
                self.assertTrue(report["inventory_conserved"], report)

                item = saga.get_item("FLASH-DEAL-SKU")
                self.assertEqual(int(item["stock"]), 0)
                self.assertEqual(int(item["reserved"]), 0)

                # Test compensation restores stock and opens circuit breaker on repeated payment failures.
                saga.set_stock(sku="COMP-SKU", name="Compensate SKU", stock=4, price=50.0)
                fail_outcomes = []
                for i in range(4):
                    out = saga.execute_order_saga(
                        idempotency_key=f"comp-fail-{i}",
                        sku="COMP-SKU",
                        qty=1,
                        simulate_payment_fail=True,
                    )
                    self.assertEqual(out["saga"]["status"], "COMPENSATED", out)
                    fail_outcomes.append(out["saga"]["error_message"] or "")
                comp_item = saga.get_item("COMP-SKU")
                self.assertEqual(int(comp_item["stock"]), 4)
                self.assertEqual(int(comp_item["reserved"]), 0)
                self.assertEqual(breaker.state, "OPEN")
                self.assertIn("OPEN", fail_outcomes[-1])
            finally:
                db.close()

    def test_20_thread_token_bucket_bulkhead_and_circuit_breaker(self) -> None:
        clock = _ManualClock(500.0)
        limiter = TokenBucketLimiter(rate_per_sec=1.0, burst=5, clock=clock)
        barrier = threading.Barrier(20)

        def _hit(_idx: int) -> tuple[bool, float]:
            barrier.wait()
            return limiter.allow("client-ip")

        with ThreadPoolExecutor(max_workers=20) as ex:
            hits = list(ex.map(_hit, range(20)))
        allowed = [h for h in hits if h[0]]
        denied = [h for h in hits if not h[0]]
        self.assertEqual(len(allowed), 5)
        self.assertEqual(len(denied), 15)
        self.assertTrue(all(ra > 0.0 for _ok, ra in denied))

        # Advancing clock refills tokens deterministically.
        clock.advance(2.0)
        self.assertTrue(limiter.allow("client-ip")[0])
        self.assertTrue(limiter.allow("client-ip")[0])
        self.assertFalse(limiter.allow("client-ip")[0])

        # Bulkhead under 20 concurrent threads with max_concurrent=4.
        bh = Bulkhead(4, name="test-bh")
        bh_barrier = threading.Barrier(20)
        release = threading.Event()
        accepted_ready = threading.Semaphore(0)

        def _bh_worker(_idx: int) -> str:
            bh_barrier.wait()
            try:
                with bh.acquire(timeout_s=0.0):
                    accepted_ready.release()
                    release.wait(timeout=2.0)
                    return "ACCEPTED"
            except BulkheadFullError:
                return "REJECTED"

        with ThreadPoolExecutor(max_workers=20) as ex:
            futs = [ex.submit(_bh_worker, i) for i in range(20)]
            for _ in range(4):
                self.assertTrue(accepted_ready.acquire(timeout=2.0))
            time.sleep(0.05)
            release.set()
            bh_res = [f.result() for f in futs]

        self.assertEqual(bh_res.count("ACCEPTED"), 4)
        self.assertEqual(bh_res.count("REJECTED"), 16)
        stats = bh.stats()
        self.assertEqual(stats["peak_active"], 4)
        self.assertEqual(stats["active"], 0)
        self.assertEqual(stats["accepted"], 4)
        self.assertEqual(stats["rejected"], 16)

        # CircuitBreaker transitions: CLOSED -> OPEN -> HALF_OPEN -> OPEN -> HALF_OPEN -> CLOSED
        cb_clock = _ManualClock(100.0)
        transitions: list[tuple[str, str]] = []
        cb = CircuitBreaker(
            "demo",
            failure_threshold=2,
            recovery_timeout_s=10.0,
            half_open_max_calls=1,
            half_open_success_threshold=1,
            on_state_change=lambda _n, old, new: transitions.append((old, new)),
            clock=cb_clock,
        )
        self.assertEqual(cb.state, "CLOSED")
        cb.record_failure()
        self.assertEqual(cb.state, "CLOSED")
        cb.record_failure()
        self.assertEqual(cb.state, "OPEN")
        with self.assertRaises(CircuitBreakerOpenError):
            cb.before_call()

        cb_clock.advance(10.0)
        cb.before_call()  # acquires the single HALF_OPEN probe slot
        self.assertEqual(cb.state, "HALF_OPEN")
        with self.assertRaises(CircuitBreakerOpenError):
            cb.before_call()  # second concurrent probe rejected
        cb.record_failure()
        self.assertEqual(cb.state, "OPEN")

        cb_clock.advance(10.0)
        cb.before_call()
        cb.record_success()
        self.assertEqual(cb.state, "CLOSED")
        self.assertEqual(
            transitions,
            [
                ("CLOSED", "OPEN"),
                ("OPEN", "HALF_OPEN"),
                ("HALF_OPEN", "OPEN"),
                ("OPEN", "HALF_OPEN"),
                ("HALF_OPEN", "CLOSED"),
            ],
        )


class TestSCD2FuzzAndCorruption(unittest.TestCase):
    def test_200_transition_randomized_scd2_fuzz(self) -> None:
        rng = random.Random(20261218)
        db = SingularityDB(":memory:")
        try:
            eng = SCD2Engine(db, "dim_entity_scd2", mode="timestamp")
            keys = [f"ENT-{i:02d}" for i in range(8)]
            tenants = ["tenant_a", "tenant_b"]
            states = ["HEALTHY", "ALERTING", "REROUTING", "RECOVERED"]
            base_dt = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
            oracle: dict[tuple[str, str], list[tuple[str, str, str]]] = {}

            for step in range(200):
                eff = (base_dt + timedelta(seconds=step * 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
                tk = (rng.choice(tenants), rng.choice(keys))
                tenant_id, key = tk
                st = rng.choice(states)
                attrs = {"step_bucket": step % 5, "zone": rng.choice(["north", "south"])}
                history = oracle.setdefault(tk, [])

                if history and rng.random() < 0.15:
                    # Repeat current state+attrs -> must be 'unchanged'
                    last_from, last_to, last_sig = history[-1]
                    if last_to == OPEN_END_TS:
                        last_st, last_bkt, last_zone = last_sig.split("|")
                        outcome = eng.upsert(
                            key,
                            last_st,
                            {"step_bucket": int(last_bkt), "zone": last_zone},
                            eff,
                            tenant_id=tenant_id,
                        )
                        self.assertEqual(outcome, "unchanged")
                        continue

                outcome = eng.upsert(key, st, attrs, eff, tenant_id=tenant_id)
                sig = f"{st}|{attrs['step_bucket']}|{attrs['zone']}"
                if not history:
                    self.assertEqual(outcome, "inserted")
                    history.append((eff, OPEN_END_TS, sig))
                else:
                    last_from, last_to, last_sig = history[-1]
                    if last_sig == sig:
                        self.assertEqual(outcome, "unchanged")
                    else:
                        self.assertEqual(outcome, "updated")
                        history[-1] = (last_from, eff, last_sig)
                        history.append((eff, OPEN_END_TS, sig))

            rep = eng.audit(allow_gaps=False)
            self.assertTrue(rep.is_valid, rep.to_dict())
            self.assertEqual(rep.overlapping_intervals, 0)
            self.assertEqual(rep.multiple_current_keys, 0)
            self.assertEqual(rep.invalid_intervals, 0)
            self.assertEqual(rep.open_flag_mismatches, 0)
            self.assertEqual(rep.history_gaps, 0)

            # Spot-check point-in-time as_of() parity against oracle across 30 random timestamps.
            for _ in range(30):
                sec = rng.randint(0, 199 * 10 + 20)
                qts = (base_dt + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
                rows = eng.as_of(qts)
                actual = {(r["tenant_id"], r["entity_key"]): r["state"] for r in rows}
                expected = {}
                for tk, hist in oracle.items():
                    for vf, vt, sig in hist:
                        if vf <= qts < vt:
                            expected[tk] = sig.split("|")[0]
                self.assertEqual(actual, expected, f"Mismatch at {qts}")
        finally:
            db.close()

    def test_corrupted_scd2_table_detection_probe(self) -> None:
        db = SingularityDB(":memory:")
        try:
            # Scratch table without CHECK/unique indexes to prove audit_scd2_table detects every defect.
            db.execute_script(
                """
                CREATE TABLE dim_corrupt_probe (
                    sk INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    entity_key TEXT NOT NULL,
                    state TEXT NOT NULL,
                    attrs_json TEXT NOT NULL DEFAULT '{}',
                    row_hash TEXT NOT NULL,
                    valid_from TEXT NOT NULL,
                    valid_to TEXT NOT NULL,
                    is_current INTEGER NOT NULL
                );
                INSERT INTO dim_corrupt_probe (tenant_id, entity_key, state, row_hash, valid_from, valid_to, is_current)
                VALUES
                  -- overlapping pair & multi-current
                  ('t1', 'K1', 'A', 'h1', '2026-01-01T00:00:00Z', '2026-01-01T00:10:00Z', 1),
                  ('t1', 'K1', 'B', 'h2', '2026-01-01T00:05:00Z', '9999-12-31T23:59:59Z', 1),
                  -- invalid interval (valid_from >= valid_to)
                  ('t1', 'K2', 'A', 'h3', '2026-01-01T00:10:00Z', '2026-01-01T00:05:00Z', 0),
                  -- open sentinel mismatch (is_current=0 with open valid_to)
                  ('t1', 'K3', 'A', 'h4', '2026-01-01T00:00:00Z', '9999-12-31T23:59:59Z', 0),
                  -- history gap
                  ('t1', 'K4', 'A', 'h5', '2026-01-01T00:00:00Z', '2026-01-01T00:05:00Z', 0),
                  ('t1', 'K4', 'B', 'h6', '2026-01-01T00:10:00Z', '9999-12-31T23:59:59Z', 1);
                """
            )
            rep = audit_scd2_table(db, "dim_corrupt_probe", "entity_key", OPEN_END_TS)
            self.assertFalse(rep.is_valid)
            self.assertGreaterEqual(rep.overlapping_intervals, 1)
            self.assertGreaterEqual(rep.multiple_current_keys, 1)
            self.assertGreaterEqual(rep.invalid_intervals, 1)
            self.assertGreaterEqual(rep.open_flag_mismatches, 1)
            self.assertGreaterEqual(rep.history_gaps, 1)
        finally:
            db.close()


class TestSpatialIndexParity(unittest.TestCase):
    def test_60_randomized_uniform_grid_queries_exact_parity(self) -> None:
        rng = random.Random(998877)
        for label, cell_deg, lat_span, lon_span in (
            ("dense_city", 0.05, (30.4, 30.8), (114.1, 114.5)),
            ("sparse_global", 0.25, (-70.0, 70.0), (-170.0, 170.0)),
        ):
            idx = UniformGridSpatialIndex(cell_deg=cell_deg)
            pts: list[tuple[str, float, float]] = []
            for i in range(45):
                lat = rng.uniform(*lat_span)
                lon = rng.uniform(*lon_span)
                pid = f"{label}-{i:03d}"
                pts.append((pid, lat, lon))
                idx.insert(pid, lat, lon, {"i": i})

            for _ in range(30):
                qlat = rng.uniform(*lat_span)
                qlon = rng.uniform(*lon_span)
                k = rng.choice([1, 3, 5, 10])
                got = idx.k_nearest(qlat, qlon, k=k)
                expected = sorted(
                    ((haversine_m(qlat, qlon, la, lo), pid) for pid, la, lo in pts),
                    key=lambda item: (item[0], item[1]),
                )[:k]
                self.assertEqual(
                    [(g["id"], g["distance_m"]) for g in got],
                    [(pid, round(d, 2)) for d, pid in expected],
                    f"Parity mismatch in {label} query ({qlat}, {qlon}, k={k})",
                )


class TestRecommenderParityAndLeakage(unittest.TestCase):
    def test_numpy_vs_pure_python_parity_and_zero_leakage(self) -> None:
        db_py = SingularityDB(":memory:")
        db_np = SingularityDB(":memory:")
        try:
            rec_py = HybridRecommender(db_py, seed=42, use_numpy=False)
            rec_py.ensure_seeded()
            eval_py = rec_py.train_and_evaluate(top_k=5, force=True)

            # Zero-leakage check 1: user-level split must be strictly disjoint.
            train_users = {
                r["user_id"]
                for r in db_py.query_all("SELECT DISTINCT user_id FROM rec_interactions WHERE split = 'train'")
            }
            test_users = {
                r["user_id"]
                for r in db_py.query_all("SELECT DISTINCT user_id FROM rec_interactions WHERE split = 'test'")
            }
            self.assertTrue(train_users and test_users)
            self.assertEqual(train_users & test_users, set(), "Data leakage: user appears in both train and test!")

            # Zero-leakage check 2: popularity-only baseline should stay un-inflated (~0.5 AUC).
            pop_auc = float(eval_py["metrics"]["popularity_baseline"]["auc"])
            lr_auc = float(eval_py["metrics"]["lr_ranker"]["auc"])
            self.assertGreater(lr_auc, 0.70)
            self.assertLess(pop_auc, 0.65)
            guard_note = eval_py["dataset"]["leakage_guard"]
            self.assertIn("user_level_70_30_split", guard_note)
            self.assertIn("train_only_popularity", guard_note)
            self.assertIn("LOO_self_label_subtraction", guard_note)

            if not HAS_NUMPY:
                self.skipTest("NumPy not installed; pure-Python path verified")

            rec_np = HybridRecommender(db_np, seed=42, use_numpy=True)
            rec_np.ensure_seeded()
            eval_np = rec_np.train_and_evaluate(top_k=5, force=True)

            self.assertEqual(eval_py["metrics"]["lr_ranker"], eval_np["metrics"]["lr_ranker"])
            self.assertEqual(eval_py["metrics"]["tfidf_baseline"], eval_np["metrics"]["tfidf_baseline"])
            self.assertEqual(eval_py["metrics"]["popularity_baseline"], eval_np["metrics"]["popularity_baseline"])
            sample_user = sorted(test_users)[0]
            out_py = dict(rec_py.recommend(user_id=sample_user, top_k=5))
            out_np = dict(rec_np.recommend(user_id=sample_user, top_k=5))
            self.assertEqual(out_py.pop("backend"), "pure_python")
            self.assertEqual(out_np.pop("backend"), "numpy")
            self.assertEqual(out_py, out_np)
        finally:
            db_py.close()
            db_np.close()


if __name__ == "__main__":
    unittest.main()
