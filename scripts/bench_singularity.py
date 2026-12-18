"""Honest single-host micro- and pipeline-benchmarks for Singularity OS.

All numbers reflect a single local machine with SQLite WAL (NOT distributed
cluster SLAs or hardware-in-the-loop timings). Writes JSON results to
``var/bench_results.json`` (gitignored) and prints a crisp Markdown table.
"""

from __future__ import annotations

import argparse
import concurrent.futures
from datetime import datetime, timezone
import http.client
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from singularity import __version__  # noqa: E402
from singularity.kernel import (  # noqa: E402
    PIIScrubber,
    SCD2Engine,
    SingularityDB,
    TokenBucketLimiter,
    Tracer,
    TransactionalOutbox,
    decode_jwt,
    encode_jwt,
)
from singularity.lakehouse import (  # noqa: E402
    InventorySagaService,
    LakehousePipeline,
    generate_truck_telemetry,
)
from singularity.web.server import create_server  # noqa: E402

SAMPLE_PII_TEXT = (
    "Incident on TRUCK-007: driver phone 138" + "0013" + "8000, "
    "email ops-demo" + "@example.invalid, "
    "id 110101" + "19900101" + "1234, "
    "key sk-" + "DEMO00FAKE00KEY00123456"
)


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * (p / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def _summarize_latencies(
    name: str,
    latencies_ms: list[float],
    elapsed_s: float,
    *,
    unit: str = "ops/s",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    s = sorted(latencies_ms)
    n = len(s)
    rate = (n / elapsed_s) if elapsed_s > 0 else 0.0
    row: dict[str, Any] = {
        "benchmark": name,
        "count": n,
        "elapsed_ms": round(elapsed_s * 1000.0, 2),
        "throughput": round(rate, 1),
        "unit": unit,
        "p50_ms": round(_pct(s, 50.0), 4),
        "p95_ms": round(_pct(s, 95.0), 4),
        "p99_ms": round(_pct(s, 99.0), 4),
    }
    if extra:
        row.update(extra)
    return row


def _time_loop(name: str, n: int, fn: Callable[[int], Any], *, unit: str = "ops/s") -> dict[str, Any]:
    lats: list[float] = []
    t0 = time.perf_counter()
    for i in range(n):
        s = time.perf_counter()
        fn(i)
        lats.append((time.perf_counter() - s) * 1000.0)
    elapsed = time.perf_counter() - t0
    return _summarize_latencies(name, lats, elapsed, unit=unit)


def _bench_micro() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    limiter = TokenBucketLimiter(rate_per_sec=1_000_000.0, burst=1_000_000)
    rows.append(_time_loop("token_bucket", 10_000, lambda i: limiter.allow(f"k{i % 16}")))

    tracer = Tracer("bench-svc", max_spans=256)

    def _do_span(i: int) -> None:
        with tracer.span("op.work", attributes={"idx": i}):
            pass

    rows.append(_time_loop("trace_span", 5_000, _do_span))

    scrubber = PIIScrubber()
    rows.append(_time_loop("pii_scrub", 2_000, lambda _: scrubber.scrub(SAMPLE_PII_TEXT)))

    secret = "bench-jwt-secret-key-only-for-local-benchmark"
    now_ts = int(time.time())
    base_claims = {
        "sub": "u-bench",
        "tenant_id": "tenant_a",
        "roles": ["platform_admin"],
        "typ": "access",
        "iat": now_ts,
        "exp": now_ts + 3600,
    }

    def _do_jwt(_: int) -> None:
        tok = encode_jwt(base_claims, secret)
        decode_jwt(tok, secret, expected_type="access")

    rows.append(_time_loop("jwt_sign_verify", 2_000, _do_jwt))
    return rows


def _bench_wal_storage(tmp_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    # 1. SCD2 upsert on WAL file DB
    scd2_db = SingularityDB(tmp_dir / "bench_scd2.db")
    try:
        eng = SCD2Engine(scd2_db, "dim_entity_scd2", init_table=True)
        base_epoch = 1_796_083_200

        def _do_scd2(i: int) -> None:
            ts_str = datetime.fromtimestamp(base_epoch + i, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            state = "HEALTHY" if i % 2 == 0 else "ALERTING"
            eng.upsert(f"ASSET-{i % 10:02d}", state, {"seq": i}, ts_str)

        rows.append(_time_loop("scd2_upsert", 500, _do_scd2))
    finally:
        scd2_db.close()

    # 2. Outbox enqueue -> claim -> mark_delivered cycle on WAL file DB
    ob_db = SingularityDB(tmp_dir / "bench_outbox.db")
    try:
        outbox = TransactionalOutbox(ob_db)
        now_t = time.time()

        def _do_outbox(i: int) -> None:
            enq = outbox.enqueue(
                aggregate_type="order",
                aggregate_id=f"ord-{i}",
                event_type="order.created",
                idempotency_key=f"bench-ob-{i}",
                payload={"idx": i},
                now=now_t,
            )
            claimed = outbox.claim_batch("bench-w", limit=1, now=now_t)
            if claimed:
                outbox.mark_delivered(enq["event"]["event_id"], "bench-w", now=now_t)

        rows.append(_time_loop("outbox_enq_claim_ack", 400, _do_outbox, unit="cycles/s"))
    finally:
        ob_db.close()

    # 3. Telemetry E2E WAL ingest (360 realistic events)
    tel_db = SingularityDB(tmp_dir / "bench_telemetry.db")
    try:
        pipeline = LakehousePipeline(tel_db)
        events = generate_truck_telemetry(seed=42, num_trucks=6, steps=60)
        t0 = time.perf_counter()
        res = pipeline.ingest_telemetry(events, tenant_id="default", escalate_orders=False, check_geofences=True)
        elapsed = time.perf_counter() - t0
        lat_info = (res.get("latency_ms") or {}) if isinstance(res, dict) else {}
        alerts_cnt = len(pipeline.list_alerts(limit=500))
        rows.append(
            {
                "benchmark": "telemetry_e2e_wal_ingest",
                "count": len(events),
                "elapsed_ms": round(elapsed * 1000.0, 2),
                "throughput": round(len(events) / elapsed, 1) if elapsed > 0 else 0.0,
                "unit": "events/s",
                "p50_ms": round(float(lat_info.get("p50", 0.0)), 4),
                "p95_ms": round(float(lat_info.get("p95", 0.0)), 4),
                "p99_ms": round(float(lat_info.get("p99", 0.0)), 4),
                "alerts_emitted": alerts_cnt,
            }
        )
    finally:
        tel_db.close()

    return rows


def _bench_http_concurrency(tmp_dir: Path) -> dict[str, Any]:
    server, ctx = create_server(
        host="127.0.0.1",
        port=0,
        db_path=tmp_dir / "bench_http.db",
        seed_demo=True,
        rate_limit_rps=100_000.0,
        rate_limit_burst=200_000,
        quiet=True,
    )
    port = server.server_port
    ctx.lakehouse.seed_demo(tenant_id="default", seed=42)
    ctx.inject_and_diagnose("blocked_corridor", auto_diagnose=False, actor="bench")
    tokens = ctx.auth.authenticate("platform_admin", "AdminDemo#2026!")
    auth_header = f"Bearer {tokens.access_token}"

    t_srv = threading.Thread(target=server.serve_forever, daemon=True)
    t_srv.start()

    routes = [
        "/health",
        "/api/overview",
        "/api/twin/state",
        "/api/lakehouse/alerts",
        "/api/lakehouse/scd2",
        "/api/brain/kg",
        "/api/truth/ledger",
        "/api/mcp/tools",
    ]
    total_reqs = 160
    threads = 8
    lats: list[float] = []
    errors: list[str] = []
    lock = threading.Lock()

    def _hit(idx: int) -> None:
        path = routes[idx % len(routes)]
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            conn.request(
                "GET",
                path,
                headers={"Authorization": auth_header, "Connection": "close"},
            )
            resp = conn.getresponse()
            _ = resp.read()
            dt = (time.perf_counter() - t0) * 1000.0
            with lock:
                lats.append(dt)
                if resp.status != 200:
                    errors.append(f"{path}:{resp.status}")
        except Exception as exc:
            with lock:
                errors.append(f"{path}:{type(exc).__name__}:{exc}")
        finally:
            conn.close()

    try:
        # Brief warm-up
        _hit(0)
        lats.clear()
        errors.clear()

        wall0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            list(ex.map(_hit, range(total_reqs)))
        wall = time.perf_counter() - wall0
        return _summarize_latencies(
            "http_8thread_concurrency",
            lats,
            wall,
            unit="req/s",
            extra={"threads": threads, "routes": len(routes), "errors": len(errors)},
        )
    finally:
        server.shutdown()
        server.server_close()
        t_srv.join(timeout=2.0)
        ctx.close()


def _bench_saga_flash_sale(tmp_dir: Path, rounds: int = 5) -> dict[str, Any]:
    db = SingularityDB(tmp_dir / "bench_saga.db")
    try:
        saga = InventorySagaService(db)
        lats: list[float] = []
        confirmed_total = 0
        oos_total = 0
        oversold_total = 0
        t0 = time.perf_counter()
        for r in range(rounds):
            s = time.perf_counter()
            res = saga.run_flash_sale_race(
                sku=f"BENCH-FLASH-{r}",
                initial_stock=5,
                threads=20,
                run_tag=f"bench-r{r}",
            )
            lats.append((time.perf_counter() - s) * 1000.0)
            confirmed_total += int(res.get("confirmed", 0) or 0)
            oos_total += int(res.get("failed_out_of_stock", 0) or 0)
            oversold_total += int(res.get("oversold", 0) or 0)
        elapsed = time.perf_counter() - t0
        return _summarize_latencies(
            "flash_sale_saga_20t_5stock",
            lats,
            elapsed,
            unit="races/s",
            extra={
                "rounds": rounds,
                "threads_per_race": 20,
                "stock_per_race": 5,
                "confirmed_total": confirmed_total,
                "oos_total": oos_total,
                "oversold_total": oversold_total,
            },
        )
    finally:
        db.close()


def run_benchmarks(out_path: Path | None = None) -> dict[str, Any]:
    """Execute all honest single-host benchmarks and optionally persist JSON."""
    with tempfile.TemporaryDirectory(prefix="singularity_bench_") as tmp:
        tmp_dir = Path(tmp)
        rows = _bench_micro()
        rows.extend(_bench_wal_storage(tmp_dir))
        http_row = _bench_http_concurrency(tmp_dir)
        rows.append(http_row)
        saga_row = _bench_saga_flash_sale(tmp_dir, rounds=5)
        rows.append(saga_row)

    ok = bool(http_row.get("errors", 0) == 0 and saga_row.get("oversold_total", 0) == 0)
    results: dict[str, Any] = {
        "ok": ok,
        "version": __version__,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Single-host synthetic benchmark using local SQLite WAL and stdlib "
            "ThreadingHTTPServer; NOT a distributed cluster SLA."
        ),
        "host": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
            "cpu_count": os.cpu_count(),
        },
        "benchmarks": rows,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return results


def render_markdown_table(results: dict[str, Any]) -> str:
    h = results["host"]
    lines = [
        f"### Singularity OS v{results['version']} Single-Host Benchmark",
        "",
        f"> Python `{h['python_version']}` · SQLite `{h['sqlite_version']}` · "
        f"CPU `{h['cpu_count']}` · `{h['platform']}`",
        "> **Scope**: Local single-host synthetic workload (WAL SQLite + stdlib HTTP), NOT a distributed SLA.",
        "",
        "| Benchmark | Count | Elapsed (ms) | Throughput | p50 (ms) | p95 (ms) | p99 (ms) | Notes |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for r in results["benchmarks"]:
        notes: list[str] = []
        if "errors" in r:
            notes.append(f"threads={r['threads']}, routes={r['routes']}, errors={r['errors']}")
        if "oversold_total" in r:
            notes.append(
                f"confirmed={r['confirmed_total']}/{r['rounds'] * r['stock_per_race']}, "
                f"oos={r['oos_total']}, oversold={r['oversold_total']}"
            )
        if "alerts_emitted" in r:
            notes.append(f"alerts={r['alerts_emitted']}")
        lines.append(
            f"| `{r['benchmark']}` | {r['count']} | {r['elapsed_ms']:.2f} | "
            f"{r['throughput']:.1f} {r['unit']} | {r['p50_ms']:.4f} | "
            f"{r['p95_ms']:.4f} | {r['p99_ms']:.4f} | {'; '.join(notes) or '-'} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = argparse.ArgumentParser(description="Singularity OS single-host benchmark suite")
    parser.add_argument(
        "--out",
        default="var/bench_results.json",
        help="Path to write JSON benchmark report (default: var/bench_results.json)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown table")
    args = parser.parse_args(argv)
    results = run_benchmarks(out_path=Path(args.out))
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(render_markdown_table(results))
        print(f"\nSaved JSON: {Path(args.out).resolve()}")
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
