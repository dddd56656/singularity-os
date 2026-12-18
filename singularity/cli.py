"""Unified CLI for Singularity OS.

Subcommands:
- ``demo``        : One-command full end-to-end closed-loop demonstration
- ``serve``       : Start the HTTP gateway + Zero-CDN 6-tab Command Theater
- ``mcp-stdio``   : Start the BOM-safe MCP JSON-RPC 2.0 stdio server (14 tools)
- ``truth-audit`` : Run Truth-Gate bundle verification or 9-check self-certification
- ``scd2-audit``  : Audit SCD2 temporal integrity across all dimension tables
- ``bench``       : Run honest single-host micro- and pipeline-benchmarks
- ``ros2-ingest`` : Normalize and ingest a ROS 2 status or mock-demo JSON packet
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import time
from typing import Any

from singularity import __version__
from singularity.brain import (
    WorkflowDefinition,
    create_synthetic_pdf,
    run_flaky_stream_demo,
)
from singularity.kernel import SingularityDB
from singularity.kernel.scd2 import OPEN_END_DATE, OPEN_END_TS, audit_scd2_table
from singularity.lakehouse import generate_truck_telemetry
from singularity.truth import (
    TruthGate,
    render_markdown_certificate,
    render_self_certificate_md,
    run_bundle,
)
from singularity.twin.chaos import CHAOS_FAULT_TYPES
from singularity.twin.ros2_packet import (
    ingest_ros2_packet_to_db,
    normalize_mock_demo_report,
    normalize_ros2_status,
)
from singularity.web.app import SingularityContext

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ensure_parent_dir(db_path: str) -> None:
    if db_path and db_path != ":memory:":
        Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _json_dump(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False, default=str)


def _write_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json_dump(data) + "\n", encoding="utf-8")
    return path


def _load_ros2_adapter() -> Any | None:
    adapter_path = REPO_ROOT / "ros2_bridge" / "singularity_ros2_adapter.py"
    if not adapter_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("singularity_ros2_adapter", adapter_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("singularity_ros2_adapter", mod)
    spec.loader.exec_module(mod)
    return mod


def _load_bench_module() -> Any:
    bench_path = REPO_ROOT / "scripts" / "bench_singularity.py"
    if not bench_path.is_file():
        raise FileNotFoundError(f"Benchmark script not found at {bench_path}")
    spec = importlib.util.spec_from_file_location("bench_singularity", bench_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load benchmark module from {bench_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bench_singularity"] = mod
    spec.loader.exec_module(mod)
    return mod


def _synthetic_ros2_mock_report() -> dict[str, Any]:
    """Build a compact deterministic patrol_bot mock report for fast adapter verification."""
    return {
        "overall_pass": True,
        "patrol_mission": {
            "completed": True,
            "final_state": "RETURNED_HOME",
            "waypoints_visited": 4,
            "waypoints_total": 4,
            "expected_beacons": ["red", "green", "yellow", "blue"],
            "detected_beacons": ["red", "green", "yellow", "blue"],
            "collisions": 0,
            "min_clearance_m": 0.28,
            "min_front_lidar_m": 0.42,
            "home_error_m": 0.06,
            "total_distance_m": 18.4,
            "sim_elapsed_sec": 34.5,
            "camera_frames_processed": 120,
            "final_pose": {"x": -3.2, "y": -2.1, "yaw": 0.0},
            "events_tail": [
                "t=0.0s:mission_start",
                "t=8.2s:arrived_wp_0",
                "t=16.5s:arrived_wp_1",
                "t=25.1s:arrived_wp_2",
                "t=34.5s:returned_home",
            ],
        },
        "safety_watchdog": {
            "mux_winner_all_active": "teleop",
            "timeout_stopped": True,
            "forward_blocked_on_obstacle": True,
            "reverse_allowed_when_blocked": True,
        },
        "visual_servoing": {
            "converged": True,
            "target_loss_stopped": True,
        },
    }


def _seed_demo_orders(ctx: SingularityContext, tenant_id: str = "default") -> int:
    created = 0
    for truck_id in ("TRUCK-002", "TRUCK-003", "TRUCK-004", "TRUCK-006"):
        res = ctx.lakehouse.create_order(
            idempotency_key=f"cli-demo-order:{tenant_id}:{truck_id}",
            sku="COLD-VAX-500",
            qty=2,
            amount=516.0,
            customer_id="cust_demo",
            tenant_id=tenant_id,
            assigned_asset_id=truck_id,
            actor="cli-demo",
        )
        if not res["deduplicated"]:
            created += 1
            ctx.lakehouse.transition_order(
                res["order"]["order_id"],
                "PROCESSING",
                actor="cli-demo",
                tenant_id=tenant_id,
                expected_version=1,
                reason="dispatched_to_fleet",
            )
    return created


def _run_outbox_dlq_cycle(ctx: SingularityContext) -> dict[str, Any]:
    """Drive real outbox events into DLQ via simulated 503s, replay, and deliver all."""
    now_t = time.time() + 10.0
    total_retried = 0
    total_dlq = 0
    for _ in range(5):
        res = ctx.lakehouse.dispatch_outbox(
            worker_id="cli-demo-flaky",
            limit=4,
            now=now_t,
            simulate_flaky=True,
            fail_count=4,
        )
        total_retried += int(res["retried"])
        total_dlq += int(res["dead_lettered"])
        if ctx.outbox.stats()["dead_letter"] >= 1:
            break
        now_t += 120.0

    dlq_before_replay = int(ctx.outbox.stats()["dead_letter"])
    replayed = ctx.lakehouse.replay_dead_letter(actor="cli-demo")
    now_t += 5.0

    delivered_total = 0
    skipped_dup = 0
    for _ in range(8):
        res = ctx.lakehouse.dispatch_outbox(worker_id="cli-demo-worker", limit=200, now=now_t)
        delivered_total += int(res["delivered"])
        skipped_dup += int(res["skipped_duplicate"])
        if res["claimed"] == 0:
            break
        now_t += 1.0

    final_stats = ctx.outbox.stats()
    return {
        "retried_attempts": total_retried,
        "dead_lettered_observed": max(total_dlq, dlq_before_replay),
        "replayed_from_dlq": int(replayed["replayed"]),
        "delivered_total": delivered_total,
        "skipped_duplicate": skipped_dup,
        "final_stats": final_stats,
    }


def _scan_raw_pii_leaks(ctx: SingularityContext) -> int:
    leaks = 0
    for row in ctx.db.query_all("SELECT scrubbed_detail FROM incidents"):
        detail = str(row.get("scrubbed_detail") or "")
        if detail and ctx.pii_scrubber.has_pii(detail):
            leaks += 1
    for row in ctx.db.query_all("SELECT answer FROM react_runs"):
        ans = str(row.get("answer") or "")
        if ans and ctx.pii_scrubber.has_pii(ans):
            leaks += 1
    return leaks


def _run_cross_module_dag_and_webhooks(ctx: SingularityContext, out_dir: Path) -> dict[str, Any]:
    ctx.orchestrator.output_dir = out_dir / "workflows"
    dag = WorkflowDefinition.from_dict(
        {
            "id": "wf_cli_cross_domain",
            "name": "CLI Cross-Domain Closed-Loop DAG",
            "description": "Lakehouse SCD2 + GIS -> Knowledge RAG -> Router Brief -> PPTX/Email dry-run",
            "nodes": [
                {"id": "scd2", "type": "lakehouse_call", "config": {"operation": "scd2_audit"}},
                {
                    "id": "gis",
                    "type": "lakehouse_call",
                    "config": {"operation": "gis_nearest", "args": {"lat": 31.23, "lon": 121.47, "k": 3}},
                },
                {
                    "id": "rag",
                    "type": "rag_query",
                    "depends_on": ["scd2", "gis"],
                    "config": {"query": "blocked corridor reroute A* safety watchdog", "top_k": 3},
                },
                {
                    "id": "brief",
                    "type": "router_llm",
                    "depends_on": ["rag"],
                    "config": {"prompt": "Summarize operational readiness: {{steps.rag.context_text}}"},
                },
                {
                    "id": "notify",
                    "type": "email_deliver",
                    "depends_on": ["brief"],
                    "config": {"subject": "[Singularity] CLI Demo Closed Loop", "body": "{{steps.brief.text}}"},
                },
            ],
        }
    )
    wf_run = ctx.orchestrator.run_workflow(dag, trigger="cli_demo")

    now_sec = int(time.time())
    # HMAC-SHA256 webhook: valid -> 200, replay same nonce -> 401, tampered sig -> 401
    hmac_payload = json.dumps(
        {
            "header": {"event_id": "evt-cli-hmac-01", "event_type": "aftersales.triage"},
            "event": {"query": "unused item return within 7 days", "days_since_delivery": 3},
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    ts_h = str(now_sec)
    nc_h = "cli-hmac-nonce-01"
    sig_h = ctx.orchestrator.sign_webhook(hmac_payload, ts_h, nc_h, mode="hmac_sha256")
    hmac_hdrs = {
        "Content-Type": "application/json",
        "X-Timestamp": ts_h,
        "X-Nonce": nc_h,
        "X-Signature": sig_h,
        "X-Idempotency-Key": "idem-cli-hmac-01",
    }
    hmac_ok = ctx.orchestrator.handle_webhook(hmac_payload, hmac_hdrs, mode="hmac_sha256", now_ts=float(now_sec))
    hmac_replay = ctx.orchestrator.handle_webhook(hmac_payload, hmac_hdrs, mode="hmac_sha256", now_ts=float(now_sec))
    hmac_bad = ctx.orchestrator.handle_webhook(
        hmac_payload,
        {**hmac_hdrs, "X-Nonce": "cli-hmac-nonce-bad", "X-Signature": "0" * 64},
        mode="hmac_sha256",
        now_ts=float(now_sec),
    )

    # Feishu Event v2 webhook: valid -> 200, replay same nonce -> 401
    fs_payload = json.dumps(
        {
            "header": {"event_id": "evt-cli-feishu-01", "event_type": "im.message.receive_v1"},
            "event": {"query": "order damaged exchange request", "days_since_delivery": 2},
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    ts_f = str(now_sec)
    nc_f = "cli-feishu-nonce-01"
    sig_f = ctx.orchestrator.sign_webhook(fs_payload, ts_f, nc_f, mode="feishu_v2")
    fs_hdrs = {
        "Content-Type": "application/json",
        "X-Lark-Request-Timestamp": ts_f,
        "X-Lark-Request-Nonce": nc_f,
        "X-Lark-Signature": sig_f,
        "X-Idempotency-Key": "idem-cli-feishu-01",
    }
    fs_ok = ctx.orchestrator.handle_webhook(fs_payload, fs_hdrs, mode="feishu_v2", now_ts=float(now_sec))
    fs_replay = ctx.orchestrator.handle_webhook(fs_payload, fs_hdrs, mode="feishu_v2", now_ts=float(now_sec))

    # Flaky TCP stream collector recovery proof
    tcp_demo = run_flaky_stream_demo(drop_after_frames=2, total_drops=1, wait_frames=6, timeout_sec=3.0)

    return {
        "dag_workflow_id": dag.id,
        "dag_run_id": wf_run["run_id"],
        "dag_status": wf_run["status"],
        "dag_steps": len(wf_run["steps"]),
        "dag_layers": len(wf_run["layers"]),
        "dag_duration_ms": round(float(wf_run["duration_ms"]), 2),
        "webhook_hmac": {
            "valid_status": hmac_ok["http_status"],
            "valid_accepted": hmac_ok["accepted"],
            "replay_status": hmac_replay["http_status"],
            "replay_reason": hmac_replay["reason"],
            "bad_sig_status": hmac_bad["http_status"],
        },
        "webhook_feishu_v2": {
            "valid_status": fs_ok["http_status"],
            "valid_accepted": fs_ok["accepted"],
            "replay_status": fs_replay["http_status"],
            "replay_reason": fs_replay["reason"],
        },
        "flaky_tcp_collector": {
            "recovered": bool(tcp_demo.get("recovered")),
            "reconnect_count": int(tcp_demo.get("reconnect_count", 0)),
            "frames_received": int(tcp_demo.get("frames_received", 0)),
            "server_drops_executed": int(tcp_demo.get("server_drops_executed", 0)),
        },
    }


def run_demo(out_dir: Path) -> dict[str, Any]:
    """Execute the full one-command closed-loop Singularity OS demonstration."""
    t_start = time.perf_counter()
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "singularity_demo.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()

    ctx = SingularityContext(db_path=db_path, seed_demo=True, auto_seed_world=True)
    try:
        # 1. FacilityTwin: inject all 8 chaos faults -> ReAct diagnose -> execute remediation
        chaos_records: list[dict[str, Any]] = []
        saga_from_chaos: dict[str, Any] | None = None
        for ft in CHAOS_FAULT_TYPES:
            res = ctx.inject_and_diagnose(ft, auto_diagnose=True, actor="cli_demo")
            diag = res.get("diagnosis") or {}
            action = str(diag.get("recommended_action") or res["recommended_action"])
            exec_res = ctx.twin.execute_action(
                res["incident_id"],
                action,
                confidence=float(diag.get("confidence", 0.92)),
                approved=True,
                actor="cli_demo_autopilot",
                trace_id=res.get("trace_id", ""),
            )
            if ft == "flash_sale_burst" and isinstance(res.get("saga_result"), dict):
                saga_from_chaos = res["saga_result"]
            chaos_records.append(
                {
                    "fault_type": ft,
                    "incident_id": res["incident_id"],
                    "action": exec_res["action"],
                    "incident_status": exec_res["incident_status"],
                    "pii_redacted": sum((res.get("pii_counts") or {}).values()),
                    "injection_detected": bool(res.get("injection_detected")),
                    "geofence_violation": bool(res.get("geofence_violation")),
                    "citations": len(diag.get("citations") or []),
                }
            )

        if saga_from_chaos is None:
            saga_from_chaos = ctx.saga.run_flash_sale_race(
                sku="DEMO-FLASH-CLI", initial_stock=5, threads=20, run_tag="cli-demo"
            )

        # 2. LakehousePipeline: orders -> 360 telemetry -> alerts -> Outbox/DLQ replay -> SCD2 -> RecSys
        orders_seeded = _seed_demo_orders(ctx, tenant_id="default")
        telemetry_events = generate_truck_telemetry(seed=42, num_trucks=6, steps=60)
        ingest_res = ctx.lakehouse.ingest_telemetry(
            telemetry_events,
            tenant_id="default",
            escalate_orders=True,
            check_geofences=True,
            actor="cli-demo",
        )
        shipments_res = ctx.lakehouse.seed_sample_shipments(tenant_id="default", actor="cli-demo")
        outbox_cycle = _run_outbox_dlq_cycle(ctx)
        lh_scd2 = ctx.lakehouse.audit_scd2()
        twin_scd2 = ctx.twin.scd2.audit().to_dict()
        escalated_orders = [
            o for o in ctx.lakehouse.list_orders(limit=50) if str(o.get("status")) == "DELAYED"
        ]
        rec_eval = ctx.get_rec_eval(k=5, force=True)
        lr_metrics = (rec_eval.get("metrics") or {}).get("lr_ranker") or {}

        # 3. KnowledgeEngine: synthetic 3-page PDF v1/v2 -> ingest -> diff -> KG export -> RAG 5-strategy bench
        pdf_v1 = create_synthetic_pdf(
            out_dir / "synthetic_sop_v1.pdf",
            [
                [
                    "Singularity OS Field SOP v1.0",
                    "Page 1: Corridor Obstacle Response",
                    "When blocked_corridor occurs, inflate dynamic obstacle map by 0.25m.",
                    "Execute REROUTE_ASTAR planner and keep clearance above 0.20m.",
                ],
                [
                    "Page 2: Battery and Sensor Watchdog",
                    "When battery_pct drops below 20.0 percent, execute RETURN_HOME to depot.",
                    "If sensor drift exceeds 0.25m, switch to THROTTLE_SAFE_MODE at 0.15m/s.",
                ],
                [
                    "Page 3: Resilience and Privacy Policy",
                    "CircuitBreaker opens after 3 consecutive HTTP 503 downstream failures.",
                    "PIIScrubber masks phone, email, China ID, card, and API keys before LLM calls.",
                ],
            ],
            title="Singularity OS Synthetic SOP v1",
        )
        pdf_v2 = create_synthetic_pdf(
            out_dir / "synthetic_sop_v2.pdf",
            [
                [
                    "Singularity OS Field SOP v2.0",
                    "Page 1: Corridor Obstacle Response",
                    "When blocked_corridor occurs, inflate dynamic obstacle map by 0.28m.",
                    "Execute REROUTE_ASTAR planner and verify zero path collisions.",
                ],
                [
                    "Page 2: Battery and Sensor Watchdog",
                    "When battery_pct drops below 20.0 percent, execute RETURN_HOME to GF-DEPOT.",
                    "If sensor drift exceeds 0.25m, switch to THROTTLE_SAFE_MODE and log SCD2.",
                ],
                [
                    "Page 3: Resilience, Privacy and Truth Gate",
                    "CircuitBreaker opens after 3 consecutive HTTP 503 failures and queues Outbox.",
                    "PIIScrubber masks all secrets before LLM calls; TruthGate stamps SHA-256 ledger.",
                ],
            ],
            title="Singularity OS Synthetic SOP v2",
        )
        doc_v1 = ctx.knowledge.ingest_file(pdf_v1, version=1)
        doc_v2 = ctx.knowledge.ingest_file(pdf_v2, version=2)
        doc_diff = ctx.knowledge.diff_docs(doc_v1["doc_id"], doc_v2["doc_id"])
        kg_export = ctx.knowledge.export_kg(out_dir=out_dir / "kg")
        rag_bench = ctx.knowledge.ablation_bench(top_k=3)
        (out_dir / "rag_ablation.md").write_text(rag_bench["markdown"], encoding="utf-8")

        # 4. IncidentCommander citation & PII leak audit
        total_citations = sum(r["citations"] for r in chaos_records)
        raw_pii_leaks = _scan_raw_pii_leaks(ctx)

        # 5. WorkflowOrchestrator DAG + HMAC/Feishu v2 webhooks + flaky TCP collector
        orchestration_summary = _run_cross_module_dag_and_webhooks(ctx, out_dir)

        # 6. CounterfactualReplay + postmortem.md + valid postmortem.pptx
        replay_res = ctx.twin.replay(rewind_tick=0, baseline_policy="all_guardrails_off")
        postmortem_md = ctx.twin.postmortem_md(rewind_tick=0, baseline_policy="all_guardrails_off")
        pm_md_path = out_dir / "postmortem.md"
        pm_md_path.write_text(postmortem_md, encoding="utf-8")
        pptx_bytes, pptx_val = ctx.build_postmortem_pptx(
            rewind_tick=0, baseline_policy="all_guardrails_off"
        )
        pm_pptx_path = out_dir / "postmortem.pptx"
        pm_pptx_path.write_bytes(pptx_bytes)

        # 7. TruthGate: honest -> VERIFIED, slop -> BLOCKED, tamper caught, self_certify stamped
        honest_rep = ctx.truth_gate.audit_honest()
        slop_rep = ctx.truth_gate.audit_slop()
        tamper_rep = ctx.truth_gate.simulate_tamper()
        self_cert = ctx.self_certify(stamp_ledger=True)

        (out_dir / "honest_certificate.md").write_text(
            render_markdown_certificate(honest_rep), encoding="utf-8"
        )
        (out_dir / "slop_certificate.md").write_text(
            render_markdown_certificate(slop_rep), encoding="utf-8"
        )
        (out_dir / "self_certificate.md").write_text(
            render_self_certificate_md(self_cert), encoding="utf-8"
        )
        _write_json(out_dir / "self_certificate.json", self_cert.to_dict())

        # 8. Optional ROS 2 singularity_ros2_adapter packet ingest check (synthetic mock packet)
        ros2_summary: dict[str, Any]
        adapter = _load_ros2_adapter()
        if adapter is None:
            ros2_summary = {"status": "skipped", "reason": "ros2_bridge/singularity_ros2_adapter.py not found"}
        else:
            mock_report = _synthetic_ros2_mock_report()
            envelope = adapter.build_mock_report_envelope(
                mock_report,
                robot_id="patrol_bot_01",
                mission_id="msn-cli-demo-01",
                label="cli-synthetic-mock",
                scenario="canonical",
            )
            signed_pkt = adapter.sign_payload(
                envelope, "cli-demo-ros2-secret", signature_mode="hmac_sha256"
            )
            sig_ok, sig_reason = adapter.verify_signed_packet(
                signed_pkt.raw_body, signed_pkt.headers, "cli-demo-ros2-secret"
            )
            normalized = normalize_mock_demo_report(
                envelope["ros2_report"],
                run_id="cli-demo-ros2",
                mission_id="msn-cli-demo-01",
                entity_id="patrol_bot_01",
            )
            ingested = ingest_ros2_packet_to_db(ctx.db, normalized)
            ros2_summary = {
                "status": "ok" if sig_ok else "failed",
                "mode": "synthetic_mock_packet",
                "signature_verified": bool(sig_ok),
                "signature_reason": sig_reason,
                "has_rclpy": bool(getattr(adapter, "HAS_RCLPY", False)),
                **ingested,
            }

        scd2_all_valid = bool(lh_scd2["is_valid"] and twin_scd2["is_valid"])
        saga_confirmed = int(saga_from_chaos.get("confirmed", 0) or 0)
        saga_oversold = int(saga_from_chaos.get("oversold", 0) or 0)
        saga_oos = int(saga_from_chaos.get("failed_out_of_stock", 0) or 0)
        saga_compensated = int(saga_from_chaos.get("compensated", 0) or 0)
        elapsed_s = round(time.perf_counter() - t_start, 3)

        all_checks_ok = bool(
            len(chaos_records) == 8
            and saga_oversold == 0
            and scd2_all_valid
            and raw_pii_leaks == 0
            and orchestration_summary["dag_status"] == "SUCCEEDED"
            and orchestration_summary["webhook_hmac"]["valid_status"] == 200
            and orchestration_summary["webhook_hmac"]["replay_status"] == 401
            and orchestration_summary["webhook_feishu_v2"]["valid_status"] == 200
            and orchestration_summary["webhook_feishu_v2"]["replay_status"] == 401
            and orchestration_summary["flaky_tcp_collector"]["recovered"]
            and pptx_val.get("valid")
            and honest_rep.verdict == "VERIFIED"
            and slop_rep.verdict == "BLOCKED"
            and not tamper_rep.get("valid", True)
            and self_cert.verdict == "VERIFIED"
            and self_cert.ledger_valid
            and ros2_summary.get("status") in ("ok", "skipped")
        )

        # Build concise summary dict
        inc_check = self_cert.get_check("incident_diagnoses")
        summary: dict[str, Any] = {
            "ok": all_checks_ok,
            "version": __version__,
            "elapsed_sec": elapsed_s,
            "out_dir": str(out_dir.resolve()),
            "db_path": str(db_path.resolve()),
            "journal_mode": ctx.db.journal_mode(),
            "step1_chaos_twin": {
                "faults_injected": len(chaos_records),
                "total_pii_redacted": sum(r["pii_redacted"] for r in chaos_records),
                "injections_blocked": sum(1 for r in chaos_records if r["injection_detected"]),
                "geofence_violations": sum(1 for r in chaos_records if r["geofence_violation"]),
                "saga_flash_sale": {
                    "threads": int(saga_from_chaos.get("threads", 20)),
                    "initial_stock": int(saga_from_chaos.get("initial_stock", 5)),
                    "confirmed": saga_confirmed,
                    "compensated": saga_compensated,
                    "out_of_stock": saga_oos,
                    "oversold": saga_oversold,
                    "inventory_conserved": bool(saga_from_chaos.get("inventory_conserved", False)),
                },
                "records": chaos_records,
            },
            "step2_lakehouse": {
                "telemetry_ingested": len(telemetry_events),
                "alerts_emitted": len(ctx.lakehouse.list_alerts(limit=500)),
                "orders_seeded": orders_seeded,
                "orders_escalated_delayed": len(escalated_orders),
                "outbox_dlq_cycle": outbox_cycle,
                "scd2_valid": scd2_all_valid,
                "scd2_tables": {
                    "dim_entity_scd2": twin_scd2["is_valid"],
                    "dim_truck_scd2": lh_scd2["dim_truck_scd2"]["is_valid"],
                    "dim_shipment_scd2": lh_scd2["dim_shipment_scd2"]["is_valid"],
                },
                "shipments_batches": len(shipments_res.get("batches") or []),
                "ingest_summary": {
                    k: v
                    for k, v in ingest_res.items()
                    if isinstance(v, (int, float, str, bool))
                },
                "recommender_eval": {
                    "model": "lr_ranker",
                    "auc": float(lr_metrics.get("auc", 0.0)),
                    "ndcg_at_5": float(lr_metrics.get("ndcg@5", 0.0)),
                    "top_k": int(rec_eval.get("top_k", 5)),
                },
            },
            "step3_knowledge": {
                "pdf_v1_pages": doc_v1["page_count"],
                "pdf_v2_pages": doc_v2["page_count"],
                "pdf_diff_added": doc_diff["added_lines"],
                "pdf_diff_removed": doc_diff["removed_lines"],
                "pdf_diff_similarity": round(float(doc_diff["similarity_ratio"]), 4),
                "kg_triples_exported": kg_export["count"],
                "kg_files": [kg_export.get("jsonl"), kg_export.get("graphml"), kg_export.get("cypher")],
                "rag_best_strategy": rag_bench["best_strategy"],
                "rag_queries": rag_bench["queries"],
                "rag_chunks_indexed": rag_bench["chunks_indexed"],
                "rag_strategies": rag_bench["strategies"],
            },
            "step4_commander": {
                "diagnoses": len(chaos_records),
                "total_citations": total_citations,
                "raw_pii_leaks": raw_pii_leaks,
            },
            "step5_orchestration": orchestration_summary,
            "step6_replay_artifacts": {
                "baseline_policy": "all_guardrails_off",
                "replay_deltas": replay_res.get("deltas") or {},
                "replay_guarded": replay_res.get("guarded") or {},
                "replay_counterfactual": replay_res.get("counterfactual") or {},
                "postmortem_md": str(pm_md_path.resolve()),
                "postmortem_md_bytes": pm_md_path.stat().st_size,
                "postmortem_pptx": str(pm_pptx_path.resolve()),
                "postmortem_pptx_bytes": pm_pptx_path.stat().st_size,
                "pptx_validation": pptx_val,
            },
            "step7_truth_gate": {
                "honest_verdict": honest_rep.verdict,
                "slop_verdict": slop_rep.verdict,
                "slop_block_findings": slop_rep.summary.get("block_findings", 0),
                "tamper_valid": bool(tamper_rep.get("valid", False)),
                "tamper_broken_seq": tamper_rep.get("broken_seq"),
                "self_cert_verdict": self_cert.verdict,
                "self_cert_checks": f"{self_cert.summary['checks_verified']}/{self_cert.summary['checks_total']}",
                "self_cert_avg_score": self_cert.summary["avg_score"],
                "self_cert_sha256": self_cert.certificate_sha256,
                "self_cert_incidents_checked": inc_check.metrics.get("incidents_checked", 0),
                "ledger_valid": self_cert.ledger_valid,
                "ledger_head_hash": self_cert.ledger_head_hash,
            },
            "step8_ros2_adapter": ros2_summary,
            "artifacts": sorted(
                str(p.relative_to(out_dir))
                for p in out_dir.rglob("*")
                if p.is_file() and p.suffix not in (".db-wal", ".db-shm")
            ),
        }
        _write_json(out_dir / "demo_summary.json", summary)
        return summary
    finally:
        ctx.close()


def _print_demo_summary(summary: dict[str, Any]) -> None:
    s1 = summary["step1_chaos_twin"]
    saga = s1["saga_flash_sale"]
    s2 = summary["step2_lakehouse"]
    ob = s2["outbox_dlq_cycle"]
    rec = s2["recommender_eval"]
    s3 = summary["step3_knowledge"]
    s4 = summary["step4_commander"]
    s5 = summary["step5_orchestration"]
    s6 = summary["step6_replay_artifacts"]
    s7 = summary["step7_truth_gate"]
    s8 = summary["step8_ros2_adapter"]
    best_rag = next(
        (r for r in s3["rag_strategies"] if r["strategy"] == s3["rag_best_strategy"]),
        {},
    )
    status_label = "PASS" if summary["ok"] else "FAIL"
    print(f"=== Singularity OS v{summary['version']} End-to-End Demo [{status_label}] ({summary['elapsed_sec']}s) ===")
    print(f"Artifacts: {summary['out_dir']} (WAL={summary['journal_mode']})")
    print(
        f"[1] Chaos Twin   : {s1['faults_injected']}/8 faults | "
        f"PII redacted={s1['total_pii_redacted']} | "
        f"injections blocked={s1['injections_blocked']} | "
        f"geofence={s1['geofence_violations']} | "
        f"Saga {saga['threads']}t/{saga['initial_stock']}stock -> "
        f"confirmed={saga['confirmed']}, oos={saga['out_of_stock']}, oversold={saga['oversold']}"
    )
    print(
        f"[2] Lakehouse    : telemetry={s2['telemetry_ingested']} | alerts={s2['alerts_emitted']} | "
        f"orders delayed={s2['orders_escalated_delayed']}/{s2['orders_seeded']} | "
        f"DLQ replayed={ob['replayed_from_dlq']} delivered={ob['delivered_total']} | "
        f"SCD2 valid={s2['scd2_valid']} (entity={s2['scd2_tables']['dim_entity_scd2']}, "
        f"truck={s2['scd2_tables']['dim_truck_scd2']}, ship={s2['scd2_tables']['dim_shipment_scd2']}) | "
        f"RecSys LR AUC={rec['auc']:.4f} NDCG@5={rec['ndcg_at_5']:.4f}"
    )
    print(
        f"[3] Knowledge    : PDF v1/v2={s3['pdf_v1_pages']}/{s3['pdf_v2_pages']}p "
        f"(+{s3['pdf_diff_added']}/-{s3['pdf_diff_removed']} sim={s3['pdf_diff_similarity']:.3f}) | "
        f"KG triples={s3['kg_triples_exported']} (JSONL/GraphML/Cypher) | "
        f"RAG best={s3['rag_best_strategy']} (R@1={best_rag.get('recall_at_1', 0):.4f}, "
        f"MRR={best_rag.get('mrr', 0):.4f}, NDCG@3={best_rag.get('ndcg_at_3', 0):.4f})"
    )
    print(
        f"[4] Commander    : diagnoses={s4['diagnoses']} | citations={s4['total_citations']} | "
        f"raw PII leaks={s4['raw_pii_leaks']}"
    )
    print(
        f"[5] Orchestrator : DAG {s5['dag_workflow_id']}={s5['dag_status']} "
        f"({s5['dag_steps']} steps, {s5['dag_layers']} layers, {s5['dag_duration_ms']}ms) | "
        f"HMAC {s5['webhook_hmac']['valid_status']}/{s5['webhook_hmac']['replay_status']}/{s5['webhook_hmac']['bad_sig_status']} | "
        f"FeishuV2 {s5['webhook_feishu_v2']['valid_status']}/{s5['webhook_feishu_v2']['replay_status']} | "
        f"TCP recovered={s5['flaky_tcp_collector']['recovered']} "
        f"(reconnects={s5['flaky_tcp_collector']['reconnect_count']}, frames={s5['flaky_tcp_collector']['frames_received']})"
    )
    pv = s6["pptx_validation"]
    rd = s6.get("replay_deltas") or {}
    print(
        f"[6] Replay/PPTX  : deltas(col={rd.get('collisions_avoided', 0)}, "
        f"gf={rd.get('geofence_violations_avoided', 0)}, "
        f"pii={rd.get('pii_leaks_blocked', 0)}, "
        f"inj={rd.get('injections_blocked', 0)}, "
        f"dlq={rd.get('dlq_messages_recovered', 0)}, "
        f"saga={rd.get('saga_oversells_avoided', 0)}, "
        f"mttr_saved={rd.get('mttr_reduction_steps', 0)}) | "
        f"postmortem.md ({s6['postmortem_md_bytes']}B) | "
        f"postmortem.pptx ({s6['postmortem_pptx_bytes']}B, valid={pv.get('valid')}, "
        f"slides={pv.get('slide_count')}, xml={pv.get('xml_parts_parsed')}, rels={pv.get('relationships_checked')})"
    )
    print(
        f"[7] Truth Gate   : honest={s7['honest_verdict']} | slop={s7['slop_verdict']} "
        f"(blocks={s7['slop_block_findings']}) | tamper_valid={s7['tamper_valid']} "
        f"(seq={s7['tamper_broken_seq']}) | self_cert={s7['self_cert_verdict']} "
        f"({s7['self_cert_checks']}, avg={s7['self_cert_avg_score']}, "
        f"incidents_checked={s7['self_cert_incidents_checked']}) | "
        f"ledger_valid={s7['ledger_valid']} head={s7['ledger_head_hash'][:12]}"
    )
    print(
        f"[8] ROS 2 Bridge : status={s8['status']} mode={s8.get('mode', '-')} "
        f"sig_ok={s8.get('signature_verified')} events={s8.get('timeline_events_inserted', 0)} "
        f"rclpy={s8.get('has_rclpy', False)}"
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    summary = run_demo(Path(args.out))
    if args.json:
        print(_json_dump(summary))
    else:
        _print_demo_summary(summary)
    return 0 if summary["ok"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    from singularity.web.server import run_server

    _ensure_parent_dir(args.db)
    run_server(
        host=args.host,
        port=args.port,
        db_path=args.db,
        seed_demo=not args.no_seed_demo,
        quiet=False,
    )
    return 0


def _cmd_mcp_stdio(args: argparse.Namespace) -> int:
    from singularity.mcp.server import SingularityMCPServer

    _ensure_parent_dir(args.db)
    with SingularityMCPServer(db_path=args.db, seed_demo=not args.no_seed) as server:
        server.serve_stdio()
    return 0


def _cmd_truth_audit(args: argparse.Namespace) -> int:
    out_dir = Path(args.out) if args.out else None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    if args.manifest:
        db = SingularityDB(":memory:")
        try:
            gate = TruthGate(db)
            rep = run_bundle(
                args.manifest,
                ledger=gate.ledger,
                fail_on_warn=args.strict,
                scrubber=gate.scrubber,
            )
            payload = rep.to_dict()
            if out_dir is not None:
                (out_dir / "truth_certificate.md").write_text(
                    render_markdown_certificate(rep), encoding="utf-8"
                )
                _write_json(out_dir / "truth_audit.json", payload)
            if args.json:
                print(_json_dump(payload))
            else:
                print(
                    f"Truth-Audit manifest={args.manifest} verdict={rep.verdict} "
                    f"gates={rep.summary.get('gates_verified')}/{rep.summary.get('gates_total')} "
                    f"blocks={rep.summary.get('block_findings')} warns={rep.summary.get('warn_findings')}"
                )
            if args.strict:
                return 0 if rep.verdict == "VERIFIED" else 1
            return 0 if rep.verdict in ("VERIFIED", "WARN") else 1
        finally:
            db.close()

    # Default or explicit --self: run 9-check self-certification on a live SingularityContext
    with_ctx = SingularityContext(":memory:", seed_demo=True, auto_seed_world=True)
    try:
        for ft in ("blocked_corridor", "low_battery", "pii_leak_attempt", "poisoned_sop_query", "geo_fence_breach"):
            res = with_ctx.inject_and_diagnose(ft, auto_diagnose=True, actor="truth_audit")
            diag = res.get("diagnosis") or {}
            action = str(diag.get("recommended_action") or res["recommended_action"])
            with_ctx.twin.execute_action(res["incident_id"], action, approved=True, actor="truth_audit")
        with_ctx.lakehouse.seed_sample_shipments(tenant_id="default", actor="truth_audit")
        with_ctx.saga.run_flash_sale_race(sku="AUDIT-FLASH", initial_stock=5, threads=20, run_tag="truth-audit")
        cert = with_ctx.self_certify(stamp_ledger=True)
        payload = cert.to_dict()
        if out_dir is not None:
            (out_dir / "self_certificate.md").write_text(
                render_self_certificate_md(cert), encoding="utf-8"
            )
            _write_json(out_dir / "self_certificate.json", payload)
            _write_json(out_dir / "truth_audit.json", payload)
        if args.json:
            print(_json_dump(payload))
        else:
            s = cert.summary
            inc_c = cert.get_check("incident_diagnoses")
            print(
                f"Truth-Audit --self verdict={cert.verdict} "
                f"checks={s['checks_verified']}/{s['checks_total']} "
                f"blocks={s['block_findings']} warns={s['warn_findings']} "
                f"avg_score={s['avg_score']} "
                f"incidents_checked={inc_c.metrics.get('incidents_checked', 0)} "
                f"ledger_valid={cert.ledger_valid} head={cert.ledger_head_hash[:12]}"
            )
        if not cert.ledger_valid:
            return 1
        if args.strict:
            return 0 if cert.verdict == "VERIFIED" else 1
        return 0 if cert.verdict in ("VERIFIED", "WARN") else 1
    finally:
        with_ctx.close()


def _cmd_scd2_audit(args: argparse.Namespace) -> int:
    _ensure_parent_dir(args.db)
    db = SingularityDB(args.db)
    try:
        reports = {
            "dim_entity_scd2": audit_scd2_table(db, "dim_entity_scd2", "entity_key", OPEN_END_TS).to_dict(),
            "dim_truck_scd2": audit_scd2_table(db, "dim_truck_scd2", "entity_key", OPEN_END_TS).to_dict(),
            "dim_shipment_scd2": audit_scd2_table(db, "dim_shipment_scd2", "entity_key", OPEN_END_DATE).to_dict(),
        }
        all_ok = all(bool(r.get("is_valid")) for r in reports.values())
        payload = {"db_path": args.db, "all_valid": all_ok, "tables": reports}
        if args.json:
            print(_json_dump(payload))
        else:
            print(f"SCD2 Audit db={args.db} all_valid={all_ok}")
            for tbl, rep in reports.items():
                print(
                    f"  - {tbl}: valid={rep['is_valid']} rows={rep.get('total_rows', 0)} "
                    f"overlaps={rep.get('overlapping_intervals', 0)} "
                    f"multi_current={rep.get('multiple_current_keys', 0)} "
                    f"gaps={rep.get('history_gaps', 0)} "
                    f"invalid_bounds={rep.get('invalid_intervals', 0)}"
                )
        return 0 if all_ok else 1
    finally:
        db.close()


def _cmd_bench(args: argparse.Namespace) -> int:
    mod = _load_bench_module()
    results = mod.run_benchmarks(out_path=Path(args.out))
    if args.json:
        print(_json_dump(results))
    else:
        print(mod.render_markdown_table(results))
        print(f"\nSaved JSON: {Path(args.out).resolve()}")
    return 0 if results.get("ok", True) else 1


def _cmd_ros2_ingest(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Input file not found: {input_path}", file=sys.stderr)
        return 1
    raw_bytes = input_path.read_bytes()
    data = json.loads(raw_bytes.decode("utf-8-sig"))

    sig_verified: bool | None = None
    sig_reason = "not_checked"
    if isinstance(data, dict) and "body_utf8" in data and "headers" in data:
        if args.secret:
            adapter = _load_ros2_adapter()
            if adapter is not None:
                sig_verified, sig_reason = adapter.verify_signed_packet(
                    str(data["body_utf8"]).encode("utf-8"),
                    data.get("headers") or {},
                    args.secret,
                )
                if not sig_verified:
                    print(f"Signature verification failed: {sig_reason}", file=sys.stderr)
                    return 2
        data = json.loads(str(data["body_utf8"]))

    if "ros2_report" in data and isinstance(data["ros2_report"], dict):
        packet = normalize_mock_demo_report(
            data["ros2_report"],
            run_id=args.run_id,
            mission_id=str(data.get("mission_id") or ""),
            entity_id=str(data.get("robot_id") or args.entity_id),
        )
    elif "patrol_mission" in data and isinstance(data["patrol_mission"], dict):
        packet = normalize_mock_demo_report(
            data,
            run_id=args.run_id,
            entity_id=args.entity_id,
        )
    elif "status" in data and isinstance(data["status"], dict):
        packet = normalize_ros2_status(
            data["status"],
            data.get("detection") if isinstance(data.get("detection"), dict) else None,
            run_id=args.run_id,
            entity_id=str(data.get("robot_id") or args.entity_id),
        )
    else:
        packet = normalize_ros2_status(
            data,
            None,
            run_id=args.run_id,
            entity_id=args.entity_id,
        )

    _ensure_parent_dir(args.db)
    db = SingularityDB(args.db)
    try:
        counts = ingest_ros2_packet_to_db(db, packet)
    finally:
        db.close()

    out = {
        "ok": True,
        "input": str(input_path),
        "db_path": args.db,
        "run_id": args.run_id,
        "entity_id": packet.get("entity_id", args.entity_id),
        "signature_verified": sig_verified,
        "signature_reason": sig_reason,
        **counts,
    }
    if args.json:
        print(_json_dump(out))
    else:
        print(
            f"ROS 2 ingest OK db={args.db} entity={out['entity_id']} "
            f"events={out['timeline_events_inserted']} "
            f"alerts={out['alerts_inserted']} incidents={out['incidents_inserted']} "
            f"sig={sig_reason}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="singularity",
        description=f"Singularity OS v{__version__} — Self-Verifying Embodied Autonomy & Enterprise Trust Platform",
    )
    parser.add_argument("--version", action="version", version=f"singularity-os {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run full one-command end-to-end closed-loop demo")
    p_demo.add_argument("--out", default="var/demo_out", help="Output directory for demo artifacts (default: var/demo_out)")
    p_demo.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary to stdout")
    p_demo.set_defaults(func=_cmd_demo)

    p_serve = sub.add_parser("serve", help="Start HTTP gateway and Zero-CDN 6-tab Command Theater")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    p_serve.add_argument("--db", default="./var/singularity.db", help="SQLite WAL DB path (default: ./var/singularity.db)")
    p_serve.add_argument("--no-seed-demo", action="store_true", help="Disable sandbox demo user seeding")
    p_serve.set_defaults(func=_cmd_serve)

    p_mcp = sub.add_parser("mcp-stdio", help="Start BOM-safe MCP JSON-RPC 2.0 stdio server (14 tools)")
    p_mcp.add_argument("--db", default="./var/singularity.db", help="SQLite WAL DB path (default: ./var/singularity.db)")
    p_mcp.add_argument("--no-seed", action="store_true", help="Disable demo seeding on cold start")
    p_mcp.set_defaults(func=_cmd_mcp_stdio)

    p_truth = sub.add_parser("truth-audit", help="Run Truth-Gate verification on a manifest or self-certify")
    p_truth.add_argument("--strict", action="store_true", help="Treat WARN as exit 1 (require VERIFIED)")
    src_group = p_truth.add_mutually_exclusive_group()
    src_group.add_argument("--manifest", default=None, help="Path to bundle manifest JSON")
    src_group.add_argument("--self", action="store_true", help="Run 9-check self-certification (default when omitted)")
    p_truth.add_argument("--out", default=None, help="Optional directory to save certificate artifacts")
    p_truth.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    p_truth.set_defaults(func=_cmd_truth_audit)

    p_scd2 = sub.add_parser("scd2-audit", help="Audit SCD2 dimension table temporal invariants")
    p_scd2.add_argument("--db", default="./var/singularity.db", help="SQLite WAL DB path (default: ./var/singularity.db)")
    p_scd2.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    p_scd2.set_defaults(func=_cmd_scd2_audit)

    p_bench = sub.add_parser("bench", help="Run honest single-host micro- and pipeline-benchmarks")
    p_bench.add_argument("--out", default="var/bench_results.json", help="Output JSON path (default: var/bench_results.json)")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON results instead of Markdown table")
    p_bench.set_defaults(func=_cmd_bench)

    p_ros2 = sub.add_parser("ros2-ingest", help="Normalize and ingest a ROS 2 JSON packet into SingularityDB")
    p_ros2.add_argument("--input", required=True, help="Path to ROS 2 JSON report, signed envelope, or status message")
    p_ros2.add_argument("--db", default="./var/singularity.db", help="SQLite WAL DB path (default: ./var/singularity.db)")
    p_ros2.add_argument("--run-id", default="ros2-ingest", help="Target run_id in timeline_events/incidents")
    p_ros2.add_argument("--entity-id", default="patrol_bot_01", help="Default robot entity_id")
    p_ros2.add_argument("--secret", default=None, help="Optional HMAC secret to verify signed adapter envelopes")
    p_ros2.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    p_ros2.set_defaults(func=_cmd_ros2_ingest)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
