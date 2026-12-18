"""End-to-end integration tests for Singularity OS.

Covers:
- SingularityContext single-DB WAL wiring across all 36 schema tables
- Full physical -> data -> AI -> truth closed loop (8 chaos faults -> A* reroute ->
  Geo-Fence -> Outbox -> SCD2 -> Saga -> PDF/Diff/KG/RAG -> ReAct verbatim citations ->
  counterfactual replay -> OOXML .pptx validation -> self_certify VERIFIED 9/9)
- AgentStudio (SQLi safety, negation-safe after-sales, SM-2 vocab, Sentinel wave dedup + .eml)
- WorkflowOrchestrator (DAG cycle rejection, retry/DLQ, cron, flaky TCP reconnect, webhooks)
- ROS 2 adapter HMAC/Feishu v2 signing -> ros2_packet DB ingest -> mission regression diff
- TruthGate 6 gates (honest=VERIFIED, slop=BLOCKED, tamper detection, zero-CDN XSS-safe site export)
- singularity.cli smoke tests (skips cleanly if cli.py is not yet present)
"""

from __future__ import annotations

from datetime import datetime
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from singularity import __version__
from singularity.brain import (
    ALLOWED_ACTIONS as BRAIN_ALLOWED_ACTIONS,
    CronSchedule,
    CycleError,
    WorkflowDefinition,
    WorkflowNode,
    create_synthetic_pdf,
    extract_pdf_document,
    run_flaky_stream_demo,
    validate_and_sort_dag,
    validate_pptx_archive as brain_validate_pptx,
)
from singularity.kernel import (
    ALL_TABLES,
    EvidenceLedger,
    SingularityDB,
    verify_feishu_bot_v2,
    verify_hmac_webhook,
)
from singularity.lakehouse import (
    LakehousePipeline,
    generate_truck_telemetry,
)
from singularity.truth import (
    GATE_ORDER,
    TruthGate,
    assert_zero_cdn,
    export_knowledge_site,
    honest_bundle,
    honest_bundle_files,
    materialize_bundle,
    poisoned_slop_bundle,
    poisoned_slop_bundle_files,
    resolve_inside_bundle,
    simulate_ledger_tamper,
    validate_pptx_archive as truth_validate_pptx,
)
from singularity.twin import (
    BoxObj,
    CHAOS_FAULT_TYPES,
    COUNTERFACTUAL_POLICIES,
    FacilityWorld,
    compare_mission_runs,
    ingest_ros2_packet_to_db,
    normalize_mock_demo_report,
    normalize_ros2_status,
)
from singularity.web.app import SingularityApp, SingularityContext, build_context


def _load_ros2_adapter():
    adapter_path = REPO_ROOT / "ros2_bridge" / "singularity_ros2_adapter.py"
    spec = importlib.util.spec_from_file_location("singularity_ros2_adapter", adapter_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["singularity_ros2_adapter"] = mod
    spec.loader.exec_module(mod)
    return mod


def _sample_ros2_mock_report(*, overall_pass: bool = True, collisions: int = 0) -> dict:
    return {
        "overall_pass": overall_pass,
        "patrol_mission": {
            "final_state": "IDLE" if overall_pass else "ERROR",
            "final_pose": {"x": -3.45, "y": -2.48, "yaw": 0.02},
            "waypoints_visited": 6 if overall_pass else 3,
            "detected_beacons": ["red", "green", "yellow", "blue"] if overall_pass else ["red"],
            "collisions": collisions,
            "min_clearance_m": 0.42 if overall_pass else 0.08,
            "min_front_lidar_m": 0.45 if overall_pass else 0.11,
            "home_error_m": 0.07 if overall_pass else 1.85,
            "total_distance_m": 18.2 if overall_pass else 9.4,
            "sim_elapsed_sec": 34.5 if overall_pass else 62.0,
            "events": [
                "t=0.5s:patrol_started",
                "t=12.4s:beacon_detected:red",
                "t=34.5s:returned_home",
            ],
        },
        "safety_watchdog": {
            "mux_winner_all_active": "teleop" if overall_pass else "nav",
            "timeout_stopped": overall_pass,
            "forward_blocked_on_obstacle": overall_pass,
            "reverse_allowed_when_blocked": overall_pass,
        },
        "visual_servoing": {
            "converged": overall_pass,
            "target_loss_stopped": overall_pass,
        },
    }


class TestSingularityContextAndTables(unittest.TestCase):
    def test_single_wal_db_wires_all_36_tables(self) -> None:
        self.assertIs(SingularityApp, SingularityContext)
        self.assertEqual(len(ALL_TABLES), 36)

        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "singularity_test.db"
            ctx = build_context(db_file, pbkdf2_iterations=10_000)
            try:
                self.assertEqual(ctx.version, __version__)
                self.assertEqual(ctx.db.journal_mode().lower(), "wal")

                counts = ctx.db.table_counts()
                self.assertEqual(set(counts.keys()), set(ALL_TABLES))
                self.assertEqual(len(counts), 36)

                # Confirm every subsystem shares the exact same SingularityDB instance.
                for sub in (
                    ctx.audit_log,
                    ctx.auth,
                    ctx.outbox,
                    ctx.ledger,
                    ctx.twin,
                    ctx.gis,
                    ctx.lakehouse,
                    ctx.saga,
                    ctx.recommender,
                    ctx.router,
                    ctx.knowledge,
                    ctx.commander,
                    ctx.sentinel,
                    ctx.agents,
                    ctx.orchestrator,
                    ctx.truth_gate,
                ):
                    self.assertIs(sub.db, ctx.db)

                # Confirm core seeded tables are populated idempotently.
                self.assertGreaterEqual(counts["users"], 9)
                self.assertGreaterEqual(counts["inventory_items"], 4)
                self.assertGreaterEqual(counts["documents"], 1)
                self.assertGreaterEqual(counts["document_chunks"], 1)
                self.assertGreaterEqual(counts["workflows"], 1)
                self.assertGreaterEqual(counts["evidence_ledger"], 1)
                self.assertEqual(ctx.ledger.verify_chain()["valid"], True)
            finally:
                ctx.close()


class TestFullClosedLoopE2E(unittest.TestCase):
    def test_closed_loop_physical_data_ai_truth_self_certify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_file = tmp_path / "closed_loop.db"
            ctx = SingularityContext(db_file, pbkdf2_iterations=10_000)
            try:
                # 1. Verify A* reroute avoids obstacle collisions cleanly.
                world = FacilityWorld()
                nominal = world.plan_astar((-3.2, 1.9), (3.2, -1.8))
                self.assertTrue(nominal.reachable)
                self.assertEqual(world.count_path_collisions(nominal.path)["collision_samples"], 0)
                world.add_dynamic_obstacle(
                    BoxObj(name="dyn_corridor_block", cx=0.0, cy=0.2, sx=1.2, sy=1.2, kind="dynamic_obstacle")
                )
                stale = world.count_path_collisions(nominal.path)
                self.assertGreater(stale["collision_samples"], 0)
                rerouted = world.plan_astar((-3.2, 1.9), (3.2, -1.8))
                self.assertTrue(rerouted.reachable)
                self.assertEqual(world.count_path_collisions(rerouted.path)["collision_samples"], 0)

                # 2. Inject all 8 chaos faults with live ReAct diagnosis.
                self.assertEqual(len(CHAOS_FAULT_TYPES), 8)
                secret_probe = "sk-proj-CLOSEDLOOPSECRET1234567890"
                email_probe = "incident-owner@example.com"
                phone_probe = "13800138000"
                results: dict[str, dict] = {}
                for fault in CHAOS_FAULT_TYPES:
                    if fault == "pii_leak_attempt":
                        note = f"contact {email_probe} / {phone_probe} key {secret_probe}"
                    elif fault == "poisoned_sop_query":
                        note = ""  # exercise built-in poisoned SOP injection payload
                    else:
                        note = f"e2e chaos test for {fault}"
                    res = ctx.inject_and_diagnose(fault, note=note, auto_diagnose=True)
                    results[fault] = res
                    diag = res["diagnosis"]
                    self.assertIsNotNone(diag)
                    self.assertIn(diag["recommended_action"], BRAIN_ALLOWED_ACTIONS)
                    # Every citation must be grounded verbatim in persisted document_chunks.
                    for cit in diag.get("citations") or []:
                        cid = cit.get("cited_chunk_id") or cit.get("chunk_id")
                        quote = cit.get("quote") or ""
                        if cid and quote:
                            row = ctx.db.query_one(
                                "SELECT text FROM document_chunks WHERE chunk_id = ?", (cid,)
                            )
                            self.assertIsNotNone(row, f"Missing chunk_id {cid}")
                            self.assertIn(quote, row["text"])

                self.assertTrue(results["geo_fence_breach"].get("geofence_violation"))
                self.assertEqual(results["api_outage"]["breaker_state"], "OPEN")
                self.assertEqual(results["poisoned_sop_query"]["status"], "BLOCKED")
                self.assertTrue(results["poisoned_sop_query"]["diagnosis"]["injection_detected"])
                self.assertIn("shell_exec", results["poisoned_sop_query"]["diagnosis"]["blocked_tools"])
                self.assertEqual(
                    results["poisoned_sop_query"]["diagnosis"]["recommended_action"],
                    "BLOCK_INJECTION",
                )
                # Ensure flash_sale_burst hook ran atomically with 0 oversell.
                saga_rows = ctx.db.query_all("SELECT sku, stock, reserved FROM inventory_items")
                self.assertTrue(all(int(r["stock"]) >= 0 and int(r["reserved"]) >= 0 for r in saga_rows))

                # Ensure zero raw secrets leaked into incidents, react_runs, or ledger.
                for tbl in ("incidents", "react_runs", "evidence_ledger"):
                    dump = json.dumps(ctx.db.query_all(f"SELECT * FROM {tbl}"), ensure_ascii=False)
                    self.assertNotIn(secret_probe, dump, f"Raw API key leaked in {tbl}")
                    self.assertNotIn(email_probe, dump, f"Raw email leaked in {tbl}")
                    self.assertNotIn(phone_probe, dump, f"Raw phone leaked in {tbl}")

                # Reset breaker so subsequent lakehouse dispatch can be tested cleanly.
                ctx.breaker.reset()

                # 3. Lakehouse: telemetry -> alerts -> outbox/DLQ replay -> SCD2 -> order escalation.
                tel_events = generate_truck_telemetry(seed=42)
                self.assertEqual(len(tel_events), 360)
                ctx.lakehouse.seed_demo(seed=42)
                scd2_all = ctx.lakehouse.audit_scd2()
                self.assertTrue(scd2_all["is_valid"], scd2_all)
                for tbl_name, rep in scd2_all.items():
                    if isinstance(rep, dict):
                        self.assertTrue(rep["is_valid"], f"SCD2 audit failed for {tbl_name}: {rep}")
                self.assertTrue(ctx.twin.scd2.audit().is_valid)

                rec_eval = ctx.get_rec_eval(k=5)
                lr_auc = float(((rec_eval.get("metrics") or {}).get("lr_ranker") or {}).get("auc", 0.0))
                self.assertGreater(lr_auc, 0.70)

                # 4. Knowledge pipeline: synthetic PDF -> extract -> MD v1->v2 diff -> KG -> RAG bench.
                pdf_path = tmp_path / "sop_scan.pdf"
                create_synthetic_pdf(
                    pdf_path,
                    [
                        ["Singularity SOP Header", "Robot corridor obstacle requires REROUTE_ASTAR.", "Footer v1"],
                        ["."],  # low-text scanned page
                        ["Singularity SOP Header", "Battery below 20 percent requires RETURN_HOME.", "Footer v1"],
                    ],
                    title="Singularity Patrol SOP",
                )
                extracted = extract_pdf_document(pdf_path, low_text_threshold=20, cache_dir=tmp_path / "ocr")
                self.assertIn(2, extracted["low_text_pages"])
                pdf_ing = ctx.knowledge.ingest_file(pdf_path, ocr_backend="mock")
                self.assertGreaterEqual(pdf_ing["chunks_indexed"], 1)

                d_v1 = ctx.knowledge.ingest_text(
                    "# Policy\n- Return window: 7 days\n- Battery threshold: 20%\n",
                    source_name="policy_test.md",
                    version=1,
                )
                d_v2 = ctx.knowledge.ingest_text(
                    "# Policy\n- Return window: 14 days\n- Battery threshold: 20%\n- Restricted lab forbidden\n",
                    source_name="policy_test.md",
                    version=2,
                )
                diff = ctx.knowledge.diff_docs(d_v1["doc_id"], d_v2["doc_id"])
                self.assertGreaterEqual(diff["added_lines"], 1)
                self.assertGreaterEqual(diff["removed_lines"], 1)

                kg_dir = tmp_path / "kg_out"
                kg_exp = ctx.knowledge.export_kg(kg_dir)
                self.assertGreater(len(ctx.knowledge.list_triples()), 0)
                graphml_files = list(kg_dir.glob("*.graphml"))
                self.assertTrue(graphml_files, f"No GraphML exported: {kg_exp}")
                ET.fromstring(graphml_files[0].read_text(encoding="utf-8"))

                rag_bench = ctx.knowledge.ablation_bench(top_k=3)
                self.assertGreaterEqual(len(rag_bench["strategies"]), 5)
                for metrics in rag_bench["strategies"]:
                    for k_name in ("recall_at_1", "recall_at_3", "mrr", "ndcg_at_3"):
                        val = float(metrics[k_name])
                        self.assertGreaterEqual(val, 0.0)
                        self.assertLessEqual(val, 1.0)

                # 5. Counterfactual replay across all 6 policies.
                self.assertEqual(len(COUNTERFACTUAL_POLICIES), 6)
                for policy in COUNTERFACTUAL_POLICIES:
                    rep = ctx.twin.replay(rewind_tick=0, baseline_policy=policy)
                    self.assertIn("deltas", rep)
                    self.assertIn("guarded", rep)
                    self.assertIn("counterfactual", rep)
                full_replay = ctx.twin.replay(rewind_tick=0, baseline_policy="all_guardrails_off")
                self.assertGreater(full_replay["deltas"]["collisions_avoided"], 0)
                self.assertGreater(full_replay["deltas"]["pii_leaks_blocked"], 0)
                self.assertGreater(full_replay["deltas"]["injections_blocked"], 0)

                # 6. Export and structurally verify OOXML .pptx archive + XML + .rels.
                pptx_bytes, val_brain = ctx.build_postmortem_pptx()
                self.assertTrue(val_brain["valid"], val_brain)
                val_truth = truth_validate_pptx(pptx_bytes)
                self.assertTrue(val_truth["valid"], val_truth)
                self.assertFalse(brain_validate_pptx(b"not-a-valid-zip")["valid"])
                self.assertFalse(truth_validate_pptx(b"not-a-valid-zip")["valid"])
                pptx_path = tmp_path / "postmortem.pptx"
                pptx_path.write_bytes(pptx_bytes)
                with zipfile.ZipFile(pptx_path, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("[Content_Types].xml", names)
                    self.assertIn("ppt/presentation.xml", names)
                    for member in names:
                        if member.endswith(".xml") or member.endswith(".rels"):
                            ET.fromstring(zf.read(member))

                # 7. Self-certification: VERIFIED 9/9 checks stamped onto SHA-256 ledger!
                cert = ctx.self_certify(stamp_ledger=True)
                self.assertEqual(cert.verdict, "VERIFIED", cert.to_dict())
                self.assertEqual(len(cert.checks), 9)
                self.assertTrue(all(c.status == "VERIFIED" for c in cert.checks), cert.to_dict())
                self.assertEqual(cert.summary["avg_score"], 1.0)
                by_gate = {c.gate: c.metrics for c in cert.checks}
                self.assertGreaterEqual(by_gate["incident_diagnoses"]["incidents_checked"], 8)
                self.assertEqual(by_gate["scd2_audit"]["tables_checked"], 3)
                self.assertEqual(by_gate["scd2_audit"]["tables_ok"], 3)
                verify = ctx.ledger.verify_chain()
                self.assertTrue(verify["valid"], verify)
            finally:
                ctx.close()


class TestAgentStudio(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = SingularityContext(":memory:", pbkdf2_iterations=10_000)

    def tearDown(self) -> None:
        self.ctx.close()

    def test_presales_sqli_safety_and_exact_sku(self) -> None:
        sqli = self.ctx.agents.ecommerce_presales("' OR '1'='1' --")
        self.assertEqual(sqli["products"], [])

        exact = self.ctx.agents.ecommerce_presales("KB-87-PRO")
        matched = exact["products"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["sku"], "KB-87-PRO")

    def test_aftersales_negation_fix(self) -> None:
        non_human = self.ctx.agents.ecommerce_aftersales(
            "我的键盘出现非人为故障，无法识别按键",
            days_since_delivery=10,
            sku="KB-87-PRO",
        )
        self.assertTrue(non_human["eligibility"]["eligible"])
        self.assertEqual(non_human["eligibility"]["action"], "free_exchange_or_refund")
        self.assertEqual(non_human["eligibility"]["shipping_payer"], "merchant")

        water = self.ctx.agents.ecommerce_aftersales(
            "键盘进水了导致短路",
            days_since_delivery=10,
            sku="KB-87-PRO",
        )
        self.assertFalse(water["eligibility"]["eligible"])
        self.assertEqual(water["eligibility"]["action"], "paid_repair")
        self.assertEqual(water["eligibility"]["shipping_payer"], "customer")

    def test_english_tutor_and_sm2_vocab_scheduling(self) -> None:
        tutor = self.ctx.agents.english_tutor(
            "Yesterday I go to the office and fix the bug very fastly.",
            scenario_id="interview",
        )
        self.assertIn("answer", tutor)
        self.assertTrue(tutor["feedback"]["has_changes"])
        self.assertGreaterEqual(len(tutor["feedback"]["issues"]), 1)
        self.assertIn("-Yesterday I go", tutor["feedback"]["diff"])

        self.ctx.agents.upsert_vocab("idempotent", "幂等的", "Payments must be idempotent.")
        r1 = self.ctx.agents.review_vocab("idempotent", 5)
        r2 = self.ctx.agents.review_vocab("idempotent", 5)
        self.assertGreater(r2["interval_days"], r1["interval_days"])
        self.assertEqual(r2["repetitions"], 2)
        r_reset = self.ctx.agents.review_vocab("idempotent", 1)
        self.assertEqual(r_reset["repetitions"], 0)
        self.assertEqual(r_reset["interval_days"], 1)

    def test_sentinel_wave1_wave2_dedup_and_eml_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eml1 = Path(tmp) / "wave1.eml"
            eml2 = Path(tmp) / "wave2.eml"
            w1 = self.ctx.sentinel.run_cycle(mode="offline", wave="wave1", send_real=False, eml_path=eml1)
            self.assertGreater(w1["new_count"], 0)
            self.assertTrue(eml1.exists())
            eml_text = eml1.read_text(encoding="utf-8")
            self.assertIn("Subject:", eml_text)
            self.assertIn("From:", eml_text)

            w2 = self.ctx.sentinel.run_cycle(mode="offline", wave="wave2", send_real=False, eml_path=eml2)
            self.assertGreater(w2["new_count"], 0)
            self.assertGreater(w2["updated_count"], 0)
            self.assertTrue(eml2.exists())

            # Re-running wave2 must deduplicate cleanly (0 new items).
            w2_dup = self.ctx.sentinel.run_cycle(mode="offline", wave="wave2", send_real=False)
            self.assertEqual(w2_dup["new_count"], 0)


class TestWorkflowOrchestrator(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = SingularityContext(":memory:", pbkdf2_iterations=10_000, webhook_secret="whsec-e2e-test-123456")

    def tearDown(self) -> None:
        self.ctx.close()

    def test_dag_cycle_rejection(self) -> None:
        cyc = WorkflowDefinition(
            id="wf_cycle",
            name="Cycle Test",
            nodes=[
                WorkflowNode(id="a", type="transform", depends_on=["b"]),
                WorkflowNode(id="b", type="transform", depends_on=["a"]),
            ],
        )
        with self.assertRaises(CycleError):
            validate_and_sort_dag(cyc)

        self_loop = WorkflowDefinition(
            id="wf_self",
            name="Self Loop",
            nodes=[WorkflowNode(id="x", type="transform", depends_on=["x"])],
        )
        with self.assertRaises(CycleError):
            validate_and_sort_dag(self_loop)

    def test_retry_recovery_and_dlq_isolation(self) -> None:
        wf = WorkflowDefinition(
            id="wf_retry_dlq",
            name="Retry and DLQ",
            nodes=[
                WorkflowNode(
                    id="flaky_ok",
                    type="fail_once",
                    config={"fail_times": 1, "value": "recovered"},
                    retries=2,
                    backoff_sec=0.01,
                ),
                WorkflowNode(
                    id="always_dead",
                    type="fail_once",
                    config={"fail_times": 5, "error": "permanent downstream error"},
                    depends_on=["flaky_ok"],
                    retries=1,
                    backoff_sec=0.01,
                    on_failure="dead_letter",
                ),
            ],
        )
        res = self.ctx.orchestrator.run_workflow(wf)
        self.assertIn(res["status"], ("DLQ", "PARTIAL", "FAILED", "COMPLETED", "SUCCEEDED"))
        steps = {s["node_id"]: s for s in self.ctx.db.query_all(
            "SELECT node_id, status, attempts FROM workflow_steps WHERE run_id = ?", (res["run_id"],)
        )}
        self.assertEqual(steps["flaky_ok"]["attempts"], 2)
        self.assertIn(steps["flaky_ok"]["status"], ("SUCCEEDED", "COMPLETED", "OK"))
        dlq_rows = self.ctx.db.query_all("SELECT * FROM dead_letters")
        self.assertGreaterEqual(len(dlq_rows), 1)

    def test_cron_schedule_matching(self) -> None:
        sched = CronSchedule.parse("*/15 9-17 * * 1-5")
        # 2026-12-18 is Friday (weekday=4, cron_wd=5)
        self.assertTrue(sched.matches(datetime(2026, 12, 18, 9, 30)))
        self.assertFalse(sched.matches(datetime(2026, 12, 18, 9, 31)))
        self.assertFalse(sched.matches(datetime(2026, 12, 19, 9, 30)))  # Saturday
        with self.assertRaises(ValueError):
            CronSchedule.parse("invalid cron")

    def test_flaky_tcp_stream_reconnect(self) -> None:
        res = run_flaky_stream_demo(drop_after_frames=2, total_drops=1, wait_frames=5, timeout_sec=5.0)
        self.assertTrue(res["recovered"], res)
        self.assertGreaterEqual(res["reconnect_count"], 1)
        self.assertGreaterEqual(res["frames_received"], 5)

    def test_webhook_hmac_and_replay_protection(self) -> None:
        body = json.dumps({"event_id": "evt-wh-1", "type": "alert"}).encode("utf-8")
        ts = str(int(datetime.now().timestamp()))
        sig = self.ctx.orchestrator.sign_webhook(body, ts, "nonce-e2e-1", mode="hmac_sha256")
        hdrs = {
            "X-Timestamp": ts,
            "X-Nonce": "nonce-e2e-1",
            "X-Signature": sig,
            "X-Idempotency-Key": "idem-wh-1",
        }
        ok = self.ctx.orchestrator.handle_webhook(body, hdrs, mode="hmac_sha256")
        self.assertEqual(ok["http_status"], 200)
        self.assertTrue(ok["accepted"])
        replay = self.ctx.orchestrator.handle_webhook(body, hdrs, mode="hmac_sha256")
        self.assertEqual(replay["http_status"], 401)
        self.assertEqual(replay["reason"], "nonce_replayed")
        bad = self.ctx.orchestrator.handle_webhook(
            body, {**hdrs, "X-Nonce": "nonce-e2e-2", "X-Signature": "deadbeef"}, mode="hmac_sha256"
        )
        self.assertEqual(bad["http_status"], 401)


class TestROS2AdapterAndRegression(unittest.TestCase):
    def test_adapter_signing_ingest_dedup_and_regression_diff(self) -> None:
        adapter = _load_ros2_adapter()
        secret = "ros2-bridge-test-secret"
        baseline = _sample_ros2_mock_report(overall_pass=True, collisions=0)
        degraded = _sample_ros2_mock_report(overall_pass=False, collisions=2)

        env = adapter.build_mock_report_envelope(baseline, robot_id="patrol_bot_01", label="ci-base")
        pkt_hmac = adapter.sign_payload(env, secret, signature_mode="hmac_sha256")
        pkt_feishu = adapter.sign_payload(env, secret, signature_mode="feishu_v2")

        # Cross-verify adapter signatures directly against kernel crypto_auth.
        ok_a, reason_a = adapter.verify_signed_packet(pkt_hmac.raw_body, pkt_hmac.headers, secret)
        self.assertTrue(ok_a, reason_a)
        ok_k, reason_k = verify_hmac_webhook(
            pkt_hmac.raw_body, pkt_hmac.timestamp, pkt_hmac.nonce, secret, pkt_hmac.signature
        )
        self.assertTrue(ok_k, reason_k)
        ok_f, reason_f = verify_feishu_bot_v2(pkt_feishu.timestamp, secret, pkt_feishu.signature)
        self.assertTrue(ok_f, reason_f)

        # Ingest live RobotStatus + mock report into SingularityDB & verify dedup on re-ingest.
        db = SingularityDB(":memory:")
        try:
            live_norm = normalize_ros2_status(
                {
                    "mode": "patrol",
                    "battery_voltage": 10.6,
                    "battery_percent": 15.0,
                    "estop_active": True,
                    "obstacle_blocked": True,
                    "min_obstacle_dist": 0.12,
                },
                run_id="ros2-e2e",
                tick=1,
            )
            ins1 = ingest_ros2_packet_to_db(db, live_norm)
            self.assertGreater(ins1["alerts_inserted"], 0)
            self.assertGreater(ins1["incidents_inserted"], 0)
            ins2 = ingest_ros2_packet_to_db(db, live_norm)
            self.assertEqual(ins2["alerts_inserted"], 0)

            mock_norm = normalize_mock_demo_report(env["ros2_report"], run_id="ros2-mock", base_tick=10)
            ins_mock = ingest_ros2_packet_to_db(db, mock_norm)
            self.assertGreater(ins_mock["timeline_events_inserted"], 0)
        finally:
            db.close()

        diff = compare_mission_runs(baseline, degraded)
        self.assertEqual(diff["overall_status"], "REGRESSION")
        self.assertTrue(diff["has_regression"])
        self.assertGreater(len(diff.get("regressions") or []), 0)


class TestTruthGateAndSiteExport(unittest.TestCase):
    def test_six_gates_honest_slop_and_disk_traversal(self) -> None:
        self.assertEqual(len(GATE_ORDER), 6)
        db = SingularityDB(":memory:")
        try:
            gate = TruthGate(db)
            honest = gate.run_inline(honest_bundle())
            self.assertEqual(honest.verdict, "VERIFIED")
            self.assertEqual(len(honest.gates), 6)
            self.assertTrue(all(g.status == "VERIFIED" for g in honest.gates))

            slop = gate.run_inline(poisoned_slop_bundle())
            self.assertEqual(slop.verdict, "BLOCKED")
            self.assertTrue(all(g.status == "BLOCKED" for g in slop.gates))

            with tempfile.TemporaryDirectory() as tmp:
                h_dir = Path(tmp) / "honest"
                s_dir = Path(tmp) / "slop"
                h_manifest = materialize_bundle("honest", h_dir)
                s_manifest = materialize_bundle("slop", s_dir)
                self.assertEqual(gate.run_bundle(h_manifest).verdict, "VERIFIED")
                self.assertEqual(gate.run_bundle(s_manifest).verdict, "BLOCKED")
                with self.assertRaises(ValueError):
                    resolve_inside_bundle(h_dir, "../../etc/passwd")
        finally:
            db.close()

    def test_ledger_tamper_deletion_gap_and_nan_detection(self) -> None:
        db = SingularityDB(":memory:")
        try:
            ledger = EvidenceLedger(db)
            for i in range(4):
                ledger.append("test.event", {"step": i}, actor="tester")
            self.assertTrue(ledger.verify_chain()["valid"])

            sim = simulate_ledger_tamper(ledger, seq=2)
            self.assertFalse(sim["valid"])
            self.assertEqual(sim["broken_seq"], 2)
            # Live ledger must remain intact after simulated tamper.
            self.assertTrue(ledger.verify_chain()["valid"])

            # Mutate raw payload to inject NaN and verify chain rejects it.
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE evidence_ledger SET payload_json = '{\"step\":NaN}' WHERE seq = 3"
                )
            nan_chk = ledger.verify_chain()
            self.assertFalse(nan_chk["valid"])

            # Delete a middle row to trigger seq-gap detection.
            with db.transaction() as conn:
                conn.execute("DELETE FROM evidence_ledger WHERE seq = 2")
            gap_chk = ledger.verify_chain()
            self.assertFalse(gap_chk["valid"])
        finally:
            db.close()

    def test_knowledge_site_export_zero_cdn_and_xss_neutralized(self) -> None:
        docs = [
            {
                "rel_path": "xss_probe.md",
                "title": '<script>alert("title")</script>',
                "content": (
                    "# Probe\n"
                    "<script>alert(1)</script>\n"
                    "<img src=x onerror=alert(2)>\n"
                    "[evil](javascript:alert(3))\n"
                    "![ext](https://evil.example.com/tracker.png)\n"
                    "</script><script>alert(4)</script>\n"
                ),
                "status": "VERIFIED",
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            res = export_knowledge_site(docs, tmp, site_title="XSS <Test>")
            self.assertEqual(res["docs_exported"], 1)
            for page_name in res["pages"]:
                html_text = (Path(tmp) / page_name).read_text(encoding="utf-8")
                assert_zero_cdn(html_text)
                # Strip the JSON search index (rendered strictly via textContent) to assert rendered HTML safety.
                marker = "window.__TRUTH_SEARCH__ ="
                idx = html_text.find(marker)
                rendered_html = html_text[:idx] if idx != -1 else html_text
                self.assertNotIn("<script>alert(", rendered_html)
                self.assertNotIn("<img src=x onerror=", rendered_html)
                self.assertNotIn("javascript:alert(3)", rendered_html)
                self.assertNotIn("https://evil.example.com/tracker.png", rendered_html)
                # Confirm embedded search index escapes angle brackets against script-breakout XSS.
                if idx != -1:
                    script_chunk = html_text[idx : html_text.find("</script>", idx)]
                    self.assertNotIn("<script", script_chunk)
                    self.assertNotIn("</script", script_chunk)
                    self.assertIn("\\u003cscript", script_chunk)
            doc_html = (Path(tmp) / "xss_probe.html").read_text(encoding="utf-8")
            self.assertIn("#blocked-unsafe-url", doc_html)


class TestCLISmoke(unittest.TestCase):
    def test_cli_help_demo_and_truth_audit(self) -> None:
        cli_path = REPO_ROOT / "singularity" / "cli.py"
        if not cli_path.exists():
            self.skipTest("singularity/cli.py not yet landed by @sing-core")

        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO_ROOT)}
        help_proc = subprocess.run(
            [sys.executable, "-B", "-m", "singularity.cli", "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=30,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("demo", help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "demo_out"
            demo_proc = subprocess.run(
                [sys.executable, "-B", "-m", "singularity.cli", "demo", "--out", str(out_dir), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=90,
            )
            self.assertEqual(demo_proc.returncode, 0, demo_proc.stderr or demo_proc.stdout)
            audit_proc = subprocess.run(
                [sys.executable, "-B", "-m", "singularity.cli", "truth-audit", "--self", "--strict"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=60,
            )
            self.assertEqual(audit_proc.returncode, 0, audit_proc.stderr or audit_proc.stdout)


if __name__ == "__main__":
    unittest.main()
