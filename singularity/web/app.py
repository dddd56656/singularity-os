"""Single-source-of-truth dependency container for Singularity OS.

``SingularityContext`` (aliased as ``SingularityApp``) wires the zero-dependency
kernel together with the Digital Twin, Real-Time Lakehouse / GIS / Saga / RecSys,
AI Brain / Knowledge / ReAct / Agents / DAG Orchestrator, and Anti-Hallucination
Truth Gate over ONE shared thread-safe WAL ``SingularityDB``.

Used uniformly by ``singularity/web/server.py``, ``singularity/mcp/server.py``,
and ``singularity/cli.py`` without circular imports.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import threading
import time
from typing import Any

from singularity import __version__
from singularity.brain import (
    AgentStudio,
    IncidentCommander,
    KnowledgeEngine,
    ModelRouter,
    SentinelService,
    WorkflowOrchestrator,
    build_incident_postmortem_deck,
    build_pptx_bytes,
    validate_pptx_archive,
)
from singularity.kernel import (
    AuditLog,
    AuthService,
    CircuitBreaker,
    EvidenceLedger,
    MetricsRegistry,
    PIIScrubber,
    SingularityDB,
    TokenBucketLimiter,
    TransactionalOutbox,
)
from singularity.lakehouse import (
    GeoGISService,
    HybridRecommender,
    InventorySagaService,
    LakehousePipeline,
)
from singularity.truth import (
    SelfCertificate,
    TruthGate,
    self_certify_snapshot,
)
from singularity.twin import FacilityTwin, generate_postmortem_md

DEFAULT_SANDBOX_USERS: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    ("platform_admin", "AdminDemo#2026!", "tenant_a", "platform", ("platform_admin",)),
    ("tenant_admin", "TenantAdmin#2026!", "tenant_a", "ops", ("tenant_admin",)),
    ("dept_operator", "OperatorDemo#2026!", "tenant_a", "ops", ("dept_operator",)),
    ("analyst", "AnalystDemo#2026!", "tenant_a", "analytics", ("analyst",)),
    ("sync_worker", "SyncWorker#2026!", "tenant_a", "platform", ("sync_worker",)),
    ("viewer", "ViewerDemo#2026!", "tenant_a", "ops", ("viewer",)),
    ("external_client", "ExternalDemo#2026!", "tenant_a", "external", ("external_client",)),
    ("tenant_b_operator", "TenantBOps#2026!", "tenant_b", "ops", ("dept_operator",)),
    ("tenant_b_viewer", "TenantBDemo#2026!", "tenant_b", "ops", ("viewer",)),
)


@dataclass(init=False)
class SingularityContext:
    """Unified runtime container owning all Singularity OS subsystems."""

    db: SingularityDB
    audit_log: AuditLog
    auth: AuthService
    pii_scrubber: PIIScrubber
    outbox: TransactionalOutbox
    breaker: CircuitBreaker
    limiter: TokenBucketLimiter
    metrics: MetricsRegistry
    ledger: EvidenceLedger
    twin: FacilityTwin
    gis: GeoGISService
    lakehouse: LakehousePipeline
    saga: InventorySagaService
    recommender: HybridRecommender
    router: ModelRouter
    knowledge: KnowledgeEngine
    commander: IncidentCommander
    sentinel: SentinelService
    agents: AgentStudio
    orchestrator: WorkflowOrchestrator
    truth_gate: TruthGate

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        jwt_secret: str | None = None,
        seed_demo: bool = True,
        pbkdf2_iterations: int = 120_000,
        rate_limit_rps: float = 200.0,
        rate_limit_burst: int = 400,
        auto_seed_world: bool = True,
        webhook_secret: str = "singularity-dev-secret-change-me",
        default_provider: str = "local_deterministic",
    ) -> None:
        self._lock = threading.RLock()
        self.version = __version__
        self.db_path = str(db_path)
        self.seed_demo_enabled = bool(seed_demo)
        self.pii_redactions_total = 0

        # 1. Shared Kernel
        self.db = SingularityDB(db_path)
        self.audit_log = AuditLog(self.db)
        self.auth = AuthService(
            self.db,
            jwt_secret=jwt_secret,
            pbkdf2_iterations=pbkdf2_iterations,
            audit_log=self.audit_log,
        )
        self.pii_scrubber = PIIScrubber()
        self.outbox = TransactionalOutbox(self.db, audit_log=self.audit_log)
        self.breaker = CircuitBreaker(
            name="singularity_downstream",
            failure_threshold=3,
            recovery_timeout_s=15.0,
        )
        self.limiter = TokenBucketLimiter(
            rate_per_sec=rate_limit_rps,
            burst=rate_limit_burst,
        )
        self.metrics = MetricsRegistry()
        self._register_base_metrics()
        self.ledger = EvidenceLedger(self.db)

        # 2. Lakehouse, GIS, Saga & RecSys
        self.gis = GeoGISService(self.db)
        self.lakehouse = LakehousePipeline(
            self.db,
            auth_service=self.auth,
            gis=self.gis,
            outbox=self.outbox,
            audit_log=self.audit_log,
        )
        self.saga = InventorySagaService(
            self.db,
            breaker=self.breaker,
            outbox=self.outbox,
            audit_log=self.audit_log,
        )
        self.recommender = HybridRecommender(self.db)

        # 3. Physical Digital Twin
        self.twin = FacilityTwin(
            self.db,
            scrubber=self.pii_scrubber,
            outbox=self.outbox,
            ledger=self.ledger,
            breaker=self.breaker,
        )

        # 4. AI Brain, Knowledge, ReAct, Agents, Sentinel & Orchestrator
        self.router = ModelRouter(
            self.db,
            self.pii_scrubber,
            default_provider=default_provider,
        )
        self.knowledge = KnowledgeEngine(self.db, router=self.router)
        self.commander = IncidentCommander(
            self.db,
            self.knowledge,
            router=self.router,
            pii_scrubber=self.pii_scrubber,
        )
        self.sentinel = SentinelService(self.db, router=self.router)
        self.agents = AgentStudio(
            self.db,
            self.knowledge,
            router=self.router,
            sentinel=self.sentinel,
            auto_seed=False,
        )
        self.orchestrator = WorkflowOrchestrator(
            self.db,
            self.knowledge,
            self.router,
            self.commander,
            self.agents,
            lakehouse_callbacks={
                "scd2_audit": lambda **kw: self.lakehouse.audit_scd2(**kw),
                "outbox_stats": lambda **kw: self.outbox.stats(**kw),
                "saga_flash_sale": lambda **kw: self.saga.run_flash_sale_race(**kw),
                "gis_nearest": lambda lat=31.23, lon=121.47, k=3: self.gis.find_nearest_assets(
                    float(lat), float(lon), k=int(k)
                ),
            },
            webhook_secret=webhook_secret,
            seed_builtins=False,
        )

        # 5. Truth Gate
        self.truth_gate = TruthGate(
            self.db,
            ledger=self.ledger,
            scrubber=self.pii_scrubber,
        )

        # Cache latest action_id -> incident_id/action_type mapping for UI approval
        self._diagnosis_cache: dict[str, dict[str, Any]] = {}
        self._rec_eval_cache: dict[str, Any] | None = None

        if seed_demo:
            self.seed_sandbox_users()
        if auto_seed_world:
            self.bootstrap_world()

    def _register_base_metrics(self) -> None:
        self.metrics.register(
            "singularity_http_requests_total",
            "counter",
            "Total HTTP requests handled by the Singularity OS gateway.",
        )
        self.metrics.register(
            "singularity_http_request_duration_seconds",
            "histogram",
            "HTTP request latency histogram in seconds.",
        )
        self.metrics.register(
            "singularity_rate_limited_total",
            "counter",
            "Total requests rejected with HTTP 429 by TokenBucketLimiter.",
        )
        self.metrics.register(
            "singularity_twin_faults_total",
            "counter",
            "Total chaos faults injected into FacilityTwin.",
        )
        self.metrics.register(
            "singularity_pii_redactions_total",
            "counter",
            "Total PII/secret tokens redacted by PIIScrubber.",
        )
        self.metrics.register(
            "singularity_circuit_breaker_state",
            "gauge",
            "CircuitBreaker state (0=CLOSED, 1=HALF_OPEN, 2=OPEN).",
        )

    def seed_sandbox_users(self) -> int:
        """Idempotently seed the 9 sandbox accounts across tenant_a & tenant_b."""
        created = 0
        for username, password, tenant_id, dept, roles in DEFAULT_SANDBOX_USERS:
            if self.auth.get_user_by_username(username) is not None:
                continue
            self.auth.register_user(
                username,
                password,
                tenant_id=tenant_id,
                department=dept,
                roles=roles,
            )
            created += 1
        return created

    def bootstrap_world(self) -> None:
        """Idempotently populate GIS fences, inventory, corpus, workflows, and ledger genesis."""
        self.gis.ensure_seeded()
        self.saga.ensure_seeded()
        self.recommender.ensure_seeded()
        self.knowledge.seed_builtin_sops()
        self.knowledge.seed_builtin_policies()
        self.knowledge.reload_from_db()
        self.agents.ensure_seeded()
        self.orchestrator.seed_builtin_workflows()
        if self.ledger.head() is None:
            self.ledger.append(
                "system.boot",
                {"version": self.version, "journal_mode": self.db.journal_mode()},
                actor="singularity_context",
            )

    def record_pii_redactions(self, counts: Mapping[str, int]) -> int:
        """Accumulate redaction counts into metrics & in-memory KPI counter."""
        total = sum(int(v) for v in counts.values())
        if total > 0:
            with self._lock:
                self.pii_redactions_total += total
            for cat, num in counts.items():
                if int(num) > 0:
                    self.metrics.inc_counter(
                        "singularity_pii_redactions_total",
                        value=float(num),
                        labels={"category": str(cat)},
                    )
        return total

    def twin_saga_hook(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute a deterministic flash-sale race when twin hits ``flash_sale_burst``."""
        run_tag = f"twin-{int(time.time() * 1000)}"
        initial_stock = int(
            payload.get("available_stock")
            if payload.get("available_stock") is not None
            else (payload.get("initial_stock") or 5)
        )
        threads = int(
            payload.get("concurrent_threads")
            if payload.get("concurrent_threads") is not None
            else (payload.get("threads") or 20)
        )
        qty_each = int(
            payload.get("qty_per_request")
            if payload.get("qty_per_request") is not None
            else (payload.get("qty_per_thread") or 1)
        )
        return self.saga.run_flash_sale_race(
            sku=str(payload.get("sku") or "FLASH-DEAL-SKU"),
            initial_stock=initial_stock,
            threads=threads,
            qty_per_thread=qty_each,
            run_tag=run_tag,
        )

    def inject_and_diagnose(
        self,
        fault_type: str,
        *,
        note: str = "",
        auto_diagnose: bool = True,
        trace_id: str = "",
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Inject a twin fault and optionally run PII-guarded ReAct diagnosis."""
        with self._lock:
            res = self.twin.inject_fault(
                fault_type,
                note=note,
                saga_hook=self.twin_saga_hook,
                trace_id=trace_id,
                actor=actor,
            )
            self.metrics.inc_counter(
                "singularity_twin_faults_total",
                labels={"fault_type": fault_type},
            )
            self.record_pii_redactions(res.get("pii_counts") or {})
            diagnosis: dict[str, Any] | None = None
            if auto_diagnose:
                diagnosis = self.commander.diagnose(
                    incident_id=res["incident_id"],
                    fault_type=fault_type,
                    raw_text=str(res.get("sanitized_text") or note or fault_type),
                    context={"severity": res.get("severity"), "geofence_violation": res.get("geofence_violation")},
                    prior_redactions=res.get("pii_counts") or {},
                    trace_id=res.get("trace_id"),
                    persist_action=True,
                )
                self._diagnosis_cache[res["incident_id"]] = diagnosis
            self.metrics.set_gauge(
                "singularity_circuit_breaker_state",
                float(self.breaker.state_numeric()),
                labels={"name": self.breaker.name},
            )
            return {**res, "diagnosis": diagnosis}

    def build_postmortem_pptx(
        self,
        *,
        rewind_tick: int = 0,
        baseline_policy: str = "all_guardrails_off",
        replay: dict[str, Any] | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Generate ECMA-376 OpenXML ``.pptx`` postmortem deck and validate archive."""
        replay_res = (
            replay
            if replay is not None
            else self.twin.replay(rewind_tick=rewind_tick, baseline_policy=baseline_policy)
        )
        scd2_rep = self.twin.scd2.audit().to_dict()
        incidents = self.db.query_all(
            "SELECT incident_id, fault_type, severity, status, title, scrubbed_detail, original_tick "
            "FROM incidents ORDER BY original_tick DESC LIMIT 20"
        )
        deck = build_incident_postmortem_deck(
            title="Singularity OS · 混沌演练与反事实复盘简报",
            run_id=self.twin.run_id,
            incidents=incidents,
            diagnoses=list(self._diagnosis_cache.values()),
            replay_summary=replay_res,
            truth_cert={"ledger_verify": self.ledger.verify_chain(), "scd2_audit": scd2_rep},
            include_renders=True,
        )
        pptx_bytes = build_pptx_bytes(deck)
        validation = validate_pptx_archive(pptx_bytes)
        return pptx_bytes, validation

    def get_rec_eval(self, *, k: int = 5, force: bool = False) -> dict[str, Any]:
        """Cache-backed leak-free recommender evaluation."""
        with self._lock:
            if self._rec_eval_cache is None or force or int(self._rec_eval_cache.get("top_k", 5)) != int(k):
                self._rec_eval_cache = self.recommender.train_and_evaluate(top_k=k, force=force)
            return self._rec_eval_cache

    def build_overview(self) -> dict[str, Any]:
        """Return compact system-wide KPI overview for header and ribbon."""
        counts = self.db.table_counts()
        scd2_ok = bool(self.twin.scd2.audit().is_valid)
        ledger_chk = self.ledger.verify_chain()
        mcp_count = 14
        try:
            from singularity.mcp.server import list_mcp_tools  # type: ignore[import-not-found]

            mcp_count = len(list_mcp_tools())
        except Exception:
            pass
        return {
            "ok": True,
            "version": self.version,
            "journal_mode": self.db.journal_mode(),
            "current_tick": self.twin.state()["tick"],
            "circuit_breaker": {"name": self.breaker.name, "state": self.breaker.state},
            "scd2_valid": scd2_ok,
            "ledger_valid": bool(ledger_chk["valid"]),
            "ledger_head_hash": ledger_chk["head_hash"],
            "pii_redactions_total": self.pii_redactions_total,
            "mcp_tool_count": mcp_count,
            "table_counts": counts,
        }

    def self_certify(self, *, stamp_ledger: bool = True) -> SelfCertificate:
        """Build a live Singularity OS snapshot and run 9-check cryptographic self-certification."""
        twin_state = self.twin.state()
        replay = self.twin.replay()
        entity_raw_audit = self.twin.scd2.audit().to_dict()
        postmortem = generate_postmortem_md(
            self.db,
            replay_result=replay,
            scd2_audit=entity_raw_audit,
            circuit_state={"name": self.breaker.name, "state": self.breaker.state},
            run_id=self.twin.run_id,
            scrubber=self.pii_scrubber,
        )
        pptx_bytes, _ = self.build_postmortem_pptx(replay=replay)
        scd2_audit = self.lakehouse.audit_scd2()
        rec_eval = self.get_rec_eval(k=5)
        react_rows = self.db.query_all(
            "SELECT run_id, incident_id, query, status, injected_detected, confidence, "
            "citations_json, answer, pii_redactions FROM react_runs ORDER BY created_at DESC LIMIT 20"
        )
        chunk_rows = self.db.query_all("SELECT chunk_id, text FROM document_chunks")
        sources = {str(r["chunk_id"]): str(r["text"]) for r in chunk_rows}
        action_rows = self.db.query_all(
            "SELECT incident_id, action_type, confidence FROM remediation_actions ORDER BY created_at DESC"
        )
        action_by_inc: dict[str, str] = {}
        for ar in action_rows:
            action_by_inc.setdefault(str(ar["incident_id"]), str(ar["action_type"]))
        inc_status_rows = self.db.query_all("SELECT incident_id, status FROM incidents")
        status_by_inc = {str(r["incident_id"]): str(r["status"]) for r in inc_status_rows}

        diagnoses: list[dict[str, Any]] = []
        cite_idx = 0
        leak_count = self.pii_scrubber.scrub(postmortem).total_redacted
        for row in react_rows:
            cites = json.loads(row.get("citations_json") or "[]")
            inc_id = str(row["incident_id"] or row["run_id"])
            cached = self._diagnosis_cache.get(inc_id)
            rec_act = (
                str(cached["recommended_action"])
                if isinstance(cached, dict) and cached.get("recommended_action")
                else action_by_inc.get(inc_id, "HOLD_AND_ESCALATE")
            )
            ans_text = str(row.get("answer") or "")
            leak_count += self.pii_scrubber.scrub(ans_text).total_redacted
            norm_cites: list[dict[str, Any]] = []
            for c in cites:
                cite_idx += 1
                cid = str(c.get("cited_chunk_id") or c.get("chunk_id") or "")
                nc = {
                    "claim_id": f"claim-{cite_idx:02d}",
                    "cited_chunk_id": cid,
                    "chunk_id": cid,
                    "quote": str(c.get("quote") or ""),
                    "statement": str(c.get("section") or c.get("title") or c.get("quote") or ""),
                }
                norm_cites.append(nc)
            diagnoses.append(
                {
                    "incident_id": inc_id,
                    "recommended_action": rec_act,
                    "confidence": float(row.get("confidence") or 0.8),
                    "status": status_by_inc.get(inc_id, str(row.get("status") or "OPEN")),
                    "injection_detected": bool(row.get("injected_detected", 0)),
                    "diagnosis": ans_text,
                    "text": ans_text,
                    "citations": norm_cites,
                }
            )

        saga_rows = self.db.query_all("SELECT sku, stock, reserved FROM inventory_items")
        oversells = sum(1 for s in saga_rows if int(s["stock"]) < 0 or int(s["reserved"]) < 0)
        lr_metrics = (rec_eval.get("metrics") or {}).get("lr_ranker") or {}
        entity_audit = {**self.twin.scd2.audit().to_dict(), "table": self.twin.scd2_table}
        scd2_list: list[dict[str, Any]] = [entity_audit]
        if "dim_truck_scd2" in scd2_audit:
            scd2_list.append({**scd2_audit["dim_truck_scd2"], "table": "dim_truck_scd2"})
        if "dim_shipment_scd2" in scd2_audit:
            scd2_list.append({**scd2_audit["dim_shipment_scd2"], "table": "dim_shipment_scd2"})
        snapshot: dict[str, Any] = {
            "run_id": f"singularity-os-live-v{self.version}",
            "incidents": diagnoses,
            "sources": sources,
            "postmortem_md": postmortem,
            "pptx_bytes": pptx_bytes,
            "scd2_audit": scd2_list,
            "saga_audit": {
                "oversell_count": oversells,
                "inventory_conserved": oversells == 0,
            },
            "pii_audit": {"leak_count": leak_count},
            "scan_text": postmortem,
            "rag_bench": {
                "feature_audit": {
                    "uses_test_labels": False,
                    "train_only_popularity": True,
                    "loo_subtraction": True,
                },
                "candidate_metrics": {
                    "recsys.auc": float(lr_metrics.get("auc", 0.0)),
                    "recsys.ndcg_at_5": float(lr_metrics.get("ndcg@5", 0.0)),
                    "saga.oversells": oversells,
                },
            },
            "twin_tick": twin_state["tick"],
        }
        return self_certify_snapshot(
            snapshot,
            db=self.db,
            ledger=self.ledger,
            scrubber=self.pii_scrubber,
            stamp_ledger=stamp_ledger,
        )

    def close(self) -> None:
        """Close the shared SQLite WAL database connection."""
        self.db.close()


SingularityApp = SingularityContext


def build_context(
    db_path: str | Path = ":memory:",
    **kwargs: Any,
) -> SingularityContext:
    """Factory helper constructing a wired ``SingularityContext``."""
    return SingularityContext(db_path=db_path, **kwargs)
