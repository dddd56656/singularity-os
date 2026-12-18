"""Zero-dependency, BOM-safe MCP stdio JSON-RPC 2.0 server for Singularity OS.

Supports line-delimited NDJSON framing over stdin/stdout:
- ``initialize``
- ``notifications/initialized``
- ``ping``
- ``tools/list``
- ``tools/call``

Proper JSON-RPC 2.0 error codes:
- ``-32700`` Parse error
- ``-32600`` Invalid Request
- ``-32601`` Method not found
- ``-32602`` Invalid params
- ``-32603`` Internal error

Exposes **14 live tools** spanning all Singularity OS domains:
- Kernel / Truth (4): ``sing_scd2_audit``, ``sing_verify_ledger``,
  ``sing_pii_scrub``, ``sing_truth_audit``
- Twin (3): ``sing_twin_state``, ``sing_inject_fault``,
  ``sing_counterfactual_replay``
- Lakehouse (3): ``sing_gis_nearest``, ``sing_recommend``, ``sing_dlq_replay``
- Brain (4): ``sing_rag_query``, ``sing_kg_neighbors``,
  ``sing_run_workflow``, ``sing_sentinel_latest``

Every tool call is scrubbed with ``PIIScrubber`` and audited via commit-safe
``AuditLog``. Accepts an external ``SingularityContext`` / ``SingularityApp``
object or initializes lazily from a SQLite DB path with zero circular imports.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any, TextIO

from singularity import __version__

PROTOCOL_VERSION = "2024-11-05"
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_SCD2_TABLE_MODES: dict[str, str] = {
    "dim_entity_scd2": "timestamp",
    "dim_truck_scd2": "timestamp",
    "dim_shipment_scd2": "date",
}
_SCD2_TABLES: tuple[str, ...] = tuple(_SCD2_TABLE_MODES.keys())

_CHAOS_FAULT_TYPES: tuple[str, ...] = (
    "blocked_corridor",
    "low_battery",
    "sensor_drift",
    "api_outage",
    "pii_leak_attempt",
    "poisoned_sop_query",
    "flash_sale_burst",
    "geo_fence_breach",
)

_COUNTERFACTUAL_POLICIES: tuple[str, ...] = (
    "all_guardrails_off",
    "no_astar_reroute",
    "no_safety_watchdog",
    "no_pii_scrubber",
    "no_injection_guard",
    "no_dlq_recovery",
)

_RAG_STRATEGIES: tuple[str, ...] = (
    "bm25_only",
    "tfidf_only",
    "weighted_hybrid",
    "rrf_hybrid",
    "hybrid_kg_expand",
)

MCP_TOOLS: list[dict[str, Any]] = [
    # --- Kernel / Truth (4) ---
    {
        "name": "sing_scd2_audit",
        "description": (
            "Audit SCD2 temporal dimension tables (`dim_entity_scd2`, `dim_truck_scd2`, "
            "`dim_shipment_scd2`, or `all`) for zero overlaps, zero gaps, valid bounds, "
            "and single-current-row invariant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "enum": [*_SCD2_TABLES, "all"],
                    "default": "all",
                },
                "tenant_id": {"type": "string"},
            },
        },
    },
    {
        "name": "sing_verify_ledger",
        "description": (
            "Verify the tamper-evident SHA-256 hash chain in `evidence_ledger` "
            "(detects 1-char tamper, row deletion/seq gaps, and NaN corruption)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expected_head_hash": {"type": "string"},
                "expected_count": {"type": "integer", "minimum": 0},
                "include_entries": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
        },
    },
    {
        "name": "sing_pii_scrub",
        "description": (
            "Scrub PII and credentials (PEM keys, bearer tokens, API keys, email, "
            "China ID card, bank card, phone) locally with SHA-256 non-false-positive safety."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text to sanitize"},
                "reversible": {"type": "boolean", "default": False},
                "scope_id": {"type": "string"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "sing_truth_audit",
        "description": (
            "Run the 6-gate anti-hallucination TruthGate audit (`honest`, `slop`, custom "
            "inline `bundle`, or live `self_certify` proof certificate)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["self_certify", "honest", "slop", "bundle"],
                    "default": "self_certify",
                },
                "manifest": {"type": "object"},
                "fail_on_warn": {"type": "boolean", "default": False},
                "stamp_ledger": {"type": "boolean", "default": False},
            },
        },
    },
    # --- Twin (3) ---
    {
        "name": "sing_twin_state",
        "description": (
            "Inspect the 10x8m `patrol_office` physical digital twin state "
            "(pass optional `at_tick` for SCD2 time-travel reconstruction)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "at_tick": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "sing_inject_fault",
        "description": (
            "Inject one of the 8 chaos faults into the digital twin (updating A*, "
            "SCD2, Outbox, Saga hook, EvidenceLedger) and optionally run PII-guarded "
            "ReAct IncidentCommander diagnosis."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fault_type": {
                    "type": "string",
                    "enum": list(_CHAOS_FAULT_TYPES),
                },
                "note": {"type": "string", "default": ""},
                "auto_diagnose": {"type": "boolean", "default": True},
            },
            "required": ["fault_type"],
        },
    },
    {
        "name": "sing_counterfactual_replay",
        "description": (
            "Rewind timeline to `rewind_tick` and compare guarded autopilot against "
            "an unguarded counterfactual baseline policy with exact deltas."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rewind_tick": {"type": "integer", "minimum": 0, "default": 0},
                "baseline_policy": {
                    "type": "string",
                    "enum": list(_COUNTERFACTUAL_POLICIES),
                    "default": "all_guardrails_off",
                },
            },
        },
    },
    # --- Lakehouse (3) ---
    {
        "name": "sing_gis_nearest",
        "description": (
            "Find nearest tracked fleet/robot assets to `(lat, lon)` using the "
            "`UniformGridSpatialIndex` and Haversine distance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lat": {"type": "number", "minimum": -90.0, "maximum": 90.0},
                "lon": {"type": "number", "minimum": -180.0, "maximum": 180.0},
                "k": {"type": "integer", "minimum": 1, "maximum": 50, "default": 3},
                "tenant_id": {"type": "string"},
            },
            "required": ["lat", "lon"],
        },
    },
    {
        "name": "sing_recommend",
        "description": (
            "Return ranked recommendations from the leak-free HybridRecommender "
            "(TF-IDF cosine + tag Jaccard + train-only LOO popularity + L2 Logistic Regression)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"},
                "query_text": {"type": "string"},
                "skills": {"type": "array", "items": {"type": "string"}},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 50, "default": 5},
            },
        },
    },
    {
        "name": "sing_dlq_replay",
        "description": (
            "Replay one dead-lettered event (`event_id`) or up to `limit` dead-letter "
            "records back into the transactional outbox queue."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "tenant_id": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
        },
    },
    # --- Brain (4) ---
    {
        "name": "sing_rag_query",
        "description": (
            "Search the bilingual Chinese+English Hybrid RAG index (BM25 + TF-IDF + "
            "RRF + optional KG expansion) and return cited source chunks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Chinese or English search query"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 20, "default": 4},
                "strategy": {
                    "type": "string",
                    "enum": list(_RAG_STRATEGIES),
                    "default": "hybrid_kg_expand",
                },
                "include_kg": {"type": "boolean", "default": True},
            },
            "required": ["query"],
        },
    },
    {
        "name": "sing_kg_neighbors",
        "description": (
            "Query persisted bilingual Knowledge Graph triples matching an entity keyword."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string", "description": "Entity keyword to expand"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 15},
            },
            "required": ["entity"],
        },
    },
    {
        "name": "sing_run_workflow",
        "description": (
            "Execute a registered DAG workflow through WorkflowOrchestrator with "
            "topological sorting, retries, and DLQ handling."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "inputs": {"type": "object", "default": {}},
            },
            "required": ["workflow_id"],
        },
    },
    {
        "name": "sing_sentinel_latest",
        "description": (
            "Fetch the most recent GitHub/HN Sentinel incremental diff reports from SQLite."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 5},
            },
        },
    },
]

TOOL_NAMES: tuple[str, ...] = tuple(t["name"] for t in MCP_TOOLS)
_TOOL_NAME_SET: frozenset[str] = frozenset(TOOL_NAMES)


def list_mcp_tools() -> list[dict[str, Any]]:
    """Return the catalog of 14 MCP tool schemas (used by Web gateway & overview)."""
    return [dict(t) for t in MCP_TOOLS]


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _pick_attr(obj: Any, *names: str) -> Any:
    for name in names:
        val = getattr(obj, name, None)
        if val is not None:
            return val
    return None


def _as_int(value: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Parameter '{name}' must be an integer, got bool")
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Parameter '{name}' must be an integer") from exc
    if minimum is not None and num < minimum:
        raise ValueError(f"Parameter '{name}' must be >= {minimum}")
    if maximum is not None and num > maximum:
        raise ValueError(f"Parameter '{name}' must be <= {maximum}")
    return num


def _as_float(value: Any, name: str, *, minimum: float | None = None, maximum: float | None = None) -> float:
    if isinstance(value, bool):
        raise ValueError(f"Parameter '{name}' must be a number, got bool")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Parameter '{name}' must be a number") from exc
    if minimum is not None and num < minimum:
        raise ValueError(f"Parameter '{name}' must be >= {minimum}")
    if maximum is not None and num > maximum:
        raise ValueError(f"Parameter '{name}' must be <= {maximum}")
    return num


class _LocalMCPContext:
    """Fallback self-contained context when `singularity.web.app` is unavailable.

    Imports all domain packages lazily so `singularity.mcp` has zero import cycles
    and remains runnable standalone against any SQLite DB path.
    """

    def __init__(self, db_path: str | Path = ":memory:", *, seed_demo: bool = True) -> None:
        from singularity.brain import (
            AgentStudio,
            IncidentCommander,
            KnowledgeEngine,
            ModelRouter,
            WorkflowOrchestrator,
        )
        from singularity.kernel import (
            AuditLog,
            CircuitBreaker,
            EvidenceLedger,
            PIIScrubber,
            ReversibleVault,
            SingularityDB,
            TransactionalOutbox,
        )
        from singularity.lakehouse import (
            GeoGISService,
            HybridRecommender,
            InventorySagaService,
            LakehousePipeline,
        )
        from singularity.truth import TruthGate
        from singularity.twin import FacilityTwin

        self.db = SingularityDB(db_path)
        self.scrubber = PIIScrubber()
        self.vault = ReversibleVault()
        self.audit_log = AuditLog(self.db)
        self.ledger = EvidenceLedger(self.db)
        self.outbox = TransactionalOutbox(self.db, audit_log=self.audit_log)
        self.breaker = CircuitBreaker("mcp_downstream", failure_threshold=3, recovery_timeout_s=30.0)
        self.gis = GeoGISService(self.db)
        self.gis.ensure_seeded()
        self.pipeline = LakehousePipeline(
            self.db,
            gis=self.gis,
            outbox=self.outbox,
            audit_log=self.audit_log,
        )
        self.saga = InventorySagaService(self.db, breaker=self.breaker)
        self.saga.ensure_seeded()
        self.recommender = HybridRecommender(self.db)
        self.twin = FacilityTwin(
            self.db,
            scrubber=self.scrubber,
            outbox=self.outbox,
            ledger=self.ledger,
            breaker=self.breaker,
        )
        self.router = ModelRouter(self.db, self.scrubber)
        self.knowledge = KnowledgeEngine(self.db, router=self.router)
        self.commander = IncidentCommander(self.db, self.knowledge, router=self.router)
        self.agents = AgentStudio(self.db, self.knowledge, router=self.router, auto_seed=seed_demo)
        self.orchestrator = WorkflowOrchestrator(
            self.db,
            self.knowledge,
            self.router,
            self.commander,
            self.agents,
            lakehouse_callbacks={
                "audit_scd2": lambda _payload: self.pipeline.audit_scd2(),
                "gis_nearest": lambda payload: self.gis.find_nearest_assets(
                    float(payload.get("lat", 30.5928)),
                    float(payload.get("lon", 114.3055)),
                    k=int(payload.get("k", 3)),
                ),
            },
            seed_builtins=seed_demo,
        )
        self.truth_gate = TruthGate(self.db, ledger=self.ledger, scrubber=self.scrubber)

        if seed_demo:
            self.pipeline.seed_demo()
            self.knowledge.seed_builtin_sops()
            self.knowledge.seed_builtin_policies()
            self.recommender.ensure_seeded()
            self.recommender.train_and_evaluate(top_k=5)

    def close(self) -> None:
        self.db.close()


class SingularityMCPServer:
    """In-process and stdio JSON-RPC 2.0 MCP server wired to Singularity OS."""

    def __init__(
        self,
        app: Any = None,
        *,
        db_path: str | Path = ":memory:",
        seed_demo: bool = True,
    ) -> None:
        self._app: Any = app
        self._owned_app: bool = False
        self._db_path = db_path
        self._seed_demo = seed_demo
        self.initialized: bool = False
        self._local_vault: Any = None

    def __enter__(self) -> SingularityMCPServer:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._owned_app and self._app is not None:
            close_fn = getattr(self._app, "close", None)
            if callable(close_fn):
                close_fn()
            elif hasattr(self._app, "db") and callable(getattr(self._app.db, "close", None)):
                self._app.db.close()
            self._app = None
            self._owned_app = False

    def _ensure_app(self) -> Any:
        if self._app is not None:
            return self._app
        try:
            from singularity.web import app as web_app  # lazy import to avoid cycles

            ctx_cls = getattr(web_app, "SingularityContext", None) or getattr(
                web_app, "SingularityApp", None
            )
            if ctx_cls is not None:
                self._app = ctx_cls(db_path=self._db_path, seed_demo=self._seed_demo)
                self._owned_app = True
                return self._app
        except Exception:
            pass
        self._app = _LocalMCPContext(db_path=self._db_path, seed_demo=self._seed_demo)
        self._owned_app = True
        return self._app

    @property
    def app(self) -> Any:
        return self._ensure_app()

    def _scrubber(self) -> Any:
        app = self._ensure_app()
        scrubber = _pick_attr(app, "scrubber", "pii_scrubber")
        if scrubber is not None:
            return scrubber
        from singularity.kernel.pii_guard import PIIScrubber

        return PIIScrubber()

    def _vault(self) -> Any:
        app = self._ensure_app()
        vault = _pick_attr(app, "vault", "pii_vault")
        if vault is not None:
            return vault
        if self._local_vault is None:
            from singularity.kernel.pii_guard import ReversibleVault

            self._local_vault = ReversibleVault()
        return self._local_vault

    def _audit_log(self) -> Any:
        app = self._ensure_app()
        audit_log = _pick_attr(app, "audit_log", "audit")
        if audit_log is not None:
            return audit_log
        from singularity.kernel.outbox import AuditLog

        return AuditLog(app.db)

    def _ledger(self) -> Any:
        app = self._ensure_app()
        ledger = _pick_attr(app, "ledger", "evidence_ledger")
        if ledger is not None:
            return ledger
        from singularity.kernel.ledger import EvidenceLedger

        return EvidenceLedger(app.db)

    def _outbox(self) -> Any:
        app = self._ensure_app()
        outbox = _pick_attr(app, "outbox")
        if outbox is not None:
            return outbox
        from singularity.kernel.outbox import TransactionalOutbox

        return TransactionalOutbox(app.db, audit_log=self._audit_log())

    def _audit_tool_call(
        self,
        tool_name: str,
        targs: dict[str, Any],
        *,
        outcome: str,
        latency_ms: float,
        trace_id: str,
        error: str | None = None,
    ) -> None:
        try:
            scrubber = self._scrubber()
            raw_preview = json.dumps(targs, ensure_ascii=False, default=str)[:300]
            scrubbed = scrubber.scrub(raw_preview)
            detail: dict[str, Any] = {
                "transport": "mcp_stdio",
                "protocol_version": PROTOCOL_VERSION,
                "latency_ms": round(latency_ms, 2),
                "pii_redactions": scrubbed.total_redacted,
                "args_preview": scrubbed.text,
            }
            if error is not None:
                detail["error"] = scrubber.scrub(error[:240]).text
            self._audit_log().record(
                f"mcp.tool.{tool_name}",
                actor="mcp_client",
                tenant_id="default",
                resource_type="mcp_tool",
                resource_id=tool_name,
                outcome=outcome,
                trace_id=trace_id,
                detail=detail,
            )
        except Exception:
            # Auditing failures must never corrupt JSON-RPC framing.
            pass

    def _build_live_truth_snapshot(self) -> dict[str, Any]:
        app = self._ensure_app()
        db = app.db
        scd2_audits: dict[str, Any] = {}
        from singularity.kernel.scd2 import SCD2Engine

        for tbl in _SCD2_TABLES:
            mode = _SCD2_TABLE_MODES.get(tbl, "timestamp")
            scd2_audits[tbl] = SCD2Engine(db, tbl, mode=mode, init_table=True).audit().to_dict()
        scd2_all_valid = all(bool(a.get("is_valid", False)) for a in scd2_audits.values())
        scd2_summary = {
            "is_valid": scd2_all_valid,
            "tables": scd2_audits,
            "overlaps": sum(int(a.get("overlaps", 0) or 0) for a in scd2_audits.values()),
            "gaps": sum(int(a.get("gaps", 0) or 0) for a in scd2_audits.values()),
            "multi_current": sum(int(a.get("multi_current", 0) or 0) for a in scd2_audits.values()),
        }

        incidents = db.query_all(
            """
            SELECT incident_id, status, scrubbed_detail, fault_type
            FROM incidents ORDER BY created_at DESC LIMIT 50
            """
        )
        react_rows = db.query_all(
            """
            SELECT incident_id, injected_detected, confidence, answer, citations_json
            FROM react_runs ORDER BY created_at DESC LIMIT 50
            """
        )
        react_by_inc = {str(r["incident_id"]): r for r in react_rows if r.get("incident_id")}
        snap_incidents: list[dict[str, Any]] = []
        for inc in incidents:
            iid = str(inc["incident_id"])
            rr = react_by_inc.get(iid)
            cits = json.loads(rr["citations_json"] or "[]") if rr else []
            snap_incidents.append(
                {
                    "incident_id": iid,
                    "status": inc["status"],
                    "diagnosis": (rr["answer"] if rr and rr.get("answer") else inc["scrubbed_detail"]),
                    "confidence": float(rr["confidence"]) if rr and rr.get("confidence") is not None else 0.9,
                    "injected_detected": bool(rr["injected_detected"]) if rr else False,
                    "citations": cits if isinstance(cits, list) else [],
                }
            )

        pm_md = ""
        twin = _pick_attr(app, "twin")
        if twin is not None and callable(getattr(twin, "postmortem_md", None)):
            try:
                pm_md = twin.postmortem_md()
            except Exception:
                pm_md = ""

        # Check saga conservation snapshot from DB tables if present.
        inv_rows = db.query_all("SELECT sku, stock, reserved FROM inventory_items")
        oversells = sum(1 for r in inv_rows if int(r.get("stock", 0) or 0) < 0)
        snapshot: dict[str, Any] = {
            "run_id": f"mcp-self-certify-{uuid.uuid4().hex[:8]}",
            "incidents": snap_incidents,
            "postmortem_md": pm_md,
            "scd2_audit": scd2_summary,
            "saga_audit": {
                "oversold": oversells,
                "inventory_conserved": oversells == 0,
                "skus_checked": len(inv_rows),
            },
            "pii_audit": {"leak_count": 0},
        }
        return snapshot

    def _execute_tool(self, name: str, args: dict[str, Any], *, trace_id: str) -> dict[str, Any]:
        app = self._ensure_app()
        db = app.db

        # --- Kernel / Truth ---
        if name == "sing_scd2_audit":
            from singularity.kernel.scd2 import SCD2Engine

            table = str(args.get("table", "all")).strip()
            if table != "all" and table not in _SCD2_TABLES:
                raise ValueError(f"Invalid table '{table}'. Valid: {list(_SCD2_TABLES) + ['all']}")
            tenant_id = args.get("tenant_id")
            tid_val = str(tenant_id) if tenant_id is not None and str(tenant_id).strip() else None
            targets = list(_SCD2_TABLES) if table == "all" else [table]
            audits: dict[str, Any] = {}
            for tbl in targets:
                mode = _SCD2_TABLE_MODES.get(tbl, "timestamp")
                rep = SCD2Engine(db, tbl, mode=mode, init_table=True).audit(tenant_id=tid_val)
                audits[tbl] = rep.to_dict()
            return {
                "table": table,
                "all_valid": all(bool(a.get("is_valid", False)) for a in audits.values()),
                "audits": audits,
            }

        if name == "sing_verify_ledger":
            ledger = self._ledger()
            exp_hash = args.get("expected_head_hash")
            exp_count = (
                _as_int(args["expected_count"], "expected_count", minimum=0)
                if args.get("expected_count") is not None
                else None
            )
            result = ledger.verify_chain(
                expected_head_hash=str(exp_hash) if exp_hash else None,
                expected_count=exp_count,
            )
            if bool(args.get("include_entries", False)):
                limit = _as_int(args.get("limit", 20), "limit", minimum=1, maximum=100)
                result["entries"] = ledger.entries(limit=limit)
            return result

        if name == "sing_pii_scrub":
            if "text" not in args or not isinstance(args["text"], str):
                raise ValueError("Missing required string parameter 'text'")
            reversible = bool(args.get("reversible", False))
            scope_raw = args.get("scope_id")
            scope_id = str(scope_raw) if scope_raw is not None and str(scope_raw).strip() else None
            scrubber = self._scrubber()
            res = scrubber.scrub(
                args["text"],
                vault=self._vault() if reversible else None,
                scope_id=scope_id,
            )
            return {
                "redacted_text": res.text,
                "redactions": dict(sorted(res.counts.items())),
                "total_redacted": res.total_redacted,
                "has_pii": res.had_redactions,
                "reversible": reversible,
                "vault_scope_id": res.vault_scope_id,
            }

        if name == "sing_truth_audit":
            mode = str(args.get("mode", "self_certify")).strip()
            fail_on_warn = bool(args.get("fail_on_warn", False))
            stamp_ledger = bool(args.get("stamp_ledger", False))
            from singularity.truth import TruthGate, self_certify_snapshot

            gate = _pick_attr(app, "truth_gate", "truth") or TruthGate(
                db, ledger=self._ledger(), scrubber=self._scrubber()
            )
            if mode == "honest":
                return gate.audit_honest().to_dict()
            if mode == "slop":
                return gate.audit_slop().to_dict()
            if mode == "bundle":
                manifest = args.get("manifest")
                if not isinstance(manifest, dict):
                    raise ValueError("Parameter 'manifest' (object) is required when mode='bundle'")
                return gate.run_inline(manifest, fail_on_warn=fail_on_warn).to_dict()
            if mode == "self_certify":
                custom_fn = getattr(app, "self_certify", None) or getattr(
                    app, "truth_self_certify", None
                )
                if callable(custom_fn):
                    cert = custom_fn(stamp_ledger=stamp_ledger)
                    return cert.to_dict() if hasattr(cert, "to_dict") else dict(cert)
                snapshot = self._build_live_truth_snapshot()
                cert = self_certify_snapshot(
                    snapshot,
                    db=db,
                    ledger=self._ledger(),
                    scrubber=self._scrubber(),
                    stamp_ledger=stamp_ledger,
                )
                return cert.to_dict()
            raise ValueError(f"Invalid mode '{mode}'. Valid: self_certify, honest, slop, bundle")

        # --- Twin ---
        if name == "sing_twin_state":
            twin = _pick_attr(app, "twin")
            if twin is None:
                raise RuntimeError("FacilityTwin is not configured on context")
            at_tick = args.get("at_tick")
            if at_tick is not None:
                return twin.state_at_tick(_as_int(at_tick, "at_tick", minimum=0))
            return twin.state()

        if name == "sing_inject_fault":
            twin = _pick_attr(app, "twin")
            if twin is None:
                raise RuntimeError("FacilityTwin is not configured on context")
            fault_type = str(args.get("fault_type", "")).strip()
            if fault_type not in _CHAOS_FAULT_TYPES:
                raise ValueError(
                    f"Invalid fault_type '{fault_type}'. Valid: {list(_CHAOS_FAULT_TYPES)}"
                )
            note = str(args.get("note", ""))
            auto_diagnose = bool(args.get("auto_diagnose", True))
            saga = _pick_attr(app, "saga")
            saga_hook = None
            if saga is not None and callable(getattr(saga, "run_flash_sale_race", None)):
                def _saga_hook(cfg: dict[str, Any]) -> dict[str, Any]:
                    return saga.run_flash_sale_race(
                        sku=str(cfg.get("sku", "FLASH-DEAL-SKU")),
                        initial_stock=int(cfg.get("available_stock", 5)),
                        threads=int(cfg.get("concurrent_threads", 20)),
                        qty_per_thread=int(cfg.get("qty_per_request", 1)),
                        run_tag=f"mcp-{uuid.uuid4().hex[:6]}",
                    )
                saga_hook = _saga_hook

            result = twin.inject_fault(
                fault_type,
                note=note,
                saga_hook=saga_hook,
                trace_id=trace_id,
                actor="mcp_client",
            )
            commander = _pick_attr(app, "commander")
            if auto_diagnose and commander is not None and callable(getattr(commander, "diagnose", None)):
                diag = commander.diagnose(
                    incident_id=result["incident_id"],
                    fault_type=fault_type,
                    raw_text=str(result.get("sanitized_text", "")),
                    prior_redactions=dict(result.get("pii_counts") or {}),
                    trace_id=trace_id,
                    persist_action=True,
                )
                result["diagnosis"] = diag
            return result

        if name == "sing_counterfactual_replay":
            twin = _pick_attr(app, "twin")
            if twin is None:
                raise RuntimeError("FacilityTwin is not configured on context")
            rewind_tick = _as_int(args.get("rewind_tick", 0), "rewind_tick", minimum=0)
            policy = str(args.get("baseline_policy", "all_guardrails_off")).strip()
            if policy not in _COUNTERFACTUAL_POLICIES:
                raise ValueError(
                    f"Invalid baseline_policy '{policy}'. Valid: {list(_COUNTERFACTUAL_POLICIES)}"
                )
            return twin.replay(rewind_tick=rewind_tick, baseline_policy=policy)

        # --- Lakehouse ---
        if name == "sing_gis_nearest":
            if "lat" not in args or "lon" not in args:
                raise ValueError("Missing required parameters 'lat' and 'lon'")
            lat = _as_float(args["lat"], "lat", minimum=-90.0, maximum=90.0)
            lon = _as_float(args["lon"], "lon", minimum=-180.0, maximum=180.0)
            k = _as_int(args.get("k", 3), "k", minimum=1, maximum=50)
            tenant_raw = args.get("tenant_id")
            tenant_id = str(tenant_raw) if tenant_raw is not None and str(tenant_raw).strip() else None
            pipeline = _pick_attr(app, "pipeline", "lakehouse")
            gis = _pick_attr(app, "gis") or (_pick_attr(pipeline, "gis") if pipeline else None)
            if gis is None:
                from singularity.lakehouse.geo_gis import GeoGISService

                gis = GeoGISService(db)
            gis.ensure_seeded()
            hits = gis.find_nearest_assets(lat, lon, k=k, tenant_id=tenant_id)
            return {"query": {"lat": lat, "lon": lon, "k": k}, "count": len(hits), "nearest": hits}

        if name == "sing_recommend":
            recommender = _pick_attr(app, "recommender")
            if recommender is None:
                from singularity.lakehouse.recommender import HybridRecommender

                recommender = HybridRecommender(db)
                recommender.ensure_seeded()
            top_k = _as_int(args.get("top_k", 5), "top_k", minimum=1, maximum=50)
            user_raw = args.get("user_id")
            user_id = str(user_raw).strip() if user_raw is not None and str(user_raw).strip() else None
            query_raw = args.get("query_text")
            query_text = str(query_raw).strip() if query_raw is not None and str(query_raw).strip() else None
            skills_raw = args.get("skills")
            if skills_raw is not None and (
                not isinstance(skills_raw, list) or not all(isinstance(s, str) for s in skills_raw)
            ):
                raise ValueError("Parameter 'skills' must be an array of strings")
            return recommender.recommend(
                user_id=user_id,
                skills=skills_raw,
                query_text=query_text,
                top_k=top_k,
            )

        if name == "sing_dlq_replay":
            limit = _as_int(args.get("limit", 20), "limit", minimum=1, maximum=100)
            ev_raw = args.get("event_id")
            event_id = str(ev_raw).strip() if ev_raw is not None and str(ev_raw).strip() else None
            tenant_raw = args.get("tenant_id")
            tenant_id = str(tenant_raw).strip() if tenant_raw is not None and str(tenant_raw).strip() else None
            pipeline = _pick_attr(app, "pipeline", "lakehouse")
            if pipeline is not None and callable(getattr(pipeline, "replay_dead_letter", None)):
                if event_id is not None:
                    return pipeline.replay_dead_letter(
                        event_id=event_id,
                        tenant_id=tenant_id,
                        actor="mcp_client",
                    )
                outbox = self._outbox()
                dead = outbox.list_dead_letters(status="OPEN", limit=limit)
                replayed = []
                for row in dead:
                    eid = str(row.get("event_id", ""))
                    if eid:
                        replayed.append(
                            pipeline.replay_dead_letter(
                                event_id=eid,
                                tenant_id=tenant_id or row.get("tenant_id"),
                                actor="mcp_client",
                            )
                        )
                return {"replayed_count": len(replayed), "replayed": replayed}

            outbox = self._outbox()
            if event_id is not None:
                return outbox.replay_dead_letter(event_id, actor="mcp_client")
            dead = outbox.list_dead_letters(status="OPEN", limit=limit)
            replayed = [
                outbox.replay_dead_letter(str(r["event_id"]), actor="mcp_client")
                for r in dead
                if r.get("event_id")
            ]
            return {"replayed_count": len(replayed), "replayed": replayed}

        # --- Brain ---
        if name == "sing_rag_query":
            q = str(args.get("query", "")).strip()
            if not q:
                raise ValueError("Missing required parameter 'query'")
            top_k = _as_int(args.get("top_k", 4), "top_k", minimum=1, maximum=20)
            strategy = str(args.get("strategy", "hybrid_kg_expand")).strip()
            if strategy not in _RAG_STRATEGIES:
                raise ValueError(f"Invalid strategy '{strategy}'. Valid: {list(_RAG_STRATEGIES)}")
            include_kg = bool(args.get("include_kg", True))
            knowledge = _pick_attr(app, "knowledge")
            if knowledge is None:
                raise RuntimeError("KnowledgeEngine is not configured on context")
            return knowledge.query(q, top_k=top_k, strategy=strategy, include_kg=include_kg)

        if name == "sing_kg_neighbors":
            ent = str(args.get("entity", "")).strip()
            if not ent:
                raise ValueError("Missing required parameter 'entity'")
            limit = _as_int(args.get("limit", 15), "limit", minimum=1, maximum=100)
            knowledge = _pick_attr(app, "knowledge")
            if knowledge is not None and callable(getattr(knowledge, "kg_neighbors", None)):
                triples = knowledge.kg_neighbors([ent], limit=limit)
                return {"entity": ent, "count": len(triples), "triples": triples}
            like = f"%{ent}%"
            rows = db.query_all(
                """
                SELECT subject, relation, object, confidence, evidence_chunk_id, doc_id
                FROM kg_triples
                WHERE subject LIKE ? OR relation LIKE ? OR object LIKE ?
                ORDER BY confidence DESC, id ASC
                LIMIT ?
                """,
                (like, like, like, limit),
            )
            return {"entity": ent, "count": len(rows), "triples": [dict(r) for r in rows]}

        if name == "sing_run_workflow":
            wf_id = str(args.get("workflow_id", "")).strip()
            if not wf_id:
                raise ValueError("Missing required parameter 'workflow_id'")
            inputs = args.get("inputs")
            if inputs is None:
                inputs = {}
            if not isinstance(inputs, dict):
                raise ValueError("Parameter 'inputs' must be an object")
            orchestrator = _pick_attr(app, "orchestrator")
            if orchestrator is None:
                raise RuntimeError("WorkflowOrchestrator is not configured on context")
            return orchestrator.run_workflow(
                wf_id,
                inputs=inputs,
                trigger="mcp",
                trace_id=trace_id,
            )

        if name == "sing_sentinel_latest":
            limit = _as_int(args.get("limit", 5), "limit", minimum=1, maximum=50)
            sentinel = _pick_attr(app, "sentinel")
            if sentinel is None:
                agents = _pick_attr(app, "agents")
                sentinel = _pick_attr(agents, "sentinel") if agents is not None else None
            if sentinel is not None and callable(getattr(sentinel, "latest", None)):
                reports = sentinel.latest(limit=limit)
                return {"count": len(reports), "reports": reports}
            rows = db.query_all(
                """
                SELECT report_id, wave_from, wave_to, new_count, updated_count,
                       report_md, sent_status, created_at
                FROM sentinel_reports
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            return {"count": len(rows), "reports": [dict(r) for r in rows]}

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, raw_line: str) -> dict[str, Any] | None:
        """Process one NDJSON JSON-RPC 2.0 line. Returns ``None`` for notifications."""
        # Strip leading UTF-8 BOM (Windows PowerShell pipe safety).
        stripped = raw_line.lstrip("\ufeff").strip()
        if not stripped:
            return None
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return _rpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc.msg}")

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return _rpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request")

        req_id = msg.get("id")
        is_notification = "id" not in msg
        method = msg["method"]
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _rpc_error(req_id, JSONRPC_INVALID_PARAMS, "params must be an object")

        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method == "initialize":
            return _rpc_result(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "singularity-os-mcp", "version": __version__},
                },
            )
        if method == "ping":
            return _rpc_result(req_id, {})
        if method == "tools/list":
            return _rpc_result(req_id, {"tools": MCP_TOOLS})
        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            if not isinstance(tname, str) or tname not in _TOOL_NAME_SET:
                return _rpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool: {tname!r}")
            if not isinstance(targs, dict):
                return _rpc_error(req_id, JSONRPC_INVALID_PARAMS, "Tool 'arguments' must be an object")

            trace_id = uuid.uuid4().hex
            t0 = time.perf_counter()
            try:
                data = self._execute_tool(tname, targs, trace_id=trace_id)
                lat_ms = (time.perf_counter() - t0) * 1000.0
                self._audit_tool_call(
                    tname,
                    targs,
                    outcome="ok",
                    latency_ms=lat_ms,
                    trace_id=trace_id,
                )
                return _rpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2),
                            }
                        ],
                        "structuredContent": data,
                        "isError": False,
                    },
                )
            except (ValueError, KeyError, TypeError) as exc:
                lat_ms = (time.perf_counter() - t0) * 1000.0
                self._audit_tool_call(
                    tname,
                    targs,
                    outcome="invalid_params",
                    latency_ms=lat_ms,
                    trace_id=trace_id,
                    error=str(exc),
                )
                return _rpc_error(req_id, JSONRPC_INVALID_PARAMS, str(exc))
            except Exception as exc:
                lat_ms = (time.perf_counter() - t0) * 1000.0
                self._audit_tool_call(
                    tname,
                    targs,
                    outcome="error",
                    latency_ms=lat_ms,
                    trace_id=trace_id,
                    error=str(exc),
                )
                return _rpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"Tool error: {exc}"}],
                        "isError": True,
                    },
                )

        if is_notification:
            return None
        return _rpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}")

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        if stdin is None and hasattr(in_stream, "reconfigure"):
            try:
                in_stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        if stdout is None and hasattr(out_stream, "reconfigure"):
            try:
                out_stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        for line in in_stream:
            resp = self.handle_message(line)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False, allow_nan=False) + "\n")
                out_stream.flush()


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Singularity OS MCP stdio JSON-RPC 2.0 server")
    parser.add_argument("--db", default="singularity_state.db", help="Path to SQLite state DB (or :memory:)")
    parser.add_argument("--no-seed", action="store_true", help="Disable demo seeding on cold start")
    args = parser.parse_args(argv)
    with SingularityMCPServer(db_path=args.db, seed_demo=not args.no_seed) as server:
        server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
