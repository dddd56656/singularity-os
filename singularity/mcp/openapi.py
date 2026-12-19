"""OpenAPI 3.1.0 specification generator for Singularity OS.

Documents every HTTP route exposed by `singularity/web/server.py`, including
the `BearerAuth` JWT security scheme, `/metrics` (Prometheus 0.0.4), and
`/openapi.json`.
"""

from __future__ import annotations

from typing import Any

DEFAULT_API_VERSION = "1.0.0"

_BEARER_SECURITY: list[dict[str, list[str]]] = [{"BearerAuth": []}]


def _json_response(description: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    content_schema = schema or {"type": "object"}
    return {
        "description": description,
        "content": {
            "application/json": {
                "schema": content_schema,
            }
        },
    }


def _json_body(
    properties: dict[str, Any],
    required: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    body: dict[str, Any] = {
        "required": bool(required),
        "content": {"application/json": {"schema": schema}},
    }
    if description:
        body["description"] = description
    return body


def _op(
    summary: str,
    tags: list[str],
    *,
    auth: bool = False,
    rbac: str | None = None,
    parameters: list[dict[str, Any]] | None = None,
    request_body: dict[str, Any] | None = None,
    responses: dict[str, dict[str, Any]] | None = None,
    description: str = "",
) -> dict[str, Any]:
    op: dict[str, Any] = {
        "summary": summary,
        "tags": tags,
        "responses": responses or {"200": _json_response("OK")},
    }
    desc_parts = [description] if description else []
    if rbac:
        desc_parts.append(f"Required RBAC permission/role: `{rbac}`.")
    if desc_parts:
        op["description"] = " ".join(desc_parts)
    if auth:
        op["security"] = _BEARER_SECURITY
        op["responses"].setdefault("401", {"$ref": "#/components/responses/Unauthorized"})
        op["responses"].setdefault("403", {"$ref": "#/components/responses/Forbidden"})
    op["responses"].setdefault("429", {"$ref": "#/components/responses/RateLimited"})
    if parameters:
        op["parameters"] = parameters
    if request_body:
        op["requestBody"] = request_body
    return op


def _query_param(
    name: str,
    schema: dict[str, Any],
    *,
    required: bool = False,
    description: str = "",
) -> dict[str, Any]:
    param: dict[str, Any] = {
        "name": name,
        "in": "query",
        "required": required,
        "schema": schema,
    }
    if description:
        param["description"] = description
    return param


def build_openapi_spec(
    *,
    version: str = DEFAULT_API_VERSION,
    server_url: str = "http://127.0.0.1:8080",
    tool_count: int = 14,
) -> dict[str, Any]:
    """Build a complete OpenAPI 3.1.0 specification dict for Singularity OS."""
    paths: dict[str, dict[str, Any]] = {
        # --- System & Observability ---
        "/health": {
            "get": _op(
                "Liveness probe and unified runtime status",
                ["System"],
                responses={
                    "200": _json_response(
                        "Healthy service status",
                        {
                            "type": "object",
                            "properties": {
                                "ok": {"type": "boolean"},
                                "version": {"type": "string"},
                                "journal_mode": {"type": "string"},
                                "table_counts": {"type": "object"},
                            },
                        },
                    )
                },
            ),
        },
        "/metrics": {
            "get": _op(
                "Prometheus 0.0.4 text exposition metrics",
                ["System"],
                responses={
                    "200": {
                        "description": "Prometheus exposition metrics",
                        "content": {
                            "text/plain; version=0.0.4": {
                                "schema": {"type": "string"},
                            }
                        },
                    }
                },
            ),
        },
        "/openapi.json": {
            "get": _op(
                "OpenAPI 3.1.0 specification document",
                ["System"],
                responses={"200": _json_response("OpenAPI 3.1.0 JSON schema")},
            ),
        },
        "/api/overview": {
            "get": _op(
                "Unified KPI overview across Kernel, Twin, Lakehouse, Brain, and Truth",
                ["System"],
                responses={"200": _json_response("System-wide KPI snapshot")},
            ),
        },
        # --- Auth & RBAC ---
        "/api/auth/login": {
            "post": _op(
                "Authenticate and issue HS256 access + refresh JWT pair",
                ["Auth"],
                request_body=_json_body(
                    {
                        "username": {"type": "string"},
                        "password": {"type": "string", "format": "password"},
                        "role": {"type": "string"},
                    },
                    required=["username"],
                ),
                responses={
                    "200": _json_response("Issued JWT access/refresh token pair"),
                    "401": {"$ref": "#/components/responses/Unauthorized"},
                },
            ),
        },
        "/api/auth/refresh": {
            "post": _op(
                "Rotate refresh token (with replay-triggered family revocation)",
                ["Auth"],
                request_body=_json_body(
                    {"refresh_token": {"type": "string"}},
                    required=["refresh_token"],
                ),
                responses={
                    "200": _json_response("Rotated token pair"),
                    "401": {"$ref": "#/components/responses/Unauthorized"},
                },
            ),
        },
        "/api/auth/logout": {
            "post": _op(
                "Revoke current access JTI and refresh token family",
                ["Auth"],
                auth=True,
                request_body=_json_body(
                    {"refresh_token": {"type": "string"}},
                ),
                responses={"200": _json_response("Logged out and tokens revoked")},
            ),
        },
        "/api/auth/me": {
            "get": _op(
                "Return current authenticated user claims and RBAC permissions",
                ["Auth"],
                auth=True,
                responses={"200": _json_response("Current principal profile")},
            ),
        },
        # --- Physical Digital Twin & Chaos Engine ---
        "/api/twin/state": {
            "get": _op(
                "Inspect live or SCD2 time-travel digital twin state",
                ["Twin"],
                parameters=[
                    _query_param(
                        "at_tick",
                        {"type": "integer", "minimum": 0},
                        description="Optional tick for SCD2 time-travel state lookup.",
                    )
                ],
                responses={"200": _json_response("10x8m patrol_office twin state")},
            ),
        },
        "/api/twin/inject": {
            "post": _op(
                "Inject one of 8 chaos faults into the digital twin",
                ["Twin"],
                auth=True,
                rbac="twin:inject",
                request_body=_json_body(
                    {
                        "fault_type": {
                            "type": "string",
                            "enum": [
                                "blocked_corridor",
                                "low_battery",
                                "sensor_drift",
                                "api_outage",
                                "pii_leak_attempt",
                                "poisoned_sop_query",
                                "flash_sale_burst",
                                "geo_fence_breach",
                            ],
                        },
                        "note": {"type": "string", "default": ""},
                        "auto_diagnose": {"type": "boolean", "default": True},
                    },
                    required=["fault_type"],
                ),
                responses={"200": _json_response("Fault injection result and diagnosis")},
            ),
        },
        "/api/twin/execute": {
            "post": _op(
                "Approve/execute or reject a proposed remediation action",
                ["Twin"],
                auth=True,
                rbac="twin:write",
                request_body=_json_body(
                    {
                        "action_id": {"type": "string"},
                        "approve": {"type": "boolean", "default": True},
                    },
                    required=["action_id"],
                ),
                responses={"200": _json_response("Remediation execution outcome")},
            ),
        },
        "/api/twin/replay": {
            "get": _op(
                "Run counterfactual time-travel replay vs unguarded baseline policy",
                ["Twin"],
                parameters=[
                    _query_param("rewind_tick", {"type": "integer", "minimum": 0, "default": 0}),
                    _query_param(
                        "baseline_policy",
                        {
                            "type": "string",
                            "enum": [
                                "all_guardrails_off",
                                "no_astar_reroute",
                                "no_safety_watchdog",
                                "no_pii_scrubber",
                                "no_injection_guard",
                                "no_dlq_recovery",
                            ],
                            "default": "all_guardrails_off",
                        },
                    ),
                ],
                responses={"200": _json_response("Comparative counterfactual replay deltas")},
            ),
        },
        "/api/twin/postmortem": {
            "get": _op(
                "Download PII-sanitized Markdown incident postmortem report",
                ["Twin"],
                parameters=[
                    _query_param("rewind_tick", {"type": "integer", "minimum": 0, "default": 0}),
                    _query_param("baseline_policy", {"type": "string", "default": "all_guardrails_off"}),
                ],
                responses={
                    "200": {
                        "description": "Sanitized Markdown postmortem",
                        "content": {"text/markdown": {"schema": {"type": "string"}}},
                    }
                },
            ),
        },
        "/api/twin/pptx": {
            "get": _op(
                "Download ECMA-376 OpenXML (.pptx) incident postmortem presentation",
                ["Twin"],
                parameters=[
                    _query_param("rewind_tick", {"type": "integer", "minimum": 0, "default": 0}),
                    _query_param("baseline_policy", {"type": "string", "default": "all_guardrails_off"}),
                ],
                responses={
                    "200": {
                        "description": "Valid OOXML PowerPoint archive",
                        "content": {
                            "application/vnd.openxmlformats-officedocument.presentationml.presentation": {
                                "schema": {"type": "string", "format": "binary"},
                            }
                        },
                    }
                },
            ),
        },
        # --- Lakehouse, GIS, Saga & RecSys ---
        "/api/lakehouse/telemetry": {
            "post": _op(
                "Ingest fleet/robot telemetry event with anomaly detection, Outbox, and SCD2 transition",
                ["Lakehouse"],
                auth=True,
                rbac="telemetry:ingest",
                request_body=_json_body(
                    {
                        "entity_id": {"type": "string"},
                        "lat": {"type": "number"},
                        "lon": {"type": "number"},
                        "speed": {"type": "number"},
                        "fuel_pct": {"type": "number"},
                        "order_id": {"type": "string"},
                        "ts": {"type": "string"},
                    },
                    required=["entity_id"],
                ),
                responses={"200": _json_response("Ingested telemetry and triggered side effects")},
            ),
            "get": _op(
                "List recent lakehouse telemetry events",
                ["Lakehouse"],
                parameters=[
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 500, "default": 50})
                ],
                responses={"200": _json_response("Recent telemetry records")},
            ),
        },
        "/api/lakehouse/alerts": {
            "get": _op(
                "List active and historical lakehouse anomaly alerts",
                ["Lakehouse"],
                parameters=[
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 500, "default": 50})
                ],
                responses={"200": _json_response("Lakehouse alerts")},
            ),
        },
        "/api/lakehouse/orders": {
            "get": _op(
                "List orders and escalation states",
                ["Lakehouse"],
                responses={"200": _json_response("Orders with optimistic-lock versions")},
            ),
        },
        "/api/lakehouse/outbox": {
            "get": _op(
                "Inspect transactional outbox queue and dead-letter queue (DLQ)",
                ["Lakehouse"],
                responses={"200": _json_response("Outbox events and dead-letter records")},
            ),
        },
        "/api/lakehouse/dlq/replay": {
            "post": _op(
                "Replay dead-letter queue entries through transactional outbox",
                ["Lakehouse"],
                auth=True,
                rbac="outbox:replay",
                request_body=_json_body(
                    {
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                        "dlq_id": {"type": "string"},
                    }
                ),
                responses={"200": _json_response("DLQ replay summary")},
            ),
        },
        "/api/lakehouse/scd2": {
            "get": _op(
                "Query SCD2 state history, point-in-time snapshot, and invariant audit",
                ["Lakehouse"],
                parameters=[
                    _query_param(
                        "table",
                        {
                            "type": "string",
                            "enum": [
                                "dim_truck_scd2",
                                "dim_shipment_scd2",
                                "dim_entity_scd2",
                            ],
                            "default": "dim_truck_scd2",
                        },
                        description="SCD2 dimension table to query.",
                    ),
                    _query_param("key", {"type": "string"}),
                    _query_param(
                        "at_ts",
                        {
                            "type": "string",
                            "format": "date-time",
                            "example": "2026-12-01T00:00:00Z",
                        },
                        description="Optional ISO-8601 UTC timestamp for point-in-time SCD2 lookup.",
                    ),
                ],
                responses={"200": _json_response("SCD2 rows and audit result")},
            ),
        },
        "/api/lakehouse/gis/geojson": {
            "get": _op(
                "Export facility geo-fences and asset positions as RFC 7946 GeoJSON",
                ["Lakehouse"],
                responses={"200": _json_response("GeoJSON FeatureCollection")},
            ),
        },
        "/api/lakehouse/gis/nearest": {
            "get": _op(
                "Find nearest tracked assets using UniformGridSpatialIndex",
                ["Lakehouse"],
                parameters=[
                    _query_param("lat", {"type": "number"}, required=True),
                    _query_param("lon", {"type": "number"}, required=True),
                    _query_param("k", {"type": "integer", "minimum": 1, "maximum": 50, "default": 3}),
                ],
                responses={"200": _json_response("Nearest assets with Haversine distance")},
            ),
        },
        "/api/lakehouse/saga/reserve": {
            "post": _op(
                "Execute atomic inventory reservation Saga (RESERVE -> PAYMENT -> CONFIRM / COMPENSATE)",
                ["Lakehouse"],
                auth=True,
                rbac="saga:run",
                request_body=_json_body(
                    {
                        "sku": {"type": "string"},
                        "qty": {"type": "integer", "minimum": 1, "default": 1},
                        "order_id": {"type": "string"},
                        "simulate_payment_failure": {"type": "boolean", "default": False},
                        "flash_sale_threads": {"type": "integer", "minimum": 1, "maximum": 50},
                    }
                ),
                responses={"200": _json_response("Saga reservation result or flash-sale test report")},
            ),
        },
        "/api/lakehouse/inventory": {
            "get": _op(
                "List SKU stock levels and Saga run log",
                ["Lakehouse"],
                responses={"200": _json_response("Inventory items and recent Saga runs")},
            ),
        },
        "/api/lakehouse/recommend": {
            "get": _op(
                "Return hybrid TF-IDF + Jaccard + train-only LOO popularity + LR recommendations",
                ["Lakehouse"],
                parameters=[
                    _query_param("user_id", {"type": "string"}, required=True),
                    _query_param("top_k", {"type": "integer", "minimum": 1, "maximum": 50, "default": 5}),
                ],
                responses={"200": _json_response("Ranked item recommendations")},
            ),
        },
        "/api/lakehouse/recommend/eval": {
            "get": _op(
                "Evaluate recommender on leak-free user-level 70/30 split",
                ["Lakehouse"],
                parameters=[
                    _query_param("k", {"type": "integer", "minimum": 1, "maximum": 20, "default": 5})
                ],
                responses={"200": _json_response("AUC, Precision@K, Recall@K, NDCG@K, coverage, Gini")},
            ),
        },
        # --- AI Brain, RAG, KG, Orchestrator & Studio ---
        "/api/brain/ingest": {
            "post": _op(
                "Ingest Markdown/TXT/PDF text into boilerplate cleaner, diff, KG, and Hybrid RAG",
                ["Brain"],
                auth=True,
                rbac="brain:ingest",
                request_body=_json_body(
                    {
                        "text": {"type": "string"},
                        "source_name": {"type": "string", "default": "api_note.md"},
                        "version_tag": {"type": "string", "default": "v1"},
                    },
                    required=["text"],
                ),
                responses={"200": _json_response("Ingestion report with chunks, triples, and diff")},
            ),
        },
        "/api/brain/rag/query": {
            "post": _op(
                "Query bilingual BM25 + TF-IDF + RRF + KG-expanded Hybrid RAG",
                ["Brain"],
                request_body=_json_body(
                    {
                        "query": {"type": "string"},
                        "top_k": {"type": "integer", "minimum": 1, "maximum": 20, "default": 4},
                        "include_kg": {"type": "boolean", "default": True},
                    },
                    required=["query"],
                ),
                responses={"200": _json_response("Cited RAG chunks and KG neighbors")},
            ),
        },
        "/api/brain/rag/bench": {
            "get": _op(
                "Run multi-strategy RAG ablation benchmark with exact IDCG NDCG@K",
                ["Brain"],
                responses={"200": _json_response("Ablation metrics across retrieval strategies")},
            ),
        },
        "/api/brain/kg": {
            "get": _op(
                "List or export Knowledge Graph triples (json | jsonl | graphml | cypher)",
                ["Brain"],
                parameters=[
                    _query_param("entity", {"type": "string"}, description="Optional entity filter."),
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}),
                    _query_param(
                        "format",
                        {"type": "string", "enum": ["json", "jsonl", "graphml", "cypher"], "default": "json"},
                    ),
                ],
                responses={"200": _json_response("Knowledge Graph triples or export payload")},
            ),
        },
        "/api/brain/workflows": {
            "get": _op(
                "List registered DAG workflows and topological execution layers",
                ["Brain"],
                responses={"200": _json_response("Registered DAG workflows")},
            ),
        },
        "/api/brain/workflows/run": {
            "post": _op(
                "Execute a registered DAG workflow",
                ["Brain"],
                auth=True,
                rbac="brain:run",
                request_body=_json_body(
                    {
                        "workflow_id": {"type": "string"},
                        "inputs": {"type": "object", "default": {}},
                    },
                    required=["workflow_id"],
                ),
                responses={"200": _json_response("Workflow run summary and step traces")},
            ),
        },
        "/api/brain/react/run": {
            "post": _op(
                "Run PII-guarded bounded ReAct Incident Commander diagnosis loop",
                ["Brain"],
                auth=True,
                rbac="brain:run",
                request_body=_json_body(
                    {
                        "incident_id": {"type": "string"},
                        "goal": {"type": "string"},
                        "max_steps": {"type": "integer", "minimum": 1, "maximum": 12, "default": 5},
                    }
                ),
                responses={"200": _json_response("ReAct trace, SOP citations, and remediation proposal")},
            ),
        },
        "/api/brain/sentinel": {
            "get": _op(
                "Fetch latest GitHub/HN Sentinel incremental diff reports",
                ["Brain"],
                parameters=[
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 50, "default": 5})
                ],
                responses={"200": _json_response("Sentinel incremental reports")},
            ),
            "post": _op(
                "Trigger Sentinel offline/live radar scan cycle",
                ["Brain"],
                auth=True,
                rbac="brain:run",
                request_body=_json_body({"mode": {"type": "string", "default": "offline"}}),
                responses={"200": _json_response("Sentinel scan report")},
            ),
        },
        "/api/brain/tutor": {
            "post": _op(
                "Run English Tutor grammar diff and SM-2-lite vocabulary scheduling",
                ["Brain"],
                request_body={
                    "required": True,
                    "description": (
                        "Either submit `text` for grammar feedback (`scenario` optional) "
                        "or submit `review_word` for SM-2-lite review (`quality` 0-5 optional)."
                    ),
                    "content": {
                        "application/json": {
                            "schema": {
                                "oneOf": [
                                    {
                                        "type": "object",
                                        "properties": {
                                            "text": {"type": "string", "minLength": 1},
                                            "scenario": {"type": "string", "default": "interview"},
                                        },
                                        "required": ["text"],
                                    },
                                    {
                                        "type": "object",
                                        "properties": {
                                            "review_word": {"type": "string", "minLength": 1},
                                            "quality": {
                                                "type": "integer",
                                                "minimum": 0,
                                                "maximum": 5,
                                                "default": 4,
                                            },
                                        },
                                        "required": ["review_word"],
                                    },
                                ]
                            }
                        }
                    },
                },
                responses={"200": _json_response("Grammar feedback and vocabulary book update")},
            ),
            "get": _op(
                "List English Tutor scenarios and vocabulary notebook",
                ["Brain"],
                responses={"200": _json_response("Tutor scenarios and vocab entries")},
            ),
        },
        "/api/brain/presales": {
            "post": _op(
                "Run parameterized SQLi-safe e-commerce pre-sales product assistant",
                ["Brain"],
                request_body=_json_body({"query": {"type": "string"}}, required=["query"]),
                responses={"200": _json_response("Matched products and grounded reply")},
            ),
        },
        "/api/brain/aftersales": {
            "post": _op(
                "Run negation-aware e-commerce after-sales triage assistant",
                ["Brain"],
                request_body=_json_body(
                    {
                        "message": {"type": "string"},
                        "order_id": {"type": "string"},
                    },
                    required=["message"],
                ),
                responses={"200": _json_response("Triage decision and policy rationale")},
            ),
        },
        "/api/brain/vram": {
            "get": _op(
                "Compare 1B-32B training/inference GiB VRAM across FP16, LoRA, and QLoRA 4-bit",
                ["Brain"],
                parameters=[
                    _query_param("model", {"type": "string", "default": "7B"}),
                    _query_param("method", {"type": "string", "default": "qlora_4bit"}),
                    _query_param("context_len", {"type": "integer", "default": 2048}),
                    _query_param("batch_size", {"type": "integer", "default": 2}),
                ],
                responses={"200": _json_response("VRAM estimates and model matrix")},
            ),
            "post": _op(
                "Estimate GPU VRAM for specified LLM training and inference configuration",
                ["Brain"],
                request_body=_json_body(
                    {
                        "model": {"type": "string", "default": "7B"},
                        "method": {
                            "type": "string",
                            "enum": ["full_fp16", "lora_fp16", "qlora_4bit"],
                            "default": "qlora_4bit",
                        },
                        "context_len": {"type": "integer", "default": 2048},
                        "batch_size": {"type": "integer", "default": 2},
                        "quant": {"type": "string", "default": "q4_k_m"},
                    }
                ),
                responses={"200": _json_response("Detailed GiB VRAM breakdown")},
            ),
        },
        "/api/brain/eval": {
            "post": _op(
                "Run LLM evaluation scorer (EM, F1, ROUGE-L, JSON Schema, safety)",
                ["Brain"],
                request_body=_json_body(
                    {
                        "cases": {"type": "array", "items": {"type": "object"}},
                    }
                ),
                responses={"200": _json_response("Evaluation summary and per-case scores")},
            ),
            "get": _op(
                "List persisted evaluation runs",
                ["Brain"],
                responses={"200": _json_response("Persisted eval_runs records")},
            ),
        },
        # --- Anti-Hallucination Truth Gate & Evidence Ledger ---
        "/api/truth/audit": {
            "post": _op(
                "Run 6-gate anti-hallucination TruthGate audit on submitted or live bundle",
                ["Truth"],
                request_body=_json_body(
                    {
                        "manifest": {"type": "object"},
                        "mode": {"type": "string", "enum": ["self_certify", "bundle"], "default": "self_certify"},
                    }
                ),
                responses={"200": _json_response("Gate verdicts and Proof Certificate")},
            ),
            "get": _op(
                "Run self-certification audit against the live Singularity OS state",
                ["Truth"],
                responses={"200": _json_response("Live Proof Certificate (VERIFIED/WARN/BLOCKED)")},
            ),
        },
        "/api/truth/demo-honest": {
            "post": _op(
                "Execute TruthGate on built-in honest evidence bundle",
                ["Truth"],
                responses={"200": _json_response("VERIFIED honest bundle audit report")},
            ),
            "get": _op(
                "Execute TruthGate on built-in honest evidence bundle",
                ["Truth"],
                responses={"200": _json_response("VERIFIED honest bundle audit report")},
            ),
        },
        "/api/truth/demo-slop": {
            "post": _op(
                "Execute TruthGate on built-in poisoned slop bundle",
                ["Truth"],
                responses={"200": _json_response("BLOCKED slop bundle audit report")},
            ),
            "get": _op(
                "Execute TruthGate on built-in poisoned slop bundle",
                ["Truth"],
                responses={"200": _json_response("BLOCKED slop bundle audit report")},
            ),
        },
        "/api/truth/ledger": {
            "get": _op(
                "Inspect SHA-256 hash-chained EvidenceLedger entries",
                ["Truth"],
                parameters=[
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 500, "default": 50})
                ],
                responses={"200": _json_response("Evidence ledger entries")},
            ),
        },
        "/api/truth/ledger/verify": {
            "get": _op(
                "Verify SHA-256 hash-chain integrity across EvidenceLedger",
                ["Truth"],
                parameters=[
                    _query_param(
                        "simulate_tamper",
                        {"type": "boolean", "default": False},
                        description="If true, tests tamper detection on an in-memory copy without mutating DB.",
                    )
                ],
                responses={"200": _json_response("Chain verification report")},
            ),
        },
        # --- MCP, Security Audit & External Compatibility ---
        "/api/mcp/tools": {
            "get": _op(
                f"List all {tool_count} live MCP stdio JSON-RPC 2.0 tool schemas",
                ["MCP"],
                responses={"200": _json_response("MCP tool catalog")},
            ),
        },
        "/api/audit/logs": {
            "get": _op(
                "List masked commit-safe audit log entries",
                ["Security"],
                auth=True,
                rbac="audit:read",
                parameters=[
                    _query_param("limit", {"type": "integer", "minimum": 1, "maximum": 500, "default": 100})
                ],
                responses={"200": _json_response("Masked audit logs")},
            ),
        },
        "/api/security/pii-scrub": {
            "post": _op(
                "Run deterministic PII and secret scrubbing preview (reversible vault optional)",
                ["Security"],
                request_body=_json_body(
                    {
                        "text": {"type": "string"},
                        "reversible": {"type": "boolean", "default": False},
                    },
                    required=["text"],
                ),
                responses={
                    "200": _json_response(
                        "Scrubbed output and redaction counts",
                        {
                            "type": "object",
                            "properties": {
                                "redacted_text": {"type": "string"},
                                "redactions": {"type": "object"},
                                "total_redacted": {"type": "integer"},
                                "has_pii": {"type": "boolean"},
                            },
                        },
                    )
                },
            ),
        },
        "/api/nasa/apod": {
            "get": _op(
                "Fetch NASA APOD metadata or deterministic offline snapshot (知远 compatibility route)",
                ["Integrations"],
                auth=True,
                rbac="external:read",
                parameters=[
                    _query_param("date", {"type": "string"}, description="Optional YYYY-MM-DD date.")
                ],
                responses={"200": _json_response("APOD payload with provenance flag")},
            ),
        },
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Singularity OS API",
            "version": version,
            "summary": "Unified Anti-Hallucination Embodied Autonomy Control Plane",
            "description": (
                "Pure-Python 3.10+ stdlib REST gateway uniting the shared Trust Kernel "
                "(WAL SQLite, HS256 JWT + 7-role RBAC, PII scrubber, Outbox/DLQ, SCD2, SHA-256 EvidenceLedger), "
                "Physical Digital Twin & Chaos Engine, Real-Time Lakehouse/GIS/Saga/RecSys, "
                "AI Brain (Hybrid RAG, KG, ReAct, DAG Orchestrator, Sentinel, OOXML PPTX), "
                f"6-gate TruthHarness, and {tool_count}-tool MCP stdio JSON-RPC 2.0 server."
            ),
            "license": {"name": "MIT", "identifier": "MIT"},
        },
        "servers": [{"url": server_url, "description": "Local Singularity OS Gateway"}],
        "tags": [
            {"name": "System", "description": "Health, metrics, OpenAPI, and KPI overview"},
            {"name": "Auth", "description": "HS256 JWT authentication, refresh rotation, and RBAC"},
            {"name": "Twin", "description": "10x8m patrol_office digital twin, 8 chaos faults, and replay"},
            {"name": "Lakehouse", "description": "Telemetry, Outbox/DLQ, SCD2, GIS, Saga, and RecSys"},
            {"name": "Brain", "description": "Hybrid RAG, KG, DAG orchestrator, ReAct, Sentinel, and Studio"},
            {"name": "Truth", "description": "6-gate anti-hallucination verifier and hash-chained ledger"},
            {"name": "MCP", "description": "Model Context Protocol tool catalog"},
            {"name": "Security", "description": "Commit-safe masked audit logging"},
            {"name": "Integrations", "description": "Compatibility integration endpoints"},
        ],
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                    "description": "HS256 Bearer JWT issued by POST /api/auth/login.",
                }
            },
            "schemas": {
                "ErrorEnvelope": {
                    "type": "object",
                    "properties": {
                        "error": {"type": "string"},
                        "code": {"type": "string"},
                        "trace_id": {"type": "string"},
                    },
                    "required": ["error"],
                }
            },
            "responses": {
                "Unauthorized": _json_response(
                    "Missing, expired, revoked, or invalid Bearer JWT",
                    {"$ref": "#/components/schemas/ErrorEnvelope"},
                ),
                "Forbidden": _json_response(
                    "Authenticated principal lacks required RBAC permission",
                    {"$ref": "#/components/schemas/ErrorEnvelope"},
                ),
                "RateLimited": _json_response(
                    "Token-bucket rate limit exceeded (see Retry-After header)",
                    {"$ref": "#/components/schemas/ErrorEnvelope"},
                ),
            },
        },
        "paths": paths,
    }


def openapi_path_count(spec: dict[str, Any] | None = None) -> int:
    """Return total documented HTTP path count."""
    doc = spec if spec is not None else build_openapi_spec()
    return len(doc.get("paths", {}))
