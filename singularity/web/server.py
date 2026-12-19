"""Unified thread-safe HTTP Gateway for Singularity OS.

Enforces:
- W3C ``traceparent`` propagation on every response
- Thread-safe ``TokenBucketLimiter`` returning HTTP ``429`` + ``Retry-After``
- Strict ``HS256`` Bearer JWT + 7-role multi-tenant RBAC (``401`` / ``403``)
  with commit-safe masked ``audit_logs``
- Security headers including strict Zero-CDN Content-Security-Policy (CSP)
- Consistent JSON error envelopes (``{"error": ..., "code": ..., "trace_id": ...}``)
- Serves the Zero-CDN 6-tab Command Theater at ``/`` from ``singularity/static/index.html``
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from singularity.brain import (
    compare_methods,
    estimate_inference_vram,
    estimate_training_vram,
    render_triples_cypher,
    render_triples_graphml,
)
from singularity.kernel import (
    ALL_ROLES,
    AuthError,
    AuthenticationError,
    AuthorizationError,
    MetricsRegistry,
    expand_permissions,
    parse_traceparent,
)
from singularity.lakehouse import (
    AlertNotFoundError,
    ConflictError,
    InvalidStateTransitionError,
    OrderNotFoundError,
)
from singularity.truth import render_markdown_certificate, render_self_certificate_md

from .app import SingularityContext

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
STATIC_HTML_PATH = Path(__file__).resolve().parent.parent / "static" / "index.html"

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "object-src 'none'"
)

OFFLINE_APOD_CATALOG: list[dict[str, str]] = [
    {
        "date": "2026-12-18",
        "title": "Carina Nebula Cosmic Cliffs (Offline Mock)",
        "explanation": (
            "Synthetic offline APOD record matching the 知远 multi-platform client contract "
            "for repeatable local integration testing without external internet access."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/carina-nebula.jpg",
        "hdurl": "https://offline.local/assets/apod/carina-nebula-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-17",
        "title": "Jezero Crater Delta Stratigraphy (Offline Mock)",
        "explanation": (
            "Mock Mars exploration frame providing deterministic image URL, date, and narrative "
            "fields for React Web and Flutter go-router detail views."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/jezero-delta.jpg",
        "hdurl": "https://offline.local/assets/apod/jezero-delta-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-16",
        "title": "Pillars of Creation Infrared Study (Offline Mock)",
        "explanation": (
            "Offline astronomical metadata fixture validating Bearer JWT protection and "
            "RBAC scoping for external client applications."
        ),
        "media_type": "image",
        "url": "https://offline.local/assets/apod/pillars-ir.jpg",
        "hdurl": "https://offline.local/assets/apod/pillars-ir-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-15",
        "title": "Saturn Ring Plane Crossing (Offline Mock)",
        "explanation": "Deterministic planetary catalog entry for offline unit tests and CI smoke checks.",
        "media_type": "image",
        "url": "https://offline.local/assets/apod/saturn-rings.jpg",
        "hdurl": "https://offline.local/assets/apod/saturn-rings-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
    {
        "date": "2026-12-14",
        "title": "Andromeda Galaxy Dust Lanes (Offline Mock)",
        "explanation": "Deterministic deep-sky sample entry supporting list/detail contract verification.",
        "media_type": "image",
        "url": "https://offline.local/assets/apod/andromeda-dust.jpg",
        "hdurl": "https://offline.local/assets/apod/andromeda-dust-hd.jpg",
        "copyright": "Offline Fixture / Demo",
        "service_version": "v1",
    },
]

_FALLBACK_MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {"name": "sing_scd2_audit", "description": "Audit SCD2 temporal intervals across Singularity OS tables."},
    {"name": "sing_verify_ledger", "description": "Verify SHA-256 EvidenceLedger hash chain integrity."},
    {"name": "sing_pii_scrub", "description": "Deterministically scrub PII and API secrets."},
    {"name": "sing_truth_audit", "description": "Run 6-gate anti-hallucination audit."},
    {"name": "sing_twin_state", "description": "Inspect live 10x8m patrol_office digital twin state."},
    {"name": "sing_inject_fault", "description": "Inject one of 8 chaos faults into FacilityTwin."},
    {"name": "sing_counterfactual_replay", "description": "Replay faults comparing guardrails vs baseline."},
    {"name": "sing_gis_nearest", "description": "Find nearest assets using UniformGridSpatialIndex."},
    {"name": "sing_recommend", "description": "Query hybrid TF-IDF + L2 LR recommender."},
    {"name": "sing_dlq_replay", "description": "Replay dead-letter queue entries back into PENDING."},
    {"name": "sing_rag_query", "description": "Query bilingual BM25 + TF-IDF + RRF + KG Hybrid RAG."},
    {"name": "sing_kg_neighbors", "description": "Fetch KG neighbor triples for entities."},
    {"name": "sing_run_workflow", "description": "Execute a registered DAG workflow."},
    {"name": "sing_sentinel_latest", "description": "Retrieve latest GitHub/HN Sentinel diff reports."},
)


_ALLOWED_METHODS: dict[str, tuple[str, ...]] = {
    "/": ("GET",),
    "/index.html": ("GET",),
    "/health": ("GET",),
    "/metrics": ("GET",),
    "/openapi.json": ("GET",),
    "/api/overview": ("GET",),
    "/api/auth/login": ("POST",),
    "/api/auth/refresh": ("POST",),
    "/api/auth/logout": ("POST",),
    "/api/auth/me": ("GET",),
    "/api/twin/state": ("GET",),
    "/api/twin/inject": ("POST",),
    "/api/twin/execute": ("POST",),
    "/api/twin/replay": ("GET",),
    "/api/twin/postmortem": ("GET",),
    "/api/twin/pptx": ("GET",),
    "/api/lakehouse/telemetry": ("GET", "POST"),
    "/api/lakehouse/alerts": ("GET",),
    "/api/lakehouse/orders": ("GET",),
    "/api/lakehouse/outbox": ("GET",),
    "/api/lakehouse/dlq/replay": ("POST",),
    "/api/lakehouse/scd2": ("GET",),
    "/api/lakehouse/gis/geojson": ("GET",),
    "/api/lakehouse/gis/nearest": ("GET",),
    "/api/lakehouse/saga/reserve": ("POST",),
    "/api/lakehouse/inventory": ("GET",),
    "/api/lakehouse/recommend": ("GET",),
    "/api/lakehouse/recommend/eval": ("GET",),
    "/api/brain/ingest": ("POST",),
    "/api/brain/rag/query": ("POST",),
    "/api/brain/rag/bench": ("GET",),
    "/api/brain/kg": ("GET",),
    "/api/brain/workflows": ("GET",),
    "/api/brain/workflows/run": ("POST",),
    "/api/brain/react/run": ("POST",),
    "/api/brain/sentinel": ("GET", "POST"),
    "/api/brain/tutor": ("GET", "POST"),
    "/api/brain/presales": ("POST",),
    "/api/brain/aftersales": ("POST",),
    "/api/brain/vram": ("GET", "POST"),
    "/api/brain/eval": ("GET", "POST"),
    "/api/truth/audit": ("GET", "POST"),
    "/api/truth/demo-honest": ("GET", "POST"),
    "/api/truth/demo-slop": ("GET", "POST"),
    "/api/truth/ledger": ("GET",),
    "/api/truth/ledger/verify": ("GET",),
    "/api/security/pii-scrub": ("POST",),
    "/api/mcp/tools": ("GET",),
    "/api/audit/logs": ("GET",),
    "/api/nasa/apod": ("GET",),
}

_VALID_VRAM_METHODS = frozenset({"full_fp16", "lora_fp16", "qlora_4bit"})


def _req_str(body: dict[str, Any], key: str, *, non_empty: bool = True, strip: bool = True) -> str:
    if key not in body or body[key] is None:
        raise ValueError(f"'{key}' is required")
    val = body[key]
    if not isinstance(val, str):
        raise ValueError(f"'{key}' must be a string")
    out = val.strip() if strip else val
    if non_empty and not out:
        raise ValueError(f"'{key}' must be a non-empty string")
    return out


def _opt_str(
    body: dict[str, Any],
    key: str,
    *,
    default: str | None = None,
    non_empty: bool = False,
    strip: bool = True,
) -> str | None:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if not isinstance(val, str):
        raise ValueError(f"'{key}' must be a string")
    out = val.strip() if strip else val
    if non_empty and not out:
        raise ValueError(f"'{key}' must be a non-empty string")
    return out


def _req_int(
    body: dict[str, Any],
    key: str,
    *,
    default: int | None = None,
    lo: int | None = None,
    hi: int | None = None,
) -> int:
    if key not in body or body[key] is None:
        if default is None:
            raise ValueError(f"'{key}' is required")
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"'{key}' must be an integer")
    if lo is not None and val < lo:
        raise ValueError(f"'{key}' must be >= {lo}")
    if hi is not None and val > hi:
        raise ValueError(f"'{key}' must be <= {hi}")
    return val


def _opt_float(
    body: dict[str, Any],
    key: str,
    *,
    default: float = 0.0,
    lo: float | None = None,
    hi: float | None = None,
) -> float:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"'{key}' must be a number")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"'{key}' must be finite")
    if lo is not None and num < lo:
        raise ValueError(f"'{key}' must be >= {lo}")
    if hi is not None and num > hi:
        raise ValueError(f"'{key}' must be <= {hi}")
    return num


def _req_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise ValueError(f"'{key}' must be a boolean")
    return val


def _format_twin_state_for_ui(ctx: SingularityContext, at_tick: int | None = None) -> dict[str, Any]:
    """Build normalized twin state dict matching both API spec & Command Theater SVG."""
    raw = ctx.twin.state()
    cur_tick = int(raw.get("tick", 0))
    view_tick = cur_tick if at_tick is None else max(0, min(int(at_tick), cur_tick))
    entities_as_of: list[dict[str, Any]] = []
    if at_tick is not None:
        snap = ctx.twin.state_at_tick(view_tick)
        raw_ents = snap.get("entities") or snap.get("scd2_entities") or []
        if isinstance(raw_ents, list):
            entities_as_of = list(raw_ents)
        elif isinstance(snap.get("entity"), dict):
            entities_as_of = [snap["entity"]]
    else:
        for row in ctx.twin.scd2.current():
            entities_as_of.append(
                {
                    "entity_id": row.get("entity_key"),
                    "status": row.get("state"),
                    "valid_from": row.get("valid_from"),
                }
            )

    geom = raw.get("geometry") or {}
    planned = (raw.get("planned_path") or {}).get("path") or []
    active = (raw.get("active_path") or {}).get("path") or []
    pos = raw.get("position") or [-3.2, 1.9]
    active_clr = (raw.get("active_path") or {}).get("min_clearance_m")
    if active_clr is None:
        active_clr = 0.35

    incidents_out: list[dict[str, Any]] = []
    for inc in raw.get("incidents") or []:
        iid = str(inc.get("incident_id", ""))
        diag = ctx._diagnosis_cache.get(iid)
        rec_action = diag.get("recommended_action") if isinstance(diag, dict) else None
        incidents_out.append(
            {
                **inc,
                "tick": inc.get("original_tick", 0),
                "recommended_action": rec_action,
                "sanitized_payload": inc.get("scrubbed_detail", ""),
                "diagnosis": diag,
            }
        )

    actions_rows = ctx.db.query_all(
        "SELECT action_id, incident_id, action_type, confidence, approved, executed, status, actor, created_at "
        "FROM remediation_actions ORDER BY created_at DESC LIMIT 30"
    )

    return {
        **raw,
        "current_tick": cur_tick,
        "viewing_tick": view_tick,
        "world": {
            "boxes": geom.get("boxes") or [],
            "pillars": geom.get("pillars") or [],
            "beacons": geom.get("beacons") or [],
            "geofences": geom.get("geofences") or [],
            "dynamic_obstacles": geom.get("dynamic_obstacles") or [],
            "home": geom.get("home") or [-3.2, 1.9],
            "robot_radius": geom.get("robot_radius", 0.22),
            "inflation_radius": geom.get("inflation_radius", 0.38),
        },
        "robot": {
            "x": float(pos[0]),
            "y": float(pos[1]),
            "mode": str(raw.get("mode", "PATROLLING")),
            "battery_pct": float(raw.get("battery_pct", 96.0)),
            "speed_mps": float(raw.get("speed_limit_mps", 0.6)),
            "odom_drift_m": float(raw.get("odom_drift_m", 0.02)),
            "min_clearance_m": float(active_clr),
            "planned_path": planned,
            "rerouted_path": active if active != planned else [],
            "trail": active,
        },
        "chaos_catalog": raw.get("chaos_faults") or [],
        "entities_as_of": entities_as_of,
        "incidents": incidents_out,
        "actions": [dict(a) for a in actions_rows],
        "circuit_breaker": {"name": ctx.breaker.name, "state": ctx.breaker.state},
    }


def _load_mcp_tools() -> list[dict[str, Any]]:
    try:
        from singularity.mcp.server import list_mcp_tools  # type: ignore[import-not-found]

        tools = list_mcp_tools()
        if isinstance(tools, list) and tools:
            return tools
    except Exception:
        pass
    return list(_FALLBACK_MCP_TOOLS)


def _format_truth_report(report: Any, *, sample_kind: str = "") -> dict[str, Any]:
    data = report.to_dict() if hasattr(report, "to_dict") else dict(report)
    if sample_kind:
        data["sample_kind"] = sample_kind
    data.setdefault("exit_code", 0 if data.get("verdict") == "VERIFIED" else 1)
    if "certificate_md" not in data:
        try:
            data["certificate_md"] = render_markdown_certificate(report)
        except Exception:
            try:
                data["certificate_md"] = render_self_certificate_md(report)
            except Exception:
                data["certificate_md"] = ""
    return data


def _build_openapi_json(host_header: str | None) -> dict[str, Any]:
    server_url = f"http://{host_header}" if host_header else "http://127.0.0.1:8080"
    try:
        from singularity.mcp.openapi import build_openapi_spec  # type: ignore[import-not-found]

        spec = build_openapi_spec(server_url=server_url, tool_count=len(_load_mcp_tools()))
        return spec
    except Exception:
        return {
            "openapi": "3.1.0",
            "info": {"title": "Singularity OS API", "version": "1.0.0"},
            "servers": [{"url": server_url}],
            "paths": {"/health": {"get": {"summary": "Health check"}}},
        }


class SingularityHTTPServer(ThreadingHTTPServer):
    """Thread-safe HTTP server carrying a shared ``SingularityContext``."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        ctx: SingularityContext,
        *,
        quiet: bool = True,
    ) -> None:
        self.ctx = ctx
        self.quiet = quiet
        super().__init__(server_address, handler_cls)


class SingularityRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing traceparent, rate limiting, JWT/RBAC, and CSP."""

    protocol_version = "HTTP/1.1"

    @property
    def ctx(self) -> SingularityContext:
        return self.server.ctx  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not getattr(self.server, "quiet", True):
            super().log_message(format, *args)

    # ---- Low-level response helpers ----
    def _security_headers(self, traceparent: str) -> None:
        self.send_header("traceparent", traceparent)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP_POLICY)
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int | HTTPStatus,
        body: bytes,
        content_type: str,
        *,
        traceparent: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._resp_status = int(status)
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(traceparent)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        status: int | HTTPStatus,
        payload: Any,
        *,
        traceparent: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            traceparent=traceparent,
            extra_headers=extra_headers,
        )

    def _send_error_json(
        self,
        status: int | HTTPStatus,
        code: str,
        message: str,
        *,
        traceparent: str,
        trace_id: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_json(
            status,
            {"error": message, "code": code, "trace_id": trace_id},
            traceparent=traceparent,
            extra_headers=extra_headers,
        )

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds limit ({MAX_BODY_BYTES} bytes)")
        if length == 0:
            return {}
        data = self.rfile.read(length)
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _bearer_token(self) -> str:
        auth = self.headers.get("Authorization") or ""
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthenticationError("Missing or malformed Bearer Authorization header")
        return parts[1].strip()

    def _require_auth(self, permission: str | None = None, *, trace_id: str = "") -> dict[str, Any]:
        token = self._bearer_token()
        claims = self.ctx.auth.verify_access_token(token)
        if permission is not None:
            decision = self.ctx.auth.rbac.check(claims, permission)
            if not decision.allowed:
                self.ctx.audit_log.record(
                    "rbac.forbidden",
                    actor=str(claims.get("username") or claims.get("sub") or ""),
                    tenant_id=claims.get("tenant_id"),
                    resource_type="http",
                    resource_id=f"{self.command} {urlparse(self.path).path}",
                    outcome="denied",
                    trace_id=trace_id,
                    detail={"required": permission, "reason": decision.reason},
                )
                raise AuthorizationError(
                    f"Missing required permission '{permission}' ({decision.reason})"
                )
        return claims

    # ---- HTTP verb entrypoints ----
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch("OPTIONS")

    def _dispatch(self, method: str) -> None:
        t0 = time.perf_counter()
        self._resp_status = 500
        trace_ctx = parse_traceparent(self.headers.get("traceparent"))
        traceparent = trace_ctx.to_header()
        trace_id = trace_ctx.trace_id
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query, keep_blank_values=False)

        # TokenBucket rate limiting per client IP
        client_ip = self.client_address[0] if self.client_address else "unknown"
        allowed, retry_after = self.ctx.limiter.allow(client_ip)
        if not allowed:
            self.ctx.metrics.inc_counter("singularity_rate_limited_total", labels={"route": path})
            ra_hdr = str(max(1, int(round(retry_after + 0.5))))
            self._send_error_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                "rate_limited",
                f"Rate limit exceeded; retry after {retry_after:.2f}s",
                traceparent=traceparent,
                trace_id=trace_id,
                extra_headers={"Retry-After": ra_hdr},
            )
            return

        allowed_methods = _ALLOWED_METHODS.get(path)
        if allowed_methods is not None and method not in allowed_methods:
            allow_hdr = ", ".join(allowed_methods)
            if method == "OPTIONS":
                self._send_bytes(
                    HTTPStatus.NO_CONTENT,
                    b"",
                    "text/plain; charset=utf-8",
                    traceparent=traceparent,
                    extra_headers={"Allow": allow_hdr},
                )
            else:
                self._send_error_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "method_not_allowed",
                    f"Method {method} not allowed for {path}",
                    traceparent=traceparent,
                    trace_id=trace_id,
                    extra_headers={"Allow": allow_hdr},
                )
            dur = time.perf_counter() - t0
            self.ctx.metrics.inc_counter(
                "singularity_http_requests_total",
                labels={"method": method, "route": path, "status": str(self._resp_status)},
            )
            self.ctx.metrics.observe_histogram(
                "singularity_http_request_duration_seconds",
                dur,
                labels={"method": method, "route": path},
            )
            return

        try:
            self._route(method, path, query, traceparent, trace_id)
        except AuthorizationError as exc:
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "forbidden", str(exc), traceparent=traceparent, trace_id=trace_id
            )
        except (AuthenticationError, AuthError) as exc:
            self.ctx.audit_log.record(
                "auth.unauthorized",
                actor=None,
                tenant_id=None,
                resource_type="http",
                resource_id=f"{method} {path}",
                outcome="denied",
                trace_id=trace_id,
                detail={"reason": str(exc)},
            )
            self._send_error_json(
                HTTPStatus.UNAUTHORIZED, "unauthorized", str(exc), traceparent=traceparent, trace_id=trace_id
            )
        except (OrderNotFoundError, AlertNotFoundError, KeyError) as exc:
            self._send_error_json(
                HTTPStatus.NOT_FOUND, "not_found", str(exc), traceparent=traceparent, trace_id=trace_id
            )
        except (InvalidStateTransitionError, ConflictError) as exc:
            self._send_error_json(
                HTTPStatus.CONFLICT, "conflict", str(exc), traceparent=traceparent, trace_id=trace_id
            )
        except ValueError as exc:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "bad_request", str(exc), traceparent=traceparent, trace_id=trace_id
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "internal_error",
                f"Unexpected error: {type(exc).__name__}",
                traceparent=traceparent,
                trace_id=trace_id,
            )
        finally:
            dur = time.perf_counter() - t0
            self.ctx.metrics.inc_counter(
                "singularity_http_requests_total",
                labels={"method": method, "route": path, "status": str(self._resp_status)},
            )
            self.ctx.metrics.observe_histogram(
                "singularity_http_request_duration_seconds",
                dur,
                labels={"method": method, "route": path},
            )

    # ---- Complete Route Table ----
    def _route(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        traceparent: str,
        trace_id: str,
    ) -> None:
        def qget(name: str, default: str | None = None) -> str | None:
            vals = query.get(name)
            return vals[0] if vals else default

        def qint(name: str, default: int, lo: int = 0, hi: int = 10_000) -> int:
            raw = qget(name)
            if raw is None:
                return default
            val = int(raw)
            if val < lo or val > hi:
                raise ValueError(f"{name} must be between {lo} and {hi}")
            return val

        # --- Static Command Theater ---
        if method == "GET" and path in ("/", "/index.html"):
            html = STATIC_HTML_PATH.read_bytes()
            self._send_bytes(
                HTTPStatus.OK,
                html,
                "text/html; charset=utf-8",
                traceparent=traceparent,
            )
            return

        # --- System & Observability ---
        if method == "GET" and path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "version": self.ctx.version,
                    "journal_mode": self.ctx.db.journal_mode(),
                    "table_counts": self.ctx.db.table_counts(),
                },
                traceparent=traceparent,
            )
            return

        if method == "GET" and path == "/metrics":
            self.ctx.metrics.set_gauge(
                "singularity_circuit_breaker_state",
                float(self.ctx.breaker.state_numeric()),
                labels={"name": self.ctx.breaker.name},
            )
            body = self.ctx.metrics.render_prometheus().encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                body,
                MetricsRegistry.CONTENT_TYPE,
                traceparent=traceparent,
            )
            return

        if method == "GET" and path == "/openapi.json":
            spec = _build_openapi_json(self.headers.get("Host"))
            self._send_json(HTTPStatus.OK, spec, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/overview":
            self._send_json(HTTPStatus.OK, self.ctx.build_overview(), traceparent=traceparent)
            return

        # --- Auth & RBAC ---
        if method == "POST" and path == "/api/auth/login":
            body = self._read_json()
            raw_user = _opt_str(body, "username")
            raw_role = _opt_str(body, "role")
            raw_pass = _opt_str(body, "password")
            if raw_user and raw_user.strip():
                username = raw_user.strip()
            elif raw_role and raw_role.strip() in ALL_ROLES:
                username = raw_role.strip()
            else:
                raise ValueError("'username' is required (or specify a valid 'role')")
            password = raw_pass or ""
            if not password:
                raise ValueError("'password' is required")
            pair = self.ctx.auth.authenticate(username, password)
            self._send_json(
                HTTPStatus.OK,
                {
                    "access_token": pair.access_token,
                    "refresh_token": pair.refresh_token,
                    "token_type": "Bearer",
                    "expires_in": pair.expires_in,
                    "refresh_expires_in": pair.refresh_expires_in,
                    "user": pair.user,
                },
                traceparent=traceparent,
            )
            return

        if method == "POST" and path == "/api/auth/refresh":
            body = self._read_json()
            rt = _req_str(body, "refresh_token", non_empty=True)
            pair = self.ctx.auth.rotate_refresh_token(rt)
            self._send_json(
                HTTPStatus.OK,
                {
                    "access_token": pair.access_token,
                    "refresh_token": pair.refresh_token,
                    "token_type": "Bearer",
                    "expires_in": pair.expires_in,
                    "user": pair.user,
                },
                traceparent=traceparent,
            )
            return

        if method == "POST" and path == "/api/auth/logout":
            token = self._bearer_token()
            claims = self.ctx.auth.verify_access_token(token)
            self.ctx.auth.revoke_access_token(token, reason="logout")
            fam = claims.get("fam")
            if isinstance(fam, str) and fam:
                self.ctx.auth.revoke_family(fam, reason="logout")
            self._send_json(HTTPStatus.OK, {"ok": True, "revoked": True}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/auth/me":
            claims = self._require_auth(trace_id=trace_id)
            roles = list(claims.get("roles") or [])
            perms = sorted(expand_permissions(roles, self.ctx.auth.rbac.role_matrix))
            self._send_json(
                HTTPStatus.OK,
                {
                    "user_id": claims.get("sub"),
                    "username": claims.get("username"),
                    "tenant_id": claims.get("tenant_id"),
                    "department": claims.get("department"),
                    "roles": roles,
                    "permissions": perms,
                },
                traceparent=traceparent,
            )
            return

        # --- Physical Digital Twin & Chaos Engine ---
        if method == "GET" and path == "/api/twin/state":
            at_tick = qint("at_tick", 0, lo=0, hi=1_000_000) if qget("at_tick") is not None else None
            self._send_json(
                HTTPStatus.OK,
                _format_twin_state_for_ui(self.ctx, at_tick=at_tick),
                traceparent=traceparent,
            )
            return

        if method == "POST" and path == "/api/twin/inject":
            claims = self._require_auth("twin:inject", trace_id=trace_id)
            body = self._read_json()
            fault_type = _req_str(body, "fault_type", non_empty=True)
            note = _opt_str(body, "note", default="", strip=False) or ""
            auto_diag = _req_bool(body, "auto_diagnose", default=True)
            res = self.ctx.inject_and_diagnose(
                fault_type,
                note=note,
                auto_diagnose=auto_diag,
                trace_id=trace_id,
                actor=str(claims.get("username") or "operator"),
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/twin/execute":
            claims = self._require_auth("twin:write", trace_id=trace_id)
            body = self._read_json()
            action_id = _opt_str(body, "action_id", default="") or ""
            incident_id = _opt_str(body, "incident_id", default="") or ""
            action_name = _opt_str(body, "action", default="") or ""
            approve = _req_bool(body, "approve", default=True)
            if action_id and (not incident_id or not action_name):
                row = self.ctx.db.query_one(
                    "SELECT incident_id, action_type FROM remediation_actions WHERE action_id = ?",
                    (action_id,),
                )
                if row is None:
                    raise KeyError(f"Action '{action_id}' not found")
                incident_id = str(row["incident_id"])
                action_name = str(row["action_type"])
            if not incident_id or not action_name:
                raise ValueError("action_id or (incident_id and action) required")
            if not approve:
                self.ctx.db.execute(
                    "UPDATE remediation_actions SET status = 'REJECTED', approved = 0 WHERE action_id = ?",
                    (action_id,),
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"action_id": action_id, "incident_id": incident_id, "status": "REJECTED"},
                    traceparent=traceparent,
                )
                return
            res = self.ctx.twin.execute_action(
                incident_id,
                action_name,
                approved=True,
                actor=str(claims.get("username") or "operator"),
                trace_id=trace_id,
            )
            if action_id:
                self.ctx.db.execute(
                    "UPDATE remediation_actions SET status = 'EXECUTED', approved = 1, executed = 1 WHERE action_id = ?",
                    (action_id,),
                )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/twin/replay":
            rewind = qint("rewind_tick", 0, lo=0, hi=100_000)
            policy = str(qget("baseline_policy", "all_guardrails_off"))
            self._send_json(
                HTTPStatus.OK,
                self.ctx.twin.replay(rewind_tick=rewind, baseline_policy=policy),
                traceparent=traceparent,
            )
            return

        if method == "GET" and path == "/api/twin/postmortem":
            rewind = qint("rewind_tick", 0, lo=0, hi=100_000)
            policy = str(qget("baseline_policy", "all_guardrails_off"))
            md = self.ctx.twin.postmortem_md(rewind_tick=rewind, baseline_policy=policy)
            self._send_bytes(
                HTTPStatus.OK,
                md.encode("utf-8"),
                "text/markdown; charset=utf-8",
                traceparent=traceparent,
                extra_headers={"Content-Disposition": 'attachment; filename="singularity_postmortem.md"'},
            )
            return

        if method == "GET" and path == "/api/twin/pptx":
            rewind = qint("rewind_tick", 0, lo=0, hi=100_000)
            policy = str(qget("baseline_policy", "all_guardrails_off"))
            pptx_bytes, validation = self.ctx.build_postmortem_pptx(
                rewind_tick=rewind, baseline_policy=policy
            )
            self._send_bytes(
                HTTPStatus.OK,
                pptx_bytes,
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                traceparent=traceparent,
                extra_headers={
                    "Content-Disposition": 'attachment; filename="singularity_postmortem.pptx"',
                    "X-PPTX-Valid": "true" if validation.get("valid") else "false",
                },
            )
            return

        # --- Lakehouse, GIS, Saga & RecSys ---
        if method == "GET" and path == "/api/lakehouse/telemetry":
            lim = qint("limit", 50, lo=1, hi=500)
            events = self.ctx.lakehouse.list_telemetry(limit=lim)
            self._send_json(HTTPStatus.OK, {"events": events, "count": len(events)}, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/lakehouse/telemetry":
            claims = self._require_auth("telemetry:ingest", trace_id=trace_id)
            body = self._read_json()
            entity_id = (
                _opt_str(body, "entity_id")
                or _opt_str(body, "asset_id")
                or _opt_str(body, "truck_id")
                or ""
            )
            if not entity_id:
                raise ValueError("entity_id is required")
            ev_id = _opt_str(body, "event_id") or f"tel-{int(time.time() * 1000)}"
            raw_ts = body.get("ts") if body.get("ts") is not None else body.get("event_time")
            if raw_ts is None:
                ev_time = time.time()
            elif isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
                raise ValueError("'ts' must be a numeric epoch timestamp")
            elif not math.isfinite(float(raw_ts)):
                raise ValueError("'ts' must be finite")
            else:
                ev_time = float(raw_ts)
            speed_val = (
                _opt_float(body, "speed", lo=0.0, hi=500.0)
                if "speed" in body
                else _opt_float(body, "speed_kmh", default=0.0, lo=0.0, hi=500.0)
            )
            ev = {
                "event_id": ev_id,
                "asset_id": entity_id,
                "event_time": ev_time,
                "speed": speed_val,
                "fuel_pct": _opt_float(body, "fuel_pct", default=80.0, lo=0.0, hi=100.0),
                "lat": _opt_float(body, "lat", default=31.23, lo=-90.0, hi=90.0),
                "lon": _opt_float(body, "lon", default=121.47, lo=-180.0, hi=180.0),
            }
            res = self.ctx.lakehouse.ingest_telemetry(
                [ev],
                tenant_id=str(claims.get("tenant_id") or "default"),
                actor=str(claims.get("username") or "telemetry-ingestor"),
                trace_id=trace_id,
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/alerts":
            lim = qint("limit", 50, lo=1, hi=500)
            self._send_json(HTTPStatus.OK, self.ctx.lakehouse.list_alerts(limit=lim), traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/orders":
            orders = self.ctx.lakehouse.list_orders(limit=qint("limit", 100, lo=1, hi=500))
            self._send_json(HTTPStatus.OK, {"orders": orders, "count": len(orders)}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/outbox":
            data = self.ctx.lakehouse.list_outbox(limit=qint("limit", 100, lo=1, hi=500))
            data["dead_letters"] = self.ctx.outbox.list_dead_letters(limit=100)
            self._send_json(HTTPStatus.OK, data, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/lakehouse/dlq/replay":
            claims = self._require_auth("outbox:replay", trace_id=trace_id)
            body = self._read_json()
            _ = _req_int(body, "limit", default=20, lo=1, hi=100)
            ev_id = _opt_str(body, "event_id") or _opt_str(body, "dlq_id")
            res = self.ctx.lakehouse.replay_dead_letter(
                event_id=ev_id,
                actor=str(claims.get("username") or "operator"),
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/scd2":
            table = str(qget("table", "dim_truck_scd2"))
            key = qget("key")
            at_ts = qget("at_ts")
            if table == "dim_truck_scd2":
                rows = (
                    self.ctx.lakehouse.lookup_truck_as_of(at_ts, asset_id=key)
                    if at_ts
                    else self.ctx.lakehouse.get_truck_history(asset_id=key)
                )
                audit = self.ctx.lakehouse.audit_scd2().get("dim_truck_scd2", {})
            elif table == "dim_shipment_scd2":
                if at_ts:
                    rows = self.ctx.lakehouse.lookup_shipment_as_of(at_ts, shipment_id=key)
                elif key:
                    rows = self.ctx.lakehouse.get_shipment_history(key)
                else:
                    rows = self.ctx.db.query_all(
                        "SELECT * FROM dim_shipment_scd2 ORDER BY entity_key, valid_from LIMIT 100"
                    )
                audit = self.ctx.lakehouse.audit_scd2().get("dim_shipment_scd2", {})
            elif table == "dim_entity_scd2":
                if at_ts:
                    rows = self.ctx.twin.scd2.as_of(at_ts, key=key)
                elif key:
                    rows = self.ctx.twin.scd2.history(key)
                else:
                    rows = self.ctx.db.query_all(
                        "SELECT * FROM dim_entity_scd2 ORDER BY entity_key, valid_from LIMIT 100"
                    )
                audit = self.ctx.twin.scd2.audit().to_dict()
            else:
                raise ValueError(f"Unsupported SCD2 table: {table}")
            self._send_json(HTTPStatus.OK, {"table": table, "rows": rows, "audit": audit}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/gis/geojson":
            self._send_json(HTTPStatus.OK, self.ctx.gis.build_geojson(), traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/gis/nearest":
            lat_raw = qget("lat")
            lon_raw = qget("lon")
            if lat_raw is None or lon_raw is None:
                raise ValueError("lat and lon query parameters are required")
            k = qint("k", 3, lo=1, hi=50)
            nearest = self.ctx.gis.find_nearest_assets(float(lat_raw), float(lon_raw), k=k)
            self._send_json(HTTPStatus.OK, {"nearest": nearest, "count": len(nearest)}, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/lakehouse/saga/reserve":
            claims = self._require_auth("saga:run", trace_id=trace_id)
            body = self._read_json()
            sku = _opt_str(body, "sku", default="FLASH-DEAL-SKU", non_empty=True) or "FLASH-DEAL-SKU"
            if body.get("flash_sale_threads") is not None:
                t_cnt = _req_int(body, "flash_sale_threads", lo=1, hi=50)
                if t_cnt > 1:
                    init_stock = _req_int(body, "initial_stock", default=5, lo=0, hi=1000)
                    res = self.ctx.saga.run_flash_sale_race(
                        sku=sku,
                        initial_stock=init_stock,
                        threads=t_cnt,
                        run_tag=f"http-{int(time.time() * 1000)}",
                    )
                    self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
                    return
            _ = _opt_str(body, "order_id")
            qty = _req_int(body, "qty", default=1, lo=1, hi=1000)
            sim_fail = (
                _req_bool(body, "simulate_payment_failure", default=False)
                if "simulate_payment_failure" in body
                else _req_bool(body, "simulate_payment_fail", default=False)
            )
            idem = self.headers.get("Idempotency-Key") or f"saga-{int(time.time() * 1000)}"
            res = self.ctx.saga.execute_order_saga(
                idempotency_key=idem,
                sku=sku,
                qty=qty,
                tenant_id=str(claims.get("tenant_id") or "default"),
                simulate_payment_fail=sim_fail,
                actor=str(claims.get("username") or "saga-client"),
                trace_id=trace_id,
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/inventory":
            raw_items = self.ctx.saga.list_inventory()
            items = [
                {
                    **it,
                    "available_qty": int(it.get("stock", 0)),
                    "reserved_qty": int(it.get("reserved", 0)),
                    "sold_qty": 0,
                }
                for it in raw_items
            ]
            sagas = self.ctx.saga.list_sagas(limit=30)
            self._send_json(HTTPStatus.OK, {"items": items, "sagas": sagas}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/recommend":
            uid = qget("user_id")
            if not uid:
                raise ValueError("user_id query parameter is required")
            top_k = qint("top_k", 5, lo=1, hi=50)
            res = self.ctx.recommender.recommend(user_id=uid, top_k=top_k)
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/lakehouse/recommend/eval":
            k = qint("k", 5, lo=1, hi=20)
            res = self.ctx.get_rec_eval(k=k)
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        # --- AI Brain, RAG, KG, Orchestrator & Studio ---
        if method == "POST" and path == "/api/brain/ingest":
            self._require_auth("brain:ingest", trace_id=trace_id)
            body = self._read_json()
            text = _req_str(body, "text", non_empty=True, strip=False)
            if not text.strip():
                raise ValueError("'text' must be a non-empty string")
            src_name = _opt_str(body, "source_name", default="api_note.md", non_empty=True) or "api_note.md"
            ver_tag = _opt_str(body, "version_tag", default="v1", non_empty=True) or "v1"
            res = self.ctx.knowledge.ingest_text(
                text,
                source_name=src_name,
                extra_metadata={"version_tag": ver_tag},
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/rag/query":
            body = self._read_json()
            q = _req_str(body, "query", non_empty=True)
            top_k = _req_int(body, "top_k", default=4, lo=1, hi=20)
            include_kg = _req_bool(body, "include_kg", default=True)
            res = self.ctx.knowledge.query(
                q,
                top_k=top_k,
                include_kg=include_kg,
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/brain/rag/bench":
            self._send_json(HTTPStatus.OK, self.ctx.knowledge.ablation_bench(), traceparent=traceparent)
            return

        if method == "GET" and path == "/api/brain/kg":
            entity = qget("entity")
            lim = qint("limit", 50, lo=1, hi=200)
            fmt = str(qget("format", "json")).lower()
            triples = self.ctx.knowledge.list_triples(
                search_terms=[entity] if entity else None, limit=lim
            )
            if fmt == "jsonl":
                body_txt = "\n".join(
                    json.dumps(t, ensure_ascii=False, sort_keys=True, default=str) for t in triples
                )
                if body_txt:
                    body_txt += "\n"
                self._send_bytes(
                    HTTPStatus.OK,
                    body_txt.encode("utf-8"),
                    "application/x-ndjson; charset=utf-8",
                    traceparent=traceparent,
                )
                return
            if fmt == "graphml":
                self._send_bytes(
                    HTTPStatus.OK,
                    render_triples_graphml(triples).encode("utf-8"),
                    "application/graphml+xml; charset=utf-8",
                    traceparent=traceparent,
                )
                return
            if fmt == "cypher":
                self._send_bytes(
                    HTTPStatus.OK,
                    render_triples_cypher(triples).encode("utf-8"),
                    "text/plain; charset=utf-8",
                    traceparent=traceparent,
                )
                return
            nodes_map: dict[str, str] = {}
            norm_triples: list[dict[str, Any]] = []
            for t in triples:
                s = str(t.get("subject", ""))
                p = str(t.get("relation") or t.get("predicate") or "")
                o = str(t.get("object", ""))
                nodes_map.setdefault(s, "Entity")
                nodes_map.setdefault(o, "Component")
                norm_triples.append({**t, "predicate": p})
            nodes = [{"id": k, "type": v} for k, v in nodes_map.items()]
            self._send_json(
                HTTPStatus.OK, {"nodes": nodes, "triples": norm_triples}, traceparent=traceparent
            )
            return

        if method == "GET" and path == "/api/brain/workflows":
            wfs = self.ctx.orchestrator.list_workflows()
            self._send_json(HTTPStatus.OK, {"workflows": wfs}, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/workflows/run":
            self._require_auth("brain:run", trace_id=trace_id)
            body = self._read_json()
            wf_id = _req_str(body, "workflow_id", non_empty=True)
            raw_inputs = body.get("inputs")
            if raw_inputs is not None and not isinstance(raw_inputs, dict):
                raise ValueError("'inputs' must be an object")
            res = self.ctx.orchestrator.run_workflow(
                wf_id,
                inputs=raw_inputs if isinstance(raw_inputs, dict) else {},
                trigger="http",
                trace_id=trace_id,
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/react/run":
            self._require_auth("brain:run", trace_id=trace_id)
            body = self._read_json()
            goal = _opt_str(body, "goal", default="") or ""
            inc_id = _opt_str(body, "incident_id")
            if not goal and not inc_id:
                raise ValueError("goal or incident_id is required")
            max_steps = _req_int(body, "max_steps", default=5, lo=1, hi=12)
            res = self.ctx.commander.run(
                goal or f"Diagnose incident {inc_id}",
                incident_id=inc_id,
                max_steps=max_steps,
                trace_id=trace_id,
            )
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/brain/sentinel":
            lim = qint("limit", 5, lo=1, hi=50)
            self._send_json(HTTPStatus.OK, self.ctx.sentinel.latest(limit=lim), traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/sentinel":
            self._require_auth("brain:run", trace_id=trace_id)
            body = self._read_json()
            mode = _opt_str(body, "mode", default="offline", non_empty=True) or "offline"
            wave = _opt_str(body, "wave", default="wave1", non_empty=True) or "wave1"
            res = self.ctx.sentinel.run_cycle(mode=mode, wave=wave, send_real=False)
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/brain/tutor":
            from singularity.brain import BUILTIN_SCENARIOS

            scens = (
                [{"id": k, **v} if isinstance(v, dict) else {"id": k, "title": str(v)} for k, v in BUILTIN_SCENARIOS.items()]
                if isinstance(BUILTIN_SCENARIOS, dict)
                else list(BUILTIN_SCENARIOS)
            )
            self._send_json(
                HTTPStatus.OK,
                {"scenarios": scens, "vocab": self.ctx.agents.list_vocab(limit=50)},
                traceparent=traceparent,
            )
            return

        if method == "POST" and path == "/api/brain/tutor":
            body = self._read_json()
            review_word = _opt_str(body, "review_word")
            text = _opt_str(body, "text") or _opt_str(body, "message")
            scenario = _opt_str(body, "scenario", default="interview", non_empty=True) or "interview"
            if review_word:
                quality = (
                    _req_int(body, "quality", lo=0, hi=5)
                    if "quality" in body and body["quality"] is not None
                    else _req_int(body, "grade", default=4, lo=0, hi=5)
                )
                res = self.ctx.agents.review_vocab(review_word, quality)
                self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
                return
            if not text:
                raise ValueError("Either 'text' or 'review_word' is required")
            res = self.ctx.agents.english_tutor(text, scenario_id=scenario)
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/presales":
            body = self._read_json()
            q = _req_str(body, "query", non_empty=True)
            self._send_json(HTTPStatus.OK, self.ctx.agents.ecommerce_presales(q), traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/aftersales":
            body = self._read_json()
            msg = _req_str(body, "message", non_empty=True)
            order_id = _opt_str(body, "order_id")
            _ = _opt_str(body, "issue")
            _ = _opt_str(body, "text")
            sku_val = _opt_str(body, "sku") or order_id
            image_ref = _opt_str(body, "image_ref")
            self._send_json(
                HTTPStatus.OK,
                self.ctx.agents.ecommerce_aftersales(msg, sku=sku_val, image_ref=image_ref),
                traceparent=traceparent,
            )
            return

        if method in ("GET", "POST") and path == "/api/brain/vram":
            if method == "POST":
                body = self._read_json()
                model = _opt_str(body, "model", default="7B", non_empty=True) or "7B"
                m_name = _opt_str(body, "method", default="qlora_4bit", non_empty=True) or "qlora_4bit"
                if m_name not in _VALID_VRAM_METHODS:
                    raise ValueError(f"'method' must be one of {sorted(_VALID_VRAM_METHODS)}")
                ctx_len = _req_int(body, "context_len", default=2048, lo=128, hi=131_072)
                bs = _req_int(body, "batch_size", default=2, lo=1, hi=128)
                quant = _opt_str(body, "quant", default="q4_k_m", non_empty=True) or "q4_k_m"
            else:
                model = str(qget("model", "7B"))
                m_name = str(qget("method", "qlora_4bit"))
                if m_name not in _VALID_VRAM_METHODS:
                    raise ValueError(f"'method' must be one of {sorted(_VALID_VRAM_METHODS)}")
                ctx_len = qint("context_len", 2048, lo=128, hi=131_072)
                bs = qint("batch_size", 2, lo=1, hi=128)
                quant = str(qget("quant", "q4_k_m"))
            raw_rows = compare_methods(context_len=ctx_len, batch_size=bs)
            rows = [
                r.to_dict() if hasattr(r, "to_dict") else (asdict(r) if is_dataclass(r) else r)
                for r in raw_rows
            ]
            train_est = estimate_training_vram(model, method=m_name, context_len=ctx_len, batch_size=bs)
            inf_est = estimate_inference_vram(model, quant=quant, context_len=ctx_len)
            self._send_json(
                HTTPStatus.OK,
                {
                    "rows": rows,
                    "training": train_est.to_dict() if hasattr(train_est, "to_dict") else (asdict(train_est) if is_dataclass(train_est) else train_est),
                    "inference": inf_est.to_dict() if hasattr(inf_est, "to_dict") else (asdict(inf_est) if is_dataclass(inf_est) else inf_est),
                },
                traceparent=traceparent,
            )
            return

        if method == "GET" and path == "/api/brain/eval":
            rows = self.ctx.db.query_all("SELECT * FROM eval_runs ORDER BY created_at DESC LIMIT 20")
            self._send_json(HTTPStatus.OK, {"runs": [dict(r) for r in rows]}, traceparent=traceparent)
            return

        if method == "POST" and path == "/api/brain/eval":
            body = self._read_json()
            raw_cases = body.get("cases")
            if raw_cases is not None:
                if not isinstance(raw_cases, list) or not all(isinstance(c, dict) for c in raw_cases):
                    raise ValueError("'cases' must be a list of objects")
            res = self.ctx.router.run_eval(trace_id=trace_id)
            self._send_json(HTTPStatus.OK, res, traceparent=traceparent)
            return

        # --- Truth Evidence Wall ---
        if method in ("GET", "POST") and path == "/api/truth/audit":
            if method == "POST":
                body = self._read_json()
                mode = _opt_str(body, "mode", default="self_certify", non_empty=True) or "self_certify"
                if mode not in ("self_certify", "bundle"):
                    raise ValueError("'mode' must be 'self_certify' or 'bundle'")
                raw_manifest = body.get("manifest")
                if raw_manifest is not None and not isinstance(raw_manifest, dict):
                    raise ValueError("'manifest' must be an object")
                if mode == "bundle":
                    if not isinstance(raw_manifest, dict):
                        raise ValueError("'manifest' object is required when mode='bundle'")
                    rep = self.ctx.truth_gate.run_inline(raw_manifest)
                    self._send_json(
                        HTTPStatus.OK, _format_truth_report(rep, sample_kind="custom"), traceparent=traceparent
                    )
                    return
            cert = self.ctx.self_certify(stamp_ledger=False)
            self._send_json(
                HTTPStatus.OK, _format_truth_report(cert, sample_kind="self_certify"), traceparent=traceparent
            )
            return

        if method in ("GET", "POST") and path == "/api/truth/demo-honest":
            rep = self.ctx.truth_gate.audit_honest()
            self._send_json(
                HTTPStatus.OK, _format_truth_report(rep, sample_kind="honest"), traceparent=traceparent
            )
            return

        if method in ("GET", "POST") and path == "/api/truth/demo-slop":
            rep = self.ctx.truth_gate.audit_slop()
            self._send_json(
                HTTPStatus.OK, _format_truth_report(rep, sample_kind="slop"), traceparent=traceparent
            )
            return

        if method == "GET" and path == "/api/truth/ledger":
            lim = qint("limit", 50, lo=1, hi=500)
            entries = self.ctx.ledger.entries(limit=lim)
            self._send_json(
                HTTPStatus.OK, {"entries": entries, "count": len(entries)}, traceparent=traceparent
            )
            return

        if method == "GET" and path == "/api/truth/ledger/verify":
            sim = str(qget("simulate_tamper", "false")).lower() in ("1", "true", "yes")
            entries = self.ctx.ledger.entries(limit=50)
            res = (
                self.ctx.truth_gate.simulate_tamper()
                if sim
                else self.ctx.ledger.verify_chain()
            )
            self._send_json(HTTPStatus.OK, {**res, "entries": entries}, traceparent=traceparent)
            return

        # --- Security, MCP, Audit & 知远 APOD ---
        if method == "POST" and path == "/api/security/pii-scrub":
            body = self._read_json()
            text = _req_str(body, "text", non_empty=False, strip=False)
            _ = _req_bool(body, "reversible", default=False)
            res = self.ctx.pii_scrubber.scrub(text)
            self.ctx.record_pii_redactions(res.counts)
            self._send_json(
                HTTPStatus.OK,
                {
                    "redacted_text": res.text,
                    "redactions": dict(sorted(res.counts.items())),
                    "total_redacted": res.total_redacted,
                    "has_pii": res.had_redactions,
                },
                traceparent=traceparent,
            )
            return

        if method == "GET" and path == "/api/mcp/tools":
            tools = _load_mcp_tools()
            self._send_json(HTTPStatus.OK, {"tools": tools, "count": len(tools)}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/audit/logs":
            claims = self._require_auth("audit:read", trace_id=trace_id)
            roles = list(claims.get("roles") or [])
            tenant_filter = (
                None if "platform_admin" in roles else str(claims.get("tenant_id") or "")
            )
            logs = self.ctx.audit_log.list_events(
                tenant_id=tenant_filter, limit=qint("limit", 100, lo=1, hi=500)
            )
            self._send_json(HTTPStatus.OK, {"logs": logs, "count": len(logs)}, traceparent=traceparent)
            return

        if method == "GET" and path == "/api/nasa/apod":
            self._require_auth("external:read", trace_id=trace_id)
            meta = {
                "source": "offline_mock",
                "client_contract": "zhiyuan-apod-v1",
                "note": "Offline mock matching NASA APOD schema for Web (React) and Mobile (Flutter go-router).",
            }
            count_raw = qget("count")
            if count_raw is not None:
                count = int(count_raw)
                if count < 1 or count > len(OFFLINE_APOD_CATALOG):
                    raise ValueError(f"count must be between 1 and {len(OFFLINE_APOD_CATALOG)}")
                items = [{**item, "_meta": meta} for item in OFFLINE_APOD_CATALOG[:count]]
                self._send_json(
                    HTTPStatus.OK, {"items": items, "count": len(items), "_meta": meta}, traceparent=traceparent
                )
                return
            date_raw = qget("date")
            selected = OFFLINE_APOD_CATALOG[0]
            if date_raw:
                for item in OFFLINE_APOD_CATALOG:
                    if item["date"] == date_raw:
                        selected = item
                        break
                else:
                    selected = {**OFFLINE_APOD_CATALOG[0], "date": date_raw}
            self._send_json(HTTPStatus.OK, {**selected, "_meta": meta}, traceparent=traceparent)
            return

        self._send_error_json(
            HTTPStatus.NOT_FOUND,
            "not_found",
            f"Route not found: {method} {path}",
            traceparent=traceparent,
            trace_id=trace_id,
        )


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    *,
    ctx: SingularityContext | None = None,
    db_path: str | Path = ":memory:",
    jwt_secret: str | None = None,
    seed_demo: bool = True,
    quiet: bool = True,
    **ctx_kwargs: Any,
) -> tuple[SingularityHTTPServer, SingularityContext]:
    """Create a thread-safe ``SingularityHTTPServer`` bound to ``(host, port)``."""
    context = (
        ctx
        if ctx is not None
        else SingularityContext(
            db_path=db_path,
            jwt_secret=jwt_secret,
            seed_demo=seed_demo,
            **ctx_kwargs,
        )
    )
    server = SingularityHTTPServer(
        (host, int(port)),
        SingularityRequestHandler,
        context,
        quiet=quiet,
    )
    return server, context


def run_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    *,
    db_path: str | Path = "singularity_state.db",
    seed_demo: bool = True,
    quiet: bool = False,
) -> None:
    """Blocking server entrypoint used by ``singularity.cli serve``."""
    server, ctx = create_server(
        host=host,
        port=port,
        db_path=db_path,
        seed_demo=seed_demo,
        quiet=quiet,
    )
    print(f"Singularity OS listening on http://{host}:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ctx.close()
