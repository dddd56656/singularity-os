"""Dynamic DAG Workflow Orchestrator, Webhook Anti-Replay & Flaky TCP Stream Simulator.

Invokes real ``singularity.brain`` and optional ``lakehouse`` callbacks:
- ``doc_ingest``, ``doc_diff``, ``kg_extract``, ``rag_query`` -> ``KnowledgeEngine``
- ``commander_diagnose`` -> ``IncidentCommander``
- ``agent_ask``, ``sentinel_fetch`` -> ``AgentStudio`` / ``SentinelService``
- ``router_llm`` -> ``ModelRouter`` (mandatory PII scrub + masked ``audit_logs``)
- ``lakehouse_call`` -> injected ``lakehouse_callbacks`` (telemetry/saga/gis/recommend/dlq)
- ``pptx_export`` -> pure-stdlib OpenXML ``pptx_exporter``
- ``condition``, ``transform``, ``fail_once``, ``http_mock``, ``email_deliver``

Webhook signature verification reuses ``singularity.kernel.crypto_auth`` directly
(HMAC-SHA256 & Feishu Event v2 + ``ReplayWindowCache``).
"""

from __future__ import annotations

import collections
import concurrent.futures
import copy
from dataclasses import asdict, dataclass, field
from datetime import datetime
import enum
import heapq
import json
from pathlib import Path
import random
import re
import socket
import struct
import threading
import time
from typing import Any, Callable
import uuid

from singularity.kernel.crypto_auth import (
    ReplayWindowCache,
    sign_feishu_event_v2,
    sign_hmac_webhook,
    verify_feishu_event_v2,
    verify_hmac_webhook,
)
from singularity.kernel.db import SingularityDB

from .agents import AgentStudio, deliver_email
from .commander import IncidentCommander
from .knowledge import KnowledgeEngine
from .pptx_exporter import build_slide_deck, export_pptx, validate_pptx_archive
from .router import ModelRouter

_TEMPLATE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}")
_EXACT_TEMPLATE_RE = re.compile(r"^\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}$")
_COND_EXPR_RE = re.compile(
    r"^\s*(?P<not>not\s+)?(?P<left>[a-zA-Z0-9_.\-]+)"
    r"(?:\s+(?P<op>==|!=|>=|<=|>|<|in|contains)\s+(?P<right>.+?))?\s*$"
)


class WorkflowError(Exception):
    """Base error for workflow validation or execution failures."""


class CycleError(WorkflowError):
    """Raised when a workflow DAG contains a cycle or self-loop."""


class NodeExecutionError(Exception):
    """Raised when a DAG node fails execution."""


class NodeTimeoutError(NodeExecutionError):
    """Raised when a DAG node exceeds ``timeout_sec``."""


@dataclass
class WorkflowNode:
    id: str
    type: str
    name: str = ""
    config: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    condition: str | None = None
    retries: int = 0
    backoff_sec: float = 0.03
    timeout_sec: float | None = 15.0
    on_failure: str = "fail"  # "fail" | "dead_letter" | "skip"

    def __post_init__(self) -> None:
        if not self.name:
            self.name = self.id
        if self.on_failure not in {"fail", "dead_letter", "skip"}:
            raise WorkflowError(f"Invalid on_failure={self.on_failure!r} on node {self.id!r}")
        if self.retries < 0:
            raise WorkflowError(f"retries must be >= 0 on node {self.id!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WorkflowDefinition:
    id: str
    name: str
    nodes: list[WorkflowNode]
    version: str = "1.0.0"
    description: str = ""
    inputs: dict[str, Any] = field(default_factory=dict)
    schedule: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WorkflowDefinition:
        wf_id = str(data.get("id") or data.get("workflow_id") or "").strip()
        if not wf_id:
            raise WorkflowError("Workflow 'id' is required")
        raw_nodes = data.get("nodes")
        if not isinstance(raw_nodes, list) or not raw_nodes:
            raise WorkflowError("Workflow 'nodes' must be a non-empty list")
        nodes: list[WorkflowNode] = []
        for idx, raw in enumerate(raw_nodes):
            nid = str(raw.get("id", "")).strip()
            ntype = str(raw.get("type", "")).strip()
            if not nid or not ntype:
                raise WorkflowError(f"Node {idx} missing id or type")
            nodes.append(
                WorkflowNode(
                    id=nid,
                    type=ntype,
                    name=str(raw.get("name", nid)),
                    config=dict(raw.get("config") or {}),
                    depends_on=[str(d) for d in (raw.get("depends_on") or [])],
                    condition=raw.get("condition"),
                    retries=int(raw.get("retries", 0)),
                    backoff_sec=float(raw.get("backoff_sec", 0.03)),
                    timeout_sec=float(raw["timeout_sec"]) if raw.get("timeout_sec") is not None else 15.0,
                    on_failure=str(raw.get("on_failure", "fail")),
                )
            )
        return cls(
            id=wf_id,
            name=str(data.get("name", wf_id)),
            version=str(data.get("version", "1.0.0")),
            description=str(data.get("description", "")),
            inputs=dict(data.get("inputs") or {}),
            schedule=dict(data.get("schedule") or {}),
            nodes=nodes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "inputs": copy.deepcopy(self.inputs),
            "schedule": copy.deepcopy(self.schedule),
            "nodes": [n.to_dict() for n in self.nodes],
        }


def validate_and_sort_dag(workflow: WorkflowDefinition) -> list[str]:
    """Kahn topological sort with deterministic min-heap ordering and cycle rejection."""
    nodes_by_id: dict[str, WorkflowNode] = {}
    for n in workflow.nodes:
        if n.id in nodes_by_id:
            raise WorkflowError(f"Duplicate node id: {n.id!r}")
        nodes_by_id[n.id] = n

    in_deg = {nid: 0 for nid in nodes_by_id}
    adj: dict[str, list[str]] = {nid: [] for nid in nodes_by_id}
    for n in workflow.nodes:
        seen: set[str] = set()
        for dep in n.depends_on:
            if dep == n.id:
                raise CycleError(f"Self-loop detected on node {n.id!r}")
            if dep not in nodes_by_id:
                raise WorkflowError(f"Node {n.id!r} depends on unknown node {dep!r}")
            if dep in seen:
                continue
            seen.add(dep)
            adj[dep].append(n.id)
            in_deg[n.id] += 1

    heap = sorted(nid for nid, d in in_deg.items() if d == 0)
    order: list[str] = []
    while heap:
        cur = heapq.heappop(heap)
        order.append(cur)
        for nxt in adj[cur]:
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                heapq.heappush(heap, nxt)
    if len(order) != len(nodes_by_id):
        cycled = sorted(nid for nid, d in in_deg.items() if d > 0)
        raise CycleError(f"Cycle detected in workflow {workflow.id!r}: {', '.join(cycled)}")
    return order


def build_execution_layers(workflow: WorkflowDefinition) -> list[list[str]]:
    order = validate_and_sort_dag(workflow)
    nodes_by_id = {n.id: n for n in workflow.nodes}
    depth: dict[str, int] = {}
    for nid in order:
        deps = nodes_by_id[nid].depends_on
        depth[nid] = 0 if not deps else max(depth[d] for d in deps) + 1
    max_d = max(depth.values()) if depth else -1
    layers: list[list[str]] = [[] for _ in range(max_d + 1)]
    for nid in order:
        layers[depth[nid]].append(nid)
    return layers


def _lookup_path(ctx: dict[str, Any], path: str) -> tuple[bool, Any]:
    if path in ctx:
        return True, ctx[path]
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and 0 <= int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def render_template(value: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(value, str):
        exact = _EXACT_TEMPLATE_RE.match(value.strip())
        if exact and value.strip() == value:
            found, res = _lookup_path(ctx, exact.group(1))
            return copy.deepcopy(res) if found else value

        def _repl(m: re.Match[str]) -> str:
            found, res = _lookup_path(ctx, m.group(1))
            if not found:
                return m.group(0)
            return json.dumps(res, ensure_ascii=False) if isinstance(res, (dict, list)) else str(res)

        return _TEMPLATE_RE.sub(_repl, value)
    if isinstance(value, list):
        return [render_template(i, ctx) for i in value]
    if isinstance(value, dict):
        return {k: render_template(v, ctx) for k, v in value.items()}
    return value


def _compare(left: Any, op: str, right: Any) -> bool:
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if op == ">":
        return float(left) > float(right)
    if op == ">=":
        return float(left) >= float(right)
    if op == "<":
        return float(left) < float(right)
    if op == "<=":
        return float(left) <= float(right)
    if op == "in":
        return left in right if right is not None else False
    if op == "contains":
        return right in left if left is not None else False
    raise WorkflowError(f"Unsupported operator: {op}")


def _parse_lit(raw: str, ctx: dict[str, Any]) -> Any:
    tok = raw.strip()
    if (tok.startswith('"') and tok.endswith('"')) or (tok.startswith("'") and tok.endswith("'")):
        return tok[1:-1]
    low = tok.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"none", "null"}:
        return None
    try:
        return float(tok) if "." in tok else int(tok)
    except ValueError:
        pass
    found, val = _lookup_path(ctx, tok)
    return val if found else tok


def evaluate_condition(expr: str, ctx: dict[str, Any]) -> bool:
    if not expr or not expr.strip():
        return True
    for or_part in re.split(r"\s+or\s+", expr.strip()):
        all_ok = True
        for clause in re.split(r"\s+and\s+", or_part.strip()):
            m = _COND_EXPR_RE.match(clause)
            if not m:
                raise WorkflowError(f"Invalid condition: {clause}")
            neg = bool(m.group("not"))
            found, lv = _lookup_path(ctx, m.group("left"))
            if not found:
                lv = None
            op = m.group("op")
            try:
                res = bool(lv) if op is None else _compare(lv, op, _parse_lit(m.group("right"), ctx))
            except (TypeError, ValueError):
                res = False
            if neg:
                res = not res
            if not res:
                all_ok = False
                break
        if all_ok:
            return True
    return False


# ======================================================================
# 5-Field Cron Subset
# ======================================================================


def _parse_cron_field(token: str, lo: int, hi: int, is_weekday: bool = False) -> frozenset[int]:
    vals: set[int] = set()
    for part in token.strip().split(","):
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError(f"Cron step must be > 0: {part}")
        else:
            base = part
        if base == "*":
            s, e = lo, hi
        elif "-" in base:
            a, b = base.split("-", 1)
            s, e = int(a), int(b)
        else:
            s = e = int(base)
        for num in range(s, e + 1, step):
            if is_weekday and num == 7:
                num = 0
            if not (lo <= num <= hi):
                raise ValueError(f"Cron value {num} out of [{lo}, {hi}]")
            vals.add(num)
    return frozenset(vals)


@dataclass(frozen=True)
class CronSchedule:
    expr: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]

    @classmethod
    def parse(cls, expr: str) -> CronSchedule:
        parts = expr.strip().split()
        if len(parts) != 5:
            raise ValueError(f"Expected 5-field cron expr, got: {expr!r}")
        return cls(
            expr=expr.strip(),
            minutes=_parse_cron_field(parts[0], 0, 59),
            hours=_parse_cron_field(parts[1], 0, 23),
            days=_parse_cron_field(parts[2], 1, 31),
            months=_parse_cron_field(parts[3], 1, 12),
            weekdays=_parse_cron_field(parts[4], 0, 6, is_weekday=True),
        )

    def matches(self, dt: datetime) -> bool:
        cron_wd = (dt.weekday() + 1) % 7
        return (
            dt.minute in self.minutes
            and dt.hour in self.hours
            and dt.day in self.days
            and dt.month in self.months
            and cron_wd in self.weekdays
        )


# ======================================================================
# Built-in Default Workflows
# ======================================================================

BUILTIN_WORKFLOWS: tuple[dict[str, Any], ...] = (
    {
        "id": "wf_incident_response",
        "name": "自治值班闭环工作流",
        "description": "事件注入 -> ReAct 诊断（含 PII 脱敏与 SOP 引用） -> 摘要路由 -> 可选复盘简报",
        "nodes": [
            {"id": "diagnose", "type": "commander_diagnose", "config": {"incident_id": "{{input.incident_id}}", "fault_type": "{{input.fault_type}}", "raw_text": "{{input.raw_text}}"}},
            {"id": "summary", "type": "router_llm", "depends_on": ["diagnose"], "config": {"prompt": "请总结处置建议：{{steps.diagnose.recommended_action}} - {{steps.diagnose.root_cause}}"}},
            {"id": "gate_check", "type": "condition", "depends_on": ["diagnose"], "config": {"expression": "steps.diagnose.injection_detected == true"}},
            {"id": "alert_note", "type": "transform", "depends_on": ["gate_check"], "condition": "steps.gate_check.matched == true", "config": {"fields": {"security_alert": True, "action": "BLOCK_INJECTION"}}},
        ],
    },
    {
        "id": "wf_doc_to_rag_brief",
        "name": "文档摄入 -> KG -> RAG 简报",
        "description": "清洗文本 -> 提取知识图谱三元组 -> 混合 RAG 检索 -> 脱敏 LLM 汇总",
        "nodes": [
            {"id": "ingest", "type": "doc_ingest", "config": {"source_name": "{{input.source_name}}", "text": "{{input.text}}"}},
            {"id": "rag", "type": "rag_query", "depends_on": ["ingest"], "config": {"query": "{{input.query}}", "top_k": 3}},
            {"id": "brief", "type": "router_llm", "depends_on": ["rag"], "config": {"prompt": "总结检索要点：{{steps.rag.context_text}}"}},
        ],
    },
    {
        "id": "wf_daily_sentinel",
        "name": "每日 Sentinel 情报雷达",
        "description": "离线/在线拉取 GitHub+HN -> SQLite 增量 Diff -> .eml 干跑",
        "schedule": {"cron": "0 9 * * *"},
        "nodes": [
            {"id": "sentinel", "type": "sentinel_fetch", "config": {"mode": "{{input.mode}}", "wave": "{{input.wave}}"}},
            {"id": "notify", "type": "email_deliver", "depends_on": ["sentinel"], "config": {"subject": "[Singularity] Sentinel Daily", "body": "{{steps.sentinel.report_md}}"}},
        ],
    },
    {
        "id": "wf_aftersales_triage",
        "name": "电商售后分流工作流",
        "description": "调用 negation-safe 售后 Agent 判定资格并附带政策引用",
        "nodes": [
            {"id": "triage", "type": "agent_ask", "config": {"agent": "ecommerce_aftersales", "query": "{{input.query}}", "days_since_delivery": "{{input.days_since_delivery}}"}},
        ],
    },
)

NodeHandler = Callable[[WorkflowNode, dict[str, Any], dict[str, Any]], dict[str, Any]]


class WorkflowOrchestrator:
    """DAG engine invoking real ``knowledge``, ``commander``, ``agents``, ``router``, and ``lakehouse`` callbacks."""

    def __init__(
        self,
        db: SingularityDB,
        knowledge: KnowledgeEngine | None = None,
        router: ModelRouter | None = None,
        commander: IncidentCommander | None = None,
        agents: AgentStudio | None = None,
        *,
        lakehouse_callbacks: dict[str, Callable[..., Any]] | None = None,
        output_dir: str | Path | None = None,
        webhook_secret: str = "singularity-dev-secret-change-me",
        signature_mode: str = "hmac_sha256",
        max_skew_sec: int = 300,
        seed_builtins: bool = True,
    ) -> None:
        self.db = db
        self.router = router if router is not None else ModelRouter(db=db)
        self.knowledge = knowledge if knowledge is not None else KnowledgeEngine(db=db, router=self.router)
        self.commander = commander if commander is not None else IncidentCommander(db=db, knowledge=self.knowledge, router=self.router)
        self.agents = agents if agents is not None else AgentStudio(db=db, knowledge=self.knowledge, router=self.router)
        self.lakehouse_callbacks: dict[str, Callable[..., Any]] = dict(lakehouse_callbacks or {})
        self.output_dir = Path(output_dir) if output_dir else None
        self.webhook_secret = webhook_secret
        self.signature_mode = signature_mode
        self.max_skew_sec = max_skew_sec
        self.nonce_cache = ReplayWindowCache(max_entries=10_000)
        self.handlers: dict[str, NodeHandler] = {}
        self.event_routes: dict[str, str] = {
            "incident.created": "wf_incident_response",
            "doc.updated": "wf_doc_to_rag_brief",
            "sentinel.daily": "wf_daily_sentinel",
            "aftersales.triage": "wf_aftersales_triage",
            "im.message.receive_v1": "wf_aftersales_triage",
        }
        self._register_builtin_nodes()
        if seed_builtins:
            self.seed_builtin_workflows()

    def register_node(self, node_type: str, fn: NodeHandler) -> None:
        self.handlers[node_type] = fn

    def register_lakehouse_callback(self, name: str, fn: Callable[..., Any]) -> None:
        self.lakehouse_callbacks[name] = fn

    def save_workflow(self, wf: WorkflowDefinition | dict[str, Any]) -> dict[str, Any]:
        defn = wf if isinstance(wf, WorkflowDefinition) else WorkflowDefinition.from_dict(wf)
        validate_and_sort_dag(defn)
        now = time.time()
        spec_json = json.dumps(defn.to_dict(), ensure_ascii=False)
        self.db.execute(
            """
            INSERT INTO workflows
                (workflow_id, name, description, spec_json, version, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, 1, ?, ?)
            ON CONFLICT(workflow_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                spec_json = excluded.spec_json,
                version = workflows.version + 1,
                updated_at = excluded.updated_at
            """,
            (defn.id, defn.name, defn.description, spec_json, now, now),
        )
        return defn.to_dict()

    def list_workflows(self) -> list[dict[str, Any]]:
        rows = self.db.query_all("SELECT workflow_id, name, description, spec_json, version, is_active, updated_at FROM workflows ORDER BY workflow_id")
        out: list[dict[str, Any]] = []
        for r in rows:
            spec = json.loads(r["spec_json"] or "{}")
            out.append({**spec, "workflow_id": r["workflow_id"], "version_num": r["version"], "is_active": bool(r["is_active"])})
        return out

    def get_workflow(self, workflow_id: str) -> WorkflowDefinition | None:
        row = self.db.query_one("SELECT spec_json FROM workflows WHERE workflow_id = ?", (workflow_id,))
        if not row:
            return None
        return WorkflowDefinition.from_dict(json.loads(row["spec_json"]))

    def seed_builtin_workflows(self) -> int:
        added = 0
        for raw in BUILTIN_WORKFLOWS:
            exists = self.db.query_one("SELECT workflow_id FROM workflows WHERE workflow_id = ?", (raw["id"],))
            if exists is None:
                self.save_workflow(raw)
                added += 1
        return added

    def _register_builtin_nodes(self) -> None:
        def _clean_opt(val: Any, default: Any = None) -> Any:
            if isinstance(val, str) and _EXACT_TEMPLATE_RE.match(val.strip()):
                return default
            return default if val is None else val

        def _doc_ingest(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            path_val = _clean_opt(cfg.get("path"), "")
            if path_val:
                return self.knowledge.ingest_file(str(path_val), ocr_backend=str(_clean_opt(cfg.get("ocr_backend"), "mock")))
            return self.knowledge.ingest_text(
                str(_clean_opt(cfg.get("text"), "")),
                source_name=str(_clean_opt(cfg.get("source_name"), "workflow_note.md") or "workflow_note.md"),
                doc_type=str(_clean_opt(cfg.get("doc_type"), "markdown") or "markdown"),
            )

        def _doc_diff(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            return self.knowledge.diff_docs(str(cfg["old_doc_id"]), str(cfg["new_doc_id"]))

        def _kg_extract(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            doc_id = str(_clean_opt(cfg.get("doc_id"), ""))
            triples = self.knowledge.extract_kg_for_doc(doc_id) if doc_id else []
            return {"triples_count": len(triples), "total_db_triples": len(self.knowledge.list_triples(limit=2000))}

        def _rag_query(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            q = str(_clean_opt(cfg.get("query"), ""))
            res = self.knowledge.query(q, top_k=int(_clean_opt(cfg.get("top_k"), 3)), include_kg=True)
            lines = [f"- {c['snippet']} {c['citation']}" for c in res["citations"][:3]]
            return {
                "query": q,
                "hit_count": len(res["citations"]),
                "kg_count": len(res["kg_triples"]),
                "citations": res["citations"],
                "context_text": "\n".join(lines),
            }

        def _commander_diagnose(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            inc_id = str(_clean_opt(cfg.get("incident_id"), "") or f"inc-{uuid.uuid4().hex[:8]}")
            fault_type = str(_clean_opt(cfg.get("fault_type"), "") or "general_inquiry")
            raw_text = str(_clean_opt(cfg.get("raw_text"), "") or "")
            raw_ctx = _clean_opt(cfg.get("context"), None)
            return self.commander.diagnose(
                incident_id=inc_id,
                fault_type=fault_type,
                raw_text=raw_text,
                context=raw_ctx if isinstance(raw_ctx, dict) else None,
                trace_id=ctx.get("trace_id"),
            )

        def _router_llm(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            return self.router.complete(
                str(_clean_opt(cfg.get("prompt"), "")),
                system=str(_clean_opt(cfg.get("system"), "")),
                provider=_clean_opt(cfg.get("provider"), None) or None,
                component=f"workflow:{ctx['workflow_id']}",
                action=f"node:{node.id}",
                trace_id=ctx.get("trace_id"),
            ).to_dict()

        def _agent_ask(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            agent = str(_clean_opt(cfg.get("agent"), "knowledge_qa") or "knowledge_qa")
            query = str(_clean_opt(cfg.get("query"), ""))
            kwargs = {k: _clean_opt(v, None) for k, v in cfg.items() if k not in {"agent", "query"}}
            return self.agents.dispatch(agent, query, **kwargs)

        def _sentinel_fetch(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            mode = str(_clean_opt(cfg.get("mode"), "offline") or "offline")
            wave = str(_clean_opt(cfg.get("wave"), "wave1") or "wave1")
            return self.agents.sentinel_radar(mode=mode, wave=wave, send_real=bool(cfg.get("send_real", False)))

        def _email_deliver(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            target = (self.output_dir / "emails" / f"{ctx['run_id']}.eml") if self.output_dir else None
            res = deliver_email(
                str(cfg.get("subject", f"[Singularity] {ctx['workflow_id']}")),
                str(cfg.get("body", "")),
                eml_path=target,
                dry_run=not bool(cfg.get("send_real", False)),
                send_real=bool(cfg.get("send_real", False)),
            )
            return {"mode": res["mode"], "status": res["status"], "eml_path": res["eml_path"]}

        def _pptx_export(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            deck = build_slide_deck(str(cfg.get("topic", "Singularity OS Brief")), str(cfg.get("notes", "")))
            out_path = ""
            if self.output_dir is not None:
                p = export_pptx(deck, self.output_dir / "slides" / f"{ctx['run_id']}.pptx")
                val = validate_pptx_archive(p)
                out_path = str(p)
                return {"slide_count": deck["slide_count"], "pptx_path": out_path, "validation": val}
            return {"slide_count": deck["slide_count"], "pptx_path": ""}

        def _lakehouse_call(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            op = str(cfg.get("operation", "")).strip()
            cb = self.lakehouse_callbacks.get(op)
            if cb is None:
                raise NodeExecutionError(f"Unregistered lakehouse callback: {op!r}")
            args = cfg.get("args") if isinstance(cfg.get("args"), dict) else {}
            res = cb(**args)
            return res if isinstance(res, dict) else {"result": res}

        def _condition(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            matched = evaluate_condition(str(cfg.get("expression", "")), ctx)
            return {"matched": matched, "branch": "true" if matched else "false"}

        def _transform(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            return copy.deepcopy(cfg.get("fields", cfg))

        def _fail_once(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            tracker: dict[str, int] = ctx.setdefault("_attempt_tracker", {})
            attempt = tracker.get(node.id, 0) + 1
            tracker[node.id] = attempt
            fail_times = int(cfg.get("fail_times", 1))
            if attempt <= fail_times:
                raise NodeExecutionError(f"Transient failure {attempt}/{fail_times} on node {node.id!r}")
            return {"recovered": True, "attempt": attempt}

        def _http_mock(node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
            tracker: dict[str, int] = ctx.setdefault("_attempt_tracker", {})
            attempt = tracker.get(node.id, 0) + 1
            tracker[node.id] = attempt
            if attempt <= int(cfg.get("fail_times", 0)):
                raise NodeExecutionError(f"Mock HTTP 503 on attempt {attempt}")
            return {"status_code": 200, "attempt": attempt, "data": copy.deepcopy(cfg.get("response", {}))}

        for name, fn in (
            ("doc_ingest", _doc_ingest),
            ("doc_diff", _doc_diff),
            ("kg_extract", _kg_extract),
            ("rag_query", _rag_query),
            ("commander_diagnose", _commander_diagnose),
            ("router_llm", _router_llm),
            ("agent_ask", _agent_ask),
            ("sentinel_fetch", _sentinel_fetch),
            ("email_deliver", _email_deliver),
            ("pptx_export", _pptx_export),
            ("lakehouse_call", _lakehouse_call),
            ("condition", _condition),
            ("transform", _transform),
            ("fail_once", _fail_once),
            ("http_mock", _http_mock),
        ):
            self.register_node(name, fn)

    def _invoke_timeout(self, fn: NodeHandler, node: WorkflowNode, cfg: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        if not node.timeout_sec or node.timeout_sec <= 0:
            return fn(node, cfg, ctx)
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(fn, node, cfg, ctx)
        try:
            return fut.result(timeout=node.timeout_sec)
        except concurrent.futures.TimeoutError as exc:
            fut.cancel()
            raise NodeTimeoutError(f"Node {node.id!r} timed out after {node.timeout_sec}s") from exc
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def run_workflow(
        self,
        workflow: WorkflowDefinition | dict[str, Any] | str,
        *,
        inputs: dict[str, Any] | None = None,
        trigger: str = "manual",
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(workflow, str):
            wf = self.get_workflow(workflow)
            if wf is None:
                raise WorkflowError(f"Workflow not found: {workflow}")
        elif isinstance(workflow, dict):
            wf = WorkflowDefinition.from_dict(workflow)
            self.save_workflow(wf)
        else:
            wf = workflow
            self.save_workflow(wf)

        order = validate_and_sort_dag(wf)
        layers = build_execution_layers(wf)
        nodes_by_id = {n.id: n for n in wf.nodes}
        merged_inputs = copy.deepcopy(wf.inputs)
        if inputs:
            merged_inputs.update(copy.deepcopy(inputs))

        run_id = f"wfrun-{uuid.uuid4().hex[:10]}"
        started_ts = time.time()
        t0 = time.perf_counter()

        self.db.execute(
            """
            INSERT INTO workflow_runs
                (run_id, workflow_id, trigger, status, context_json, result_json, trace_id, started_at)
            VALUES (?, ?, ?, 'RUNNING', ?, '{}', ?, ?)
            """,
            (run_id, wf.id, trigger, json.dumps(merged_inputs, ensure_ascii=False), trace_id, started_ts),
        )

        ctx: dict[str, Any] = {
            "run_id": run_id,
            "workflow_id": wf.id,
            "trace_id": trace_id,
            "input": merged_inputs,
            "steps": {},
            "prev": {},
            "_attempt_tracker": {},
        }
        traces: list[dict[str, Any]] = []
        dead_letters: list[dict[str, Any]] = []
        had_dlq = False
        fatal_error: str | None = None

        for nid in order:
            node = nodes_by_id[nid]
            st_ts = time.time()
            st_t0 = time.perf_counter()

            if fatal_error is not None:
                rec = self._record_step(run_id, nid, "SKIPPED", 0, {}, {"reason": "upstream_failed"}, None, 0.0, st_ts, time.time())
                traces.append(rec)
                continue
            if node.condition and not evaluate_condition(node.condition, ctx):
                rec = self._record_step(run_id, nid, "SKIPPED", 0, {}, {"reason": f"condition_false:{node.condition}"}, None, 0.0, st_ts, time.time())
                traces.append(rec)
                continue

            rendered_cfg = render_template(node.config, ctx)
            handler = self.handlers.get(node.type)
            if handler is None:
                fatal_error = f"Unknown node type: {node.type!r}"
                rec = self._record_step(run_id, nid, "FAILED", 1, rendered_cfg, {}, fatal_error, 0.0, st_ts, time.time())
                traces.append(rec)
                continue

            last_err: str | None = None
            attempts = 0
            out: dict[str, Any] = {}
            succeeded = False
            for attempt in range(1, node.retries + 2):
                attempts = attempt
                try:
                    out = self._invoke_timeout(handler, node, rendered_cfg, ctx)
                    succeeded = True
                    last_err = None
                    break
                except Exception as exc:
                    last_err = str(exc)
                    if attempt <= node.retries and node.backoff_sec > 0:
                        time.sleep(node.backoff_sec * (2 ** (attempt - 1)))

            dur_ms = round((time.perf_counter() - st_t0) * 1000.0, 2)
            fin_ts = time.time()
            if succeeded:
                ctx["steps"][nid] = out
                ctx["prev"] = out
                step_status = "SUCCEEDED"
            elif node.on_failure == "dead_letter":
                had_dlq = True
                step_status = "FAILED"
                dlq_id = f"dlq-{uuid.uuid4().hex[:10]}"
                self.db.execute(
                    """
                    INSERT INTO dead_letters
                        (dlq_id, event_id, source, topic, idempotency_key, tenant_id,
                         payload_json, error_message, attempts, status, replay_count, trace_id, created_at)
                    VALUES (?, ?, 'workflow', ?, ?, 'default', ?, ?, ?, 'OPEN', 0, ?, ?)
                    """,
                    (
                        dlq_id, run_id, f"{wf.id}.{nid}", f"{run_id}:{nid}",
                        json.dumps(rendered_cfg, ensure_ascii=False), last_err or "unknown",
                        attempts, trace_id, fin_ts,
                    ),
                )
                dead_letters.append({"dlq_id": dlq_id, "node_id": nid, "error": last_err, "attempts": attempts})
            elif node.on_failure == "skip":
                step_status = "SKIPPED"
                out = {"error_skipped": last_err}
            else:
                fatal_error = f"Node {nid!r} failed: {last_err}"
                step_status = "FAILED"

            rec = self._record_step(run_id, nid, step_status, attempts, rendered_cfg, out, last_err, dur_ms, st_ts, fin_ts)
            traces.append(rec)

        final_status = "FAILED" if fatal_error else ("DLQ" if had_dlq else "SUCCEEDED")
        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result_blob = {
            "topo_order": order,
            "layers": layers,
            "outputs": ctx["steps"],
            "dead_letters": dead_letters,
            "duration_ms": total_ms,
        }
        self.db.execute(
            """
            UPDATE workflow_runs
            SET status = ?, result_json = ?, error_message = ?, finished_at = ?
            WHERE run_id = ?
            """,
            (final_status, json.dumps(result_blob, ensure_ascii=False, default=str), fatal_error, time.time(), run_id),
        )
        return {
            "run_id": run_id,
            "workflow_id": wf.id,
            "trigger": trigger,
            "status": final_status,
            "topo_order": order,
            "layers": layers,
            "steps": traces,
            "outputs": ctx["steps"],
            "dead_letters": dead_letters,
            "error": fatal_error,
            "duration_ms": total_ms,
        }

    def _record_step(
        self,
        run_id: str,
        node_id: str,
        status: str,
        attempts: int,
        inputs: dict[str, Any],
        output: dict[str, Any],
        error: str | None,
        dur_ms: float,
        started_ts: float,
        finished_ts: float,
    ) -> dict[str, Any]:
        self.db.execute(
            """
            INSERT INTO workflow_steps
                (run_id, node_id, status, attempts, input_json, output_json,
                 error_message, duration_ms, started_at, finished_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id, node_id, status, attempts,
                json.dumps(inputs, ensure_ascii=False, default=str),
                json.dumps(output, ensure_ascii=False, default=str),
                error, dur_ms, started_ts, finished_ts,
            ),
        )
        return {"node_id": node_id, "status": status, "attempts": attempts, "output": output, "error": error, "duration_ms": dur_ms}

    def handle_webhook(
        self,
        raw_body: bytes,
        headers: dict[str, str],
        *,
        mode: str | None = None,
        now_ts: float | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Verify HMAC-SHA256 or Feishu Event v2 signature with anti-replay & dispatch DAG."""
        lowered = {k.lower(): str(v).strip() for k, v in headers.items()}
        ts = lowered.get("x-timestamp") or lowered.get("x-lark-request-timestamp", "")
        nonce = lowered.get("x-nonce") or lowered.get("x-lark-request-nonce", "")
        sig = lowered.get("x-signature") or lowered.get("x-lark-signature", "")
        scheme = mode or ("feishu_v2" if "x-lark-signature" in lowered else self.signature_mode)

        if scheme in ("feishu_v2", "feishu_v2_sha256"):
            ok, reason = verify_feishu_event_v2(
                ts, nonce, self.webhook_secret, raw_body, sig,
                max_skew_sec=self.max_skew_sec, now=now_ts, nonce_cache=self.nonce_cache,
            )
        else:
            ok, reason = verify_hmac_webhook(
                raw_body, ts, nonce, self.webhook_secret, sig,
                max_skew_sec=self.max_skew_sec, now=now_ts, nonce_cache=self.nonce_cache,
            )

        if not ok:
            return {"http_status": 401, "accepted": False, "duplicate": False, "reason": reason}

        payload = json.loads(raw_body.decode("utf-8"))
        hdr = payload.get("header") or {}
        event_id = str(hdr.get("event_id") or payload.get("event_id") or uuid.uuid4().hex[:12])
        event_type = str(hdr.get("event_type") or payload.get("event_type") or "incident.created")
        delivery_id = lowered.get("x-idempotency-key") or event_id
        webhook_id = f"wh-{uuid.uuid4().hex[:10]}"

        existing = self.db.query_one("SELECT webhook_id, event_type FROM webhook_events WHERE delivery_id = ?", (delivery_id,))
        if existing is not None:
            return {
                "http_status": 200, "accepted": True, "duplicate": True,
                "reason": "idempotent_duplicate", "delivery_id": delivery_id,
            }

        self.db.execute(
            """
            INSERT INTO webhook_events
                (webhook_id, source, signature_scheme, delivery_id, nonce, event_type,
                 payload_json, verified, reason, trace_id, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'ok', ?, ?)
            """,
            (webhook_id, "webhook", scheme, delivery_id, nonce, event_type, json.dumps(payload, ensure_ascii=False), trace_id, time.time()),
        )

        wf_id = self.event_routes.get(event_type, "wf_incident_response")
        event_body = payload.get("event") if isinstance(payload.get("event"), dict) else payload
        run = self.run_workflow(wf_id, inputs={**event_body, "event_id": event_id}, trigger="webhook", trace_id=trace_id)
        return {
            "http_status": 200, "accepted": True, "duplicate": False,
            "reason": "dispatched", "delivery_id": delivery_id, "workflow_id": wf_id, "run": run,
        }

    def sign_webhook(self, raw_body: bytes, timestamp: str, nonce: str, *, mode: str = "hmac_sha256") -> str:
        if mode in ("feishu_v2", "feishu_v2_sha256"):
            return sign_feishu_event_v2(timestamp, nonce, self.webhook_secret, raw_body)
        return sign_hmac_webhook(raw_body, timestamp, nonce, self.webhook_secret)


# ======================================================================
# Resilient Flaky TCP Stream Collector Simulator
# ======================================================================

_HDR_FMT = "!I"
_HDR_SIZE = struct.calcsize(_HDR_FMT)


class CollectorState(str, enum.Enum):
    IDLE = "idle"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    RECONNECTING = "reconnecting"
    BACKING_OFF = "backing_off"
    STOPPED = "stopped"


def _send_frame(sock: socket.socket, payload: dict[str, Any]) -> None:
    enc = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    sock.sendall(struct.pack(_HDR_FMT, len(enc)) + enc)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf: list[bytes] = []
    rem = n
    while rem > 0:
        chunk = sock.recv(rem)
        if not chunk:
            raise ConnectionError("peer_closed")
        buf.append(chunk)
        rem -= len(chunk)
    return b"".join(buf)


def _recv_frame(sock: socket.socket) -> dict[str, Any]:
    (length,) = struct.unpack(_HDR_FMT, _recv_exact(sock, _HDR_SIZE))
    if length <= 0 or length > 1024 * 1024:
        raise ValueError(f"Bad frame length: {length}")
    return json.loads(_recv_exact(sock, length).decode("utf-8"))


class FlakyMockStreamServer:
    """Deterministic loopback TCP server intentionally dropping connections to prove recovery."""

    def __init__(self, *, drop_after_frames: int = 2, total_drops: int = 1) -> None:
        self.drop_after_frames = drop_after_frames
        self.total_drops = total_drops
        self._sock: socket.socket | None = None
        self.port = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.drops_executed = 0
        self.frames_sent = 0
        self.connections = 0

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            conn.settimeout(0.25)
            try:
                _ = _recv_frame(conn)
                sent_this = 0
                while not self._stop.is_set():
                    if self.drops_executed < self.total_drops and sent_this >= self.drop_after_frames:
                        self.drops_executed += 1
                        break
                    self.frames_sent += 1
                    sent_this += 1
                    _send_frame(conn, {"type": "telemetry", "seq": self.frames_sent, "device": "edge-gw-01"})
                    try:
                        msg = _recv_frame(conn)
                        if msg.get("type") == "ping":
                            _send_frame(conn, {"type": "pong", "ts": time.time()})
                    except socket.timeout:
                        pass
                    time.sleep(0.025)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)


class StreamCollector:
    """Bounded-buffer TCP stream collector with heartbeat watchdog and exponential backoff."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        client_id: str = "singularity-edge-01",
        heartbeat_interval_sec: float = 0.08,
        base_backoff_sec: float = 0.03,
        buffer_size: int = 128,
    ) -> None:
        self.host = host
        self.port = port
        self.client_id = client_id
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self.base_backoff_sec = base_backoff_sec
        self.buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=buffer_size)
        self.state = CollectorState.IDLE
        self.connection_count = 0
        self.reconnect_count = 0
        self.frames_received = 0
        self.frames_dropped = 0
        self.heartbeats_sent = 0
        self.heartbeats_acked = 0
        self.last_error: str | None = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            return {
                "client_id": self.client_id,
                "endpoint": f"{self.host}:{self.port}",
                "state": self.state.value,
                "connection_count": self.connection_count,
                "reconnect_count": self.reconnect_count,
                "frames_received": self.frames_received,
                "frames_dropped": self.frames_dropped,
                "heartbeats_sent": self.heartbeats_sent,
                "heartbeats_acked": self.heartbeats_acked,
                "last_error": self.last_error,
            }

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        with self._lock:
            self.state = CollectorState.STOPPED
        return self.metrics()

    def _run(self) -> None:
        attempt = 0
        while not self._stop.is_set():
            with self._lock:
                self.state = CollectorState.CONNECTING if attempt == 0 else CollectorState.RECONNECTING
            sock: socket.socket | None = None
            try:
                sock = socket.create_connection((self.host, self.port), timeout=1.0)
                sock.settimeout(0.15)
                with self._lock:
                    self.connection_count += 1
                    if self.connection_count > 1:
                        self.reconnect_count += 1
                    self.state = CollectorState.CONNECTED
                _send_frame(sock, {"type": "hello", "client_id": self.client_id, "ts": time.time()})
                attempt = 0
                last_ping = time.monotonic()
                while not self._stop.is_set():
                    try:
                        frame = _recv_frame(sock)
                        if frame.get("type") == "pong":
                            with self._lock:
                                self.heartbeats_acked += 1
                        else:
                            with self._lock:
                                if len(self.buffer) == self.buffer.maxlen:
                                    self.frames_dropped += 1
                                self.buffer.append(frame)
                                self.frames_received += 1
                    except socket.timeout:
                        pass
                    if time.monotonic() - last_ping >= self.heartbeat_interval_sec:
                        _send_frame(sock, {"type": "ping", "ts": time.time()})
                        with self._lock:
                            self.heartbeats_sent += 1
                        last_ping = time.monotonic()
            except Exception as exc:
                attempt += 1
                with self._lock:
                    self.last_error = str(exc)
                    self.state = CollectorState.BACKING_OFF
                delay = min(0.4, self.base_backoff_sec * (2 ** min(attempt - 1, 4))) * (1.0 + random.uniform(-0.1, 0.1))
                self._stop.wait(max(0.01, delay))
            finally:
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass


def run_flaky_stream_demo(
    *,
    drop_after_frames: int = 2,
    total_drops: int = 1,
    wait_frames: int = 6,
    timeout_sec: float = 3.0,
) -> dict[str, Any]:
    """Run a self-contained flaky TCP disconnect -> reconnect recovery proof."""
    server = FlakyMockStreamServer(drop_after_frames=drop_after_frames, total_drops=total_drops)
    port = server.start()
    collector = StreamCollector("127.0.0.1", port)
    try:
        collector.start()
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            m = collector.metrics()
            if m["frames_received"] >= wait_frames and m["reconnect_count"] >= total_drops:
                break
            time.sleep(0.03)
        result = collector.stop()
        result["server_drops_executed"] = server.drops_executed
        result["server_connections"] = server.connections
        result["recovered"] = result["reconnect_count"] >= total_drops and result["frames_received"] >= wait_frames
        return result
    finally:
        server.stop()
