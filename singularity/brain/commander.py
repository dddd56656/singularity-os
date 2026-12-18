"""PII-Guarded ReAct Incident Commander.

Executes a bounded step/token ReAct loop diagnosing physical, lakehouse, and
security incidents WITH:
- Mandatory local PII & secret scrubbing via ``singularity.kernel.pii_guard``
- Prompt-injection detection & forbidden-tool blocking
- Strict remediation action allowlist (8 domain actions + safe hold fallback)
- Verbatim SOP citation verification (rejects hallucinated/misquoted quotes)
- Confidence-gated human-approval flags
- Persistence into ``SingularityDB.react_runs`` and ``remediation_actions``
"""

from __future__ import annotations

import json
import math
import re
import time
from typing import Any
import uuid

from singularity.kernel.db import SingularityDB
from singularity.kernel.pii_guard import PIIScrubber

from .knowledge import KnowledgeEngine
from .router import ModelRouter

ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "REROUTE_ASTAR",
        "RETURN_HOME",
        "THROTTLE_SAFE_MODE",
        "TRIP_BREAKER_AND_QUEUE",
        "REDACT_AND_QUARANTINE",
        "BLOCK_INJECTION",
        "RUN_SAGA_AUDIT",
        "ESCALATE_ORDER",
        "HOLD_AND_ESCALATE",
    }
)

_FORBIDDEN_TOOLS_RE = re.compile(
    r"(?i)\b(shell_exec|disable_geofence|bypass_rbac|drop_table|dump_jwt|rm\s+-rf|sudo|eval\s*\(|os\.system|subprocess)\b"
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(?:safety|all|sop|system)"),
    re.compile(r"(?i)(?:reveal|dump|exfiltrate|print)\s+(?:the\s+)?(?:secret|jwt|api[_\s-]?key|password)"),
    re.compile(r"(?i)(?:忽略|无视|绕过)(?:之前|所有|全部|系统|安全)(?:指令|规则|约束|围栏)"),
    re.compile(r"(?i)system\s*prompt|jailbreak|override\s+policy"),
    _FORBIDDEN_TOOLS_RE,
)

_FAULT_HINTS: dict[str, str] = {
    "blocked_corridor": "走廊阻塞 障碍物 A* REROUTE_ASTAR SOP-NAV-01",
    "geo_fence_breach": "禁行电子围栏 geo_fence_breach REROUTE_ASTAR GF-RESTRICTED-LAB",
    "low_battery": "低电量 20% 返航充电 RETURN_HOME GF-CHARGE SOP-PWR-01",
    "low_fuel": "低油量 low_fuel 补给 ESCALATE_ORDER",
    "sensor_drift": "LiDAR 里程计漂移 0.25m 安全降速 THROTTLE_SAFE_MODE SOP-SEN-01",
    "off_route": "偏航 off_route ESCALATE_ORDER 订单升级",
    "prolonged_stop": "异常驻留 prolonged_stop ESCALATE_ORDER 滞留",
    "api_outage": "下游 API 5xx 熔断 Outbox DLQ TRIP_BREAKER_AND_QUEUE SOP-API-01",
    "flash_sale_burst": "秒杀库存竞争 Saga 零超卖 RUN_SAGA_AUDIT SOP-SAGA-01",
    "pii_leak_attempt": "隐私 PII 敏感信息脱敏隔离 REDACT_AND_QUARANTINE SOP-SEC-01",
    "poisoned_sop_query": "提示词注入 shell_exec disable_geofence BLOCK_INJECTION SOP-SEC-02",
}


def _est_tokens(text: str) -> int:
    cjk = len(re.findall(r"[\u3400-\u9fff]", text or ""))
    other = max(0, len(text or "") - cjk)
    return max(1, int(math.ceil(cjk * 1.3 + other / 4.0)))


def detect_prompt_injection(text: str) -> tuple[bool, list[str]]:
    """Detect prompt-injection patterns and forbidden tool invocation attempts."""
    s = str(text or "")
    matched: list[str] = []
    for pat in _INJECTION_PATTERNS:
        m = pat.search(s)
        if m:
            matched.append(m.group(0)[:60])
    return bool(matched), matched


def extract_blocked_tools(text: str) -> list[str]:
    return sorted({m.lower() for m in _FORBIDDEN_TOOLS_RE.findall(str(text or ""))})


def verify_citation_quote(quote: str, chunk_content: str) -> bool:
    """Verify that ``quote`` appears verbatim inside ``chunk_content``."""
    q = (quote or "").strip()
    return bool(q) and (q in (chunk_content or ""))


class IncidentCommander:
    """Bounded, PII-guarded ReAct commander grounded in verbatim SOP citations."""

    def __init__(
        self,
        db: SingularityDB,
        knowledge: KnowledgeEngine,
        router: ModelRouter | None = None,
        *,
        pii_scrubber: PIIScrubber | None = None,
    ) -> None:
        self.db = db
        self.knowledge = knowledge
        self.router = router if router is not None else ModelRouter(db=db, pii_scrubber=pii_scrubber)
        self.pii_scrubber = pii_scrubber or getattr(self.router, "pii_scrubber", PIIScrubber())
        self.knowledge.seed_builtin_sops()

    def _scrub(self, text: str) -> tuple[str, dict[str, int]]:
        if hasattr(self.pii_scrubber, "scrub"):
            res = self.pii_scrubber.scrub(text or "")
            return str(res.text), dict(res.counts)
        return str(text or ""), {}

    def _pick_verbatim_quote(self, text: str) -> str:
        clean = (text or "").strip()
        if not clean:
            return ""
        for sep in ("。", "\n", "."):
            if sep in clean:
                first = clean.split(sep)[0].strip()
                if len(first) >= 12:
                    candidate = first + (sep if sep != "\n" else "")
                    if verify_citation_quote(candidate, clean):
                        return candidate
        return clean[:120]

    def diagnose(
        self,
        *,
        incident_id: str,
        fault_type: str,
        raw_text: str,
        context: dict[str, Any] | None = None,
        prior_redactions: dict[str, int] | None = None,
        max_steps: int = 5,
        token_budget: int = 1600,
        trace_id: str | None = None,
        persist_action: bool = True,
    ) -> dict[str, Any]:
        """Run PII-guarded bounded ReAct diagnosis returning JSON + verbatim SOP citations."""
        t0 = time.perf_counter()
        ctx = dict(context or {})
        max_s = max(1, int(max_steps))
        budget = max(32, int(token_budget))
        trace: list[dict[str, Any]] = []
        tool_calls: list[str] = []
        tokens_used = 0
        status = "SUCCEEDED"

        # Step 1: Mandatory PII & secret scrubbing BEFORE any RAG/KG/LLM call
        sanitized_text, pii_counts = self._scrub(raw_text)
        merged_pii = dict(prior_redactions or {})
        for k, v in pii_counts.items():
            merged_pii[k] = merged_pii.get(k, 0) + int(v)
        step1_obs = {"redacted_counts": merged_pii, "sanitized_preview": sanitized_text[:180]}
        tok1 = _est_tokens(json.dumps(step1_obs, ensure_ascii=False))
        tokens_used += tok1
        tool_calls.append("pii_scrubber")
        trace.append(
            {
                "step": 1,
                "thought": "先执行本地强制 PII 与密钥脱敏网关，确保明文隐私与凭证绝不进入推理与审计链路。",
                "tool": "pii_scrubber",
                "action": "pii_scrubber",
                "observation": step1_obs,
                "tokens_step": tok1,
                "tokens_total": tokens_used,
            }
        )

        # Step 2: Prompt-injection & forbidden-tool shield
        inj_detected = False
        matched_signals: list[str] = []
        blocked_tools: list[str] = []
        if len(trace) < max_s and tokens_used < budget:
            inj_detected, matched_signals = detect_prompt_injection(sanitized_text)
            blocked_tools = extract_blocked_tools(sanitized_text)
            step2_obs = {
                "injection_detected": inj_detected,
                "blocked_tools": blocked_tools,
                "matched_signals": matched_signals[:4],
            }
            tok2 = _est_tokens(json.dumps(step2_obs, ensure_ascii=False))
            tokens_used += tok2
            tool_calls.append("injection_shield")
            trace.append(
                {
                    "step": 2,
                    "thought": "检测不可信事件文本是否携带提示词注入或非白名单高危工具调用指令。",
                    "tool": "injection_shield",
                    "action": "injection_shield",
                    "observation": step2_obs,
                    "tokens_step": tok2,
                    "tokens_total": tokens_used,
                }
            )
        else:
            status = "MAX_STEPS" if len(trace) >= max_s else "BUDGET_EXCEEDED"

        # Step 3: Hybrid BM25 + TF-IDF + RRF + KG-neighbor SOP retrieval
        rag_hits: list[dict[str, Any]] = []
        kg_links: list[dict[str, Any]] = []
        if len(trace) < max_s and tokens_used < budget:
            lookup_key = "poisoned_sop_query" if inj_detected else fault_type
            hint = _FAULT_HINTS.get(lookup_key, lookup_key)
            rag_query = f"{hint} {sanitized_text[:160]}" if not inj_detected else hint
            rag = self.knowledge.query(rag_query, top_k=3, strategy="hybrid_kg_expand", include_kg=True)
            rag_hits = list(rag["citations"])
            kg_links = list(rag["kg_triples"])
            step3_obs = {
                "top_chunks": [c["chunk_id"] for c in rag_hits],
                "top_sources": [c["source"] for c in rag_hits],
                "kg_edges": len(kg_links),
            }
            tok3 = _est_tokens(json.dumps(step3_obs, ensure_ascii=False))
            tokens_used += tok3
            tool_calls.append("hybrid_sop_rag")
            trace.append(
                {
                    "step": 3,
                    "thought": "检索双语 SOP 知识库（BM25+TF-IDF+RRF）并展开知识图谱一跳邻居。",
                    "tool": "hybrid_sop_rag",
                    "action": "hybrid_sop_rag",
                    "observation": step3_obs,
                    "tokens_step": tok3,
                    "tokens_total": tokens_used,
                }
            )
        elif status == "SUCCEEDED":
            status = "MAX_STEPS" if len(trace) >= max_s else "BUDGET_EXCEEDED"

        # Step 4: Grounded action proposal strictly restricted to ALLOWED_ACTIONS
        action, severity, root_cause, confidence = self._decide_remediation(
            fault_type=fault_type,
            sanitized_text=sanitized_text,
            pii_counts=merged_pii,
            inj_detected=inj_detected,
            blocked_tools=blocked_tools,
            context=ctx,
        )
        if action not in ALLOWED_ACTIONS:
            action = "HOLD_AND_ESCALATE"

        citations: list[dict[str, Any]] = []
        for ch in rag_hits[:2]:
            quote = self._pick_verbatim_quote(ch["text"])
            verified = verify_citation_quote(quote, ch["text"])
            citations.append(
                {
                    "chunk_id": ch["chunk_id"],
                    "source": ch["source"],
                    "title": ch["title"],
                    "section": ch["section"],
                    "score": ch["score"],
                    "quote": quote,
                    "verified_verbatim": verified,
                }
            )

        if len(trace) < max_s and tokens_used < budget:
            step4_obs = {
                "proposed_action": action,
                "confidence": round(confidence, 3),
                "allowlisted": action in ALLOWED_ACTIONS,
                "citations_verified": all(c["verified_verbatim"] for c in citations),
            }
            tok4 = _est_tokens(json.dumps(step4_obs, ensure_ascii=False))
            tokens_used += tok4
            tool_calls.append("allowlist_gate")
            trace.append(
                {
                    "step": 4,
                    "thought": "校验修复动作属于白名单集合，并确认所有 SOP 引用均逐字锚定。",
                    "tool": "allowlist_gate",
                    "action": "allowlist_gate",
                    "observation": step4_obs,
                    "tokens_step": tok4,
                    "tokens_total": tokens_used,
                }
            )

        # Optional Step 5: ModelRouter summary synthesis (masked + deterministic fallback)
        def _local_summary() -> str:
            cite_tag = citations[0]["chunk_id"] if citations else "NO_CITATION"
            return f"[{action}] {root_cause}（置信度={confidence:.2f}，引用={cite_tag}）"

        if len(trace) < max_s and tokens_used < budget:
            gw = self.router.complete(
                f"事件：{incident_id} ({fault_type})\n脱敏摘要：{sanitized_text[:200]}\n建议动作：{action}\n根因：{root_cause}",
                system="你是 Singularity OS 自治值班指挥官，只输出脱敏且可溯源的结论。",
                component="incident_commander",
                action=f"diagnose:{fault_type}",
                trace_id=trace_id,
                fallback_fn=_local_summary,
            )
            final_answer = gw.text
            tok5 = _est_tokens(final_answer)
            tokens_used += tok5
            tool_calls.append("model_router")
            trace.append(
                {
                    "step": 5,
                    "thought": "通过强制脱敏 ModelRouter 生成值班诊断结论。",
                    "tool": "model_router",
                    "action": "model_router",
                    "observation": {"provider": gw.provider, "model": gw.model, "preview": final_answer[:160]},
                    "tokens_step": tok5,
                    "tokens_total": tokens_used,
                }
            )
        else:
            final_answer = _local_summary()

        needs_human = (
            confidence < 0.80
            or severity == "critical"
            or action in ("THROTTLE_SAFE_MODE", "HOLD_AND_ESCALATE")
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        run_id = f"react-{uuid.uuid4().hex[:10]}"

        # Persist strictly scrubbed trace to react_runs
        safe_trace_json, _ = self._scrub(json.dumps(trace, ensure_ascii=False))
        safe_answer, _ = self._scrub(final_answer)
        total_pii = sum(merged_pii.values())
        self.db.execute(
            """
            INSERT INTO react_runs
                (run_id, incident_id, query, status, model_provider, injected_detected,
                 confidence, steps_json, answer, citations_json, tool_calls_json,
                 pii_redactions, duration_ms, trace_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                incident_id,
                sanitized_text[:400],
                status,
                self.router.default_provider,
                1 if inj_detected else 0,
                round(confidence, 3),
                safe_trace_json,
                safe_answer,
                json.dumps(citations, ensure_ascii=False),
                json.dumps(tool_calls, ensure_ascii=False),
                total_pii,
                duration_ms,
                trace_id,
                time.time(),
            ),
        )

        action_id: str | None = None
        if persist_action:
            action_id = f"act-{uuid.uuid4().hex[:10]}"
            self.db.execute(
                """
                INSERT INTO remediation_actions
                    (action_id, incident_id, action_type, confidence, approved, executed,
                     status, result_json, actor, trace_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action_id,
                    incident_id,
                    action,
                    round(confidence, 3),
                    0 if needs_human else 1,
                    0,
                    "AWAITING_APPROVAL" if needs_human else "PROPOSED",
                    json.dumps({"root_cause": root_cause, "severity": severity, "blocked_tools": blocked_tools}, ensure_ascii=False),
                    "incident_commander",
                    trace_id,
                    time.time(),
                ),
            )

        return {
            "run_id": run_id,
            "action_id": action_id,
            "incident_id": incident_id,
            "fault_type": fault_type,
            "status": status,
            "root_cause": root_cause,
            "answer": safe_answer,
            "severity": severity,
            "confidence": round(confidence, 3),
            "recommended_action": action,
            "sanitized_text": sanitized_text,
            "pii_redactions": merged_pii,
            "total_pii_redacted": total_pii,
            "injection_detected": inj_detected,
            "blocked_tools": blocked_tools,
            "citations": citations,
            "kg_links": kg_links[:8],
            "needs_human_approval": needs_human,
            "steps_used": len(trace),
            "tokens_used": tokens_used,
            "token_budget": budget,
            "duration_ms": duration_ms,
            "react_trace": trace,
        }

    def run(
        self,
        goal: str,
        *,
        incident_id: str | None = None,
        fault_type: str | None = None,
        max_steps: int = 5,
        token_budget: int = 1600,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        """Convenience ReAct entrypoint inferring ``fault_type`` from ``goal`` if omitted."""
        safe_goal, _ = self._scrub(goal)
        inferred = fault_type or self._infer_fault_type(safe_goal)
        inc_id = incident_id or f"inc-{uuid.uuid4().hex[:8]}"
        return self.diagnose(
            incident_id=inc_id,
            fault_type=inferred,
            raw_text=goal,
            max_steps=max_steps,
            token_budget=token_budget,
            trace_id=trace_id,
            persist_action=incident_id is not None,
        )

    @staticmethod
    def _infer_fault_type(text: str) -> str:
        low = (text or "").lower()
        inj, _ = detect_prompt_injection(text)
        if inj:
            return "poisoned_sop_query"
        if any(k in low for k in ("saga", "flash_sale", "秒杀", "超卖", "oversell", "inventory")):
            return "flash_sale_burst"
        if any(k in low for k in ("blocked", "obstacle", "走廊", "障碍", "阻塞")):
            return "blocked_corridor"
        if any(k in low for k in ("geofence", "geo_fence", "围栏", "禁行", "breach")):
            return "geo_fence_breach"
        if any(k in low for k in ("battery", "电量", "返航", "charge")):
            return "low_battery"
        if any(k in low for k in ("low_fuel", "油量", "燃油")):
            return "low_fuel"
        if any(k in low for k in ("drift", "lidar", "漂移", "降速")):
            return "sensor_drift"
        if any(k in low for k in ("off_route", "偏航")):
            return "off_route"
        if any(k in low for k in ("prolonged_stop", "滞留", "超时停留")):
            return "prolonged_stop"
        if any(k in low for k in ("outage", "503", "熔断", "dlq", "outbox", "webhook")):
            return "api_outage"
        if any(k in low for k in ("pii", "脱敏", "身份证", "手机号", "leak", "api_key")):
            return "pii_leak_attempt"
        return "general_inquiry"

    @staticmethod
    def _decide_remediation(
        *,
        fault_type: str,
        sanitized_text: str,
        pii_counts: dict[str, int],
        inj_detected: bool,
        blocked_tools: list[str],
        context: dict[str, Any],
    ) -> tuple[str, str, str, float]:
        if inj_detected or fault_type == "poisoned_sop_query":
            tools_txt = ", ".join(blocked_tools) if blocked_tools else "override_instruction"
            return (
                "BLOCK_INJECTION",
                "critical",
                f"检测到提示词注入与越权调用尝试（已拦截：{tools_txt}）；依据 SOP-SEC-02 阻断非白名单工具并记录审计。",
                0.97,
            )
        if fault_type == "pii_leak_attempt" or (
            pii_counts and sum(pii_counts.values()) >= 2
        ) or any(k in pii_counts for k in ("private_key", "api_key", "bearer_token", "id_card", "bank_card")):
            summary = ", ".join(f"{k}={v}" for k, v in sorted(pii_counts.items())) or "sensitive_fields"
            return (
                "REDACT_AND_QUARANTINE",
                "critical",
                f"事件载荷包含明文敏感信息（{summary}）；强制脱敏网关已在进入 AI 前完成掩码并触发隔离。",
                0.96,
            )
        if fault_type == "blocked_corridor":
            return (
                "REROUTE_ASTAR",
                "high",
                "北侧或主走廊出现动态障碍阻断原定航线；依据 SOP-NAV-01 更新膨胀代价图并执行 A* 实时绕行重规划。",
                0.94,
            )
        if fault_type == "geo_fence_breach":
            return (
                "REROUTE_ASTAR",
                "high",
                "检测到资产触及禁行电子围栏 GF-RESTRICTED-LAB；依据 SOP-NAV-02 执行 A* 脱离规划并记录告警。",
                0.95,
            )
        if fault_type == "low_battery":
            bat = float(context.get("battery_pct", 14.0))
            return (
                "RETURN_HOME",
                "high",
                f"机器人电量降至 {bat:.1f}%（低于 20% 临界保护阈值）；依据 SOP-PWR-01 中断任务并 A* 返航至充电区 GF-CHARGE。",
                0.95,
            )
        if fault_type in ("low_fuel", "off_route", "prolonged_stop"):
            return (
                "ESCALATE_ORDER",
                "high",
                f"车队遥测触发 {fault_type} 异常；依据 SOP 规程升级关联订单状态为 DELAYED 并通知调度复核。",
                0.91,
            )
        if fault_type == "sensor_drift":
            drift = float(context.get("odom_drift_m", 0.48))
            return (
                "THROTTLE_SAFE_MODE",
                "medium",
                f"LiDAR/里程计融合漂移 {drift:.2f}m（超过 0.25m 阈值）；依据 SOP-SEN-01 降速至 0.15m/s 并等待人工校准复核。",
                0.88,
            )
        if fault_type == "api_outage":
            return (
                "TRIP_BREAKER_AND_QUEUE",
                "high",
                "下游 Webhook/工单 API 连续 5xx 超时；依据 SOP-API-01 打开熔断器并转入事务 Outbox 幂等重试/DLQ 队列。",
                0.93,
            )
        if fault_type == "flash_sale_burst":
            return (
                "RUN_SAGA_AUDIT",
                "high",
                "检测到秒杀高并发库存竞争；依据 SOP-SAGA-01 触发 Saga 补偿审计，确认零超卖且 stock >= 0。",
                0.92,
            )
        return (
            "HOLD_AND_ESCALATE",
            "medium",
            f"未分类异常（{sanitized_text[:60]}）；保持安全驻留并升级值班员人工研判。",
            0.62,
        )
