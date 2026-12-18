"""Multi-Agent Studio & GitHub/HN Sentinel Radar wired to ``SingularityDB``.

Agents included:
- ``knowledge_qa``: Hybrid RAG + KG citation Q&A via ``ModelRouter``
- ``ecommerce_presales``: Strictly parameterized SQLite catalog lookup (SQLi-safe)
- ``ecommerce_aftersales``: Policy RAG + eligibility state machine (negation-safe
  for phrases like ``"非人为故障"``) + pluggable VLM stub
- ``english_tutor``: Scenario coaching + rule-based ESL grammar diff + SM-2-lite ``vocab_book``
- ``sentinel_radar``: Offline wave1/wave2 + live GitHub/HN fetch -> SQLite diff ->
  PII-guarded brief -> ``.eml`` dry-run or TLS SMTP
- ``slide_planner``: Delegates to pure-stdlib OpenXML ``pptx_exporter``
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import hashlib
import html
import json
import os
from pathlib import Path
import re
import smtplib
import ssl
import time
from typing import Any, Callable
import urllib.request
import uuid

from singularity.kernel.db import SingularityDB
from singularity.kernel.pii_guard import scrub_pii

from .knowledge import KnowledgeEngine
from .pptx_exporter import build_slide_deck
from .router import ModelRouter

# ======================================================================
# Built-in Products, Scenarios & Offline Wave1 / Wave2 Sentinel Fixtures
# ======================================================================

BUILTIN_PRODUCTS: tuple[dict[str, Any], ...] = (
    {
        "sku": "KB-87-PRO",
        "name": "Aurora 87 无线三模机械键盘",
        "category": "keyboard",
        "price": 399.0,
        "stock": 42,
        "warranty_days": 730,
        "specs": {"layout": "87键 TKL", "switch": "热插拔线性轴", "hygiene_sealed": False, "highlights": "Gasket 结构，macOS/Windows 双系统"},
        "faq": ["支持蓝牙5.3/2.4G/有线三模", "主体质保 24 个月，电池 12 个月"],
    },
    {
        "sku": "KB-68-LITE",
        "name": "Breeze 68 便携矮轴机械键盘",
        "category": "keyboard",
        "price": 269.0,
        "stock": 18,
        "warranty_days": 730,
        "specs": {"layout": "68键紧凑", "weight_g": 460, "hygiene_sealed": False, "highlights": "轻薄便携适合差旅"},
        "faq": ["蓝牙5.2/有线双模", "主体质保 24 个月"],
    },
    {
        "sku": "HD-ANC-3",
        "name": "QuietWave Pro 主动降噪真无线耳机",
        "category": "audio",
        "price": 499.0,
        "stock": 65,
        "warranty_days": 365,
        "specs": {"anc_db": "48dB", "codec": "LDAC/AAC/SBC", "hygiene_sealed": True, "highlights": "贴身卫生密封品类，拆封无质量问题不支持7天无理由"},
        "faq": ["IPX4 生活防水", "质保 12 个月"],
    },
    {
        "sku": "SPK-MINI-2",
        "name": "PocketSound 2 便携蓝牙音箱",
        "category": "audio",
        "price": 189.0,
        "stock": 0,
        "warranty_days": 365,
        "specs": {"power_w": "12W", "waterproof": "IP67", "hygiene_sealed": False, "highlights": "暂时缺货，预计 5 个工作日补货"},
        "faq": ["14 小时续航", "质保 12 个月"],
    },
    {
        "sku": "DOCK-11IN1",
        "name": "HubForge 11合1 雷电兼容扩展坞",
        "category": "accessory",
        "price": 329.0,
        "stock": 27,
        "warranty_days": 730,
        "specs": {"pd_w": 100, "video": "双4K@60Hz", "hygiene_sealed": False, "highlights": "铝合金散热机身，单线扩展"},
        "faq": ["支持 100W PD 穿透充电", "质保 24 个月"],
    },
    {
        "sku": "LAMP-BAR-X",
        "name": "HaloBar X 显示器挂灯（无线旋钮版）",
        "category": "lighting",
        "price": 229.0,
        "stock": 51,
        "warranty_days": 730,
        "specs": {"cri": "Ra>=97", "color_temp": "2700K-6500K", "hygiene_sealed": False, "highlights": "非对称前向光路不反光"},
        "faq": ["附带 2.4G 桌面金属旋钮", "质保 24 个月"],
    },
    {
        "sku": "CHG-GAN-140",
        "name": "BoltCore 140W 氮化镓多口充电器",
        "category": "power",
        "price": 249.0,
        "stock": 94,
        "warranty_days": 540,
        "specs": {"ports": "3C1A", "max_w": 140, "hygiene_sealed": False, "highlights": "PD3.1 快充，折叠插脚"},
        "faq": ["质保 18 个月", "支持笔记本/平板/手机同充"],
    },
    {
        "sku": "STAND-ALU-S",
        "name": "LiftMate 铝合金笔记本升降支架",
        "category": "accessory",
        "price": 119.0,
        "stock": 73,
        "warranty_days": 540,
        "specs": {"max_load_kg": 10, "foldable": True, "hygiene_sealed": False, "highlights": "双阻尼转轴镂空导热"},
        "faq": ["适配 11-17.3 英寸笔记本", "质保 18 个月"],
    },
)

BUILTIN_SCENARIOS: dict[str, dict[str, Any]] = {
    "interview": {
        "id": "interview",
        "title": "Tech & Behavioral Interview",
        "title_zh": "求职面试模拟",
        "role": "Senior Engineering Hiring Manager",
        "opening": "Could you walk me through a tricky engineering bottleneck you solved recently?",
        "focus": ["STAR 结构表达", "量化成果", "避免中式直译"],
        "sample_expressions": [
            {"phrase": "bottleneck", "meaning": "瓶颈，制约效率的关键环节", "example": "We identified SQLite locking as the main bottleneck."},
            {"phrase": "trade-off", "meaning": "权衡取舍", "example": "We made a clear trade-off between latency and recall."},
            {"phrase": "narrow down", "meaning": "缩小排查范围", "example": "Structured logs helped me narrow down the root cause."},
        ],
        "follow_ups": [
            "What trade-offs did you consider before choosing that architecture?",
            "How did you measure whether the fix actually worked?",
        ],
    },
    "tech_standup": {
        "id": "tech_standup",
        "title": "Daily Engineering Standup",
        "title_zh": "研发每日站会",
        "role": "Agile Tech Lead",
        "opening": "What did you ship yesterday, what's on your plate today, and any blockers?",
        "focus": ["简洁同步", "阻塞点表达", "协作 phrasing"],
        "sample_expressions": [
            {"phrase": "blocker", "meaning": "阻塞项", "example": "My only blocker is waiting for the staging webhook secret."},
            {"phrase": "wrap up", "meaning": "收尾完成", "example": "I plan to wrap up the unit tests before lunch."},
        ],
        "follow_ups": [
            "Is the blocker putting this sprint's deadline at risk?",
            "Could we ship a smaller slice behind a feature flag today?",
        ],
    },
    "travel": {
        "id": "travel",
        "title": "International Travel",
        "title_zh": "旅行口语场景",
        "role": "Friendly Airport & Hotel Concierge",
        "opening": "Welcome! Are you checking in today, or do you need help with your boarding gate?",
        "focus": ["礼貌请求", "时间确认", "高频机场酒店词汇"],
        "sample_expressions": [
            {"phrase": "layover", "meaning": "转机停留", "example": "We have a three-hour layover in Tokyo."},
            {"phrase": "aisle seat", "meaning": "过道座位", "example": "Could I swap for an aisle seat if available?"},
        ],
        "follow_ups": ["Would you prefer a window seat or an aisle seat?"],
    },
    "daily": {
        "id": "daily",
        "title": "Everyday Conversation",
        "title_zh": "日常会话练习",
        "role": "Supportive Conversation Partner",
        "opening": "How's your week going? Anything interesting you've been building lately?",
        "focus": ["自然过渡", "地道搭配", "时态一致"],
        "sample_expressions": [
            {"phrase": "get the hang of", "meaning": "慢慢掌握窍门", "example": "I'm starting to get the hang of hybrid retrieval."},
            {"phrase": "figure out", "meaning": "弄明白、想出办法", "example": "Let's figure out a simpler test harness."},
        ],
        "follow_ups": ["What has been the hardest part so far?"],
    },
}

_SENTINEL_FIXTURES: dict[str, list[dict[str, Any]]] = {
    "wave1": [
        {
            "source": "github_repo", "external_id": "modelcontextprotocol/servers",
            "title": "modelcontextprotocol/servers", "url": "https://github.com/modelcontextprotocol/servers",
            "summary": "Reference MCP server implementations for tools, resources, and prompts.",
            "stars": 48210, "score": 48210.0, "tags": ["mcp", "agent", "typescript"],
        },
        {
            "source": "github_repo", "external_id": "langchain-ai/langgraph",
            "title": "langchain-ai/langgraph", "url": "https://github.com/langchain-ai/langgraph",
            "summary": "Build resilient language agents as stateful multi-actor graphs.",
            "stars": 19840, "score": 19840.0, "tags": ["agent", "graph", "python"],
        },
        {
            "source": "github_repo", "external_id": "ros-navigation/navigation2",
            "title": "ros-navigation/navigation2", "url": "https://github.com/ros-navigation/navigation2",
            "summary": "ROS 2 Navigation Framework and System.",
            "stars": 3890, "score": 3890.0, "tags": ["ros2", "robotics", "cpp"],
        },
        {
            "source": "github_release", "external_id": "modelcontextprotocol/servers@2026.12.1",
            "title": "MCP Servers 2026.12.1", "url": "https://github.com/modelcontextprotocol/servers/releases",
            "summary": "Adds stricter stdio framing validation and resource pagination.",
            "stars": 0, "score": 100.0, "tags": ["release", "mcp"],
        },
        {
            "source": "hacker_news", "external_id": "hn:900101",
            "title": "Designing tamper-evident hash chains for AI agent audits",
            "url": "https://news.ycombinator.com/item?id=900101",
            "summary": "Discussion on SHA-256 append-only evidence ledgers.",
            "stars": 0, "score": 214.0, "tags": ["security", "agent", "hn"],
        },
    ],
    "wave2": [
        {
            "source": "github_repo", "external_id": "modelcontextprotocol/servers",
            "title": "modelcontextprotocol/servers", "url": "https://github.com/modelcontextprotocol/servers",
            "summary": "Reference MCP server implementations for tools, resources, and prompts.",
            "stars": 48295, "score": 48295.0, "tags": ["mcp", "agent", "typescript"],
        },
        {
            "source": "github_repo", "external_id": "langchain-ai/langgraph",
            "title": "langchain-ai/langgraph", "url": "https://github.com/langchain-ai/langgraph",
            "summary": "Build resilient language agents as stateful multi-actor graphs.",
            "stars": 19840, "score": 19840.0, "tags": ["agent", "graph", "python"],
        },
        {
            "source": "github_repo", "external_id": "ros-navigation/navigation2",
            "title": "ros-navigation/navigation2", "url": "https://github.com/ros-navigation/navigation2",
            "summary": "ROS 2 Navigation Framework and System.",
            "stars": 3912, "score": 3912.0, "tags": ["ros2", "robotics", "cpp"],
        },
        {
            "source": "github_release", "external_id": "modelcontextprotocol/servers@2026.12.1",
            "title": "MCP Servers 2026.12.1", "url": "https://github.com/modelcontextprotocol/servers/releases",
            "summary": "Adds stricter stdio framing validation and resource pagination.",
            "stars": 0, "score": 100.0, "tags": ["release", "mcp"],
        },
        {
            "source": "github_release", "external_id": "ros-navigation/navigation2@v1.3.9",
            "title": "Nav2 v1.3.9 Jazzy Costmap Patch", "url": "https://github.com/ros-navigation/navigation2/releases",
            "summary": "Improves obstacle inflation costmap recovery under dynamic corridor blocks.",
            "stars": 0, "score": 120.0, "tags": ["release", "ros2"],
        },
        {
            "source": "hacker_news", "external_id": "hn:900101",
            "title": "Designing tamper-evident hash chains for AI agent audits",
            "url": "https://news.ycombinator.com/item?id=900101",
            "summary": "Discussion on SHA-256 append-only evidence ledgers.",
            "stars": 0, "score": 214.0, "tags": ["security", "agent", "hn"],
        },
        {
            "source": "hacker_news", "external_id": "hn:900208",
            "title": "Counterfactual replay for autonomous incident responders",
            "url": "https://news.ycombinator.com/item?id=900208",
            "summary": "Comparing guardrails-on vs guardrails-off ablations on synthetic faults.",
            "stars": 0, "score": 318.0, "tags": ["ai", "reliability", "hn"],
        },
    ],
}

_CATEGORY_KEYWORDS: dict[str, str] = {
    "键盘": "keyboard", "keyboard": "keyboard",
    "耳机": "audio", "音箱": "audio", "audio": "audio", "headphone": "audio", "speaker": "audio",
    "扩展坞": "accessory", "dock": "accessory", "支架": "accessory", "stand": "accessory",
    "挂灯": "lighting", "灯": "lighting", "lamp": "lighting", "light": "lighting",
    "充电": "power", "氮化镓": "power", "charger": "power",
}

VLMDescriptorFn = Callable[[str], dict[str, Any]]


def default_vlm_descriptor(image_ref: str) -> dict[str, Any]:
    """Deterministic local stub simulating MiniCPM-V visual defect pre-screening."""
    lower = (image_ref or "").lower()
    if any(k in lower for k in ("water", "liquid", "wet", "进水", "进液")):
        return {
            "backend": "minicpm-v-stub",
            "image_ref": image_ref,
            "summary": "疑似液渍或防潮试纸变色痕迹，建议人工重点核查是否属于进液人为损坏。",
            "suspected_human_damage": True,
            "confidence": 0.72,
        }
    if any(k in lower for k in ("crack", "drop", "dent", "碎", "跌落", "划痕")):
        return {
            "backend": "minicpm-v-stub",
            "image_ref": image_ref,
            "summary": "检测到壳体边角疑似外力磕碰/开裂痕迹，建议结合 SN 码复核。",
            "suspected_human_damage": True,
            "confidence": 0.76,
        }
    return {
        "backend": "minicpm-v-stub",
        "image_ref": image_ref,
        "summary": "未发现明显外力摔痕或进液痕迹，倾向非人为外观状态。",
        "suspected_human_damage": False,
        "confidence": 0.68,
    }


def _strip_negated_human_damage(lower_text: str) -> str:
    """Remove negated Chinese/English human-damage phrases before keyword detection."""
    cleaned = lower_text
    for phrase in (
        "非人为损坏", "非人为故障", "非人为原因", "非人为",
        "不是人为损坏", "不是人为", "无进水", "未进水", "没有进水",
        "无进液", "未进液", "无跌落", "未跌落", "未摔",
        "non-human", "not human", "no water damage", "no liquid",
    ):
        cleaned = cleaned.replace(phrase, "")
    return cleaned


def check_after_sales_eligibility(
    days_since_delivery: int | None,
    *,
    has_quality_defect: bool = False,
    is_human_damage: bool = False,
    is_sealed_hygiene_opened: bool = False,
    packaging_intact: bool = True,
    has_order_and_sn: bool = True,
    warranty_months: int = 12,
) -> dict[str, Any]:
    if not has_order_and_sn:
        return {
            "eligible": False, "action": "manual_verification",
            "reason_zh": "无法核验有效订单号或 SN 序列号，请补充凭证后再进入售后流程。",
            "shipping_payer": "pending", "restocking_fee_cap_pct": 0.0,
        }
    if is_human_damage:
        return {
            "eligible": False, "action": "paid_repair",
            "reason_zh": "属于人为损坏（如进液、跌落变形、私自拆修），不符合免费退换/保修条件，可提供付费维修报价。",
            "shipping_payer": "customer", "restocking_fee_cap_pct": 0.0,
        }
    if days_since_delivery is None:
        return {
            "eligible": True, "action": "policy_guidance",
            "reason_zh": "未提供签收天数，以下基于 7 天无理由 / 15 天质量问题 / 三包质保政策给出指引。",
            "shipping_payer": "depends_on_reason", "restocking_fee_cap_pct": 0.0,
        }
    days = max(0, int(days_since_delivery))
    if has_quality_defect:
        if days <= 15:
            return {
                "eligible": True, "action": "free_exchange_or_refund",
                "reason_zh": f"签收 {days} 天内非人为性能故障，符合 15 天质量问题退换政策，可免费换新或全额退款。",
                "shipping_payer": "merchant", "restocking_fee_cap_pct": 0.0,
            }
        if days <= warranty_months * 30:
            return {
                "eligible": True, "action": "warranty_repair",
                "reason_zh": f"已过 15 天退换期，仍在 {warranty_months} 个月质保期内，可享受免费寄修或以换代修。",
                "shipping_payer": "merchant", "restocking_fee_cap_pct": 0.0,
            }
        return {
            "eligible": False, "action": "paid_repair",
            "reason_zh": f"已超出 {warranty_months} 个月质保期限，可申请付费检测维修。",
            "shipping_payer": "customer", "restocking_fee_cap_pct": 0.0,
        }
    if days > 7:
        return {
            "eligible": False, "action": "reject_no_reason",
            "reason_zh": f"已签收 {days} 天且无性能故障，超过 7 天无理由退货期限。",
            "shipping_payer": "customer", "restocking_fee_cap_pct": 0.0,
        }
    if is_sealed_hygiene_opened:
        return {
            "eligible": False, "action": "reject_hygiene_opened",
            "reason_zh": "入耳式耳机等贴身卫生密封品类已拆封激活且无质量问题，不支持 7 天无理由退货。",
            "shipping_payer": "customer", "restocking_fee_cap_pct": 0.0,
        }
    fee_cap = 0.0 if packaging_intact else 5.0
    reason = (
        f"签收 {days} 天内完好未损，符合 7 天无理由全额退货条件。"
        if packaging_intact
        else f"签收 {days} 天内无质量问题但原包装不完整，经确认后可扣除最高 5% 必要包装损耗。"
    )
    return {
        "eligible": True, "action": "no_reason_refund",
        "reason_zh": reason, "shipping_payer": "insurance_or_customer",
        "restocking_fee_cap_pct": fee_cap,
    }


# ======================================================================
# English Tutor: Rule-Based ESL Grammar Diff + SM-2-lite VocabBook
# ======================================================================

_COMMON_STOP = frozenset({
    "about", "after", "again", "already", "always", "because", "before", "being",
    "better", "between", "could", "during", "every", "first", "going", "great",
    "having", "hello", "other", "people", "really", "right", "should", "since",
    "still", "thank", "thanks", "their", "there", "these", "thing", "think",
    "those", "today", "tomorrow", "where", "which", "while", "would", "yesterday",
})

_BUILTIN_GLOSS: dict[str, str] = {
    "bottleneck": "瓶颈，制约效率的关键环节",
    "trade-off": "权衡取舍",
    "refactor": "重构代码/结构",
    "latency": "延迟，响应耗时",
    "throughput": "吞吐量",
    "scalability": "可扩展性",
    "resilient": "有弹性的，具备容错恢复能力",
    "idempotent": "幂等的（重复执行结果一致）",
    "observability": "可观测性（日志/指标/链路）",
    "blocker": "阻塞项",
    "architecture": "架构",
    "retrieval": "检索",
}

_GRAMMAR_RULES: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"\bmore better\b", re.IGNORECASE), "better", "形容词比较级不可叠加，去掉多余的 more。", "grammar"),
    (re.compile(r"\bI am agree\b", re.IGNORECASE), "I agree", "agree 是动词，直接说 I agree。", "grammar"),
    (re.compile(r"\bdiscuss about\b", re.IGNORECASE), "discuss", "discuss 为及物动词，不加 about。", "collocation"),
    (re.compile(r"\breturn back\b", re.IGNORECASE), "return", "return 已包含返回含义，避免重复。", "conciseness"),
    (re.compile(r"\bvery like\b", re.IGNORECASE), "really like", "very 不能修饰动词 like。", "collocation"),
    (re.compile(r"\bopen the light\b", re.IGNORECASE), "turn on the light", "电器开关用 turn on。", "chinglish"),
    (re.compile(r"\blearn knowledge\b", re.IGNORECASE), "gain knowledge", "地道搭配为 gain / acquire knowledge。", "chinglish"),
    (re.compile(r"\bin the internet\b", re.IGNORECASE), "on the internet", "表示在网上固定使用介词 on。", "preposition"),
    (re.compile(r"\byesterday I go\b", re.IGNORECASE), "yesterday I went", "yesterday 提示过去时。", "tense"),
    (re.compile(r"\bsuggest me to\b", re.IGNORECASE), "suggest that I", "建议用 suggest that I ...。", "grammar"),
    (re.compile(r"\b(he|she|it)\s+don't\b", re.IGNORECASE), r"\1 doesn't", "第三人称单数搭配 doesn't。", "agreement"),
    (re.compile(r"\b(he|she)\s+go\b", re.IGNORECASE), r"\1 goes", "第三人称单数一般现在时加 -es。", "agreement"),
    (re.compile(r"(?<![A-Za-z])i(?![A-Za-z])"), "I", "第一人称代词 I 始终大写。", "mechanics"),
]


def analyze_grammar(text: str) -> dict[str, Any]:
    original = (text or "").strip()
    corrected = original
    issues: list[dict[str, str]] = []
    for pat, repl, reason_zh, category in _GRAMMAR_RULES:
        m = pat.search(corrected)
        if not m:
            continue
        orig = m.group(0)
        sugg = pat.sub(repl, orig)
        if orig == sugg:
            continue
        corrected = pat.sub(repl, corrected)
        issues.append({"original": orig, "suggestion": sugg, "reason_zh": reason_zh, "category": category})
    if corrected and corrected[0].islower():
        fixed = corrected[0].upper() + corrected[1:]
        issues.append({"original": corrected.split()[0], "suggestion": fixed.split()[0], "reason_zh": "句首单词首字母建议大写。", "category": "mechanics"})
        corrected = fixed
    diff = "\n".join(
        difflib.unified_diff(original.splitlines(), corrected.splitlines(), fromfile="original", tofile="improved", lineterm="")
    )
    return {"original": original, "corrected": corrected, "has_changes": corrected != original, "issues": issues, "diff": diff}


def sm2_update(ef: float, interval_days: int, repetitions: int, grade: int) -> tuple[float, int, int]:
    """Compute next SM-2-lite ``(ef, interval_days, repetitions)`` for quality grade 0..5."""
    q = max(0, min(5, int(grade)))
    if q < 3:
        new_reps = 0
        new_interval = 1
    else:
        if repetitions == 0:
            new_interval = 1
        elif repetitions == 1:
            new_interval = 6
        else:
            new_interval = max(1, int(round(interval_days * ef)))
        new_reps = repetitions + 1
    new_ef = max(1.3, round(ef + (0.1 - (5 - q) * (0.08 + (5 - q) * 0.02)), 3))
    return new_ef, new_interval, new_reps


# ======================================================================
# Email Renderer (.eml Dry-Run / TLS SMTP)
# ======================================================================


def render_eml_message(
    subject: str,
    markdown_body: str,
    *,
    sender: str = "singularity-sentinel@example.local",
    recipients: tuple[str, ...] = ("ops@example.local",),
    attachment_path: Path | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="singularity-os.local")
    msg["X-Mailer"] = "singularity-os/1.0"
    msg.set_content(markdown_body, subtype="plain", charset="utf-8")
    escaped = html.escape(markdown_body)
    msg.add_alternative(
        "<!doctype html><html><body style='font-family:Microsoft YaHei,system-ui,sans-serif;max-width:820px;margin:0 auto;padding:16px'>"
        f"<pre style='white-space:pre-wrap;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:16px'>{escaped}</pre></body></html>",
        subtype="html",
        charset="utf-8",
    )
    if attachment_path and attachment_path.is_file():
        msg.add_attachment(attachment_path.read_bytes(), maintype="text", subtype="markdown", filename=attachment_path.name)
    return msg


def deliver_email(
    subject: str,
    markdown_body: str,
    *,
    eml_path: str | Path | None = None,
    dry_run: bool = True,
    send_real: bool = False,
    smtp_host: str = "",
    smtp_port: int = 465,
    smtp_user: str = "",
    smtp_password: str = "",
    sender: str = "singularity-sentinel@example.local",
    recipients: tuple[str, ...] = ("ops@example.local",),
    attachment_path: Path | None = None,
) -> dict[str, Any]:
    msg = render_eml_message(subject, markdown_body, sender=sender, recipients=recipients, attachment_path=attachment_path)
    raw_eml = msg.as_bytes()
    if dry_run or not send_real:
        saved_path = ""
        if eml_path is not None:
            target = Path(eml_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_eml)
            saved_path = str(target)
        return {
            "mode": "dry_run",
            "status": f"dry_run:{Path(saved_path).name}" if saved_path else "dry_run:memory",
            "eml_path": saved_path,
            "eml_text": raw_eml.decode("utf-8", errors="replace"),
        }
    host = smtp_host or os.getenv("SMTP_HOST", "")
    user = smtp_user or os.getenv("SMTP_USERNAME", "")
    pw = smtp_password or os.getenv("SMTP_PASSWORD", "")
    if not host:
        raise ValueError("SMTP_HOST required when send_real=True and dry_run=False")
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(host, smtp_port, timeout=20.0, context=ctx) as server:
        if user:
            server.login(user, pw)
        server.send_message(msg)
    return {"mode": "sent", "status": f"sent:{host}:{smtp_port}", "eml_path": "", "eml_text": ""}


# ======================================================================
# Sentinel Radar Service (Offline wave1/wave2 + Live GitHub/HN + Diff)
# ======================================================================


class SentinelService:
    """Incremental GitHub + HN radar persisting items/reports inside ``SingularityDB``."""

    def __init__(
        self,
        db: SingularityDB,
        router: ModelRouter | None = None,
        *,
        output_dir: str | Path | None = None,
        repos: tuple[str, ...] = ("modelcontextprotocol/servers", "langchain-ai/langgraph", "ros-navigation/navigation2"),
        hn_keywords: tuple[str, ...] = ("agent", "llm", "python", "rag", "audit", "replay"),
    ) -> None:
        self.db = db
        self.router = router if router is not None else ModelRouter(db=db)
        self.output_dir = Path(output_dir) if output_dir else None
        self.repos = repos
        self.hn_keywords = hn_keywords

    def _fetch_offline(self, wave: str = "wave1") -> list[dict[str, Any]]:
        key = wave if wave in _SENTINEL_FIXTURES else "wave1"
        return [dict(item) for item in _SENTINEL_FIXTURES[key]]

    def _fetch_live(self, github_token: str | None = None) -> tuple[list[dict[str, Any]], list[str]]:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "singularity-os/1.0"}
        tok = (github_token or os.getenv("GITHUB_TOKEN", "")).strip()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

        def _get(url: str) -> Any:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                return json.loads(resp.read().decode("utf-8"))

        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        for full_name in self.repos[:5]:
            try:
                repo = _get(f"https://api.github.com/repos/{full_name}")
                items.append(
                    {
                        "source": "github_repo",
                        "external_id": full_name,
                        "title": full_name,
                        "url": str(repo.get("html_url", "")),
                        "summary": str(repo.get("description") or ""),
                        "stars": int(repo.get("stargazers_count", 0)),
                        "score": float(repo.get("stargazers_count", 0)),
                        "tags": [str(repo.get("language") or "repo").lower()],
                    }
                )
            except Exception as exc:
                warnings.append(f"{full_name}: {exc}")

        try:
            ids = _get("https://hacker-news.firebaseio.com/v0/topstories.json")[:15]
            kws = [k.lower() for k in self.hn_keywords]
            for sid in ids:
                try:
                    raw = _get(f"https://hacker-news.firebaseio.com/v0/item/{int(sid)}.json")
                    if raw and raw.get("type") == "story" and raw.get("title"):
                        title = str(raw["title"])
                        if not kws or any(k in title.lower() for k in kws):
                            items.append(
                                {
                                    "source": "hacker_news",
                                    "external_id": f"hn:{sid}",
                                    "title": title,
                                    "url": str(raw.get("url") or ""),
                                    "summary": f"HN story by {raw.get('by', 'unknown')}",
                                    "stars": 0,
                                    "score": float(raw.get("score", 0)),
                                    "tags": ["hn"],
                                }
                            )
                except Exception:
                    continue
        except Exception as exc:
            warnings.append(f"HN: {exc}")
        return items, warnings

    def run_cycle(
        self,
        *,
        mode: str = "offline",
        wave: str = "wave1",
        send_real: bool = False,
        eml_path: str | Path | None = None,
        github_token: str | None = None,
    ) -> dict[str, Any]:
        warnings: list[str] = []
        if mode == "live":
            items, warnings = self._fetch_live(github_token=github_token)
            wave_to = "live"
        else:
            wave_to = str(wave) if wave in ("wave1", "wave2") else ("wave2" if str(wave) == "2" else "wave1")
            items = self._fetch_offline(wave=wave_to)

        prev_rep = self.db.query_one("SELECT wave_to FROM sentinel_reports ORDER BY created_at DESC LIMIT 1")
        wave_from = str(prev_rep["wave_to"]) if prev_rep else None
        now = time.time()

        new_items: list[dict[str, Any]] = []
        updated_items: list[dict[str, Any]] = []
        unchanged_count = 0

        with self.db.transaction() as conn:
            for it in items:
                src = str(it["source"])
                ext_id = str(it["external_id"])
                title = str(it["title"])
                summary = scrub_pii(str(it.get("summary", ""))).text
                stars = int(it.get("stars", 0))
                score = float(it.get("score", 0.0))
                tags_json = json.dumps(list(it.get("tags", [])), ensure_ascii=False)
                item_id = f"snt-{hashlib.sha256(f'{src}:{ext_id}'.encode('utf-8')).hexdigest()[:12]}"
                existing = conn.execute(
                    "SELECT title, summary, stars, score FROM sentinel_items WHERE source = ? AND external_id = ?",
                    (src, ext_id),
                ).fetchone()
                if existing is None:
                    new_items.append({"source": src, "external_id": ext_id, "title": title, "stars": stars, "score": score})
                    conn.execute(
                        """
                        INSERT INTO sentinel_items
                            (item_id, source, external_id, title, url, summary, stars, score, tags_json, wave, fetched_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (item_id, src, ext_id, title, str(it.get("url", "")), summary, stars, score, tags_json, wave_to, now),
                    )
                else:
                    changed = (
                        str(existing["title"]) != title
                        or str(existing["summary"]) != summary
                        or int(existing["stars"]) != stars
                        or abs(float(existing["score"]) - score) > 1e-6
                    )
                    if changed:
                        delta_stars = stars - int(existing["stars"])
                        updated_items.append(
                            {
                                "source": src, "external_id": ext_id, "title": title,
                                "stars": stars, "stars_delta": delta_stars, "score": score,
                            }
                        )
                        conn.execute(
                            """
                            UPDATE sentinel_items
                            SET title = ?, url = ?, summary = ?, stars = ?, score = ?,
                                tags_json = ?, wave = ?, fetched_at = ?
                            WHERE source = ? AND external_id = ?
                            """,
                            (title, str(it.get("url", "")), summary, stars, score, tags_json, wave_to, now, src, ext_id),
                        )
                    else:
                        unchanged_count += 1

        signal_lines = [f"- [{x['source']}] {x['title']}" for x in (new_items + updated_items)[:8]]
        prompt = "生成开源与 AI 工程 Sentinel 雷达简报：\n" + ("\n".join(signal_lines) if signal_lines else "本轮无新增或更新（增量去重生效）。")
        gw = self.router.complete(prompt, component="sentinel_radar", action=f"brief:{wave_to}")

        ts_str = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        md_lines = [
            f"# Singularity Sentinel 雷达简报（{wave_from or 'init'} -> {wave_to}）",
            "",
            f"- 时间：`{ts_str}` · 新增：`{len(new_items)}` · 更新：`{len(updated_items)}` · 未变跳过：`{unchanged_count}`",
            f"- 摘要引擎：`{gw.provider}` (`{gw.model}`)",
            "",
            "## 智能摘要（经 PII 脱敏网关）",
            gw.text,
            "",
        ]
        if new_items:
            md_lines.append("## 新增条目")
            md_lines.extend(f"- [{it['source']}] `{it['external_id']}` {it['title']}" for it in new_items[:12])
            md_lines.append("")
        if updated_items:
            md_lines.append("## 更新条目")
            md_lines.extend(
                f"- [{it['source']}] `{it['external_id']}` ★{it['stars']} ({it.get('stars_delta', 0):+d})"
                for it in updated_items[:12]
            )
            md_lines.append("")
        if warnings:
            md_lines.append("## 采集告警")
            md_lines.extend(f"- {w}" for w in warnings)
        report_md = "\n".join(md_lines).strip() + "\n"

        report_id = f"rep-{uuid.uuid4().hex[:10]}"
        target_eml = eml_path
        if target_eml is None and self.output_dir is not None:
            target_eml = self.output_dir / f"{report_id}.eml"
        mail = deliver_email(
            f"[Singularity Sentinel] {wave_to} +{len(new_items)} / ~{len(updated_items)}",
            report_md,
            eml_path=target_eml,
            dry_run=not send_real,
            send_real=send_real,
        )
        self.db.execute(
            """
            INSERT INTO sentinel_reports
                (report_id, wave_from, wave_to, new_count, updated_count,
                 report_md, email_eml, sent_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_id, wave_from, wave_to, len(new_items), len(updated_items),
                report_md, mail.get("eml_text") or mail.get("eml_path") or "", mail["status"], now,
            ),
        )
        return {
            "report_id": report_id,
            "wave_from": wave_from,
            "wave_to": wave_to,
            "mode": mode,
            "new_count": len(new_items),
            "updated_count": len(updated_items),
            "unchanged_count": unchanged_count,
            "new_items": new_items,
            "updated_items": updated_items,
            "warnings": warnings,
            "report_md": report_md,
            "mail": {"mode": mail["mode"], "status": mail["status"], "eml_path": mail["eml_path"]},
            "router": gw.to_dict(),
        }

    def latest(self, *, limit: int = 10) -> dict[str, Any]:
        reports = self.db.query_all(
            "SELECT report_id, wave_from, wave_to, new_count, updated_count, report_md, sent_status, created_at "
            "FROM sentinel_reports ORDER BY created_at DESC LIMIT ?",
            (max(1, int(limit)),),
        )
        items = self.db.query_all(
            "SELECT item_id, source, external_id, title, url, summary, stars, score, tags_json, wave, fetched_at "
            "FROM sentinel_items ORDER BY fetched_at DESC, score DESC LIMIT ?",
            (max(1, int(limit) * 3),),
        )
        for it in items:
            it["tags"] = json.loads(it.pop("tags_json", "[]") or "[]")
        return {"reports": reports, "items": items}


# ======================================================================
# Unified AgentStudio Facade
# ======================================================================


class AgentStudio:
    """Dispatches requests across all studio agents over shared DB, Knowledge, and Router."""

    def __init__(
        self,
        db: SingularityDB,
        knowledge: KnowledgeEngine,
        router: ModelRouter | None = None,
        *,
        sentinel: SentinelService | None = None,
        vlm_descriptor: VLMDescriptorFn | None = None,
        auto_seed: bool = True,
    ) -> None:
        self.db = db
        self.knowledge = knowledge
        self.router = router if router is not None else ModelRouter(db=db)
        self.sentinel = sentinel if sentinel is not None else SentinelService(db=db, router=self.router)
        self.vlm_descriptor = vlm_descriptor or default_vlm_descriptor
        self.scenarios = dict(BUILTIN_SCENARIOS)
        if auto_seed:
            self.ensure_seeded()

    def ensure_seeded(self) -> None:
        now = time.time()
        existing = self.db.query_one("SELECT COUNT(*) AS c FROM products")
        if not existing or int(existing["c"]) == 0:
            with self.db.transaction() as conn:
                for p in BUILTIN_PRODUCTS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO products
                            (product_id, sku, name, category, price, stock, specs_json,
                             warranty_days, faq_json, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"prd-{p['sku'].lower()}",
                            p["sku"],
                            p["name"],
                            p["category"],
                            float(p["price"]),
                            int(p["stock"]),
                            json.dumps(p["specs"], ensure_ascii=False),
                            int(p["warranty_days"]),
                            json.dumps(p["faq"], ensure_ascii=False),
                            now,
                        ),
                    )
        self.knowledge.seed_builtin_policies()

    def _row_to_product(self, row: dict[str, Any]) -> dict[str, Any]:
        specs = json.loads(row.get("specs_json") or "{}")
        faq = json.loads(row.get("faq_json") or "[]")
        wdays = int(row.get("warranty_days") or 365)
        return {
            "product_id": row["product_id"],
            "sku": row["sku"],
            "name": row["name"],
            "category": row["category"],
            "price": float(row["price"]),
            "price_cny": float(row["price"]),
            "stock": int(row["stock"]),
            "in_stock": int(row["stock"]) > 0,
            "warranty_days": wdays,
            "warranty_months": max(1, round(wdays / 30)),
            "hygiene_sealed": bool(specs.get("hygiene_sealed", False)),
            "specs": specs,
            "faq": faq,
        }

    def get_product_by_sku(self, sku: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM products WHERE UPPER(sku) = UPPER(?)", ((sku or "").strip(),))
        return self._row_to_product(row) if row else None

    def search_products(
        self,
        *,
        keyword: str | None = None,
        category: str | None = None,
        max_price: float | None = None,
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        """Strictly parameterized product search (100% SQL injection immune)."""
        clauses: list[str] = []
        params: list[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        if max_price is not None:
            clauses.append("price <= ?")
            params.append(float(max_price))
        if keyword and keyword.strip():
            pat = f"%{keyword.strip()}%"
            clauses.append("(sku LIKE ? OR name LIKE ? OR category LIKE ? OR specs_json LIKE ?)")
            params.extend((pat, pat, pat, pat))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        rows = self.db.query_all(f"SELECT * FROM products {where} ORDER BY stock DESC, price ASC LIMIT ?", params)
        return [self._row_to_product(r) for r in rows]

    def knowledge_qa(self, query: str, *, top_k: int = 4) -> dict[str, Any]:
        rag = self.knowledge.query(query, top_k=top_k, include_kg=True)
        citations = rag["citations"]
        triples = rag["kg_triples"]

        def _local() -> str:
            if not citations and not triples:
                return "知识库中暂无直接匹配内容，请先摄入文档或换用关键词检索。"
            lines = ["已检索知识库与知识图谱并给出引用："]
            for idx, h in enumerate(citations, 1):
                lines.append(f"{idx}. {h['snippet']} {h['citation']} (score={h['score']:.4f})")
            if triples:
                lines.append("\n关联知识图谱三元组：")
                for t in triples[:5]:
                    lines.append(f"- ({t['subject']}) —[{t['relation']}]→ ({t['object']})")
            return "\n".join(lines)

        gw = self.router.complete(
            f"问题：{query}\n引用片段：{json.dumps(citations[:3], ensure_ascii=False)}\nKG：{json.dumps(triples[:5], ensure_ascii=False)}",
            system="你是企业知识库问答助手，只能依据引用与三元组回答，并保留 [文件名 | 章节] 引用。",
            component="agent:knowledge_qa",
            action="answer",
            fallback_fn=_local,
        )
        return {"agent": "knowledge_qa", "answer": gw.text, "citations": citations, "kg_triples": triples, "router": gw.to_dict()}

    def ecommerce_presales(self, query: str) -> dict[str, Any]:
        lower = (query or "").lower()
        sku_match = re.search(r"\b([A-Z]{2,5}-[A-Z0-9-]+)\b", query or "", re.IGNORECASE)
        matched: list[dict[str, Any]] = []
        if sku_match:
            exact = self.get_product_by_sku(sku_match.group(1))
            if exact:
                matched = [exact]
        price_m = re.search(r"(?:不超过|低于|预算|under|below|<=?)\s*(\d+(?:\.\d+)?)\s*(?:元|cny)?", lower)
        max_price = float(price_m.group(1)) if price_m else None
        cat = next((c for kw, c in _CATEGORY_KEYWORDS.items() if kw in lower), None)
        if not matched:
            if cat or max_price is not None:
                matched = self.search_products(category=cat, max_price=max_price, limit=6)
            else:
                matched = self.search_products(keyword=(query or "").strip(), limit=6)

        policy_hits = []
        if any(k in lower for k in ("发货", "物流", "顺丰", "包邮", "发票", "shipping", "invoice")):
            policy_hits = self.knowledge.query(query, top_k=2, metadata_filter={"category": "shipping"})["citations"]

        def _local() -> str:
            if not matched:
                return "暂未在商品库匹配到对应型号，可尝试输入 SKU（如 `KB-87-PRO`、`HD-ANC-3`）或品类（键盘/耳机/扩展坞/挂灯/充电器）。"
            lines = [f"为您查询到 {len(matched)} 款匹配商品（参数化 SQLite 安全查询）："]
            for p in matched:
                stock_lbl = f"现货 {p['stock']} 件" if p["in_stock"] else "暂时缺货"
                lines.append(f"- **{p['name']}** (`{p['sku']}`) | ¥{p['price']:.0f} | {stock_lbl} | 质保 {p['warranty_months']} 月")
            if policy_hits:
                lines.append("\n物流/发票参考：")
                lines.extend(f"- {h['snippet']} {h['citation']}" for h in policy_hits)
            return "\n".join(lines)

        gw = self.router.complete(
            f"用户提问：{query}\n商品：{json.dumps(matched, ensure_ascii=False)}\n政策：{json.dumps(policy_hits, ensure_ascii=False)}",
            system="你是严谨的电商售前顾问，只能依据提供的商品与政策作答。",
            component="agent:ecommerce_presales",
            action="answer",
            fallback_fn=_local,
        )
        return {"agent": "ecommerce_presales", "answer": gw.text, "products": matched, "citations": policy_hits, "router": gw.to_dict()}

    def ecommerce_aftersales(
        self,
        query: str,
        *,
        days_since_delivery: int | None = None,
        has_quality_defect: bool | None = None,
        is_human_damage: bool | None = None,
        is_sealed_hygiene_opened: bool = False,
        packaging_intact: bool = True,
        has_order_and_sn: bool = True,
        sku: str | None = None,
        image_ref: str | None = None,
    ) -> dict[str, Any]:
        text = query or ""
        lower = text.lower()
        defect = has_quality_defect if has_quality_defect is not None else any(
            k in lower
            for k in (
                "坏", "故障", "失灵", "不充电", "断连", "质量", "无声", "杂音",
                "异响", "黑屏", "不开机", "卡死", "defect", "broken", "silent",
            )
        )
        # Fix negation bug: strip "非人为故障" / "非人为" / "无进水" etc. before checking human damage
        cleaned_neg = _strip_negated_human_damage(lower)
        human = is_human_damage if is_human_damage is not None else any(
            k in cleaned_neg for k in ("进水", "进液", "摔", "跌落", "人为", "拆机", "liquid", "water", "drop")
        )
        vlm = None
        if image_ref:
            vlm = self.vlm_descriptor(image_ref)
            if vlm.get("suspected_human_damage") and is_human_damage is None:
                human = True

        warranty_months = 12
        if sku:
            prod = self.get_product_by_sku(sku)
            if prod:
                warranty_months = int(prod["warranty_months"])
                if prod["hygiene_sealed"] and ("拆封" in text or "opened" in lower):
                    is_sealed_hygiene_opened = True

        elig = check_after_sales_eligibility(
            days_since_delivery,
            has_quality_defect=defect,
            is_human_damage=human,
            is_sealed_hygiene_opened=is_sealed_hygiene_opened,
            packaging_intact=packaging_intact,
            has_order_and_sn=has_order_and_sn,
            warranty_months=warranty_months,
        )
        rag = self.knowledge.query(text, top_k=3, metadata_filter={"category": ["returns", "warranty"]}, include_kg=True)
        if not rag["citations"]:
            rag = self.knowledge.query(text, top_k=3, include_kg=True)

        def _local() -> str:
            lines = [f"**资格判定（{elig['action']}）**：{elig['reason_zh']}", f"运费归属：{elig['shipping_payer']}"]
            if vlm:
                lines.append(f"\n**视觉预检（{vlm['backend']}）**：{vlm['summary']}")
            if rag["citations"]:
                lines.append("\n**引用政策依据**：")
                lines.extend(f"{i}. {h['snippet']} {h['citation']}" for i, h in enumerate(rag["citations"], 1))
            return "\n".join(lines)

        gw = self.router.complete(
            f"售后问题：{text}\n判定：{json.dumps(elig, ensure_ascii=False)}\n引用：{json.dumps(rag['citations'], ensure_ascii=False)}",
            system="你是电商售后顾问，必须保留 [文件名 | 章节] 政策引用，严禁超出政策承诺赔付。",
            component="agent:ecommerce_aftersales",
            action="triage",
            fallback_fn=_local,
        )
        return {
            "agent": "ecommerce_aftersales",
            "answer": gw.text,
            "eligibility": elig,
            "vlm_report": vlm,
            "citations": rag["citations"],
            "kg_triples": rag["kg_triples"],
            "router": gw.to_dict(),
        }

    def upsert_vocab(self, word: str, definition: str, example: str = "", *, grade: int | None = None) -> dict[str, Any]:
        key = (word or "").strip().lower()
        if not key:
            raise ValueError("word must not be empty")
        now = time.time()
        existing = self.db.query_one("SELECT * FROM vocab_book WHERE word = ?", (key,))
        if existing is None:
            ef, interval_days, reps = (2.5, 1, 0) if grade is None else sm2_update(2.5, 1, 0, grade)
            next_due = now + interval_days * 86400.0
            self.db.execute(
                """
                INSERT INTO vocab_book
                    (word, definition, example, ef, interval_days, repetitions, next_review_at, last_grade, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (key, definition, example, ef, interval_days, reps, next_due, grade, now),
            )
        else:
            ef = float(existing["ef"])
            interval_days = int(existing["interval_days"])
            reps = int(existing["repetitions"])
            last_grade = existing["last_grade"]
            if grade is not None:
                ef, interval_days, reps = sm2_update(ef, interval_days, reps, grade)
                last_grade = int(grade)
            next_due = now + interval_days * 86400.0
            self.db.execute(
                """
                UPDATE vocab_book
                SET definition = ?, example = ?, ef = ?, interval_days = ?, repetitions = ?,
                    next_review_at = ?, last_grade = ?, updated_at = ?
                WHERE word = ?
                """,
                (definition or existing["definition"], example or existing["example"], ef, interval_days, reps, next_due, last_grade, now, key),
            )
        return dict(self.db.query_one("SELECT * FROM vocab_book WHERE word = ?", (key,)) or {})

    def review_vocab(self, word: str, grade: int) -> dict[str, Any]:
        existing = self.db.query_one("SELECT * FROM vocab_book WHERE word = ?", ((word or "").strip().lower(),))
        if existing is None:
            raise KeyError(f"Word not found in vocab_book: {word}")
        return self.upsert_vocab(existing["word"], str(existing["definition"]), str(existing["example"]), grade=grade)

    def list_vocab(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return self.db.query_all(
            "SELECT * FROM vocab_book ORDER BY next_review_at ASC, updated_at DESC LIMIT ?",
            (max(1, int(limit)),),
        )

    def english_tutor(self, user_message: str, *, scenario_id: str = "interview") -> dict[str, Any]:
        msg = (user_message or "").strip()
        if not msg:
            raise ValueError("user_message must not be empty")
        sid = scenario_id if scenario_id in self.scenarios else "interview"
        scenario = self.scenarios[sid]
        feedback = analyze_grammar(msg)
        saved_vocab: list[dict[str, Any]] = []
        lower_msg = msg.lower()
        for expr in scenario.get("sample_expressions", []):
            if expr["phrase"].lower() in lower_msg:
                saved_vocab.append(self.upsert_vocab(expr["phrase"], expr["meaning"], expr["example"]))
        for tok in re.findall(r"[A-Za-z]+(?:-[A-Za-z]+)?", msg):
            low = tok.lower()
            if low in _COMMON_STOP or len(low) < 6:
                continue
            if low in _BUILTIN_GLOSS or len(low) >= 8:
                if not any(v.get("word") == low for v in saved_vocab):
                    meaning = _BUILTIN_GLOSS.get(low, f"来自 {scenario['title_zh']} 场景的重点词汇")
                    saved_vocab.append(self.upsert_vocab(low, meaning, msg))
            if len(saved_vocab) >= 5:
                break

        sample_expr = (scenario.get("sample_expressions") or [{}])[0]
        follow_ups = scenario.get("follow_ups", [])
        follow_up = follow_ups[len(msg) % len(follow_ups)] if follow_ups else "Could you elaborate on that?"

        def _local() -> str:
            praise = "Great point—your message is clear." if not feedback["has_changes"] else f'Good effort! More natural phrasing: "{feedback["corrected"]}"'
            tip = f' Try: "{sample_expr["phrase"]}" ({sample_expr["meaning"]}).' if sample_expr else ""
            return f"{praise}{tip} Next: {follow_up}"

        gw = self.router.complete(
            f"Scenario: {scenario['title']}\nLearner: {msg}\nDraft: {feedback['corrected']}",
            system=f"You are an encouraging English mentor ({scenario['role']}).",
            component="agent:english_tutor",
            action="coach",
            fallback_fn=_local,
        )
        return {
            "agent": "english_tutor",
            "scenario": sid,
            "scenario_title": scenario["title_zh"],
            "answer": gw.text,
            "feedback": feedback,
            "saved_vocab": saved_vocab,
            "vocab_count": len(self.list_vocab(limit=200)),
            "router": gw.to_dict(),
        }

    def sentinel_radar(
        self,
        *,
        mode: str = "offline",
        wave: str = "wave1",
        send_real: bool = False,
        eml_path: str | Path | None = None,
    ) -> dict[str, Any]:
        return self.sentinel.run_cycle(mode=mode, wave=wave, send_real=send_real, eml_path=eml_path)

    def slide_planner(self, topic: str, notes: str = "", *, audience: str = "研发与业务团队") -> dict[str, Any]:
        return build_slide_deck(topic, notes, audience=audience)

    def dispatch(self, agent: str, query: str, **kwargs: Any) -> dict[str, Any]:
        key = (agent or "").strip().lower()
        if key == "knowledge_qa":
            return self.knowledge_qa(query, top_k=int(kwargs.get("top_k", 4)))
        if key == "ecommerce_presales":
            return self.ecommerce_presales(query)
        if key == "ecommerce_aftersales":
            return self.ecommerce_aftersales(
                query,
                days_since_delivery=kwargs.get("days_since_delivery"),
                has_quality_defect=kwargs.get("has_quality_defect"),
                is_human_damage=kwargs.get("is_human_damage"),
                is_sealed_hygiene_opened=bool(kwargs.get("is_sealed_hygiene_opened", False)),
                packaging_intact=bool(kwargs.get("packaging_intact", True)),
                has_order_and_sn=bool(kwargs.get("has_order_and_sn", True)),
                sku=kwargs.get("sku"),
                image_ref=kwargs.get("image_ref"),
            )
        if key == "english_tutor":
            return self.english_tutor(query, scenario_id=str(kwargs.get("scenario_id", "interview")))
        if key == "sentinel_radar":
            return self.sentinel_radar(
                mode=str(kwargs.get("mode", "offline")),
                wave=str(kwargs.get("wave", "wave1")),
                send_real=bool(kwargs.get("send_real", False)),
                eml_path=kwargs.get("eml_path"),
            )
        if key == "slide_planner":
            return self.slide_planner(query, notes=str(kwargs.get("notes", "")), audience=str(kwargs.get("audience", "研发与业务团队")))
        raise ValueError(f"Unknown agent {agent!r}")
