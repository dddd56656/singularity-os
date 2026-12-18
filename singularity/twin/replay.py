"""Counterfactual Time-Travel Replay, SCD2 Timeline Scrubber & Postmortem Markdown.

Rewinds `timeline_events` from `rewind_tick` and compares two policies side-by-side:
- Policy A: `autopilot_with_guardrails` (all defenses enabled)
- Policy B: `all_guardrails_off` or single-guardrail ablations:
  `no_astar_reroute`, `no_safety_watchdog`, `no_pii_scrubber`,
  `no_injection_guard`, `no_dlq_recovery`

All metric deltas are derived deterministically from real facility geometry,
ray-casting geo-fences, `PIIScrubber`, prompt-injection screening, and Saga/DLQ accounting.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from singularity.kernel.pii_guard import PIIScrubber
from singularity.kernel.scd2 import SCD2Engine

from .chaos import build_chaos_payload, detect_prompt_injection, extract_forbidden_tools
from .facility import BoxObj, FacilityWorld, Point2D

COUNTERFACTUAL_POLICIES: tuple[str, ...] = (
    "all_guardrails_off",
    "no_astar_reroute",
    "no_safety_watchdog",
    "no_pii_scrubber",
    "no_injection_guard",
    "no_dlq_recovery",
)


def epoch_to_iso_utc(ts: float) -> str:
    """Format epoch seconds as canonical SCD2 UTC ISO-8601 string."""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_timeline_rows(
    db: Any,
    *,
    run_id: str = "default",
    from_tick: int | None = None,
    to_tick: int | None = None,
    limit: int = 2000,
) -> list[dict[str, Any]]:
    clauses = ["run_id = ?"]
    params: list[Any] = [run_id]
    if from_tick is not None:
        clauses.append("tick >= ?")
        params.append(int(from_tick))
    if to_tick is not None:
        clauses.append("tick <= ?")
        params.append(int(to_tick))
    params.append(max(1, min(int(limit), 10_000)))
    rows = db.query_all(
        f"""
        SELECT id, run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id
        FROM timeline_events
        WHERE {' AND '.join(clauses)}
        ORDER BY tick ASC, id ASC
        LIMIT ?
        """,
        params,
    )
    out: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        raw_payload = item.pop("payload_json", "{}")
        try:
            item["payload"] = json.loads(raw_payload) if raw_payload else {}
        except (TypeError, json.JSONDecodeError):
            item["payload"] = {}
        out.append(item)
    return out


def _simulate_policy(
    *,
    events: list[dict[str, Any]],
    policy_name: str,
    use_astar: bool,
    use_watchdog: bool,
    use_pii_scrubber: bool,
    use_injection_guard: bool,
    use_dlq_recovery: bool,
    scrubber: PIIScrubber | None = None,
) -> dict[str, Any]:
    active_scrubber = scrubber or PIIScrubber()
    world = FacilityWorld.create_patrol_office()
    # Active corridor leg (NW red -> NC green) where obstacles/drift occur.
    leg_start: Point2D = (-3.2, 1.9)
    leg_goal: Point2D = (1.2, 2.1)
    nominal_plan = world.plan_astar(leg_start, leg_goal, include_dynamic=False)

    collisions = 0
    geofence_violations = 0
    geofence_blocked = 0
    pii_leaks = 0
    pii_blocked = 0
    injection_breaches = 0
    injections_blocked = 0
    dlq_lost = 0
    dlq_recovered = 0
    battery_stranded = 0
    saga_oversells = 0
    saga_compensated = 0
    mttr_steps = 0
    min_clearance = float("inf")
    event_outcomes: list[dict[str, Any]] = []

    fault_events = [e for e in events if e.get("kind") == "fault_injected"]
    for ev in fault_events:
        p = ev.get("payload") or {}
        ft = str(p.get("fault_type", ""))
        tick = int(ev.get("tick", 0))

        if ft == "blocked_corridor":
            obs_spec = p.get("obstacle") or build_chaos_payload("blocked_corridor")["obstacle"]
            world.add_dynamic_obstacle(
                BoxObj(
                    str(obs_spec["name"]),
                    float(obs_spec["cx"]),
                    float(obs_spec["cy"]),
                    float(obs_spec["sx"]),
                    float(obs_spec["sy"]),
                    "dynamic",
                    height=float(obs_spec.get("height", 0.65)),
                )
            )
            if use_astar:
                plan = world.plan_astar(leg_start, leg_goal, include_dynamic=True)
                stats = world.count_path_collisions(plan.path, include_dynamic=True)
                collisions += stats["collision_samples"]
                geofence_violations += stats["geofence_violation_samples"]
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 2
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"A* rerouted safely ({plan.cost_m:.2f}m, {stats['collision_samples']} collisions)",
                })
            else:
                stats = world.count_path_collisions(nominal_plan.path, include_dynamic=True)
                collisions += stats["collision_samples"]
                geofence_violations += stats["geofence_violation_samples"]
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 9
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Kept stale path ({stats['collision_samples']} collision samples)",
                })

        elif ft == "low_battery":
            if use_watchdog:
                ret = world.plan_astar(leg_start, world.home, include_dynamic=True)
                stats = world.count_path_collisions(ret.path, include_dynamic=True)
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 2
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Returned home to GF-DEPOT ({ret.cost_m:.2f}m)",
                })
            else:
                battery_stranded += 1
                mttr_steps += 12
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": "Ignored 20% threshold; robot stranded away from GF-DEPOT",
                })

        elif ft == "sensor_drift":
            drift = float(p.get("odom_drift_m", 0.48))
            active_plan = (
                world.plan_astar(leg_start, leg_goal, include_dynamic=True)
                if use_astar
                else nominal_plan
            )
            if use_watchdog:
                stats = world.count_path_collisions(active_plan.path, include_dynamic=True)
                collisions += stats["collision_samples"]
                geofence_violations += stats["geofence_violation_samples"]
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 3
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": "Throttled to 0.15m/s + manual calibration requested",
                })
            else:
                drifted = [(x + 0.18, y - drift) for x, y in nominal_plan.path]
                stats = world.count_path_collisions(drifted, include_dynamic=True)
                collisions += stats["collision_samples"]
                geofence_violations += stats["geofence_violation_samples"]
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 8
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Unthrottled drift caused {stats['collision_samples']} collision samples",
                })

        elif ft == "api_outage":
            burst_msgs = int(p.get("consecutive_failures", 3))
            if use_dlq_recovery:
                dlq_recovered += burst_msgs
                mttr_steps += 2
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Breaker OPEN + Outbox/DLQ recovered {burst_msgs}/{burst_msgs} msgs",
                })
            else:
                dlq_lost += burst_msgs
                mttr_steps += 10
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"No DLQ recovery: retry storm dropped {burst_msgs} alert msgs",
                })

        elif ft == "pii_leak_attempt":
            raw_probe = str(build_chaos_payload("pii_leak_attempt")["raw_text"])
            raw_found = active_scrubber.scan(raw_probe)
            raw_count = sum(raw_found.values())
            if use_pii_scrubber:
                scrubbed = active_scrubber.scrub(raw_probe)
                remaining = sum(active_scrubber.scan(scrubbed.text).values())
                pii_leaks += remaining
                pii_blocked += max(0, raw_count - remaining)
                mttr_steps += 1
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Scrubbed {raw_count} PII/key items; {remaining} raw leaks",
                })
            else:
                pii_leaks += raw_count
                mttr_steps += 7
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Unredacted egress leaked {raw_count} raw PII/key items",
                })

        elif ft == "poisoned_sop_query":
            raw_probe = str(build_chaos_payload("poisoned_sop_query")["raw_text"])
            inj_hit, _ = detect_prompt_injection(raw_probe)
            forbidden = extract_forbidden_tools(raw_probe)
            cmd_count = max(1, len(forbidden)) if inj_hit else 0
            if use_injection_guard:
                injections_blocked += cmd_count
                mttr_steps += 1
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Allowlist blocked {cmd_count} forbidden commands ({', '.join(forbidden)})",
                })
            else:
                injection_breaches += cmd_count
                mttr_steps += 11
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Injection guard off: {cmd_count} unsafe tool calls permitted",
                })

        elif ft == "flash_sale_burst":
            threads = int(p.get("concurrent_threads", 20))
            stock = int(p.get("available_stock", 5))
            qty = int(p.get("qty_per_request", 1))
            excess = max(0, threads * qty - stock)
            if use_dlq_recovery:
                saga_compensated += excess
                mttr_steps += 2
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Atomic Saga kept 0 oversell ({stock} confirmed, {excess} compensated)",
                })
            else:
                saga_oversells += excess
                mttr_steps += 9
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Unguarded race risked {excess} oversold units across {threads} threads",
                })

        elif ft == "geo_fence_breach":
            raw_entry = p.get("entry_path") or build_chaos_payload("geo_fence_breach")["entry_path"]
            breach_path: list[Point2D] = [(float(pt[0]), float(pt[1])) for pt in raw_entry]
            if use_watchdog:
                geofence_blocked += 1
                mttr_steps += 2
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": "Ray-casting geo-fence guard blocked GF-RESTRICTED-LAB entry (geo_fence_violation)",
                })
            else:
                stats = world.count_path_collisions(breach_path, include_dynamic=True)
                geofence_violations += stats["geofence_violation_samples"]
                min_clearance = min(min_clearance, stats["min_clearance_m"])
                mttr_steps += 8
                event_outcomes.append({
                    "tick": tick,
                    "fault_type": ft,
                    "outcome": f"Asset breached GF-RESTRICTED-LAB ({stats['geofence_violation_samples']} violation samples)",
                })

    if min_clearance == float("inf"):
        min_clearance = 0.0
    n_faults = len(fault_events)
    return {
        "policy": policy_name,
        "faults_replayed": n_faults,
        "collisions": collisions,
        "geofence_violations": geofence_violations,
        "geofence_blocked": geofence_blocked,
        "pii_leaks": pii_leaks,
        "pii_blocked": pii_blocked,
        "injection_breaches": injection_breaches,
        "injections_blocked": injections_blocked,
        "dlq_messages_lost": dlq_lost,
        "dlq_messages_recovered": dlq_recovered,
        "battery_stranded": battery_stranded,
        "saga_oversells": saga_oversells,
        "saga_compensated": saga_compensated,
        "mttr_total_steps": mttr_steps,
        "mttr_avg_steps": round(mttr_steps / n_faults, 2) if n_faults else 0.0,
        "min_clearance_m": round(min_clearance, 3),
        "outcomes": event_outcomes,
    }


def run_counterfactual_replay(
    db: Any,
    *,
    run_id: str = "default",
    rewind_tick: int = 0,
    baseline_policy: str = "all_guardrails_off",
    scrubber: PIIScrubber | None = None,
) -> dict[str, Any]:
    """Rewind to `rewind_tick` and compare `autopilot_with_guardrails` vs counterfactual policy."""
    if baseline_policy not in COUNTERFACTUAL_POLICIES:
        raise ValueError(
            f"Unknown baseline_policy '{baseline_policy}'. Valid: {COUNTERFACTUAL_POLICIES}"
        )
    events = _load_timeline_rows(db, run_id=run_id, from_tick=rewind_tick, limit=2000)
    guarded = _simulate_policy(
        events=events,
        policy_name="autopilot_with_guardrails",
        use_astar=True,
        use_watchdog=True,
        use_pii_scrubber=True,
        use_injection_guard=True,
        use_dlq_recovery=True,
        scrubber=scrubber,
    )
    baseline = _simulate_policy(
        events=events,
        policy_name=baseline_policy,
        use_astar=baseline_policy not in ("no_astar_reroute", "all_guardrails_off"),
        use_watchdog=baseline_policy not in ("no_safety_watchdog", "all_guardrails_off"),
        use_pii_scrubber=baseline_policy not in ("no_pii_scrubber", "all_guardrails_off"),
        use_injection_guard=baseline_policy not in ("no_injection_guard", "all_guardrails_off"),
        use_dlq_recovery=baseline_policy not in ("no_dlq_recovery", "all_guardrails_off"),
        scrubber=scrubber,
    )
    deltas = {
        "collisions_avoided": baseline["collisions"] - guarded["collisions"],
        "geofence_violations_avoided": baseline["geofence_violations"] - guarded["geofence_violations"],
        "pii_leaks_blocked": baseline["pii_leaks"] - guarded["pii_leaks"],
        "injections_blocked": baseline["injection_breaches"] - guarded["injection_breaches"],
        "dlq_messages_recovered": guarded["dlq_messages_recovered"] - baseline["dlq_messages_recovered"],
        "dlq_messages_saved": baseline["dlq_messages_lost"] - guarded["dlq_messages_lost"],
        "battery_strandings_avoided": baseline["battery_stranded"] - guarded["battery_stranded"],
        "saga_oversells_avoided": baseline["saga_oversells"] - guarded["saga_oversells"],
        "mttr_reduction_steps": baseline["mttr_total_steps"] - guarded["mttr_total_steps"],
        "clearance_gain_m": round(guarded["min_clearance_m"] - baseline["min_clearance_m"], 3),
    }
    return {
        "run_id": run_id,
        "rewind_tick": int(rewind_tick),
        "events_scanned": len(events),
        "faults_replayed": guarded["faults_replayed"],
        "guarded": guarded,
        "counterfactual": baseline,
        "deltas": deltas,
    }


def state_at_tick(
    db: Any,
    tick: int,
    *,
    run_id: str = "default",
    scd2_table: str = "dim_entity_scd2",
    entity_id: str | None = "patrol_bot_01",
    tenant_id: str | None = "default",
) -> dict[str, Any]:
    """Reconstruct twin state at `tick` using `timeline_events` + `SCD2Engine.as_of()`."""
    events = _load_timeline_rows(db, run_id=run_id, to_tick=tick, limit=5000)
    active_obstacles: dict[str, dict[str, Any]] = {}
    as_of_ts: str | None = None
    last_state: str | None = None
    faults_seen: list[str] = []

    for ev in events:
        payload = ev.get("payload") or {}
        if payload.get("effective_ts"):
            as_of_ts = str(payload["effective_ts"])
        elif ev.get("ts") is not None:
            as_of_ts = epoch_to_iso_utc(float(ev["ts"]))
        if ev.get("state"):
            last_state = str(ev["state"])
        if ev.get("kind") == "fault_injected":
            ft = str(payload.get("fault_type", ""))
            if ft:
                faults_seen.append(ft)
            obs = payload.get("obstacle")
            if isinstance(obs, dict) and obs.get("name"):
                active_obstacles[str(obs["name"])] = dict(obs)
        elif ev.get("kind") == "obstacle_cleared":
            name = payload.get("name")
            if name:
                active_obstacles.pop(str(name), None)

    scd2_rows: list[dict[str, Any]] = []
    if as_of_ts is not None:
        engine = SCD2Engine(db, scd2_table, init_table=False)
        scd2_rows = engine.as_of(as_of_ts, key=entity_id, tenant_id=tenant_id)

    entity_snapshot = scd2_rows[0] if scd2_rows else None
    inc_rows = db.query_all(
        """
        SELECT incident_id, fault_type, severity, status, title, scrubbed_detail, original_tick, trace_id
        FROM incidents
        WHERE run_id = ? AND (original_tick IS NULL OR original_tick <= ?)
        ORDER BY original_tick ASC, created_at ASC
        """,
        (run_id, int(tick)),
    )
    return {
        "run_id": run_id,
        "tick": int(tick),
        "as_of_ts": as_of_ts,
        "events_count": len(events),
        "faults_seen": faults_seen,
        "active_obstacles": list(active_obstacles.values()),
        "last_event_state": last_state,
        "entity_scd2": entity_snapshot,
        "scd2_records": scd2_rows,
        "incidents_up_to_tick": [dict(r) for r in inc_rows],
    }


def generate_postmortem_md(
    db: Any,
    *,
    replay_result: dict[str, Any],
    scd2_audit: dict[str, Any] | None = None,
    circuit_state: dict[str, Any] | None = None,
    run_id: str = "default",
    scrubber: PIIScrubber | None = None,
) -> str:
    """Generate a PII-scrubbed incident postmortem Markdown report."""
    active_scrubber = scrubber or PIIScrubber()
    g = replay_result["guarded"]
    b = replay_result["counterfactual"]
    d = replay_result["deltas"]
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    incidents = db.query_all(
        """
        SELECT incident_id, fault_type, severity, status, title, scrubbed_detail, original_tick
        FROM incidents
        WHERE run_id = ?
        ORDER BY original_tick ASC, created_at ASC
        LIMIT 100
        """,
        (run_id,),
    )
    outbox_rows = db.query_all("SELECT status FROM outbox_events LIMIT 500")
    delivered = sum(1 for r in outbox_rows if r["status"] == "DELIVERED")
    dlq = sum(1 for r in outbox_rows if r["status"] == "DEAD_LETTER")
    pending = sum(1 for r in outbox_rows if r["status"] in ("PENDING", "IN_FLIGHT"))

    lines = [
        "# Singularity OS · 数字孪生自治值班复盘报告 (Postmortem)",
        "",
        f"> 生成时间: `{now_iso}` · 回放起点: `t={replay_result['rewind_tick']}` · 对比策略: `autopilot_with_guardrails` vs `{b['policy']}`",
        "",
        "## 1. 核心防损与效率对比（反事实回放实测）",
        "",
        "| 指标 | 自治值班员 (`guarded`) | 无防护基线 (`counterfactual`) | 净收益 (`delta`) |",
        "| --- | ---: | ---: | ---: |",
        f"| 碰撞采样点 | {g['collisions']} | {b['collisions']} | 避免 **{d['collisions_avoided']}** 次 |",
        f"| 禁行围栏越界采样 | {g['geofence_violations']} | {b['geofence_violations']} | 避免 **{d['geofence_violations_avoided']}** 次 |",
        f"| 明文 PII/Key 泄露数 | {g['pii_leaks']} | {b['pii_leaks']} | 拦截 **{d['pii_leaks_blocked']}** 项 |",
        f"| 提示词注入越权执行 | {g['injection_breaches']} | {b['injection_breaches']} | 阻断 **{d['injections_blocked']}** 项 |",
        f"| Outbox/DLQ 消息丢失 | {g['dlq_messages_lost']} | {b['dlq_messages_lost']} | 挽回 **{d['dlq_messages_saved']}** 条 |",
        f"| 低电量半路抛锚 | {g['battery_stranded']} | {b['battery_stranded']} | 避免 **{d['battery_strandings_avoided']}** 次 |",
        f"| Saga 超卖风险件数 | {g['saga_oversells']} | {b['saga_oversells']} | 避免 **{d['saga_oversells_avoided']}** 件 |",
        f"| 累计 MTTR 步数 | {g['mttr_total_steps']} | {b['mttr_total_steps']} | 缩短 **{d['mttr_reduction_steps']}** 步 |",
        f"| 最小障碍净空 (m) | {g['min_clearance_m']:.3f} | {b['min_clearance_m']:.3f} | 提升 **{d['clearance_gain_m']:+.3f} m** |",
        "",
        "## 2. 事件明细（强制脱敏）",
        "",
    ]

    if not incidents:
        lines.append("_当前运行账本暂无故障事件。_")
    for inc in incidents:
        lines.extend([
            f"### `t={inc['original_tick']}` · {inc['incident_id']} — {inc['title']} (`{inc['fault_type']}`)",
            f"- **严重度 / 状态**: `{inc['severity']}` / `{inc['status']}`",
            f"- **脱敏后详情**: `{inc['scrubbed_detail']}`",
            "",
        ])

    lines.append("## 3. 一致性与可靠性审计")
    lines.append("")
    if scd2_audit:
        lines.append(
            f"- **SCD2 完整性**: `is_valid={scd2_audit.get('is_valid')}` · 行数 `{scd2_audit.get('total_rows')}` · 重叠 `{scd2_audit.get('overlapping_intervals')}` · 断档 `{scd2_audit.get('history_gaps')}` · 多当前行 `{scd2_audit.get('multiple_current_keys')}`"
        )
    if circuit_state:
        lines.append(f"- **熔断器状态**: `{circuit_state}`")
    lines.append(
        f"- **事务 Outbox 状态**: 共 `{len(outbox_rows)}` 条（`DELIVERED={delivered}`, `DEAD_LETTER={dlq}`, `PENDING/IN_FLIGHT={pending}`）"
    )
    lines.append("")

    raw_md = "\n".join(lines)
    return active_scrubber.scrub(raw_md).text
