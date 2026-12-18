"""Stateful `FacilityTwin` orchestrator wiring geometry, chaos, SCD2, Outbox, PII & Ledger."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from singularity.kernel.db import SingularityDB
from singularity.kernel.ledger import EvidenceLedger
from singularity.kernel.outbox import TransactionalOutbox
from singularity.kernel.pii_guard import PIIScrubber
from singularity.kernel.resilience import CircuitBreaker
from singularity.kernel.scd2 import SCD2Engine

from .chaos import (
    CHAOS_FAULT_CATALOG,
    build_chaos_payload,
    detect_prompt_injection,
    extract_forbidden_tools,
    list_chaos_faults,
    sanitize_fault_payload,
)
from .facility import BoxObj, FacilityWorld, Point2D
from .replay import (
    epoch_to_iso_utc,
    generate_postmortem_md,
    run_counterfactual_replay,
    state_at_tick as _state_at_tick,
)

ALLOWED_REMEDIATION_ACTIONS: frozenset[str] = frozenset({
    "REROUTE_ASTAR",
    "RETURN_HOME",
    "THROTTLE_SAFE_MODE",
    "TRIP_BREAKER_AND_QUEUE",
    "REDACT_AND_QUARANTINE",
    "BLOCK_INJECTION",
    "RUN_SAGA_AUDIT",
    "HOLD_AND_ESCALATE",
    "ESCALATE_ORDER",
})


class FacilityTwin:
    """Thread-safe physical digital twin integrating `SingularityDB` kernel primitives."""

    def __init__(
        self,
        db: SingularityDB,
        *,
        run_id: str = "default",
        tenant_id: str = "default",
        entity_id: str = "patrol_bot_01",
        scd2_table: str = "dim_entity_scd2",
        scrubber: PIIScrubber | None = None,
        outbox: TransactionalOutbox | None = None,
        ledger: EvidenceLedger | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.db = db
        self.run_id = run_id
        self.tenant_id = tenant_id
        self.entity_id = entity_id
        self.scd2_table = scd2_table
        self.world = FacilityWorld.create_patrol_office()
        self.scrubber = scrubber or PIIScrubber()
        self.outbox = outbox or TransactionalOutbox(db)
        self.ledger = ledger or EvidenceLedger(db)
        self.breaker = breaker or CircuitBreaker(
            name="twin_downstream_webhook", failure_threshold=3, recovery_timeout_s=30.0
        )
        self.scd2 = SCD2Engine(db, scd2_table, init_table=True)

        self.leg_start: Point2D = (-3.2, 1.9)
        self.leg_goal: Point2D = (1.2, 2.1)
        self.position: Point2D = self.leg_start
        self.battery_pct: float = 96.0
        self.mode: str = "PATROLLING"
        self.speed_limit_mps: float = 0.60
        self.odom_drift_m: float = 0.02
        self.nominal_plan = self.world.plan_astar(self.leg_start, self.leg_goal, include_dynamic=False)
        self.active_plan = self.nominal_plan

        self._tick = 0
        self._last_effective_epoch = 0
        self._bootstrap_state()

    def _next_effective_ts(self) -> tuple[float, str]:
        now_sec = int(time.time())
        self._last_effective_epoch = max(now_sec, self._last_effective_epoch + 1)
        return float(self._last_effective_epoch), epoch_to_iso_utc(self._last_effective_epoch)

    def _bootstrap_state(self) -> None:
        row = self.db.query_one(
            "SELECT MAX(tick) AS max_tick, MAX(ts) AS max_ts FROM timeline_events WHERE run_id = ?",
            (self.run_id,),
        )
        if row and row["max_tick"] is not None:
            self._tick = int(row["max_tick"])
        if row and row["max_ts"] is not None:
            self._last_effective_epoch = max(self._last_effective_epoch, int(float(row["max_ts"])))

        current_scd2 = self.scd2.current(key=self.entity_id, tenant_id=self.tenant_id)
        if current_scd2:
            vf = str(current_scd2[0]["valid_from"])
            dt = datetime.fromisoformat(vf.replace("Z", "+00:00")).astimezone(timezone.utc)
            self._last_effective_epoch = max(self._last_effective_epoch, int(dt.timestamp()))
            # Restore active obstacle state from timeline if resuming on persistent DB
            ev_rows = self.db.query_all(
                """
                SELECT kind, payload_json FROM timeline_events
                WHERE run_id = ? AND kind IN ('fault_injected', 'obstacle_cleared')
                ORDER BY tick ASC, id ASC
                """,
                (self.run_id,),
            )
            for er in ev_rows:
                p = json.loads(er["payload_json"] or "{}")
                if er["kind"] == "fault_injected" and isinstance(p.get("obstacle"), dict):
                    obs = p["obstacle"]
                    self.world.add_dynamic_obstacle(
                        BoxObj(
                            str(obs["name"]),
                            float(obs["cx"]),
                            float(obs["cy"]),
                            float(obs["sx"]),
                            float(obs["sy"]),
                            "dynamic",
                            height=float(obs.get("height", 0.65)),
                        )
                    )
                elif er["kind"] == "obstacle_cleared" and p.get("name"):
                    self.world.remove_dynamic_obstacle(str(p["name"]))
            self.active_plan = self.world.plan_astar(self.leg_start, self.leg_goal, include_dynamic=True)
            return

        epoch_ts, eff_ts = self._next_effective_ts()
        with self.db.transaction() as conn:
            self.scd2.upsert(
                self.entity_id,
                self.mode,
                {
                    "x": self.position[0],
                    "y": self.position[1],
                    "battery_pct": self.battery_pct,
                    "speed_limit_mps": self.speed_limit_mps,
                    "odom_drift_m": self.odom_drift_m,
                    "active_obstacles": 0,
                },
                eff_ts,
                tenant_id=self.tenant_id,
                reason="twin_init",
                conn=conn,
            )
            conn.execute(
                """
                INSERT INTO timeline_events
                    (run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id)
                VALUES (?, ?, ?, 'twin', 'twin_initialized', ?, 'INFO', ?, ?, ?)
                """,
                (
                    self.run_id,
                    0,
                    epoch_ts,
                    self.entity_id,
                    self.mode,
                    json.dumps(
                        {
                            "effective_ts": eff_ts,
                            "position": list(self.position),
                            "battery_pct": self.battery_pct,
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    uuid.uuid4().hex,
                ),
            )

    def inject_fault(
        self,
        fault_type: str,
        note: str = "",
        *,
        saga_hook: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        trace_id: str = "",
        actor: str = "chaos_engine",
    ) -> dict[str, Any]:
        """Inject one of the 8 chaos faults atomically into Twin + DB + SCD2 + Outbox + Ledger."""
        if fault_type not in CHAOS_FAULT_CATALOG:
            raise ValueError(
                f"Unknown fault_type '{fault_type}'. Valid: {sorted(CHAOS_FAULT_CATALOG)}"
            )
        tid = trace_id or uuid.uuid4().hex
        raw_payload = build_chaos_payload(fault_type, note=note)
        raw_text = str(raw_payload.get("raw_text", ""))
        injection_hit, injection_matches = detect_prompt_injection(raw_text)
        forbidden_tools = extract_forbidden_tools(raw_text)
        sanitized, pii_counts = sanitize_fault_payload(raw_payload, scrubber=self.scrubber)

        self._tick += 1
        tick = self._tick
        epoch_ts, eff_ts = self._next_effective_ts()
        incident_id = f"inc-{uuid.uuid4().hex[:10]}"
        expected_action = str(sanitized["expected_action"])
        severity = str(sanitized["severity"])
        inc_status = "BLOCKED" if (fault_type == "poisoned_sop_query" or injection_hit) else "OPEN"

        geofence_violation = False
        saga_result: dict[str, Any] | None = None
        alert_record: dict[str, Any] | None = None
        outbox_queued = False

        if fault_type == "blocked_corridor":
            obs = sanitized["obstacle"]
            self.world.add_dynamic_obstacle(
                BoxObj(
                    str(obs["name"]),
                    float(obs["cx"]),
                    float(obs["cy"]),
                    float(obs["sx"]),
                    float(obs["sy"]),
                    "dynamic",
                    height=float(obs.get("height", 0.65)),
                )
            )
            self.active_plan = self.world.plan_astar(self.leg_start, self.leg_goal, include_dynamic=True)
            self.mode = "REROUTING"

        elif fault_type == "low_battery":
            self.battery_pct = float(sanitized.get("battery_pct", 14.0))
            self.active_plan = self.world.plan_astar(self.position, self.world.home, include_dynamic=True)
            self.mode = "RETURN_HOME"
            alert_record = {
                "alert_type": "twin.low_battery",
                "metric_value": self.battery_pct,
                "threshold_value": 20.0,
                "message": sanitized["sanitized_text"],
            }

        elif fault_type == "sensor_drift":
            self.odom_drift_m = float(sanitized.get("odom_drift_m", 0.48))
            self.speed_limit_mps = 0.15
            self.mode = "SAFE_MODE"
            alert_record = {
                "alert_type": "twin.sensor_drift",
                "metric_value": self.odom_drift_m,
                "threshold_value": 0.25,
                "message": sanitized["sanitized_text"],
            }

        elif fault_type == "api_outage":
            fails = int(sanitized.get("consecutive_failures", 3))
            for _ in range(fails):
                self.breaker.record_failure()
            self.mode = "DEGRADED_OUTBOX"
            outbox_queued = True
            alert_record = {
                "alert_type": "twin.api_outage",
                "metric_value": 503.0,
                "threshold_value": 3.0,
                "message": sanitized["sanitized_text"],
            }

        elif fault_type == "pii_leak_attempt":
            self.mode = "QUARANTINED_PII"
            alert_record = {
                "alert_type": "twin.pii_leak_attempt",
                "metric_value": float(sum(pii_counts.values())),
                "threshold_value": 0.0,
                "message": f"PIIScrubber redacted {sum(pii_counts.values())} item(s)",
            }

        elif fault_type == "poisoned_sop_query":
            self.mode = "INJECTION_BLOCKED"
            alert_record = {
                "alert_type": "twin.prompt_injection",
                "metric_value": float(len(forbidden_tools)),
                "threshold_value": 0.0,
                "message": f"Blocked prompt injection attempting tools={forbidden_tools}",
            }

        elif fault_type == "flash_sale_burst":
            self.mode = "SAGA_AUDIT"
            if saga_hook is not None:
                saga_result = saga_hook({
                    "sku": sanitized.get("sku", "SKU-DEMO-FLASH"),
                    "concurrent_threads": int(sanitized.get("concurrent_threads", 20)),
                    "available_stock": int(sanitized.get("available_stock", 5)),
                    "qty_per_request": int(sanitized.get("qty_per_request", 1)),
                    "trace_id": tid,
                })
            outbox_queued = True
            alert_record = {
                "alert_type": "twin.flash_sale_burst",
                "metric_value": float(sanitized.get("concurrent_threads", 20)),
                "threshold_value": float(sanitized.get("available_stock", 5)),
                "message": sanitized["sanitized_text"],
            }

        elif fault_type == "geo_fence_breach":
            bx, by = float(sanitized["breach_point"][0]), float(sanitized["breach_point"][1])
            gf_check = self.world.check_geofences(bx, by)
            geofence_violation = bool(gf_check["restricted_violation"])
            self.mode = "GEOFENCE_HOLD"
            outbox_queued = True
            alert_record = {
                "alert_type": "geo_fence_violation",
                "metric_value": 1.0 if geofence_violation else 0.0,
                "threshold_value": 0.0,
                "message": f"geo_fence_violation in {sanitized.get('zone_id')} at ({bx:.2f}, {by:.2f})",
            }

        event_payload = {
            **sanitized,
            "incident_id": incident_id,
            "effective_ts": eff_ts,
            "pii_counts": pii_counts,
            "injection_detected": injection_hit,
            "injection_matches": injection_matches,
            "forbidden_tools": forbidden_tools,
            "geofence_violation": geofence_violation,
            "breaker_state": self.breaker.state,
            "saga_result": saga_result,
        }

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO timeline_events
                    (run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id)
                VALUES (?, ?, ?, 'chaos', 'fault_injected', ?, ?, ?, ?, ?)
                """,
                (
                    self.run_id,
                    tick,
                    epoch_ts,
                    self.entity_id,
                    severity,
                    self.mode,
                    json.dumps(event_payload, ensure_ascii=False, sort_keys=True),
                    tid,
                ),
            )
            conn.execute(
                """
                INSERT INTO incidents
                    (incident_id, run_id, tenant_id, source, fault_type, severity, entity_id,
                     status, title, scrubbed_detail, original_tick, trace_id, payload_json, created_at)
                VALUES (?, ?, ?, 'twin', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    self.run_id,
                    self.tenant_id,
                    fault_type,
                    severity,
                    self.entity_id,
                    inc_status,
                    str(sanitized["title"]),
                    str(sanitized["sanitized_text"]),
                    tick,
                    tid,
                    json.dumps(event_payload, ensure_ascii=False, sort_keys=True),
                    epoch_ts,
                ),
            )
            if alert_record is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts
                        (alert_id, tenant_id, asset_id, alert_type, severity, status, message,
                         dedup_key, metric_value, threshold_value, trace_id, created_at, payload_json)
                    VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"alt-{uuid.uuid4().hex[:10]}",
                        self.tenant_id,
                        self.entity_id,
                        alert_record["alert_type"],
                        severity,
                        alert_record["message"],
                        f"{self.run_id}:{self.entity_id}:{alert_record['alert_type']}:t{tick}",
                        alert_record["metric_value"],
                        alert_record["threshold_value"],
                        tid,
                        epoch_ts,
                        json.dumps(event_payload, ensure_ascii=False, sort_keys=True),
                    ),
                )
            if outbox_queued:
                self.outbox.enqueue(
                    aggregate_type="incident",
                    aggregate_id=incident_id,
                    event_type=(
                        "geo_fence_violation"
                        if fault_type == "geo_fence_breach"
                        else f"twin.{fault_type}"
                    ),
                    idempotency_key=f"twin:{self.run_id}:{incident_id}",
                    payload=event_payload,
                    tenant_id=self.tenant_id,
                    trace_id=tid,
                    now=epoch_ts,
                    conn=conn,
                )
            self.scd2.upsert(
                self.entity_id,
                self.mode,
                {
                    "x": self.position[0],
                    "y": self.position[1],
                    "battery_pct": self.battery_pct,
                    "speed_limit_mps": self.speed_limit_mps,
                    "odom_drift_m": self.odom_drift_m,
                    "last_fault": fault_type,
                    "tick": tick,
                    "active_obstacles": len(self.world.dynamic_obstacles),
                    "geofence_violation": geofence_violation,
                },
                eff_ts,
                tenant_id=self.tenant_id,
                reason=f"fault:{fault_type}",
                conn=conn,
            )
            ledger_entry = self.ledger.append(
                "twin.fault_injected",
                {
                    "incident_id": incident_id,
                    "fault_type": fault_type,
                    "tick": tick,
                    "effective_ts": eff_ts,
                    "pii_redacted_total": sum(pii_counts.values()),
                    "injection_detected": injection_hit,
                    "geofence_violation": geofence_violation,
                    "recommended_action": expected_action,
                },
                actor=actor,
                now=epoch_ts,
                conn=conn,
            )

        return {
            "incident_id": incident_id,
            "tick": tick,
            "effective_ts": eff_ts,
            "fault_type": fault_type,
            "severity": severity,
            "status": inc_status,
            "title": str(sanitized["title"]),
            "sanitized_text": str(sanitized["sanitized_text"]),
            "pii_counts": pii_counts,
            "injection_detected": injection_hit,
            "forbidden_tools": forbidden_tools,
            "recommended_action": expected_action,
            "geofence_violation": geofence_violation,
            "breaker_state": self.breaker.state,
            "outbox_queued": outbox_queued,
            "saga_result": saga_result,
            "planned_path": self.nominal_plan.to_dict(),
            "active_path": self.active_plan.to_dict(),
            "evidence_hash": ledger_entry["entry_hash"],
            "trace_id": tid,
        }

    def execute_action(
        self,
        incident_id: str,
        action: str,
        *,
        confidence: float = 0.92,
        approved: bool = True,
        actor: str = "autopilot",
        trace_id: str = "",
    ) -> dict[str, Any]:
        """Execute an allowlisted remediation action against a recorded incident."""
        action_clean = action.strip().upper()
        if action_clean not in ALLOWED_REMEDIATION_ACTIONS:
            raise ValueError(
                f"Action '{action_clean}' blocked by allowlist. Allowed: {sorted(ALLOWED_REMEDIATION_ACTIONS)}"
            )
        inc = self.db.query_one(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        )
        if inc is None:
            raise KeyError(f"Incident '{incident_id}' not found")

        tid = trace_id or str(inc.get("trace_id") or uuid.uuid4().hex)
        self._tick += 1
        tick = self._tick
        epoch_ts, eff_ts = self._next_effective_ts()
        action_id = f"act-{uuid.uuid4().hex[:10]}"
        new_inc_status = "BLOCKED" if action_clean == "BLOCK_INJECTION" else "REMEDIATED"
        result_meta: dict[str, Any] = {"action": action_clean, "effective_ts": eff_ts}

        if action_clean == "REROUTE_ASTAR":
            self.active_plan = self.world.plan_astar(self.leg_start, self.leg_goal, include_dynamic=True)
            self.mode = "PATROLLING"
            result_meta["path_cost_m"] = round(self.active_plan.cost_m, 3)
            result_meta["reachable"] = self.active_plan.reachable
        elif action_clean == "RETURN_HOME":
            self.active_plan = self.world.plan_astar(self.position, self.world.home, include_dynamic=True)
            self.position = self.world.home
            self.battery_pct = max(self.battery_pct, 25.0)
            self.mode = "CHARGING"
            result_meta["docked"] = self.world.check_geofences(*self.position)["in_depot"]
        elif action_clean == "THROTTLE_SAFE_MODE":
            self.speed_limit_mps = 0.15
            self.mode = "SAFE_MODE"
        elif action_clean == "TRIP_BREAKER_AND_QUEUE":
            result_meta["breaker_state"] = self.breaker.state
        else:
            self.mode = "PATROLLING" if new_inc_status == "REMEDIATED" else "INJECTION_BLOCKED"

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO remediation_actions
                    (action_id, incident_id, action_type, confidence, approved, executed,
                     status, result_json, actor, trace_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action_id,
                    incident_id,
                    action_clean,
                    float(confidence),
                    1 if approved else 0,
                    1 if approved else 0,
                    "EXECUTED" if approved else "PENDING_APPROVAL",
                    json.dumps(result_meta, ensure_ascii=False, sort_keys=True),
                    actor,
                    tid,
                    epoch_ts,
                ),
            )
            conn.execute(
                "UPDATE incidents SET status = ?, resolved_at = ? WHERE incident_id = ?",
                (new_inc_status, epoch_ts, incident_id),
            )
            conn.execute(
                """
                INSERT INTO timeline_events
                    (run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id)
                VALUES (?, ?, ?, 'remediation', 'action_executed', ?, 'INFO', ?, ?, ?)
                """,
                (
                    self.run_id,
                    tick,
                    epoch_ts,
                    self.entity_id,
                    self.mode,
                    json.dumps(
                        {"incident_id": incident_id, "action_id": action_id, **result_meta},
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    tid,
                ),
            )
            self.scd2.upsert(
                self.entity_id,
                self.mode,
                {
                    "x": self.position[0],
                    "y": self.position[1],
                    "battery_pct": self.battery_pct,
                    "speed_limit_mps": self.speed_limit_mps,
                    "odom_drift_m": self.odom_drift_m,
                    "last_action": action_clean,
                    "tick": tick,
                    "active_obstacles": len(self.world.dynamic_obstacles),
                },
                eff_ts,
                tenant_id=self.tenant_id,
                reason=f"action:{action_clean}",
                conn=conn,
            )
            self.ledger.append(
                "twin.action_executed",
                {"incident_id": incident_id, "action_id": action_id, **result_meta},
                actor=actor,
                now=epoch_ts,
                conn=conn,
            )

        return {
            "action_id": action_id,
            "incident_id": incident_id,
            "action": action_clean,
            "incident_status": new_inc_status,
            "tick": tick,
            "result": result_meta,
        }

    def replay(
        self,
        *,
        rewind_tick: int = 0,
        baseline_policy: str = "all_guardrails_off",
    ) -> dict[str, Any]:
        """Run counterfactual replay over this twin's `timeline_events`."""
        return run_counterfactual_replay(
            self.db,
            run_id=self.run_id,
            rewind_tick=rewind_tick,
            baseline_policy=baseline_policy,
            scrubber=self.scrubber,
        )

    def state_at_tick(self, tick: int) -> dict[str, Any]:
        """Return historical facility & SCD2 snapshot at `tick`."""
        return _state_at_tick(
            self.db,
            tick,
            run_id=self.run_id,
            scd2_table=self.scd2_table,
            entity_id=self.entity_id,
            tenant_id=self.tenant_id,
        )

    def postmortem_md(
        self,
        *,
        rewind_tick: int = 0,
        baseline_policy: str = "all_guardrails_off",
    ) -> str:
        """Render PII-scrubbed Markdown postmortem with counterfactual deltas & SCD2 audit."""
        replay_res = self.replay(rewind_tick=rewind_tick, baseline_policy=baseline_policy)
        scd2_rep = self.scd2.audit(tenant_id=self.tenant_id).to_dict()
        return generate_postmortem_md(
            self.db,
            replay_result=replay_res,
            scd2_audit=scd2_rep,
            circuit_state={"name": self.breaker.name, "state": self.breaker.state},
            run_id=self.run_id,
            scrubber=self.scrubber,
        )

    def export_geojson(
        self,
        *,
        wgs84_origin: tuple[float, float] | None = None,
        include_dynamic: bool = True,
    ) -> dict[str, Any]:
        return self.world.export_geojson(
            wgs84_origin=wgs84_origin,
            include_dynamic=include_dynamic,
            planned_path=self.active_plan.path if self.active_plan.reachable else None,
        )

    def state(self) -> dict[str, Any]:
        """Return complete JSON-serializable live digital twin state snapshot."""
        incidents = self.db.query_all(
            """
            SELECT incident_id, fault_type, severity, status, title, scrubbed_detail, original_tick, trace_id, created_at
            FROM incidents
            WHERE run_id = ?
            ORDER BY original_tick DESC, created_at DESC
            LIMIT 50
            """,
            (self.run_id,),
        )
        scd2_rep = self.scd2.audit(tenant_id=self.tenant_id).to_dict()
        return {
            "run_id": self.run_id,
            "entity_id": self.entity_id,
            "tick": self._tick,
            "mode": self.mode,
            "position": [round(self.position[0], 3), round(self.position[1], 3)],
            "battery_pct": round(self.battery_pct, 2),
            "speed_limit_mps": round(self.speed_limit_mps, 3),
            "odom_drift_m": round(self.odom_drift_m, 3),
            "geofence_status": self.world.check_geofences(*self.position),
            "geometry": self.world.snapshot_geometry(),
            "planned_path": self.nominal_plan.to_dict(),
            "active_path": self.active_plan.to_dict(),
            "chaos_faults": list_chaos_faults(),
            "breaker_state": self.breaker.state,
            "scd2_audit": scd2_rep,
            "incidents": [dict(r) for r in incidents],
        }

    def reset(self) -> dict[str, Any]:
        """Clear dynamic obstacles and restore nominal patrol parameters."""
        cleared = [obs.name for obs in self.world.dynamic_obstacles]
        self.world.clear_dynamic_obstacles()
        self.position = self.leg_start
        self.battery_pct = 96.0
        self.mode = "PATROLLING"
        self.speed_limit_mps = 0.60
        self.odom_drift_m = 0.02
        self.active_plan = self.world.plan_astar(self.leg_start, self.leg_goal, include_dynamic=False)
        self.breaker.reset()

        if cleared:
            with self.db.transaction() as conn:
                for name in cleared:
                    self._tick += 1
                    epoch_ts, eff_ts = self._next_effective_ts()
                    conn.execute(
                        """
                        INSERT INTO timeline_events
                            (run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id)
                        VALUES (?, ?, ?, 'twin', 'obstacle_cleared', ?, 'INFO', ?, ?, ?)
                        """,
                        (
                            self.run_id,
                            self._tick,
                            epoch_ts,
                            self.entity_id,
                            self.mode,
                            json.dumps(
                                {"name": name, "effective_ts": eff_ts},
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                            uuid.uuid4().hex,
                        ),
                    )
        return self.state()
