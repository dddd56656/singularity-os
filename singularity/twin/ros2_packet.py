"""ROS 2 `patrol_bot` payload normalizer, DB ingester & mission regression diff.

Converts live `patrol_interfaces/msg/RobotStatus` + `VisionDetection` payloads and
`ros2_ws/run_mock_demo.py --json` reports into unified `singularity-os` records
compatible with `timeline_events`, `alerts`, and `incidents` in `SingularityDB`.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

_EVENT_TIME_RE = re.compile(r"^t=([0-9]+(?:\.[0-9]+)?)s:(.+)$")
_EXPECTED_BEACONS_DEFAULT: tuple[str, ...] = ("red", "green", "yellow", "blue")


def _extract_section(report: dict[str, Any], key: str) -> dict[str, Any]:
    val = report.get(key)
    return dict(val) if isinstance(val, dict) else {}


def _safety_ok(safety: dict[str, Any]) -> bool:
    if not safety:
        return False
    return bool(
        safety.get("mux_winner_all_active") == "teleop"
        and safety.get("timeout_stopped")
        and safety.get("forward_blocked_on_obstacle")
        and safety.get("reverse_allowed_when_blocked")
    )


def _visual_ok(visual: dict[str, Any]) -> bool:
    if not visual:
        return False
    return bool(visual.get("converged") and visual.get("target_loss_stopped"))


def normalize_ros2_status(
    status_msg: dict[str, Any],
    detection_msg: dict[str, Any] | None = None,
    *,
    run_id: str = "default",
    tenant_id: str = "default",
    source: str = "ros2",
    entity_id: str = "patrol_bot_01",
    tick: int = 0,
    ts: float | None = None,
    sim_time_sec: float | None = None,
    trace_id: str = "",
) -> dict[str, Any]:
    """Normalize a single ROS 2 `RobotStatus` (+ optional `VisionDetection`) snapshot."""
    now = float(time.time() if ts is None else ts)
    tid = trace_id or uuid.uuid4().hex
    mode = str(status_msg.get("mode", "unknown"))
    battery_pct = status_msg.get("battery_percent")
    battery_val = float(battery_pct) if battery_pct is not None else None
    estop = bool(status_msg.get("estop_active", False))
    blocked = bool(status_msg.get("obstacle_blocked", False))
    min_dist_raw = status_msg.get("min_obstacle_dist")
    min_dist = float(min_dist_raw) if min_dist_raw is not None else None
    lin_vel = float(status_msg.get("linear_velocity", 0.0))
    ang_vel = float(status_msg.get("angular_velocity", 0.0))
    wp_idx = int(status_msg.get("current_waypoint_index", -1))
    active_target = str(status_msg.get("active_target", ""))

    base_payload: dict[str, Any] = {
        "mode": mode,
        "battery_voltage": float(status_msg.get("battery_voltage", 0.0)),
        "battery_percent": battery_val,
        "buzzer_on": bool(status_msg.get("buzzer_on", False)),
        "led_on": bool(status_msg.get("led_on", False)),
        "estop_active": estop,
        "obstacle_blocked": blocked,
        "min_obstacle_dist": min_dist,
        "linear_velocity": lin_vel,
        "angular_velocity": ang_vel,
        "current_waypoint_index": wp_idx,
        "active_target": active_target,
        "sim_time_sec": sim_time_sec,
    }

    timeline_events: list[dict[str, Any]] = [
        {
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.robot_status",
            "entity_id": entity_id,
            "severity": "CRITICAL" if estop else ("WARN" if blocked else "INFO"),
            "state": mode.upper(),
            "payload": base_payload,
            "trace_id": tid,
        }
    ]
    alerts: list[dict[str, Any]] = []
    incidents: list[dict[str, Any]] = []

    def _add_alert_and_incident(
        *,
        alert_type: str,
        fault_type: str,
        severity: str,
        title: str,
        message: str,
        metric_value: float | None = None,
        threshold_value: float | None = None,
        open_incident: bool = True,
        extra: dict[str, Any] | None = None,
    ) -> None:
        payload = dict(base_payload)
        if extra:
            payload.update(extra)
        dedup_key = f"{run_id}:{entity_id}:{alert_type}:t{tick}"
        alerts.append({
            "alert_id": f"alt-{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "asset_id": entity_id,
            "alert_type": alert_type,
            "severity": severity,
            "status": "OPEN",
            "message": message,
            "dedup_key": dedup_key,
            "metric_value": metric_value,
            "threshold_value": threshold_value,
            "trace_id": tid,
            "created_at": now,
            "payload": payload,
        })
        if open_incident:
            incidents.append({
                "incident_id": f"inc-{uuid.uuid4().hex[:10]}",
                "run_id": run_id,
                "tenant_id": tenant_id,
                "source": source,
                "fault_type": fault_type,
                "severity": severity,
                "entity_id": entity_id,
                "status": "OPEN",
                "title": title,
                "scrubbed_detail": message,
                "original_tick": int(tick),
                "trace_id": tid,
                "payload": payload,
                "created_at": now,
            })

    if estop:
        msg = f"ROS 2 RobotStatus E-STOP active on {entity_id} (mode={mode})"
        timeline_events.append({
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.estop_active",
            "entity_id": entity_id,
            "severity": "CRITICAL",
            "state": "EMERGENCY_STOP",
            "payload": base_payload,
            "trace_id": tid,
        })
        _add_alert_and_incident(
            alert_type="ros2.estop_active",
            fault_type="estop_active",
            severity="CRITICAL",
            title=f"{entity_id} 触发急停 (E-STOP)",
            message=msg,
        )

    if blocked:
        dist_val = min_dist if min_dist is not None else 0.0
        msg = f"ROS 2 obstacle blocked forward sector at {dist_val:.3f}m (mode={mode})"
        timeline_events.append({
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.obstacle_blocked",
            "entity_id": entity_id,
            "severity": "HIGH",
            "state": "BLOCKED",
            "payload": base_payload,
            "trace_id": tid,
        })
        _add_alert_and_incident(
            alert_type="ros2.obstacle_blocked",
            fault_type="blocked_corridor",
            severity="HIGH",
            title=f"{entity_id} 前向障碍阻断 ({dist_val:.2f}m)",
            message=msg,
            metric_value=dist_val,
            threshold_value=0.20,
        )
    elif min_dist is not None and 0.0 <= min_dist < 0.20:
        _add_alert_and_incident(
            alert_type="ros2.clearance_critical",
            fault_type="blocked_corridor",
            severity="WARN",
            title=f"{entity_id} 安全净空不足 ({min_dist:.2f}m)",
            message=f"Forward obstacle clearance {min_dist:.3f}m below 0.20m E-stop margin",
            metric_value=min_dist,
            threshold_value=0.20,
            open_incident=False,
        )

    if battery_val is not None and battery_val < 20.0:
        sev = "CRITICAL" if battery_val < 10.0 else "HIGH"
        msg = f"ROS 2 low battery {battery_val:.1f}% (< 20.0% return-home threshold)"
        timeline_events.append({
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.low_battery",
            "entity_id": entity_id,
            "severity": sev,
            "state": "LOW_BATTERY",
            "payload": base_payload,
            "trace_id": tid,
        })
        _add_alert_and_incident(
            alert_type="ros2.low_battery",
            fault_type="low_battery",
            severity=sev,
            title=f"{entity_id} 低电量告警 ({battery_val:.1f}%)",
            message=msg,
            metric_value=battery_val,
            threshold_value=20.0,
        )

    if mode.lower() == "error":
        msg = f"ROS 2 node reported ERROR mode on {entity_id}"
        timeline_events.append({
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.mode_error",
            "entity_id": entity_id,
            "severity": "CRITICAL",
            "state": "ERROR",
            "payload": base_payload,
            "trace_id": tid,
        })
        _add_alert_and_incident(
            alert_type="ros2.mode_error",
            fault_type="sensor_drift",
            severity="CRITICAL",
            title=f"{entity_id} 进入 ERROR 异常状态",
            message=msg,
        )

    if detection_msg is not None and bool(detection_msg.get("detected", False)):
        det_type = str(detection_msg.get("detection_type", "color"))
        label = str(detection_msg.get("label", ""))
        conf = float(detection_msg.get("confidence", 0.0))
        det_payload = {
            "detected": True,
            "detection_type": det_type,
            "label": label,
            "confidence": round(conf, 4),
            "center_x_norm": float(detection_msg.get("center_x_norm", 0.0)),
            "center_y_norm": float(detection_msg.get("center_y_norm", 0.0)),
            "area_ratio": float(detection_msg.get("area_ratio", 0.0)),
            "bbox": [
                int(detection_msg.get("bbox_x", 0)),
                int(detection_msg.get("bbox_y", 0)),
                int(detection_msg.get("bbox_w", 0)),
                int(detection_msg.get("bbox_h", 0)),
            ],
            "image_size": [
                int(detection_msg.get("image_width", 0)),
                int(detection_msg.get("image_height", 0)),
            ],
            "sim_time_sec": sim_time_sec,
        }
        timeline_events.append({
            "run_id": run_id,
            "tick": int(tick),
            "ts": now,
            "source": source,
            "kind": "ros2.vision_detection",
            "entity_id": entity_id,
            "severity": "INFO",
            "state": f"DETECTED:{label.upper()}" if label else "DETECTED",
            "payload": det_payload,
            "trace_id": tid,
        })

    return {
        "run_id": run_id,
        "entity_id": entity_id,
        "trace_id": tid,
        "timeline_events": timeline_events,
        "alerts": alerts,
        "incidents": incidents,
    }


def normalize_mock_demo_report(
    report: dict[str, Any],
    *,
    run_id: str = "default",
    tenant_id: str = "default",
    mission_id: str = "",
    entity_id: str = "patrol_bot_01",
    base_tick: int = 0,
    ts: float | None = None,
    trace_id: str = "",
) -> dict[str, Any]:
    """Normalize a `patrol-bot-ros2` `run_mock_demo.py --json` report payload."""
    if "patrol_mission" not in report or not isinstance(report["patrol_mission"], dict):
        raise ValueError("Invalid patrol_bot mock report: missing 'patrol_mission' dict")

    now = float(time.time() if ts is None else ts)
    tid = trace_id or uuid.uuid4().hex
    mid = mission_id or f"msn-{uuid.uuid4().hex[:10]}"
    p = _extract_section(report, "patrol_mission")
    s = _extract_section(report, "safety_watchdog")
    v = _extract_section(report, "visual_servoing")
    overall_pass = bool(report.get("overall_pass", False))

    timeline_events: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    incidents: list[dict[str, Any]] = []
    tick = int(base_tick)

    def _emit_alert_incident(
        *,
        alert_type: str,
        fault_type: str,
        severity: str,
        title: str,
        message: str,
        metric_value: float | None = None,
        threshold_value: float | None = None,
        open_incident: bool = True,
        payload: dict[str, Any] | None = None,
    ) -> None:
        alerts.append({
            "alert_id": f"alt-{uuid.uuid4().hex[:10]}",
            "tenant_id": tenant_id,
            "asset_id": entity_id,
            "alert_type": alert_type,
            "severity": severity,
            "status": "OPEN",
            "message": message,
            "dedup_key": f"{run_id}:{mid}:{alert_type}",
            "metric_value": metric_value,
            "threshold_value": threshold_value,
            "trace_id": tid,
            "created_at": now,
            "payload": dict(payload or {}),
        })
        if open_incident:
            incidents.append({
                "incident_id": f"inc-{uuid.uuid4().hex[:10]}",
                "run_id": run_id,
                "tenant_id": tenant_id,
                "source": "patrol_bot_mock",
                "fault_type": fault_type,
                "severity": severity,
                "entity_id": entity_id,
                "status": "OPEN",
                "title": title,
                "scrubbed_detail": message,
                "original_tick": tick,
                "trace_id": tid,
                "payload": dict(payload or {}),
                "created_at": now,
            })

    raw_events = p.get("events_full") or p.get("events_tail") or []
    for raw in raw_events:
        raw_str = str(raw)
        sim_t: float | None = None
        body = raw_str
        m = _EVENT_TIME_RE.match(raw_str)
        if m:
            sim_t = float(m.group(1))
            body = m.group(2)

        sev = "INFO"
        kind = "patrol.fsm_transition"
        if body.startswith("ERROR"):
            sev = "CRITICAL"
            kind = "patrol.mission_error"
        elif "retry_wp_" in body:
            sev = "WARN"
            kind = "patrol.inspection_retry"
        elif "mission_complete" in body or "returned_home" in body:
            kind = "patrol.mission_completed"
        elif "arrived_wp_" in body:
            kind = "patrol.waypoint_arrived"
        elif "advance_wp_" in body:
            kind = "patrol.waypoint_advance"

        timeline_events.append({
            "run_id": run_id,
            "tick": tick,
            "ts": now,
            "source": "patrol_bot_mock",
            "kind": kind,
            "entity_id": entity_id,
            "severity": sev,
            "state": str(p.get("final_state", "UNKNOWN")),
            "payload": {"mission_id": mid, "sim_time_sec": sim_t, "raw_event": raw_str},
            "trace_id": tid,
        })
        tick += 1

    expected = list(p.get("expected_beacons", _EXPECTED_BEACONS_DEFAULT))
    detected = list(p.get("detected_beacons", []))
    missing = [b for b in expected if b not in detected]
    if missing:
        _emit_alert_incident(
            alert_type="patrol.beacon_missing",
            fault_type="sensor_drift",
            severity="CRITICAL",
            title=f"巡检任务 {mid} 漏检色标: {', '.join(missing)}",
            message=f"Missing expected beacons {missing}; detected={detected}",
            metric_value=float(len(detected)),
            threshold_value=float(len(expected)),
            payload={"mission_id": mid, "missing": missing, "detected": detected},
        )

    collisions = int(p.get("collisions", 0))
    if collisions > 0:
        _emit_alert_incident(
            alert_type="patrol.collision",
            fault_type="blocked_corridor",
            severity="CRITICAL",
            title=f"巡检任务 {mid} 发生 {collisions} 次碰撞",
            message=f"Detected {collisions} collision step(s) (clearance < robot_radius 0.14m)",
            metric_value=float(collisions),
            threshold_value=0.0,
            payload={"mission_id": mid, "collisions": collisions},
        )

    min_clearance = float(p.get("min_clearance_m", 1.0))
    if min_clearance < 0.20:
        _emit_alert_incident(
            alert_type="patrol.clearance_critical",
            fault_type="blocked_corridor",
            severity="CRITICAL",
            title=f"巡检净空低于急停阈值 ({min_clearance:.3f}m)",
            message=f"Critical min clearance {min_clearance:.3f}m (< 0.20m margin)",
            metric_value=min_clearance,
            threshold_value=0.20,
            open_incident=collisions == 0,
            payload={"mission_id": mid, "min_clearance_m": min_clearance},
        )
    elif min_clearance < 0.30:
        _emit_alert_incident(
            alert_type="patrol.clearance_low",
            fault_type="blocked_corridor",
            severity="WARN",
            title=f"巡检净空偏紧 ({min_clearance:.3f}m)",
            message=f"Tight min clearance {min_clearance:.3f}m (< 0.30m caution margin)",
            metric_value=min_clearance,
            threshold_value=0.30,
            open_incident=False,
            payload={"mission_id": mid, "min_clearance_m": min_clearance},
        )

    home_err = float(p.get("home_error_m", 0.0))
    if home_err > 0.35:
        _emit_alert_incident(
            alert_type="patrol.home_error_high",
            fault_type="sensor_drift",
            severity="WARN",
            title=f"返航定位误差超标 ({home_err:.3f}m)",
            message=f"Return-home error {home_err:.3f}m exceeds 0.35m threshold",
            metric_value=home_err,
            threshold_value=0.35,
            open_incident=False,
            payload={"mission_id": mid, "home_error_m": home_err},
        )

    safety_pass = _safety_ok(s)
    if not safety_pass:
        _emit_alert_incident(
            alert_type="patrol.watchdog_fail",
            fault_type="blocked_corridor",
            severity="CRITICAL",
            title="安全看门狗验收失败",
            message=f"Safety watchdog gate failed: {s}",
            payload={"mission_id": mid, "safety_watchdog": s},
        )

    visual_pass = _visual_ok(v)
    if not visual_pass:
        _emit_alert_incident(
            alert_type="patrol.visual_servo_fail",
            fault_type="sensor_drift",
            severity="CRITICAL",
            title="视觉伺服收敛/丢标急停验收失败",
            message=f"Visual servoing gate failed: {v}",
            payload={"mission_id": mid, "visual_servoing": v},
        )

    completed = bool(p.get("completed", False))
    if not completed:
        _emit_alert_incident(
            alert_type="patrol.mission_incomplete",
            fault_type="low_battery",
            severity="CRITICAL",
            title=f"巡检任务 {mid} 未完成 (state={p.get('final_state', 'UNKNOWN')})",
            message=f"Mission incomplete in final_state={p.get('final_state', 'UNKNOWN')}",
            payload={"mission_id": mid, "final_state": p.get("final_state", "UNKNOWN")},
        )

    summary = {
        "mission_id": mid,
        "overall_pass": overall_pass,
        "completed": completed,
        "final_state": str(p.get("final_state", "UNKNOWN")),
        "waypoints_visited": int(p.get("waypoints_visited", 0)),
        "waypoints_total": int(p.get("waypoints_total", 0)),
        "detected_beacons": detected,
        "expected_beacons": expected,
        "all_beacons_detected": len(missing) == 0,
        "total_distance_m": round(float(p.get("total_distance_m", 0.0)), 3),
        "sim_elapsed_sec": round(float(p.get("sim_elapsed_sec", 0.0)), 2),
        "home_error_m": round(home_err, 3),
        "min_clearance_m": round(min_clearance, 3),
        "min_front_lidar_m": round(float(p.get("min_front_lidar_m", 0.0)), 3),
        "collisions": collisions,
        "safety_watchdog_pass": safety_pass,
        "visual_servo_pass": visual_pass,
        "camera_frames_processed": int(p.get("camera_frames_processed", 0)),
        "final_pose": dict(p.get("final_pose") or {}),
    }

    timeline_events.append({
        "run_id": run_id,
        "tick": tick,
        "ts": now,
        "source": "patrol_bot_mock",
        "kind": "patrol.mission_summary",
        "entity_id": entity_id,
        "severity": "INFO" if overall_pass else "CRITICAL",
        "state": "PASS" if overall_pass else "FAIL",
        "payload": summary,
        "trace_id": tid,
    })

    return {
        "mission_id": mid,
        "run_id": run_id,
        "entity_id": entity_id,
        "trace_id": tid,
        "summary": summary,
        "timeline_events": timeline_events,
        "alerts": alerts,
        "incidents": incidents,
    }


def ingest_ros2_packet_to_db(db: Any, packet: dict[str, Any]) -> dict[str, int]:
    """Persist normalized `timeline_events`, `alerts`, and `incidents` into `SingularityDB`."""
    ev_count = 0
    alt_count = 0
    inc_count = 0
    with db.transaction() as conn:
        for ev in packet.get("timeline_events", []):
            conn.execute(
                """
                INSERT INTO timeline_events
                    (run_id, tick, ts, source, kind, entity_id, severity, state, payload_json, trace_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(ev.get("run_id", "default")),
                    int(ev.get("tick", 0)),
                    float(ev.get("ts", time.time())),
                    str(ev.get("source", "ros2")),
                    str(ev.get("kind", "ros2.event")),
                    ev.get("entity_id"),
                    str(ev.get("severity", "INFO")),
                    ev.get("state"),
                    json.dumps(ev.get("payload", {}), ensure_ascii=False, sort_keys=True),
                    ev.get("trace_id"),
                ),
            )
            ev_count += 1

        for alt in packet.get("alerts", []):
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO alerts
                    (alert_id, tenant_id, asset_id, alert_type, severity, status, message,
                     dedup_key, metric_value, threshold_value, trace_id, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(alt["alert_id"]),
                    str(alt.get("tenant_id", "default")),
                    str(alt.get("asset_id", "patrol_bot_01")),
                    str(alt["alert_type"]),
                    str(alt.get("severity", "WARN")),
                    str(alt.get("status", "OPEN")),
                    str(alt.get("message", "")),
                    alt.get("dedup_key"),
                    alt.get("metric_value"),
                    alt.get("threshold_value"),
                    alt.get("trace_id"),
                    float(alt.get("created_at", time.time())),
                    json.dumps(alt.get("payload", {}), ensure_ascii=False, sort_keys=True),
                ),
            )
            alt_count += cur.rowcount

        for inc in packet.get("incidents", []):
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO incidents
                    (incident_id, run_id, tenant_id, source, fault_type, severity, entity_id,
                     status, title, scrubbed_detail, original_tick, trace_id, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(inc["incident_id"]),
                    str(inc.get("run_id", "default")),
                    str(inc.get("tenant_id", "default")),
                    str(inc.get("source", "ros2")),
                    str(inc["fault_type"]),
                    str(inc.get("severity", "WARN")),
                    inc.get("entity_id"),
                    str(inc.get("status", "OPEN")),
                    str(inc.get("title", "")),
                    str(inc.get("scrubbed_detail", "")),
                    inc.get("original_tick"),
                    inc.get("trace_id"),
                    json.dumps(inc.get("payload", {}), ensure_ascii=False, sort_keys=True),
                    float(inc.get("created_at", time.time())),
                ),
            )
            inc_count += cur.rowcount

    return {
        "timeline_events_inserted": ev_count,
        "alerts_inserted": alt_count,
        "incidents_inserted": inc_count,
    }


def _flatten_mission_report(data: dict[str, Any]) -> dict[str, Any]:
    if "patrol_mission" in data and isinstance(data["patrol_mission"], dict):
        p = data["patrol_mission"]
        s = _extract_section(data, "safety_watchdog")
        v = _extract_section(data, "visual_servoing")
        return {
            "overall_pass": bool(data.get("overall_pass", False)),
            "completed": bool(p.get("completed", False)),
            "waypoints_visited": int(p.get("waypoints_visited", 0)),
            "waypoints_total": int(p.get("waypoints_total", 0)),
            "detected_beacons": list(p.get("detected_beacons", [])),
            "collisions": int(p.get("collisions", 0)),
            "min_clearance_m": float(p.get("min_clearance_m", 0.0)),
            "min_front_lidar_m": float(p.get("min_front_lidar_m", 0.0)),
            "home_error_m": float(p.get("home_error_m", 0.0)),
            "total_distance_m": float(p.get("total_distance_m", 0.0)),
            "sim_elapsed_sec": float(p.get("sim_elapsed_sec", 0.0)),
            "safety_watchdog_pass": _safety_ok(s),
            "visual_servo_pass": _visual_ok(v),
        }
    return {
        "overall_pass": bool(data.get("overall_pass", False)),
        "completed": bool(data.get("completed", False)),
        "waypoints_visited": int(data.get("waypoints_visited", 0)),
        "waypoints_total": int(data.get("waypoints_total", 0)),
        "detected_beacons": list(data.get("detected_beacons", [])),
        "collisions": int(data.get("collisions", 0)),
        "min_clearance_m": float(data.get("min_clearance_m", 0.0)),
        "min_front_lidar_m": float(data.get("min_front_lidar_m", 0.0)),
        "home_error_m": float(data.get("home_error_m", 0.0)),
        "total_distance_m": float(data.get("total_distance_m", 0.0)),
        "sim_elapsed_sec": float(data.get("sim_elapsed_sec", 0.0)),
        "safety_watchdog_pass": bool(data.get("safety_watchdog_pass", _safety_ok(_extract_section(data, "safety_watchdog")))),
        "visual_servo_pass": bool(data.get("visual_servo_pass", _visual_ok(_extract_section(data, "visual_servoing")))),
    }


def _delta_status(
    delta: float,
    *,
    higher_is_better: bool,
    warn_threshold: float,
    reg_threshold: float,
    improve_threshold: float,
) -> str:
    signed = delta if higher_is_better else -delta
    if signed <= -abs(reg_threshold):
        return "REGRESSION"
    if signed <= -abs(warn_threshold):
        return "WARN"
    if signed >= abs(improve_threshold):
        return "IMPROVED"
    return "PASS"


def compare_mission_runs(
    baseline_report: dict[str, Any],
    target_report: dict[str, Any],
) -> dict[str, Any]:
    """Compute run-to-run regression diff between two `patrol_bot` mission reports."""
    base = _flatten_mission_report(baseline_report)
    tgt = _flatten_mission_report(target_report)

    def _bool_metric(key: str, label: str, b: bool, t: bool) -> dict[str, Any]:
        if b and not t:
            status = "REGRESSION"
            delta = "REGRESSED"
        elif not b and t:
            status = "IMPROVED"
            delta = "RECOVERED"
        else:
            status = "PASS"
            delta = "UNCHANGED"
        return {"key": key, "label": label, "baseline": b, "target": t, "delta": delta, "status": status}

    col_delta = tgt["collisions"] - base["collisions"]
    wp_delta = tgt["waypoints_visited"] - base["waypoints_visited"]
    b_beacons = len(base["detected_beacons"])
    t_beacons = len(tgt["detected_beacons"])
    beacon_delta = t_beacons - b_beacons
    clr_delta = round(tgt["min_clearance_m"] - base["min_clearance_m"], 3)
    lidar_delta = round(tgt["min_front_lidar_m"] - base["min_front_lidar_m"], 3)
    home_delta = round(tgt["home_error_m"] - base["home_error_m"], 3)
    dist_delta = round(tgt["total_distance_m"] - base["total_distance_m"], 3)
    dist_pct = round((dist_delta / base["total_distance_m"]) * 100.0, 2) if base["total_distance_m"] > 0 else 0.0
    time_delta = round(tgt["sim_elapsed_sec"] - base["sim_elapsed_sec"], 2)
    time_pct = round((time_delta / base["sim_elapsed_sec"]) * 100.0, 2) if base["sim_elapsed_sec"] > 0 else 0.0

    metrics: list[dict[str, Any]] = [
        _bool_metric("overall_pass", "总体验收 (overall_pass)", base["overall_pass"], tgt["overall_pass"]),
        _bool_metric("safety_watchdog_pass", "安全看门狗 (watchdog)", base["safety_watchdog_pass"], tgt["safety_watchdog_pass"]),
        _bool_metric("visual_servo_pass", "视觉伺服 (visual_servo)", base["visual_servo_pass"], tgt["visual_servo_pass"]),
        {
            "key": "collisions",
            "label": "碰撞步数 (collisions)",
            "baseline": base["collisions"],
            "target": tgt["collisions"],
            "delta": col_delta,
            "status": _delta_status(float(col_delta), higher_is_better=False, warn_threshold=1.0, reg_threshold=1.0, improve_threshold=1.0),
        },
        {
            "key": "waypoints_visited",
            "label": "航点覆盖 (waypoints)",
            "baseline": base["waypoints_visited"],
            "target": tgt["waypoints_visited"],
            "delta": wp_delta,
            "status": _delta_status(float(wp_delta), higher_is_better=True, warn_threshold=1.0, reg_threshold=1.0, improve_threshold=1.0),
        },
        {
            "key": "beacons_detected",
            "label": "色标覆盖 (beacons)",
            "baseline": b_beacons,
            "target": t_beacons,
            "delta": beacon_delta,
            "status": _delta_status(float(beacon_delta), higher_is_better=True, warn_threshold=1.0, reg_threshold=1.0, improve_threshold=1.0),
        },
        {
            "key": "min_clearance_m",
            "label": "最小障碍净空 (m)",
            "baseline": round(base["min_clearance_m"], 3),
            "target": round(tgt["min_clearance_m"], 3),
            "delta": clr_delta,
            "status": _delta_status(clr_delta, higher_is_better=True, warn_threshold=0.05, reg_threshold=0.10, improve_threshold=0.05),
        },
        {
            "key": "min_front_lidar_m",
            "label": "最小前向雷达距离 (m)",
            "baseline": round(base["min_front_lidar_m"], 3),
            "target": round(tgt["min_front_lidar_m"], 3),
            "delta": lidar_delta,
            "status": _delta_status(lidar_delta, higher_is_better=True, warn_threshold=0.05, reg_threshold=0.10, improve_threshold=0.05),
        },
        {
            "key": "home_error_m",
            "label": "返航定位误差 (m)",
            "baseline": round(base["home_error_m"], 3),
            "target": round(tgt["home_error_m"], 3),
            "delta": home_delta,
            "status": _delta_status(home_delta, higher_is_better=False, warn_threshold=0.08, reg_threshold=0.20, improve_threshold=0.05),
        },
        {
            "key": "total_distance_m",
            "label": "总行驶里程 (m)",
            "baseline": round(base["total_distance_m"], 3),
            "target": round(tgt["total_distance_m"], 3),
            "delta": dist_delta,
            "delta_pct": dist_pct,
            "status": _delta_status(dist_delta, higher_is_better=False, warn_threshold=1.5, reg_threshold=4.0, improve_threshold=0.5),
        },
        {
            "key": "sim_elapsed_sec",
            "label": "仿真耗时 (s)",
            "baseline": round(base["sim_elapsed_sec"], 2),
            "target": round(tgt["sim_elapsed_sec"], 2),
            "delta": time_delta,
            "delta_pct": time_pct,
            "status": _delta_status(time_delta, higher_is_better=False, warn_threshold=5.0, reg_threshold=15.0, improve_threshold=3.0),
        },
    ]

    regressions = [m["key"] for m in metrics if m["status"] == "REGRESSION"]
    warnings = [m["key"] for m in metrics if m["status"] == "WARN"]
    improvements = [m["key"] for m in metrics if m["status"] == "IMPROVED"]
    if regressions:
        overall_status = "REGRESSION"
    elif warnings:
        overall_status = "WARN"
    elif improvements:
        overall_status = "IMPROVED"
    else:
        overall_status = "PASS"

    return {
        "overall_status": overall_status,
        "has_regression": bool(regressions),
        "regressions": regressions,
        "warnings": warnings,
        "improvements": improvements,
        "metrics": metrics,
    }
