"""Optional-rclpy ROS 2 edge bridge & HMAC-SHA256 packet exporter for singularity-os.

Imports cleanly on pure-Python hosts without ROS 2 (`rclpy`) or `singularity` installed.
Supports two workflows:
  1. Offline / CI / Edge CLI: convert `ros2_ws/run_mock_demo.py --json` reports into
     HMAC-SHA256 (or Feishu v2) signed `singularity-os` telemetry & webhook envelopes.
  2. Live ROS 2 node (`SingularityROS2BridgeNode`): subscribe to `/odom`, `/scan`,
     `/robot_status`, and `/vision/detection`, emitting signed packets compatible with
     `singularity/twin/ros2_packet.py` and `singularity/lakehouse/pipeline.py`.

Wire signing format matches `singularity/kernel/crypto_auth.py` and
`embodied-patrol-suite/patrol_ops_bridge/webhook_dispatcher.py`:
    HMAC-SHA256 hex over ``f"{timestamp}.{nonce}.".encode("utf-8") + raw_body``
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request
import uuid

# Optional ROS 2 dependencies (absent on headless Windows/Linux pure-Python hosts).
try:
    import rclpy  # type: ignore[import-not-found]
    from rclpy.node import Node  # type: ignore[import-not-found]

    HAS_RCLPY = True
except Exception:
    rclpy = None
    Node = object  # type: ignore[assignment,misc]
    HAS_RCLPY = False

# Optional singularity.kernel reuse (falls back to byte-identical pure-stdlib logic).
try:
    from singularity.kernel.crypto_auth import (  # type: ignore[import-not-found]
        sign_feishu_bot_v2 as _kernel_sign_feishu_bot_v2,
        sign_hmac_webhook as _kernel_sign_hmac_webhook,
        verify_feishu_bot_v2 as _kernel_verify_feishu_bot_v2,
        verify_hmac_webhook as _kernel_verify_hmac_webhook,
    )

    HAS_SINGULARITY_KERNEL = True
except Exception:
    _kernel_sign_feishu_bot_v2 = None
    _kernel_sign_hmac_webhook = None
    _kernel_verify_feishu_bot_v2 = None
    _kernel_verify_hmac_webhook = None
    HAS_SINGULARITY_KERNEL = False

SCHEMA_VERSION = "1.0"
DEFAULT_ORIGIN_LAT = 30.5928
DEFAULT_ORIGIN_LON = 114.3055
DEFAULT_ROUTE_ID = "PATROL-OFFICE"
LOW_BATTERY_PCT = 20.0
EARTH_METERS_PER_DEG_LAT = 111_320.0


def _clean_float(value: Any, default: float = 0.0) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if math.isfinite(num) else default


def _quaternion_to_yaw(x: float, y: float, z: float, w: float) -> float:
    siny_cosp = 2.0 * (w * z + x * y)
    cosy_cosp = 1.0 - 2.0 * (y * y + z * z)
    return math.atan2(siny_cosp, cosy_cosp)


def _stamp_to_epoch(header: Any) -> float | None:
    if header is None:
        return None
    stamp = getattr(header, "stamp", None)
    if stamp is None:
        return None
    sec = getattr(stamp, "sec", None)
    nanosec = getattr(stamp, "nanosec", 0)
    if sec is None:
        return None
    ts = _clean_float(sec) + _clean_float(nanosec) * 1e-9
    return ts if ts > 0.0 else None


def local_xy_to_latlon(
    x_m: float,
    y_m: float,
    *,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
) -> tuple[float, float]:
    """Project local indoor meters `(x, y)` onto a WGS84 anchor for GIS compatibility."""
    d_lat = y_m / EARTH_METERS_PER_DEG_LAT
    cos_lat = max(0.01, math.cos(math.radians(origin_lat)))
    d_lon = x_m / (EARTH_METERS_PER_DEG_LAT * cos_lat)
    return round(origin_lat + d_lat, 7), round(origin_lon + d_lon, 7)


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize payload into deterministic, NaN-free UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def generate_trace_id() -> str:
    return secrets.token_hex(16)


def generate_traceparent(trace_id: str | None = None) -> str:
    tid = (trace_id or generate_trace_id()).lower()
    if len(tid) != 32:
        tid = hashlib.sha256(tid.encode("utf-8")).hexdigest()[:32]
    sid = secrets.token_hex(8)
    return f"00-{tid}-{sid}-01"


# ---------------------------------------------------------------------------
# HMAC-SHA256 & Feishu v2 signing primitives (100% crypto_auth.py compatible)
# ---------------------------------------------------------------------------


def compute_hmac_signature(raw_body: bytes, timestamp: str, nonce: str, secret: str) -> str:
    """Compute lowercase hex HMAC-SHA256 over ``{timestamp}.{nonce}.{raw_body}``."""
    if _kernel_sign_hmac_webhook is not None:
        return _kernel_sign_hmac_webhook(raw_body, timestamp, nonce, secret)
    material = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def verify_hmac_signature(
    raw_body: bytes,
    timestamp: str,
    nonce: str,
    secret: str,
    received_sig: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 webhook signature and timestamp skew in constant time."""
    if _kernel_verify_hmac_webhook is not None:
        return _kernel_verify_hmac_webhook(
            raw_body, timestamp, nonce, secret, received_sig, max_skew_sec=max_skew_sec, now=now
        )
    if not timestamp or not nonce or not received_sig:
        return False, "missing_signature_headers"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    ref_ts = int(time.time()) if now is None else int(now)
    if max_skew_sec > 0 and abs(ref_ts - ts_int) > max_skew_sec:
        return False, "timestamp_skew_exceeded"
    expected = compute_hmac_signature(raw_body, timestamp, nonce, secret)
    if not hmac.compare_digest(expected, received_sig.strip().lower()):
        return False, "signature_mismatch"
    return True, "ok"


def compute_feishu_bot_v2_sign(timestamp: str, secret: str) -> str:
    """Compute Feishu custom-bot v2 base64 HMAC-SHA256 signature."""
    if _kernel_sign_feishu_bot_v2 is not None:
        return _kernel_sign_feishu_bot_v2(timestamp, secret)
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_feishu_bot_v2_sign(
    timestamp: str,
    secret: str,
    received_sig: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify Feishu custom-bot v2 signature with replay-window check."""
    if _kernel_verify_feishu_bot_v2 is not None:
        return _kernel_verify_feishu_bot_v2(
            timestamp, secret, received_sig, max_skew_sec=max_skew_sec, now=now
        )
    if not timestamp or not received_sig:
        return False, "missing_signature_fields"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    ref_ts = int(time.time()) if now is None else int(now)
    if max_skew_sec > 0 and abs(ref_ts - ts_int) > max_skew_sec:
        return False, "timestamp_skew_exceeded"
    expected = compute_feishu_bot_v2_sign(timestamp, secret)
    if not hmac.compare_digest(expected, received_sig.strip()):
        return False, "signature_mismatch"
    return True, "ok"


@dataclass(frozen=True)
class SignedPacket:
    """Immutable signed webhook/telemetry envelope ready for HTTP POST or offline audit."""

    payload: dict[str, Any]
    raw_body: bytes
    headers: dict[str, str]
    timestamp: str
    nonce: str
    signature: str
    signature_mode: str
    idempotency_key: str
    delivery_id: str

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.raw_body).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature_mode": self.signature_mode,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "signature": self.signature,
            "idempotency_key": self.idempotency_key,
            "delivery_id": self.delivery_id,
            "body_sha256": self.body_sha256,
            "headers": dict(self.headers),
            "body_utf8": self.raw_body.decode("utf-8"),
            "payload": self.payload,
        }


def sign_payload(
    payload: Mapping[str, Any],
    secret: str,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
    idempotency_key: str | None = None,
    delivery_id: str | None = None,
    signature_mode: str = "hmac_sha256",
    traceparent: str | None = None,
) -> SignedPacket:
    """Sign a JSON-serializable payload with HMAC-SHA256 (or Feishu v2 bot signature)."""
    if not secret:
        raise ValueError("Webhook signing secret must be non-empty")
    if signature_mode not in ("hmac_sha256", "feishu_v2"):
        raise ValueError(f"Unsupported signature_mode '{signature_mode}'")

    ts = timestamp if timestamp is not None else str(int(time.time()))
    payload_copy = json.loads(canonical_json_bytes(payload).decode("utf-8"))
    if signature_mode == "feishu_v2":
        sig = compute_feishu_bot_v2_sign(ts, secret)
        payload_copy["timestamp"] = ts
        payload_copy["sign"] = sig
    raw_body = canonical_json_bytes(payload_copy)

    nc = nonce if nonce is not None else secrets.token_hex(8)
    if signature_mode == "hmac_sha256":
        sig = compute_hmac_signature(raw_body, ts, nc, secret)

    header_obj = payload_copy.get("header") if isinstance(payload_copy.get("header"), dict) else {}
    idem = (
        idempotency_key
        or str(header_obj.get("idempotency_key") or header_obj.get("event_id") or "")
        or f"ros2-{hashlib.sha256(raw_body).hexdigest()[:16]}"
    )
    dlv = delivery_id or f"dlv-{uuid.uuid4().hex[:12]}"
    tp = traceparent or str(header_obj.get("traceparent") or generate_traceparent())

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Timestamp": ts,
        "X-Nonce": nc,
        "X-Signature": sig,
        "X-Signature-Mode": signature_mode,
        "X-Idempotency-Key": idem,
        "X-Delivery-Id": dlv,
        "traceparent": tp,
    }
    return SignedPacket(
        payload=payload_copy,
        raw_body=raw_body,
        headers=headers,
        timestamp=ts,
        nonce=nc,
        signature=sig,
        signature_mode=signature_mode,
        idempotency_key=idem,
        delivery_id=dlv,
    )


def verify_signed_packet(
    raw_body: bytes,
    headers: Mapping[str, str],
    secret: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify HTTP webhook body & headers produced by `sign_payload()`."""
    lower_hdr = {k.lower(): str(v) for k, v in headers.items()}
    mode = lower_hdr.get("x-signature-mode", "hmac_sha256").strip().lower()
    ts = lower_hdr.get("x-timestamp", "")
    nonce = lower_hdr.get("x-nonce", "")
    sig = lower_hdr.get("x-signature", "")
    if mode == "feishu_v2":
        return verify_feishu_bot_v2_sign(ts, secret, sig, max_skew_sec=max_skew_sec, now=now)
    return verify_hmac_signature(
        raw_body, ts, nonce, secret, sig, max_skew_sec=max_skew_sec, now=now
    )


# ---------------------------------------------------------------------------
# ROS 2 message converters (/odom, /scan, /robot_status, /vision/detection)
# ---------------------------------------------------------------------------


def odom_msg_to_dict(msg: Any) -> dict[str, Any]:
    """Convert `nav_msgs/msg/Odometry` object into a plain NaN-safe dict."""
    pose_wrapper = getattr(msg, "pose", None)
    pose = getattr(pose_wrapper, "pose", pose_wrapper)
    pos = getattr(pose, "position", None)
    ori = getattr(pose, "orientation", None)
    twist_wrapper = getattr(msg, "twist", None)
    twist = getattr(twist_wrapper, "twist", twist_wrapper)
    lin = getattr(twist, "linear", None)
    ang = getattr(twist, "angular", None)

    qx = _clean_float(getattr(ori, "x", 0.0))
    qy = _clean_float(getattr(ori, "y", 0.0))
    qz = _clean_float(getattr(ori, "z", 0.0))
    qw = _clean_float(getattr(ori, "w", 1.0), 1.0)
    header = getattr(msg, "header", None)
    return {
        "frame_id": str(getattr(header, "frame_id", "odom")) if header else "odom",
        "child_frame_id": str(getattr(msg, "child_frame_id", "base_footprint")),
        "stamp_sec": _stamp_to_epoch(header),
        "x": round(_clean_float(getattr(pos, "x", 0.0)), 4),
        "y": round(_clean_float(getattr(pos, "y", 0.0)), 4),
        "z": round(_clean_float(getattr(pos, "z", 0.0)), 4),
        "yaw": round(_quaternion_to_yaw(qx, qy, qz, qw), 4),
        "linear_x": round(_clean_float(getattr(lin, "x", 0.0)), 4),
        "linear_y": round(_clean_float(getattr(lin, "y", 0.0)), 4),
        "angular_z": round(_clean_float(getattr(ang, "z", 0.0)), 4),
    }


def scan_msg_to_dict(msg: Any, *, front_half_angle_rad: float = 0.45) -> dict[str, Any]:
    """Convert `sensor_msgs/msg/LaserScan` object into a compact, NaN-free summary dict."""
    ranges = list(getattr(msg, "ranges", ()) or ())
    range_min = _clean_float(getattr(msg, "range_min", 0.0))
    range_max = _clean_float(getattr(msg, "range_max", 12.0), 12.0)
    angle_min = _clean_float(getattr(msg, "angle_min", -math.pi), -math.pi)
    angle_max = _clean_float(getattr(msg, "angle_max", math.pi), math.pi)
    angle_inc = _clean_float(getattr(msg, "angle_increment", 0.0))

    valid_ranges: list[float] = []
    front_ranges: list[float] = []
    for idx, raw in enumerate(ranges):
        r = _clean_float(raw, math.inf)
        if not math.isfinite(r) or r < range_min or r > range_max:
            continue
        valid_ranges.append(r)
        if angle_inc > 0.0:
            ang = angle_min + idx * angle_inc
            # Wrap to [-pi, pi]
            ang_wrapped = math.atan2(math.sin(ang), math.cos(ang))
            if abs(ang_wrapped) <= front_half_angle_rad:
                front_ranges.append(r)

    header = getattr(msg, "header", None)
    return {
        "frame_id": str(getattr(header, "frame_id", "laser_link")) if header else "laser_link",
        "stamp_sec": _stamp_to_epoch(header),
        "num_beams": len(ranges),
        "valid_beams": len(valid_ranges),
        "range_min": round(range_min, 4),
        "range_max": round(range_max, 4),
        "angle_min": round(angle_min, 4),
        "angle_max": round(angle_max, 4),
        "min_range_m": round(min(valid_ranges), 4) if valid_ranges else None,
        "front_sector_min_m": round(min(front_ranges), 4) if front_ranges else None,
    }


def robot_status_msg_to_dict(msg: Any) -> dict[str, Any]:
    """Convert `patrol_interfaces/msg/RobotStatus` object into a plain dict."""
    return {
        "mode": str(getattr(msg, "mode", "unknown")),
        "battery_voltage": round(_clean_float(getattr(msg, "battery_voltage", 0.0)), 3),
        "battery_percent": round(_clean_float(getattr(msg, "battery_percent", 100.0), 100.0), 2),
        "buzzer_on": bool(getattr(msg, "buzzer_on", False)),
        "led_on": bool(getattr(msg, "led_on", False)),
        "estop_active": bool(getattr(msg, "estop_active", False)),
        "obstacle_blocked": bool(getattr(msg, "obstacle_blocked", False)),
        "min_obstacle_dist": round(_clean_float(getattr(msg, "min_obstacle_dist", 0.0)), 4),
        "linear_velocity": round(_clean_float(getattr(msg, "linear_velocity", 0.0)), 4),
        "angular_velocity": round(_clean_float(getattr(msg, "angular_velocity", 0.0)), 4),
        "current_waypoint_index": int(getattr(msg, "current_waypoint_index", -1)),
        "active_target": str(getattr(msg, "active_target", "")),
    }


def vision_detection_msg_to_dict(msg: Any) -> dict[str, Any]:
    """Convert `patrol_interfaces/msg/VisionDetection` object into a plain dict."""
    return {
        "detected": bool(getattr(msg, "detected", False)),
        "detection_type": str(getattr(msg, "detection_type", "none")),
        "label": str(getattr(msg, "label", "")),
        "confidence": round(_clean_float(getattr(msg, "confidence", 0.0)), 4),
        "center_x_norm": round(_clean_float(getattr(msg, "center_x_norm", 0.0)), 4),
        "center_y_norm": round(_clean_float(getattr(msg, "center_y_norm", 0.0)), 4),
        "area_ratio": round(_clean_float(getattr(msg, "area_ratio", 0.0)), 4),
        "bbox_x": int(getattr(msg, "bbox_x", 0)),
        "bbox_y": int(getattr(msg, "bbox_y", 0)),
        "bbox_w": int(getattr(msg, "bbox_w", 0)),
        "bbox_h": int(getattr(msg, "bbox_h", 0)),
        "image_width": int(getattr(msg, "image_width", 0)),
        "image_height": int(getattr(msg, "image_height", 0)),
    }


# ---------------------------------------------------------------------------
# singularity-os telemetry & mock-report envelope builders
# ---------------------------------------------------------------------------


def build_telemetry_event(
    robot_id: str,
    *,
    odom: Mapping[str, Any] | None = None,
    scan: Mapping[str, Any] | None = None,
    status: Mapping[str, Any] | None = None,
    detection: Mapping[str, Any] | None = None,
    event_time: float | None = None,
    tenant_id: str = "default",
    route_id: str = DEFAULT_ROUTE_ID,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
    corridor_deviation_m: float = 0.0,
    trace_id: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Build a `telemetry_events` record compatible with `SingularityDB` & `LakehousePipeline`."""
    ts = _clean_float(time.time() if event_time is None else event_time)
    tid = trace_id or generate_trace_id()
    odom_d = dict(odom) if odom else {}
    scan_d = dict(scan) if scan else {}
    status_d = dict(status) if status else {}
    det_d = dict(detection) if detection else None

    x = _clean_float(odom_d.get("x", 0.0))
    y = _clean_float(odom_d.get("y", 0.0))
    heading = _clean_float(odom_d.get("yaw", 0.0))
    speed_mps = _clean_float(
        status_d.get("linear_velocity", odom_d.get("linear_x", 0.0))
    )
    battery_pct = _clean_float(status_d.get("battery_percent", 100.0), 100.0)
    lat, lon = local_xy_to_latlon(x, y, origin_lat=origin_lat, origin_lon=origin_lon)

    if status_d.get("estop_active"):
        state = "EMERGENCY_STOP"
    elif status_d.get("obstacle_blocked"):
        state = "BLOCKED"
    elif battery_pct < LOW_BATTERY_PCT:
        state = "LOW_BATTERY"
    else:
        state = str(status_d.get("mode", "patrolling")).upper()

    eid = event_id or f"tel-{hashlib.sha256(f'{robot_id}|{ts:.3f}|{x:.3f}|{y:.3f}'.encode('utf-8')).hexdigest()[:14]}"
    ros2_block: dict[str, Any] = {
        "odom": odom_d or None,
        "scan": scan_d or None,
        "status": status_d or None,
        "detection": det_d,
    }
    return {
        "event_id": eid,
        "tenant_id": tenant_id,
        "asset_id": robot_id,
        "asset_type": "robot",
        "ts": ts,
        "lat": lat,
        "lon": lon,
        "x": round(x, 4),
        "y": round(y, 4),
        "speed": round(speed_mps, 4),
        "fuel_pct": round(battery_pct, 2),
        "battery_pct": round(battery_pct, 2),
        "heading": round(heading, 4),
        "status": state,
        "trace_id": tid,
        "payload": {
            "route_id": route_id,
            "speed_kmh": round(speed_mps * 3.6, 3),
            "corridor_deviation_m": round(_clean_float(corridor_deviation_m), 4),
            "ros2": ros2_block,
        },
    }


def build_live_webhook_envelope(
    robot_id: str,
    event_type: str,
    *,
    odom: Mapping[str, Any] | None = None,
    scan: Mapping[str, Any] | None = None,
    status: Mapping[str, Any] | None = None,
    detection: Mapping[str, Any] | None = None,
    mission_id: str = "live",
    tenant_id: str = "default",
    event_time: float | None = None,
    trace_id: str | None = None,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
) -> dict[str, Any]:
    """Build a live ROS 2 telemetry/alert webhook payload for `singularity-os`."""
    ts = _clean_float(time.time() if event_time is None else event_time)
    tid = trace_id or generate_trace_id()
    event_id = f"evt-{uuid.uuid4().hex[:12]}"
    telem = build_telemetry_event(
        robot_id,
        odom=odom,
        scan=scan,
        status=status,
        detection=detection,
        event_time=ts,
        tenant_id=tenant_id,
        origin_lat=origin_lat,
        origin_lon=origin_lon,
        trace_id=tid,
    )
    return {
        "header": {
            "event_id": event_id,
            "event_type": event_type,
            "source": "singularity.ros2_bridge",
            "schema_version": SCHEMA_VERSION,
            "timestamp": int(ts),
            "tenant_id": tenant_id,
            "idempotency_key": f"ros2:{robot_id}:{event_type}:{telem['event_id']}",
            "trace_id": tid,
            "traceparent": generate_traceparent(tid),
        },
        "mission_id": mission_id,
        "robot_id": robot_id,
        "status": dict(status) if status else {},
        "detection": dict(detection) if detection else None,
        "odom": dict(odom) if odom else None,
        "scan": dict(scan) if scan else None,
        "telemetry_events": [telem],
    }


def build_mock_report_envelope(
    report: Mapping[str, Any],
    *,
    robot_id: str = "patrol_bot_01",
    mission_id: str | None = None,
    label: str = "mock-run",
    scenario: str = "canonical",
    tenant_id: str = "default",
    event_time: float | None = None,
    origin_lat: float = DEFAULT_ORIGIN_LAT,
    origin_lon: float = DEFAULT_ORIGIN_LON,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Convert `run_mock_demo.py --json` report into a `singularity-os` webhook envelope.

    Preserves the full original report under ``ros2_report`` (directly consumable by
    ``singularity.twin.ros2_packet.normalize_mock_demo_report``) and adds a
    ``telemetry_events`` record compatible with ``SingularityDB`` / ``LakehousePipeline``.
    """
    if "patrol_mission" not in report or not isinstance(report["patrol_mission"], Mapping):
        raise ValueError("Invalid run_mock_demo.py report: missing 'patrol_mission' mapping")

    ts = _clean_float(time.time() if event_time is None else event_time)
    tid = trace_id or generate_trace_id()
    p = dict(report["patrol_mission"])
    s = dict(report.get("safety_watchdog") or {})
    v = dict(report.get("visual_servoing") or {})
    overall_pass = bool(report.get("overall_pass", False))
    mid = mission_id or f"msn-{hashlib.sha256(canonical_json_bytes(report)).hexdigest()[:10]}"
    final_pose = dict(p.get("final_pose") or {})
    sim_elapsed = _clean_float(p.get("sim_elapsed_sec", 0.0))
    total_dist = _clean_float(p.get("total_distance_m", 0.0))
    avg_speed = (total_dist / sim_elapsed) if sim_elapsed > 0.0 else 0.0
    min_lidar = _clean_float(p.get("min_front_lidar_m", 0.0))
    collisions = int(p.get("collisions", 0))

    synthetic_odom = {
        "frame_id": "odom",
        "child_frame_id": "base_footprint",
        "stamp_sec": ts,
        "x": round(_clean_float(final_pose.get("x", -3.5)), 4),
        "y": round(_clean_float(final_pose.get("y", -2.5)), 4),
        "z": 0.0,
        "yaw": round(_clean_float(final_pose.get("yaw", 0.0)), 4),
        "linear_x": round(avg_speed, 4),
        "linear_y": 0.0,
        "angular_z": 0.0,
    }
    synthetic_scan = {
        "frame_id": "laser_link",
        "stamp_sec": ts,
        "num_beams": 360,
        "valid_beams": 360,
        "min_range_m": round(_clean_float(p.get("min_clearance_m", min_lidar)), 4),
        "front_sector_min_m": round(min_lidar, 4),
    }
    synthetic_status = {
        "mode": str(p.get("final_state", "idle")).lower(),
        "battery_voltage": 12.2,
        "battery_percent": 92.0,
        "buzzer_on": False,
        "led_on": overall_pass,
        "estop_active": collisions > 0,
        "obstacle_blocked": bool(s.get("forward_blocked_on_obstacle", False)) and not overall_pass,
        "min_obstacle_dist": round(_clean_float(p.get("min_clearance_m", 0.0)), 4),
        "linear_velocity": round(avg_speed, 4),
        "angular_velocity": 0.0,
        "current_waypoint_index": max(0, int(p.get("waypoints_visited", 0)) - 1),
        "active_target": str((p.get("detected_beacons") or [""])[-1]),
    }
    telem = build_telemetry_event(
        robot_id,
        odom=synthetic_odom,
        scan=synthetic_scan,
        status=synthetic_status,
        event_time=ts,
        tenant_id=tenant_id,
        origin_lat=origin_lat,
        origin_lon=origin_lon,
        corridor_deviation_m=_clean_float(p.get("home_error_m", 0.0)),
        trace_id=tid,
        event_id=f"tel-{mid}",
    )
    event_type = "patrol.mission_completed" if overall_pass else "patrol.mission_failed"
    return {
        "header": {
            "event_id": f"evt-{mid}",
            "event_type": event_type,
            "source": "singularity.ros2_bridge.mock",
            "schema_version": SCHEMA_VERSION,
            "timestamp": int(ts),
            "tenant_id": tenant_id,
            "idempotency_key": f"mock:{robot_id}:{mid}:{event_type}",
            "trace_id": tid,
            "traceparent": generate_traceparent(tid),
        },
        "mission_id": mid,
        "label": label,
        "scenario": scenario,
        "robot_id": robot_id,
        "summary": {
            "overall_pass": overall_pass,
            "completed": bool(p.get("completed", False)),
            "waypoints_visited": int(p.get("waypoints_visited", 0)),
            "waypoints_total": int(p.get("waypoints_total", 0)),
            "detected_beacons": list(p.get("detected_beacons", [])),
            "total_distance_m": round(total_dist, 3),
            "sim_elapsed_sec": round(sim_elapsed, 2),
            "home_error_m": round(_clean_float(p.get("home_error_m", 0.0)), 3),
            "min_clearance_m": round(_clean_float(p.get("min_clearance_m", 0.0)), 3),
            "collisions": collisions,
        },
        "telemetry_events": [telem],
        "ros2_report": {
            "overall_pass": overall_pass,
            "patrol_mission": p,
            "safety_watchdog": s,
            "visual_servoing": v,
        },
    }


def post_signed_packet(
    url: str,
    packet: SignedPacket,
    *,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """POST a `SignedPacket` to a `singularity-os` webhook endpoint."""
    req = urllib.request.Request(
        url, data=packet.raw_body, headers=packet.headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed: Any = json.loads(body) if body else {}
            except json.JSONDecodeError:
                parsed = {"raw": body}
            return {"ok": True, "http_status": int(resp.status), "response": parsed}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        return {"ok": False, "http_status": int(exc.code), "error": err_body[:400]}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "http_status": None, "error": f"{type(exc).__name__}: {exc}"}


def run_mock_demo_json(script_path: Path | None = None, *, timeout_sec: float = 120.0) -> dict[str, Any]:
    """Execute `ros2_bridge/ros2_ws/run_mock_demo.py --json` and return parsed JSON."""
    target = script_path or (Path(__file__).resolve().parent / "ros2_ws" / "run_mock_demo.py")
    if not target.exists():
        raise FileNotFoundError(f"Mock demo script not found: {target}")
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, str(target), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_sec,
        env=env,
        check=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"run_mock_demo.py failed (rc={proc.returncode}): {proc.stderr.strip()}")
    if not proc.stdout.strip():
        raise RuntimeError(f"run_mock_demo.py returned empty stdout: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# Optional live ROS 2 node (/odom, /scan, /robot_status, /vision/detection)
# ---------------------------------------------------------------------------


class SingularityROS2BridgeNode(Node):  # type: ignore[valid-type,misc]
    """ROS 2 node signing `/odom`, `/scan`, `/robot_status`, `/vision/detection` for singularity-os."""

    def __init__(
        self,
        *,
        robot_id: str = "patrol_bot_01",
        mission_id: str = "live",
        secret: str = "",
        webhook_url: str = "",
        tenant_id: str = "default",
        signature_mode: str = "hmac_sha256",
        on_packet: Callable[[SignedPacket], None] | None = None,
        node_name: str = "singularity_ros2_bridge",
        heartbeat_every_n: int = 5,
    ) -> None:
        if not HAS_RCLPY:
            raise RuntimeError(
                "rclpy is not installed in this Python environment. "
                "Source a ROS 2 Jazzy/Humble workspace to run SingularityROS2BridgeNode, "
                "or use export-mock / run-mock / build_mock_report_envelope() offline."
            )
        if not secret:
            raise ValueError("secret is required to sign outbound ROS 2 bridge packets")
        super().__init__(node_name)

        from nav_msgs.msg import Odometry  # type: ignore[import-not-found]
        from patrol_interfaces.msg import RobotStatus, VisionDetection  # type: ignore[import-not-found]
        from sensor_msgs.msg import LaserScan  # type: ignore[import-not-found]

        self.robot_id = robot_id
        self.mission_id = mission_id
        self.secret = secret
        self.webhook_url = webhook_url
        self.tenant_id = tenant_id
        self.signature_mode = signature_mode
        self.on_packet = on_packet
        self.heartbeat_every_n = max(1, int(heartbeat_every_n))

        self._last_odom: dict[str, Any] | None = None
        self._last_scan: dict[str, Any] | None = None
        self._last_detection: dict[str, Any] | None = None
        self._last_estop = False
        self._last_blocked = False
        self._last_low_battery = False
        self._status_count = 0

        self.create_subscription(Odometry, "/odom", self._on_odom, 10)
        self.create_subscription(LaserScan, "/scan", self._on_scan, 10)
        self.create_subscription(RobotStatus, "/robot_status", self._on_status, 10)
        self.create_subscription(VisionDetection, "/vision/detection", self._on_detection, 10)

    def _emit(self, event_type: str, status: dict[str, Any], detection: dict[str, Any] | None) -> SignedPacket:
        env = build_live_webhook_envelope(
            self.robot_id,
            event_type,
            odom=self._last_odom,
            scan=self._last_scan,
            status=status,
            detection=detection,
            mission_id=self.mission_id,
            tenant_id=self.tenant_id,
        )
        pkt = sign_payload(env, self.secret, signature_mode=self.signature_mode)
        if self.on_packet is not None:
            self.on_packet(pkt)
        if self.webhook_url:
            post_signed_packet(self.webhook_url, pkt)
        return pkt

    def _on_odom(self, msg: Any) -> None:
        self._last_odom = odom_msg_to_dict(msg)

    def _on_scan(self, msg: Any) -> None:
        self._last_scan = scan_msg_to_dict(msg)

    def _on_detection(self, msg: Any) -> None:
        det = vision_detection_msg_to_dict(msg)
        self._last_detection = det
        if det["detected"]:
            self._emit("vision.detection", {}, det)

    def _on_status(self, msg: Any) -> None:
        data = robot_status_msg_to_dict(msg)
        det = self._last_detection
        self._last_detection = None
        self._status_count += 1

        estop = data["estop_active"]
        blocked = data["obstacle_blocked"]
        low_bat = data["battery_percent"] < LOW_BATTERY_PCT

        if estop and not self._last_estop:
            self._emit("safety.estop_active", data, det)
        elif blocked and not self._last_blocked:
            self._emit("safety.obstacle_blocked", data, det)
        elif low_bat and not self._last_low_battery:
            self._emit("safety.low_battery", data, det)
        elif self._status_count % self.heartbeat_every_n == 0:
            self._emit("telemetry.heartbeat", data, det)

        self._last_estop = estop
        self._last_blocked = blocked
        self._last_low_battery = low_bat


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def _resolve_secret(args: argparse.Namespace) -> str:
    if getattr(args, "secret", None):
        return str(args.secret)
    env_name = getattr(args, "secret_env", "SINGULARITY_WEBHOOK_SECRET")
    val = os.environ.get(env_name, "")
    if not val:
        raise SystemExit(
            f"Missing webhook signing secret. Pass --secret or set env var {env_name}."
        )
    return val


def _write_output(text: str, out_path: str | None) -> None:
    if out_path:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="singularity-os ROS 2 edge bridge & HMAC-SHA256 telemetry signer"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def _add_sign_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--secret", default=None, help="HMAC secret (prefer --secret-env in prod)")
        p.add_argument("--secret-env", default="SINGULARITY_WEBHOOK_SECRET")
        p.add_argument("--mode", choices=("hmac_sha256", "feishu_v2"), default="hmac_sha256")
        p.add_argument("--robot-id", default="patrol_bot_01")
        p.add_argument("--tenant-id", default="default")
        p.add_argument("--mission-id", default=None)
        p.add_argument("--label", default="mock-run")
        p.add_argument("--scenario", default="canonical")
        p.add_argument("--out", default=None, help="Output file path for signed JSON envelope")
        p.add_argument("--post-url", default="", help="Optional singularity-os webhook URL to POST")

    p_exp = sub.add_parser("export-mock", help="Sign an existing run_mock_demo.py --json file")
    p_exp.add_argument("--input", required=True, help="JSON report file path or '-' for stdin")
    _add_sign_args(p_exp)

    p_run = sub.add_parser("run-mock", help="Run ros2_ws/run_mock_demo.py --json and sign output")
    _add_sign_args(p_run)

    p_ver = sub.add_parser("verify", help="Verify a signed JSON packet file")
    p_ver.add_argument("--input", required=True, help="Signed JSON envelope path")
    p_ver.add_argument("--secret", default=None)
    p_ver.add_argument("--secret-env", default="SINGULARITY_WEBHOOK_SECRET")
    p_ver.add_argument("--max-skew-sec", type=int, default=300)

    p_node = sub.add_parser("node", help="Run live ROS 2 subscriber node (requires rclpy)")
    p_node.add_argument("--robot-id", default="patrol_bot_01")
    p_node.add_argument("--mission-id", default="live")
    p_node.add_argument("--tenant-id", default="default")
    p_node.add_argument("--webhook-url", default="")
    p_node.add_argument("--secret", default=None)
    p_node.add_argument("--secret-env", default="SINGULARITY_WEBHOOK_SECRET")
    p_node.add_argument("--mode", choices=("hmac_sha256", "feishu_v2"), default="hmac_sha256")

    args = parser.parse_args(argv)

    if args.cmd in ("export-mock", "run-mock"):
        secret = _resolve_secret(args)
        if args.cmd == "export-mock":
            if args.input == "-":
                report = json.loads(sys.stdin.read())
            else:
                report = json.loads(Path(args.input).read_text(encoding="utf-8"))
        else:
            report = run_mock_demo_json()

        envelope = build_mock_report_envelope(
            report,
            robot_id=args.robot_id,
            mission_id=args.mission_id,
            label=args.label,
            scenario=args.scenario,
            tenant_id=args.tenant_id,
        )
        packet = sign_payload(envelope, secret, signature_mode=args.mode)
        out_obj = packet.to_dict()
        if args.post_url:
            out_obj["delivery"] = post_signed_packet(args.post_url, packet)
        _write_output(json.dumps(out_obj, ensure_ascii=False, indent=2), args.out)
        return 0

    if args.cmd == "verify":
        secret = _resolve_secret(args)
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        raw_body = data["body_utf8"].encode("utf-8")
        ok, reason = verify_signed_packet(
            raw_body, data.get("headers", {}), secret, max_skew_sec=args.max_skew_sec
        )
        print(json.dumps({"verified": ok, "reason": reason}, ensure_ascii=False))
        return 0 if ok else 2

    if args.cmd == "node":
        if not HAS_RCLPY:
            print(
                "rclpy unavailable in this environment; run inside a sourced ROS 2 Jazzy/Humble workspace.",
                file=sys.stderr,
            )
            return 2
        secret = _resolve_secret(args)
        rclpy.init()
        node = SingularityROS2BridgeNode(
            robot_id=args.robot_id,
            mission_id=args.mission_id,
            secret=secret,
            webhook_url=args.webhook_url,
            tenant_id=args.tenant_id,
            signature_mode=args.mode,
        )
        try:
            rclpy.spin(node)
        except KeyboardInterrupt:
            pass
        finally:
            node.destroy_node()
            rclpy.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
