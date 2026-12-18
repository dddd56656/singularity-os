"""Real-time lakehouse telemetry, outbox, SCD2, and optimistic-lock order pipeline.

Unifies onto `singularity.kernel` (`SingularityDB`, `TransactionalOutbox`, `AuditLog`,
`SCD2Engine`, `optimistic_update`, `Tracer`):
1. Sliding-window telemetry anomaly detector (`low_fuel`, `off_route`, `prolonged_stop`,
   `geo_fence_violation`) with cooldown dedup, late-event dropping, and latency percentiles.
2. Atomic single-transaction closed loop (`BEGIN IMMEDIATE`):
   - Idempotent insert into `telemetry_events`
   - Idempotent alert insert into `alerts`
   - Atomic `TransactionalOutbox.enqueue()` (`idempotency_key="alert:<alert_id>"`)
   - Real-time `dim_truck_scd2` transition (`HEALTHY -> ALERTING -> RECOVERED`)
   - Optional optimistic-lock escalation of linked `orders` (`PROCESSING -> DELAYED`)
   - Full W3C `trace_id` propagation across telemetry, alerts, outbox, orders, and audit logs.
3. Transactional Outbox dispatch with `inbox_applied` dedup, backoff retry, `dead_letters`
   isolation, and manual DLQ replay.
4. Dual SCD2 time-travel (`as_of`) & integrity audit across `dim_truck_scd2` and `dim_shipment_scd2`.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import random
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from singularity.kernel.crypto_auth import AuthService
from singularity.kernel.db import SingularityDB
from singularity.kernel.outbox import (
    AuditLog,
    OptimisticLockError,
    OutboxError,
    TransactionalOutbox,
    optimistic_update,
)
from singularity.kernel.scd2 import OPEN_END_DATE, OPEN_END_TS, SCD2Engine, compute_row_hash
from singularity.kernel.telemetry import Tracer, generate_trace_id

from .geo_gis import GeoGISService

ORDER_STATES: frozenset[str] = frozenset(
    {"PENDING", "PROCESSING", "DELAYED", "CONFIRMED", "CANCELLED"}
)

ORDER_TRANSITIONS: dict[str, frozenset[str]] = {
    "PENDING": frozenset({"PROCESSING", "CANCELLED"}),
    "PROCESSING": frozenset({"DELAYED", "CONFIRMED", "CANCELLED"}),
    "DELAYED": frozenset({"PROCESSING", "CONFIRMED", "CANCELLED"}),
    "CONFIRMED": frozenset(),
    "CANCELLED": frozenset(),
}


class PipelineError(RuntimeError):
    """Base error for pipeline, outbox, order, and SCD2 operations."""


class OrderNotFoundError(PipelineError):
    """Order ID does not exist or is outside tenant scope."""


class AlertNotFoundError(PipelineError):
    """Alert ID does not exist or is outside tenant scope."""


class InvalidStateTransitionError(PipelineError):
    """Requested order transition violates the state machine."""


class ConflictError(PipelineError):
    """Optimistic-lock version conflict or invalid SCD2 transition."""


@dataclass(frozen=True)
class TelemetryEvent:
    """Normalized truck or robot telemetry event."""

    event_id: str
    asset_id: str
    event_time: float  # epoch seconds
    speed: float = 0.0
    fuel_pct: float | None = None
    battery_pct: float | None = None
    corridor_deviation_m: float = 0.0
    lat: float | None = None
    lon: float | None = None
    route_id: str = "R-DEFAULT"
    asset_type: str = "truck"
    x: float | None = None
    y: float | None = None
    heading: float | None = None
    status: str = "OK"
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def truck_id(self) -> str:
        return self.asset_id

    @property
    def speed_kmh(self) -> float:
        return self.speed


# Backwards-friendly alias
TruckEvent = TelemetryEvent


@dataclass(frozen=True)
class AlertRecord:
    alert_id: str
    tenant_id: str
    asset_id: str
    alert_type: str
    severity: str
    event_time: float
    event_ts_iso: str
    processing_latency_ms: float
    metric_value: float
    threshold_value: float
    window_size: int
    dedup_key: str
    message: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class DetectorConfig:
    window_seconds: float = 600.0
    max_window_events: int = 30
    low_fuel_threshold_pct: float = 20.0
    low_fuel_critical_pct: float = 10.0
    low_fuel_min_samples: int = 2
    stop_speed_threshold_kmh: float = 3.0
    prolonged_stop_seconds: float = 300.0
    prolonged_stop_min_samples: int = 3
    off_route_threshold_m: float = 500.0
    off_route_critical_m: float = 1000.0
    off_route_min_samples: int = 2
    cooldown_seconds: float = 300.0
    recovery_clean_samples: int = 2

    def __post_init__(self) -> None:
        if self.window_seconds < self.prolonged_stop_seconds:
            raise ValueError("window_seconds must be >= prolonged_stop_seconds")
        if self.max_window_events < max(
            self.low_fuel_min_samples,
            self.prolonged_stop_min_samples,
            self.off_route_min_samples,
        ):
            raise ValueError("max_window_events must be >= all min_samples thresholds")


@dataclass(frozen=True)
class ShipmentSnapshot:
    shipment_id: str
    asset_id: str
    status: str
    hub_city: str
    cargo_weight_kg: float
    route_id: str


def epoch_to_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def iso_to_epoch(ts: str) -> float:
    raw = ts.strip()
    norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    pos = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _make_alert_id(tenant_id: str, asset_id: str, alert_type: str, event_time: float) -> str:
    digest = hashlib.sha256(
        f"{tenant_id}|{asset_id}|{alert_type}|{event_time:.3f}".encode("utf-8")
    ).hexdigest()
    return f"alr_{digest[:16]}"


def _max_severity(a: str, b: str) -> str:
    order = {"none": 0, "info": 1, "warning": 2, "critical": 3}
    return a if order.get(a, 0) >= order.get(b, 0) else b


def _coerce_event(raw: TelemetryEvent | Mapping[str, Any]) -> TelemetryEvent:
    if isinstance(raw, TelemetryEvent):
        return raw
    asset_id = str(raw.get("asset_id") or raw.get("truck_id") or "").strip()
    if not asset_id:
        raise ValueError("telemetry event requires asset_id (or truck_id)")
    if "event_time" in raw and raw["event_time"] is not None:
        ev_time = float(raw["event_time"])
    elif "ts" in raw and raw["ts"] is not None:
        ev_time = iso_to_epoch(str(raw["ts"])) if isinstance(raw["ts"], str) else float(raw["ts"])
    else:
        ev_time = time.time()
    event_id = str(raw.get("event_id") or f"{asset_id}-{int(ev_time * 1000)}-{secrets.token_hex(3)}")
    speed_val = raw.get("speed") if raw.get("speed") is not None else raw.get("speed_kmh", 0.0)
    fuel_raw = raw.get("fuel_pct")
    bat_raw = raw.get("battery_pct")
    known = {
        "event_id",
        "asset_id",
        "truck_id",
        "event_time",
        "ts",
        "speed",
        "speed_kmh",
        "fuel_pct",
        "battery_pct",
        "corridor_deviation_m",
        "lat",
        "lon",
        "route_id",
        "asset_type",
        "x",
        "y",
        "heading",
        "status",
    }
    extra = {k: v for k, v in raw.items() if k not in known}
    return TelemetryEvent(
        event_id=event_id,
        asset_id=asset_id,
        event_time=round(ev_time, 3),
        speed=float(speed_val or 0.0),
        fuel_pct=float(fuel_raw) if fuel_raw is not None else None,
        battery_pct=float(bat_raw) if bat_raw is not None else None,
        corridor_deviation_m=float(raw.get("corridor_deviation_m") or 0.0),
        lat=float(raw["lat"]) if raw.get("lat") is not None else None,
        lon=float(raw["lon"]) if raw.get("lon") is not None else None,
        route_id=str(raw.get("route_id") or "R-DEFAULT"),
        asset_type=str(raw.get("asset_type") or "truck"),
        x=float(raw["x"]) if raw.get("x") is not None else None,
        y=float(raw["y"]) if raw.get("y") is not None else None,
        heading=float(raw["heading"]) if raw.get("heading") is not None else None,
        status=str(raw.get("status") or "OK"),
        extra=extra,
    )


def generate_truck_telemetry(
    seed: int = 42,
    num_trucks: int = 6,
    steps: int = 60,
    interval_seconds: float = 60.0,
    start_epoch: float = 1796083200.0,  # 2026-12-01T00:00:00Z
    event_id_prefix: str = "",
) -> list[TelemetryEvent]:
    """Generate deterministic logistics fleet telemetry covering all 4 alert rules + recoveries.

    - TRUCK-001: healthy cruise baseline (0 alerts)
    - TRUCK-002: sustained low fuel -> critical -> refuel (recovers)
    - TRUCK-003: prolonged unscheduled stop (> 5 min) -> resumes (recovers)
    - TRUCK-004: sustained off-route detour -> critical + restricted geo-fence -> recovers
    - TRUCK-005: isolated single-sample glitches (suppressed by sliding window: 0 alerts)
    - TRUCK-006: combined low fuel + off-route + restricted geo-fence -> recovers
    """
    if num_trucks < 1 or steps < 1:
        raise ValueError("num_trucks and steps must be positive integers")

    rng = random.Random(seed)
    routes = [
        ("R-WH-SH", 30.5928, 114.3055),
        ("R-SH-NJ", 31.2304, 121.4737),
        ("R-BJ-TJ", 39.9042, 116.4074),
        ("R-SZ-GZ", 22.5431, 114.0579),
        ("R-HZ-NB", 30.2741, 120.1551),
        ("R-CD-CQ", 30.5728, 104.0668),
    ]

    events: list[TelemetryEvent] = []
    for step in range(steps):
        ts = start_epoch + step * interval_seconds
        for idx in range(num_trucks):
            truck_id = f"TRUCK-{idx + 1:03d}"
            route_id, base_lat, base_lon = routes[idx % len(routes)]

            speed = 72.0 + rng.uniform(-6.0, 8.0)
            fuel = max(35.0, 88.0 - step * 0.45 + rng.uniform(-0.8, 0.8))
            deviation = abs(rng.gauss(35.0, 20.0))

            if idx == 1:  # TRUCK-002: low fuel -> critical -> refuel
                if step < 12:
                    fuel = 42.0 - step * 1.9
                elif step < 26:
                    fuel = max(5.5, 19.0 - (step - 12) * 1.1)
                else:
                    fuel = max(40.0, 92.0 - (step - 26) * 0.4)
            elif idx == 2:  # TRUCK-003: prolonged stop -> resumes
                if 15 <= step <= 26:
                    speed = rng.uniform(0.0, 1.8)
            elif idx == 3:  # TRUCK-004: off-route detour -> recovery -> second critical detour
                if 20 <= step <= 28:
                    deviation = 680.0 + (step - 20) * 65.0
                elif 42 <= step <= 48:
                    deviation = 1120.0 + rng.uniform(0.0, 90.0)
            elif idx == 4:  # TRUCK-005: isolated single-sample glitches (suppressed)
                if step == 10:
                    fuel = 11.5
                elif step == 25:
                    deviation = 920.0
                elif step == 40:
                    speed = 0.0
            elif idx == 5:  # TRUCK-006: combined low fuel + off-route -> recovery
                if 30 <= step <= 45:
                    fuel = max(8.0, 18.5 - (step - 30) * 0.8)
                if 35 <= step <= 43:
                    deviation = 780.0 + rng.uniform(-20.0, 80.0)

            lat = round(base_lat + step * 0.006 + (deviation / 111_000.0), 6)
            lon = round(base_lon + step * 0.007, 6)
            event_id = f"{event_id_prefix}{truck_id}-{step:05d}"

            events.append(
                TelemetryEvent(
                    event_id=event_id,
                    asset_id=truck_id,
                    event_time=round(ts, 3),
                    speed=round(max(0.0, speed), 2),
                    fuel_pct=round(min(100.0, max(0.0, fuel)), 2),
                    corridor_deviation_m=round(max(0.0, deviation), 2),
                    lat=lat,
                    lon=lon,
                    route_id=route_id,
                    asset_type="truck",
                )
            )
    return events


def build_sample_shipment_batches() -> list[tuple[str, list[ShipmentSnapshot], bool]]:
    """5 deterministic daily shipment batches covering insert, no-op, update, and delete-close."""
    day1 = [
        ShipmentSnapshot("SHP-1001", "TRUCK-001", "CREATED", "武汉", 1200.0, "R-WH-SH"),
        ShipmentSnapshot("SHP-1002", "TRUCK-002", "CREATED", "上海", 850.5, "R-SH-NJ"),
        ShipmentSnapshot("SHP-1003", "TRUCK-003", "IN_TRANSIT", "北京", 2100.0, "R-BJ-TJ"),
        ShipmentSnapshot("SHP-1004", "TRUCK-004", "IN_TRANSIT", "深圳", 640.0, "R-SZ-GZ"),
    ]
    day2 = [
        ShipmentSnapshot("SHP-1001", "TRUCK-001", "IN_TRANSIT", "合肥", 1200.0, "R-WH-SH"),
        ShipmentSnapshot("SHP-1002", "TRUCK-002", "DELAYED", "上海", 850.5, "R-SH-NJ"),
        ShipmentSnapshot("SHP-1003", "TRUCK-003", "DELAYED", "廊坊", 2100.0, "R-BJ-TJ"),
        ShipmentSnapshot("SHP-1004", "TRUCK-004", "IN_TRANSIT", "深圳", 640.0, "R-SZ-GZ"),
        ShipmentSnapshot("SHP-1005", "TRUCK-005", "CREATED", "杭州", 980.0, "R-HZ-NB"),
    ]
    day3 = [
        ShipmentSnapshot("SHP-1001", "TRUCK-001", "DELIVERED", "上海", 1200.0, "R-WH-SH"),
        ShipmentSnapshot("SHP-1002", "TRUCK-002", "IN_TRANSIT", "无锡", 865.0, "R-SH-NJ"),
        ShipmentSnapshot("SHP-1003", "TRUCK-003", "IN_TRANSIT", "天津", 2100.0, "R-BJ-TJ"),
        ShipmentSnapshot("SHP-1004", "TRUCK-004", "DELIVERED", "广州", 640.0, "R-SZ-GZ"),
        ShipmentSnapshot("SHP-1005", "TRUCK-005", "IN_TRANSIT", "绍兴", 980.0, "R-HZ-NB"),
        ShipmentSnapshot("SHP-1006", "TRUCK-006", "CREATED", "成都", 1500.0, "R-CD-CQ"),
    ]
    day4 = [
        ShipmentSnapshot("SHP-1001", "TRUCK-001", "DELIVERED", "上海", 1200.0, "R-WH-SH"),
        ShipmentSnapshot("SHP-1002", "TRUCK-002", "DELIVERED", "南京", 865.0, "R-SH-NJ"),
        ShipmentSnapshot("SHP-1003", "TRUCK-003", "DELIVERED", "天津", 2100.0, "R-BJ-TJ"),
        ShipmentSnapshot("SHP-1004", "TRUCK-004", "DELIVERED", "广州", 640.0, "R-SZ-GZ"),
        ShipmentSnapshot("SHP-1005", "TRUCK-005", "IN_TRANSIT", "宁波", 980.0, "R-HZ-NB"),
    ]
    day5 = [
        ShipmentSnapshot("SHP-1001", "TRUCK-001", "DELIVERED", "上海", 1200.0, "R-WH-SH"),
        ShipmentSnapshot("SHP-1002", "TRUCK-002", "DELIVERED", "南京", 865.0, "R-SH-NJ"),
        ShipmentSnapshot("SHP-1003", "TRUCK-003", "DELIVERED", "天津", 2100.0, "R-BJ-TJ"),
        ShipmentSnapshot("SHP-1004", "TRUCK-004", "DELIVERED", "广州", 640.0, "R-SZ-GZ"),
        ShipmentSnapshot("SHP-1005", "TRUCK-005", "DELIVERED", "宁波", 980.0, "R-HZ-NB"),
    ]
    return [
        ("2026-12-01", day1, False),
        ("2026-12-02", day2, False),
        ("2026-12-03", day3, False),
        ("2026-12-04", day4, True),
        ("2026-12-05", day5, False),
    ]


class SlidingWindowAlertDetector:
    """Stateful per-(tenant, asset) event-time sliding-window anomaly detector."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self._windows: dict[tuple[str, str], deque[TelemetryEvent]] = defaultdict(deque)
        self._latest_ts: dict[tuple[str, str], float] = {}
        self._last_alert_ts: dict[tuple[str, str, str], float] = {}
        self.events_processed: int = 0
        self.late_events_dropped: int = 0
        self.suppressed_duplicates: int = 0
        self.alerts_emitted: int = 0
        self.latencies_ms: list[float] = []

    def process_event(
        self,
        event: TelemetryEvent,
        *,
        tenant_id: str = "default",
        record_stats: bool = True,
    ) -> tuple[list[AlertRecord], list[str], bool]:
        """Process one event; return `(emitted_alerts, active_rule_names, dropped_as_late)`."""
        start_ns = time.perf_counter_ns()
        key_asset = (tenant_id, event.asset_id)
        latest = self._latest_ts.get(key_asset)
        if latest is not None and event.event_time < latest - self.config.window_seconds:
            if record_stats:
                self.late_events_dropped += 1
            return [], [], True

        window = self._windows[key_asset]
        if latest is None or event.event_time >= latest:
            window.append(event)
            self._latest_ts[key_asset] = event.event_time
        else:
            ordered = sorted([*window, event], key=lambda item: item.event_time)
            window.clear()
            window.extend(ordered)

        cutoff = self._latest_ts[key_asset] - self.config.window_seconds
        while window and window[0].event_time < cutoff:
            window.popleft()
        while len(window) > self.config.max_window_events:
            window.popleft()

        candidates = self._evaluate_rules(event, list(window))
        end_ns = time.perf_counter_ns()
        latency_ms = (end_ns - start_ns) / 1_000_000.0
        if record_stats:
            self.events_processed += 1
            self.latencies_ms.append(latency_ms)

        active_rules = sorted({rule_name for rule_name, *_ in candidates})
        emitted: list[AlertRecord] = []
        ts_iso = epoch_to_iso(event.event_time)

        for rule_name, severity, metric_value, threshold, message, details in candidates:
            cd_key = (tenant_id, event.asset_id, rule_name)
            last_ts = self._last_alert_ts.get(cd_key)
            if last_ts is not None and (event.event_time - last_ts) < self.config.cooldown_seconds:
                if record_stats:
                    self.suppressed_duplicates += 1
                continue
            self._last_alert_ts[cd_key] = event.event_time
            if record_stats:
                self.alerts_emitted += 1
            alert_id = _make_alert_id(tenant_id, event.asset_id, rule_name, event.event_time)
            emitted.append(
                AlertRecord(
                    alert_id=alert_id,
                    tenant_id=tenant_id,
                    asset_id=event.asset_id,
                    alert_type=rule_name,
                    severity=severity,
                    event_time=event.event_time,
                    event_ts_iso=ts_iso,
                    processing_latency_ms=round(latency_ms, 4),
                    metric_value=round(metric_value, 3),
                    threshold_value=round(threshold, 3),
                    window_size=len(window),
                    dedup_key=f"{tenant_id}:{event.asset_id}:{rule_name}:{event.event_time:.3f}",
                    message=message,
                    payload=details,
                )
            )
        return emitted, active_rules, False

    def _evaluate_rules(
        self,
        latest: TelemetryEvent,
        window: Sequence[TelemetryEvent],
    ) -> list[tuple[str, str, float, float, str, dict[str, Any]]]:
        cfg = self.config
        triggers: list[tuple[str, str, float, float, str, dict[str, Any]]] = []

        fuel_tail = window[-cfg.low_fuel_min_samples :]
        if len(fuel_tail) >= cfg.low_fuel_min_samples and all(
            e.fuel_pct is not None and e.fuel_pct <= cfg.low_fuel_threshold_pct for e in fuel_tail
        ):
            avg_fuel = sum(float(e.fuel_pct) for e in fuel_tail if e.fuel_pct is not None) / len(
                fuel_tail
            )
            cur_fuel = float(latest.fuel_pct if latest.fuel_pct is not None else avg_fuel)
            severity = "critical" if cur_fuel <= cfg.low_fuel_critical_pct else "warning"
            triggers.append(
                (
                    "low_fuel",
                    severity,
                    cur_fuel,
                    cfg.low_fuel_threshold_pct,
                    f"{latest.asset_id} sustained low fuel: {cur_fuel:.1f}% (avg={avg_fuel:.1f}%)",
                    {
                        "avg_fuel_pct": round(avg_fuel, 2),
                        "samples": len(fuel_tail),
                        "route_id": latest.route_id,
                    },
                )
            )

        stop_suffix: list[TelemetryEvent] = []
        for ev in reversed(window):
            if ev.speed <= cfg.stop_speed_threshold_kmh:
                stop_suffix.append(ev)
            else:
                break
        if len(stop_suffix) >= cfg.prolonged_stop_min_samples:
            duration_s = stop_suffix[0].event_time - stop_suffix[-1].event_time
            if duration_s >= cfg.prolonged_stop_seconds:
                severity = (
                    "critical" if duration_s >= cfg.prolonged_stop_seconds * 2 else "warning"
                )
                triggers.append(
                    (
                        "prolonged_stop",
                        severity,
                        duration_s,
                        cfg.prolonged_stop_seconds,
                        f"{latest.asset_id} prolonged stop for {duration_s:.0f}s (speed={latest.speed:.1f} km/h)",
                        {
                            "stop_duration_s": round(duration_s, 1),
                            "samples": len(stop_suffix),
                            "route_id": latest.route_id,
                        },
                    )
                )

        route_tail = window[-cfg.off_route_min_samples :]
        if len(route_tail) >= cfg.off_route_min_samples and all(
            e.corridor_deviation_m >= cfg.off_route_threshold_m for e in route_tail
        ):
            max_dev = max(e.corridor_deviation_m for e in route_tail)
            severity = (
                "critical"
                if latest.corridor_deviation_m >= cfg.off_route_critical_m
                else "warning"
            )
            triggers.append(
                (
                    "off_route",
                    severity,
                    latest.corridor_deviation_m,
                    cfg.off_route_threshold_m,
                    f"{latest.asset_id} off-route deviation: {latest.corridor_deviation_m:.1f}m (max={max_dev:.1f}m)",
                    {
                        "max_deviation_m": round(max_dev, 2),
                        "samples": len(route_tail),
                        "route_id": latest.route_id,
                    },
                )
            )

        return triggers

    def latency_stats_ms(self) -> dict[str, float]:
        if not self.latencies_ms:
            return {"mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
        return {
            "mean": round(sum(self.latencies_ms) / len(self.latencies_ms), 4),
            "p50": round(_percentile(self.latencies_ms, 50), 4),
            "p95": round(_percentile(self.latencies_ms, 95), 4),
            "p99": round(_percentile(self.latencies_ms, 99), 4),
            "max": round(max(self.latencies_ms), 4),
        }


def _resolve_trace_id(explicit: str | None) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    active = Tracer.current_span()
    if active is not None:
        return active.trace_id
    return generate_trace_id()


class LakehousePipeline:
    """Unified real-time telemetry, TransactionalOutbox, SCD2, and order workflow engine."""

    def __init__(
        self,
        db: SingularityDB,
        auth_service: AuthService | None = None,
        *,
        detector_config: DetectorConfig | None = None,
        gis: GeoGISService | None = None,
        outbox: TransactionalOutbox | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.db = db
        self.auth_service = auth_service
        self.config = detector_config or DetectorConfig()
        self.gis = gis if gis is not None else GeoGISService(db)
        self.audit_log = audit_log if audit_log is not None else AuditLog(db)
        self.outbox = outbox if outbox is not None else TransactionalOutbox(db, audit_log=self.audit_log)
        self.truck_scd2 = SCD2Engine(db, "dim_truck_scd2", mode="timestamp", init_table=False)
        self.shipment_scd2 = SCD2Engine(db, "dim_shipment_scd2", mode="date", init_table=False)
        self.detector = SlidingWindowAlertDetector(config=self.config)
        self._lock = threading.RLock()
        self._hydrated_tenants: set[str] = set()
        self._clean_streak: dict[tuple[str, str], int] = defaultdict(int)
        self._last_fence_alert_ts: dict[tuple[str, str, str], float] = {}

    def _verify_optional_token(self, access_token: str | None) -> dict[str, Any] | None:
        if access_token is None or self.auth_service is None:
            return None
        return self.auth_service.verify_access_token(access_token)

    def _hydrate_tenant_locked(self, conn: sqlite3.Connection, tenant_id: str) -> None:
        if tenant_id in self._hydrated_tenants:
            return
        rows = conn.execute(
            """
            SELECT event_id, asset_id, asset_type, ts, lat, lon, x, y,
                   speed, fuel_pct, battery_pct, heading, status, payload_json
            FROM telemetry_events
            WHERE tenant_id = ?
            ORDER BY ts ASC, event_id ASC
            """,
            (tenant_id,),
        ).fetchall()
        for r in rows:
            extra = json.loads(r["payload_json"] or "{}")
            ev = TelemetryEvent(
                event_id=str(r["event_id"]),
                asset_id=str(r["asset_id"]),
                event_time=iso_to_epoch(str(r["ts"])),
                speed=float(r["speed"]),
                fuel_pct=float(r["fuel_pct"]) if r["fuel_pct"] is not None else None,
                battery_pct=float(r["battery_pct"]) if r["battery_pct"] is not None else None,
                corridor_deviation_m=float(extra.get("corridor_deviation_m") or 0.0),
                lat=float(r["lat"]) if r["lat"] is not None else None,
                lon=float(r["lon"]) if r["lon"] is not None else None,
                route_id=str(extra.get("route_id") or "R-DEFAULT"),
                asset_type=str(r["asset_type"] or "truck"),
                x=float(r["x"]) if r["x"] is not None else None,
                y=float(r["y"]) if r["y"] is not None else None,
                heading=float(r["heading"]) if r["heading"] is not None else None,
                status=str(r["status"] or "OK"),
            )
            self.detector.process_event(ev, tenant_id=tenant_id, record_stats=False)
        self._hydrated_tenants.add(tenant_id)

    # ------------------------------------------------------------------
    # Orders state machine & optimistic locking
    # ------------------------------------------------------------------
    @staticmethod
    def _order_dict(row: sqlite3.Row | Mapping[str, Any]) -> dict[str, Any]:
        item = dict(row)
        meta = json.loads(item.pop("meta_json", "{}") or "{}")
        item["meta"] = meta
        item["history"] = meta.get("history", [])
        item["truck_id"] = item.get("assigned_asset_id")
        return item

    def _transition_order_locked(
        self,
        conn: sqlite3.Connection,
        order_id: str,
        target_state: str,
        *,
        actor: str,
        tenant_id: str | None = None,
        expected_version: int | None = None,
        reason: str = "",
        idempotency_key: str | None = None,
        trace_id: str | None = None,
        max_attempts: int = 4,
        now: float,
    ) -> dict[str, Any]:
        target = target_state.strip().upper()
        if target not in ORDER_STATES:
            raise InvalidStateTransitionError(f"Unknown target order state: {target}")
        row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
            raise OrderNotFoundError(f"Order '{order_id}' not found")

        cur_state = str(row["status"])
        cur_version = int(row["version"])
        if expected_version is not None and cur_version != int(expected_version):
            raise ConflictError(
                f"Version conflict on order '{order_id}': expected {expected_version}, actual {cur_version}"
            )
        if target not in ORDER_TRANSITIONS[cur_state]:
            raise InvalidStateTransitionError(
                f"Cannot transition order from {cur_state} to {target}"
            )

        meta = json.loads(row["meta_json"] or "{}")
        history = list(meta.get("history", []))
        next_version = cur_version + 1
        history.append(
            {
                "from_state": cur_state,
                "to_state": target,
                "actor": actor,
                "reason": reason or f"transition_to_{target.lower()}",
                "version": next_version,
                "ts": now,
                "trace_id": trace_id,
            }
        )
        meta["history"] = history
        meta_json = json.dumps(meta, ensure_ascii=False, sort_keys=True)

        extra_where = {"tenant_id": tenant_id} if tenant_id is not None else None
        try:
            actual_ver = optimistic_update(
                conn,
                "orders",
                "order_id",
                order_id,
                cur_version,
                {
                    "status": target,
                    "updated_at": now,
                    "trace_id": trace_id or row["trace_id"],
                    "meta_json": meta_json,
                },
                extra_where=extra_where,
            )
        except OptimisticLockError as exc:
            raise ConflictError(str(exc)) from exc

        idem = idempotency_key or f"outbox:{order_id}:v{actual_ver}:{target}"
        enq = self.outbox.enqueue(
            aggregate_type="order",
            aggregate_id=order_id,
            event_type=f"order.{target.lower()}",
            idempotency_key=idem,
            tenant_id=str(row["tenant_id"]),
            payload={
                "order_id": order_id,
                "tenant_id": str(row["tenant_id"]),
                "assigned_asset_id": row["assigned_asset_id"],
                "from_state": cur_state,
                "to_state": target,
                "version": actual_ver,
                "actor": actor,
                "reason": reason,
            },
            max_attempts=max_attempts,
            trace_id=trace_id,
            now=now,
            conn=conn,
        )
        updated = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        return {"order": self._order_dict(updated), "event_id": enq["event"]["event_id"]}

    def create_order(
        self,
        *,
        idempotency_key: str,
        sku: str,
        qty: int = 1,
        amount: float = 0.0,
        customer_id: str = "cust_default",
        tenant_id: str = "default",
        assigned_asset_id: str | None = None,
        actor: str = "order-service",
        trace_id: str | None = None,
        max_attempts: int = 4,
        now: float | None = None,
        access_token: str | None = None,
    ) -> dict[str, Any]:
        self._verify_optional_token(access_token)
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key is required")
        if int(qty) <= 0:
            raise ValueError("qty must be > 0")
        if float(amount) < 0:
            raise ValueError("amount must be >= 0")

        ts = time.time() if now is None else float(now)
        eff_trace = _resolve_trace_id(trace_id)
        order_id = f"ord_{secrets.token_hex(8)}"
        clean_asset = (
            assigned_asset_id.strip()
            if isinstance(assigned_asset_id, str) and assigned_asset_id.strip()
            else None
        )
        meta_json = json.dumps(
            {
                "history": [
                    {
                        "from_state": None,
                        "to_state": "PENDING",
                        "actor": actor,
                        "reason": "order_created",
                        "version": 1,
                        "ts": ts,
                        "trace_id": eff_trace,
                    }
                ]
            },
            ensure_ascii=False,
            sort_keys=True,
        )

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM orders WHERE idempotency_key = ?", (key,)
            ).fetchone()
            if existing is not None:
                return {"order": self._order_dict(existing), "deduplicated": True, "event_id": None}

            conn.execute(
                """
                INSERT INTO orders
                    (order_id, tenant_id, customer_id, sku, qty, amount, status,
                     assigned_asset_id, version, idempotency_key, trace_id,
                     created_at, updated_at, meta_json)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    tenant_id,
                    customer_id,
                    sku,
                    int(qty),
                    float(amount),
                    clean_asset,
                    key,
                    eff_trace,
                    ts,
                    ts,
                    meta_json,
                ),
            )
            enq = self.outbox.enqueue(
                aggregate_type="order",
                aggregate_id=order_id,
                event_type="order.created",
                idempotency_key=f"outbox:{key}:v1",
                tenant_id=tenant_id,
                payload={
                    "order_id": order_id,
                    "sku": sku,
                    "qty": int(qty),
                    "amount": float(amount),
                    "assigned_asset_id": clean_asset,
                    "status": "PENDING",
                    "version": 1,
                },
                max_attempts=max_attempts,
                trace_id=eff_trace,
                now=ts,
                conn=conn,
            )
            self.audit_log.record(
                "order.created",
                actor=actor,
                tenant_id=tenant_id,
                resource_type="order",
                resource_id=order_id,
                trace_id=eff_trace,
                detail={"sku": sku, "qty": int(qty), "assigned_asset_id": clean_asset},
                now=ts,
                conn=conn,
            )
            row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        return {
            "order": self._order_dict(row),
            "deduplicated": False,
            "event_id": enq["event"]["event_id"],
        }

    def transition_order(
        self,
        order_id: str,
        to_state: str,
        *,
        actor: str = "operator",
        tenant_id: str | None = None,
        expected_version: int | None = None,
        reason: str = "",
        trace_id: str | None = None,
        max_attempts: int = 4,
        now: float | None = None,
        access_token: str | None = None,
    ) -> dict[str, Any]:
        self._verify_optional_token(access_token)
        ts = time.time() if now is None else float(now)
        eff_trace = _resolve_trace_id(trace_id)
        with self.db.transaction() as conn:
            result = self._transition_order_locked(
                conn,
                order_id,
                to_state,
                actor=actor,
                tenant_id=tenant_id,
                expected_version=expected_version,
                reason=reason,
                trace_id=eff_trace,
                max_attempts=max_attempts,
                now=ts,
            )
            self.audit_log.record(
                f"order.{to_state.strip().lower()}",
                actor=actor,
                tenant_id=result["order"]["tenant_id"],
                resource_type="order",
                resource_id=order_id,
                trace_id=eff_trace,
                detail={
                    "to_state": result["order"]["status"],
                    "version": result["order"]["version"],
                    "reason": reason,
                },
                now=ts,
                conn=conn,
            )
        return result

    def get_order(self, order_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM orders WHERE order_id = ?", (order_id,))
        if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
            raise OrderNotFoundError(f"Order '{order_id}' not found")
        return self._order_dict(row)

    def list_orders(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if status is not None and status.strip():
            clauses.append("status = ?")
            params.append(status.strip().upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query_all(
            f"SELECT * FROM orders {where} ORDER BY created_at DESC, order_id DESC LIMIT ?",
            params,
        )
        return [self._order_dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Real-time telemetry -> alert -> outbox -> SCD2 -> order escalation
    # ------------------------------------------------------------------
    def _ensure_truck_scd2_initialized_locked(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        event: TelemetryEvent,
        ts_iso: str,
    ) -> sqlite3.Row:
        cur = conn.execute(
            """
            SELECT * FROM dim_truck_scd2
            WHERE tenant_id = ? AND entity_key = ? AND is_current = 1
            """,
            (tenant_id, event.asset_id),
        ).fetchone()
        if cur is not None:
            return cur
        attrs = {
            "route_id": event.route_id,
            "asset_type": event.asset_type,
            "severity": "none",
            "active_rules": [],
            "last_alert_id": None,
            "last_fuel_pct": event.fuel_pct,
            "last_battery_pct": event.battery_pct,
            "last_speed": event.speed,
            "last_deviation_m": event.corridor_deviation_m,
        }
        self.truck_scd2.upsert(
            event.asset_id,
            "HEALTHY",
            attrs,
            ts_iso,
            tenant_id=tenant_id,
            reason="initial_telemetry",
            conn=conn,
        )
        return conn.execute(
            """
            SELECT * FROM dim_truck_scd2
            WHERE tenant_id = ? AND entity_key = ? AND is_current = 1
            """,
            (tenant_id, event.asset_id),
        ).fetchone()

    def _transition_truck_scd2_locked(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event: TelemetryEvent,
        ts_iso: str,
        health_state: str,
        severity: str,
        active_rules: Sequence[str],
        last_alert_id: str | None,
        reason: str,
    ) -> bool:
        cur = self._ensure_truck_scd2_initialized_locked(conn, tenant_id, event, ts_iso)
        sorted_rules = sorted(set(active_rules))
        cur_attrs = json.loads(cur["attrs_json"] or "{}")
        cur_sig = (
            str(cur["state"]),
            str(cur_attrs.get("severity", "none")),
            sorted(set(cur_attrs.get("active_rules", []))),
            str(cur_attrs.get("route_id", "")),
        )
        new_sig = (health_state, severity, sorted_rules, event.route_id)
        if cur_sig == new_sig:
            return False

        new_attrs = {
            "route_id": event.route_id,
            "asset_type": event.asset_type,
            "severity": severity,
            "active_rules": sorted_rules,
            "last_alert_id": last_alert_id,
            "last_fuel_pct": event.fuel_pct,
            "last_battery_pct": event.battery_pct,
            "last_speed": event.speed,
            "last_deviation_m": event.corridor_deviation_m,
        }

        if ts_iso > str(cur["valid_from"]):
            outcome = self.truck_scd2.upsert(
                event.asset_id,
                health_state,
                new_attrs,
                ts_iso,
                tenant_id=tenant_id,
                reason=reason,
                conn=conn,
            )
            return outcome in ("inserted", "updated")

        # Same-tick transition: merge in place to preserve strict [valid_from, valid_to) intervals.
        if str(cur["valid_from"]) == ts_iso:
            if cur["state"] == "ALERTING" and health_state == "ALERTING":
                merged_rules = sorted(set(cur_attrs.get("active_rules", [])) | set(sorted_rules))
                merged_sev = _max_severity(str(cur_attrs.get("severity", "none")), severity)
                merged_attrs = {
                    **new_attrs,
                    "severity": merged_sev,
                    "active_rules": merged_rules,
                    "last_alert_id": last_alert_id or cur_attrs.get("last_alert_id"),
                }
                merged_hash = compute_row_hash("ALERTING", merged_attrs)
                conn.execute(
                    """
                    UPDATE dim_truck_scd2
                    SET attrs_json = ?, row_hash = ?, updated_reason = ?
                    WHERE sk = ?
                    """,
                    (
                        json.dumps(merged_attrs, ensure_ascii=False, sort_keys=True),
                        merged_hash,
                        reason,
                        cur["sk"],
                    ),
                )
                return True
            if cur["state"] == "HEALTHY" and health_state == "ALERTING":
                new_hash = compute_row_hash(health_state, new_attrs)
                conn.execute(
                    """
                    UPDATE dim_truck_scd2
                    SET state = ?, attrs_json = ?, row_hash = ?, updated_reason = ?
                    WHERE sk = ?
                    """,
                    (
                        health_state,
                        json.dumps(new_attrs, ensure_ascii=False, sort_keys=True),
                        new_hash,
                        reason,
                        cur["sk"],
                    ),
                )
                return True
        return False

    def ingest_telemetry(
        self,
        events: Sequence[TelemetryEvent | Mapping[str, Any]],
        *,
        tenant_id: str = "default",
        escalate_orders: bool = True,
        check_geofences: bool = True,
        actor: str = "telemetry-ingestor",
        trace_id: str | None = None,
        max_attempts: int = 4,
        access_token: str | None = None,
    ) -> dict[str, Any]:
        """Atomically ingest telemetry -> detect alerts & geo-fences -> outbox -> SCD2 -> orders."""
        self._verify_optional_token(access_token)
        now_ts = time.time()
        eff_trace = _resolve_trace_id(trace_id)

        ingested = 0
        duplicate_events_skipped = 0
        late_dropped = 0
        new_alerts: list[dict[str, Any]] = []
        duplicate_alerts_suppressed = 0
        outbox_created = 0
        scd2_transitions = 0
        recoveries = 0
        geo_fence_violations = 0
        orders_escalated: list[dict[str, Any]] = []

        if check_geofences:
            self.gis.ensure_seeded(tenant_id)

        coerced = [_coerce_event(ev) for ev in events]

        with self._lock, self.db.transaction() as conn:
            self._hydrate_tenant_locked(conn, tenant_id)
            for event in coerced:
                ts_iso = epoch_to_iso(event.event_time)
                payload_dict = {
                    "route_id": event.route_id,
                    "corridor_deviation_m": event.corridor_deviation_m,
                    **event.extra,
                }
                ins_ev = conn.execute(
                    """
                    INSERT OR IGNORE INTO telemetry_events
                        (event_id, tenant_id, asset_id, asset_type, ts, lat, lon, x, y,
                         speed, fuel_pct, battery_pct, heading, status, payload_json, trace_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        tenant_id,
                        event.asset_id,
                        event.asset_type,
                        ts_iso,
                        event.lat,
                        event.lon,
                        event.x,
                        event.y,
                        event.speed,
                        event.fuel_pct,
                        event.battery_pct,
                        event.heading,
                        event.status,
                        json.dumps(payload_dict, ensure_ascii=False, sort_keys=True),
                        eff_trace,
                    ),
                )
                if ins_ev.rowcount == 0:
                    duplicate_events_skipped += 1
                    continue

                ingested += 1
                self._ensure_truck_scd2_initialized_locked(conn, tenant_id, event, ts_iso)
                emitted, active_rules, dropped = self.detector.process_event(
                    event, tenant_id=tenant_id
                )
                if dropped:
                    late_dropped += 1
                    continue

                # Restricted geo-fence violation wired into the exact same atomic closed loop.
                if check_geofences and event.lat is not None and event.lon is not None:
                    hits = self.gis.check_restricted_violations(
                        event.lat, event.lon, tenant_id=tenant_id
                    )
                    if hits:
                        active_rules = sorted({*active_rules, "geo_fence_violation"})
                        for hit in hits:
                            cd_key = (tenant_id, event.asset_id, hit["fence_id"])
                            last_ts = self._last_fence_alert_ts.get(cd_key)
                            if (
                                last_ts is not None
                                and (event.event_time - last_ts) < self.config.cooldown_seconds
                            ):
                                self.detector.suppressed_duplicates += 1
                                continue
                            self._last_fence_alert_ts[cd_key] = event.event_time
                            geo_fence_violations += 1
                            rule_key = f"geo_fence_violation:{hit['fence_id']}"
                            emitted.append(
                                AlertRecord(
                                    alert_id=_make_alert_id(
                                        tenant_id, event.asset_id, rule_key, event.event_time
                                    ),
                                    tenant_id=tenant_id,
                                    asset_id=event.asset_id,
                                    alert_type="geo_fence_violation",
                                    severity="critical",
                                    event_time=event.event_time,
                                    event_ts_iso=ts_iso,
                                    processing_latency_ms=0.05,
                                    metric_value=1.0,
                                    threshold_value=0.0,
                                    window_size=1,
                                    dedup_key=f"{tenant_id}:{event.asset_id}:{rule_key}:{event.event_time:.3f}",
                                    message=(
                                        f"{event.asset_id} entered restricted geo-fence "
                                        f"{hit['fence_id']} ({hit['name']})"
                                    ),
                                    payload={
                                        "fence_id": hit["fence_id"],
                                        "fence_name": hit["name"],
                                        "lat": event.lat,
                                        "lon": event.lon,
                                        "route_id": event.route_id,
                                    },
                                )
                            )

                streak_key = (tenant_id, event.asset_id)
                if active_rules:
                    self._clean_streak[streak_key] = 0
                else:
                    self._clean_streak[streak_key] += 1

                for alert in emitted:
                    full_payload = {
                        **alert.payload,
                        "event_ts_iso": alert.event_ts_iso,
                        "processing_latency_ms": alert.processing_latency_ms,
                        "window_size": alert.window_size,
                    }
                    ins_alr = conn.execute(
                        """
                        INSERT OR IGNORE INTO alerts
                            (alert_id, tenant_id, asset_id, alert_type, severity, status,
                             message, dedup_key, metric_value, threshold_value, trace_id,
                             created_at, payload_json)
                        VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            alert.alert_id,
                            tenant_id,
                            alert.asset_id,
                            alert.alert_type,
                            alert.severity,
                            alert.message,
                            alert.dedup_key,
                            alert.metric_value,
                            alert.threshold_value,
                            eff_trace,
                            alert.event_time,
                            json.dumps(full_payload, ensure_ascii=False, sort_keys=True),
                        ),
                    )
                    if ins_alr.rowcount == 0:
                        duplicate_alerts_suppressed += 1
                        continue

                    new_alerts.append(asdict(alert))

                    # (a) Atomic TransactionalOutbox event with deterministic alert idempotency key.
                    enq = self.outbox.enqueue(
                        aggregate_type="asset",
                        aggregate_id=alert.asset_id,
                        event_type="asset.alert.triggered",
                        idempotency_key=f"alert:{alert.alert_id}",
                        tenant_id=tenant_id,
                        payload={
                            "alert_id": alert.alert_id,
                            "asset_id": alert.asset_id,
                            "alert_type": alert.alert_type,
                            "severity": alert.severity,
                            "event_ts_iso": alert.event_ts_iso,
                            "metric_value": alert.metric_value,
                            "threshold_value": alert.threshold_value,
                            "message": alert.message,
                        },
                        max_attempts=max_attempts,
                        trace_id=eff_trace,
                        now=now_ts,
                        conn=conn,
                    )
                    if not enq["deduplicated"]:
                        outbox_created += 1

                    # (b) Atomic dim_truck_scd2 transition (HEALTHY/RECOVERED -> ALERTING).
                    if self._transition_truck_scd2_locked(
                        conn,
                        tenant_id=tenant_id,
                        event=event,
                        ts_iso=ts_iso,
                        health_state="ALERTING",
                        severity=alert.severity,
                        active_rules=active_rules or [alert.alert_type],
                        last_alert_id=alert.alert_id,
                        reason=f"alert:{alert.alert_type}:{alert.severity}",
                    ):
                        scd2_transitions += 1

                    # (c) Optimistic-lock order escalation on critical alerts.
                    if escalate_orders and alert.severity == "critical":
                        active_orders = conn.execute(
                            """
                            SELECT order_id, version FROM orders
                            WHERE tenant_id = ? AND assigned_asset_id = ? AND status = 'PROCESSING'
                            ORDER BY created_at ASC
                            """,
                            (tenant_id, alert.asset_id),
                        ).fetchall()
                        for ord_row in active_orders:
                            esc = self._transition_order_locked(
                                conn,
                                str(ord_row["order_id"]),
                                "DELAYED",
                                actor="alert-bridge",
                                tenant_id=tenant_id,
                                expected_version=int(ord_row["version"]),
                                reason=f"critical_{alert.alert_type}:{alert.alert_id}",
                                idempotency_key=(
                                    f"order_escalation:{ord_row['order_id']}"
                                    f":v{int(ord_row['version']) + 1}:{alert.alert_id}"
                                ),
                                trace_id=eff_trace,
                                max_attempts=max_attempts,
                                now=now_ts,
                            )
                            orders_escalated.append(
                                {
                                    "order_id": esc["order"]["order_id"],
                                    "asset_id": alert.asset_id,
                                    "alert_id": alert.alert_id,
                                    "status": esc["order"]["status"],
                                    "version": esc["order"]["version"],
                                }
                            )
                            outbox_created += 1
                            self.audit_log.record(
                                "order.escalated_by_alert",
                                actor="alert-bridge",
                                tenant_id=tenant_id,
                                resource_type="order",
                                resource_id=esc["order"]["order_id"],
                                trace_id=eff_trace,
                                detail={
                                    "asset_id": alert.asset_id,
                                    "alert_id": alert.alert_id,
                                    "alert_type": alert.alert_type,
                                    "new_version": esc["order"]["version"],
                                },
                                now=now_ts,
                                conn=conn,
                            )

                # Transition ALERTING -> RECOVERED after consecutive clean ticks.
                if (
                    not active_rules
                    and self._clean_streak[streak_key] >= self.config.recovery_clean_samples
                ):
                    cur_truck = conn.execute(
                        """
                        SELECT state FROM dim_truck_scd2
                        WHERE tenant_id = ? AND entity_key = ? AND is_current = 1
                        """,
                        (tenant_id, event.asset_id),
                    ).fetchone()
                    if cur_truck is not None and cur_truck["state"] == "ALERTING":
                        if self._transition_truck_scd2_locked(
                            conn,
                            tenant_id=tenant_id,
                            event=event,
                            ts_iso=ts_iso,
                            health_state="RECOVERED",
                            severity="none",
                            active_rules=[],
                            last_alert_id=None,
                            reason="telemetry_recovered",
                        ):
                            scd2_transitions += 1
                            recoveries += 1
                            rec_enq = self.outbox.enqueue(
                                aggregate_type="asset",
                                aggregate_id=event.asset_id,
                                event_type="asset.recovered",
                                idempotency_key=f"recovery:{tenant_id}:{event.asset_id}:{ts_iso}",
                                tenant_id=tenant_id,
                                payload={
                                    "asset_id": event.asset_id,
                                    "event_ts_iso": ts_iso,
                                    "fuel_pct": event.fuel_pct,
                                    "speed": event.speed,
                                    "corridor_deviation_m": event.corridor_deviation_m,
                                },
                                max_attempts=max_attempts,
                                trace_id=eff_trace,
                                now=now_ts,
                                conn=conn,
                            )
                            if not rec_enq["deduplicated"]:
                                outbox_created += 1

            if ingested > 0 or duplicate_events_skipped > 0:
                self.audit_log.record(
                    "telemetry.batch_ingested",
                    actor=actor,
                    tenant_id=tenant_id,
                    resource_type="telemetry",
                    trace_id=eff_trace,
                    detail={
                        "received": len(coerced),
                        "ingested": ingested,
                        "duplicate_events_skipped": duplicate_events_skipped,
                        "alerts_triggered": len(new_alerts),
                        "geo_fence_violations": geo_fence_violations,
                        "outbox_created": outbox_created,
                        "scd2_transitions": scd2_transitions,
                        "orders_escalated": len(orders_escalated),
                    },
                    now=now_ts,
                    conn=conn,
                )

        by_rule = Counter(a["alert_type"] for a in new_alerts)
        by_sev = Counter(a["severity"] for a in new_alerts)
        return {
            "trace_id": eff_trace,
            "received": len(coerced),
            "ingested": ingested,
            "duplicate_events_skipped": duplicate_events_skipped,
            "late_events_dropped": late_dropped,
            "alerts_triggered": len(new_alerts),
            "geo_fence_violations": geo_fence_violations,
            "duplicate_alerts_suppressed": duplicate_alerts_suppressed,
            "suppressed_cooldown": self.detector.suppressed_duplicates,
            "alerts_by_rule": dict(sorted(by_rule.items())),
            "alerts_by_severity": dict(sorted(by_sev.items())),
            "outbox_created": outbox_created,
            "scd2_transitions": scd2_transitions,
            "truck_recoveries": recoveries,
            "orders_escalated": orders_escalated,
            "latency_ms": self.detector.latency_stats_ms(),
        }

    def list_telemetry(
        self,
        *,
        tenant_id: str | None = None,
        asset_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if asset_id is not None:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query_all(
            f"SELECT * FROM telemetry_events {where} ORDER BY ts DESC, event_id DESC LIMIT ?",
            params,
        )
        for r in rows:
            extra = json.loads(r.pop("payload_json", "{}") or "{}")
            r["payload"] = extra
            r["route_id"] = extra.get("route_id")
            r["corridor_deviation_m"] = extra.get("corridor_deviation_m", 0.0)
        return rows

    def list_alerts(
        self,
        *,
        tenant_id: str | None = None,
        severity: str | None = None,
        asset_id: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if asset_id is not None:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.db.query_all(
            f"SELECT * FROM alerts {where} ORDER BY created_at DESC, alert_id LIMIT ?",
            [*params, max(1, min(int(limit), 500))],
        )
        agg_rows = self.db.query_all(
            f"SELECT alert_type, severity, asset_id, payload_json FROM alerts {where}",
            params,
        )
        ev_count_row = self.db.query_one(
            "SELECT COUNT(*) AS cnt FROM telemetry_events"
            + (" WHERE tenant_id = ?" if tenant_id is not None else ""),
            ((tenant_id,) if tenant_id is not None else ()),
        )
        for r in rows:
            r["payload"] = json.loads(r.pop("payload_json", "{}") or "{}")
            r["rule_name"] = r["alert_type"]
            r["truck_id"] = r["asset_id"]

        by_rule = Counter(r["alert_type"] for r in agg_rows)
        by_sev = Counter(r["severity"] for r in agg_rows)
        by_asset = Counter(r["asset_id"] for r in agg_rows)
        return {
            "alerts": rows,
            "summary": {
                "total_events": int(ev_count_row["cnt"]) if ev_count_row else 0,
                "total_alerts": len(agg_rows),
                "by_rule": dict(sorted(by_rule.items())),
                "by_severity": dict(sorted(by_sev.items())),
                "by_asset": dict(sorted(by_asset.items())),
                "suppressed_cooldown": self.detector.suppressed_duplicates,
                "late_events_dropped": self.detector.late_events_dropped,
                "latency_ms": self.detector.latency_stats_ms(),
            },
        }

    def ack_alert(self, alert_id: str, *, actor: str = "operator", tenant_id: str | None = None) -> dict[str, Any]:
        ts = time.time()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
                raise AlertNotFoundError(f"Alert '{alert_id}' not found")
            conn.execute(
                "UPDATE alerts SET status = 'ACK', acked_at = ? WHERE alert_id = ?",
                (ts, alert_id),
            )
            self.audit_log.record(
                "alert.acknowledged",
                actor=actor,
                tenant_id=str(row["tenant_id"]),
                resource_type="alert",
                resource_id=alert_id,
                trace_id=row["trace_id"],
                detail={"asset_id": row["asset_id"], "alert_type": row["alert_type"]},
                now=ts,
                conn=conn,
            )
            updated = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        out = dict(updated)
        out["payload"] = json.loads(out.pop("payload_json", "{}") or "{}")
        return out

    def resolve_alert(
        self, alert_id: str, *, actor: str = "operator", tenant_id: str | None = None
    ) -> dict[str, Any]:
        ts = time.time()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if row is None or (tenant_id is not None and row["tenant_id"] != tenant_id):
                raise AlertNotFoundError(f"Alert '{alert_id}' not found")
            conn.execute(
                "UPDATE alerts SET status = 'RESOLVED', resolved_at = ? WHERE alert_id = ?",
                (ts, alert_id),
            )
            self.audit_log.record(
                "alert.resolved",
                actor=actor,
                tenant_id=str(row["tenant_id"]),
                resource_type="alert",
                resource_id=alert_id,
                trace_id=row["trace_id"],
                detail={"asset_id": row["asset_id"], "alert_type": row["alert_type"]},
                now=ts,
                conn=conn,
            )
            updated = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        out = dict(updated)
        out["payload"] = json.loads(out.pop("payload_json", "{}") or "{}")
        return out

    # ------------------------------------------------------------------
    # Transactional Outbox dispatch & DLQ replay
    # ------------------------------------------------------------------
    def dispatch_outbox(
        self,
        handler: Callable[[dict[str, Any]], Any] | None = None,
        *,
        worker_id: str = "lakehouse-dispatcher",
        limit: int = 50,
        lease_seconds: float = 30.0,
        now: float | None = None,
        simulate_flaky: bool = False,
        fail_count: int = 0,
    ) -> dict[str, Any]:
        """Claim due outbox events, apply idempotently via `inbox_applied`, retry or DLQ."""
        ts = time.time() if now is None else float(now)
        claimed = self.outbox.claim_batch(
            worker_id, limit=limit, lease_seconds=lease_seconds, now=ts
        )
        summary = {
            "claimed": len(claimed),
            "delivered": 0,
            "skipped_duplicate": 0,
            "retried": 0,
            "dead_lettered": 0,
        }
        remaining_failures = int(fail_count) if simulate_flaky else 0
        for ev in claimed:
            eid = ev["event_id"]
            try:
                if remaining_failures > 0:
                    remaining_failures -= 1
                    raise RuntimeError("simulated downstream timeout (503)")

                def _apply() -> Any:
                    return handler(ev) if handler is not None else {"ack": True}

                _, deduplicated = self.outbox.apply_inbox_idempotent(
                    idempotency_key=ev["idempotency_key"],
                    handler=_apply,
                    event_id=eid,
                    event_type=ev["event_type"],
                    aggregate_id=ev["aggregate_id"],
                    tenant_id=ev["tenant_id"],
                    payload=ev["payload"],
                    now=ts,
                )
            except Exception as exc:
                next_state = self.outbox.mark_failed(
                    eid, worker_id, f"{type(exc).__name__}: {exc}", now=ts
                )
                if next_state == "DEAD_LETTER":
                    summary["dead_lettered"] += 1
                elif next_state == "PENDING":
                    summary["retried"] += 1
            else:
                if self.outbox.mark_delivered(eid, worker_id, now=ts):
                    if deduplicated:
                        summary["skipped_duplicate"] += 1
                    else:
                        summary["delivered"] += 1
        return summary

    def replay_dead_letter(
        self,
        *,
        event_id: str | None = None,
        tenant_id: str | None = None,
        actor: str = "operator",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Replay a single `DEAD_LETTER` event or batch-replay all matching DLQ events."""
        if event_id is not None:
            self.outbox.replay_dead_letter(event_id, actor=actor, now=now)
            return {"replayed": 1, "event_ids": [event_id]}

        targets = self.outbox.list_events(status="DEAD_LETTER", tenant_id=tenant_id, limit=500)
        replayed_ids: list[str] = []
        for ev in targets:
            try:
                self.outbox.replay_dead_letter(ev["event_id"], actor=actor, now=now)
                replayed_ids.append(ev["event_id"])
            except OutboxError:
                continue
        return {"replayed": len(replayed_ids), "event_ids": replayed_ids}

    def list_outbox(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        return {
            "events": self.outbox.list_events(tenant_id=tenant_id, status=status, limit=limit),
            "dead_letters": self.outbox.list_dead_letters(limit=limit),
            "metrics": self.outbox.stats(tenant_id=tenant_id),
        }

    def get_outbox_metrics(self, *, tenant_id: str | None = None) -> dict[str, int]:
        return self.outbox.stats(tenant_id=tenant_id)

    # ------------------------------------------------------------------
    # Dual SCD2 Warehouse (dim_truck_scd2 + dim_shipment_scd2) & Auditor
    # ------------------------------------------------------------------
    def apply_shipment_batch(
        self,
        batch_date: str,
        records: Sequence[ShipmentSnapshot],
        *,
        tenant_id: str = "default",
        track_deletes: bool = False,
        actor: str = "scd2-etl",
    ) -> dict[str, Any]:
        mapping: dict[str, tuple[str, dict[str, Any]]] = {}
        for rec in records:
            if rec.shipment_id in mapping:
                raise ValueError(f"Duplicate shipment_id {rec.shipment_id!r} in batch {batch_date}")
            mapping[rec.shipment_id] = (
                rec.status,
                {
                    "asset_id": rec.asset_id,
                    "truck_id": rec.asset_id,
                    "hub_city": rec.hub_city,
                    "cargo_weight_kg": round(float(rec.cargo_weight_kg), 3),
                    "route_id": rec.route_id,
                },
            )
        summary = self.shipment_scd2.apply_snapshot(
            mapping,
            batch_date,
            tenant_id=tenant_id,
            close_missing=track_deletes,
            reason=f"batch:{batch_date}",
        )
        self.audit_log.record(
            "scd2.shipment_batch_applied",
            actor=actor,
            tenant_id=tenant_id,
            resource_type="dim_shipment_scd2",
            resource_id=batch_date,
            detail=summary,
        )
        return {"batch_date": batch_date, **summary}

    def seed_sample_shipments(
        self, *, tenant_id: str = "default", actor: str = "scd2-etl"
    ) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT COUNT(*) AS cnt FROM dim_shipment_scd2 WHERE tenant_id = ?",
            (tenant_id,),
        )
        if row and int(row["cnt"]) > 0:
            return {
                "seeded": False,
                "reason": "already_loaded",
                "batches": [],
                "audit": self.audit_scd2(tenant_id=tenant_id)["dim_shipment_scd2"],
            }
        results = [
            self.apply_shipment_batch(
                bdate, recs, tenant_id=tenant_id, track_deletes=del_flag, actor=actor
            )
            for bdate, recs, del_flag in build_sample_shipment_batches()
        ]
        return {
            "seeded": True,
            "batches": results,
            "audit": self.audit_scd2(tenant_id=tenant_id)["dim_shipment_scd2"],
        }

    def lookup_truck_as_of(
        self,
        as_of_ts: str,
        *,
        tenant_id: str | None = None,
        asset_id: str | None = None,
        truck_id: str | None = None,
    ) -> list[dict[str, Any]]:
        raw = as_of_ts.strip()
        target = raw if "T" in raw else f"{raw}T23:59:59Z"
        key = asset_id if asset_id is not None else truck_id
        rows = self.truck_scd2.as_of(target, key=key, tenant_id=tenant_id)
        for r in rows:
            r["asset_id"] = r["entity_key"]
            r["truck_id"] = r["entity_key"]
            r["health_state"] = r["state"]
            r["active_rules"] = r["attrs"].get("active_rules", [])
            r["severity"] = r["attrs"].get("severity", "none")
        return rows

    def lookup_shipment_as_of(
        self,
        as_of_date: str,
        *,
        tenant_id: str | None = None,
        shipment_id: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = self.shipment_scd2.as_of(as_of_date[:10], key=shipment_id, tenant_id=tenant_id)
        for r in rows:
            r["shipment_id"] = r["entity_key"]
            r["status"] = r["state"]
        return rows

    def get_truck_history(
        self, asset_id: str | None = None, *, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        if asset_id is not None:
            rows = self.truck_scd2.history(asset_id, tenant_id=tenant_id)
        else:
            raw_rows = self.db.query_all(
                "SELECT * FROM dim_truck_scd2 WHERE tenant_id = ? ORDER BY entity_key, valid_from, sk",
                (tenant_id,),
            )
            rows = [self.truck_scd2._row_to_dict(r) for r in raw_rows]  # noqa: SLF001
        for r in rows:
            r["asset_id"] = r["entity_key"]
            r["truck_id"] = r["entity_key"]
            r["health_state"] = r["state"]
            r["active_rules"] = r["attrs"].get("active_rules", [])
            r["severity"] = r["attrs"].get("severity", "none")
        return rows

    def get_shipment_history(
        self, shipment_id: str, *, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        rows = self.shipment_scd2.history(shipment_id, tenant_id=tenant_id)
        for r in rows:
            r["shipment_id"] = r["entity_key"]
            r["status"] = r["state"]
        return rows

    def list_current_trucks(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        rows = self.truck_scd2.current(tenant_id=tenant_id)
        for r in rows:
            r["asset_id"] = r["entity_key"]
            r["truck_id"] = r["entity_key"]
            r["health_state"] = r["state"]
            r["active_rules"] = r["attrs"].get("active_rules", [])
            r["severity"] = r["attrs"].get("severity", "none")
        return rows

    def audit_scd2(self, *, tenant_id: str | None = None) -> dict[str, Any]:
        shipment_report = self.shipment_scd2.audit(tenant_id=tenant_id).to_dict()
        truck_report = self.truck_scd2.audit(tenant_id=tenant_id).to_dict()
        return {
            "is_valid": bool(shipment_report["is_valid"] and truck_report["is_valid"]),
            "dim_shipment_scd2": shipment_report,
            "dim_truck_scd2": truck_report,
        }

    def seed_demo(self, *, tenant_id: str = "default", seed: int = 42) -> dict[str, Any]:
        """Seed GIS fences, sample orders (`PROCESSING`), fleet telemetry, and shipment SCD2."""
        self.gis.ensure_seeded(tenant_id)
        linked_trucks = ("TRUCK-002", "TRUCK-003", "TRUCK-004", "TRUCK-006")
        orders_created = 0
        for tid in linked_trucks:
            res = self.create_order(
                idempotency_key=f"demo-order:{tenant_id}:{tid}",
                sku="COLD-VAX-500",
                qty=2,
                amount=516.0,
                customer_id="cust_demo",
                tenant_id=tenant_id,
                assigned_asset_id=tid,
                actor="demo-seeder",
            )
            if not res["deduplicated"]:
                orders_created += 1
                self.transition_order(
                    res["order"]["order_id"],
                    "PROCESSING",
                    actor="demo-seeder",
                    tenant_id=tenant_id,
                    expected_version=1,
                    reason="dispatched_to_fleet",
                )
        events = generate_truck_telemetry(seed=seed)
        ingest = self.ingest_telemetry(events, tenant_id=tenant_id)
        shipments = self.seed_sample_shipments(tenant_id=tenant_id)
        return {
            "orders_created": orders_created,
            "ingest": ingest,
            "shipments": shipments,
            "scd2_audit": self.audit_scd2(tenant_id=tenant_id),
        }
