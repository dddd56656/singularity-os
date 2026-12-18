"""Priority cmd_vel mux, 0.5s dead-man watchdog, obstacle emergency stop & accel limiter.

Implements the safety invariants in project_docs/00 & 04:
  - Priority mux: teleop > vision > nav (gated by active mode!)
  - Auto-stop timeout watchdog: 0.5s default (OriginBot auto_stop_on parity)
  - Obstacle emergency stop: 0.20m forward sector blocks forward velocity (allows safe reverse!)
  - Linear/angular velocity & acceleration clamping
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from .kinematics import Twist2D


VALID_MODES = frozenset(
    {
        "idle",
        "manual",
        "teleop",
        "patrol",
        "patrolling",
        "inspecting",
        "line_follow",
        "visual_servo",
        "visual_track",
        "paused",
        "estop",
        "emergency_stop",
        "return_home",
    }
)


@dataclass
class SafetyConfig:
    """Runtime-tunable safety watchdog parameters."""

    auto_stop_on: bool = True
    auto_stop_timeout_sec: float = 0.5
    min_obstacle_stop_dist: float = 0.20
    front_sector_half_angle_rad: float = 0.45  # ~±26 deg forward cone
    max_linear_vel: float = 0.35
    max_angular_vel: float = 1.20
    max_linear_accel: float = 0.80
    max_angular_accel: float = 2.50
    allow_reverse_when_blocked: bool = True


@dataclass(frozen=True)
class WatchdogOutput:
    """Arbitrated and safety-clamped command emitted each control cycle."""

    twist: Twist2D
    active_source: str  # "none" | "teleop" | "vision" | "nav" | "estop"
    timed_out: bool
    obstacle_blocked: bool
    estop_active: bool
    min_obstacle_dist: float


class SafetyWatchdog:
    """Deterministic cmd_vel multiplexer and safety enforcer."""

    def __init__(self, config: Optional[SafetyConfig] = None) -> None:
        self.config = config or SafetyConfig()
        self.mode: str = "patrol"
        self.estop_latched: bool = False
        self._last_cmd: Dict[str, Twist2D] = {
            "teleop": Twist2D(),
            "vision": Twist2D(),
            "nav": Twist2D(),
        }
        self._last_stamp: Dict[str, Optional[float]] = {
            "teleop": None,
            "vision": None,
            "nav": None,
        }
        self._prev_output = Twist2D()
        self._last_update_time: Optional[float] = None
        self._min_front_dist: float = float("inf")

    def set_mode(self, mode: str) -> bool:
        """Switch active mux gating mode; returns False for unknown modes."""
        norm = mode.strip().lower()
        if norm not in VALID_MODES:
            return False
        self.mode = norm
        if norm in ("estop", "emergency_stop"):
            self.estop_latched = True
        return True

    def trigger_estop(self) -> None:
        self.estop_latched = True
        self._prev_output = Twist2D()

    def clear_estop(self) -> None:
        self.estop_latched = False
        if self.mode in ("estop", "emergency_stop"):
            self.mode = "idle"

    def ingest_command(self, source: str, vx: float, omega: float, timestamp_sec: float) -> None:
        """Record an incoming velocity command from teleop, vision, or nav."""
        if source not in self._last_cmd:
            raise ValueError(f"Unknown cmd_vel source '{source}' (expected teleop|vision|nav)")
        self._last_cmd[source] = Twist2D(vx=float(vx), omega=float(omega))
        self._last_stamp[source] = float(timestamp_sec)

    def ingest_front_obstacle_dist(self, min_front_dist_m: float) -> None:
        """Update minimum forward-sector LiDAR obstacle distance in meters."""
        self._min_front_dist = float(min_front_dist_m)

    def _source_allowed(self, source: str) -> bool:
        if self.mode in ("idle", "paused", "estop", "emergency_stop"):
            return False
        if source == "teleop":
            # Teleop operator override is allowed in any active mode
            return True
        if source == "vision":
            return self.mode in (
                "line_follow",
                "visual_servo",
                "visual_track",
                "patrol",
                "patrolling",
                "inspecting",
            )
        if source == "nav":
            return self.mode in ("patrol", "patrolling", "return_home", "inspecting")
        return False

    def _is_fresh(self, source: str, now_sec: float) -> bool:
        stamp = self._last_stamp[source]
        if stamp is None:
            return False
        if not self.config.auto_stop_on:
            return True
        return (now_sec - stamp) <= self.config.auto_stop_timeout_sec

    def _apply_limits(self, target: Twist2D, dt: float) -> Twist2D:
        cvx = max(-self.config.max_linear_vel, min(self.config.max_linear_vel, target.vx))
        com = max(-self.config.max_angular_vel, min(self.config.max_angular_vel, target.omega))
        if dt > 0.0:
            max_dv = self.config.max_linear_accel * dt
            max_dw = self.config.max_angular_accel * dt
            cvx = self._prev_output.vx + max(-max_dv, min(max_dv, cvx - self._prev_output.vx))
            com = self._prev_output.omega + max(-max_dw, min(max_dw, com - self._prev_output.omega))
        return Twist2D(vx=cvx, omega=com)

    def compute(self, now_sec: float) -> WatchdogOutput:
        """Evaluate mux priority, timeout watchdog, and obstacle E-stop at timestamp now_sec."""
        dt = 0.0 if self._last_update_time is None else max(0.0, now_sec - self._last_update_time)
        self._last_update_time = now_sec

        obstacle_blocked = self._min_front_dist < self.config.min_obstacle_stop_dist

        if self.estop_latched or self.mode in ("estop", "emergency_stop"):
            self._prev_output = Twist2D()
            return WatchdogOutput(
                twist=Twist2D(),
                active_source="estop",
                timed_out=False,
                obstacle_blocked=obstacle_blocked,
                estop_active=True,
                min_obstacle_dist=self._min_front_dist,
            )

        selected_source = "none"
        selected_cmd = Twist2D()
        saw_stale = False

        # Strict priority order: teleop > vision > nav
        for source in ("teleop", "vision", "nav"):
            if not self._source_allowed(source):
                continue
            stamp = self._last_stamp[source]
            if stamp is None:
                continue
            if self._is_fresh(source, now_sec):
                selected_source = source
                selected_cmd = self._last_cmd[source]
                break
            saw_stale = True

        timed_out = (selected_source == "none") and saw_stale and self.config.auto_stop_on

        if selected_source == "none":
            # Dead-man timeout or idle immediately commands zero (do not coast into wall!)
            self._prev_output = Twist2D()
            return WatchdogOutput(
                twist=Twist2D(),
                active_source="none",
                timed_out=timed_out,
                obstacle_blocked=obstacle_blocked,
                estop_active=False,
                min_obstacle_dist=self._min_front_dist,
            )

        limited = self._apply_limits(selected_cmd, dt)

        if obstacle_blocked:
            if not self.config.allow_reverse_when_blocked:
                limited = Twist2D(vx=0.0, omega=0.0)
            elif limited.vx > 0.0:
                # Immediately cut forward velocity (no ramp-down into obstacle!)
                limited = Twist2D(vx=0.0, omega=limited.omega)

        self._prev_output = limited
        return WatchdogOutput(
            twist=limited,
            active_source=selected_source,
            timed_out=False,
            obstacle_blocked=obstacle_blocked,
            estop_active=False,
            min_obstacle_dist=self._min_front_dist,
        )
