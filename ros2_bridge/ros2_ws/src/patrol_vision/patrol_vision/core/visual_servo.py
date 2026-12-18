"""PD image-based visual servoing controller emitting safe /cmd_vel_vision commands.

Sign convention (REP-103):
  center_x_norm > 0  => target is to the RIGHT of image center => turn RIGHT (angular.z < 0)
  center_x_norm < 0  => target is to the LEFT of image center  => turn LEFT  (angular.z > 0)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .color_detector import DetectionResult


@dataclass
class VisualServoConfig:
    """Runtime-tunable visual servoing gains and safety limits."""

    kp_angular: float = 1.10
    kd_angular: float = 0.18
    kp_linear: float = 0.55
    target_area_ratio: float = 0.16
    line_cruise_vel: float = 0.14
    deadband_x: float = 0.04
    max_linear_vel: float = 0.22
    max_angular_vel: float = 0.85
    min_confidence: float = 0.25
    target_loss_timeout_sec: float = 0.40


@dataclass(frozen=True)
class ServoCommand:
    """Visual servoing command output."""

    linear_x: float = 0.0
    angular_z: float = 0.0
    tracking: bool = False
    locked: bool = False
    target_lost: bool = False


class VisualServoController:
    """PD visual servoing controller with deadband, clamping, and target-loss fail-stop."""

    def __init__(self, config: Optional[VisualServoConfig] = None) -> None:
        self.config = config or VisualServoConfig()
        self._last_error_x: float = 0.0
        self._last_seen_time: Optional[float] = None
        self._last_update_time: Optional[float] = None
        self._last_cmd: ServoCommand = ServoCommand()

    def reset(self) -> None:
        self._last_error_x = 0.0
        self._last_seen_time = None
        self._last_update_time = None
        self._last_cmd = ServoCommand()

    def compute(self, detection: DetectionResult, now_sec: float) -> ServoCommand:
        """Compute safe (linear_x, angular_z) from a VisionDetection at timestamp now_sec."""
        dt = 0.0 if self._last_update_time is None else max(0.0, now_sec - self._last_update_time)
        self._last_update_time = now_sec
        cfg = self.config

        valid = detection.detected and detection.confidence >= cfg.min_confidence
        if not valid:
            if (
                self._last_seen_time is None
                or (now_sec - self._last_seen_time) >= cfg.target_loss_timeout_sec
            ):
                self._last_error_x = 0.0
                self._last_cmd = ServoCommand(
                    linear_x=0.0, angular_z=0.0, tracking=False, locked=False, target_lost=True
                )
                return self._last_cmd
            # Brief dropout within timeout: zero linear velocity, gentle decay on angular
            decayed = ServoCommand(
                linear_x=0.0,
                angular_z=0.0,
                tracking=True,
                locked=False,
                target_lost=False,
            )
            self._last_cmd = decayed
            return decayed

        self._last_seen_time = now_sec
        err_x = detection.center_x_norm

        if abs(err_x) <= cfg.deadband_x:
            err_eff = 0.0
            deriv_x = 0.0
        else:
            err_eff = err_x
            deriv_x = (err_x - self._last_error_x) / dt if dt > 1e-4 else 0.0
        self._last_error_x = err_x

        raw_omega = -(cfg.kp_angular * err_eff + cfg.kd_angular * deriv_x)
        omega = max(-cfg.max_angular_vel, min(cfg.max_angular_vel, raw_omega))

        if detection.detection_type == "line":
            # Slow down smoothly on sharper line curvature
            turn_penalty = max(0.25, 1.0 - 0.75 * abs(err_x))
            vx = min(cfg.max_linear_vel, cfg.line_cruise_vel * turn_penalty)
            locked = False
        else:
            area_err = cfg.target_area_ratio - detection.area_ratio
            if area_err <= 0.01:
                vx = 0.0
                locked = abs(err_x) <= max(cfg.deadband_x, 0.08)
            else:
                align_scale = max(0.2, 1.0 - 0.8 * abs(err_x))
                vx = min(cfg.max_linear_vel, max(0.0, cfg.kp_linear * area_err * 6.0 * align_scale))
                locked = False

        vx = max(-cfg.max_linear_vel, min(cfg.max_linear_vel, vx))
        cmd = ServoCommand(
            linear_x=vx,
            angular_z=omega,
            tracking=True,
            locked=locked,
            target_lost=False,
        )
        self._last_cmd = cmd
        return cmd
