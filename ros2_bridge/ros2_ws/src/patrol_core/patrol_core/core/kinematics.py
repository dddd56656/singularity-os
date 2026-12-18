"""Differential-drive kinematics and odometry integration matching OriginBot parity.

Default wheel_separation=0.1078 m matches the verified SolidWorks originbot.urdf
(left_wheel_joint y=+0.0539 m, right_wheel_joint y=-0.0539 m), fixing course Bug #5
where base_gazebo.xacro mistakenly specified 0.38 m.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Tuple

from .tf_math import normalize_angle


@dataclass(frozen=True)
class DiffDriveParams:
    """Physical and calibration parameters for a differential-drive chassis."""

    wheel_separation: float = 0.1078  # meters (OriginBot verified: 2 * 0.0539 m)
    wheel_radius: float = 0.03425  # meters (flush at z=0: 0.05325 - 0.019; matches patrol_description)
    max_linear_vel: float = 0.35  # m/s
    max_angular_vel: float = 1.20  # rad/s
    max_linear_accel: float = 0.80  # m/s^2
    max_angular_accel: float = 2.50  # rad/s^2
    # Hardware parity calibration factors (OriginBot defaults: 0.898 / 0.874 in real mode)
    correct_factor_vx: float = 1.0
    correct_factor_vth: float = 1.0


@dataclass(frozen=True)
class Twist2D:
    """Planar body-frame velocity command."""

    vx: float = 0.0
    omega: float = 0.0


@dataclass(frozen=True)
class WheelVelocities:
    """Wheel angular velocities in rad/s."""

    left_rad_s: float = 0.0
    right_rad_s: float = 0.0


@dataclass(frozen=True)
class Pose2D:
    """Planar SE(2) pose (x, y in meters, yaw in radians)."""

    x: float = 0.0
    y: float = 0.0
    yaw: float = 0.0


def clamp_twist(vx: float, omega: float, params: DiffDriveParams) -> Twist2D:
    """Clamp planar linear/angular velocities to safe chassis limits."""
    cvx = max(-params.max_linear_vel, min(params.max_linear_vel, float(vx)))
    com = max(-params.max_angular_vel, min(params.max_angular_vel, float(omega)))
    return Twist2D(vx=cvx, omega=com)


def apply_odom_calibration(vx: float, omega: float, params: DiffDriveParams) -> Twist2D:
    """Apply OriginBot-style velocity calibration factors to measured/odom velocities."""
    return Twist2D(
        vx=float(vx) * params.correct_factor_vx,
        omega=float(omega) * params.correct_factor_vth,
    )


def apply_command_calibration(vx: float, omega: float, params: DiffDriveParams) -> Twist2D:
    """Convert desired twist into raw chassis command compensating calibration factor."""
    fx = params.correct_factor_vx if abs(params.correct_factor_vx) > 1e-9 else 1.0
    ft = params.correct_factor_vth if abs(params.correct_factor_vth) > 1e-9 else 1.0
    return Twist2D(vx=float(vx) / fx, omega=float(omega) / ft)


def inverse_kinematics(vx: float, omega: float, params: DiffDriveParams) -> WheelVelocities:
    """Compute (left, right) wheel angular velocities [rad/s] from body Twist (vx, omega)."""
    if params.wheel_radius <= 0.0 or params.wheel_separation <= 0.0:
        raise ValueError("wheel_radius and wheel_separation must be strictly positive")
    half_sep = 0.5 * params.wheel_separation
    v_left = vx - omega * half_sep
    v_right = vx + omega * half_sep
    return WheelVelocities(
        left_rad_s=v_left / params.wheel_radius,
        right_rad_s=v_right / params.wheel_radius,
    )


def forward_kinematics(
    left_rad_s: float, right_rad_s: float, params: DiffDriveParams
) -> Twist2D:
    """Compute body Twist (vx, omega) from (left, right) wheel angular velocities [rad/s]."""
    if params.wheel_radius <= 0.0 or params.wheel_separation <= 0.0:
        raise ValueError("wheel_radius and wheel_separation must be strictly positive")
    v_left = left_rad_s * params.wheel_radius
    v_right = right_rad_s * params.wheel_radius
    vx = 0.5 * (v_left + v_right)
    omega = (v_right - v_left) / params.wheel_separation
    return Twist2D(vx=vx, omega=omega)


def integrate_pose_rk2(pose: Pose2D, vx: float, omega: float, dt: float) -> Pose2D:
    """Integrate SE(2) pose over dt seconds using midpoint (RK2) rule."""
    if dt <= 0.0:
        return pose
    dtheta = omega * dt
    mid_yaw = pose.yaw + 0.5 * dtheta
    if abs(dtheta) < 1e-7:
        ds = vx * dt
    else:
        # Exact arc chord scaling for circular motion (higher accuracy than pure Euler)
        ds = vx * dt * (math.sin(0.5 * dtheta) / (0.5 * dtheta))
    nx = pose.x + ds * math.cos(mid_yaw)
    ny = pose.y + ds * math.sin(mid_yaw)
    nyaw = normalize_angle(pose.yaw + dtheta)
    return Pose2D(x=nx, y=ny, yaw=nyaw)


class DiffDriveModel:
    """Stateful differential-drive chassis simulator tracking pose, wheel angles, and distance."""

    def __init__(
        self,
        params: DiffDriveParams | None = None,
        initial_pose: Pose2D | None = None,
    ) -> None:
        self.params = params or DiffDriveParams()
        self.pose: Pose2D = initial_pose or Pose2D()
        self.odom_pose: Pose2D = Pose2D(0.0, 0.0, 0.0)
        self.current_twist: Twist2D = Twist2D()
        self.wheel_angles: Tuple[float, float] = (0.0, 0.0)  # (left, right) radians
        self.wheel_velocities: WheelVelocities = WheelVelocities()
        self.total_distance_m: float = 0.0
        self.elapsed_sec: float = 0.0

    def reset(self, pose: Pose2D | None = None) -> None:
        """Reset chassis pose, odometry, wheel encoders, and accumulated distance."""
        self.pose = pose or Pose2D()
        self.odom_pose = Pose2D(0.0, 0.0, 0.0)
        self.current_twist = Twist2D()
        self.wheel_angles = (0.0, 0.0)
        self.wheel_velocities = WheelVelocities()
        self.total_distance_m = 0.0
        self.elapsed_sec = 0.0

    def step(self, cmd_vx: float, cmd_omega: float, dt: float) -> Pose2D:
        """Advance robot state by dt seconds with velocity & acceleration clamping."""
        if dt <= 0.0:
            return self.pose

        target = clamp_twist(cmd_vx, cmd_omega, self.params)
        max_dv = self.params.max_linear_accel * dt
        max_dw = self.params.max_angular_accel * dt

        dv = max(-max_dv, min(max_dv, target.vx - self.current_twist.vx))
        dw = max(-max_dw, min(max_dw, target.omega - self.current_twist.omega))

        actual_vx = self.current_twist.vx + dv
        actual_omega = self.current_twist.omega + dw
        self.current_twist = clamp_twist(actual_vx, actual_omega, self.params)

        self.wheel_velocities = inverse_kinematics(
            self.current_twist.vx, self.current_twist.omega, self.params
        )
        self.wheel_angles = (
            self.wheel_angles[0] + self.wheel_velocities.left_rad_s * dt,
            self.wheel_angles[1] + self.wheel_velocities.right_rad_s * dt,
        )

        # True motion uses physical forward kinematics from wheel velocities
        true_twist = forward_kinematics(
            self.wheel_velocities.left_rad_s,
            self.wheel_velocities.right_rad_s,
            self.params,
        )
        prev_pose = self.pose
        self.pose = integrate_pose_rk2(self.pose, true_twist.vx, true_twist.omega, dt)

        # Odometry integrates calibrated wheel velocities (equal to true when factors=1.0)
        odom_twist = apply_odom_calibration(true_twist.vx, true_twist.omega, self.params)
        self.odom_pose = integrate_pose_rk2(self.odom_pose, odom_twist.vx, odom_twist.omega, dt)

        step_dist = math.hypot(self.pose.x - prev_pose.x, self.pose.y - prev_pose.y)
        self.total_distance_m += step_dist
        self.elapsed_sec += dt
        return self.pose
