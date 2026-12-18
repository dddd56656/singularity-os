"""Unit tests for differential-drive kinematics and odometry parity (OriginBot 0.1078m)."""

import math
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.kinematics import (
    DiffDriveModel,
    DiffDriveParams,
    Pose2D,
    apply_command_calibration,
    apply_odom_calibration,
    clamp_twist,
    forward_kinematics,
    integrate_pose_rk2,
    inverse_kinematics,
)


class TestKinematics(unittest.TestCase):
    def setUp(self) -> None:
        self.params = DiffDriveParams(wheel_separation=0.1078, wheel_radius=0.03425)

    def test_inverse_forward_roundtrip(self) -> None:
        for vx, omega in ((0.0, 0.0), (0.25, 0.0), (0.0, 0.8), (0.3, -0.9), (-0.15, 0.4)):
            wv = inverse_kinematics(vx, omega, self.params)
            recovered = forward_kinematics(wv.left_rad_s, wv.right_rad_s, self.params)
            self.assertAlmostEqual(recovered.vx, vx, places=9)
            self.assertAlmostEqual(recovered.omega, omega, places=9)

    def test_in_place_ccw_rotation_sign(self) -> None:
        # Left turn (omega > 0): right wheel must spin forward (+), left wheel backward (-)
        wv = inverse_kinematics(0.0, 1.0, self.params)
        self.assertGreater(wv.right_rad_s, 0.0)
        self.assertLess(wv.left_rad_s, 0.0)
        self.assertAlmostEqual(wv.right_rad_s, -wv.left_rad_s, places=9)

    def test_invalid_geometry_raises(self) -> None:
        bad = DiffDriveParams(wheel_separation=0.0, wheel_radius=0.03425)
        with self.assertRaises(ValueError):
            inverse_kinematics(0.1, 0.0, bad)

    def test_straight_line_integration(self) -> None:
        pose = Pose2D(1.0, -2.0, math.pi / 2.0)
        nxt = integrate_pose_rk2(pose, 0.2, 0.0, 5.0)
        self.assertAlmostEqual(nxt.x, 1.0, places=6)
        self.assertAlmostEqual(nxt.y, -1.0, places=6)
        self.assertAlmostEqual(nxt.yaw, math.pi / 2.0, places=6)

    def test_full_circle_integration_accuracy(self) -> None:
        # Circle radius R = vx / omega = 0.2 / 0.5 = 0.4 m
        pose = Pose2D(0.0, 0.0, 0.0)
        dt = 0.05
        duration = 2.0 * math.pi / 0.5
        steps = round(duration / dt)
        for _ in range(steps):
            pose = integrate_pose_rk2(pose, 0.2, 0.5, duration / steps)
        self.assertAlmostEqual(pose.x, 0.0, places=4)
        self.assertAlmostEqual(pose.y, 0.0, places=4)
        self.assertAlmostEqual(abs(pose.yaw), 0.0, places=4)

    def test_calibration_factors_roundtrip(self) -> None:
        real_params = DiffDriveParams(correct_factor_vx=0.898, correct_factor_vth=0.874)
        cmd = apply_command_calibration(0.20, 0.50, real_params)
        odom = apply_odom_calibration(cmd.vx, cmd.omega, real_params)
        self.assertAlmostEqual(odom.vx, 0.20, places=9)
        self.assertAlmostEqual(odom.omega, 0.50, places=9)

    def test_velocity_and_accel_clamping(self) -> None:
        clamped = clamp_twist(2.0, -5.0, self.params)
        self.assertEqual(clamped.vx, self.params.max_linear_vel)
        self.assertEqual(clamped.omega, -self.params.max_angular_vel)

        model = DiffDriveModel(params=self.params)
        model.step(1.0, 0.0, 0.1)
        # Max dv in 0.1s at 0.8 m/s^2 is 0.08 m/s
        self.assertAlmostEqual(model.current_twist.vx, 0.08, places=6)
        self.assertGreater(model.wheel_angles[0], 0.0)
        self.assertGreater(model.total_distance_m, 0.0)


if __name__ == "__main__":
    unittest.main()
