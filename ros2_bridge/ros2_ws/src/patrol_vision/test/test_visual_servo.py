"""Unit tests for PD visual servoing sign conventions, deadband, clamping, and target-loss stop."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_vision.core.color_detector import DetectionResult
from patrol_vision.core.visual_servo import VisualServoConfig, VisualServoController


class TestVisualServo(unittest.TestCase):
    def setUp(self) -> None:
        self.ctrl = VisualServoController(
            VisualServoConfig(
                kp_angular=1.1,
                kd_angular=0.15,
                deadband_x=0.05,
                max_linear_vel=0.22,
                max_angular_vel=0.85,
                target_loss_timeout_sec=0.40,
            )
        )

    def test_steering_direction_matches_rep103(self) -> None:
        # Target on RIGHT (+0.5) => turn RIGHT => negative angular.z
        cmd_r = self.ctrl.compute(
            DetectionResult(True, "color", "red", 0.9, center_x_norm=0.5, area_ratio=0.04),
            now_sec=1.0,
        )
        self.assertLess(cmd_r.angular_z, 0.0)
        self.assertGreater(cmd_r.linear_x, 0.0)

        self.ctrl.reset()
        # Target on LEFT (-0.5) => turn LEFT => positive angular.z
        cmd_l = self.ctrl.compute(
            DetectionResult(True, "color", "red", 0.9, center_x_norm=-0.5, area_ratio=0.04),
            now_sec=1.0,
        )
        self.assertGreater(cmd_l.angular_z, 0.0)

    def test_deadband_and_lock_stop(self) -> None:
        cmd = self.ctrl.compute(
            DetectionResult(True, "color", "green", 0.95, center_x_norm=0.02, area_ratio=0.20),
            now_sec=1.0,
        )
        self.assertEqual(cmd.angular_z, 0.0)
        self.assertEqual(cmd.linear_x, 0.0)
        self.assertTrue(cmd.locked)

    def test_target_loss_timeout_outputs_zero_velocity(self) -> None:
        self.ctrl.compute(
            DetectionResult(True, "color", "red", 0.9, center_x_norm=0.4, area_ratio=0.05),
            now_sec=1.0,
        )
        lost = self.ctrl.compute(DetectionResult(detected=False), now_sec=1.45)
        self.assertTrue(lost.target_lost)
        self.assertEqual(lost.linear_x, 0.0)
        self.assertEqual(lost.angular_z, 0.0)

    def test_clamping_enforced(self) -> None:
        cmd = self.ctrl.compute(
            DetectionResult(True, "line", "floor_line", 0.9, center_x_norm=1.0, area_ratio=0.02),
            now_sec=1.0,
        )
        self.assertGreaterEqual(cmd.angular_z, -0.85)
        self.assertLessEqual(cmd.linear_x, 0.22)


if __name__ == "__main__":
    unittest.main()
