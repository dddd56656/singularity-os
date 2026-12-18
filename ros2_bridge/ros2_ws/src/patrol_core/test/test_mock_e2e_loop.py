"""End-to-end closed-loop mock patrol verification (no ROS 2 / Gazebo required)."""

from pathlib import Path
import sys
import unittest

SRC_ROOT = Path(__file__).resolve().parents[2]
for p in (str(SRC_ROOT / "patrol_core"), str(SRC_ROOT / "patrol_vision")):
    if p not in sys.path:
        sys.path.insert(0, p)

from patrol_core.demo_mock_loop import run_all_demos


class TestMockEndToEndLoop(unittest.TestCase):
    def test_full_patrol_safety_and_visual_servo_loop(self) -> None:
        report = run_all_demos()
        patrol = report["patrol_mission"]
        safety = report["safety_watchdog"]
        visual = report["visual_servoing"]

        self.assertTrue(patrol["completed"], f"Patrol did not complete: {patrol}")
        self.assertEqual(patrol["waypoints_visited"], patrol["waypoints_total"])
        self.assertTrue(
            patrol["all_beacons_detected"],
            f"Missing beacons: detected={patrol['detected_beacons']}",
        )
        self.assertEqual(patrol["collisions"], 0, f"Collisions detected: {patrol}")
        self.assertLess(patrol["home_error_m"], 0.30)

        self.assertEqual(safety["mux_winner_all_active"], "teleop")
        self.assertTrue(safety["timeout_stopped"])
        self.assertTrue(safety["forward_blocked_on_obstacle"])
        self.assertTrue(safety["reverse_allowed_when_blocked"])

        self.assertTrue(visual["converged"], f"Visual servo failed: {visual}")
        self.assertTrue(visual["target_loss_stopped"])
        self.assertTrue(report["overall_pass"])


if __name__ == "__main__":
    unittest.main()
