"""Unit tests for safety watchdog: mux priority, 0.5s timeout, obstacle E-stop, accel limits."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.safety_watchdog import SafetyConfig, SafetyWatchdog


class TestSafetyWatchdog(unittest.TestCase):
    def setUp(self) -> None:
        self.wd = SafetyWatchdog(
            SafetyConfig(
                auto_stop_on=True,
                auto_stop_timeout_sec=0.5,
                min_obstacle_stop_dist=0.20,
                max_linear_vel=0.35,
                max_angular_vel=1.20,
                max_linear_accel=10.0,
                max_angular_accel=20.0,
            )
        )
        self.wd.set_mode("patrolling")

    def test_mux_priority_teleop_over_vision_over_nav(self) -> None:
        self.wd.ingest_command("nav", 0.2, 0.0, 1.0)
        out = self.wd.compute(1.05)
        self.assertEqual(out.active_source, "nav")
        self.assertAlmostEqual(out.twist.vx, 0.2)

        self.wd.ingest_command("vision", 0.15, 0.3, 1.1)
        out = self.wd.compute(1.15)
        self.assertEqual(out.active_source, "vision")
        self.assertAlmostEqual(out.twist.omega, 0.3)

        self.wd.ingest_command("teleop", 0.10, -0.5, 1.2)
        out = self.wd.compute(1.25)
        self.assertEqual(out.active_source, "teleop")
        self.assertAlmostEqual(out.twist.omega, -0.5)

    def test_deadman_timeout_stops_robot_immediately(self) -> None:
        self.wd.ingest_command("teleop", 0.30, 0.40, 2.0)
        self.assertEqual(self.wd.compute(2.2).active_source, "teleop")
        out = self.wd.compute(2.55)  # 0.55s > 0.50s
        self.assertTrue(out.timed_out)
        self.assertEqual(out.active_source, "none")
        self.assertEqual(out.twist.vx, 0.0)
        self.assertEqual(out.twist.omega, 0.0)

    def test_obstacle_blocks_forward_but_allows_reverse(self) -> None:
        self.wd.ingest_front_obstacle_dist(0.15)  # < 0.20m
        self.wd.ingest_command("teleop", 0.25, 0.20, 3.0)
        out = self.wd.compute(3.05)
        self.assertTrue(out.obstacle_blocked)
        self.assertEqual(out.twist.vx, 0.0)
        self.assertAlmostEqual(out.twist.omega, 0.20)

        self.wd.ingest_command("teleop", -0.15, 0.0, 3.1)
        out_rev = self.wd.compute(3.15)
        self.assertLess(out_rev.twist.vx, 0.0)

    def test_estop_latch_and_clear(self) -> None:
        self.wd.trigger_estop()
        self.wd.ingest_command("teleop", 0.3, 0.0, 4.0)
        out = self.wd.compute(4.05)
        self.assertTrue(out.estop_active)
        self.assertEqual(out.twist.vx, 0.0)

        self.wd.clear_estop()
        self.assertTrue(self.wd.set_mode("manual"))
        self.wd.ingest_command("teleop", 0.12, 0.0, 4.1)
        out2 = self.wd.compute(4.15)
        self.assertFalse(out2.estop_active)
        self.assertGreater(out2.twist.vx, 0.0)

    def test_invalid_mode_rejected(self) -> None:
        self.assertFalse(self.wd.set_mode("warp_drive"))


if __name__ == "__main__":
    unittest.main()
