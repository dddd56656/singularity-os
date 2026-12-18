"""Unit tests for PatrolFSM state transitions, pause/resume, E-stop, retries, and return-home."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.kinematics import Pose2D
from patrol_core.core.patrol_fsm import InspectionConfig, PatrolFSM, PatrolState
from patrol_core.core.world_2d import PatrolWaypoint, World2D


class TestPatrolFSM(unittest.TestCase):
    def test_state_transitions_and_pause_resume(self) -> None:
        world = World2D.create_patrol_office()
        fsm = PatrolFSM(world=world, config=InspectionConfig())
        self.assertEqual(fsm.state, PatrolState.IDLE)

        fsm.enter_manual()
        self.assertEqual(fsm.state, PatrolState.MANUAL)

        ok = fsm.start_mission([PatrolWaypoint(-3.5, -2.5, 0.0, "red", dwell_sec=0.4)], require_target_detection=False)
        self.assertTrue(ok)
        self.assertEqual(fsm.state, PatrolState.PATROLLING)

        fsm.pause()
        self.assertEqual(fsm.state, PatrolState.PAUSED)
        paused_step = fsm.step(Pose2D(-3.5, -2.5, 0.0), dt=0.1)
        self.assertEqual(paused_step.cmd_vel.vx, 0.0)

        fsm.resume()
        self.assertEqual(fsm.state, PatrolState.PATROLLING)

        # Arrive at waypoint immediately -> INSPECTING
        s1 = fsm.step(Pose2D(-3.5, -2.5, 0.0), dt=0.1)
        self.assertEqual(s1.state, PatrolState.INSPECTING)

        # Trigger E-stop during inspection
        fsm.trigger_estop("test estop")
        self.assertEqual(fsm.state, PatrolState.EMERGENCY_STOP)
        s_estop = fsm.step(Pose2D(-3.5, -2.5, 0.0), dt=0.1)
        self.assertTrue(s_estop.buzzer_on)
        self.assertEqual(s_estop.cmd_vel.vx, 0.0)

        fsm.clear_estop()
        self.assertEqual(fsm.state, PatrolState.IDLE)

    def test_inspect_retry_and_visual_track_handoff(self) -> None:
        fsm = PatrolFSM(world=None, config=InspectionConfig(default_dwell_sec=0.2, max_inspect_retries=2))
        fsm.start_mission(
            [PatrolWaypoint(0.0, 0.0, 0.0, "red", dwell_sec=0.2)],
            require_target_detection=True,
        )
        # Arrive
        s = fsm.step(Pose2D(0.0, 0.0, 0.0), dt=0.1)
        self.assertEqual(s.state, PatrolState.INSPECTING)

        # No target seen -> retries trigger yaw sweep
        s_retry = fsm.step(Pose2D(0.0, 0.0, 0.0), dt=0.25)
        self.assertIn("inspect_retry", s_retry.phase)
        self.assertNotEqual(s_retry.cmd_vel.omega, 0.0)

        # Target seen with visual track requested
        s_vt = fsm.step(
            Pose2D(0.0, 0.0, 0.0),
            dt=0.05,
            detected_label="red",
            detection_confidence=0.9,
            require_visual_track=True,
        )
        self.assertEqual(s_vt.state, PatrolState.VISUAL_TRACK)
        self.assertIn("red", fsm.detected_labels)

    def test_return_home_completes(self) -> None:
        world = World2D.create_patrol_office()
        fsm = PatrolFSM(world=world)
        fsm.return_home(Pose2D(1.0, 2.0, 0.0))
        self.assertEqual(fsm.state, PatrolState.RETURN_HOME)
        s = fsm.step(Pose2D(1.0, 2.0, 0.0), dt=0.1)
        self.assertTrue(s.mission_completed)
        self.assertEqual(s.state, PatrolState.IDLE)


if __name__ == "__main__":
    unittest.main()
