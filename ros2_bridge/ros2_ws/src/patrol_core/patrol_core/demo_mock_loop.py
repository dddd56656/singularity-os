"""Standalone closed-loop mock simulation demo (zero ROS 2 / Gazebo / GPU required).

Runs three deterministic scenarios:
  1. Full patrol_office closed-loop mission: A* planning -> pure-pursuit -> LiDAR ->
     synthetic camera -> adaptive HSV beacon detection (red, green, yellow, blue) ->
     inspection dwell -> return home.
  2. Safety watchdog verification: teleop > vision > nav priority mux, 0.5s dead-man
     timeout stop, and 0.20m forward-sector obstacle emergency stop.
  3. Visual servoing verification: off-center beacon convergence toward image center
     and target-loss zero-velocity fail-stop.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

# Allow direct execution via `python demo_mock_loop.py` without colcon build
_THIS_FILE = Path(__file__).resolve()
_PATROL_CORE_ROOT = _THIS_FILE.parents[1]
_SRC_ROOT = _PATROL_CORE_ROOT.parent
_PATROL_VISION_ROOT = _SRC_ROOT / "patrol_vision"
for _p in (str(_PATROL_CORE_ROOT), str(_PATROL_VISION_ROOT)):
    if Path(_p).exists() and _p not in sys.path:
        sys.path.insert(0, _p)

from patrol_core.core.kinematics import DiffDriveModel, DiffDriveParams, Pose2D
from patrol_core.core.mock_sensors import (
    CameraIntrinsics,
    ImuSimulator,
    LaserScanSimulator,
    SyntheticCameraSimulator,
)
from patrol_core.core.patrol_fsm import InspectionConfig, PatrolFSM, PatrolState
from patrol_core.core.safety_watchdog import SafetyConfig, SafetyWatchdog
from patrol_core.core.tf_math import DEFAULT_ORIGINBOT_FRAMES, FrameTree, Transform3D
from patrol_core.core.world_2d import BoxObstacle, World2D
from patrol_vision.core.color_detector import ColorDetector
from patrol_vision.core.qr_apriltag_detector import FiducialDetector
from patrol_vision.core.visual_servo import VisualServoConfig, VisualServoController


def run_patrol_scenario(dt: float = 0.05, max_sim_sec: float = 180.0) -> Dict[str, Any]:
    """Execute full closed-loop patrol_office mission with mock sensors & vision."""
    world = World2D.create_patrol_office()
    model = DiffDriveModel(
        params=DiffDriveParams(wheel_separation=0.1078, wheel_radius=0.03425),
        initial_pose=world.home_pose,
    )
    lidar = LaserScanSimulator(num_beams=360, noise_std=0.0)
    imu = ImuSimulator()
    cam = SyntheticCameraSimulator(intrinsics=CameraIntrinsics(width=320, height=240))
    detector = ColorDetector()
    watchdog = SafetyWatchdog(SafetyConfig(auto_stop_timeout_sec=0.5, min_obstacle_stop_dist=0.20))
    watchdog.set_mode("patrolling")

    fsm = PatrolFSM(world=world, config=InspectionConfig())
    fsm.start_mission(world.waypoints, loop_count=1, require_target_detection=True)

    t = 0.0
    min_clearance_seen = float("inf")
    min_lidar_seen = float("inf")
    collisions = 0
    events: List[str] = []
    camera_frames_processed = 0
    max_imu_yaw_rate = 0.0
    completed = False

    steps = int(max_sim_sec / dt)
    for step_idx in range(steps):
        t = step_idx * dt
        scan = lidar.scan(world, model.pose)
        front_dist = scan.min_range_in_sector(0.0, 0.45)
        min_lidar_seen = min(min_lidar_seen, front_dist)
        watchdog.ingest_front_obstacle_dist(front_dist)

        detected_label = ""
        detected_conf = 0.0
        # Run synthetic camera + HSV detection during inspection or periodically while navigating
        if (fsm.state == PatrolState.INSPECTING and step_idx % 2 == 0) or (step_idx % 20 == 0):
            wp = fsm.waypoints[fsm.waypoint_index] if fsm.waypoint_index < len(fsm.waypoints) else None
            target = wp.target_label if wp else ""
            frame = cam.render_bgr(world, model.pose)
            camera_frames_processed += 1
            det = (
                detector.detect_color(frame, target)
                if target
                else detector.detect_best_color(frame)
            )
            if det.detected:
                detected_label = det.label
                detected_conf = det.confidence

        fsm_out = fsm.step(
            pose=model.pose,
            dt=dt,
            scan=scan,
            detected_label=detected_label,
            detection_confidence=detected_conf,
        )
        if fsm_out.event:
            events.append(f"t={t:.1f}s:{fsm_out.event}")

        watchdog.ingest_command("nav", fsm_out.cmd_vel.vx, fsm_out.cmd_vel.omega, timestamp_sec=t)
        wd_out = watchdog.compute(t)
        model.step(wd_out.twist.vx, wd_out.twist.omega, dt)
        imu_data = imu.read(model.pose, model.current_twist.vx, model.current_twist.omega, dt)
        max_imu_yaw_rate = max(max_imu_yaw_rate, abs(imu_data.yaw_rate))

        clearance = world.min_clearance(model.pose.x, model.pose.y)
        min_clearance_seen = min(min_clearance_seen, clearance)
        if clearance < world.robot_radius:
            collisions += 1

        if fsm_out.mission_completed:
            completed = True
            break
        if fsm_out.state == PatrolState.ERROR:
            events.append(f"t={t:.1f}s:ERROR:{fsm.error_reason}")
            break

    # Verify TF chain projection for a sample obstacle 1.0m ahead of laser_link
    tree = FrameTree(DEFAULT_ORIGINBOT_FRAMES)
    tree.set_transform("odom", "base_footprint", Transform3D.from_2d(model.pose.x, model.pose.y, model.pose.yaw))
    obs_bf = tree.transform_point((1.0, 0.0, 0.0), "laser_link", "base_footprint")

    return {
        "completed": completed,
        "final_state": fsm.state.value,
        "waypoints_total": len(world.waypoints),
        "waypoints_visited": len(fsm.visited_indices),
        "detected_beacons": list(fsm.detected_labels),
        "expected_beacons": ["red", "green", "yellow", "blue"],
        "all_beacons_detected": set(["red", "green", "yellow", "blue"]).issubset(
            set(fsm.detected_labels)
        ),
        "total_distance_m": round(model.total_distance_m, 3),
        "sim_elapsed_sec": round(t, 2),
        "final_pose": {
            "x": round(model.pose.x, 3),
            "y": round(model.pose.y, 3),
            "yaw": round(model.pose.yaw, 3),
        },
        "home_error_m": round(
            ((model.pose.x - world.home_pose.x) ** 2 + (model.pose.y - world.home_pose.y) ** 2)
            ** 0.5,
            3,
        ),
        "min_clearance_m": round(min_clearance_seen, 3),
        "min_front_lidar_m": round(min_lidar_seen, 3),
        "collisions": collisions,
        "camera_frames_processed": camera_frames_processed,
        "max_imu_yaw_rate_rad_s": round(max_imu_yaw_rate, 3),
        "tf_sample_laser_1m_in_base_footprint": [round(v, 4) for v in obs_bf],
        "events_count": len(events),
        "events_tail": events[-6:],
    }


def run_safety_scenario() -> Dict[str, Any]:
    """Verify mux priority (teleop > vision > nav), 0.5s timeout stop, and obstacle E-stop."""
    wd = SafetyWatchdog(SafetyConfig(auto_stop_timeout_sec=0.5, min_obstacle_stop_dist=0.20))
    wd.set_mode("patrolling")

    # 1. Mux priority
    wd.ingest_command("nav", 0.20, 0.0, 1.0)
    wd.ingest_command("vision", 0.15, 0.3, 1.0)
    wd.ingest_command("teleop", 0.10, -0.5, 1.0)
    out_teleop = wd.compute(1.05)

    # 2. Timeout after 0.55s silence
    out_timeout = wd.compute(1.60)

    # 3. Dynamic obstacle stop in front (~0.139m from laser_link < 0.20m threshold)
    world = World2D.create_patrol_office()
    lidar = LaserScanSimulator(num_beams=360)
    robot_pose = Pose2D(-3.5, -2.5, 0.0)
    world.add_dynamic_obstacle(BoxObstacle("temp_blocker", -3.32, -2.5, 0.10, 0.60, is_wall=False))
    scan = lidar.scan(world, robot_pose)
    front_dist = scan.min_range_in_sector(0.0, 0.45)
    wd.ingest_front_obstacle_dist(front_dist)
    wd.ingest_command("teleop", 0.25, 0.1, 2.0)
    out_estop = wd.compute(2.05)

    # 4. Reverse still allowed when blocked in front
    wd.ingest_command("teleop", -0.15, 0.0, 2.1)
    out_reverse = wd.compute(2.15)

    return {
        "mux_winner_all_active": out_teleop.active_source,
        "timeout_stopped": out_timeout.timed_out and out_timeout.twist.vx == 0.0 and out_timeout.twist.omega == 0.0,
        "dynamic_obstacle_dist_m": round(front_dist, 3),
        "forward_blocked_on_obstacle": out_estop.obstacle_blocked and out_estop.twist.vx == 0.0,
        "reverse_allowed_when_blocked": out_reverse.twist.vx < 0.0,
    }


def run_visual_servo_scenario(dt: float = 0.05) -> Dict[str, Any]:
    """Verify off-center beacon visual servoing convergence and target-loss fail-stop."""
    world = World2D.create_patrol_office()
    # Start facing ~22 deg away from red beacon at (-3.2, 2.8)
    start_pose = Pose2D(-3.2, 1.9, 1.5708 - 0.38)
    model = DiffDriveModel(initial_pose=start_pose)
    cam = SyntheticCameraSimulator(intrinsics=CameraIntrinsics(width=320, height=240))
    detector = ColorDetector()
    servo = VisualServoController(VisualServoConfig(target_loss_timeout_sec=0.40))

    initial_err_x = None
    final_err_x = None
    for i in range(60):
        t = i * dt
        frame = cam.render_bgr(world, model.pose)
        det = detector.detect_color(frame, "red")
        if initial_err_x is None and det.detected:
            initial_err_x = det.center_x_norm
        if det.detected:
            final_err_x = det.center_x_norm
        cmd = servo.compute(det, t)
        model.step(0.0, cmd.angular_z, dt)

    # Target-loss timeout check
    from patrol_vision.core.color_detector import DetectionResult

    lost_cmd = servo.compute(DetectionResult(detected=False), 3.6)

    return {
        "initial_center_x_norm": round(initial_err_x, 4) if initial_err_x is not None else None,
        "final_center_x_norm": round(final_err_x, 4) if final_err_x is not None else None,
        "converged": (
            initial_err_x is not None
            and final_err_x is not None
            and abs(final_err_x) < abs(initial_err_x)
            and abs(final_err_x) < 0.12
        ),
        "target_loss_stopped": (
            lost_cmd.target_lost and lost_cmd.linear_x == 0.0 and lost_cmd.angular_z == 0.0
        ),
        "vision_backends": FiducialDetector().backends,
    }


def run_all_demos() -> Dict[str, Any]:
    patrol = run_patrol_scenario()
    safety = run_safety_scenario()
    visual = run_visual_servo_scenario()
    all_ok = (
        patrol["completed"]
        and patrol["all_beacons_detected"]
        and patrol["collisions"] == 0
        and safety["mux_winner_all_active"] == "teleop"
        and safety["timeout_stopped"]
        and safety["forward_blocked_on_obstacle"]
        and safety["reverse_allowed_when_blocked"]
        and visual["converged"]
        and visual["target_loss_stopped"]
    )
    return {
        "overall_pass": all_ok,
        "patrol_mission": patrol,
        "safety_watchdog": safety,
        "visual_servoing": visual,
    }


def main(args=None) -> int:
    parser = argparse.ArgumentParser(description="Run standalone patrol_bot mock closed-loop demo")
    parser.add_argument("--json", action="store_true", help="Print JSON report only")
    parsed = parser.parse_args(args)

    report = run_all_demos()
    if parsed.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        p = report["patrol_mission"]
        s = report["safety_watchdog"]
        v = report["visual_servoing"]
        print("=== patrol_bot Standalone Mock Closed-Loop Report ===")
        print(f"Overall PASS       : {report['overall_pass']}")
        print(
            f"[1] Patrol Mission : completed={p['completed']}, "
            f"waypoints={p['waypoints_visited']}/{p['waypoints_total']}, "
            f"beacons={p['detected_beacons']}, collisions={p['collisions']}, "
            f"dist={p['total_distance_m']}m, time={p['sim_elapsed_sec']}s, "
            f"home_err={p['home_error_m']}m, min_clearance={p['min_clearance_m']}m"
        )
        print(
            f"[2] Safety Watchdog: mux_winner={s['mux_winner_all_active']}, "
            f"timeout_stop={s['timeout_stopped']}, "
            f"obstacle_dist={s['dynamic_obstacle_dist_m']}m, "
            f"fwd_blocked={s['forward_blocked_on_obstacle']}, "
            f"rev_allowed={s['reverse_allowed_when_blocked']}"
        )
        print(
            f"[3] Visual Servoing: init_x={v['initial_center_x_norm']}, "
            f"final_x={v['final_center_x_norm']}, converged={v['converged']}, "
            f"loss_stop={v['target_loss_stopped']}, backends={v['vision_backends']}"
        )
        print("\n--- JSON Metrics ---")
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
