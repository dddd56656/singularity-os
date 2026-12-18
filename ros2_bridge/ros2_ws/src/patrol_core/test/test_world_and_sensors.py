"""Unit tests for patrol_office 2D world, raycast LiDAR, IMU, synthetic camera & map export."""

import math
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.kinematics import Pose2D
from patrol_core.core.mock_sensors import (
    CameraIntrinsics,
    ImuSimulator,
    LaserScanSimulator,
    SyntheticCameraSimulator,
)
from patrol_core.core.world_2d import World2D


class TestWorldAndSensors(unittest.TestCase):
    def setUp(self) -> None:
        self.world = World2D.create_patrol_office()

    def test_waypoints_and_home_are_collision_free(self) -> None:
        self.assertTrue(self.world.is_collision_free(self.world.home_pose.x, self.world.home_pose.y))
        for idx, wp in enumerate(self.world.waypoints):
            self.assertTrue(
                self.world.is_collision_free(wp.x, wp.y),
                f"Waypoint {idx} ({wp.x}, {wp.y}) collides with obstacle!",
            )

    def test_raycast_lidar_hits_perimeter_and_beacon(self) -> None:
        lidar = LaserScanSimulator(num_beams=360, noise_std=0.0)
        # At red waypoint (-3.2, 1.9, pi/2) looking straight at red beacon (-3.2, 2.8, r=0.18)
        scan = lidar.scan(self.world, Pose2D(-3.2, 1.9, math.pi / 2.0))
        self.assertEqual(len(scan.ranges), 360)
        front = scan.min_range_in_sector(0.0, 0.05)
        # Distance from laser_link to beacon surface is ~0.90 - 0.18 = 0.72 m
        self.assertAlmostEqual(front, 0.72, delta=0.04)

    def test_imu_yaw_rate_and_centripetal_accel(self) -> None:
        imu = ImuSimulator()
        data = imu.read(Pose2D(0.0, 0.0, 0.5), vx=0.2, omega=0.6, dt=0.1)
        self.assertAlmostEqual(data.yaw_rate, 0.6, places=6)
        self.assertAlmostEqual(data.accel_y, 0.12, places=6)
        self.assertAlmostEqual(data.accel_z, 9.80665, places=4)

    def test_synthetic_camera_renders_beacon_pixels(self) -> None:
        cam = SyntheticCameraSimulator(intrinsics=CameraIntrinsics(width=320, height=240))
        bgr = cam.render_bgr(self.world, Pose2D(-3.2, 1.9, math.pi / 2.0))
        self.assertEqual(bgr.shape, (240, 320, 3))
        # Center pixel must be strongly red (BGR: high R, low B/G)
        b, g, r = [int(v) for v in bgr[120, 160]]
        self.assertGreater(r, 180)
        self.assertLess(b, 80)
        self.assertLess(g, 80)

    def test_export_map_pgm_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = self.world.export_map_pgm_yaml(str(Path(tmp) / "patrol_office"), resolution=0.10)
            self.assertTrue(Path(paths["pgm"]).exists())
            self.assertTrue(Path(paths["yaml"]).exists())
            yaml_text = Path(paths["yaml"]).read_text(encoding="utf-8")
            self.assertIn("resolution: 0.1000", yaml_text)
            self.assertIn("patrol_office.pgm", yaml_text)


if __name__ == "__main__":
    unittest.main()
