"""Unit tests for SE(3) rigid transforms, quaternions, and OriginBot TF frame chaining."""

import math
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.tf_math import (
    DEFAULT_ORIGINBOT_FRAMES,
    FrameTree,
    Transform3D,
    euler_to_quaternion,
    normalize_angle,
    quaternion_to_euler,
)


class TestTfMath(unittest.TestCase):
    def test_normalize_angle_bounds(self) -> None:
        self.assertAlmostEqual(normalize_angle(3.0 * math.pi), -math.pi, places=9)
        self.assertAlmostEqual(normalize_angle(0.25), 0.25, places=9)
        self.assertAlmostEqual(normalize_angle(-2.5 * math.pi), -0.5 * math.pi, places=9)

    def test_euler_quaternion_roundtrip(self) -> None:
        samples = [
            (0.0, 0.0, 0.0),
            (0.3, -0.2, 1.1),
            (-0.5 * math.pi, 0.0, -0.5 * math.pi),  # camera_optical_frame REP-103 rotation
            (0.4, 0.5, -2.3),
        ]
        for r, p, y in samples:
            q = euler_to_quaternion(r, p, y)
            r2, p2, y2 = quaternion_to_euler(*q)
            self.assertAlmostEqual(r2, r, places=6)
            self.assertAlmostEqual(p2, p, places=6)
            self.assertAlmostEqual(y2, y, places=6)

    def test_transform_compose_and_inverse_match_matrix(self) -> None:
        a = Transform3D.from_xyz_rpy(1.2, -0.4, 0.3, 0.1, -0.2, 0.7)
        b = Transform3D.from_xyz_rpy(-0.5, 0.8, 0.2, -0.3, 0.15, -1.0)
        ab = a.compose(b)
        ab_mat = a.matmul_verify(b)
        direct_mat = ab.to_matrix()
        for i in range(4):
            for j in range(4):
                self.assertAlmostEqual(direct_mat[i][j], ab_mat[i][j], places=6)

        inv_prod = ab.compose(ab.inverse())
        for val, exp in zip(inv_prod.translation, (0.0, 0.0, 0.0)):
            self.assertAlmostEqual(val, exp, places=6)
        self.assertAlmostEqual(abs(inv_prod.rotation[3]), 1.0, places=6)

    def test_originbot_laser_to_base_footprint_projection(self) -> None:
        tree = FrameTree(DEFAULT_ORIGINBOT_FRAMES)
        ok, missing = tree.check_required_chain(
            [
                "map",
                "odom",
                "base_footprint",
                "base_link",
                "left_wheel_link",
                "right_wheel_link",
                "laser_link",
                "imu_link",
                "camera_link",
                "camera_optical_frame",
            ]
        )
        self.assertTrue(ok, f"Missing TF frames: {missing}")

        # Point 1.0m ahead of laser_link
        px, py, pz = tree.transform_point((1.0, 0.0, 0.0), "laser_link", "base_footprint")
        self.assertAlmostEqual(px, 1.0 - 0.0093963, places=6)
        self.assertAlmostEqual(py, -0.00079002, places=6)
        self.assertAlmostEqual(pz, 0.05325 + 0.099001, places=6)

        # REP-103 camera_optical_frame +Z forward maps to camera_link +X forward
        cx, cy, cz = tree.transform_point((0.0, 0.0, 1.0), "camera_optical_frame", "camera_link")
        self.assertAlmostEqual(cx, 1.0, places=6)
        self.assertAlmostEqual(cy, 0.0, places=6)
        self.assertAlmostEqual(cz, 0.0, places=6)


if __name__ == "__main__":
    unittest.main()
