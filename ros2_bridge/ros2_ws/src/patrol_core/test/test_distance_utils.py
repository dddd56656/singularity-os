"""Unit tests for Euclidean, polygon, and geodesic grid distance utilities."""

import math
from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_core.core.distance_utils import (
    euclidean_distance_2d,
    euclidean_distance_3d,
    geodesic_grid_distance,
    heading_to_point,
    point_in_polygon,
    point_to_polygon_distance,
    point_to_segment_distance,
    polyline_length,
    shortest_angular_distance,
)


class TestDistanceUtils(unittest.TestCase):
    def test_euclidean_and_angles(self) -> None:
        self.assertAlmostEqual(euclidean_distance_2d((0, 0), (3, 4)), 5.0)
        self.assertAlmostEqual(euclidean_distance_3d((0, 0, 0), (1, 2, 2)), 3.0)
        self.assertAlmostEqual(heading_to_point((0, 0), (0, 2)), math.pi / 2.0)
        self.assertAlmostEqual(shortest_angular_distance(3.0, -3.0), (2.0 * math.pi - 6.0), places=6)
        self.assertAlmostEqual(polyline_length([(0, 0), (1, 0), (1, 1)]), 2.0)

    def test_segment_and_polygon(self) -> None:
        sq = [(0.0, 0.0), (2.0, 0.0), (2.0, 2.0), (0.0, 2.0)]
        self.assertAlmostEqual(point_to_segment_distance((1.0, 3.0), (0.0, 0.0), (2.0, 0.0)), 3.0)
        self.assertTrue(point_in_polygon((1.0, 1.0), sq))
        self.assertTrue(point_in_polygon((0.0, 1.0), sq))  # edge
        self.assertFalse(point_in_polygon((3.0, 1.0), sq))
        self.assertEqual(point_to_polygon_distance((1.0, 1.0), sq), 0.0)
        self.assertAlmostEqual(point_to_polygon_distance((3.5, 1.0), sq), 1.5)

    def test_geodesic_detour_around_wall(self) -> None:
        grid = np.zeros((10, 10), dtype=np.int8)
        # Vertical barrier at x=5 blocking rows 0..7
        grid[:8, 5] = 100
        d = geodesic_grid_distance(grid, resolution=1.0, origin_xy=(0.0, 0.0), start_xy=(2.5, 2.5), goal_xy=(7.5, 2.5))
        straight = euclidean_distance_2d((2.5, 2.5), (7.5, 2.5))
        self.assertIsNotNone(d)
        assert d is not None
        self.assertGreater(d, straight + 2.0)

        # Fully sealed goal returns None
        grid[8:, 5] = 100
        self.assertIsNone(
            geodesic_grid_distance(grid, resolution=1.0, origin_xy=(0.0, 0.0), start_xy=(2.5, 2.5), goal_xy=(7.5, 2.5))
        )


if __name__ == "__main__":
    unittest.main()
