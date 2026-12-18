"""Euclidean, polygon, and grid geodesic distance utilities (course Ch3/Ch5 parity)."""

from __future__ import annotations

import heapq
import math
from typing import Iterable, List, Optional, Sequence, Tuple

import numpy as np

from .tf_math import normalize_angle


Point2D = Tuple[float, float]
Point3D = Tuple[float, float, float]


def euclidean_distance_2d(a: Point2D, b: Point2D) -> float:
    """Straight-line distance between two 2D points."""
    return math.hypot(b[0] - a[0], b[1] - a[1])


def euclidean_distance_3d(a: Point3D, b: Point3D) -> float:
    """Straight-line distance between two 3D points."""
    return math.sqrt((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2 + (b[2] - a[2]) ** 2)


def heading_to_point(origin: Point2D, target: Point2D) -> float:
    """Return world yaw angle [rad] pointing from origin to target."""
    return math.atan2(target[1] - origin[1], target[0] - origin[0])


def shortest_angular_distance(from_angle: float, to_angle: float) -> float:
    """Signed smallest turn angle in [-pi, pi) from from_angle to to_angle."""
    return normalize_angle(to_angle - from_angle)


def polyline_length(points: Sequence[Point2D]) -> float:
    """Total Euclidean arc length along an ordered sequence of 2D points."""
    if len(points) < 2:
        return 0.0
    return sum(euclidean_distance_2d(points[i], points[i + 1]) for i in range(len(points) - 1))


def point_to_segment_distance(point: Point2D, seg_a: Point2D, seg_b: Point2D) -> float:
    """Shortest Euclidean distance from point to line segment [seg_a, seg_b]."""
    px, py = point
    ax, ay = seg_a
    bx, by = seg_b
    dx = bx - ax
    dy = by - ay
    seg_len_sq = dx * dx + dy * dy
    if seg_len_sq < 1e-12:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / seg_len_sq))
    proj_x = ax + t * dx
    proj_y = ay + t * dy
    return math.hypot(px - proj_x, py - proj_y)


def point_in_polygon(point: Point2D, polygon: Sequence[Point2D]) -> bool:
    """Ray-casting point-in-polygon check (True if strictly inside or on vertex/edge)."""
    n = len(polygon)
    if n < 3:
        return False
    px, py = point
    for i in range(n):
        if point_to_segment_distance(point, polygon[i], polygon[(i + 1) % n]) < 1e-9:
            return True

    inside = False
    j = n - 1
    for i in range(n):
        xi, yi = polygon[i]
        xj, yj = polygon[j]
        intersects = ((yi > py) != (yj > py)) and (
            px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-15) + xi
        )
        if intersects:
            inside = not inside
        j = i
    return inside


def point_to_polygon_distance(point: Point2D, polygon: Sequence[Point2D]) -> float:
    """Return 0.0 if point is inside polygon, else minimum distance to polygon boundary."""
    if len(polygon) == 0:
        return float("inf")
    if len(polygon) == 1:
        return euclidean_distance_2d(point, polygon[0])
    if point_in_polygon(point, polygon):
        return 0.0
    n = len(polygon)
    return min(
        point_to_segment_distance(point, polygon[i], polygon[(i + 1) % n]) for i in range(n)
    )


def polygon_signed_distance(point: Point2D, polygon: Sequence[Point2D]) -> float:
    """Signed distance to polygon boundary (negative inside, positive outside)."""
    n = len(polygon)
    if n < 3:
        return point_to_polygon_distance(point, polygon)
    edge_dist = min(
        point_to_segment_distance(point, polygon[i], polygon[(i + 1) % n]) for i in range(n)
    )
    return -edge_dist if point_in_polygon(point, polygon) else edge_dist


def geodesic_grid_distance(
    occupancy_grid: np.ndarray,
    resolution: float,
    origin_xy: Point2D,
    start_xy: Point2D,
    goal_xy: Point2D,
    occupied_threshold: int = 50,
    allow_diagonal: bool = True,
) -> Optional[float]:
    """Compute shortest obstacle-free geodesic distance [m] via A* on a 2D occupancy grid.

    occupancy_grid shape is (height, width) with row 0 at origin_y.
    Values >= occupied_threshold are treated as obstacles.
    Returns None if start or goal is out of bounds, occupied, or unreachable.
    """
    h, w = occupancy_grid.shape
    ox, oy = origin_xy

    def to_cell(pt: Point2D) -> Tuple[int, int]:
        col = int(math.floor((pt[0] - ox) / resolution))
        row = int(math.floor((pt[1] - oy) / resolution))
        return row, col

    sr, sc = to_cell(start_xy)
    gr, gc = to_cell(goal_xy)

    if not (0 <= sr < h and 0 <= sc < w and 0 <= gr < h and 0 <= gc < w):
        return None
    if occupancy_grid[sr, sc] >= occupied_threshold or occupancy_grid[gr, gc] >= occupied_threshold:
        return None
    if (sr, sc) == (gr, gc):
        return 0.0

    neighbors: Iterable[Tuple[int, int, float]]
    if allow_diagonal:
        s2 = math.sqrt(2.0)
        neighbors = (
            (-1, 0, 1.0),
            (1, 0, 1.0),
            (0, -1, 1.0),
            (0, 1, 1.0),
            (-1, -1, s2),
            (-1, 1, s2),
            (1, -1, s2),
            (1, 1, s2),
        )
    else:
        neighbors = ((-1, 0, 1.0), (1, 0, 1.0), (0, -1, 1.0), (0, 1, 1.0))

    def heuristic(r: int, c: int) -> float:
        return math.hypot(gr - r, gc - c)

    g_cost = {(sr, sc): 0.0}
    heap: List[Tuple[float, float, int, int]] = [(heuristic(sr, sc), 0.0, sr, sc)]
    visited = set()

    while heap:
        _, cost, r, c = heapq.heappop(heap)
        if (r, c) in visited:
            continue
        if (r, c) == (gr, gc):
            return cost * resolution
        visited.add((r, c))

        for dr, dc, step in neighbors:
            nr, nc = r + dr, c + dc
            if not (0 <= nr < h and 0 <= nc < w):
                continue
            if occupancy_grid[nr, nc] >= occupied_threshold:
                continue
            # Prevent cutting diagonally through tight obstacle corners
            if dr != 0 and dc != 0:
                if (
                    occupancy_grid[r + dr, c] >= occupied_threshold
                    or occupancy_grid[r, c + dc] >= occupied_threshold
                ):
                    continue
            new_cost = cost + step
            if new_cost < g_cost.get((nr, nc), float("inf")):
                g_cost[(nr, nc)] = new_cost
                heapq.heappush(heap, (new_cost + heuristic(nr, nc), new_cost, nr, nc))

    return None
