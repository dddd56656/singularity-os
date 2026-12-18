"""Deterministic 2D indoor patrol world matching patrol_gazebo/worlds/patrol_office.sdf.

Geometry synchronized with ros2-sim-pkg (#12):
  Room: 10 x 8 m (x in [-5.0, 5.0], y in [-4.0, 4.0]), wall thickness 0.2 m.
  Beacons (r=0.18, h=0.6): red, green, yellow, blue.
  Floor guide line: y=-2.5, x in [-3.0, 1.0], width 0.06 m.
  Spawn / Home: (-3.5, -2.5, 0.0).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from .distance_utils import euclidean_distance_2d, point_in_polygon, point_to_polygon_distance
from .kinematics import Pose2D


ColorBGR = Tuple[int, int, int]
ColorRGB = Tuple[int, int, int]


@dataclass(frozen=True)
class BoxObstacle:
    """Axis-aligned rectangular wall or box obstacle."""

    name: str
    cx: float
    cy: float
    sx: float
    sy: float
    height: float = 1.0
    is_wall: bool = True

    @property
    def min_x(self) -> float:
        return self.cx - 0.5 * self.sx

    @property
    def max_x(self) -> float:
        return self.cx + 0.5 * self.sx

    @property
    def min_y(self) -> float:
        return self.cy - 0.5 * self.sy

    @property
    def max_y(self) -> float:
        return self.cy + 0.5 * self.sy

    def corners(self) -> Tuple[Tuple[float, float], ...]:
        return (
            (self.min_x, self.min_y),
            (self.max_x, self.min_y),
            (self.max_x, self.max_y),
            (self.min_x, self.max_y),
        )

    def distance_to_point(self, x: float, y: float) -> float:
        dx = max(self.min_x - x, 0.0, x - self.max_x)
        dy = max(self.min_y - y, 0.0, y - self.max_y)
        if dx == 0.0 and dy == 0.0:
            return 0.0
        return math.hypot(dx, dy)

    def ray_intersect(self, ox: float, oy: float, dx: float, dy: float) -> Optional[float]:
        """Slab-method ray vs AABB intersection distance t >= 0, or None."""
        tmin = 0.0
        tmax = float("inf")

        for origin, direction, bmin, bmax in (
            (ox, dx, self.min_x, self.max_x),
            (oy, dy, self.min_y, self.max_y),
        ):
            if abs(direction) < 1e-12:
                if origin < bmin or origin > bmax:
                    return None
            else:
                inv_d = 1.0 / direction
                t1 = (bmin - origin) * inv_d
                t2 = (bmax - origin) * inv_d
                if t1 > t2:
                    t1, t2 = t2, t1
                tmin = max(tmin, t1)
                tmax = min(tmax, t2)
                if tmin > tmax:
                    return None

        return tmin if tmin >= 0.0 else None


@dataclass(frozen=True)
class CylinderObstacle:
    """Vertical cylindrical obstacle or inspection beacon."""

    name: str
    cx: float
    cy: float
    radius: float
    height: float = 0.8
    color_bgr: Optional[ColorBGR] = None
    label: str = ""
    qr_payload: str = ""

    def distance_to_point(self, x: float, y: float) -> float:
        return max(0.0, math.hypot(x - self.cx, y - self.cy) - self.radius)

    def ray_intersect(self, ox: float, oy: float, dx: float, dy: float) -> Optional[float]:
        """Ray vs circle intersection distance t >= 0, or None."""
        fx = ox - self.cx
        fy = oy - self.cy
        a = dx * dx + dy * dy
        if a < 1e-12:
            return None
        b = 2.0 * (fx * dx + fy * dy)
        c = fx * fx + fy * fy - self.radius * self.radius
        disc = b * b - 4.0 * a * c
        if disc < 0.0:
            return None
        sqrt_disc = math.sqrt(disc)
        t1 = (-b - sqrt_disc) / (2.0 * a)
        t2 = (-b + sqrt_disc) / (2.0 * a)
        if t1 >= 0.0:
            return t1
        if t2 >= 0.0:
            return t2
        return None


@dataclass(frozen=True)
class FloorLine:
    """Painted floor guide stripe for line-following tests."""

    name: str
    x_start: float
    x_end: float
    y: float
    width: float = 0.06
    color_bgr: ColorBGR = (25, 25, 25)


@dataclass(frozen=True)
class PatrolWaypoint:
    """Single inspection waypoint matching waypoints/patrol_route.yaml."""

    x: float
    y: float
    yaw: float = 0.0
    target_label: str = ""
    dwell_sec: float = 1.0


@dataclass
class World2D:
    """Complete deterministic 2D patrol office world."""

    width: float = 10.0
    height: float = 8.0
    wall_thickness: float = 0.2
    robot_radius: float = 0.14
    home_pose: Pose2D = field(default_factory=lambda: Pose2D(-3.5, -2.5, 0.0))
    boxes: List[BoxObstacle] = field(default_factory=list)
    cylinders: List[CylinderObstacle] = field(default_factory=list)
    beacons: List[CylinderObstacle] = field(default_factory=list)
    floor_lines: List[FloorLine] = field(default_factory=list)
    waypoints: List[PatrolWaypoint] = field(default_factory=list)
    extra_polygons: List[Tuple[str, Tuple[Tuple[float, float], ...]]] = field(default_factory=list)

    @property
    def min_x(self) -> float:
        return -0.5 * self.width

    @property
    def max_x(self) -> float:
        return 0.5 * self.width

    @property
    def min_y(self) -> float:
        return -0.5 * self.height

    @property
    def max_y(self) -> float:
        return 0.5 * self.height

    def all_cylinders(self) -> List[CylinderObstacle]:
        return [*self.cylinders, *self.beacons]

    @classmethod
    def create_patrol_office(cls) -> "World2D":
        """Factory returning the canonical patrol_office world aligned with Gazebo SDF."""
        w, h, t = 10.0, 8.0, 0.2
        hx, hy = 0.5 * w, 0.5 * h

        boxes = [
            # Outer perimeter walls (centered on x=±5.0, y=±4.0)
            BoxObstacle("wall_north", 0.0, hy, w + t, t, height=1.2, is_wall=True),
            BoxObstacle("wall_south", 0.0, -hy, w + t, t, height=1.2, is_wall=True),
            BoxObstacle("wall_east", hx, 0.0, t, h + t, height=1.2, is_wall=True),
            BoxObstacle("wall_west", -hx, 0.0, t, h + t, height=1.2, is_wall=True),
            # Interior divider walls
            BoxObstacle("wall_left_div", -1.2, 1.3, 0.2, 2.4, height=1.0, is_wall=True),
            BoxObstacle("wall_right_div", 1.8, -1.2, 0.2, 2.2, height=1.0, is_wall=True),
            BoxObstacle("wall_center_h", 0.3, 0.0, 1.6, 0.2, height=1.0, is_wall=True),
            # Box obstacles
            BoxObstacle("obs_box_1", 2.5, 2.2, 0.6, 0.6, height=0.5, is_wall=False),
            BoxObstacle("obs_box_2", 3.6, -0.4, 0.5, 0.8, height=0.5, is_wall=False),
        ]

        cylinders = [
            CylinderObstacle("obs_pillar_1", -2.3, 0.4, radius=0.25, height=0.9),
            CylinderObstacle("obs_pillar_2", 0.4, -2.0, radius=0.25, height=0.9),
        ]

        # OpenCV BGR tuples for saturated, lighting-robust inspection beacons
        beacons = [
            CylinderObstacle(
                "beacon_red",
                -3.2,
                2.8,
                radius=0.18,
                height=0.6,
                color_bgr=(30, 30, 235),
                label="red",
                qr_payload="PATROL_STATION:RED:A1",
            ),
            CylinderObstacle(
                "beacon_green",
                1.2,
                3.1,
                radius=0.18,
                height=0.6,
                color_bgr=(40, 210, 40),
                label="green",
                qr_payload="PATROL_STATION:GREEN:B2",
            ),
            CylinderObstacle(
                "beacon_yellow",
                3.8,
                1.2,
                radius=0.18,
                height=0.6,
                color_bgr=(20, 225, 240),
                label="yellow",
                qr_payload="PATROL_STATION:YELLOW:C3",
            ),
            CylinderObstacle(
                "beacon_blue",
                3.8,
                -3.0,
                radius=0.18,
                height=0.6,
                color_bgr=(235, 90, 25),
                label="blue",
                qr_payload="PATROL_STATION:BLUE:D4",
            ),
        ]

        floor_lines = [
            FloorLine("guide_line_south", x_start=-3.0, x_end=1.0, y=-2.5, width=0.06),
        ]

        waypoints = [
            PatrolWaypoint(-3.5, -2.5, 0.0, "", dwell_sec=0.3),
            PatrolWaypoint(-3.2, 1.9, math.pi * 0.5, "red", dwell_sec=0.8),
            PatrolWaypoint(1.2, 2.1, math.pi * 0.5, "green", dwell_sec=0.8),
            PatrolWaypoint(2.8, 1.2, 0.0, "yellow", dwell_sec=0.8),
            PatrolWaypoint(2.8, -3.0, 0.0, "blue", dwell_sec=0.8),
            PatrolWaypoint(-3.5, -2.5, 0.0, "", dwell_sec=0.3),
        ]

        return cls(
            width=w,
            height=h,
            wall_thickness=t,
            robot_radius=0.14,
            home_pose=Pose2D(-3.5, -2.5, 0.0),
            boxes=boxes,
            cylinders=cylinders,
            beacons=beacons,
            floor_lines=floor_lines,
            waypoints=waypoints,
        )

    def beacon_by_label(self, label: str) -> Optional[CylinderObstacle]:
        for b in self.beacons:
            if b.label == label:
                return b
        return None

    def raycast(
        self,
        ox: float,
        oy: float,
        angle: float,
        max_range: float = 12.0,
        min_range: float = 0.05,
        include_beacons: bool = True,
    ) -> Tuple[float, str, Optional[ColorBGR]]:
        """Cast a 2D ray and return (hit_distance, hit_object_name, color_bgr_or_None)."""
        dx = math.cos(angle)
        dy = math.sin(angle)
        best_t = max_range
        hit_name = ""
        hit_color: Optional[ColorBGR] = None

        for box in self.boxes:
            t = box.ray_intersect(ox, oy, dx, dy)
            if t is not None and min_range <= t < best_t:
                best_t = t
                hit_name = box.name
                hit_color = (165, 165, 170) if box.is_wall else (120, 145, 175)

        cyls = self.all_cylinders() if include_beacons else self.cylinders
        for cyl in cyls:
            t = cyl.ray_intersect(ox, oy, dx, dy)
            if t is not None and min_range <= t < best_t:
                best_t = t
                hit_name = cyl.name
                hit_color = cyl.color_bgr if cyl.color_bgr is not None else (130, 130, 140)

        return best_t, hit_name, hit_color

    def min_clearance(self, x: float, y: float, include_beacons: bool = True) -> float:
        """Minimum Euclidean distance from point (x, y) to any solid geometry surface."""
        best = float("inf")
        for box in self.boxes:
            best = min(best, box.distance_to_point(x, y))
        for cyl in self.all_cylinders() if include_beacons else self.cylinders:
            best = min(best, cyl.distance_to_point(x, y))
        for _, poly in self.extra_polygons:
            best = min(best, point_to_polygon_distance((x, y), poly))
        return best

    def is_collision_free(
        self, x: float, y: float, radius: Optional[float] = None, margin: float = 0.0
    ) -> bool:
        """Check whether a circular footprint centered at (x, y) avoids all obstacles."""
        r = self.robot_radius if radius is None else radius
        if not (self.min_x < x < self.max_x and self.min_y < y < self.max_y):
            return False
        for _, poly in self.extra_polygons:
            if point_in_polygon((x, y), poly):
                return False
        return self.min_clearance(x, y) >= (r + margin)

    def to_occupancy_grid(
        self,
        resolution: float = 0.05,
        inflation_radius: float = 0.0,
        include_beacons: bool = True,
    ) -> Tuple[np.ndarray, Tuple[float, float]]:
        """Rasterize world into Nav2-style occupancy grid (0=free, 100=occupied)."""
        w_cells = int(math.ceil(self.width / resolution))
        h_cells = int(math.ceil(self.height / resolution))
        grid = np.zeros((h_cells, w_cells), dtype=np.int8)
        ox, oy = self.min_x, self.min_y

        xs = ox + (np.arange(w_cells, dtype=np.float64) + 0.5) * resolution
        ys = oy + (np.arange(h_cells, dtype=np.float64) + 0.5) * resolution
        gx, gy = np.meshgrid(xs, ys)

        for box in self.boxes:
            dx = np.maximum(np.maximum(box.min_x - gx, 0.0), gx - box.max_x)
            dy = np.maximum(np.maximum(box.min_y - gy, 0.0), gy - box.max_y)
            dist = np.hypot(dx, dy)
            grid[dist <= inflation_radius] = 100

        cyls = self.all_cylinders() if include_beacons else self.cylinders
        for cyl in cyls:
            dist = np.hypot(gx - cyl.cx, gy - cyl.cy) - cyl.radius
            grid[dist <= inflation_radius] = 100

        return grid, (ox, oy)

    def nearest_beacon(self, x: float, y: float) -> Tuple[Optional[CylinderObstacle], float]:
        """Return closest inspection beacon and distance to its center."""
        best_b: Optional[CylinderObstacle] = None
        best_d = float("inf")
        for b in self.beacons:
            d = euclidean_distance_2d((x, y), (b.cx, b.cy))
            if d < best_d:
                best_d = d
                best_b = b
        return best_b, best_d

    def add_dynamic_obstacle(self, obstacle: BoxObstacle | CylinderObstacle) -> None:
        """Inject a temporary obstacle (e.g. for emergency-stop scenario tests)."""
        if isinstance(obstacle, BoxObstacle):
            self.boxes.append(obstacle)
        else:
            self.cylinders.append(obstacle)

    def remove_obstacle(self, name: str) -> bool:
        """Remove dynamic/named obstacle by name. Returns True if removed."""
        for lst in (self.boxes, self.cylinders):
            for idx, obj in enumerate(lst):
                if obj.name == name:
                    lst.pop(idx)
                    return True
        return False

    def export_map_pgm_yaml(
        self,
        output_prefix: str,
        resolution: float = 0.05,
    ) -> Dict[str, str]:
        """Export deterministic ROS 2 map_server compatible .pgm and .yaml files."""
        grid, (ox, oy) = self.to_occupancy_grid(resolution=resolution, inflation_radius=0.0)
        # PGM row 0 is top (max_y), while occupancy grid row 0 is bottom (min_y)
        pgm_img = np.full(grid.shape, 254, dtype=np.uint8)
        pgm_img[grid >= 50] = 0
        pgm_img = np.flipud(pgm_img)

        pgm_path = f"{output_prefix}.pgm"
        yaml_path = f"{output_prefix}.yaml"
        h, w = pgm_img.shape
        with open(pgm_path, "wb") as f:
            header = f"P5\n{w} {h}\n255\n".encode("ascii")
            f.write(header)
            f.write(pgm_img.tobytes())

        from pathlib import Path

        pgm_name = Path(pgm_path).name
        yaml_text = (
            f"image: {pgm_name}\n"
            f"mode: trinary\n"
            f"resolution: {resolution:.4f}\n"
            f"origin: [{ox:.4f}, {oy:.4f}, 0.0]\n"
            f"negate: 0\n"
            f"occupied_thresh: 0.65\n"
            f"free_thresh: 0.25\n"
        )
        with open(yaml_path, "w", encoding="utf-8") as f:
            f.write(yaml_text)

        return {"pgm": pgm_path, "yaml": yaml_path}

    def visible_beacons(
        self,
        cam_x: float,
        cam_y: float,
        cam_yaw: float,
        hfov_rad: float = 1.0472,
        max_dist: float = 4.5,
    ) -> Sequence[Tuple[CylinderObstacle, float, float]]:
        """List beacons within camera frustum with (beacon, dist, bearing_rad) sorted far-to-near."""
        half_fov = 0.5 * hfov_rad
        hits: List[Tuple[CylinderObstacle, float, float]] = []
        for b in self.beacons:
            dx = b.cx - cam_x
            dy = b.cy - cam_y
            dist = math.hypot(dx, dy)
            if dist < 0.05 or dist > max_dist:
                continue
            bearing = math.atan2(dy, dx) - cam_yaw
            bearing = (bearing + math.pi) % (2.0 * math.pi) - math.pi
            if abs(bearing) <= half_fov + math.atan2(b.radius, max(dist, 0.05)):
                hits.append((b, dist, bearing))
        hits.sort(key=lambda item: item[1], reverse=True)
        return hits
