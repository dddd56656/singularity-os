"""Deterministic 10x8m `patrol_office` Digital Twin, Geo-Fences, GeoJSON & A* Planner.

Aligned directly with real ROS 2 `patrol-bot-ros2` geometry (`patrol_office.sdf`,
`world_2d.py`, and `patrol_route.yaml`):
- Room bounds: x in [-5.0, 5.0], y in [-4.0, 4.0] (10m x 8m, wall thickness 0.2m)
- Interior partitions: `wall_left_div`, `wall_right_div`, `wall_center_h`
- Static obstacles: `obs_box_1`, `obs_box_2`, `obs_pillar_1`, `obs_pillar_2`
- Floor guide line: `guide_line_south` at y=-2.5, x in [-3.0, 1.0], width 0.06m
- Colored beacons: `red`, `green`, `yellow`, `blue` (r=0.18m, matching QR payloads)
- 6 patrol waypoints starting/ending at home dock `(-3.5, -2.5)`
- Ray-casting Geo-Fence zones: `depot`, `restricted`, `delivery_corridor`

A* planner guarantees:
- Real `heapq` min-heap priority queue (O(log N), zero list sorting per pop)
- Robot-radius + safety-margin inflation costmap (never grazes walls/obstacles)
- Diagonal corner-cutting prevention
- Safe unreachable handling (bounded search, structured failure reason)
- Analytical clearance-checked line-of-sight path smoothing
"""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, field
from typing import Any, Sequence

Point2D = tuple[float, float]


@dataclass(frozen=True)
class BoxObj:
    """Axis-aligned rectangular wall, static box, or dynamic obstacle."""

    name: str
    cx: float
    cy: float
    sx: float
    sy: float
    kind: str = "wall"  # "wall" | "box" | "dynamic"
    height: float = 1.0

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

    def corners(self) -> tuple[Point2D, ...]:
        return (
            (self.min_x, self.min_y),
            (self.max_x, self.min_y),
            (self.max_x, self.max_y),
            (self.min_x, self.max_y),
        )

    def distance(self, x: float, y: float) -> float:
        dx = max(self.min_x - x, 0.0, x - self.max_x)
        dy = max(self.min_y - y, 0.0, y - self.max_y)
        return math.hypot(dx, dy)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cx": round(self.cx, 3),
            "cy": round(self.cy, 3),
            "sx": round(self.sx, 3),
            "sy": round(self.sy, 3),
            "kind": self.kind,
            "height": round(self.height, 3),
        }


@dataclass(frozen=True)
class CircleObj:
    """Vertical cylindrical pillar or colored inspection beacon."""

    name: str
    cx: float
    cy: float
    radius: float
    kind: str = "pillar"  # "pillar" | "beacon"
    color: str = "#94a3b8"
    label: str = ""
    qr_payload: str = ""
    height: float = 0.8

    def distance(self, x: float, y: float) -> float:
        return max(0.0, math.hypot(x - self.cx, y - self.cy) - self.radius)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cx": round(self.cx, 3),
            "cy": round(self.cy, 3),
            "radius": round(self.radius, 3),
            "kind": self.kind,
            "color": self.color,
            "label": self.label,
            "qr_payload": self.qr_payload,
            "height": round(self.height, 3),
        }


@dataclass(frozen=True)
class FloorLineObj:
    """Painted floor guide stripe from `patrol_office.sdf`."""

    name: str
    x_start: float
    x_end: float
    y: float
    width: float = 0.06

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "x_start": round(self.x_start, 3),
            "x_end": round(self.x_end, 3),
            "y": round(self.y, 3),
            "width": round(self.width, 3),
        }


@dataclass(frozen=True)
class GeoFenceZone:
    """Polygon geo-fence checked via ray-casting."""

    zone_id: str
    name: str
    zone_type: str  # "depot" | "restricted" | "delivery_corridor"
    polygon: tuple[Point2D, ...]
    color: str

    def contains(self, x: float, y: float) -> bool:
        return point_in_polygon(x, y, self.polygon)

    def to_dict(self) -> dict[str, Any]:
        return {
            "zone_id": self.zone_id,
            "name": self.name,
            "zone_type": self.zone_type,
            "polygon": [[round(x, 3), round(y, 3)] for x, y in self.polygon],
            "color": self.color,
        }


def _point_on_seg(
    px: float, py: float, x1: float, y1: float, x2: float, y2: float, eps: float = 1e-9
) -> bool:
    cross = abs((py - y1) * (x2 - x1) - (px - x1) * (y2 - y1))
    if cross > eps * max(1.0, abs(x2 - x1) + abs(y2 - y1)):
        return False
    return (
        min(x1, x2) - eps <= px <= max(x1, x2) + eps
        and min(y1, y2) - eps <= py <= max(y1, y2) + eps
    )


def point_in_polygon(x: float, y: float, polygon: Sequence[Point2D]) -> bool:
    """Ray-casting point-in-polygon check (boundary counts as inside)."""
    n = len(polygon)
    if n < 3:
        return False
    pts = list(polygon)
    if pts[0] == pts[-1]:
        pts = pts[:-1]
        n = len(pts)
        if n < 3:
            return False
    inside = False
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        if _point_on_seg(x, y, x1, y1, x2, y2):
            return True
        if (y1 > y) != (y2 > y):
            x_int = (x2 - x1) * (y - y1) / (y2 - y1) + x1
            if x < x_int:
                inside = not inside
    return inside


def _signed_area(ring: Sequence[Point2D]) -> float:
    area = 0.0
    for i in range(len(ring)):
        x1, y1 = ring[i]
        x2, y2 = ring[(i + 1) % len(ring)]
        area += x1 * y2 - x2 * y1
    return 0.5 * area


def _close_ccw_ring(
    points: Sequence[Point2D],
    wgs84_origin: tuple[float, float] | None = None,
) -> list[list[float]]:
    """Build a closed counter-clockwise GeoJSON LinearRing (metric or WGS84 offset)."""
    pts = list(points)
    if len(pts) >= 2 and pts[0] == pts[-1]:
        pts = pts[:-1]
    if _signed_area(pts) < 0.0:
        pts.reverse()
    pts.append(pts[0])
    if wgs84_origin is None:
        return [[round(x, 4), round(y, 4)] for x, y in pts]
    lon0, lat0 = wgs84_origin
    meters_per_deg_lat = 111_320.0
    meters_per_deg_lon = max(1.0, 111_320.0 * math.cos(math.radians(lat0)))
    return [
        [round(lon0 + x / meters_per_deg_lon, 8), round(lat0 + y / meters_per_deg_lat, 8)]
        for x, y in pts
    ]


def _project_point(
    x: float,
    y: float,
    wgs84_origin: tuple[float, float] | None = None,
) -> list[float]:
    if wgs84_origin is None:
        return [round(x, 4), round(y, 4)]
    lon0, lat0 = wgs84_origin
    meters_per_deg_lat = 111_320.0
    meters_per_deg_lon = max(1.0, 111_320.0 * math.cos(math.radians(lat0)))
    return [
        round(lon0 + x / meters_per_deg_lon, 8),
        round(lat0 + y / meters_per_deg_lat, 8),
    ]


def _circle_polygon(cx: float, cy: float, radius: float, segments: int = 16) -> list[Point2D]:
    return [
        (
            cx + radius * math.cos(2.0 * math.pi * i / segments),
            cy + radius * math.sin(2.0 * math.pi * i / segments),
        )
        for i in range(segments)
    ]


@dataclass
class PlannerResult:
    """Structured output of a 2D occupancy-grid A* query."""

    reachable: bool
    path: list[Point2D]
    raw_path: list[Point2D]
    cost_m: float
    expanded_nodes: int
    resolution_m: float
    inflation_m: float
    reason: str = "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "reachable": self.reachable,
            "path": [[round(x, 3), round(y, 3)] for x, y in self.path],
            "raw_waypoint_count": len(self.raw_path),
            "smoothed_waypoint_count": len(self.path),
            "cost_m": round(self.cost_m, 3),
            "expanded_nodes": self.expanded_nodes,
            "resolution_m": self.resolution_m,
            "inflation_m": self.inflation_m,
            "reason": self.reason,
        }


def _path_length(pts: Sequence[Point2D]) -> float:
    return sum(
        math.hypot(pts[i + 1][0] - pts[i][0], pts[i + 1][1] - pts[i][1])
        for i in range(len(pts) - 1)
    )


@dataclass
class FacilityWorld:
    """Complete deterministic 10x8m `patrol_office` twin world."""

    width: float = 10.0
    height: float = 8.0
    wall_thickness: float = 0.2
    robot_radius: float = 0.14
    safety_margin: float = 0.08
    home: Point2D = (-3.5, -2.5)
    boxes: list[BoxObj] = field(default_factory=list)
    pillars: list[CircleObj] = field(default_factory=list)
    beacons: list[CircleObj] = field(default_factory=list)
    floor_lines: list[FloorLineObj] = field(default_factory=list)
    geofences: list[GeoFenceZone] = field(default_factory=list)
    waypoints: list[dict[str, Any]] = field(default_factory=list)
    dynamic_obstacles: list[BoxObj] = field(default_factory=list)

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

    @property
    def inflation_radius(self) -> float:
        return self.robot_radius + self.safety_margin

    @classmethod
    def create_patrol_office(cls) -> "FacilityWorld":
        """Create canonical 10x8m `patrol_office` aligned with `patrol-bot-ros2`."""
        w, h, t = 10.0, 8.0, 0.2
        hx, hy = 0.5 * w, 0.5 * h
        boxes = [
            BoxObj("wall_north", 0.0, hy, w + t, t, "wall", height=1.2),
            BoxObj("wall_south", 0.0, -hy, w + t, t, "wall", height=1.2),
            BoxObj("wall_east", hx, 0.0, t, h + t, "wall", height=1.2),
            BoxObj("wall_west", -hx, 0.0, t, h + t, "wall", height=1.2),
            BoxObj("wall_left_div", -1.2, 1.3, 0.2, 2.4, "wall", height=1.0),
            BoxObj("wall_right_div", 1.8, -1.2, 0.2, 2.2, "wall", height=1.0),
            BoxObj("wall_center_h", 0.3, 0.0, 1.6, 0.2, "wall", height=1.0),
            BoxObj("obs_box_1", 2.5, 2.2, 0.6, 0.6, "box", height=0.5),
            BoxObj("obs_box_2", 3.6, -0.4, 0.5, 0.8, "box", height=0.5),
        ]
        pillars = [
            CircleObj("obs_pillar_1", -2.3, 0.4, 0.25, "pillar", "#8d6e63", height=0.9),
            CircleObj("obs_pillar_2", 0.4, -2.0, 0.25, "pillar", "#8d6e63", height=0.9),
        ]
        beacons = [
            CircleObj(
                "beacon_red", -3.2, 2.8, 0.18, "beacon", "#ef4444", "red", "PATROL_STATION:RED:A1", height=0.6
            ),
            CircleObj(
                "beacon_green", 1.2, 3.1, 0.18, "beacon", "#22c55e", "green", "PATROL_STATION:GREEN:B2", height=0.6
            ),
            CircleObj(
                "beacon_yellow", 3.8, 1.2, 0.18, "beacon", "#eab308", "yellow", "PATROL_STATION:YELLOW:C3", height=0.6
            ),
            CircleObj(
                "beacon_blue", 3.8, -3.0, 0.18, "beacon", "#3b82f6", "blue", "PATROL_STATION:BLUE:D4", height=0.6
            ),
        ]
        floor_lines = [
            FloorLineObj("guide_line_south", x_start=-3.0, x_end=1.0, y=-2.5, width=0.06),
        ]
        geofences = [
            GeoFenceZone(
                "GF-DEPOT",
                "充电停靠基地 (Depot)",
                "depot",
                ((-4.6, -3.6), (-2.6, -3.6), (-2.6, -1.6), (-4.6, -1.6)),
                "#10b981",
            ),
            GeoFenceZone(
                "GF-RESTRICTED-LAB",
                "高压配电禁行区",
                "restricted",
                ((-0.45, -1.15), (1.05, -1.15), (1.05, -0.25), (-0.45, -0.25)),
                "#f43f5e",
            ),
            GeoFenceZone(
                "GF-DELIVERY-CORRIDOR",
                "东侧配送巡检走廊",
                "delivery_corridor",
                ((2.1, -3.6), (4.6, -3.6), (4.6, 3.5), (2.1, 3.5)),
                "#38bdf8",
            ),
        ]
        waypoints = [
            {"index": 0, "name": "wp_0_home", "x": -3.5, "y": -2.5, "yaw": 0.0, "beacon": "", "dwell_sec": 0.3},
            {"index": 1, "name": "wp_1_nw_red", "x": -3.2, "y": 1.9, "yaw": round(math.pi * 0.5, 4), "beacon": "red", "dwell_sec": 0.8},
            {"index": 2, "name": "wp_2_nc_green", "x": 1.2, "y": 2.1, "yaw": round(math.pi * 0.5, 4), "beacon": "green", "dwell_sec": 0.8},
            {"index": 3, "name": "wp_3_east_yellow", "x": 2.8, "y": 1.2, "yaw": 0.0, "beacon": "yellow", "dwell_sec": 0.8},
            {"index": 4, "name": "wp_4_se_blue", "x": 2.8, "y": -3.0, "yaw": 0.0, "beacon": "blue", "dwell_sec": 0.8},
            {"index": 5, "name": "wp_5_home_return", "x": -3.5, "y": -2.5, "yaw": 0.0, "beacon": "", "dwell_sec": 0.3},
        ]
        return cls(
            boxes=boxes,
            pillars=pillars,
            beacons=beacons,
            floor_lines=floor_lines,
            geofences=geofences,
            waypoints=waypoints,
        )

    def all_boxes(self, *, include_dynamic: bool = True) -> list[BoxObj]:
        return [*self.boxes, *self.dynamic_obstacles] if include_dynamic else list(self.boxes)

    def min_clearance(
        self,
        x: float,
        y: float,
        *,
        include_dynamic: bool = True,
        include_beacons: bool = True,
    ) -> float:
        best = float("inf")
        for b in self.all_boxes(include_dynamic=include_dynamic):
            best = min(best, b.distance(x, y))
        for c in self.pillars:
            best = min(best, c.distance(x, y))
        if include_beacons:
            for c in self.beacons:
                best = min(best, c.distance(x, y))
        return best

    def is_free(
        self,
        x: float,
        y: float,
        *,
        inflation_m: float | None = None,
        include_dynamic: bool = True,
        respect_restricted_geofence: bool = True,
    ) -> bool:
        margin = self.inflation_radius if inflation_m is None else float(inflation_m)
        if not (self.min_x + 0.1 < x < self.max_x - 0.1 and self.min_y + 0.1 < y < self.max_y - 0.1):
            return False
        if respect_restricted_geofence:
            for gf in self.geofences:
                if gf.zone_type == "restricted" and point_in_polygon(x, y, gf.polygon):
                    return False
        return self.min_clearance(x, y, include_dynamic=include_dynamic) >= margin

    def check_geofences(self, x: float, y: float) -> dict[str, Any]:
        hits = [
            {"zone_id": gf.zone_id, "name": gf.name, "zone_type": gf.zone_type}
            for gf in self.geofences
            if point_in_polygon(x, y, gf.polygon)
        ]
        in_depot = any(h["zone_type"] in ("depot", "charging") for h in hits)
        return {
            "zones": hits,
            "restricted_violation": any(h["zone_type"] == "restricted" for h in hits),
            "in_depot": in_depot,
            "in_charging_bay": in_depot,
            "in_delivery_corridor": any(h["zone_type"] == "delivery_corridor" for h in hits),
        }

    def segment_is_clear(
        self,
        a: Point2D,
        b: Point2D,
        *,
        inflation_m: float | None = None,
        include_dynamic: bool = True,
        step_m: float = 0.05,
        respect_restricted_geofence: bool = True,
    ) -> bool:
        dist = math.hypot(b[0] - a[0], b[1] - a[1])
        steps = max(2, int(math.ceil(dist / step_m)))
        for i in range(steps + 1):
            t = i / steps
            x = a[0] + (b[0] - a[0]) * t
            y = a[1] + (b[1] - a[1]) * t
            if not self.is_free(
                x,
                y,
                inflation_m=inflation_m,
                include_dynamic=include_dynamic,
                respect_restricted_geofence=respect_restricted_geofence,
            ):
                return False
        return True

    def count_path_collisions(
        self,
        path: Sequence[Point2D],
        *,
        include_dynamic: bool = True,
        body_radius: float | None = None,
    ) -> dict[str, Any]:
        r = self.robot_radius if body_radius is None else float(body_radius)
        collisions = 0
        min_clr = float("inf")
        gf_violations = 0
        for i in range(max(1, len(path) - 1)):
            if not path:
                break
            a = path[i]
            b = path[i + 1] if i + 1 < len(path) else path[i]
            dist = math.hypot(b[0] - a[0], b[1] - a[1])
            steps = max(1, int(math.ceil(dist / 0.08)))
            for s in range(steps + 1):
                t = s / steps
                x = a[0] + (b[0] - a[0]) * t
                y = a[1] + (b[1] - a[1]) * t
                clr = self.min_clearance(x, y, include_dynamic=include_dynamic)
                min_clr = min(min_clr, clr)
                if clr < r:
                    collisions += 1
                if self.check_geofences(x, y)["restricted_violation"]:
                    gf_violations += 1
        return {
            "collision_samples": collisions,
            "geofence_violation_samples": gf_violations,
            "min_clearance_m": round(min_clr if min_clr != float("inf") else 0.0, 3),
        }

    def add_dynamic_obstacle(self, obs: BoxObj) -> None:
        self.remove_dynamic_obstacle(obs.name)
        self.dynamic_obstacles.append(obs)

    def remove_dynamic_obstacle(self, name: str) -> bool:
        for i, obs in enumerate(self.dynamic_obstacles):
            if obs.name == name:
                self.dynamic_obstacles.pop(i)
                return True
        return False

    def clear_dynamic_obstacles(self) -> None:
        self.dynamic_obstacles.clear()

    def build_occupancy_grid(
        self,
        *,
        resolution: float = 0.125,
        inflation_m: float | None = None,
        include_dynamic: bool = True,
        respect_restricted_geofence: bool = True,
    ) -> tuple[list[bytearray], int, int]:
        if resolution <= 0.0:
            raise ValueError("resolution must be > 0")
        cols = int(round(self.width / resolution))
        rows = int(round(self.height / resolution))
        margin = self.inflation_radius if inflation_m is None else float(inflation_m)
        grid = [bytearray(cols) for _ in range(rows)]
        for r in range(rows):
            y = self.min_y + (r + 0.5) * resolution
            row = grid[r]
            for c in range(cols):
                x = self.min_x + (c + 0.5) * resolution
                if not self.is_free(
                    x,
                    y,
                    inflation_m=margin,
                    include_dynamic=include_dynamic,
                    respect_restricted_geofence=respect_restricted_geofence,
                ):
                    row[c] = 1
        return grid, cols, rows

    def plan_astar(
        self,
        start: Point2D,
        goal: Point2D,
        *,
        resolution: float = 0.125,
        inflation_m: float | None = None,
        include_dynamic: bool = True,
        smooth: bool = True,
        respect_restricted_geofence: bool = True,
        max_expansions: int = 50_000,
    ) -> PlannerResult:
        """2D occupancy-grid A* using `heapq`, octile heuristic & LOS smoothing."""
        margin = self.inflation_radius if inflation_m is None else float(inflation_m)
        grid, cols, rows = self.build_occupancy_grid(
            resolution=resolution,
            inflation_m=margin,
            include_dynamic=include_dynamic,
            respect_restricted_geofence=respect_restricted_geofence,
        )

        def to_cell(p: Point2D) -> tuple[int, int]:
            c = max(0, min(cols - 1, int(math.floor((p[0] - self.min_x) / resolution))))
            r = max(0, min(rows - 1, int(math.floor((p[1] - self.min_y) / resolution))))
            return c, r

        def to_world(cell: tuple[int, int]) -> Point2D:
            return (
                self.min_x + (cell[0] + 0.5) * resolution,
                self.min_y + (cell[1] + 0.5) * resolution,
            )

        if not (self.min_x < start[0] < self.max_x and self.min_y < start[1] < self.max_y):
            return PlannerResult(False, [], [], 0.0, 0, resolution, margin, "start_out_of_bounds")
        if not (self.min_x < goal[0] < self.max_x and self.min_y < goal[1] < self.max_y):
            return PlannerResult(False, [], [], 0.0, 0, resolution, margin, "goal_out_of_bounds")

        sc = to_cell(start)
        gc = to_cell(goal)
        if grid[sc[1]][sc[0]] != 0:
            return PlannerResult(False, [], [], 0.0, 0, resolution, margin, "start_blocked_or_inflated")
        if grid[gc[1]][gc[0]] != 0:
            return PlannerResult(False, [], [], 0.0, 0, resolution, margin, "goal_blocked_or_inflated")

        if sc == gc:
            pts = [start, goal] if start != goal else [start]
            if start != goal and not self.segment_is_clear(
                start,
                goal,
                inflation_m=margin,
                include_dynamic=include_dynamic,
                respect_restricted_geofence=respect_restricted_geofence,
            ):
                return PlannerResult(False, [], [], 0.0, 1, resolution, margin, "unreachable")
            return PlannerResult(True, pts, pts, _path_length(pts), 1, resolution, margin, "ok")

        sqrt2 = math.sqrt(2.0)

        def heuristic(a: tuple[int, int], b: tuple[int, int]) -> float:
            dx = abs(a[0] - b[0])
            dy = abs(a[1] - b[1])
            return (max(dx, dy) + (sqrt2 - 1.0) * min(dx, dy)) * resolution

        neighbors = (
            (1, 0, resolution),
            (-1, 0, resolution),
            (0, 1, resolution),
            (0, -1, resolution),
            (1, 1, sqrt2 * resolution),
            (1, -1, sqrt2 * resolution),
            (-1, 1, sqrt2 * resolution),
            (-1, -1, sqrt2 * resolution),
        )

        open_heap: list[tuple[float, float, int, tuple[int, int]]] = []
        tie = 0
        h0 = heuristic(sc, gc)
        heapq.heappush(open_heap, (h0, h0, tie, sc))
        g_score: dict[tuple[int, int], float] = {sc: 0.0}
        came_from: dict[tuple[int, int], tuple[int, int]] = {}
        closed: set[tuple[int, int]] = set()
        expanded = 0

        found = False
        while open_heap:
            _f, _h, _t, cur = heapq.heappop(open_heap)
            if cur in closed:
                continue
            closed.add(cur)
            expanded += 1
            if expanded > max_expansions:
                return PlannerResult(False, [], [], 0.0, expanded, resolution, margin, "expansion_limit")
            if cur == gc:
                found = True
                break
            cx, cy = cur
            cg = g_score[cur]
            for dx, dy, step_cost in neighbors:
                nx, ny = cx + dx, cy + dy
                if not (0 <= nx < cols and 0 <= ny < rows):
                    continue
                if grid[ny][nx] != 0:
                    continue
                if dx != 0 and dy != 0:
                    if grid[cy][nx] != 0 or grid[ny][cx] != 0:
                        continue
                nxt = (nx, ny)
                if nxt in closed:
                    continue
                ng = cg + step_cost
                if ng < g_score.get(nxt, float("inf")):
                    g_score[nxt] = ng
                    came_from[nxt] = cur
                    nh = heuristic(nxt, gc)
                    tie += 1
                    heapq.heappush(open_heap, (ng + nh, nh, tie, nxt))

        if not found:
            return PlannerResult(False, [], [], 0.0, expanded, resolution, margin, "unreachable")

        cells: list[tuple[int, int]] = [gc]
        cur = gc
        while cur in came_from:
            cur = came_from[cur]
            cells.append(cur)
        cells.reverse()

        raw_path = [to_world(c) for c in cells]
        raw_path[0] = start
        raw_path[-1] = goal

        if not smooth or len(raw_path) <= 2:
            return PlannerResult(
                True, raw_path, raw_path, _path_length(raw_path), expanded, resolution, margin, "ok"
            )

        smoothed: list[Point2D] = [raw_path[0]]
        idx = 0
        while idx < len(raw_path) - 1:
            farthest = idx + 1
            for j in range(len(raw_path) - 1, idx + 1, -1):
                if self.segment_is_clear(
                    raw_path[idx],
                    raw_path[j],
                    inflation_m=margin,
                    include_dynamic=include_dynamic,
                    respect_restricted_geofence=respect_restricted_geofence,
                ):
                    farthest = j
                    break
            smoothed.append(raw_path[farthest])
            idx = farthest

        return PlannerResult(
            True, smoothed, raw_path, _path_length(smoothed), expanded, resolution, margin, "ok"
        )

    def plan_patrol_route(
        self,
        *,
        resolution: float = 0.125,
        include_dynamic: bool = True,
    ) -> dict[str, Any]:
        full: list[Point2D] = []
        total_cost = 0.0
        total_expanded = 0
        all_ok = True
        legs: list[dict[str, Any]] = []
        for i in range(len(self.waypoints) - 1):
            a = (float(self.waypoints[i]["x"]), float(self.waypoints[i]["y"]))
            b = (float(self.waypoints[i + 1]["x"]), float(self.waypoints[i + 1]["y"]))
            res = self.plan_astar(a, b, resolution=resolution, include_dynamic=include_dynamic)
            total_expanded += res.expanded_nodes
            legs.append({
                "from": self.waypoints[i]["name"],
                "to": self.waypoints[i + 1]["name"],
                "reachable": res.reachable,
                "cost_m": round(res.cost_m, 3),
                "expanded_nodes": res.expanded_nodes,
                "reason": res.reason,
            })
            if not res.reachable:
                all_ok = False
                continue
            total_cost += res.cost_m
            if full:
                full.extend(res.path[1:])
            else:
                full.extend(res.path)
        return {
            "reachable": all_ok,
            "path": [[round(x, 3), round(y, 3)] for x, y in full],
            "cost_m": round(total_cost, 3),
            "expanded_nodes": total_expanded,
            "legs": legs,
        }

    def export_geojson(
        self,
        *,
        wgs84_origin: tuple[float, float] | None = None,
        include_dynamic: bool = True,
        planned_path: Sequence[Point2D] | None = None,
    ) -> dict[str, Any]:
        """Export the facility walls, obstacles, beacons, waypoints & Geo-Fences as GeoJSON.

        When `wgs84_origin` is ``None`` (default), coordinates are metric local coordinates
        matching the 10x8m `patrol_office` frame (`units="meters"`). Passing `(lon, lat)`
        projects local meters into RFC 7946 WGS84 degree offsets around that anchor.
        """
        features: list[dict[str, Any]] = []

        # Room perimeter footprint
        room_corners: list[Point2D] = [
            (self.min_x, self.min_y),
            (self.max_x, self.min_y),
            (self.max_x, self.max_y),
            (self.min_x, self.max_y),
        ]
        features.append({
            "type": "Feature",
            "id": "facility_bounds",
            "properties": {
                "kind": "facility",
                "name": "patrol_office",
                "width_m": self.width,
                "height_m": self.height,
            },
            "geometry": {
                "type": "Polygon",
                "coordinates": [_close_ccw_ring(room_corners, wgs84_origin)],
            },
        })

        for gf in self.geofences:
            features.append({
                "type": "Feature",
                "id": gf.zone_id,
                "properties": {
                    "kind": "geofence",
                    "zone_id": gf.zone_id,
                    "name": gf.name,
                    "zone_type": gf.zone_type,
                    "color": gf.color,
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [_close_ccw_ring(gf.polygon, wgs84_origin)],
                },
            })

        for box in self.all_boxes(include_dynamic=include_dynamic):
            features.append({
                "type": "Feature",
                "id": box.name,
                "properties": {
                    "kind": box.kind,
                    "name": box.name,
                    "height_m": box.height,
                    "sx_m": box.sx,
                    "sy_m": box.sy,
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [_close_ccw_ring(box.corners(), wgs84_origin)],
                },
            })

        for pillar in self.pillars:
            features.append({
                "type": "Feature",
                "id": pillar.name,
                "properties": {
                    "kind": "pillar",
                    "name": pillar.name,
                    "radius_m": pillar.radius,
                    "color": pillar.color,
                },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [
                        _close_ccw_ring(
                            _circle_polygon(pillar.cx, pillar.cy, pillar.radius), wgs84_origin
                        )
                    ],
                },
            })

        for beacon in self.beacons:
            features.append({
                "type": "Feature",
                "id": beacon.name,
                "properties": {
                    "kind": "beacon",
                    "name": beacon.name,
                    "label": beacon.label,
                    "color": beacon.color,
                    "radius_m": beacon.radius,
                    "qr_payload": beacon.qr_payload,
                },
                "geometry": {
                    "type": "Point",
                    "coordinates": _project_point(beacon.cx, beacon.cy, wgs84_origin),
                },
            })

        for fl in self.floor_lines:
            features.append({
                "type": "Feature",
                "id": fl.name,
                "properties": {
                    "kind": "floor_line",
                    "name": fl.name,
                    "width_m": fl.width,
                },
                "geometry": {
                    "type": "LineString",
                    "coordinates": [
                        _project_point(fl.x_start, fl.y, wgs84_origin),
                        _project_point(fl.x_end, fl.y, wgs84_origin),
                    ],
                },
            })

        for wp in self.waypoints:
            features.append({
                "type": "Feature",
                "id": str(wp["name"]),
                "properties": {
                    "kind": "waypoint",
                    "index": wp.get("index"),
                    "name": wp["name"],
                    "beacon": wp.get("beacon", ""),
                    "yaw_rad": wp.get("yaw", 0.0),
                    "dwell_sec": wp.get("dwell_sec", 0.0),
                },
                "geometry": {
                    "type": "Point",
                    "coordinates": _project_point(float(wp["x"]), float(wp["y"]), wgs84_origin),
                },
            })

        if planned_path and len(planned_path) >= 2:
            features.append({
                "type": "Feature",
                "id": "planned_path",
                "properties": {
                    "kind": "path",
                    "cost_m": round(_path_length(planned_path), 3),
                },
                "geometry": {
                    "type": "LineString",
                    "coordinates": [
                        _project_point(p[0], p[1], wgs84_origin) for p in planned_path
                    ],
                },
            })

        return {
            "type": "FeatureCollection",
            "metadata": {
                "facility": "patrol_office",
                "coordinate_mode": "wgs84_offset" if wgs84_origin else "local_meters",
                "wgs84_origin": list(wgs84_origin) if wgs84_origin else None,
                "units": "degrees" if wgs84_origin else "meters",
            },
            "features": features,
        }

    def snapshot_geometry(self) -> dict[str, Any]:
        return {
            "facility": "patrol_office",
            "width": self.width,
            "height": self.height,
            "min_x": self.min_x,
            "max_x": self.max_x,
            "min_y": self.min_y,
            "max_y": self.max_y,
            "wall_thickness": self.wall_thickness,
            "robot_radius": self.robot_radius,
            "safety_margin": self.safety_margin,
            "inflation_radius": round(self.inflation_radius, 4),
            "home": [self.home[0], self.home[1]],
            "boxes": [b.to_dict() for b in self.boxes],
            "dynamic_obstacles": [b.to_dict() for b in self.dynamic_obstacles],
            "pillars": [c.to_dict() for c in self.pillars],
            "beacons": [c.to_dict() for c in self.beacons],
            "floor_lines": [fl.to_dict() for fl in self.floor_lines],
            "geofences": [g.to_dict() for g in self.geofences],
            "waypoints": [dict(wp) for wp in self.waypoints],
        }
