"""Patrol finite state machine, grid A* global planner, and reactive pure-pursuit follower.

States match the full contract required by #11:
  IDLE, MANUAL, PATROLLING, INSPECTING, VISUAL_TRACK, PAUSED,
  EMERGENCY_STOP, RETURN_HOME, ERROR
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import heapq
import math
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from .distance_utils import euclidean_distance_2d, heading_to_point, shortest_angular_distance
from .kinematics import Pose2D, Twist2D
from .mock_sensors import LaserScanData
from .world_2d import PatrolWaypoint, World2D


class PatrolState(str, Enum):
    IDLE = "IDLE"
    MANUAL = "MANUAL"
    PATROLLING = "PATROLLING"
    INSPECTING = "INSPECTING"
    VISUAL_TRACK = "VISUAL_TRACK"
    PAUSED = "PAUSED"
    EMERGENCY_STOP = "EMERGENCY_STOP"
    RETURN_HOME = "RETURN_HOME"
    ERROR = "ERROR"


@dataclass
class InspectionConfig:
    goal_pos_tolerance_m: float = 0.22
    goal_yaw_tolerance_rad: float = 0.25
    lookahead_dist_m: float = 0.45
    cruise_linear_vel: float = 0.28
    max_angular_vel: float = 1.05
    obstacle_slow_dist_m: float = 0.50
    obstacle_stop_dist_m: float = 0.20
    default_dwell_sec: float = 0.8
    max_inspect_retries: int = 2
    grid_resolution_m: float = 0.10
    inflation_radius_m: float = 0.26
    visual_track_timeout_sec: float = 3.0


@dataclass
class PatrolStepResult:
    """Output of one FSM tick."""

    state: PatrolState
    cmd_vel: Twist2D
    current_waypoint_index: int
    distance_remaining_m: float
    active_target_label: str
    phase: str
    buzzer_on: bool = False
    led_on: bool = False
    mission_completed: bool = False
    event: str = ""


def plan_grid_path(
    world: World2D,
    start_xy: Tuple[float, float],
    goal_xy: Tuple[float, float],
    resolution: float = 0.10,
    inflation_radius: float = 0.26,
) -> List[Tuple[float, float]]:
    """Compute collision-free waypoint path using A* on an inflated occupancy grid."""
    grid, (ox, oy) = world.to_occupancy_grid(
        resolution=resolution, inflation_radius=inflation_radius, include_beacons=True
    )
    h, w = grid.shape

    def to_cell(pt: Tuple[float, float]) -> Tuple[int, int]:
        c = max(0, min(w - 1, int(math.floor((pt[0] - ox) / resolution))))
        r = max(0, min(h - 1, int(math.floor((pt[1] - oy) / resolution))))
        return r, c

    def to_world(r: int, c: int) -> Tuple[float, float]:
        return (ox + (c + 0.5) * resolution, oy + (r + 0.5) * resolution)

    sr, sc = to_cell(start_xy)
    gr, gc = to_cell(goal_xy)

    # If start/goal cell lands slightly inside inflation halo, snap to nearest free cell
    def nearest_free(r0: int, c0: int) -> Optional[Tuple[int, int]]:
        if grid[r0, c0] < 50:
            return (r0, c0)
        for rad in range(1, 8):
            best = None
            best_d = float("inf")
            for dr in range(-rad, rad + 1):
                for dc in range(-rad, rad + 1):
                    nr, nc = r0 + dr, c0 + dc
                    if 0 <= nr < h and 0 <= nc < w and grid[nr, nc] < 50:
                        d = dr * dr + dc * dc
                        if d < best_d:
                            best_d = d
                            best = (nr, nc)
            if best is not None:
                return best
        return None

    start_cell = nearest_free(sr, sc)
    goal_cell = nearest_free(gr, gc)
    if start_cell is None or goal_cell is None:
        return []
    if start_cell == goal_cell:
        return [goal_xy]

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

    # Mild penalty near walls (clear distance transform approximation via grid check)
    def heuristic(r: int, c: int) -> float:
        return math.hypot(goal_cell[0] - r, goal_cell[1] - c)

    came_from: Dict[Tuple[int, int], Tuple[int, int]] = {}
    g_score: Dict[Tuple[int, int], float] = {start_cell: 0.0}
    heap: List[Tuple[float, float, int, int]] = [
        (heuristic(*start_cell), 0.0, start_cell[0], start_cell[1])
    ]
    visited = set()

    found = False
    while heap:
        _, cost, r, c = heapq.heappop(heap)
        if (r, c) in visited:
            continue
        if (r, c) == goal_cell:
            found = True
            break
        visited.add((r, c))

        for dr, dc, step in neighbors:
            nr, nc = r + dr, c + dc
            if not (0 <= nr < h and 0 <= nc < w) or grid[nr, nc] >= 50:
                continue
            if dr != 0 and dc != 0:
                if grid[r + dr, c] >= 50 or grid[r, c + dc] >= 50:
                    continue
            tentative = cost + step
            if tentative < g_score.get((nr, nc), float("inf")):
                came_from[(nr, nc)] = (r, c)
                g_score[(nr, nc)] = tentative
                heapq.heappush(heap, (tentative + heuristic(nr, nc), tentative, nr, nc))

    if not found:
        return []

    rev_path: List[Tuple[float, float]] = [goal_xy]
    cur = goal_cell
    while cur != start_cell:
        rev_path.append(to_world(*cur))
        cur = came_from[cur]
    rev_path.reverse()

    # Subsample slightly to smooth jitter while keeping corners accurate
    if len(rev_path) > 3:
        pruned: List[Tuple[float, float]] = [rev_path[0]]
        for i in range(1, len(rev_path) - 1):
            if euclidean_distance_2d(pruned[-1], rev_path[i]) >= 0.25:
                pruned.append(rev_path[i])
        pruned.append(rev_path[-1])
        return pruned
    return rev_path


class PatrolFSM:
    """Deterministic mission controller for patrol, inspection, visual tracking, and recovery."""

    def __init__(
        self,
        world: Optional[World2D] = None,
        config: Optional[InspectionConfig] = None,
    ) -> None:
        self.world = world
        self.config = config or InspectionConfig()
        self.state: PatrolState = PatrolState.IDLE
        self._pre_pause_state: PatrolState = PatrolState.IDLE
        self.waypoints: List[PatrolWaypoint] = []
        self.waypoint_index: int = 0
        self.loop_count: int = 1
        self.current_loop: int = 0
        self.require_target_detection: bool = False

        self._active_path: List[Tuple[float, float]] = []
        self._dwell_elapsed: float = 0.0
        self._inspect_retries: int = 0
        self._visual_track_elapsed: float = 0.0
        self.detected_labels: List[str] = []
        self.visited_indices: List[int] = []
        self.last_detection_label: str = ""
        self.error_reason: str = ""

    def start_mission(
        self,
        waypoints: Sequence[PatrolWaypoint],
        loop_count: int = 1,
        require_target_detection: bool = False,
    ) -> bool:
        if not waypoints:
            self.state = PatrolState.ERROR
            self.error_reason = "Empty waypoint list"
            return False
        self.waypoints = list(waypoints)
        self.waypoint_index = 0
        self.loop_count = max(1, int(loop_count))
        self.current_loop = 1
        self.require_target_detection = require_target_detection
        self._active_path = []
        self._dwell_elapsed = 0.0
        self._inspect_retries = 0
        self._visual_track_elapsed = 0.0
        self.detected_labels = []
        self.visited_indices = []
        self.last_detection_label = ""
        self.error_reason = ""
        self.state = PatrolState.PATROLLING
        return True

    def enter_manual(self) -> None:
        if self.state != PatrolState.EMERGENCY_STOP:
            self.state = PatrolState.MANUAL

    def enter_visual_track(self) -> None:
        if self.state not in (PatrolState.EMERGENCY_STOP, PatrolState.ERROR):
            self._visual_track_elapsed = 0.0
            self.state = PatrolState.VISUAL_TRACK

    def pause(self) -> None:
        if self.state in (
            PatrolState.PATROLLING,
            PatrolState.INSPECTING,
            PatrolState.VISUAL_TRACK,
            PatrolState.RETURN_HOME,
        ):
            self._pre_pause_state = self.state
            self.state = PatrolState.PAUSED

    def resume(self) -> None:
        if self.state == PatrolState.PAUSED:
            self.state = self._pre_pause_state

    def trigger_estop(self, reason: str = "Emergency stop triggered") -> None:
        self.error_reason = reason
        self.state = PatrolState.EMERGENCY_STOP

    def clear_estop(self) -> None:
        if self.state in (PatrolState.EMERGENCY_STOP, PatrolState.ERROR):
            self.error_reason = ""
            self.state = PatrolState.IDLE

    def return_home(self, home_pose: Optional[Pose2D] = None) -> None:
        if self.state == PatrolState.EMERGENCY_STOP:
            return
        home = home_pose or (self.world.home_pose if self.world else Pose2D(0.0, 0.0, 0.0))
        self.waypoints = [PatrolWaypoint(home.x, home.y, home.yaw, "", dwell_sec=0.0)]
        self.waypoint_index = 0
        self.loop_count = 1
        self.current_loop = 1
        self._active_path = []
        self._dwell_elapsed = 0.0
        self.state = PatrolState.RETURN_HOME

    def cancel(self) -> None:
        self._active_path = []
        self.state = PatrolState.IDLE

    def _current_waypoint(self) -> Optional[PatrolWaypoint]:
        if 0 <= self.waypoint_index < len(self.waypoints):
            return self.waypoints[self.waypoint_index]
        return None

    def _ensure_path(self, pose: Pose2D, wp: PatrolWaypoint) -> bool:
        if self._active_path:
            return True
        if self.world is not None:
            path = plan_grid_path(
                self.world,
                (pose.x, pose.y),
                (wp.x, wp.y),
                resolution=self.config.grid_resolution_m,
                inflation_radius=self.config.inflation_radius_m,
            )
            if not path:
                return False
            self._active_path = path
        else:
            self._active_path = [(wp.x, wp.y)]
        return True

    def _pure_pursuit_twist(
        self, pose: Pose2D, wp: PatrolWaypoint, scan: Optional[LaserScanData]
    ) -> Tuple[Twist2D, float]:
        dist_goal = euclidean_distance_2d((pose.x, pose.y), (wp.x, wp.y))

        # Advance pruned path waypoints behind lookahead
        while len(self._active_path) > 1:
            px, py = self._active_path[0]
            if euclidean_distance_2d((pose.x, pose.y), (px, py)) < 0.28:
                self._active_path.pop(0)
            else:
                break

        target_pt = self._active_path[0] if self._active_path else (wp.x, wp.y)
        for px, py in self._active_path:
            target_pt = (px, py)
            if euclidean_distance_2d((pose.x, pose.y), (px, py)) >= self.config.lookahead_dist_m:
                break

        heading = heading_to_point((pose.x, pose.y), target_pt)
        err = shortest_angular_distance(pose.yaw, heading)

        # Rotate in place if heading error is large (keeps narrow corridors safe)
        if abs(err) > 0.65:
            vx = 0.0
            omega = max(-self.config.max_angular_vel, min(self.config.max_angular_vel, 1.8 * err))
        else:
            vx = self.config.cruise_linear_vel * max(0.35, math.cos(err))
            if dist_goal < 0.45:
                vx = min(vx, max(0.08, 0.6 * dist_goal))
            omega = max(-self.config.max_angular_vel, min(self.config.max_angular_vel, 1.8 * err))

        # Reactive LiDAR safety slowdown & gentle repulsion if an unmapped obstacle appears
        if scan is not None:
            front = scan.min_range_in_sector(0.0, 0.45)
            left = scan.min_range_in_sector(0.75, 0.45)
            right = scan.min_range_in_sector(-0.75, 0.45)
            if front < self.config.obstacle_stop_dist_m:
                vx = 0.0
                omega = 0.6 if left >= right else -0.6
            elif front < self.config.obstacle_slow_dist_m:
                scale = (front - self.config.obstacle_stop_dist_m) / max(
                    0.05, self.config.obstacle_slow_dist_m - self.config.obstacle_stop_dist_m
                )
                vx *= max(0.15, scale)
                # Subtle steer away from nearer side
                if left < right:
                    omega -= 0.35 * (1.0 - scale)
                else:
                    omega += 0.35 * (1.0 - scale)

        return Twist2D(vx=vx, omega=omega), dist_goal

    def step(
        self,
        pose: Pose2D,
        dt: float,
        scan: Optional[LaserScanData] = None,
        detected_label: str = "",
        detection_confidence: float = 0.0,
        vision_cmd: Optional[Twist2D] = None,
        require_visual_track: bool = False,
    ) -> PatrolStepResult:
        """Advance FSM one control cycle and return desired velocity + status telemetry."""
        wp = self._current_waypoint()
        target_label = wp.target_label if wp is not None else ""

        if self.state in (
            PatrolState.IDLE,
            PatrolState.PAUSED,
            PatrolState.EMERGENCY_STOP,
            PatrolState.ERROR,
            PatrolState.MANUAL,
        ):
            return PatrolStepResult(
                state=self.state,
                cmd_vel=Twist2D(),
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=0.0,
                active_target_label=target_label,
                phase=self.state.value.lower(),
                buzzer_on=(self.state == PatrolState.EMERGENCY_STOP),
                led_on=(self.state == PatrolState.EMERGENCY_STOP),
            )

        if self.state == PatrolState.VISUAL_TRACK:
            self._visual_track_elapsed += dt
            if detected_label and detection_confidence >= 0.4:
                self.last_detection_label = detected_label
                if detected_label not in self.detected_labels:
                    self.detected_labels.append(detected_label)
            if self._visual_track_elapsed >= self.config.visual_track_timeout_sec:
                if wp is not None and self.waypoint_index < len(self.waypoints):
                    self.state = PatrolState.INSPECTING
                    self._dwell_elapsed = 0.0
                    return PatrolStepResult(
                        state=self.state,
                        cmd_vel=Twist2D(),
                        current_waypoint_index=self.waypoint_index,
                        distance_remaining_m=0.0,
                        active_target_label=target_label,
                        phase="visual_track_timeout",
                        led_on=True,
                        event="visual_track_done",
                    )
                self.state = PatrolState.IDLE
                return PatrolStepResult(
                    state=self.state,
                    cmd_vel=Twist2D(),
                    current_waypoint_index=self.waypoint_index,
                    distance_remaining_m=0.0,
                    active_target_label="",
                    phase="idle",
                )
            return PatrolStepResult(
                state=self.state,
                cmd_vel=vision_cmd if vision_cmd is not None else Twist2D(),
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=0.0,
                active_target_label=detected_label or target_label,
                phase="visual_tracking",
                led_on=True,
            )

        if wp is None:
            self.state = PatrolState.IDLE
            return PatrolStepResult(
                state=self.state,
                cmd_vel=Twist2D(),
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=0.0,
                active_target_label="",
                phase="completed",
                mission_completed=True,
            )

        if self.state in (PatrolState.PATROLLING, PatrolState.RETURN_HOME):
            dist_goal = euclidean_distance_2d((pose.x, pose.y), (wp.x, wp.y))
            if dist_goal <= self.config.goal_pos_tolerance_m:
                yaw_err = shortest_angular_distance(pose.yaw, wp.yaw)
                if abs(yaw_err) > self.config.goal_yaw_tolerance_rad:
                    omega = max(
                        -self.config.max_angular_vel,
                        min(self.config.max_angular_vel, 1.8 * yaw_err),
                    )
                    return PatrolStepResult(
                        state=self.state,
                        cmd_vel=Twist2D(vx=0.0, omega=omega),
                        current_waypoint_index=self.waypoint_index,
                        distance_remaining_m=dist_goal,
                        active_target_label=target_label,
                        phase="aligning_yaw",
                    )

                # Arrived at waypoint!
                self._active_path = []
                if self.waypoint_index not in self.visited_indices:
                    self.visited_indices.append(self.waypoint_index)

                if self.state == PatrolState.RETURN_HOME:
                    self.state = PatrolState.IDLE
                    return PatrolStepResult(
                        state=self.state,
                        cmd_vel=Twist2D(),
                        current_waypoint_index=self.waypoint_index,
                        distance_remaining_m=0.0,
                        active_target_label="",
                        phase="home_reached",
                        mission_completed=True,
                        event="returned_home",
                    )

                self.state = PatrolState.INSPECTING
                self._dwell_elapsed = 0.0
                self._inspect_retries = 0
                return PatrolStepResult(
                    state=self.state,
                    cmd_vel=Twist2D(),
                    current_waypoint_index=self.waypoint_index,
                    distance_remaining_m=0.0,
                    active_target_label=target_label,
                    phase="inspecting",
                    led_on=True,
                    event=f"arrived_wp_{self.waypoint_index}",
                )

            if not self._ensure_path(pose, wp):
                self.state = PatrolState.ERROR
                self.error_reason = f"No path to waypoint {self.waypoint_index} ({wp.x}, {wp.y})"
                return PatrolStepResult(
                    state=self.state,
                    cmd_vel=Twist2D(),
                    current_waypoint_index=self.waypoint_index,
                    distance_remaining_m=dist_goal,
                    active_target_label=target_label,
                    phase="planning_failed",
                    event="error",
                )

            twist, rem = self._pure_pursuit_twist(pose, wp, scan)
            return PatrolStepResult(
                state=self.state,
                cmd_vel=twist,
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=rem,
                active_target_label=target_label,
                phase="returning_home" if self.state == PatrolState.RETURN_HOME else "navigating",
            )

        # INSPECTING state
        self._dwell_elapsed += dt
        matched_target = bool(
            detected_label
            and detection_confidence >= 0.4
            and (not target_label or detected_label == target_label)
        )
        if matched_target:
            self.last_detection_label = detected_label
            if detected_label not in self.detected_labels:
                self.detected_labels.append(detected_label)
            if require_visual_track and self._dwell_elapsed < 0.2:
                self._visual_track_elapsed = 0.0
                self.state = PatrolState.VISUAL_TRACK
                return PatrolStepResult(
                    state=self.state,
                    cmd_vel=vision_cmd if vision_cmd is not None else Twist2D(),
                    current_waypoint_index=self.waypoint_index,
                    distance_remaining_m=0.0,
                    active_target_label=detected_label,
                    phase="visual_tracking",
                    led_on=True,
                    event=f"enter_visual_track_{detected_label}",
                )

        dwell = wp.dwell_sec if wp.dwell_sec > 0.0 else self.config.default_dwell_sec
        if self._dwell_elapsed < dwell:
            return PatrolStepResult(
                state=self.state,
                cmd_vel=Twist2D(),
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=0.0,
                active_target_label=target_label,
                phase="inspecting",
                buzzer_on=matched_target and self._dwell_elapsed < 0.35,
                led_on=True,
            )

        # Retry briefly if target was required and not yet seen
        if (
            self.require_target_detection
            and target_label
            and target_label not in self.detected_labels
            and self._inspect_retries < self.config.max_inspect_retries
        ):
            self._inspect_retries += 1
            self._dwell_elapsed = 0.0
            # Gentle sweep yaw to look for beacon
            sweep_omega = 0.45 if (self._inspect_retries % 2 == 1) else -0.45
            return PatrolStepResult(
                state=self.state,
                cmd_vel=Twist2D(vx=0.0, omega=sweep_omega),
                current_waypoint_index=self.waypoint_index,
                distance_remaining_m=0.0,
                active_target_label=target_label,
                phase=f"inspect_retry_{self._inspect_retries}",
                led_on=True,
                event=f"retry_wp_{self.waypoint_index}",
            )

        # Advance to next waypoint or loop
        self.waypoint_index += 1
        self._active_path = []
        if self.waypoint_index >= len(self.waypoints):
            if self.current_loop < self.loop_count:
                self.current_loop += 1
                self.waypoint_index = 0
                self.state = PatrolState.PATROLLING
                return PatrolStepResult(
                    state=self.state,
                    cmd_vel=Twist2D(),
                    current_waypoint_index=0,
                    distance_remaining_m=0.0,
                    active_target_label=self.waypoints[0].target_label,
                    phase="next_loop",
                    event=f"loop_{self.current_loop}",
                )
            self.state = PatrolState.IDLE
            return PatrolStepResult(
                state=self.state,
                cmd_vel=Twist2D(),
                current_waypoint_index=len(self.waypoints) - 1,
                distance_remaining_m=0.0,
                active_target_label="",
                phase="completed",
                mission_completed=True,
                event="mission_complete",
            )

        self.state = PatrolState.PATROLLING
        nxt = self.waypoints[self.waypoint_index]
        return PatrolStepResult(
            state=self.state,
            cmd_vel=Twist2D(),
            current_waypoint_index=self.waypoint_index,
            distance_remaining_m=euclidean_distance_2d((pose.x, pose.y), (nxt.x, nxt.y)),
            active_target_label=nxt.target_label,
            phase="navigating",
            event=f"advance_wp_{self.waypoint_index}",
        )
