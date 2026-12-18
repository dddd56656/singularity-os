"""Deterministic mock sensor simulators (LaserScan, IMU, synthetic RGB/BGR Camera).

Zero GUI / Gazebo / GPU dependencies — ideal for CI, Windows pytest, and headless mock mode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import List, Optional, Tuple

import numpy as np

from .kinematics import Pose2D
from .tf_math import DEFAULT_ORIGINBOT_FRAMES, FrameTree, normalize_angle
from .world_2d import ColorBGR, World2D


@dataclass
class LaserScanData:
    """Pure-Python equivalent of sensor_msgs/msg/LaserScan."""

    angle_min: float
    angle_max: float
    angle_increment: float
    range_min: float
    range_max: float
    ranges: List[float]
    intensities: List[float] = field(default_factory=list)
    frame_id: str = "laser_link"

    def min_range_in_sector(self, center_angle: float = 0.0, half_width_rad: float = 0.45) -> float:
        """Return minimum valid finite distance inside [center - half_width, center + half_width]."""
        best = float("inf")
        n = len(self.ranges)
        for i in range(n):
            ang = normalize_angle(self.angle_min + i * self.angle_increment)
            diff = abs(normalize_angle(ang - center_angle))
            if diff <= half_width_rad:
                r = self.ranges[i]
                if math.isfinite(r) and self.range_min <= r <= self.range_max:
                    if r < best:
                        best = r
        return best


@dataclass
class ImuData:
    """Pure-Python equivalent of sensor_msgs/msg/Imu planar fields."""

    yaw: float
    yaw_rate: float
    accel_x: float
    accel_y: float
    accel_z: float = 9.80665
    frame_id: str = "imu_link"


@dataclass
class CameraIntrinsics:
    """Pinhole camera intrinsic calibration matching sensor_msgs/msg/CameraInfo."""

    width: int = 320
    height: int = 240
    hfov_rad: float = 1.0472  # ~60 degrees
    frame_id: str = "camera_optical_frame"

    @property
    def fx(self) -> float:
        return (0.5 * self.width) / math.tan(0.5 * self.hfov_rad)

    @property
    def fy(self) -> float:
        return self.fx

    @property
    def cx(self) -> float:
        return 0.5 * self.width

    @property
    def cy(self) -> float:
        return 0.5 * self.height


class LaserScanSimulator:
    """360-beam 2D raycast LiDAR mounted at the exact OriginBot laser_link offset."""

    def __init__(
        self,
        num_beams: int = 360,
        range_min: float = 0.08,
        range_max: float = 10.0,
        noise_std: float = 0.0,
        seed: int = 42,
        frame_tree: Optional[FrameTree] = None,
    ) -> None:
        self.num_beams = num_beams
        self.range_min = range_min
        self.range_max = range_max
        self.noise_std = noise_std
        self._rng = np.random.default_rng(seed)
        self._tree = frame_tree or FrameTree(DEFAULT_ORIGINBOT_FRAMES)
        tf_bf_laser = self._tree.lookup_transform("base_footprint", "laser_link")
        self._laser_offset_x = tf_bf_laser.translation[0]
        self._laser_offset_y = tf_bf_laser.translation[1]

    def scan(self, world: World2D, robot_pose: Pose2D) -> LaserScanData:
        """Simulate a full 360-degree scan from laser_link pose in world."""
        cos_y = math.cos(robot_pose.yaw)
        sin_y = math.sin(robot_pose.yaw)
        lx = robot_pose.x + cos_y * self._laser_offset_x - sin_y * self._laser_offset_y
        ly = robot_pose.y + sin_y * self._laser_offset_x + cos_y * self._laser_offset_y

        angle_min = -math.pi
        angle_increment = (2.0 * math.pi) / self.num_beams
        angle_max = angle_min + (self.num_beams - 1) * angle_increment

        ranges: List[float] = []
        intensities: List[float] = []
        for i in range(self.num_beams):
            beam_ang = angle_min + i * angle_increment
            world_ang = robot_pose.yaw + beam_ang
            dist, name, _ = world.raycast(
                lx, ly, world_ang, max_range=self.range_max, min_range=self.range_min
            )
            if self.noise_std > 0.0 and dist < self.range_max:
                dist += float(self._rng.normal(0.0, self.noise_std))
                dist = max(self.range_min, min(self.range_max, dist))
            ranges.append(dist if dist < self.range_max else float("inf"))
            intensities.append(100.0 if name else 0.0)

        return LaserScanData(
            angle_min=angle_min,
            angle_max=angle_max,
            angle_increment=angle_increment,
            range_min=self.range_min,
            range_max=self.range_max,
            ranges=ranges,
            intensities=intensities,
            frame_id="laser_link",
        )


class ImuSimulator:
    """Deterministic planar IMU simulator producing yaw, yaw_rate, and linear acceleration."""

    def __init__(
        self,
        yaw_rate_noise_std: float = 0.0,
        accel_noise_std: float = 0.0,
        seed: int = 42,
    ) -> None:
        self.yaw_rate_noise_std = yaw_rate_noise_std
        self.accel_noise_std = accel_noise_std
        self._rng = np.random.default_rng(seed)
        self._prev_vx = 0.0

    def reset(self) -> None:
        self._prev_vx = 0.0

    def read(self, robot_pose: Pose2D, vx: float, omega: float, dt: float) -> ImuData:
        ax = (vx - self._prev_vx) / dt if dt > 1e-6 else 0.0
        ay = vx * omega  # centripetal acceleration
        self._prev_vx = vx

        gz = omega
        if self.yaw_rate_noise_std > 0.0:
            gz += float(self._rng.normal(0.0, self.yaw_rate_noise_std))
        if self.accel_noise_std > 0.0:
            ax += float(self._rng.normal(0.0, self.accel_noise_std))
            ay += float(self._rng.normal(0.0, self.accel_noise_std))

        return ImuData(
            yaw=robot_pose.yaw,
            yaw_rate=gz,
            accel_x=ax,
            accel_y=ay,
            accel_z=9.80665,
            frame_id="imu_link",
        )


class SyntheticCameraSimulator:
    """Renders deterministic synthetic BGR8 frames of walls, floor guide lines, and beacons.

    No OpenGL, Gazebo, or OpenCV required; uses pure NumPy rasterization so vision tests
    work identically on minimal Windows/Linux setups.
    """

    def __init__(
        self,
        intrinsics: Optional[CameraIntrinsics] = None,
        frame_tree: Optional[FrameTree] = None,
        lighting_gain: float = 1.0,
        noise_std: float = 0.0,
        seed: int = 42,
    ) -> None:
        self.intrinsics = intrinsics or CameraIntrinsics()
        self.lighting_gain = lighting_gain
        self.noise_std = noise_std
        self._rng = np.random.default_rng(seed)
        self._tree = frame_tree or FrameTree(DEFAULT_ORIGINBOT_FRAMES)
        tf_bf_cam = self._tree.lookup_transform("base_footprint", "camera_link")
        self._cam_offset_x = tf_bf_cam.translation[0]
        self._cam_offset_y = tf_bf_cam.translation[1]
        self._cam_height_z = tf_bf_cam.translation[2]

    def _camera_world_xy(self, robot_pose: Pose2D) -> Tuple[float, float]:
        cy = math.cos(robot_pose.yaw)
        sy = math.sin(robot_pose.yaw)
        cx = robot_pose.x + cy * self._cam_offset_x - sy * self._cam_offset_y
        wy = robot_pose.y + sy * self._cam_offset_x + cy * self._cam_offset_y
        return cx, wy

    def render_bgr(
        self,
        world: World2D,
        robot_pose: Pose2D,
        max_depth: float = 6.0,
    ) -> np.ndarray:
        """Render a (H, W, 3) uint8 BGR image from the robot's camera_link."""
        intr = self.intrinsics
        w, h = intr.width, intr.height
        img = np.empty((h, w, 3), dtype=np.uint8)
        horizon = h // 2

        # Ceiling/background (light cool grey) and floor (warm neutral grey)
        img[:horizon, :, :] = (208, 204, 198)
        img[horizon:, :, :] = (168, 170, 172)

        cam_x, cam_y = self._camera_world_xy(robot_pose)
        fx = intr.fx

        # Column-wise raycast for walls/boxes (simple fast 1D depth buffer for occlusion!)
        wall_depth = np.full(w, max_depth, dtype=np.float64)
        for u in range(w):
            # Optical X points right; world yaw increases CCW (left), so right is negative angle
            ray_rel_angle = -math.atan2(u - intr.cx, fx)
            world_ang = robot_pose.yaw + ray_rel_angle
            dist, name, color = world.raycast(
                cam_x,
                cam_y,
                world_ang,
                max_range=max_depth,
                min_range=0.05,
                include_beacons=False,
            )
            wall_depth[u] = dist
            if name and color is not None:
                perp_dist = max(0.08, dist * math.cos(ray_rel_angle))
                proj_h = int(min(h, round(0.9 * fx / perp_dist)))
                top = max(0, horizon - proj_h // 2)
                bot = min(h, horizon + proj_h // 2)
                shade = max(0.45, min(1.0, 1.0 - 0.08 * dist))
                shaded = tuple(int(c * shade) for c in color)
                img[top:bot, u, :] = shaded

        # Project floor guide lines onto lower half of image
        for line in world.floor_lines:
            self._draw_floor_line(img, line, cam_x, cam_y, robot_pose.yaw)

        # Render beacons with depth occlusion check against walls/boxes
        for beacon, dist, bearing in world.visible_beacons(
            cam_x, cam_y, robot_pose.yaw, hfov_rad=intr.hfov_rad, max_dist=max_depth
        ):
            if beacon.color_bgr is None:
                continue
            perp_dist = dist * math.cos(bearing)
            if perp_dist <= 0.08:
                continue
            # Negative bearing = to the right = larger pixel u
            u_center = intr.cx - fx * math.tan(bearing)
            half_w = max(2, int(round(beacon.radius * fx / perp_dist)))
            u0 = max(0, int(round(u_center - half_w)))
            u1 = min(w, int(round(u_center + half_w)))
            if u1 <= u0:
                continue

            proj_h = max(4, int(round(beacon.height * fx / perp_dist)))
            v_bot = min(h, horizon + int(round((self._cam_height_z + 0.05) * fx / perp_dist)) + proj_h // 3)
            v_top = max(0, v_bot - proj_h)
            col_mask = dist <= wall_depth[u0:u1] + 0.05
            if not np.any(col_mask):
                continue

            # Subtle cylinder shading across width
            for u in range(u0, u1):
                if not col_mask[u - u0]:
                    continue
                rel = (u - u_center) / max(1.0, float(half_w))
                shade = max(0.65, 1.0 - 0.25 * rel * rel)
                col: ColorBGR = (
                    int(min(255, beacon.color_bgr[0] * shade)),
                    int(min(255, beacon.color_bgr[1] * shade)),
                    int(min(255, beacon.color_bgr[2] * shade)),
                )
                img[v_top:v_bot, u, :] = col

        # Apply optional lighting gain and Gaussian sensor noise
        if abs(self.lighting_gain - 1.0) > 1e-6 or self.noise_std > 0.0:
            arr = img.astype(np.float32) * self.lighting_gain
            if self.noise_std > 0.0:
                arr += self._rng.normal(0.0, self.noise_std, size=arr.shape).astype(np.float32)
            img = np.clip(arr, 0, 255).astype(np.uint8)

        return img

    def _draw_floor_line(
        self,
        img: np.ndarray,
        line,
        cam_x: float,
        cam_y: float,
        cam_yaw: float,
    ) -> None:
        h, w, _ = img.shape
        horizon = h // 2
        fx = self.intrinsics.fx
        fy = self.intrinsics.fy
        cx = self.intrinsics.cx
        cy_img = self.intrinsics.cy
        cos_y = math.cos(cam_yaw)
        sin_y = math.sin(cam_yaw)

        # Sample points along floor guide line segment and splat small strips
        num_samples = 160
        for i in range(num_samples + 1):
            wx = line.x_start + (line.x_end - line.x_start) * (i / num_samples)
            wy = line.y
            dx = wx - cam_x
            dy = wy - cam_y
            # Transform to robot-forward (x_f), robot-left (y_l)
            x_f = cos_y * dx + sin_y * dy
            y_l = -sin_y * dx + cos_y * dy
            if x_f <= 0.12 or x_f > 4.0:
                continue
            u = int(round(cx - fx * (y_l / x_f)))
            v = int(round(cy_img + fy * (self._cam_height_z / x_f)))
            if horizon <= v < h and 0 <= u < w:
                half_px = max(1, int(round(0.5 * line.width * fx / x_f)))
                u0 = max(0, u - half_px)
                u1 = min(w, u + half_px + 1)
                v0 = max(horizon, v - 1)
                v1 = min(h, v + 2)
                img[v0:v1, u0:u1, :] = line.color_bgr

    def render_rgb(self, world: World2D, robot_pose: Pose2D, max_depth: float = 6.0) -> np.ndarray:
        """Convenience wrapper returning RGB8 uint8 image."""
        return self.render_bgr(world, robot_pose, max_depth=max_depth)[:, :, ::-1].copy()
