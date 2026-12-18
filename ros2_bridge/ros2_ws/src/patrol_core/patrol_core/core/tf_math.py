"""Pure-Python 2D/3D SE(3) rigid transforms, quaternion math, and TF frame chaining.

Matches the OriginBot RDK X5 URDF frame tree documented in:
  project_docs/00_项目总设计_架构与论文依据.md
  map -> odom -> base_footprint -> base_link -> {wheels, caster, laser_link, imu_link, camera_link -> camera_optical_frame}
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import math
from typing import Dict, Iterable, List, Optional, Tuple


Vec3 = Tuple[float, float, float]
QuatXYZW = Tuple[float, float, float, float]
Mat4 = Tuple[
    Tuple[float, float, float, float],
    Tuple[float, float, float, float],
    Tuple[float, float, float, float],
    Tuple[float, float, float, float],
]


def normalize_angle(angle_rad: float) -> float:
    """Wrap angle in radians to [-pi, pi)."""
    wrapped = (angle_rad + math.pi) % (2.0 * math.pi) - math.pi
    return wrapped


def euler_to_quaternion(roll: float, pitch: float, yaw: float) -> QuatXYZW:
    """Convert ZYX Euler angles (roll X, pitch Y, yaw Z) to normalized quaternion (x, y, z, w)."""
    hr = 0.5 * roll
    hp = 0.5 * pitch
    hy = 0.5 * yaw

    cr, sr = math.cos(hr), math.sin(hr)
    cp, sp = math.cos(hp), math.sin(hp)
    cy, sy = math.cos(hy), math.sin(hy)

    qx = sr * cp * cy - cr * sp * sy
    qy = cr * sp * cy + sr * cp * sy
    qz = cr * cp * sy - sr * sp * cy
    qw = cr * cp * cy + sr * sp * sy
    return quat_normalize((qx, qy, qz, qw))


def quat_normalize(q: QuatXYZW) -> QuatXYZW:
    """Return unit-length quaternion (x, y, z, w)."""
    norm = math.sqrt(q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3])
    if norm < 1e-12:
        return (0.0, 0.0, 0.0, 1.0)
    inv = 1.0 / norm
    return (q[0] * inv, q[1] * inv, q[2] * inv, q[3] * inv)


def quat_conjugate(q: QuatXYZW) -> QuatXYZW:
    """Return conjugate (inverse for unit quaternion)."""
    return (-q[0], -q[1], -q[2], q[3])


def quat_multiply(a: QuatXYZW, b: QuatXYZW) -> QuatXYZW:
    """Hamilton product a * b for quaternions in (x, y, z, w) order."""
    ax, ay, az, aw = a
    bx, by, bz, bw = b
    return (
        aw * bx + ax * bw + ay * bz - az * by,
        aw * by - ax * bz + ay * bw + az * bx,
        aw * bz + ax * by - ay * bx + az * bw,
        aw * bw - ax * bx - ay * by - az * bz,
    )


def quaternion_to_euler(qx: float, qy: float, qz: float, qw: float) -> Tuple[float, float, float]:
    """Convert quaternion (x, y, z, w) to ZYX Euler angles (roll, pitch, yaw) in radians."""
    x, y, z, w = quat_normalize((qx, qy, qz, qw))

    sinr_cosp = 2.0 * (w * x + y * z)
    cosr_cosp = 1.0 - 2.0 * (x * x + y * y)
    roll = math.atan2(sinr_cosp, cosr_cosp)

    sinp = 2.0 * (w * y - z * x)
    if abs(sinp) >= 1.0:
        pitch = math.copysign(0.5 * math.pi, sinp)
    else:
        pitch = math.asin(sinp)

    siny_cosp = 2.0 * (w * z + x * y)
    cosy_cosp = 1.0 - 2.0 * (y * y + z * z)
    yaw = math.atan2(siny_cosp, cosy_cosp)
    return (roll, pitch, yaw)


def rotate_vector_by_quat(v: Vec3, q: QuatXYZW) -> Vec3:
    """Rotate 3D vector v by unit quaternion q = (x, y, z, w)."""
    qn = quat_normalize(q)
    qv: QuatXYZW = (v[0], v[1], v[2], 0.0)
    r = quat_multiply(quat_multiply(qn, qv), quat_conjugate(qn))
    return (r[0], r[1], r[2])


def _mat4_mul(a: Mat4, b: Mat4) -> Mat4:
    return tuple(
        tuple(sum(a[i][k] * b[k][j] for k in range(4)) for j in range(4))
        for i in range(4)
    )  # type: ignore[return-value]


@dataclass(frozen=True)
class Transform3D:
    """Rigid 3D transform T_{parent <- child} mapping child coords into parent frame."""

    translation: Vec3 = (0.0, 0.0, 0.0)
    rotation: QuatXYZW = (0.0, 0.0, 0.0, 1.0)

    @classmethod
    def from_xyz_rpy(
        cls,
        x: float = 0.0,
        y: float = 0.0,
        z: float = 0.0,
        roll: float = 0.0,
        pitch: float = 0.0,
        yaw: float = 0.0,
    ) -> "Transform3D":
        return cls(
            translation=(float(x), float(y), float(z)),
            rotation=euler_to_quaternion(roll, pitch, yaw),
        )

    @classmethod
    def from_2d(cls, x: float, y: float, yaw: float) -> "Transform3D":
        return cls.from_xyz_rpy(x=x, y=y, z=0.0, roll=0.0, pitch=0.0, yaw=yaw)

    @classmethod
    def identity(cls) -> "Transform3D":
        return cls((0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 1.0))

    @property
    def rpy(self) -> Tuple[float, float, float]:
        return quaternion_to_euler(*self.rotation)

    @property
    def yaw(self) -> float:
        return self.rpy[2]

    def to_matrix(self) -> Mat4:
        """Return 4x4 homogeneous transformation matrix."""
        x, y, z, w = quat_normalize(self.rotation)
        tx, ty, tz = self.translation
        r00 = 1.0 - 2.0 * (y * y + z * z)
        r01 = 2.0 * (x * y - z * w)
        r02 = 2.0 * (x * z + y * w)
        r10 = 2.0 * (x * y + z * w)
        r11 = 1.0 - 2.0 * (x * x + z * z)
        r12 = 2.0 * (y * z - x * w)
        r20 = 2.0 * (x * z - y * w)
        r21 = 2.0 * (y * z + x * w)
        r22 = 1.0 - 2.0 * (x * x + y * y)
        return (
            (r00, r01, r02, tx),
            (r10, r11, r12, ty),
            (r20, r21, r22, tz),
            (0.0, 0.0, 0.0, 1.0),
        )

    def compose(self, other: "Transform3D") -> "Transform3D":
        """Return self * other: T_{A<-B} * T_{B<-C} = T_{A<-C}."""
        rotated = rotate_vector_by_quat(other.translation, self.rotation)
        t = (
            self.translation[0] + rotated[0],
            self.translation[1] + rotated[1],
            self.translation[2] + rotated[2],
        )
        q = quat_normalize(quat_multiply(self.rotation, other.rotation))
        return Transform3D(translation=t, rotation=q)

    def inverse(self) -> "Transform3D":
        """Return T^{-1}: T_{child <- parent}."""
        q_inv = quat_conjugate(quat_normalize(self.rotation))
        neg_t = (-self.translation[0], -self.translation[1], -self.translation[2])
        t_inv = rotate_vector_by_quat(neg_t, q_inv)
        return Transform3D(translation=t_inv, rotation=q_inv)

    def transform_point(self, p: Vec3) -> Vec3:
        """Transform a 3D point expressed in child frame into parent frame."""
        r = rotate_vector_by_quat(p, self.rotation)
        return (
            self.translation[0] + r[0],
            self.translation[1] + r[1],
            self.translation[2] + r[2],
        )

    def transform_vector(self, v: Vec3) -> Vec3:
        """Rotate a free 3D vector expressed in child frame into parent frame."""
        return rotate_vector_by_quat(v, self.rotation)

    def matmul_verify(self, other: "Transform3D") -> Mat4:
        """Multiply 4x4 matrix representations (useful for unit-test cross-checks)."""
        return _mat4_mul(self.to_matrix(), other.to_matrix())


# Exact OriginBot SolidWorks URDF static offsets (meters / radians)
DEFAULT_ORIGINBOT_FRAMES: Tuple[Tuple[str, str, Transform3D], ...] = (
    ("map", "odom", Transform3D.identity()),
    ("odom", "base_footprint", Transform3D.identity()),
    ("base_footprint", "base_link", Transform3D.from_xyz_rpy(0.0, 0.0, 0.05325)),
    (
        "base_link",
        "left_wheel_link",
        Transform3D.from_xyz_rpy(0.018413, 0.0539, -0.019),
    ),
    (
        "base_link",
        "right_wheel_link",
        Transform3D.from_xyz_rpy(0.018413, -0.0539, -0.019),
    ),
    (
        "base_link",
        "caster_link",
        Transform3D.from_xyz_rpy(-0.050, 0.0, -0.04325),
    ),
    (
        "base_link",
        "laser_link",
        Transform3D.from_xyz_rpy(-0.0093963, -0.00079002, 0.099001),
    ),
    (
        "base_link",
        "imu_link",
        Transform3D.from_xyz_rpy(0.0, 0.0, 0.020),
    ),
    (
        "base_link",
        "camera_link",
        Transform3D.from_xyz_rpy(0.10946, 0.0, 0.024159),
    ),
    (
        "camera_link",
        "camera_optical_frame",
        Transform3D.from_xyz_rpy(0.0, 0.0, 0.0, -0.5 * math.pi, 0.0, -0.5 * math.pi),
    ),
)


class FrameTree:
    """Lightweight pure-Python TF2-like transform graph supporting static & dynamic edges."""

    def __init__(self, edges: Optional[Iterable[Tuple[str, str, Transform3D]]] = None) -> None:
        # Adjacency: frame -> list of (neighbor, T_{frame <- neighbor})
        self._edges: Dict[Tuple[str, str], Transform3D] = {}
        self._adj: Dict[str, Dict[str, Transform3D]] = {}
        if edges is not None:
            for parent, child, tf in edges:
                self.set_transform(parent, child, tf)

    @classmethod
    def default_originbot(cls) -> "FrameTree":
        """Build frame tree preloaded with exact OriginBot static URDF transforms."""
        return cls(DEFAULT_ORIGINBOT_FRAMES)

    def set_transform(self, parent_frame: str, child_frame: str, transform: Transform3D) -> None:
        """Insert or update transform T_{parent_frame <- child_frame}."""
        if parent_frame == child_frame:
            return
        old_key_rev = (child_frame, parent_frame)
        if old_key_rev in self._edges:
            del self._edges[old_key_rev]
        self._edges[(parent_frame, child_frame)] = transform
        self._adj.setdefault(parent_frame, {})[child_frame] = transform
        self._adj.setdefault(child_frame, {})[parent_frame] = transform.inverse()

    def frames(self) -> List[str]:
        return sorted(self._adj.keys())

    def has_frame(self, frame_id: str) -> bool:
        return frame_id in self._adj

    def lookup_transform(self, target_frame: str, source_frame: str) -> Transform3D:
        """Return T_{target_frame <- source_frame} mapping source points into target frame."""
        if target_frame == source_frame:
            return Transform3D.identity()
        if target_frame not in self._adj or source_frame not in self._adj:
            raise KeyError(
                f"Cannot lookup transform '{target_frame}' <- '{source_frame}': missing frame"
            )

        queue: deque[Tuple[str, Transform3D]] = deque([(target_frame, Transform3D.identity())])
        visited = {target_frame}
        while queue:
            curr, tf_target_curr = queue.popleft()
            if curr == source_frame:
                return tf_target_curr
            for nxt, tf_curr_nxt in self._adj.get(curr, {}).items():
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, tf_target_curr.compose(tf_curr_nxt)))

        raise KeyError(
            f"Frames '{target_frame}' and '{source_frame}' are not connected in FrameTree"
        )

    def transform_point(self, point: Vec3, source_frame: str, target_frame: str) -> Vec3:
        """Project a 3D point from source_frame into target_frame."""
        tf = self.lookup_transform(target_frame, source_frame)
        return tf.transform_point(point)

    def check_required_chain(self, required_frames: Iterable[str]) -> Tuple[bool, List[str]]:
        """Verify every required frame is reachable from the first frame in the sequence."""
        req = list(required_frames)
        if not req:
            return True, []
        root = req[0]
        missing: List[str] = []
        for frame in req:
            if not self.has_frame(frame):
                missing.append(frame)
                continue
            try:
                self.lookup_transform(root, frame)
            except KeyError:
                missing.append(frame)
        return len(missing) == 0, missing
