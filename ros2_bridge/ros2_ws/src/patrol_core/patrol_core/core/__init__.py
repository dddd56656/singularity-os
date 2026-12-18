"""Pure-Python, zero-rclpy robotics core for patrol_bot.

Every module in this subpackage runs identically on Windows, Linux, CI,
or inside a ROS 2 container without requiring rclpy or Gazebo.
"""

from .distance_utils import (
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
from .kinematics import (
    DiffDriveModel,
    DiffDriveParams,
    Pose2D,
    Twist2D,
    WheelVelocities,
    clamp_twist,
    forward_kinematics,
    integrate_pose_rk2,
    inverse_kinematics,
)
from .tf_math import (
    DEFAULT_ORIGINBOT_FRAMES,
    FrameTree,
    Transform3D,
    euler_to_quaternion,
    normalize_angle,
    quaternion_to_euler,
)

__all__ = [
    "DEFAULT_ORIGINBOT_FRAMES",
    "DiffDriveModel",
    "DiffDriveParams",
    "FrameTree",
    "Pose2D",
    "Transform3D",
    "Twist2D",
    "WheelVelocities",
    "clamp_twist",
    "euclidean_distance_2d",
    "euclidean_distance_3d",
    "euler_to_quaternion",
    "forward_kinematics",
    "geodesic_grid_distance",
    "heading_to_point",
    "integrate_pose_rk2",
    "inverse_kinematics",
    "normalize_angle",
    "point_in_polygon",
    "point_to_polygon_distance",
    "point_to_segment_distance",
    "polyline_length",
    "quaternion_to_euler",
    "shortest_angular_distance",
]
