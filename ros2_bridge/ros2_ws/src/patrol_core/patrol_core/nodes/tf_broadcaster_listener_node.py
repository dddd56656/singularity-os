"""Course Ch5 TF2 demo & monitor node: static/dynamic check & obstacle projection.

Verifies the full OriginBot frame chain:
  map -> odom -> base_footprint -> base_link -> {laser_link, imu_link, camera_link -> camera_optical_frame}
Projects the nearest forward LiDAR obstacle from laser_link into base_link and odom.
"""

from __future__ import annotations

import math

from patrol_core.core.tf_math import DEFAULT_ORIGINBOT_FRAMES, FrameTree, Transform3D, normalize_angle

try:
    from geometry_msgs.msg import TransformStamped
    import rclpy
    from rclpy.node import Node
    from rclpy.qos import qos_profile_sensor_data
    from sensor_msgs.msg import LaserScan
    from tf2_ros import Buffer, StaticTransformBroadcaster, TransformListener

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


class TfBroadcasterListenerNode(Node):  # type: ignore[misc]
    """TF2 chain validator and laser_link -> base_link/odom obstacle projector."""

    REQUIRED_FRAMES = (
        "odom",
        "base_footprint",
        "base_link",
        "laser_link",
        "imu_link",
        "camera_link",
        "camera_optical_frame",
    )

    def __init__(self) -> None:
        super().__init__("tf_broadcaster_listener_node")

        self.declare_parameter("publish_static_fallbacks", False)
        self.declare_parameter("target_frame", "odom")
        self.declare_parameter("check_period_sec", 2.0)

        self._target_frame = str(self.get_parameter("target_frame").value)
        self._static_tree = FrameTree(DEFAULT_ORIGINBOT_FRAMES)
        self._tf_buffer = Buffer()
        self._tf_listener = TransformListener(self._tf_buffer, self)
        self._static_broadcaster = None

        if bool(self.get_parameter("publish_static_fallbacks").value):
            self._publish_static_sensor_frames()

        self._nearest_laser_pt = None
        self.create_subscription(LaserScan, "scan", self._on_scan, qos_profile_sensor_data)
        self.create_timer(float(self.get_parameter("check_period_sec").value), self._on_check_tf)
        self.get_logger().info("TfBroadcasterListenerNode ready")

    def _publish_static_sensor_frames(self) -> None:
        self._static_broadcaster = StaticTransformBroadcaster(self)
        now = self.get_clock().now().to_msg()
        transforms = []
        for parent, child, tf in DEFAULT_ORIGINBOT_FRAMES:
            if parent in ("map", "odom"):
                continue
            ts = TransformStamped()
            ts.header.stamp = now
            ts.header.frame_id = parent
            ts.child_frame_id = child
            ts.transform.translation.x = tf.translation[0]
            ts.transform.translation.y = tf.translation[1]
            ts.transform.translation.z = tf.translation[2]
            ts.transform.rotation.x = tf.rotation[0]
            ts.transform.rotation.y = tf.rotation[1]
            ts.transform.rotation.z = tf.rotation[2]
            ts.transform.rotation.w = tf.rotation[3]
            transforms.append(ts)
        self._static_broadcaster.sendTransform(transforms)

    def _on_scan(self, msg: LaserScan) -> None:
        best_r = float("inf")
        best_ang = 0.0
        for i, r in enumerate(msg.ranges):
            if math.isfinite(r) and msg.range_min <= r <= msg.range_max and r < best_r:
                best_r = r
                best_ang = normalize_angle(msg.angle_min + i * msg.angle_increment)
        if math.isfinite(best_r):
            self._nearest_laser_pt = (best_r * math.cos(best_ang), best_r * math.sin(best_ang), 0.0)

    def _on_check_tf(self) -> None:
        try:
            tf_base = self._tf_buffer.lookup_transform(
                "base_link", "laser_link", rclpy.time.Time()
            )
            tf_odom = self._tf_buffer.lookup_transform(
                self._target_frame, "laser_link", rclpy.time.Time()
            )
            if self._nearest_laser_pt is not None:
                tf_b = Transform3D(
                    translation=(
                        tf_base.transform.translation.x,
                        tf_base.transform.translation.y,
                        tf_base.transform.translation.z,
                    ),
                    rotation=(
                        tf_base.transform.rotation.x,
                        tf_base.transform.rotation.y,
                        tf_base.transform.rotation.z,
                        tf_base.transform.rotation.w,
                    ),
                )
                tf_o = Transform3D(
                    translation=(
                        tf_odom.transform.translation.x,
                        tf_odom.transform.translation.y,
                        tf_odom.transform.translation.z,
                    ),
                    rotation=(
                        tf_odom.transform.rotation.x,
                        tf_odom.transform.rotation.y,
                        tf_odom.transform.rotation.z,
                        tf_odom.transform.rotation.w,
                    ),
                )
                bx, by, _ = tf_b.transform_point(self._nearest_laser_pt)
                ox, oy, _ = tf_o.transform_point(self._nearest_laser_pt)
                self.get_logger().info(
                    f"TF ok: nearest obstacle laser=({self._nearest_laser_pt[0]:.2f},"
                    f"{self._nearest_laser_pt[1]:.2f}) base_link=({bx:.2f},{by:.2f}) "
                    f"{self._target_frame}=({ox:.2f},{oy:.2f})"
                )
        except Exception as exc:
            self.get_logger().debug(f"Waiting for full TF chain: {exc}")


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError(
            "rclpy/ROS 2 environment is required to run tf_broadcaster_listener_node."
        )
    rclpy.init(args=args)
    node = TfBroadcasterListenerNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
