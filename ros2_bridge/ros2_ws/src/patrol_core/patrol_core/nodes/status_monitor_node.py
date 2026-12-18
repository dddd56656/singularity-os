"""Course Ch3 QoS & Time API monitor node logging topic rates and robot health."""

from __future__ import annotations

try:
    from nav_msgs.msg import Odometry
    from patrol_interfaces.msg import RobotStatus, VisionDetection
    import rclpy
    from rclpy.node import Node
    from rclpy.qos import QoSProfile, ReliabilityPolicy, qos_profile_sensor_data
    from sensor_msgs.msg import Imu, LaserScan

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


class StatusMonitorNode(Node):  # type: ignore[misc]
    """Monitors sensor/status topics with explicit BestEffort vs Reliable QoS matching."""

    def __init__(self) -> None:
        super().__init__("status_monitor_node")

        self.declare_parameter("report_period_sec", 2.0)
        period = max(0.5, float(self.get_parameter("report_period_sec").value))

        self._counts = {"odom": 0, "scan": 0, "imu": 0, "status": 0, "vision": 0}
        self._last_report_ns = self.get_clock().now().nanoseconds
        self._last_mode = "unknown"
        self._last_min_dist = -1.0

        reliable = QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE)
        self.create_subscription(Odometry, "odom", lambda _: self._inc("odom"), 20)
        self.create_subscription(
            LaserScan, "scan", lambda _: self._inc("scan"), qos_profile_sensor_data
        )
        self.create_subscription(Imu, "imu", lambda _: self._inc("imu"), qos_profile_sensor_data)
        self.create_subscription(RobotStatus, "robot_status", self._on_status, reliable)
        self.create_subscription(VisionDetection, "vision/detection", self._on_vision, reliable)

        self.create_timer(period, self._on_report)
        self.get_logger().info(f"StatusMonitorNode started (period={period:.1f}s)")

    def _inc(self, key: str) -> None:
        self._counts[key] += 1

    def _on_status(self, msg: RobotStatus) -> None:
        self._counts["status"] += 1
        self._last_mode = msg.mode
        self._last_min_dist = msg.min_obstacle_dist

    def _on_vision(self, msg: VisionDetection) -> None:
        self._counts["vision"] += 1

    def _on_report(self) -> None:
        now_ns = self.get_clock().now().nanoseconds
        dt = max(1e-3, (now_ns - self._last_report_ns) * 1e-9)
        self._last_report_ns = now_ns

        rates = {k: v / dt for k, v in self._counts.items()}
        self._counts = {k: 0 for k in self._counts}
        self.get_logger().info(
            f"Rates [Hz]: odom={rates['odom']:.1f}, scan={rates['scan']:.1f}, "
            f"imu={rates['imu']:.1f}, status={rates['status']:.1f}, vision={rates['vision']:.1f} "
            f"| mode={self._last_mode} min_front={self._last_min_dist:.2f}m"
        )


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run status_monitor_node.")
    rclpy.init(args=args)
    node = StatusMonitorNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
