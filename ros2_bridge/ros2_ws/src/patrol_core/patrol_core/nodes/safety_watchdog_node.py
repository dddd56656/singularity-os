"""Safety watchdog & cmd_vel priority mux node (teleop > vision > nav).

Subscribes: /cmd_vel_teleop, /cmd_vel_vision, /cmd_vel_nav, /scan (SensorData QoS)
Publishes:  /cmd_vel (geometry_msgs/msg/Twist, unstamped for Humble/Jazzy parity)
Service:    /patrol/set_mode (patrol_interfaces/srv/SetMode)
Supports dynamic parameter updates (Ch3 add_on_set_parameters_callback).
"""

from __future__ import annotations

import math

from patrol_core.core.safety_watchdog import SafetyConfig, SafetyWatchdog
from patrol_core.core.tf_math import normalize_angle

try:
    from geometry_msgs.msg import Twist
    from patrol_interfaces.srv import SetMode
    from rcl_interfaces.msg import SetParametersResult
    import rclpy
    from rclpy.node import Node
    from rclpy.qos import QoSProfile, ReliabilityPolicy, qos_profile_sensor_data
    from sensor_msgs.msg import LaserScan

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


class SafetyWatchdogNode(Node):  # type: ignore[misc]
    """ROS 2 wrapper enforcing 0.5s dead-man stop, obstacle E-stop, and priority mux."""

    def __init__(self) -> None:
        super().__init__("safety_watchdog_node")

        self.declare_parameter("initial_mode", "patrol")
        self.declare_parameter("auto_stop_on", True)
        self.declare_parameter("auto_stop_timeout_sec", 0.5)
        self.declare_parameter("min_obstacle_stop_dist", 0.20)
        self.declare_parameter("front_sector_half_angle_rad", 0.45)
        self.declare_parameter("max_linear_vel", 0.35)
        self.declare_parameter("max_angular_vel", 1.20)
        self.declare_parameter("max_linear_accel", 0.80)
        self.declare_parameter("max_angular_accel", 2.50)
        self.declare_parameter("control_rate_hz", 20.0)

        cfg = SafetyConfig(
            auto_stop_on=bool(self.get_parameter("auto_stop_on").value),
            auto_stop_timeout_sec=float(self.get_parameter("auto_stop_timeout_sec").value),
            min_obstacle_stop_dist=float(self.get_parameter("min_obstacle_stop_dist").value),
            front_sector_half_angle_rad=float(
                self.get_parameter("front_sector_half_angle_rad").value
            ),
            max_linear_vel=float(self.get_parameter("max_linear_vel").value),
            max_angular_vel=float(self.get_parameter("max_angular_vel").value),
            max_linear_accel=float(self.get_parameter("max_linear_accel").value),
            max_angular_accel=float(self.get_parameter("max_angular_accel").value),
        )
        self.watchdog = SafetyWatchdog(cfg)
        self.watchdog.set_mode(str(self.get_parameter("initial_mode").value))

        self.add_on_set_parameters_callback(self._on_params_changed)

        reliable_qos = QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE)
        self.pub_cmd = self.create_publisher(Twist, "cmd_vel", reliable_qos)

        self.create_subscription(
            Twist, "cmd_vel_teleop", lambda m: self._on_cmd("teleop", m), reliable_qos
        )
        self.create_subscription(
            Twist, "cmd_vel_vision", lambda m: self._on_cmd("vision", m), reliable_qos
        )
        self.create_subscription(
            Twist, "cmd_vel_nav", lambda m: self._on_cmd("nav", m), reliable_qos
        )
        self.create_subscription(LaserScan, "scan", self._on_scan, qos_profile_sensor_data)

        self.srv_mode = self.create_service(SetMode, "patrol/set_mode", self._on_set_mode)

        hz = max(1.0, float(self.get_parameter("control_rate_hz").value))
        self.timer = self.create_timer(1.0 / hz, self._on_tick)
        self._last_warn_source = ""
        self.get_logger().info(
            f"SafetyWatchdogNode started [mode={self.watchdog.mode}, "
            f"timeout={cfg.auto_stop_timeout_sec}s, estop_dist={cfg.min_obstacle_stop_dist}m]"
        )

    def _now_sec(self) -> float:
        return self.get_clock().now().nanoseconds * 1e-9

    def _on_params_changed(self, params):
        cfg = self.watchdog.config
        for p in params:
            if p.name == "auto_stop_on":
                cfg.auto_stop_on = bool(p.value)
            elif p.name == "auto_stop_timeout_sec" and float(p.value) > 0.0:
                cfg.auto_stop_timeout_sec = float(p.value)
            elif p.name == "min_obstacle_stop_dist" and float(p.value) >= 0.0:
                cfg.min_obstacle_stop_dist = float(p.value)
            elif p.name == "max_linear_vel" and float(p.value) > 0.0:
                cfg.max_linear_vel = float(p.value)
            elif p.name == "max_angular_vel" and float(p.value) > 0.0:
                cfg.max_angular_vel = float(p.value)
        return SetParametersResult(successful=True)

    def _on_cmd(self, source: str, msg: Twist) -> None:
        self.watchdog.ingest_command(
            source=source,
            vx=float(msg.linear.x),
            omega=float(msg.angular.z),
            timestamp_sec=self._now_sec(),
        )

    def _on_scan(self, msg: LaserScan) -> None:
        half_ang = self.watchdog.config.front_sector_half_angle_rad
        best = float("inf")
        for i, r in enumerate(msg.ranges):
            ang = normalize_angle(msg.angle_min + i * msg.angle_increment)
            if abs(ang) <= half_ang and math.isfinite(r) and msg.range_min <= r <= msg.range_max:
                if r < best:
                    best = r
        self.watchdog.ingest_front_obstacle_dist(best)

    def _on_set_mode(self, request: SetMode.Request, response: SetMode.Response):
        requested = request.mode.strip().lower()
        if requested == "reset":
            self.watchdog.clear_estop()
            response.success = True
            response.current_mode = self.watchdog.mode
            response.message = "estop cleared"
            return response
        ok = self.watchdog.set_mode(requested)
        response.success = ok
        response.current_mode = self.watchdog.mode
        response.message = (
            f"mode switched to '{self.watchdog.mode}'"
            if ok
            else f"invalid mode '{request.mode}'"
        )
        return response

    def _on_tick(self) -> None:
        out = self.watchdog.compute(self._now_sec())
        msg = Twist()
        msg.linear.x = out.twist.vx
        msg.angular.z = out.twist.omega
        self.pub_cmd.publish(msg)

        if out.obstacle_blocked and self._last_warn_source != "obstacle":
            self.get_logger().warning(
                f"Forward obstacle at {out.min_obstacle_dist:.2f}m < "
                f"{self.watchdog.config.min_obstacle_stop_dist:.2f}m — forward motion blocked!"
            )
            self._last_warn_source = "obstacle"
        elif not out.obstacle_blocked and self._last_warn_source == "obstacle":
            self._last_warn_source = ""


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run safety_watchdog_node.")
    rclpy.init(args=args)
    node = SafetyWatchdogNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
