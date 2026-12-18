"""Visual servoing ROS 2 node: /vision/detection -> /cmd_vel_vision (mode-gated)."""

from __future__ import annotations

from patrol_vision.core.color_detector import DetectionResult
from patrol_vision.core.visual_servo import VisualServoConfig, VisualServoController

try:
    from geometry_msgs.msg import Twist
    from patrol_interfaces.msg import VisionDetection
    from rcl_interfaces.msg import SetParametersResult
    import rclpy
    from rclpy.node import Node

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


class VisualServoNode(Node):  # type: ignore[misc]
    """Publishes safe PD visual-servoing Twist commands when enabled."""

    def __init__(self) -> None:
        super().__init__("visual_servo_node")

        self.declare_parameter("enabled", False)
        self.declare_parameter("kp_angular", 1.10)
        self.declare_parameter("kd_angular", 0.18)
        self.declare_parameter("kp_linear", 0.55)
        self.declare_parameter("target_area_ratio", 0.16)
        self.declare_parameter("line_cruise_vel", 0.14)
        self.declare_parameter("deadband_x", 0.04)
        self.declare_parameter("max_linear_vel", 0.22)
        self.declare_parameter("max_angular_vel", 0.85)
        self.declare_parameter("target_loss_timeout_sec", 0.40)

        cfg = VisualServoConfig(
            kp_angular=float(self.get_parameter("kp_angular").value),
            kd_angular=float(self.get_parameter("kd_angular").value),
            kp_linear=float(self.get_parameter("kp_linear").value),
            target_area_ratio=float(self.get_parameter("target_area_ratio").value),
            line_cruise_vel=float(self.get_parameter("line_cruise_vel").value),
            deadband_x=float(self.get_parameter("deadband_x").value),
            max_linear_vel=float(self.get_parameter("max_linear_vel").value),
            max_angular_vel=float(self.get_parameter("max_angular_vel").value),
            target_loss_timeout_sec=float(self.get_parameter("target_loss_timeout_sec").value),
        )
        self.controller = VisualServoController(cfg)
        self._last_det = DetectionResult()

        self.add_on_set_parameters_callback(self._on_params_changed)

        self.pub_cmd = self.create_publisher(Twist, "cmd_vel_vision", 10)
        self.create_subscription(VisionDetection, "vision/detection", self._on_detection, 10)
        self.create_timer(0.05, self._on_tick)
        self.get_logger().info(
            f"VisualServoNode started [enabled={bool(self.get_parameter('enabled').value)}]"
        )

    def _now_sec(self) -> float:
        return self.get_clock().now().nanoseconds * 1e-9

    def _on_params_changed(self, params):
        cfg = self.controller.config
        for p in params:
            if p.name == "enabled" and not bool(p.value):
                self.controller.reset()
                self.pub_cmd.publish(Twist())
            elif p.name == "kp_angular":
                cfg.kp_angular = float(p.value)
            elif p.name == "kd_angular":
                cfg.kd_angular = float(p.value)
            elif p.name == "kp_linear":
                cfg.kp_linear = float(p.value)
            elif p.name == "target_area_ratio":
                cfg.target_area_ratio = float(p.value)
            elif p.name == "line_cruise_vel":
                cfg.line_cruise_vel = float(p.value)
            elif p.name == "deadband_x":
                cfg.deadband_x = float(p.value)
            elif p.name == "max_linear_vel":
                cfg.max_linear_vel = float(p.value)
            elif p.name == "max_angular_vel":
                cfg.max_angular_vel = float(p.value)
            elif p.name == "target_loss_timeout_sec":
                cfg.target_loss_timeout_sec = float(p.value)
        return SetParametersResult(successful=True)

    def _on_detection(self, msg: VisionDetection) -> None:
        self._last_det = DetectionResult(
            detected=bool(msg.detected),
            detection_type=str(msg.detection_type),
            label=str(msg.label),
            confidence=float(msg.confidence),
            center_x_norm=float(msg.center_x_norm),
            center_y_norm=float(msg.center_y_norm),
            area_ratio=float(msg.area_ratio),
            bbox_x=int(msg.bbox_x),
            bbox_y=int(msg.bbox_y),
            bbox_w=int(msg.bbox_w),
            bbox_h=int(msg.bbox_h),
            image_width=int(msg.image_width),
            image_height=int(msg.image_height),
        )

    def _on_tick(self) -> None:
        if not bool(self.get_parameter("enabled").value):
            return
        cmd = self.controller.compute(self._last_det, self._now_sec())
        msg = Twist()
        msg.linear.x = float(cmd.linear_x)
        msg.angular.z = float(cmd.angular_z)
        self.pub_cmd.publish(msg)


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run visual_servo_node.")
    rclpy.init(args=args)
    node = VisualServoNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
