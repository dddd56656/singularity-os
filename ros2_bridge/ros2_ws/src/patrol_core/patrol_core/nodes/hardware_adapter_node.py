"""Hardware abstraction adapter node bridging mock/sim vs real OriginBot RDK X5.

Maps:
  - originbot_msgs/msg/OriginbotStatus -> /robot_status (patrol_interfaces/msg/RobotStatus)
  - /hardware/set_actuator (patrol_interfaces/srv/SetActuator)
      -> originbot_buzzer (OriginbotBuzzer) & originbot_led (OriginbotLed) in mode:=real
      -> simulated actuator state in mode:=mock|sim

Upper layers (SLAM, Nav2, vision, patrol_orchestrator) require 0 lines of change!
"""

from __future__ import annotations

try:
    from nav_msgs.msg import Odometry
    from patrol_interfaces.msg import RobotStatus
    from patrol_interfaces.srv import SetActuator
    import rclpy
    from rclpy.node import Node

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore

try:
    from originbot_msgs.msg import OriginbotStatus
    from originbot_msgs.srv import OriginbotBuzzer, OriginbotLed

    _HAS_ORIGINBOT_MSGS = True
except ImportError:
    _HAS_ORIGINBOT_MSGS = False


class HardwareAdapterNode(Node):  # type: ignore[misc]
    """Translates OriginBot-specific topics/services into the unified patrol_bot contract."""

    def __init__(self) -> None:
        super().__init__("hardware_adapter_node")

        self.declare_parameter("mode", "mock")  # mock | sim | real
        self.declare_parameter("publish_status", True)
        self.declare_parameter("nominal_battery_voltage", 12.2)

        self.mode = str(self.get_parameter("mode").value).strip().lower()
        self._battery_voltage = float(self.get_parameter("nominal_battery_voltage").value)
        self._buzzer_on = False
        self._led_on = False
        self._vx = 0.0
        self._omega = 0.0

        self.pub_status = (
            self.create_publisher(RobotStatus, "robot_status", 10)
            if bool(self.get_parameter("publish_status").value)
            else None
        )
        self.create_subscription(Odometry, "odom", self._on_odom, 10)
        self.srv_actuator = self.create_service(
            SetActuator, "hardware/set_actuator", self._on_set_actuator
        )

        self._cli_buzzer = None
        self._cli_led = None
        if self.mode == "real" and _HAS_ORIGINBOT_MSGS:
            self.create_subscription(
                OriginbotStatus, "originbot_status", self._on_originbot_status, 10
            )
            self._cli_buzzer = self.create_client(OriginbotBuzzer, "originbot_buzzer")
            self._cli_led = self.create_client(OriginbotLed, "originbot_led")
            self.get_logger().info("HardwareAdapterNode bound to real OriginBot topics/services")
        elif self.mode == "real":
            self.get_logger().warning(
                "mode:=real requested, but originbot_msgs is not installed; using fallback stub"
            )
        else:
            self.get_logger().info(f"HardwareAdapterNode running in {self.mode} parity mode")

        if self.pub_status is not None:
            self.create_timer(0.5, self._publish_status)

    def _on_odom(self, msg: Odometry) -> None:
        self._vx = float(msg.twist.twist.linear.x)
        self._omega = float(msg.twist.twist.angular.z)

    def _on_originbot_status(self, msg) -> None:
        self._battery_voltage = float(msg.battery_voltage)
        self._buzzer_on = bool(msg.buzzer_on)
        self._led_on = bool(msg.led_on)

    def _publish_status(self) -> None:
        if self.pub_status is None:
            return
        st = RobotStatus()
        st.header.stamp = self.get_clock().now().to_msg()
        st.header.frame_id = "base_footprint"
        st.mode = self.mode
        st.battery_voltage = self._battery_voltage
        st.battery_percent = max(0.0, min(100.0, (self._battery_voltage - 10.5) / 2.1 * 100.0))
        st.buzzer_on = self._buzzer_on
        st.led_on = self._led_on
        st.estop_active = False
        st.obstacle_blocked = False
        st.min_obstacle_dist = -1.0
        st.linear_velocity = self._vx
        st.angular_velocity = self._omega
        st.current_waypoint_index = -1
        st.active_target = ""
        self.pub_status.publish(st)

    def _on_set_actuator(self, request: SetActuator.Request, response: SetActuator.Response):
        want_buzzer = bool(request.buzzer_on)
        want_led = bool(request.led_on)

        if self.mode == "real" and _HAS_ORIGINBOT_MSGS and self._cli_buzzer and self._cli_led:
            ok_b = True
            ok_l = True
            if self._cli_buzzer.service_is_ready():
                b_req = OriginbotBuzzer.Request()
                b_req.on = want_buzzer
                self._cli_buzzer.call_async(b_req)
            else:
                ok_b = False
            if self._cli_led.service_is_ready():
                l_req = OriginbotLed.Request()
                l_req.on = want_led
                self._cli_led.call_async(l_req)
            else:
                ok_l = False
            self._buzzer_on = want_buzzer
            self._led_on = want_led
            response.success = ok_b and ok_l
            response.message = (
                "OriginBot buzzer/led dispatched"
                if response.success
                else f"OriginBot service unavailable (buzzer={ok_b}, led={ok_l})"
            )
            return response

        self._buzzer_on = want_buzzer
        self._led_on = want_led
        response.success = True
        response.message = f"{self.mode} actuator set: buzzer={want_buzzer}, led={want_led}"
        return response


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run hardware_adapter_node.")
    rclpy.init(args=args)
    node = HardwareAdapterNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
