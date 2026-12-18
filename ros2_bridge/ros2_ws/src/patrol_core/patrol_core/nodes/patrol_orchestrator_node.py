"""Patrol orchestrator node: Action server /patrol/inspect + Nav2 client w/ mock fallback.

Also provides:
  - /robot_status publisher (patrol_interfaces/msg/RobotStatus)
  - /patrol/compute_distance service (patrol_interfaces/srv/ComputeDistance)
  - Runtime dynamic parameter callbacks (Ch3)
  - /cmd_vel_nav publisher when Nav2 NavigateToPose server is unavailable (mock fallback)
"""

from __future__ import annotations

import math
import time
from typing import List

from patrol_core.core.distance_utils import (
    euclidean_distance_2d,
    heading_to_point,
    shortest_angular_distance,
)
from patrol_core.core.kinematics import Pose2D
from patrol_core.core.mock_sensors import LaserScanData
from patrol_core.core.patrol_fsm import InspectionConfig, PatrolFSM, PatrolState
from patrol_core.core.tf_math import quaternion_to_euler
from patrol_core.core.world_2d import PatrolWaypoint, World2D

try:
    from geometry_msgs.msg import Twist
    from nav_msgs.msg import Odometry
    from patrol_interfaces.action import PatrolInspect
    from patrol_interfaces.msg import RobotStatus, VisionDetection
    from patrol_interfaces.srv import ComputeDistance, SetActuator
    from rcl_interfaces.msg import SetParametersResult
    import rclpy
    from rclpy.action import ActionClient, ActionServer, CancelResponse, GoalResponse
    from rclpy.callback_groups import ReentrantCallbackGroup
    from rclpy.executors import MultiThreadedExecutor
    from rclpy.node import Node
    from rclpy.qos import qos_profile_sensor_data
    from sensor_msgs.msg import LaserScan

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore

try:
    from nav2_msgs.action import NavigateToPose

    _HAS_NAV2_MSGS = True
except ImportError:
    NavigateToPose = None  # type: ignore
    _HAS_NAV2_MSGS = False


class PatrolOrchestratorNode(Node):  # type: ignore[misc]
    """High-level patrol mission manager supporting both Nav2 and headless mock execution."""

    def __init__(self) -> None:
        super().__init__("patrol_orchestrator_node")

        self.declare_parameter("mode", "mock")
        self.declare_parameter("waypoints_file", "")
        self.declare_parameter("use_nav2", False)
        self.declare_parameter("cruise_linear_vel", 0.28)
        self.declare_parameter("goal_pos_tolerance_m", 0.22)
        self.declare_parameter("min_obstacle_stop_dist", 0.20)
        self.declare_parameter("status_rate_hz", 5.0)
        self.declare_parameter("control_rate_hz", 10.0)

        self.mode = str(self.get_parameter("mode").value).strip().lower()
        self.waypoints_file = str(self.get_parameter("waypoints_file").value)

        self.world = World2D.create_patrol_office()
        cfg = InspectionConfig(
            cruise_linear_vel=float(self.get_parameter("cruise_linear_vel").value),
            goal_pos_tolerance_m=float(self.get_parameter("goal_pos_tolerance_m").value),
            obstacle_stop_dist_m=float(self.get_parameter("min_obstacle_stop_dist").value),
        )
        self.fsm = PatrolFSM(world=self.world, config=cfg)
        self.cb_group = ReentrantCallbackGroup()

        self._pose = self.world.home_pose
        self._vx = 0.0
        self._omega = 0.0
        self._last_scan: LaserScanData | None = None
        self._min_front_dist = float("inf")
        self._last_detection_label = ""
        self._last_detection_conf = 0.0
        self._battery_voltage = 12.2
        self._buzzer_on = False
        self._led_on = False
        self._total_distance_m = 0.0
        self._prev_xy = (self._pose.x, self._pose.y)

        self.add_on_set_parameters_callback(self._on_params_changed)

        self.pub_status = self.create_publisher(RobotStatus, "robot_status", 10)
        self.pub_cmd_nav = self.create_publisher(Twist, "cmd_vel_nav", 10)

        self.create_subscription(Odometry, "odom", self._on_odom, 20)
        self.create_subscription(LaserScan, "scan", self._on_scan, qos_profile_sensor_data)
        self.create_subscription(VisionDetection, "vision/detection", self._on_detection, 10)

        self.srv_distance = self.create_service(
            ComputeDistance, "patrol/compute_distance", self._on_compute_distance
        )
        self.cli_actuator = self.create_client(
            SetActuator, "hardware/set_actuator", callback_group=self.cb_group
        )
        self.nav2_client = (
            ActionClient(self, NavigateToPose, "navigate_to_pose", callback_group=self.cb_group)
            if _HAS_NAV2_MSGS
            else None
        )
        self.action_server = ActionServer(
            self,
            PatrolInspect,
            "patrol/inspect",
            execute_callback=self._execute_patrol,
            goal_callback=self._on_goal,
            cancel_callback=self._on_cancel,
            callback_group=self.cb_group,
        )

        status_hz = max(1.0, float(self.get_parameter("status_rate_hz").value))
        self.create_timer(1.0 / status_hz, self._publish_status)
        self.get_logger().info("PatrolOrchestratorNode ready (action: /patrol/inspect)")

    def _on_params_changed(self, params):
        for p in params:
            if p.name == "cruise_linear_vel" and float(p.value) > 0.0:
                self.fsm.config.cruise_linear_vel = float(p.value)
            elif p.name == "goal_pos_tolerance_m" and float(p.value) > 0.02:
                self.fsm.config.goal_pos_tolerance_m = float(p.value)
            elif p.name == "min_obstacle_stop_dist" and float(p.value) >= 0.0:
                self.fsm.config.obstacle_stop_dist_m = float(p.value)
        return SetParametersResult(successful=True)

    def _on_odom(self, msg: Odometry) -> None:
        q = msg.pose.pose.orientation
        _, _, yaw = quaternion_to_euler(q.x, q.y, q.z, q.w)
        x = float(msg.pose.pose.position.x)
        y = float(msg.pose.pose.position.y)
        self._total_distance_m += euclidean_distance_2d(self._prev_xy, (x, y))
        self._prev_xy = (x, y)
        self._pose = Pose2D(x=x, y=y, yaw=yaw)
        self._vx = float(msg.twist.twist.linear.x)
        self._omega = float(msg.twist.twist.angular.z)

    def _on_scan(self, msg: LaserScan) -> None:
        self._last_scan = LaserScanData(
            angle_min=float(msg.angle_min),
            angle_max=float(msg.angle_max),
            angle_increment=float(msg.angle_increment),
            range_min=float(msg.range_min),
            range_max=float(msg.range_max),
            ranges=list(msg.ranges),
            intensities=list(msg.intensities),
            frame_id=msg.header.frame_id,
        )
        self._min_front_dist = self._last_scan.min_range_in_sector(0.0, 0.45)

    def _on_detection(self, msg: VisionDetection) -> None:
        if msg.detected:
            self._last_detection_label = msg.label
            self._last_detection_conf = float(msg.confidence)
        else:
            self._last_detection_label = ""
            self._last_detection_conf = 0.0

    def _on_compute_distance(
        self, request: ComputeDistance.Request, response: ComputeDistance.Response
    ):
        tx, ty = float(request.x), float(request.y)
        dist = euclidean_distance_2d((self._pose.x, self._pose.y), (tx, ty))
        bearing = shortest_angular_distance(
            self._pose.yaw, heading_to_point((self._pose.x, self._pose.y), (tx, ty))
        )
        reachable = self.world.is_collision_free(tx, ty)
        response.distance = float(dist)
        response.bearing_rad = float(bearing)
        response.reachable = bool(reachable)
        response.message = "reachable" if reachable else "occupied or out of bounds"
        return response

    def _publish_status(self) -> None:
        msg = RobotStatus()
        msg.header.stamp = self.get_clock().now().to_msg()
        msg.header.frame_id = "base_footprint"
        msg.mode = self.fsm.state.value.lower()
        msg.battery_voltage = float(self._battery_voltage)
        msg.battery_percent = float(max(0.0, min(100.0, (self._battery_voltage - 10.5) / 2.1 * 100.0)))
        msg.buzzer_on = bool(self._buzzer_on)
        msg.led_on = bool(self._led_on)
        msg.estop_active = self.fsm.state == PatrolState.EMERGENCY_STOP
        msg.obstacle_blocked = self._min_front_dist < self.fsm.config.obstacle_stop_dist_m
        msg.min_obstacle_dist = float(
            self._min_front_dist if math.isfinite(self._min_front_dist) else 99.0
        )
        msg.linear_velocity = float(self._vx)
        msg.angular_velocity = float(self._omega)
        msg.current_waypoint_index = int(self.fsm.waypoint_index)
        msg.active_target = self._last_detection_label
        self.pub_status.publish(msg)

    def _set_actuator(self, buzzer_on: bool, led_on: bool) -> None:
        self._buzzer_on = buzzer_on
        self._led_on = led_on
        if self.cli_actuator.service_is_ready():
            req = SetActuator.Request()
            req.buzzer_on = buzzer_on
            req.led_on = led_on
            self.cli_actuator.call_async(req)

    def _on_goal(self, goal_request) -> GoalResponse:
        if len(goal_request.waypoints) == 0:
            return GoalResponse.REJECT
        return GoalResponse.ACCEPT

    def _on_cancel(self, goal_handle) -> CancelResponse:
        self.fsm.cancel()
        return CancelResponse.ACCEPT

    def _execute_patrol(self, goal_handle):
        req = goal_handle.request
        waypoints: List[PatrolWaypoint] = []
        for idx, ps in enumerate(req.waypoints):
            q = ps.pose.orientation
            _, _, yaw = quaternion_to_euler(q.x, q.y, q.z, q.w)
            label = req.target_labels[idx] if idx < len(req.target_labels) else ""
            waypoints.append(
                PatrolWaypoint(
                    x=float(ps.pose.position.x),
                    y=float(ps.pose.position.y),
                    yaw=float(yaw),
                    target_label=str(label),
                    dwell_sec=max(0.0, float(req.inspect_dwell_sec)),
                )
            )

        use_nav2 = (
            bool(self.get_parameter("use_nav2").value)
            and self.nav2_client is not None
            and self.nav2_client.wait_for_server(timeout_sec=1.0)
        )
        start_time = time.monotonic()
        start_dist = self._total_distance_m
        self.fsm.start_mission(
            waypoints=waypoints,
            loop_count=max(1, int(req.loop_count)),
            require_target_detection=bool(req.require_target_detection),
        )

        feedback = PatrolInspect.Feedback()
        result = PatrolInspect.Result()

        if use_nav2:
            completed = 0
            detected: List[str] = []
            for loop_idx in range(1, max(1, int(req.loop_count)) + 1):
                for wp_idx, ps in enumerate(req.waypoints):
                    if goal_handle.is_cancel_requested:
                        goal_handle.canceled()
                        result.success = False
                        result.completed_waypoints = completed
                        result.detected_labels = detected
                        result.total_distance_m = float(self._total_distance_m - start_dist)
                        result.elapsed_sec = float(time.monotonic() - start_time)
                        result.summary = "Canceled during Nav2 patrol"
                        self.fsm.cancel()
                        return result

                    nav_goal = NavigateToPose.Goal()
                    nav_goal.pose = ps
                    send_future = self.nav2_client.send_goal_async(nav_goal)
                    while not send_future.done():
                        time.sleep(0.05)
                    nav_handle = send_future.result()
                    if not nav_handle or not nav_handle.accepted:
                        self.fsm.state = PatrolState.ERROR
                        break
                    res_future = nav_handle.get_result_async()
                    while not res_future.done():
                        feedback.current_waypoint_index = wp_idx
                        feedback.current_loop = loop_idx
                        feedback.phase = "navigating"
                        feedback.distance_remaining_m = float(
                            euclidean_distance_2d(
                                (self._pose.x, self._pose.y),
                                (ps.pose.position.x, ps.pose.position.y),
                            )
                        )
                        feedback.last_detection_label = self._last_detection_label
                        goal_handle.publish_feedback(feedback)
                        time.sleep(0.1)

                    completed += 1
                    dwell_end = time.monotonic() + max(0.0, float(req.inspect_dwell_sec))
                    self._set_actuator(True, True)
                    while time.monotonic() < dwell_end:
                        if self._last_detection_label and self._last_detection_label not in detected:
                            detected.append(self._last_detection_label)
                        feedback.phase = "inspecting"
                        feedback.last_detection_label = self._last_detection_label
                        goal_handle.publish_feedback(feedback)
                        time.sleep(0.1)
                    self._set_actuator(False, False)

            goal_handle.succeed()
            self.fsm.state = PatrolState.IDLE
            result.success = completed >= len(req.waypoints)
            result.completed_waypoints = completed
            result.detected_labels = detected
            result.total_distance_m = float(self._total_distance_m - start_dist)
            result.elapsed_sec = float(time.monotonic() - start_time)
            result.summary = f"Nav2 patrol completed {completed} waypoints"
            return result

        # Graceful mock fallback: run pure-Python A* + pure-pursuit FSM over /cmd_vel_nav
        hz = max(2.0, float(self.get_parameter("control_rate_hz").value))
        dt = 1.0 / hz
        completed_flag = False
        while rclpy.ok():
            if goal_handle.is_cancel_requested:
                self.pub_cmd_nav.publish(Twist())
                self._set_actuator(False, False)
                self.fsm.cancel()
                goal_handle.canceled()
                result.success = False
                result.completed_waypoints = len(self.fsm.visited_indices)
                result.detected_labels = list(self.fsm.detected_labels)
                result.total_distance_m = float(self._total_distance_m - start_dist)
                result.elapsed_sec = float(time.monotonic() - start_time)
                result.summary = "Canceled during mock patrol"
                return result

            step = self.fsm.step(
                pose=self._pose,
                dt=dt,
                scan=self._last_scan,
                detected_label=self._last_detection_label,
                detection_confidence=self._last_detection_conf,
            )
            cmd = Twist()
            cmd.linear.x = step.cmd_vel.vx
            cmd.angular.z = step.cmd_vel.omega
            self.pub_cmd_nav.publish(cmd)
            self._set_actuator(step.buzzer_on, step.led_on)

            feedback.current_waypoint_index = int(step.current_waypoint_index)
            feedback.current_loop = int(self.fsm.current_loop)
            feedback.phase = step.phase
            feedback.distance_remaining_m = float(step.distance_remaining_m)
            feedback.last_detection_label = self.fsm.last_detection_label
            goal_handle.publish_feedback(feedback)

            if step.mission_completed:
                completed_flag = True
                break
            if step.state == PatrolState.ERROR:
                break
            time.sleep(dt)

        self.pub_cmd_nav.publish(Twist())
        self._set_actuator(False, False)
        result.success = completed_flag
        result.completed_waypoints = len(self.fsm.visited_indices)
        result.detected_labels = list(self.fsm.detected_labels)
        result.total_distance_m = float(self._total_distance_m - start_dist)
        result.elapsed_sec = float(time.monotonic() - start_time)
        result.summary = (
            f"Mock patrol completed {result.completed_waypoints}/{len(waypoints)} waypoints"
            if completed_flag
            else f"Mock patrol stopped: {self.fsm.error_reason}"
        )
        if completed_flag:
            goal_handle.succeed()
        else:
            goal_handle.abort()
        return result


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run patrol_orchestrator_node.")
    rclpy.init(args=args)
    node = PatrolOrchestratorNode()
    executor = MultiThreadedExecutor()
    executor.add_node(node)
    try:
        executor.spin()
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
