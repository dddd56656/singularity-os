"""Headless 2D mock robot simulator node (mode:=mock backend).

Publishes the exact same ROS 2 contract as Gazebo Harmonic & OriginBot RDK X5:
  /odom, /scan, /imu, /joint_states, /camera/image_raw, /camera/camera_info,
  /clock (optional), TF odom -> base_footprint, and /hardware/set_actuator service.
Subscribes: /cmd_vel.
"""

from __future__ import annotations

import math

from patrol_core.core.kinematics import DiffDriveModel, DiffDriveParams, Pose2D, Twist2D
from patrol_core.core.mock_sensors import (
    CameraIntrinsics,
    ImuSimulator,
    LaserScanSimulator,
    SyntheticCameraSimulator,
)
from patrol_core.core.tf_math import euler_to_quaternion
from patrol_core.core.world_2d import World2D

try:
    from builtin_interfaces.msg import Time as TimeMsg
    from geometry_msgs.msg import TransformStamped, Twist
    from nav_msgs.msg import Odometry
    from patrol_interfaces.srv import SetActuator
    import rclpy
    from rclpy.clock import Clock as RclpyClock, ClockType
    from rclpy.node import Node
    from rclpy.qos import QoSProfile, ReliabilityPolicy, qos_profile_sensor_data
    from rosgraph_msgs.msg import Clock
    from sensor_msgs.msg import CameraInfo, Image, Imu, JointState, LaserScan
    from tf2_ros import TransformBroadcaster

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


class MockRobotSimNode(Node):  # type: ignore[misc]
    """Thin rclpy wrapper around patrol_core's deterministic 2D physics & sensors."""

    def __init__(self) -> None:
        super().__init__("mock_robot_sim_node")

        # Parameters (matching patrol_description & real_originbot_x5.yaml contract)
        self.declare_parameter("wheel_separation", 0.1078)
        self.declare_parameter("wheel_radius", 0.03425)
        self.declare_parameter("max_linear_vel", 0.35)
        self.declare_parameter("max_angular_vel", 1.20)
        self.declare_parameter("correct_factor_vx", 1.0)
        self.declare_parameter("correct_factor_vth", 1.0)
        self.declare_parameter("spawn_x", -3.5)
        self.declare_parameter("spawn_y", -2.5)
        self.declare_parameter("spawn_yaw", 0.0)
        self.declare_parameter("sim_rate_hz", 20.0)
        self.declare_parameter("camera_rate_hz", 5.0)
        self.declare_parameter("publish_clock", False)
        self.declare_parameter("expose_actuator_service", True)
        self.declare_parameter("lidar_noise_std", 0.0)
        self.declare_parameter("image_width", 320)
        self.declare_parameter("image_height", 240)
        self.declare_parameter("odom_frame", "odom")
        self.declare_parameter("base_frame", "base_footprint")
        self.declare_parameter("laser_frame", "laser_link")
        self.declare_parameter("imu_frame", "imu_link")
        self.declare_parameter("camera_frame", "camera_optical_frame")

        self.odom_frame = str(self.get_parameter("odom_frame").value)
        self.base_frame = str(self.get_parameter("base_frame").value)
        self.laser_frame = str(self.get_parameter("laser_frame").value)
        self.imu_frame = str(self.get_parameter("imu_frame").value)
        self.camera_frame = str(self.get_parameter("camera_frame").value)
        self.publish_clock = bool(self.get_parameter("publish_clock").value)

        params = DiffDriveParams(
            wheel_separation=float(self.get_parameter("wheel_separation").value),
            wheel_radius=float(self.get_parameter("wheel_radius").value),
            max_linear_vel=float(self.get_parameter("max_linear_vel").value),
            max_angular_vel=float(self.get_parameter("max_angular_vel").value),
            correct_factor_vx=float(self.get_parameter("correct_factor_vx").value),
            correct_factor_vth=float(self.get_parameter("correct_factor_vth").value),
        )
        spawn = Pose2D(
            x=float(self.get_parameter("spawn_x").value),
            y=float(self.get_parameter("spawn_y").value),
            yaw=float(self.get_parameter("spawn_yaw").value),
        )

        self.world = World2D.create_patrol_office()
        self.model = DiffDriveModel(params=params, initial_pose=spawn)
        self.lidar = LaserScanSimulator(
            num_beams=360,
            noise_std=float(self.get_parameter("lidar_noise_std").value),
        )
        self.imu_sim = ImuSimulator()
        self.intrinsics = CameraIntrinsics(
            width=int(self.get_parameter("image_width").value),
            height=int(self.get_parameter("image_height").value),
            frame_id=self.camera_frame,
        )
        self.camera_sim = SyntheticCameraSimulator(intrinsics=self.intrinsics)

        self._cmd = Twist2D()
        self._buzzer_on = False
        self._led_on = False
        self._sim_time_sec = 0.0
        self._sim_rate_hz = max(1.0, float(self.get_parameter("sim_rate_hz").value))
        self._dt = 1.0 / self._sim_rate_hz
        cam_hz = max(0.5, float(self.get_parameter("camera_rate_hz").value))
        self._cam_period_sec = 1.0 / cam_hz
        self._last_cam_pub_sec = -1.0

        reliable_qos = QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE)
        self.pub_odom = self.create_publisher(Odometry, "odom", 20)
        self.pub_scan = self.create_publisher(LaserScan, "scan", qos_profile_sensor_data)
        self.pub_imu = self.create_publisher(Imu, "imu", qos_profile_sensor_data)
        self.pub_joints = self.create_publisher(JointState, "joint_states", reliable_qos)
        self.pub_image = self.create_publisher(Image, "camera/image_raw", qos_profile_sensor_data)
        self.pub_cam_info = self.create_publisher(
            CameraInfo, "camera/camera_info", qos_profile_sensor_data
        )
        self.pub_clock = self.create_publisher(Clock, "/clock", 1) if self.publish_clock else None
        self.tf_broadcaster = TransformBroadcaster(self)

        self.sub_cmd = self.create_subscription(Twist, "cmd_vel", self._on_cmd_vel, reliable_qos)
        self.srv_actuator = (
            self.create_service(SetActuator, "hardware/set_actuator", self._on_set_actuator)
            if bool(self.get_parameter("expose_actuator_service").value)
            else None
        )

        # Use steady wall clock for the sim ticker so publish_clock:=true never deadlocks
        # even if a launch file sets use_sim_time:=true globally.
        ticker_clock = RclpyClock(clock_type=ClockType.STEADY_TIME) if self.publish_clock else None
        self.timer = self.create_timer(self._dt, self._on_tick, clock=ticker_clock)
        self.get_logger().info(
            f"MockRobotSimNode ready at ({spawn.x:.2f}, {spawn.y:.2f}, {spawn.yaw:.2f}) "
            f"[wheel_sep={params.wheel_separation:.4f}m, wheel_r={params.wheel_radius:.5f}m]"
        )

    def _on_cmd_vel(self, msg: Twist) -> None:
        self._cmd = Twist2D(vx=float(msg.linear.x), omega=float(msg.angular.z))

    def _on_set_actuator(self, request: SetActuator.Request, response: SetActuator.Response):
        self._buzzer_on = bool(request.buzzer_on)
        self._led_on = bool(request.led_on)
        response.success = True
        response.message = f"mock actuator updated: buzzer={self._buzzer_on}, led={self._led_on}"
        return response

    def _stamp_msg(self) -> TimeMsg:
        if self.publish_clock:
            sec = int(math.floor(self._sim_time_sec))
            nanosec = int(round((self._sim_time_sec - sec) * 1e9))
            if nanosec >= 1_000_000_000:
                sec += 1
                nanosec -= 1_000_000_000
            return TimeMsg(sec=sec, nanosec=nanosec)
        return self.get_clock().now().to_msg()

    def _on_tick(self) -> None:
        self._sim_time_sec += self._dt
        stamp = self._stamp_msg()

        if self.pub_clock is not None:
            clk = Clock()
            clk.clock = stamp
            self.pub_clock.publish(clk)

        self.model.step(self._cmd.vx, self._cmd.omega, self._dt)
        pose = self.model.pose
        tw = self.model.current_twist
        qx, qy, qz, qw = euler_to_quaternion(0.0, 0.0, pose.yaw)

        # 1. TF odom -> base_footprint
        t = TransformStamped()
        t.header.stamp = stamp
        t.header.frame_id = self.odom_frame
        t.child_frame_id = self.base_frame
        t.transform.translation.x = pose.x
        t.transform.translation.y = pose.y
        t.transform.translation.z = 0.0
        t.transform.rotation.x = qx
        t.transform.rotation.y = qy
        t.transform.rotation.z = qz
        t.transform.rotation.w = qw
        self.tf_broadcaster.sendTransform(t)

        # 2. /odom
        odom = Odometry()
        odom.header.stamp = stamp
        odom.header.frame_id = self.odom_frame
        odom.child_frame_id = self.base_frame
        odom.pose.pose.position.x = pose.x
        odom.pose.pose.position.y = pose.y
        odom.pose.pose.orientation.x = qx
        odom.pose.pose.orientation.y = qy
        odom.pose.pose.orientation.z = qz
        odom.pose.pose.orientation.w = qw
        odom.twist.twist.linear.x = tw.vx
        odom.twist.twist.angular.z = tw.omega
        self.pub_odom.publish(odom)

        # 3. /joint_states
        js = JointState()
        js.header.stamp = stamp
        js.name = ["left_wheel_joint", "right_wheel_joint"]
        js.position = [self.model.wheel_angles[0], self.model.wheel_angles[1]]
        js.velocity = [
            self.model.wheel_velocities.left_rad_s,
            self.model.wheel_velocities.right_rad_s,
        ]
        self.pub_joints.publish(js)

        # 4. /scan
        scan_data = self.lidar.scan(self.world, pose)
        scan = LaserScan()
        scan.header.stamp = stamp
        scan.header.frame_id = self.laser_frame
        scan.angle_min = scan_data.angle_min
        scan.angle_max = scan_data.angle_max
        scan.angle_increment = scan_data.angle_increment
        scan.range_min = scan_data.range_min
        scan.range_max = scan_data.range_max
        scan.ranges = scan_data.ranges
        scan.intensities = scan_data.intensities
        self.pub_scan.publish(scan)

        # 5. /imu
        imu_data = self.imu_sim.read(pose, tw.vx, tw.omega, self._dt)
        imu = Imu()
        imu.header.stamp = stamp
        imu.header.frame_id = self.imu_frame
        imu.orientation.x = qx
        imu.orientation.y = qy
        imu.orientation.z = qz
        imu.orientation.w = qw
        imu.angular_velocity.z = imu_data.yaw_rate
        imu.linear_acceleration.x = imu_data.accel_x
        imu.linear_acceleration.y = imu_data.accel_y
        imu.linear_acceleration.z = imu_data.accel_z
        self.pub_imu.publish(imu)

        # 6. /camera/image_raw & /camera/camera_info (lower rate to save CPU)
        if self._sim_time_sec - self._last_cam_pub_sec >= self._cam_period_sec:
            self._last_cam_pub_sec = self._sim_time_sec
            bgr = self.camera_sim.render_bgr(self.world, pose)
            img = Image()
            img.header.stamp = stamp
            img.header.frame_id = self.camera_frame
            img.height = int(bgr.shape[0])
            img.width = int(bgr.shape[1])
            img.encoding = "bgr8"
            img.is_bigendian = 0
            img.step = int(bgr.shape[1] * 3)
            img.data = bgr.tobytes()
            self.pub_image.publish(img)

            ci = CameraInfo()
            ci.header.stamp = stamp
            ci.header.frame_id = self.camera_frame
            ci.width = self.intrinsics.width
            ci.height = self.intrinsics.height
            ci.distortion_model = "plumb_bob"
            ci.d = [0.0, 0.0, 0.0, 0.0, 0.0]
            fx, fy = self.intrinsics.fx, self.intrinsics.fy
            cx, cy = self.intrinsics.cx, self.intrinsics.cy
            ci.k = [fx, 0.0, cx, 0.0, fy, cy, 0.0, 0.0, 1.0]
            ci.p = [fx, 0.0, cx, 0.0, 0.0, fy, cy, 0.0, 0.0, 0.0, 1.0, 0.0]
            self.pub_cam_info.publish(ci)


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run mock_robot_sim_node.")
    rclpy.init(args=args)
    node = MockRobotSimNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
