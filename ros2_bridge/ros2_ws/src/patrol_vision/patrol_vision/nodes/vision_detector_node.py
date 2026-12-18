"""Vision detector ROS 2 node: HSV beacon/line + QR/AprilTag detection.

Subscribes:
  /camera/image_raw (sensor_msgs/msg/Image, SensorData QoS)
  /camera/camera_info (sensor_msgs/msg/CameraInfo, SensorData QoS)
Publishes:
  /camera/process_image (sensor_msgs/msg/Image, annotated debug overlay)
  /vision/detection (patrol_interfaces/msg/VisionDetection)
  /vision/qr_code (std_msgs/msg/String)

Uses cv_bridge when available and falls back cleanly to raw NumPy decoding for bgr8/rgb8.
"""

from __future__ import annotations

import numpy as np

from patrol_vision.core.color_detector import ColorDetector, DetectionResult
from patrol_vision.core.qr_apriltag_detector import FiducialDetector

try:
    from cv_bridge import CvBridge  # type: ignore

    _HAS_CV_BRIDGE = True
except ImportError:
    CvBridge = None  # type: ignore
    _HAS_CV_BRIDGE = False

try:
    from patrol_interfaces.msg import VisionDetection
    from rcl_interfaces.msg import SetParametersResult
    import rclpy
    from rclpy.node import Node
    from rclpy.qos import qos_profile_sensor_data
    from sensor_msgs.msg import CameraInfo, Image
    from std_msgs.msg import String

    _HAS_ROS2 = True
except ImportError:
    _HAS_ROS2 = False
    Node = object  # type: ignore


def _image_msg_to_bgr(msg, bridge=None) -> np.ndarray:
    if bridge is not None:
        return bridge.imgmsg_to_cv2(msg, desired_encoding="bgr8")
    arr = np.frombuffer(msg.data, dtype=np.uint8)
    enc = msg.encoding.lower()
    if enc == "bgr8":
        return arr.reshape((msg.height, msg.width, 3))
    if enc == "rgb8":
        return arr.reshape((msg.height, msg.width, 3))[:, :, ::-1].copy()
    raise ValueError(f"Unsupported encoding '{msg.encoding}' without cv_bridge")


def _bgr_to_image_msg(bgr: np.ndarray, header, bridge=None):
    if bridge is not None:
        out = bridge.cv2_to_imgmsg(bgr, encoding="bgr8")
        out.header = header
        return out
    out = Image()
    out.header = header
    out.height = int(bgr.shape[0])
    out.width = int(bgr.shape[1])
    out.encoding = "bgr8"
    out.is_bigendian = 0
    out.step = int(bgr.shape[1] * 3)
    out.data = bgr.tobytes()
    return out


class VisionDetectorNode(Node):  # type: ignore[misc]
    """ROS 2 perception node reusing pure-Python patrol_vision.core detectors."""

    def __init__(self) -> None:
        super().__init__("vision_detector_node")

        self.declare_parameter("target_color", "red")
        self.declare_parameter("detect_line", False)
        self.declare_parameter("enable_qr", True)
        self.declare_parameter("enable_apriltag", True)
        self.declare_parameter("roi_top_ratio", 0.0)
        self.declare_parameter("roi_bottom_ratio", 1.0)
        self.declare_parameter("line_roi_top_ratio", 0.56)
        self.declare_parameter("publish_debug_image", True)
        self.declare_parameter("target_hsv_lower", [0, 95, 45])
        self.declare_parameter("target_hsv_upper", [12, 255, 255])
        self.declare_parameter("line_hsv_lower", [0, 0, 0])
        self.declare_parameter("line_hsv_upper", [179, 100, 75])

        self.color_detector = ColorDetector()
        self.fiducial_detector = FiducialDetector(
            enable_qr=bool(self.get_parameter("enable_qr").value),
            enable_apriltag=bool(self.get_parameter("enable_apriltag").value),
        )
        self.bridge = CvBridge() if _HAS_CV_BRIDGE else None
        self._camera_info_size = None

        self.add_on_set_parameters_callback(self._on_params_changed)

        self.pub_detection = self.create_publisher(VisionDetection, "vision/detection", 10)
        self.pub_qr = self.create_publisher(String, "vision/qr_code", 10)
        self.pub_debug = self.create_publisher(Image, "camera/process_image", 5)

        self.create_subscription(
            Image, "camera/image_raw", self._on_image, qos_profile_sensor_data
        )
        self.create_subscription(
            CameraInfo, "camera/camera_info", self._on_camera_info, qos_profile_sensor_data
        )
        self.get_logger().info(
            f"VisionDetectorNode started [cv_bridge={_HAS_CV_BRIDGE}, "
            f"backends={self.fiducial_detector.backends}]"
        )

    def _on_params_changed(self, params):
        for p in params:
            if p.name == "enable_qr":
                self.fiducial_detector.enable_qr = bool(p.value)
            elif p.name == "enable_apriltag":
                self.fiducial_detector.enable_apriltag = bool(p.value)
            elif p.name == "target_hsv_lower":
                upper = list(self.get_parameter("target_hsv_upper").value)
                color = str(self.get_parameter("target_color").value)
                if color and len(p.value) == 3 and len(upper) == 3:
                    self.color_detector.set_color_hsv(color, p.value, upper)
            elif p.name == "target_hsv_upper":
                lower = list(self.get_parameter("target_hsv_lower").value)
                color = str(self.get_parameter("target_color").value)
                if color and len(lower) == 3 and len(p.value) == 3:
                    self.color_detector.set_color_hsv(color, lower, p.value)
            elif p.name == "line_hsv_lower":
                upper = list(self.get_parameter("line_hsv_upper").value)
                if len(p.value) == 3 and len(upper) == 3:
                    self.color_detector.set_line_hsv(p.value, upper)
            elif p.name == "line_hsv_upper":
                lower = list(self.get_parameter("line_hsv_lower").value)
                if len(lower) == 3 and len(p.value) == 3:
                    self.color_detector.set_line_hsv(lower, p.value)
        return SetParametersResult(successful=True)

    def _on_camera_info(self, msg: CameraInfo) -> None:
        self._camera_info_size = (int(msg.width), int(msg.height))

    def _to_msg(self, det: DetectionResult, header) -> VisionDetection:
        msg = VisionDetection()
        msg.header = header
        msg.detected = bool(det.detected)
        msg.detection_type = str(det.detection_type)
        msg.label = str(det.label)
        msg.confidence = float(det.confidence)
        msg.center_x_norm = float(det.center_x_norm)
        msg.center_y_norm = float(det.center_y_norm)
        msg.area_ratio = float(det.area_ratio)
        msg.bbox_x = int(det.bbox_x)
        msg.bbox_y = int(det.bbox_y)
        msg.bbox_w = int(det.bbox_w)
        msg.bbox_h = int(det.bbox_h)
        msg.image_width = int(det.image_width)
        msg.image_height = int(det.image_height)
        return msg

    def _on_image(self, msg: Image) -> None:
        try:
            bgr = _image_msg_to_bgr(msg, bridge=self.bridge)
        except Exception as exc:
            self.get_logger().warning(f"Failed to decode camera frame: {exc}")
            return

        detect_line = bool(self.get_parameter("detect_line").value)
        target_color = str(self.get_parameter("target_color").value).strip().lower()
        roi_top = float(self.get_parameter("roi_top_ratio").value)
        roi_bot = float(self.get_parameter("roi_bottom_ratio").value)

        fiducial = self.fiducial_detector.detect_best(bgr)
        if fiducial is not None and fiducial.detection_type == "qr":
            qr_msg = String()
            qr_msg.data = fiducial.label
            self.pub_qr.publish(qr_msg)

        if detect_line:
            det = self.color_detector.detect_floor_line(
                bgr, roi_top_ratio=float(self.get_parameter("line_roi_top_ratio").value)
            )
        elif fiducial is not None:
            det = fiducial
        elif target_color and target_color != "any":
            det = self.color_detector.detect_color(
                bgr, target_color, roi_top_ratio=roi_top, roi_bottom_ratio=roi_bot
            )
        else:
            det = self.color_detector.detect_best_color(
                bgr, roi_top_ratio=roi_top, roi_bottom_ratio=roi_bot
            )

        self.pub_detection.publish(self._to_msg(det, msg.header))

        if bool(self.get_parameter("publish_debug_image").value):
            overlay = self.color_detector.draw_overlay(bgr, det)
            self.pub_debug.publish(_bgr_to_image_msg(overlay, msg.header, bridge=self.bridge))


def main(args=None) -> None:
    if not _HAS_ROS2:
        raise RuntimeError("rclpy/ROS 2 environment is required to run vision_detector_node.")
    rclpy.init(args=args)
    node = VisionDetectorNode()
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.shutdown()
