"""Pure-Python/NumPy vision core (zero rclpy imports, optional cv2/apriltag)."""

from .color_detector import (
    DEFAULT_COLOR_PROFILES,
    ColorDetector,
    DetectionResult,
    HSVRange,
    bgr_to_hsv,
    has_opencv,
)
from .qr_apriltag_detector import FiducialDetector
from .visual_servo import ServoCommand, VisualServoConfig, VisualServoController

__all__ = [
    "DEFAULT_COLOR_PROFILES",
    "ColorDetector",
    "DetectionResult",
    "FiducialDetector",
    "HSVRange",
    "ServoCommand",
    "VisualServoConfig",
    "VisualServoController",
    "bgr_to_hsv",
    "has_opencv",
]
