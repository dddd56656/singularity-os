"""Unit tests for QR/AprilTag detector interface and graceful backend handling."""

from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_vision.core.qr_apriltag_detector import FiducialDetector


class TestFiducialDetector(unittest.TestCase):
    def test_blank_frame_returns_empty(self) -> None:
        det = FiducialDetector(enable_qr=True, enable_apriltag=True)
        blank = np.full((240, 320, 3), 240, dtype=np.uint8)
        self.assertEqual(det.detect_qr(blank), [])
        self.assertEqual(det.detect_apriltags(blank), [])
        self.assertIsNone(det.detect_best(blank))

    def test_disabled_flags_skip_detection(self) -> None:
        det = FiducialDetector(enable_qr=False, enable_apriltag=False)
        self.assertFalse(det.backends["cv2_qr"])
        self.assertFalse(det.backends["zxing_cpp"])
        self.assertFalse(det.backends["apriltag"])


if __name__ == "__main__":
    unittest.main()
