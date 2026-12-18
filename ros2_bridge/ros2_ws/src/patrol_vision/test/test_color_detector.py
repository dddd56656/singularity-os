"""Unit tests for adaptive HSV color/line detection (proves bugfix vs 320px hardcoded trackroad.py)."""

from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patrol_vision.core.color_detector import ColorDetector, bgr_to_hsv


def _make_scene(width: int, height: int, center_x_px: int, rect_w: int, color_bgr) -> np.ndarray:
    img = np.full((height, width, 3), (185, 185, 185), dtype=np.uint8)
    x0 = max(0, center_x_px - rect_w // 2)
    x1 = min(width, center_x_px + rect_w // 2)
    y0 = height // 4
    y1 = (3 * height) // 4
    img[y0:y1, x0:x1] = color_bgr
    return img


class TestColorDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.det = ColorDetector()

    def test_bgr_to_hsv_primary_colors(self) -> None:
        # Pure red (BGR = 0,0,255) -> H=0, S=255, V=255
        red = np.array([[[0, 0, 255]]], dtype=np.uint8)
        hsv_r = bgr_to_hsv(red)[0, 0]
        self.assertEqual(int(hsv_r[0]), 0)
        self.assertEqual(int(hsv_r[1]), 255)
        self.assertEqual(int(hsv_r[2]), 255)

        # Pure green (BGR = 0,255,0) -> H=60
        green = np.array([[[0, 255, 0]]], dtype=np.uint8)
        self.assertEqual(int(bgr_to_hsv(green)[0, 0, 0]), 60)

        # Pure blue (BGR = 255,0,0) -> H=120
        blue = np.array([[[255, 0, 0]]], dtype=np.uint8)
        self.assertEqual(int(bgr_to_hsv(blue)[0, 0, 0]), 120)

    def test_detects_all_four_beacon_colors_under_lighting_shift(self) -> None:
        colors = {
            "red": (30, 30, 235),
            "green": (40, 210, 40),
            "yellow": (20, 225, 240),
            "blue": (235, 90, 25),
        }
        for label, bgr_color in colors.items():
            for gain in (0.55, 1.0, 1.25):
                scaled = tuple(min(255, int(c * gain)) for c in bgr_color)
                img = _make_scene(320, 240, center_x_px=160, rect_w=48, color_bgr=scaled)
                res = self.det.detect_color(img, label)
                self.assertTrue(res.detected, f"Failed {label} at gain={gain}")
                self.assertEqual(res.label, label)
                self.assertAlmostEqual(res.center_x_norm, 0.0, delta=0.04)

    def test_dynamic_width_bugfix_vs_hardcoded_320(self) -> None:
        # At 640x480, target centered at x=320 MUST report center_x_norm ~ 0.0 (NOT +1.0 as hardcoded 320px bug!)
        img_640 = _make_scene(640, 480, center_x_px=320, rect_w=64, color_bgr=(235, 90, 25))
        res_640 = self.det.detect_color(img_640, "blue")
        self.assertTrue(res_640.detected)
        self.assertEqual(res_640.image_width, 640)
        self.assertAlmostEqual(res_640.center_x_norm, 0.0, delta=0.02)

        # At 1280x720, target at 75% width (x=960) MUST report center_x_norm ~ +0.5
        img_1280 = _make_scene(1280, 720, center_x_px=960, rect_w=80, color_bgr=(30, 30, 235))
        res_1280 = self.det.detect_color(img_1280, "red")
        self.assertTrue(res_1280.detected)
        self.assertAlmostEqual(res_1280.center_x_norm, 0.5, delta=0.03)

    def test_floor_line_detection_sign(self) -> None:
        img = np.full((240, 640, 3), (175, 175, 175), dtype=np.uint8)
        # Draw dark floor stripe on the LEFT half (x ~ 160 -> center_x_norm ~ -0.5)
        img[145:240, 148:172] = (20, 20, 20)
        res = self.det.detect_floor_line(img)
        self.assertTrue(res.detected)
        self.assertEqual(res.detection_type, "line")
        self.assertAlmostEqual(res.center_x_norm, -0.5, delta=0.05)

        overlay = self.det.draw_overlay(img, res)
        self.assertEqual(overlay.shape, img.shape)


if __name__ == "__main__":
    unittest.main()
