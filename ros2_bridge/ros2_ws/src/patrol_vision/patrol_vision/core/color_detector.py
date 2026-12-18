"""Adaptive HSV color & floor-line detector (fixes course Ch7 trackroad.py bugs).

Fixes course Bug #2:
  Original trackroad.py hardcoded image width = 320 and used raw RGB argmax(axis=2)==2.
  This detector dynamically reads image width/height, converts BGR->HSV (supporting red
  hue wrap-around), applies ROI slicing & morphological noise removal, and computes
  normalized centroid [-1, +1], bounding box, area ratio, and lighting-robust confidence.

Works with OpenCV (`cv2`) on Linux/ROS 2 AND falls back cleanly to pure NumPy when `cv2`
is unavailable in minimal Windows environments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

try:
    import cv2  # type: ignore

    _HAS_CV2 = True
except ImportError:
    cv2 = None  # type: ignore
    _HAS_CV2 = False


def has_opencv() -> bool:
    return _HAS_CV2


@dataclass(frozen=True)
class HSVRange:
    """One or more OpenCV-scale HSV intervals (H: 0..179, S: 0..255, V: 0..255)."""

    label: str
    ranges: Tuple[Tuple[Tuple[int, int, int], Tuple[int, int, int]], ...]


DEFAULT_COLOR_PROFILES: Dict[str, HSVRange] = {
    "red": HSVRange(
        label="red",
        ranges=(
            ((0, 95, 45), (12, 255, 255)),
            ((166, 95, 45), (179, 255, 255)),
        ),
    ),
    "yellow": HSVRange(
        label="yellow",
        ranges=(((18, 95, 45), (36, 255, 255)),),
    ),
    "green": HSVRange(
        label="green",
        ranges=(((38, 80, 40), (86, 255, 255)),),
    ),
    "blue": HSVRange(
        label="blue",
        ranges=(((95, 90, 45), (132, 255, 255)),),
    ),
}

DEFAULT_LINE_RANGE = HSVRange(
    label="floor_line",
    ranges=(((0, 0, 0), (179, 100, 75)),),
)


@dataclass(frozen=True)
class DetectionResult:
    """Matches patrol_interfaces/msg/VisionDetection field-for-field."""

    detected: bool = False
    detection_type: str = "none"  # none | color | line | qr | apriltag
    label: str = ""
    confidence: float = 0.0
    center_x_norm: float = 0.0  # [-1, +1]; positive = target right of image center
    center_y_norm: float = 0.0  # [-1, +1]; positive = target below image center
    area_ratio: float = 0.0
    bbox_x: int = 0
    bbox_y: int = 0
    bbox_w: int = 0
    bbox_h: int = 0
    image_width: int = 0
    image_height: int = 0
    extra: Dict[str, object] = field(default_factory=dict)


def bgr_to_hsv(bgr: np.ndarray) -> np.ndarray:
    """Convert uint8 BGR image (H, W, 3) to OpenCV-scale HSV (H:0..179, S:0..255, V:0..255)."""
    if bgr.ndim != 3 or bgr.shape[2] != 3:
        raise ValueError(f"Expected (H, W, 3) BGR image, got shape {bgr.shape}")
    if _HAS_CV2:
        return cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)

    arr = bgr.astype(np.float32)
    b = arr[:, :, 0]
    g = arr[:, :, 1]
    r = arr[:, :, 2]

    cmax = np.maximum(np.maximum(r, g), b)
    cmin = np.minimum(np.minimum(r, g), b)
    delta = cmax - cmin

    h = np.zeros_like(cmax)
    nz = delta > 1e-6

    r_mask = nz & (cmax == r)
    g_mask = nz & (cmax == g) & ~r_mask
    b_mask = nz & ~r_mask & ~g_mask

    h[r_mask] = (60.0 * ((g[r_mask] - b[r_mask]) / delta[r_mask])) % 360.0
    h[g_mask] = 60.0 * ((b[g_mask] - r[g_mask]) / delta[g_mask]) + 120.0
    h[b_mask] = 60.0 * ((r[b_mask] - g[b_mask]) / delta[b_mask]) + 240.0

    s = np.zeros_like(cmax)
    v_nz = cmax > 1e-6
    s[v_nz] = (delta[v_nz] / cmax[v_nz]) * 255.0

    hsv = np.empty_like(bgr, dtype=np.uint8)
    hsv[:, :, 0] = np.clip(np.round(h * 0.5), 0, 179).astype(np.uint8)
    hsv[:, :, 1] = np.clip(np.round(s), 0, 255).astype(np.uint8)
    hsv[:, :, 2] = np.clip(np.round(cmax), 0, 255).astype(np.uint8)
    return hsv


def _in_range(hsv: np.ndarray, lower: Tuple[int, int, int], upper: Tuple[int, int, int]) -> np.ndarray:
    if _HAS_CV2:
        return cv2.inRange(hsv, np.array(lower, dtype=np.uint8), np.array(upper, dtype=np.uint8)) > 0
    lo = np.array(lower, dtype=np.uint8)
    hi = np.array(upper, dtype=np.uint8)
    return np.all((hsv >= lo) & (hsv <= hi), axis=2)


def _morph_clean(mask: np.ndarray, kernel_size: int = 3) -> np.ndarray:
    """Apply morphological opening followed by closing to suppress single-pixel noise."""
    if kernel_size <= 1:
        return mask
    if _HAS_CV2:
        kernel = np.ones((kernel_size, kernel_size), dtype=np.uint8)
        m = mask.astype(np.uint8) * 255
        m = cv2.morphologyEx(m, cv2.MORPH_OPEN, kernel)
        m = cv2.morphologyEx(m, cv2.MORPH_CLOSE, kernel)
        return m > 0

    # Pure-NumPy 3x3 binary erosion / dilation fallback (zero external deps)
    def erode(src: np.ndarray) -> np.ndarray:
        padded = np.pad(src, 1, mode="constant", constant_values=False)
        out = np.ones_like(src, dtype=bool)
        for dy in range(3):
            for dx in range(3):
                out &= padded[dy : dy + src.shape[0], dx : dx + src.shape[1]]
        return out

    def dilate(src: np.ndarray) -> np.ndarray:
        padded = np.pad(src, 1, mode="constant", constant_values=False)
        out = np.zeros_like(src, dtype=bool)
        for dy in range(3):
            for dx in range(3):
                out |= padded[dy : dy + src.shape[0], dx : dx + src.shape[1]]
        return out

    opened = dilate(erode(mask))
    return erode(dilate(opened))


def _largest_component_mask(mask: np.ndarray) -> Tuple[np.ndarray, int]:
    """Keep only the largest 4-connected foreground blob (uses OpenCV when available)."""
    if not np.any(mask):
        return mask, 0
    if _HAS_CV2:
        num_labels, labels, stats, _ = cv2.connectedComponentsWithStats(
            mask.astype(np.uint8), connectivity=4
        )
        if num_labels <= 1:
            return np.zeros_like(mask, dtype=bool), 0
        areas = stats[1:, cv2.CC_STAT_AREA]
        best_idx = int(np.argmax(areas)) + 1
        return labels == best_idx, int(stats[best_idx, cv2.CC_STAT_AREA])

    # Pure-Python fallback: if scipy.ndimage is present use fast C labeling, else whole mask
    try:
        from scipy import ndimage  # type: ignore

        labeled, count = ndimage.label(mask)
        if count <= 0:
            return np.zeros_like(mask, dtype=bool), 0
        sizes = ndimage.sum(mask, labeled, index=range(1, count + 1))
        best_idx = int(np.argmax(sizes)) + 1
        comp = labeled == best_idx
        return comp, int(np.count_nonzero(comp))
    except ImportError:
        return mask, int(np.count_nonzero(mask))


class ColorDetector:
    """Adaptive HSV beacon color and floor-line detector."""

    def __init__(
        self,
        color_profiles: Optional[Dict[str, HSVRange]] = None,
        line_range: Optional[HSVRange] = None,
        min_area_ratio: float = 0.0025,
        morph_kernel: int = 3,
    ) -> None:
        self.color_profiles = dict(color_profiles or DEFAULT_COLOR_PROFILES)
        self.line_range = line_range or DEFAULT_LINE_RANGE
        self.min_area_ratio = min_area_ratio
        self.morph_kernel = morph_kernel

    def set_color_hsv(
        self,
        label: str,
        lower: Sequence[int],
        upper: Sequence[int],
    ) -> None:
        """Dynamically override a single HSV threshold (supports ROS 2 runtime param tuning)."""
        lo = (int(lower[0]), int(lower[1]), int(lower[2]))
        hi = (int(upper[0]), int(upper[1]), int(upper[2]))
        self.color_profiles[label] = HSVRange(label=label, ranges=((lo, hi),))

    def set_line_hsv(self, lower: Sequence[int], upper: Sequence[int]) -> None:
        lo = (int(lower[0]), int(lower[1]), int(lower[2]))
        hi = (int(upper[0]), int(upper[1]), int(upper[2]))
        self.line_range = HSVRange(label="floor_line", ranges=((lo, hi),))

    def _extract_result(
        self,
        full_mask: np.ndarray,
        roi_y0: int,
        image_w: int,
        image_h: int,
        detection_type: str,
        label: str,
        min_area_override: Optional[float] = None,
        roi_area: Optional[int] = None,
    ) -> DetectionResult:
        cleaned = _morph_clean(full_mask, kernel_size=self.morph_kernel)
        comp, area = _largest_component_mask(cleaned)
        total_area = float(image_w * image_h)
        area_ratio = area / max(1.0, total_area)
        thresh = self.min_area_ratio if min_area_override is None else min_area_override
        if area <= 0 or area_ratio < thresh:
            return DetectionResult(
                detected=False,
                detection_type="none",
                image_width=image_w,
                image_height=image_h,
            )

        ys, xs = np.nonzero(comp)
        cx = float(np.mean(xs))
        cy = float(np.mean(ys)) + roi_y0

        # Dynamic image dimensions — NEVER hardcoded to 320!
        center_x_norm = float(max(-1.0, min(1.0, (cx - 0.5 * image_w) / (0.5 * image_w))))
        center_y_norm = float(max(-1.0, min(1.0, (cy - 0.5 * image_h) / (0.5 * image_h))))

        x0, x1 = int(np.min(xs)), int(np.max(xs))
        y0, y1 = int(np.min(ys)) + roi_y0, int(np.max(ys)) + roi_y0
        bw = x1 - x0 + 1
        bh = y1 - y0 + 1
        fill_density = area / max(1.0, float(bw * bh))

        norm_ref = float(roi_area if roi_area is not None else total_area)
        size_score = min(1.0, (area / max(1.0, norm_ref)) / 0.05)
        confidence = float(max(0.1, min(1.0, 0.55 * size_score + 0.45 * fill_density)))

        return DetectionResult(
            detected=True,
            detection_type=detection_type,
            label=label,
            confidence=confidence,
            center_x_norm=center_x_norm,
            center_y_norm=center_y_norm,
            area_ratio=float(area_ratio),
            bbox_x=x0,
            bbox_y=y0,
            bbox_w=bw,
            bbox_h=bh,
            image_width=image_w,
            image_height=image_h,
        )

    def detect_color(
        self,
        bgr: np.ndarray,
        label: str,
        roi_top_ratio: float = 0.0,
        roi_bottom_ratio: float = 1.0,
    ) -> DetectionResult:
        """Detect a specific HSV color beacon within the specified vertical ROI."""
        h, w = bgr.shape[:2]
        if label not in self.color_profiles:
            return DetectionResult(detected=False, image_width=w, image_height=h)

        y0 = max(0, min(h - 1, int(round(h * roi_top_ratio))))
        y1 = max(y0 + 1, min(h, int(round(h * roi_bottom_ratio))))
        hsv = bgr_to_hsv(bgr[y0:y1, :, :])

        profile = self.color_profiles[label]
        mask = np.zeros((y1 - y0, w), dtype=bool)
        for lower, upper in profile.ranges:
            mask |= _in_range(hsv, lower, upper)

        return self._extract_result(
            mask,
            roi_y0=y0,
            image_w=w,
            image_h=h,
            detection_type="color",
            label=label,
            roi_area=(y1 - y0) * w,
        )

    def detect_best_color(
        self,
        bgr: np.ndarray,
        target_labels: Optional[Sequence[str]] = None,
        roi_top_ratio: float = 0.0,
        roi_bottom_ratio: float = 1.0,
    ) -> DetectionResult:
        """Evaluate candidate color profiles and return the largest confident detection."""
        h, w = bgr.shape[:2]
        candidates = list(target_labels) if target_labels else list(self.color_profiles.keys())
        best = DetectionResult(detected=False, image_width=w, image_height=h)
        best_score = -1.0
        for lbl in candidates:
            res = self.detect_color(bgr, lbl, roi_top_ratio=roi_top_ratio, roi_bottom_ratio=roi_bottom_ratio)
            if res.detected:
                score = res.area_ratio * res.confidence
                if score > best_score:
                    best_score = score
                    best = res
        return best

    def detect_floor_line(
        self,
        bgr: np.ndarray,
        roi_top_ratio: float = 0.56,
        roi_bottom_ratio: float = 1.0,
        min_area_ratio: float = 0.0008,
    ) -> DetectionResult:
        """Detect dark guide line on floor ROI using dynamic image width."""
        h, w = bgr.shape[:2]
        y0 = max(0, min(h - 1, int(round(h * roi_top_ratio))))
        y1 = max(y0 + 1, min(h, int(round(h * roi_bottom_ratio))))
        hsv = bgr_to_hsv(bgr[y0:y1, :, :])

        mask = np.zeros((y1 - y0, w), dtype=bool)
        for lower, upper in self.line_range.ranges:
            mask |= _in_range(hsv, lower, upper)

        return self._extract_result(
            mask,
            roi_y0=y0,
            image_w=w,
            image_h=h,
            detection_type="line",
            label="floor_line",
            min_area_override=min_area_ratio,
            roi_area=(y1 - y0) * w,
        )

    @staticmethod
    def draw_overlay(bgr: np.ndarray, detection: DetectionResult) -> np.ndarray:
        """Render bbox, centroid crosshair, and center guide onto a copy of bgr."""
        out = bgr.copy()
        h, w = out.shape[:2]
        cx_img = w // 2
        # Vertical center reference line
        out[:, max(0, cx_img) : min(w, cx_img + 1), :] = (255, 255, 0)

        if not detection.detected:
            return out

        x0 = max(0, detection.bbox_x)
        y0 = max(0, detection.bbox_y)
        x1 = min(w - 1, x0 + max(1, detection.bbox_w) - 1)
        y1 = min(h - 1, y0 + max(1, detection.bbox_h) - 1)
        color = (0, 255, 0)

        if _HAS_CV2:
            cv2.rectangle(out, (x0, y0), (x1, y1), color, 2)
            px = int(round((detection.center_x_norm * 0.5 + 0.5) * w))
            py = int(round((detection.center_y_norm * 0.5 + 0.5) * h))
            cv2.circle(out, (px, py), 4, (0, 0, 255), -1)
            cv2.putText(
                out,
                f"{detection.detection_type}:{detection.label} ({detection.confidence:.2f})",
                (x0, max(12, y0 - 4)),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.45,
                color,
                1,
            )
            return out

        # Pure-NumPy rectangle + crosshair fallback
        t = 2
        out[y0 : min(h, y0 + t), x0 : x1 + 1] = color
        out[max(0, y1 - t + 1) : y1 + 1, x0 : x1 + 1] = color
        out[y0 : y1 + 1, x0 : min(w, x0 + t)] = color
        out[y0 : y1 + 1, max(0, x1 - t + 1) : x1 + 1] = color

        px = max(0, min(w - 1, int(round((detection.center_x_norm * 0.5 + 0.5) * w))))
        py = max(0, min(h - 1, int(round((detection.center_y_norm * 0.5 + 0.5) * h))))
        out[max(0, py - 3) : min(h, py + 4), max(0, px - 1) : min(w, px + 2)] = (0, 0, 255)
        out[max(0, py - 1) : min(h, py + 2), max(0, px - 3) : min(w, px + 4)] = (0, 0, 255)
        return out
