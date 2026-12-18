"""QR code (OpenCV QRCodeDetector / zxing-cpp fallback) & optional AprilTag detector."""

from __future__ import annotations

from typing import Dict, List, Optional

import numpy as np

from .color_detector import DetectionResult

try:
    import cv2  # type: ignore

    _HAS_CV2 = True
except ImportError:
    cv2 = None  # type: ignore
    _HAS_CV2 = False

try:
    import zxingcpp  # type: ignore

    _HAS_ZXING = True
except ImportError:
    zxingcpp = None  # type: ignore
    _HAS_ZXING = False

try:
    import pupil_apriltags  # type: ignore

    _HAS_PUPIL_APRILTAG = True
except ImportError:
    pupil_apriltags = None  # type: ignore
    _HAS_PUPIL_APRILTAG = False


class FiducialDetector:
    """Unified QR & optional AprilTag detector with graceful backend fallback."""

    def __init__(self, enable_qr: bool = True, enable_apriltag: bool = True) -> None:
        self.enable_qr = enable_qr
        self.enable_apriltag = enable_apriltag
        self._qr_cv2 = cv2.QRCodeDetector() if (_HAS_CV2 and enable_qr) else None
        self._apriltag_det = None
        if enable_apriltag and _HAS_PUPIL_APRILTAG:
            try:
                self._apriltag_det = pupil_apriltags.Detector(families="tag36h11")
            except Exception:
                self._apriltag_det = None

    @property
    def backends(self) -> Dict[str, bool]:
        return {
            "cv2_qr": self._qr_cv2 is not None,
            "zxing_cpp": _HAS_ZXING and self.enable_qr,
            "apriltag": self._apriltag_det is not None,
        }

    def detect_qr(self, bgr: np.ndarray) -> List[DetectionResult]:
        """Decode QR codes using cv2.QRCodeDetector or zxing-cpp fallback."""
        h, w = bgr.shape[:2]
        if not self.enable_qr:
            return []

        results: List[DetectionResult] = []
        if self._qr_cv2 is not None:
            data, points, _ = self._qr_cv2.detectAndDecode(bgr)
            if data and points is not None and len(points) > 0:
                pts = np.asarray(points, dtype=np.float32).reshape(-1, 2)
                x0, y0 = float(np.min(pts[:, 0])), float(np.min(pts[:, 1]))
                x1, y1 = float(np.max(pts[:, 0])), float(np.max(pts[:, 1]))
                cx = 0.5 * (x0 + x1)
                cy = 0.5 * (y0 + y1)
                bw = max(1, int(round(x1 - x0)))
                bh = max(1, int(round(y1 - y0)))
                results.append(
                    DetectionResult(
                        detected=True,
                        detection_type="qr",
                        label=str(data),
                        confidence=0.95,
                        center_x_norm=float(max(-1.0, min(1.0, (cx - 0.5 * w) / (0.5 * w)))),
                        center_y_norm=float(max(-1.0, min(1.0, (cy - 0.5 * h) / (0.5 * h)))),
                        area_ratio=float((bw * bh) / max(1.0, float(w * h))),
                        bbox_x=max(0, int(round(x0))),
                        bbox_y=max(0, int(round(y0))),
                        bbox_w=bw,
                        bbox_h=bh,
                        image_width=w,
                        image_height=h,
                        extra={"backend": "cv2"},
                    )
                )
                return results

        if _HAS_ZXING:
            rgb = bgr[:, :, ::-1].copy()
            barcodes = zxingcpp.read_barcodes(rgb)
            for bc in barcodes:
                if not bc.text:
                    continue
                pos = bc.position
                xs = [pos.top_left.x, pos.top_right.x, pos.bottom_left.x, pos.bottom_right.x]
                ys = [pos.top_left.y, pos.top_right.y, pos.bottom_left.y, pos.bottom_right.y]
                x0, x1 = min(xs), max(xs)
                y0, y1 = min(ys), max(ys)
                cx = 0.5 * (x0 + x1)
                cy = 0.5 * (y0 + y1)
                bw = max(1, int(round(x1 - x0)))
                bh = max(1, int(round(y1 - y0)))
                results.append(
                    DetectionResult(
                        detected=True,
                        detection_type="qr",
                        label=str(bc.text),
                        confidence=0.92,
                        center_x_norm=float(max(-1.0, min(1.0, (cx - 0.5 * w) / (0.5 * w)))),
                        center_y_norm=float(max(-1.0, min(1.0, (cy - 0.5 * h) / (0.5 * h)))),
                        area_ratio=float((bw * bh) / max(1.0, float(w * h))),
                        bbox_x=max(0, int(round(x0))),
                        bbox_y=max(0, int(round(y0))),
                        bbox_w=bw,
                        bbox_h=bh,
                        image_width=w,
                        image_height=h,
                        extra={"backend": "zxingcpp", "format": str(bc.format)},
                    )
                )
        return results

    def detect_apriltags(self, bgr: np.ndarray) -> List[DetectionResult]:
        """Detect AprilTag36h11 markers if pupil_apriltags is installed."""
        if not self.enable_apriltag or self._apriltag_det is None:
            return []
        h, w = bgr.shape[:2]
        gray = (
            cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
            if _HAS_CV2
            else np.round(0.114 * bgr[:, :, 0] + 0.587 * bgr[:, :, 1] + 0.299 * bgr[:, :, 2]).astype(
                np.uint8
            )
        )
        tags = self._apriltag_det.detect(gray)
        results: List[DetectionResult] = []
        for tag in tags:
            pts = np.asarray(tag.corners, dtype=np.float32)
            x0, y0 = float(np.min(pts[:, 0])), float(np.min(pts[:, 1]))
            x1, y1 = float(np.max(pts[:, 0])), float(np.max(pts[:, 1]))
            cx, cy = float(tag.center[0]), float(tag.center[1])
            bw = max(1, int(round(x1 - x0)))
            bh = max(1, int(round(y1 - y0)))
            results.append(
                DetectionResult(
                    detected=True,
                    detection_type="apriltag",
                    label=f"tag_{tag.tag_id}",
                    confidence=0.95,
                    center_x_norm=float(max(-1.0, min(1.0, (cx - 0.5 * w) / (0.5 * w)))),
                    center_y_norm=float(max(-1.0, min(1.0, (cy - 0.5 * h) / (0.5 * h)))),
                    area_ratio=float((bw * bh) / max(1.0, float(w * h))),
                    bbox_x=max(0, int(round(x0))),
                    bbox_y=max(0, int(round(y0))),
                    bbox_w=bw,
                    bbox_h=bh,
                    image_width=w,
                    image_height=h,
                    extra={"tag_id": int(tag.tag_id)},
                )
            )
        return results

    def detect_best(self, bgr: np.ndarray) -> Optional[DetectionResult]:
        """Return first detected QR or AprilTag fiducial, or None."""
        qrs = self.detect_qr(bgr)
        if qrs:
            return qrs[0]
        tags = self.detect_apriltags(bgr)
        if tags:
            return tags[0]
        return None
