"""Zero-setup standalone runner for the patrol_bot mock closed-loop demo.

Usage (Windows or Linux, zero ROS 2 / Gazebo required):
    python ros2_ws/run_mock_demo.py
    python ros2_ws/run_mock_demo.py --json
"""

from __future__ import annotations

from pathlib import Path
import sys

WS_SRC = Path(__file__).resolve().parent / "src"
for pkg in ("patrol_core", "patrol_vision"):
    pkg_dir = str(WS_SRC / pkg)
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)

from patrol_core.demo_mock_loop import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
