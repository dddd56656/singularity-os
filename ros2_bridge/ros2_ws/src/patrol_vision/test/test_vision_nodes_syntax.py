"""Static contract tests for patrol_vision: AST parse, zero rclpy in core/, package.xml."""

import ast
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

PKG_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG_ROOT))


class TestVisionContracts(unittest.TestCase):
    def test_all_python_files_parse_cleanly(self) -> None:
        py_files = list(PKG_ROOT.rglob("*.py"))
        self.assertGreater(len(py_files), 6)
        for path in py_files:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    def test_core_has_zero_rclpy_imports(self) -> None:
        for path in (PKG_ROOT / "patrol_vision" / "core").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(alias.name.startswith("rclpy"))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(node.module.startswith("rclpy"))

    def test_package_xml_valid(self) -> None:
        root = ET.parse(PKG_ROOT / "package.xml").getroot()
        self.assertEqual(root.findtext("name"), "patrol_vision")
        self.assertEqual(root.findtext("export/build_type"), "ament_python")

    def test_nodes_import_gracefully_without_ros2(self) -> None:
        __import__("patrol_vision.nodes.vision_detector_node")
        __import__("patrol_vision.nodes.visual_servo_node")


if __name__ == "__main__":
    unittest.main()
