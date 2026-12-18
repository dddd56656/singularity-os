"""Static contract tests: AST syntax, XML package.xml validity, zero rclpy in core/."""

import ast
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

PKG_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG_ROOT))


class TestContractsAndSyntax(unittest.TestCase):
    def test_all_python_files_parse_cleanly(self) -> None:
        py_files = list(PKG_ROOT.rglob("*.py"))
        self.assertGreater(len(py_files), 10)
        for path in py_files:
            source = path.read_text(encoding="utf-8")
            ast.parse(source, filename=str(path))

    def test_core_subpackage_has_zero_rclpy_imports(self) -> None:
        core_dir = PKG_ROOT / "patrol_core" / "core"
        for path in core_dir.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(alias.name.startswith("rclpy"), f"{path} imports rclpy")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(node.module.startswith("rclpy"), f"{path} imports rclpy")

    def test_package_xml_valid(self) -> None:
        xml_path = PKG_ROOT / "package.xml"
        root = ET.parse(xml_path).getroot()
        self.assertEqual(root.findtext("name"), "patrol_core")
        self.assertEqual(root.findtext("export/build_type"), "ament_python")

    def test_node_modules_import_gracefully_without_ros2(self) -> None:
        for mod_name in (
            "patrol_core.nodes.mock_robot_sim_node",
            "patrol_core.nodes.safety_watchdog_node",
            "patrol_core.nodes.patrol_orchestrator_node",
            "patrol_core.nodes.hardware_adapter_node",
            "patrol_core.nodes.tf_broadcaster_listener_node",
            "patrol_core.nodes.status_monitor_node",
        ):
            __import__(mod_name)


if __name__ == "__main__":
    unittest.main()
