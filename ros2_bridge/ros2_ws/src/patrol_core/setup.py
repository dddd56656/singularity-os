from setuptools import find_packages, setup

package_name = "patrol_core"

setup(
    name=package_name,
    version="0.1.0",
    packages=find_packages(exclude=["test"]),
    data_files=[
        ("share/ament_index/resource_index/packages", ["resource/" + package_name]),
        ("share/" + package_name, ["package.xml"]),
    ],
    install_requires=["setuptools", "numpy"],
    zip_safe=True,
    maintainer="patrol_bot team",
    maintainer_email="dev@patrol-bot.local",
    description="Hardware-agnostic patrol robotics core and ROS 2 adapter nodes.",
    license="Apache-2.0",
    tests_require=["pytest"],
    entry_points={
        "console_scripts": [
            "mock_robot_sim_node = patrol_core.nodes.mock_robot_sim_node:main",
            "safety_watchdog_node = patrol_core.nodes.safety_watchdog_node:main",
            "patrol_orchestrator_node = patrol_core.nodes.patrol_orchestrator_node:main",
            "hardware_adapter_node = patrol_core.nodes.hardware_adapter_node:main",
            "tf_broadcaster_listener_node = patrol_core.nodes.tf_broadcaster_listener_node:main",
            "status_monitor_node = patrol_core.nodes.status_monitor_node:main",
            "demo_mock_loop = patrol_core.demo_mock_loop:main",
        ],
    },
)
