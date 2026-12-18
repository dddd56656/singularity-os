from glob import glob
import os

from setuptools import find_packages, setup

package_name = "patrol_vision"

setup(
    name=package_name,
    version="0.1.0",
    packages=find_packages(exclude=["test"]),
    data_files=[
        ("share/ament_index/resource_index/packages", ["resource/" + package_name]),
        ("share/" + package_name, ["package.xml"]),
        (os.path.join("share", package_name, "config"), glob("config/*.yaml")),
    ],
    install_requires=["setuptools", "numpy"],
    zip_safe=True,
    maintainer="patrol_bot team",
    maintainer_email="dev@patrol-bot.local",
    description="Adaptive HSV color/line detection, QR/AprilTag fiducials, and PD visual servoing.",
    license="Apache-2.0",
    tests_require=["pytest"],
    entry_points={
        "console_scripts": [
            "vision_detector_node = patrol_vision.nodes.vision_detector_node:main",
            "visual_servo_node = patrol_vision.nodes.visual_servo_node:main",
        ],
    },
)
