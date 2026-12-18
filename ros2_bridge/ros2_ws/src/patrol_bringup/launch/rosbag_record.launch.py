"""Parameterizable rosbag2 recording launch with dual-distro storage adaptation.

Defaults to 'mcap' on ROS 2 Jazzy and 'sqlite3' on ROS 2 Humble.
"""

from datetime import datetime
import os

from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, ExecuteProcess, OpaqueFunction
from launch.substitutions import LaunchConfiguration


def _launch_record(context, *args, **kwargs):
    storage = LaunchConfiguration('bag_storage').perform(context).strip().lower()
    if not storage:
        ros_distro = os.environ.get('ROS_DISTRO', 'jazzy').strip().lower()
        storage = 'sqlite3' if ros_distro == 'humble' else 'mcap'

    output_dir = LaunchConfiguration('bag_output').perform(context).strip()
    if not output_dir:
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_dir = os.path.join('bags', f'patrol_bag_{ts}')

    include_camera = LaunchConfiguration('include_camera').perform(context).lower() == 'true'
    namespace = LaunchConfiguration('namespace').perform(context).strip().strip('/')

    base_topics = [
        'cmd_vel',
        'odom',
        'scan',
        'imu',
        'tf',
        'tf_static',
        'robot_status',
        'vision/detection',
        'vision/qr_code',
    ]
    if include_camera:
        base_topics.append('camera/image_raw')

    topics = [f'/{namespace}/{t}' if namespace else f'/{t}' for t in base_topics]

    cmd = ['ros2', 'bag', 'record', '-s', storage, '-o', output_dir, *topics]
    return [
        ExecuteProcess(
            cmd=cmd,
            output='screen',
            name='patrol_rosbag_record',
        )
    ]


def generate_launch_description():
    return LaunchDescription([
        DeclareLaunchArgument(
            'bag_storage',
            default_value='',
            description='rosbag2 storage plugin: mcap (Jazzy default) | sqlite3 (Humble default).',
        ),
        DeclareLaunchArgument(
            'bag_output',
            default_value='',
            description='Output bag directory (defaults to bags/patrol_bag_<timestamp>).',
        ),
        DeclareLaunchArgument(
            'include_camera',
            default_value='false',
            description='Also record /camera/image_raw when true (increases bag size significantly).',
        ),
        DeclareLaunchArgument(
            'namespace',
            default_value='',
            description='Optional robot namespace prefix for recorded topics.',
        ),
        OpaqueFunction(function=_launch_record),
    ])
