"""SLAM launch supporting slam_toolbox (default) and Cartographer 2D backends."""

import os

from ament_index_python.packages import get_package_share_directory
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, IncludeLaunchDescription, OpaqueFunction
from launch.launch_description_sources import PythonLaunchDescriptionSource
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node


def _launch_slam(context, *args, **kwargs):
    pkg_nav = get_package_share_directory('patrol_navigation')
    backend = LaunchConfiguration('slam_backend').perform(context).strip().lower()
    use_sim_time = LaunchConfiguration('use_sim_time').perform(context).lower() == 'true'
    resolution = LaunchConfiguration('resolution').perform(context)
    publish_period = LaunchConfiguration('publish_period_sec').perform(context)

    if backend == 'cartographer':
        carto_dir = os.path.join(pkg_nav, 'cartographer')
        return [
            Node(
                package='cartographer_ros',
                executable='cartographer_node',
                name='cartographer_node',
                output='screen',
                parameters=[{'use_sim_time': use_sim_time}],
                arguments=[
                    '-configuration_directory', carto_dir,
                    '-configuration_basename', 'patrol_2d.lua',
                ],
                remappings=[
                    ('scan', 'scan'),
                    ('odom', 'odom'),
                    ('imu', 'imu'),
                ],
            ),
            Node(
                package='cartographer_ros',
                executable='cartographer_occupancy_grid_node',
                name='cartographer_occupancy_grid_node',
                output='screen',
                parameters=[{'use_sim_time': use_sim_time}],
                arguments=[
                    '-resolution', resolution,
                    '-publish_period_sec', publish_period,
                ],
            ),
        ]

    # Default: slam_toolbox online_async
    pkg_toolbox = get_package_share_directory('slam_toolbox')
    params_file = os.path.join(pkg_nav, 'slam_toolbox', 'mapper_params_online_async.yaml')
    return [
        IncludeLaunchDescription(
            PythonLaunchDescriptionSource(
                os.path.join(pkg_toolbox, 'launch', 'online_async_launch.py')
            ),
            launch_arguments={
                'slam_params_file': params_file,
                'use_sim_time': 'true' if use_sim_time else 'false',
            }.items(),
        )
    ]


def generate_launch_description():
    return LaunchDescription([
        DeclareLaunchArgument(
            'slam_backend',
            default_value='toolbox',
            description='SLAM backend: toolbox (slam_toolbox) | cartographer.',
        ),
        DeclareLaunchArgument(
            'use_sim_time',
            default_value='true',
            description='Use simulation clock when true.',
        ),
        DeclareLaunchArgument(
            'resolution',
            default_value='0.05',
            description='Occupancy grid resolution (m/cell) for Cartographer.',
        ),
        DeclareLaunchArgument(
            'publish_period_sec',
            default_value='1.0',
            description='Occupancy grid publish period (s) for Cartographer.',
        ),
        OpaqueFunction(function=_launch_slam),
    ])
