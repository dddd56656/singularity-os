"""Dual-distro Nav2 launch (Jazzy or Humble) routing output to /cmd_vel_nav for watchdog arbitration."""

import os

from ament_index_python.packages import get_package_share_directory
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, GroupAction, IncludeLaunchDescription, OpaqueFunction, SetEnvironmentVariable
from launch.launch_description_sources import PythonLaunchDescriptionSource
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import SetRemap
from nav2_common.launch import RewrittenYaml


def _launch_nav2(context, *args, **kwargs):
    pkg_nav = get_package_share_directory('patrol_navigation')
    pkg_nav2_bringup = get_package_share_directory('nav2_bringup')

    distro = LaunchConfiguration('distro').perform(context).strip().lower()
    if not distro:
        distro = os.environ.get('ROS_DISTRO', 'jazzy').strip().lower()

    params_override = LaunchConfiguration('params_file').perform(context).strip()
    if params_override:
        params_file = params_override
    elif distro == 'humble':
        params_file = os.path.join(pkg_nav, 'nav2', 'nav2_humble.yaml')
    else:
        params_file = os.path.join(pkg_nav, 'nav2', 'nav2_jazzy.yaml')

    use_sim_time = LaunchConfiguration('use_sim_time').perform(context)
    autostart = LaunchConfiguration('autostart').perform(context)
    namespace = LaunchConfiguration('namespace').perform(context)
    map_yaml = LaunchConfiguration('map').perform(context)
    cmd_vel_topic = LaunchConfiguration('cmd_vel_topic').perform(context)

    configured_params = RewrittenYaml(
        source_file=params_file,
        root_key=namespace,
        param_rewrites={'use_sim_time': use_sim_time},
        convert_types=True,
    )

    if distro == 'humble':
        # Humble velocity_smoother outputs 'cmd_vel' (via nav2_bringup remap).
        # Route it into safety_watchdog_node's /cmd_vel_nav input.
        nav2_remaps = [SetRemap(src='cmd_vel', dst=cmd_vel_topic)]
    else:
        # Jazzy collision_monitor outputs distinct 'cmd_vel_nav_out' to avoid
        # colliding with nav2_bringup's internal controller->smoother relay.
        nav2_remaps = [SetRemap(src='cmd_vel_nav_out', dst=cmd_vel_topic)]

    actions = [
        GroupAction([
            *nav2_remaps,
            IncludeLaunchDescription(
                PythonLaunchDescriptionSource(
                    os.path.join(pkg_nav2_bringup, 'launch', 'bringup_launch.py')
                ),
                launch_arguments={
                    'namespace': namespace,
                    'use_namespace': 'true' if namespace else 'false',
                    'slam': 'False',
                    'map': map_yaml,
                    'use_sim_time': use_sim_time,
                    'params_file': configured_params,
                    'autostart': autostart,
                    'use_composition': 'False',
                }.items(),
            ),
        ])
    ]
    return actions


def generate_launch_description():
    return LaunchDescription([
        SetEnvironmentVariable('RCUTILS_LOGGING_BUFFERED_STREAM', '1'),
        DeclareLaunchArgument(
            'distro',
            default_value='',
            description='Nav2 parameter profile: jazzy | humble (defaults to $ROS_DISTRO or jazzy).',
        ),
        DeclareLaunchArgument(
            'map',
            default_value='',
            description='Absolute path to map YAML file (e.g., patrol_office.yaml).',
        ),
        DeclareLaunchArgument(
            'params_file',
            default_value='',
            description='Optional override Nav2 YAML parameter file path.',
        ),
        DeclareLaunchArgument(
            'cmd_vel_topic',
            default_value='/cmd_vel_nav',
            description='Output velocity topic routed into safety_watchdog_node.',
        ),
        DeclareLaunchArgument(
            'use_sim_time',
            default_value='true',
            description='Use simulation clock when true.',
        ),
        DeclareLaunchArgument(
            'autostart',
            default_value='true',
            description='Automatically start Nav2 lifecycle nodes.',
        ),
        DeclareLaunchArgument(
            'namespace',
            default_value='',
            description='Optional robot namespace for multi-robot deployment.',
        ),
        OpaqueFunction(function=_launch_nav2),
    ])
