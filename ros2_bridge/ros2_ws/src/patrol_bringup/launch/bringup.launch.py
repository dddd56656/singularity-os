"""Unified bringup launch for patrol_bot supporting mode:=mock|sim|real.

Swaps ONLY the bottom driver backend and hardware profile YAML; SLAM, Nav2,
vision perception, safety watchdog, and patrol orchestration remain identical.
"""

import os
import yaml

from ament_index_python.packages import PackageNotFoundError, get_package_share_directory
from launch import LaunchDescription
from launch.actions import (
    DeclareLaunchArgument,
    GroupAction,
    IncludeLaunchDescription,
    LogInfo,
    OpaqueFunction,
)
from launch.launch_description_sources import PythonLaunchDescriptionSource
from launch.substitutions import Command, FindExecutable, LaunchConfiguration
from launch_ros.actions import Node, PushRosNamespace
from launch_ros.parameter_descriptions import ParameterValue


def _resolve_bool(raw_val: str, default_val: bool) -> bool:
    text = raw_val.strip().lower()
    if text in ('true', '1', 'yes'):
        return True
    if text in ('false', '0', 'no'):
        return False
    return default_val


def _setup_bringup(context, *args, **kwargs):
    pkg_bringup = get_package_share_directory('patrol_bringup')
    pkg_desc = get_package_share_directory('patrol_description')
    pkg_gazebo = get_package_share_directory('patrol_gazebo')
    pkg_nav = get_package_share_directory('patrol_navigation')

    mode = LaunchConfiguration('mode').perform(context).strip().lower()
    if mode not in ('mock', 'sim', 'real'):
        raise ValueError(f"Unsupported mode '{mode}'. Expected one of: mock, sim, real.")

    profile_arg = LaunchConfiguration('profile').perform(context).strip()
    if not profile_arg:
        default_profile_map = {
            'mock': 'sim_mock.yaml',
            'sim': 'sim_gazebo.yaml',
            'real': 'real_originbot_x5.yaml',
        }
        profile_path = os.path.join(pkg_bringup, 'config', 'profiles', default_profile_map[mode])
    elif os.path.isabs(profile_arg):
        profile_path = profile_arg
    else:
        profile_path = os.path.join(pkg_bringup, 'config', 'profiles', profile_arg)

    with open(profile_path, 'r', encoding='utf-8') as f:
        profile = yaml.safe_load(f) or {}

    use_sim_time = _resolve_bool(
        LaunchConfiguration('use_sim_time').perform(context),
        bool(profile.get('use_sim_time', mode in ('mock', 'sim'))),
    )
    use_sim_time_str = 'true' if use_sim_time else 'false'

    namespace = LaunchConfiguration('namespace').perform(context).strip().strip('/')
    enable_vision = _resolve_bool(LaunchConfiguration('enable_vision').perform(context), True)
    enable_nav = _resolve_bool(LaunchConfiguration('enable_nav').perform(context), False)
    enable_slam = _resolve_bool(LaunchConfiguration('enable_slam').perform(context), False)
    record_bag = _resolve_bool(LaunchConfiguration('record_bag').perform(context), False)
    headless = _resolve_bool(LaunchConfiguration('headless').perform(context), False)
    use_rviz = _resolve_bool(LaunchConfiguration('use_rviz').perform(context), False)
    launch_originbot_driver = _resolve_bool(
        LaunchConfiguration('launch_originbot_driver').perform(context), False
    )

    distro = LaunchConfiguration('distro').perform(context).strip().lower()
    if not distro:
        distro = str(profile.get('ros_distro', os.environ.get('ROS_DISTRO', 'jazzy'))).strip().lower()

    bag_storage = LaunchConfiguration('bag_storage').perform(context).strip().lower()
    if not bag_storage:
        bag_storage = str(profile.get('bag_storage', 'sqlite3' if distro == 'humble' else 'mcap'))

    bag_output = LaunchConfiguration('bag_output').perform(context).strip()
    slam_backend = LaunchConfiguration('slam_backend').perform(context).strip().lower()
    map_yaml = LaunchConfiguration('map').perform(context).strip()

    robot_cfg = profile.get('robot', {})
    safety_cfg = profile.get('safety', {})
    spawn_cfg = profile.get('spawn', {})

    robot_name = str(robot_cfg.get('name', 'patrol_bot'))
    use_ros2_control = bool(profile.get('use_ros2_control', False))
    urdf_path = os.path.join(pkg_desc, 'urdf', 'patrol_bot.urdf.xacro')
    rviz_path = os.path.join(pkg_desc, 'rviz', 'patrol.rviz')
    waypoints_path = os.path.join(pkg_nav, 'waypoints', 'patrol_route.yaml')

    robot_actions = [
        LogInfo(
            msg=(
                f'[patrol_bringup] mode={mode} profile={os.path.basename(profile_path)} '
                f'distro={distro} use_sim_time={use_sim_time_str} '
                f'namespace={namespace or "<root>"} bag_storage={bag_storage}'
            )
        )
    ]

    # --- Backend layer (only this block changes across mock / sim / real) ---
    if mode == 'mock':
        robot_description = ParameterValue(
            Command([
                FindExecutable(name='xacro'),
                ' ', urdf_path,
                ' mode:=mock',
                ' robot_name:=', robot_name,
            ]),
            value_type=str,
        )
        robot_actions.extend([
            Node(
                package='robot_state_publisher',
                executable='robot_state_publisher',
                name='robot_state_publisher',
                output='screen',
                parameters=[{
                    'robot_description': robot_description,
                    'use_sim_time': use_sim_time,
                }],
            ),
            Node(
                package='patrol_core',
                executable='mock_robot_sim_node',
                name='mock_robot_sim_node',
                output='screen',
                parameters=[{
                    'use_sim_time': use_sim_time,
                    'publish_clock': use_sim_time,
                    'expose_actuator_service': False,
                    'wheel_separation': float(robot_cfg.get('wheel_separation', 0.1078)),
                    'wheel_radius': float(robot_cfg.get('wheel_radius', 0.03425)),
                    'correct_factor_vx': float(robot_cfg.get('correct_factor_vx', 1.0)),
                    'correct_factor_vth': float(robot_cfg.get('correct_factor_vth', 1.0)),
                    'spawn_x': float(spawn_cfg.get('x', -3.5)),
                    'spawn_y': float(spawn_cfg.get('y', -2.5)),
                    'spawn_yaw': float(spawn_cfg.get('yaw', 0.0)),
                }],
            ),
        ])
    elif mode == 'sim':
        robot_actions.append(
            IncludeLaunchDescription(
                PythonLaunchDescriptionSource(
                    os.path.join(pkg_gazebo, 'launch', 'gazebo.launch.py')
                ),
                launch_arguments={
                    'robot_name': robot_name,
                    'headless': 'true' if headless else 'false',
                    'use_sim_time': use_sim_time_str,
                    'x': str(spawn_cfg.get('x', -3.5)),
                    'y': str(spawn_cfg.get('y', -2.5)),
                    'z': str(spawn_cfg.get('z', 0.02)),
                    'yaw': str(spawn_cfg.get('yaw', 0.0)),
                }.items(),
            )
        )
    else:  # mode == 'real'
        robot_description = ParameterValue(
            Command([
                FindExecutable(name='xacro'),
                ' ', urdf_path,
                ' mode:=real',
                ' use_ros2_control:=', 'true' if use_ros2_control else 'false',
                ' robot_name:=', robot_name,
            ]),
            value_type=str,
        )
        robot_actions.append(
            Node(
                package='robot_state_publisher',
                executable='robot_state_publisher',
                name='robot_state_publisher',
                output='screen',
                parameters=[{
                    'robot_description': robot_description,
                    'use_sim_time': use_sim_time,
                }],
            )
        )
        if launch_originbot_driver and not use_ros2_control:
            try:
                pkg_ob = get_package_share_directory('originbot_bringup')
                ob_cfg = profile.get('originbot_driver', {})
                robot_actions.append(
                    IncludeLaunchDescription(
                        PythonLaunchDescriptionSource(
                            os.path.join(pkg_ob, 'launch', ob_cfg.get('launch_file', 'originbot.launch.py'))
                        ),
                        launch_arguments={
                            'use_lidar': str(ob_cfg.get('use_lidar', True)).lower(),
                            'use_imu': str(ob_cfg.get('use_imu', True)).lower(),
                            'use_camera': str(ob_cfg.get('use_camera', True)).lower(),
                        }.items(),
                    )
                )
            except PackageNotFoundError:
                robot_actions.append(
                    LogInfo(
                        msg=(
                            '[patrol_bringup] originbot_bringup not found locally; '
                            'assuming OriginBot driver is already running on the RDK X5 robot.'
                        )
                    )
                )
        else:
            robot_actions.append(
                LogInfo(
                    msg=(
                        '[patrol_bringup] mode:=real active. Ensure robot driver '
                        '(originbot_bringup or ros2_control controller_manager) is running '
                        'with CycloneDDS and matching ROS_DOMAIN_ID.'
                    )
                )
            )

    # --- Shared upper stack (identical across mock / sim / real) ---
    robot_actions.extend([
        Node(
            package='patrol_core',
            executable='safety_watchdog_node',
            name='safety_watchdog_node',
            output='screen',
            parameters=[{
                'use_sim_time': use_sim_time,
                'max_linear_vel': float(safety_cfg.get('max_linear_vel', 0.35)),
                'max_angular_vel': float(safety_cfg.get('max_angular_vel', 1.20)),
                'auto_stop_on': bool(safety_cfg.get('auto_stop_on', True)),
                'auto_stop_timeout_sec': float(safety_cfg.get('auto_stop_timeout_sec', 0.5)),
                'min_obstacle_stop_dist': float(safety_cfg.get('min_obstacle_stop_dist', 0.20)),
            }],
        ),
        Node(
            package='patrol_core',
            executable='hardware_adapter_node',
            name='hardware_adapter_node',
            output='screen',
            parameters=[{
                'use_sim_time': use_sim_time,
                'mode': mode,
                'publish_status': False,
            }],
        ),
        Node(
            package='patrol_core',
            executable='patrol_orchestrator_node',
            name='patrol_orchestrator_node',
            output='screen',
            parameters=[{
                'use_sim_time': use_sim_time,
                'mode': mode,
                'waypoints_file': waypoints_path,
            }],
        ),
        Node(
            package='patrol_core',
            executable='tf_broadcaster_listener_node',
            name='tf_broadcaster_listener_node',
            output='screen',
            parameters=[{'use_sim_time': use_sim_time}],
        ),
        Node(
            package='patrol_core',
            executable='status_monitor_node',
            name='status_monitor_node',
            output='screen',
            parameters=[{'use_sim_time': use_sim_time}],
        ),
    ])

    if enable_vision:
        robot_actions.extend([
            Node(
                package='patrol_vision',
                executable='vision_detector_node',
                name='vision_detector_node',
                output='screen',
                parameters=[{'use_sim_time': use_sim_time}],
            ),
            Node(
                package='patrol_vision',
                executable='visual_servo_node',
                name='visual_servo_node',
                output='screen',
                parameters=[{'use_sim_time': use_sim_time}],
            ),
        ])

    if enable_slam:
        robot_actions.append(
            IncludeLaunchDescription(
                PythonLaunchDescriptionSource(
                    os.path.join(pkg_nav, 'launch', 'slam.launch.py')
                ),
                launch_arguments={
                    'slam_backend': slam_backend,
                    'use_sim_time': use_sim_time_str,
                }.items(),
            )
        )

    external_actions = []

    if enable_nav:
        # Keep nav2.launch.py outside PushRosNamespace because nav2_bringup
        # applies its own namespace scoping and RewrittenYaml root_key.
        external_actions.append(
            IncludeLaunchDescription(
                PythonLaunchDescriptionSource(
                    os.path.join(pkg_nav, 'launch', 'nav2.launch.py')
                ),
                launch_arguments={
                    'distro': distro,
                    'map': map_yaml,
                    'use_sim_time': use_sim_time_str,
                    'namespace': namespace,
                }.items(),
            )
        )

    if use_rviz:
        external_actions.append(
            Node(
                package='rviz2',
                executable='rviz2',
                name='rviz2',
                output='screen',
                arguments=['-d', rviz_path],
                parameters=[{'use_sim_time': use_sim_time}],
            )
        )

    if record_bag:
        external_actions.append(
            IncludeLaunchDescription(
                PythonLaunchDescriptionSource(
                    os.path.join(pkg_bringup, 'launch', 'rosbag_record.launch.py')
                ),
                launch_arguments={
                    'bag_storage': bag_storage,
                    'bag_output': bag_output,
                    'namespace': namespace,
                }.items(),
            )
        )

    if namespace:
        return [GroupAction([PushRosNamespace(namespace), *robot_actions]), *external_actions]
    return [*robot_actions, *external_actions]


def generate_launch_description():
    return LaunchDescription([
        DeclareLaunchArgument('mode', default_value='mock', description='Execution backend: mock | sim | real.'),
        DeclareLaunchArgument('profile', default_value='', description='Optional hardware profile YAML filename or path.'),
        DeclareLaunchArgument('use_sim_time', default_value='', description='Override profile use_sim_time (true|false).'),
        DeclareLaunchArgument('namespace', default_value='', description='Optional robot namespace (e.g., robot1).'),
        DeclareLaunchArgument('enable_vision', default_value='true', description='Start vision detector and visual servo nodes.'),
        DeclareLaunchArgument('enable_nav', default_value='false', description='Start Nav2 stack.'),
        DeclareLaunchArgument('enable_slam', default_value='false', description='Start SLAM stack.'),
        DeclareLaunchArgument('slam_backend', default_value='toolbox', description='SLAM backend: toolbox | cartographer.'),
        DeclareLaunchArgument('map', default_value='', description='Path to map YAML file when enable_nav:=true.'),
        DeclareLaunchArgument('distro', default_value='', description='ROS 2 Nav2 profile override: jazzy | humble.'),
        DeclareLaunchArgument('headless', default_value='false', description='Run Gazebo headless (-s) when mode:=sim.'),
        DeclareLaunchArgument('use_rviz', default_value='false', description='Start RViz2 with patrol.rviz.'),
        DeclareLaunchArgument('record_bag', default_value='false', description='Record patrol topics via rosbag2.'),
        DeclareLaunchArgument('bag_storage', default_value='', description='rosbag2 storage: mcap | sqlite3.'),
        DeclareLaunchArgument('bag_output', default_value='', description='Output directory for rosbag2.'),
        DeclareLaunchArgument('launch_originbot_driver', default_value='false', description='Locally include originbot_bringup in real mode.'),
        OpaqueFunction(function=_setup_bringup),
    ])
