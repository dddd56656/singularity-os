"""Launch Gazebo Harmonic indoor patrol_office world, spawn patrol_bot, and start ros_gz_bridge."""

import os
import tempfile

from ament_index_python.packages import get_package_share_directory
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, IncludeLaunchDescription, OpaqueFunction
from launch.launch_description_sources import PythonLaunchDescriptionSource
from launch.substitutions import Command, FindExecutable, LaunchConfiguration
from launch_ros.actions import Node
from launch_ros.parameter_descriptions import ParameterValue


def _setup_bridge(context, *args, **kwargs):
    pkg_gazebo = get_package_share_directory('patrol_gazebo')
    template_path = LaunchConfiguration('bridge_config').perform(context)
    robot_name = LaunchConfiguration('robot_name').perform(context)
    world_name = LaunchConfiguration('world_name').perform(context)
    use_sim_time = LaunchConfiguration('use_sim_time').perform(context).lower() == 'true'

    with open(template_path, 'r', encoding='utf-8') as f:
        rendered = f.read()
    rendered = rendered.replace('${ROBOT_NAME}', robot_name).replace('${WORLD_NAME}', world_name)

    fd, temp_cfg = tempfile.mkstemp(prefix='ros_gz_bridge_', suffix='.yaml')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(rendered)

    return [
        Node(
            package='ros_gz_bridge',
            executable='parameter_bridge',
            name='ros_gz_bridge',
            output='screen',
            parameters=[{
                'config_file': temp_cfg,
                'use_sim_time': use_sim_time,
                'qos_overrides./tf_static.publisher.durability': 'transient_local',
            }],
        )
    ]


def _setup_gz_sim(context, *args, **kwargs):
    pkg_ros_gz_sim = get_package_share_directory('ros_gz_sim')
    world_path = LaunchConfiguration('world').perform(context)
    headless = LaunchConfiguration('headless').perform(context).lower() == 'true'
    gz_args = f'-r -s {world_path}' if headless else f'-r {world_path}'

    return [
        IncludeLaunchDescription(
            PythonLaunchDescriptionSource(
                os.path.join(pkg_ros_gz_sim, 'launch', 'gz_sim.launch.py')
            ),
            launch_arguments={'gz_args': gz_args}.items(),
        )
    ]


def generate_launch_description():
    pkg_gazebo = get_package_share_directory('patrol_gazebo')
    pkg_desc = get_package_share_directory('patrol_description')

    default_world = os.path.join(pkg_gazebo, 'worlds', 'patrol_office.sdf')
    default_bridge = os.path.join(pkg_gazebo, 'config', 'ros_gz_bridge_patrol.yaml')
    default_model = os.path.join(pkg_desc, 'urdf', 'patrol_bot.urdf.xacro')

    robot_name = LaunchConfiguration('robot_name')
    use_sim_time = LaunchConfiguration('use_sim_time')
    spawn_x = LaunchConfiguration('x')
    spawn_y = LaunchConfiguration('y')
    spawn_z = LaunchConfiguration('z')
    spawn_yaw = LaunchConfiguration('yaw')

    robot_description = ParameterValue(
        Command([
            FindExecutable(name='xacro'),
            ' ',
            LaunchConfiguration('model'),
            ' mode:=sim',
            ' robot_name:=',
            robot_name,
        ]),
        value_type=str,
    )

    robot_state_publisher_node = Node(
        package='robot_state_publisher',
        executable='robot_state_publisher',
        name='robot_state_publisher',
        output='screen',
        parameters=[{
            'robot_description': robot_description,
            'use_sim_time': use_sim_time,
        }],
    )

    spawn_entity_node = Node(
        package='ros_gz_sim',
        executable='create',
        name='spawn_patrol_bot',
        output='screen',
        arguments=[
            '-name', robot_name,
            '-topic', 'robot_description',
            '-x', spawn_x,
            '-y', spawn_y,
            '-z', spawn_z,
            '-Y', spawn_yaw,
        ],
    )

    return LaunchDescription([
        DeclareLaunchArgument('world', default_value=default_world, description='Path to SDF world file.'),
        DeclareLaunchArgument('world_name', default_value='patrol_office', description='World name for topic templates.'),
        DeclareLaunchArgument('bridge_config', default_value=default_bridge, description='Path to ros_gz_bridge YAML template.'),
        DeclareLaunchArgument('model', default_value=default_model, description='Path to robot Xacro file.'),
        DeclareLaunchArgument('robot_name', default_value='patrol_bot', description='Gazebo entity name.'),
        DeclareLaunchArgument('headless', default_value='false', description='Run Gazebo server-only (-s) when true.'),
        DeclareLaunchArgument('use_sim_time', default_value='true', description='Use Gazebo /clock time.'),
        DeclareLaunchArgument('x', default_value='-3.5', description='Initial spawn X (m).'),
        DeclareLaunchArgument('y', default_value='-2.5', description='Initial spawn Y (m).'),
        DeclareLaunchArgument('z', default_value='0.02', description='Initial spawn Z (m).'),
        DeclareLaunchArgument('yaw', default_value='0.0', description='Initial spawn yaw (rad).'),
        OpaqueFunction(function=_setup_gz_sim),
        robot_state_publisher_node,
        spawn_entity_node,
        OpaqueFunction(function=_setup_bridge),
    ])
