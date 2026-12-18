# Multi-stage ROS 2 Jazzy Dockerfile for patrol_bot
#   - target "test": slim CI / unit-test / mock-loop image (ros:jazzy-ros-base)
#   - target "full": full Gazebo Harmonic + Nav2 + SLAM + RViz2 desktop image

FROM ros:jazzy-ros-base AS test

ENV DEBIAN_FRONTEND=noninteractive
ENV ROS_DISTRO=jazzy

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-colcon-common-extensions \
    python3-pytest \
    python3-yaml \
    python3-opencv \
    ros-jazzy-xacro \
    ros-jazzy-joint-state-publisher \
    ros-jazzy-cv-bridge \
    ros-jazzy-rmw-cyclonedds-cpp \
    liburdfdom-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /ros2_ws

RUN echo "source /opt/ros/jazzy/setup.bash" >> /root/.bashrc && \
    echo "[ -f /ros2_ws/install/setup.bash ] && source /ros2_ws/install/setup.bash" >> /root/.bashrc

CMD ["/bin/bash"]

FROM test AS full

RUN apt-get update && apt-get install -y --no-install-recommends \
    ros-jazzy-rviz2 \
    ros-jazzy-joint-state-publisher-gui \
    ros-jazzy-ros-gz \
    ros-jazzy-slam-toolbox \
    ros-jazzy-cartographer-ros \
    ros-jazzy-navigation2 \
    ros-jazzy-nav2-bringup \
    && rm -rf /var/lib/apt/lists/*

CMD ["/bin/bash"]
