# 04 - 实物硬件迁移指南：从仿真到 OriginBot（RDK X5）及通用 `ros2_control` 机器人

> **文档定位**：与 [00_项目总设计_架构与论文依据.md](00_项目总设计_架构与论文依据.md) 完全对齐，手把手指导你把 `patrol_bot` 从 **纯 Python 无头验证（`mode:=mock`） / Gazebo Harmonic 3D 仿真（`mode:=sim`）** 平滑迁移到 **真实 OriginBot（RDK X5）小车（`mode:=real`）**，以及如何通过 `ros2_control` 迁移到任意第三方差速 ROS 2 机器人。
>
> **核心原则**：**上层 SLAM / Nav2 / 视觉识别 / 巡检状态机 0 行改动**，只切换底层 bringup 驱动与硬件 Profile YAML。

---

## 一、三模切换总览（Sim → Real 到底换了什么？）

```mermaid
flowchart LR
    subgraph UPPER["完全不变的上层业务 (0 行改动)"]
        A["patrol_navigation (SLAM / Nav2)"]
        B["patrol_vision (HSV / 巡线 / QR)"]
        C["patrol_core (telemetry / watchdog / patrol_manager)"]
        D["patrol_bringup (bringup.launch.py)"]
    end

    subgraph CONTRACT["统一 ROS 2 契约"]
        T["/cmd_vel (Twist) | /odom | /scan | /imu | /camera/image_raw | /tf | /robot_status"]
    end

    subgraph BACKENDS["可替换底层驱动"]
        M["mode:=mock\n(sim_mock.yaml)\nmock_robot_node"]
        S["mode:=sim\n(sim_gazebo.yaml)\nGazebo Harmonic + ros_gz_bridge"]
        R1["mode:=real\n(real_originbot_x5.yaml)\noriginbot_bringup + hardware_adapter_node"]
        R2["mode:=real\n(real_generic_ros2_control.yaml)\nros2_control + DiffDriveController"]
    end

    UPPER --> CONTRACT
    CONTRACT --> M
    CONTRACT --> S
    CONTRACT --> R1
    CONTRACT --> R2
```

---

## 二、OriginBot（RDK X5）硬件与系统环境准备

依据课程第 8 章文档（《ROS2从仿真到实物机器人》，完整学习笔记位于配套学习归档库）及课程软件归档核实：

### 2.1 SD 卡系统镜像烧写（首次上车）

| 项目 | 课程核实文件 / 规格 |
| :--- | :--- |
| 开发板主控 | D-Robotics RDK X5（Ubuntu 22.04 + **ROS 2 Humble** + `tros.b`） |
| 官方系统镜像 | 课程第 8 章配套软件归档 `originbot_sd_image_x5_v3.0.1.rar`（解压后用 `.img`，本仓库不含大体积镜像） |
| 烧写工具 | `rufus-3.20p.exe`（SD 卡建议 ≥ 16 GB，推荐 32/64 GB） |
| 串口 / SSH 工具 | `MobaXterm_Portable_v25.3.zip` 或 VSCode `Remote - SSH` |

**烧写与首次登录步骤**：
1. 用 Rufus 选择 **SD 卡设备**（切勿误选 U 盘/移动硬盘）与解压后的 `originbot_sd_image_x5_v3.0.1` 镜像，完成烧写并安全弹出。
2. 插卡上电：确认扩展板电源灯亮、RDK X5 **绿灯常亮**、**橙灯闪烁**。
3. **网线直连首次登录**：
   - OriginBot 有线网口默认静态 IP：`192.168.127.10`
   - 电脑有线网卡 IPv4 设为同网段，如 `192.168.127.20` / `255.255.255.0`
   - SSH 登录：`ssh root@192.168.127.10`（默认用户名 `root`，默认密码 `root`）
4. **立刻扩展 SD 卡分区容量**（否则很快报磁盘空间不足！）：
   ```bash
   sudo growpart /dev/mmcblk1 2
   sudo resize2fs /dev/mmcblk1p2
   sudo reboot
   # 重启后确认容量已释放：
   df -h
   ```
5. **配置无线 WiFi**：
   ```bash
   sudo nmcli device wifi rescan
   sudo nmcli device wifi list
   sudo wifi_connect "你的WiFi名" "你的WiFi密码"
   ifconfig wlan0   # 记下无线 IP，例如 192.168.1.9
   ```
   后续即可拔掉网线，无线 SSH 登录 `ssh root@192.168.1.9`。

### 2.2 STM32 底盘控制器固件（选读 / 救砖专用）

> [!NOTE]
> 出厂 OriginBot 已预烧好固件，**正常使用无需重刷**！仅在官方升级固件或底盘通信异常救砖时操作。

- 固件文件：`originbot_controller_firmware_v1.0.6.hex`（课程第 8 章 `软件/` 目录）
- 烧写工具：`FlyMcu.exe`
- 关键安全步骤：
  1. **断开**底盘控制器与 RDK 开发板之间的串口排线；
  2. **务必保持总电源开关关闭**（仅靠 Type-C `Burning` 口供电）；
  3. Type-C 接电脑，在 `FlyMcu` 选择带 `CH340` 的串口，加载 `.hex` 文件点击“开始编程”；
  4. 完成后拔线、**重新接回** RDK 串口通信线再上电测试。

### 2.3 PC 上位机环境与网络要求（关键避坑）

- **PC 端推荐配置**：**Ubuntu 22.04 + ROS 2 Humble**（与 OriginBot RDK X5 保持同一发行版！不要拿 Jazzy 虚拟机直接和 Humble 真车跨机通信）。
- **虚拟机网络**：VMware 必须设为 **桥接模式（Bridged / `vmnet0`）**，严禁使用 NAT（`vmnet8`）或 Host-Only（`vmnet1`），否则 DDS 发现机制无法穿透子网。
- **安装 PC 端依赖与官方 `originbot_desktop`**：
  ```bash
  sudo apt update
  sudo apt install -y \
    python3-colcon-common-extensions git \
    ros-${ROS_DISTRO}-nav2* ros-${ROS_DISTRO}-slam-toolbox \
    ros-${ROS_DISTRO}-xacro ros-${ROS_DISTRO}-teleop-twist-keyboard \
    ros-${ROS_DISTRO}-rmw-cyclonedds-cpp ros-${ROS_DISTRO}-cv-bridge \
    ros-${ROS_DISTRO}-robot-state-publisher ros-${ROS_DISTRO}-joint-state-publisher \
    ros-${ROS_DISTRO}-joint-state-publisher-gui ros-${ROS_DISTRO}-rviz-imu-plugin \
    ros-${ROS_DISTRO}-image-transport ros-${ROS_DISTRO}-image-transport-plugins
  ```
- **域名与安全关机**：
  - 确保 PC 与小车 `ROS_DOMAIN_ID` 一致（默认 `0`）；
  - **每次实验结束严禁直接掰开关断电！** 必须先执行：
    ```bash
    sudo halt
    ```
    等待至少 **5 秒**后再关闭物理电源开关，防止 SD 卡文件系统损坏。

---

## 三、ROS 2 双发行版差异与适配清单（Jazzy 仿真 ↔ Humble 真车）

| 差异项 | ROS 2 Jazzy（Ch1～Ch7 仿真） | ROS 2 Humble（OriginBot RDK X5 真车） | `patrol_bot` 适配措施 |
| :--- | :--- | :--- | :--- |
| **操作系统** | Ubuntu 24.04 | Ubuntu 22.04 | 小车端与 PC 上位机真车调试环境均使用 Ubuntu 22.04 + Humble |
| **Nav2 参数文件** | `nav2_jazzy.yaml`（含 Jazzy 版 `collision_monitor` 等） | `nav2_humble.yaml`（不含 Jazzy 新增 `docking_server`） | `bringup.launch.py` 按 `profile` 自动选用对应 YAML |
| **速度消息类型** | 默认可配 `TwistStamped`（`enable_stamped_cmd_vel`） | 统一使用 unstamped **`geometry_msgs/msg/Twist`** | `nav2_jazzy.yaml` 显式锁定 `enable_stamped_cmd_vel: false`，与真车 100% 互通 |
| **`rosbag2` 存储格式** | 默认 **`mcap`** | 默认 **`sqlite3`** | `rosbag_record.launch.py` 通过 `bag_storage` 参数自适应 |
| **DDS 中间件（图像传输）** | 默认 DDS（本机回环够用） | WiFi 传大图易丢帧/卡顿 | 真车视觉与遥控建议两端统一启用 **`rmw_cyclonedds_cpp` + 绑定真实网卡** |
| **C++ `cv_bridge` 头文件** | `cv_bridge/cv_bridge.hpp` | `cv_bridge/cv_bridge.h` | 本项目业务节点全为 Python `rclpy`，规避 C++ ABI 差异 |
| **AI 深度学习加速** | 无 BPU（用 OpenCV 开源替代） | 可选 `tros.b`（`mono2d_body_detection`） | 主线使用 100% 开源 OpenCV HSV/巡线/QR；`tros.b` 仅作为可选扩展接入 |

### WiFi 图传必配：CycloneDDS 网卡绑定模板

> [!WARNING]
> **小车端和 PC 端必须同时切到 CycloneDDS，且 `<NetworkInterfaceAddress>` 必须填各自的真实网卡名（用 `ifconfig` 查）！** 直接照抄 `ens33` 在 `wlan0` / `enp0s3` 机器上会直接导致收不到任何话题。

```bash
# 小车端（RDK X5 无线网卡通常为 wlan0）
export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>wlan0</NetworkInterfaceAddress></General></Domain></CycloneDDS>'

# PC 端（先运行 ifconfig 查看实际网卡名，例如 ens33 / enp0s3 / wlan0）
export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>请替换为你的真实网卡名</NetworkInterfaceAddress></General></Domain></CycloneDDS>'
```

---

## 四、话题 / 服务 / TF2 / URDF 严格对齐表 & 6 个课程 Bug 修复

### 4.1 统一契约与 OriginBot 真车映射表

| 契约接口 | 类型 | `mock` / `sim`（仿真） | OriginBot RDK X5（`real`） | `hardware_adapter_node` 动作 |
| :--- | :--- | :--- | :--- | :--- |
| `/cmd_vel` | `geometry_msgs/msg/Twist` | `mock_robot_node` / `gz_bridge` | `originbot_base`（直通） | 经 `safety_watchdog_node` 输出，**0 重映射** |
| `/odom` | `nav_msgs/msg/Odometry` | `mock_robot_node` / `gz_bridge` | `originbot_base`（直通） | **0 重映射** |
| `/scan` | `sensor_msgs/msg/LaserScan` | `mock_robot_node` / `gz_bridge` | `ydlidar_ros2_driver` / `kruisee_lidar` | **0 重映射** |
| `/imu` | `sensor_msgs/msg/Imu` | `mock_robot_node` / `gz_bridge` | OriginBot IMU 驱动（`use_imu:=true`） | **0 重映射** |
| `/camera/image_raw` | `sensor_msgs/msg/Image` | `mock_robot_node` / `gz_bridge` | `originbot_bringup/camera.launch.py` | **0 重映射** |
| `/camera/process_image` | `sensor_msgs/msg/Image` | `vision_detector_node` | `vision_detector_node` | 与课程第 11 章一致 |
| `/robot_status` | `patrol_interfaces/msg/RobotStatus` | `mock_robot_sim_node` / `patrol_orchestrator_node` | 原生话题为 `originbot_status`（`OriginbotStatus`: `battery_voltage`, `buzzer_on`, `led_on`） | **订阅 `originbot_status` 转为 `RobotStatus`** |
| `/hardware/set_actuator` | `patrol_interfaces/srv/SetActuator` | 内部模拟状态 | 原生服务为 **`originbot_buzzer`**（`OriginbotBuzzer`: `on` -> `result`）与 **`originbot_led`**（`OriginbotLed`: `on` -> `result`） | **代理调用上述两个原生服务** |
| 关键 TF2 链路 | TF2 | `map -> odom -> base_footprint -> base_link -> laser_link / camera_link / imu_link` | `originbot_base` 发布 `odom -> base_footprint`（`pub_odom:=true`），`robot_state_publisher` 发布其余静态 TF | **100% 一致** |

### 4.2 实测 URDF 尺寸与 6 个课程原版 Bug 修复对照（上真车前必核）

| # | 课程原文件发现的 Bug | 对真车 / 仿真的危害 | `patrol_bot` 修复后状态 |
| :-: | :--- | :--- | :--- |
| 1 | `ch6` `base_urdf/launch/robot.launch.py` 中 `jonit_state_pub` 误启动第二个 `robot_state_publisher` | TF 树缺失轮子关节状态、节点名冲突 | 修正为标准 `joint_state_publisher`（可选 GUI） |
| 2 | `ch7` `trackroad.py` 写死 320px 宽 + RGB `argmax` 找蓝线 | 换分辨率或灯光变化立刻跑偏冲墙 | 改为 HSV + 归一化 ROI + 矩估计 + PD 限幅控制 |
| 3 | `ch7` `with_odom_2d.lua` 文件名写 `with_odom` 但内部 `use_odometry=false`、`use_imu_data=false` | 建图浪费真车轮式里程计与 IMU 约束，转弯易重影 | 显式开启 `use_odometry = true` 并提供 `use_imu_data` 开关 |
| 4 | `originbot_gazebo_harmonic` `ros_gz_bridge_originbot.yaml` 重复 `/clock`（第二条小写 `clock`）、缺 `/imu`、硬编码 `/world/empty/...` | 仿真时钟异常、IMU 不可用、换世界名后无关节状态 | 去重修正 `Clock` 大小写、补齐 `/imu`、对齐 `patrol_office` 世界名 |
| 5 | `base_gazebo.xacro` 中 `<wheel_separation>` 写成 `0.38 m`，而轮子实际 `origin` 与 SolidWorks `originbot.urdf` 仅为 **`0.1078 m`**（`y=±0.0539 m`） | **仿真与真车角速度响应相差约 3.5 倍！** Nav2/PID 参数无法直接迁移 | 严格统一单一常量源：`wheel_separation = 0.1078 m`、`base_footprint -> base_link` `z = 0.05325 m`、`laser_link` `(-0.00940, -0.00079, 0.09900)`、`camera_link` `(0.10946, 0, 0.02416)` |
| 6 | `originbot_nav2.yaml` 中 `amcl` 用 `base_footprint`，costmap/bt 用 `base_link` 且 `robot_radius: 0.22` | 坐标系约定混乱、窄门过不去或膨胀半径过大 | 统一参考系与包络尺寸（`robot_radius: 0.14 m` 按实车标定可微调） |

---

## 五、上车前安全与标定测试（Pre-flight Safety Checklist）

> [!CAUTION]
> **切勿跳过第 1～4 项测试直接地面全速跑 Nav2！** 任何一项极性或超时保护出错都可能撞墙、摔落或拉伤电机。

### 检查 1：架空轮向与遥控极性测试
1. 将 OriginBot 底盘垫高（**双驱动轮完全离地空转**）。
2. 小车端启动底盘：
   ```bash
   ros2 launch originbot_bringup originbot.launch.py use_lidar:=true use_imu:=true use_camera:=true
   ```
   成功标志：控制器蜂鸣器短鸣约 **0.5 秒**。
3. 发送微速正向指令（如 `linear.x = 0.1`），确认**左右两轮均向前转**；发送左转角速度（如 `angular.z = 0.5`），确认**右轮快/正转、左轮慢/反转（俯视逆时针）**。

### 检查 2：激光雷达极性与遮挡方向校验
1. PC 端启动 RViz2（`display_lidar.launch.py` 或 `patrol_description` 视图），`Fixed Frame` 选 `base_link` 或 `laser_link`。
2. 手拿纸板站在**车头正前方 0.5 m**，确认红点出现在 **X 轴正方向（红色坐标箭头前方）**；移至**车身左侧**，确认红点出现在 **Y 轴正方向（绿色箭头一侧）**。
3. 检查 `ros2 topic hz /scan` 频率稳定（通常 5～15 Hz），且无大面积 `inf`/错位遮挡（检查线缆是否挡住雷达）。

### 检查 3：里程计与速度校正系数标定（`correct_factor_vx` / `correct_factor_vth`）
OriginBot 课程默认值为 `correct_factor_vx:=0.898`、`correct_factor_vth:=0.874`（对应 `robot.launch.py` 串口 `ttyS1`），但每台车的轮胎磨损、地面摩擦与载重不同，**首次迁移建议复测**：
1. **直行标定**：地面贴 1.00 m 标记线，让小车慢速直行直至 `/odom` 显示移动 `1.00 m`，量取实际物理距离 `D_actual`：
   ```text
   new_correct_factor_vx = old_factor_vx × (D_actual / 1.00)
   ```
2. **原地旋转标定**：原地慢速转 1 整圈（`2π ≈ 6.283 rad`）或 5 圈取均值，量取实际偏航角 `θ_actual`（相对理论 `θ_odom`）：
   ```text
   new_correct_factor_vth = old_factor_vth × (θ_actual / θ_odom)
   ```
3. 将新系数写入 `patrol_bringup/config/profiles/real_originbot_x5.yaml` 并重启底盘验证，误差控制在 **±3% 以内**后再建图。

### 检查 4：看门狗自动停车与防撞急停测试
1. **0.5 s 指令超时停车（`auto_stop_on:=true`）**：架空状态启动 `safety_watchdog_node`，连续发布 `linear.x=0.15` 后按 `Ctrl+C` 中断发布，确认 **0.5 秒内**轮子立即刹停（`originbot` 底层 `robot.launch.py` 与本项目的 `safety_watchdog_node` 构成双保险）。
2. **前向防撞急停（`min_obstacle_stop_dist:=0.20`）**：将纸板靠近车头前方 **15 cm** 内，同时向 `/cmd_vel_teleop` 发前进指令，确认 `/cmd_vel` 被钳制为 `0.0`，移开纸板后才允许恢复前进。
3. **相机独占释放检查**：若之前运行过 `camera_websoket_display.launch.py` 或 `body_tracking`，必须先 `Ctrl+C` 彻底关闭后再跑 `patrol_vision`，避免报 `Device or resource busy`。

### 检查 5：地面首次低速验证
- 将小车放回宽敞平地（周边 1.5 m 无桌腿/楼梯边缘），手扶或随时准备 `Ctrl+C`，按顺序验证：
  - [ ] `teleop` 遥控顺滑
  - [ ] `slam` 低速绕圈建图无重影并保存 `.pgm/.yaml`
  - [ ] `nav` 先标 `2D Pose Estimate`（确认激光点云与墙面重合）再发近距离 `Nav2 Goal`
  - [ ] `vision` 在当前房间灯光下复核 HSV 阈值并观察 `/camera/process_image`
  - [ ] `patrol` 执行 2 个近距离巡检路点闭环

---

## 六、OriginBot 真车切换启动步骤（`mode:=real`）

1. **小车端终端 1（SSH）— 启动底层硬件驱动**：
   ```bash
   export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
   export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>wlan0</NetworkInterfaceAddress></General></Domain></CycloneDDS>'
   ros2 launch originbot_bringup originbot.launch.py use_camera:=true use_lidar:=true use_imu:=true
   ```
   > 若想启用底盘底层自动刹车，请按需在 `robot.launch.py` 或启动参数中设置 `auto_stop_on:=true`、`correct_factor_vx/vth`。

2. **PC 上位机终端（Ubuntu 22.04 + Humble，已完成 `colcon build` & `source`）— 启动 `patrol_bot`**：
   ```bash
   export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
   export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>你的PC网卡名</NetworkInterfaceAddress></General></Domain></CycloneDDS>'

   # 建图模式（低速遥控逛一圈后用 map_saver_cli 保存地图）
   ros2 launch patrol_bringup bringup.launch.py mode:=real profile:=real_originbot_x5.yaml task:=slam

   # 巡检模式（加载现场建好的地图与路点）
   ros2 launch patrol_bringup bringup.launch.py mode:=real profile:=real_originbot_x5.yaml task:=patrol
   ```

3. **验证关键状态（任意端新终端）**：
   ```bash
   ros2 topic hz /odom /scan /imu /camera/image_raw
   ros2 run tf2_tools view_frames
   ros2 topic echo /robot_status --once
   ros2 service call /hardware/set_actuator patrol_interfaces/srv/SetActuator "{buzzer_on: true, led_on: true}"
   ```

---

## 七、迁移到任意第三方差速机器人（`ros2_control` 标准路径）

如果你后续换用 **TurtleBot、自制 STM32/ESP32/CAN 底盘或商用 AGV**，只需遵循 [ros2_control 官方架构](https://control.ros.org/)（`Controller Manager` + `Resource Manager` + `pluginlib`）完成以下 5 步，**`patrol_navigation` / `patrol_vision` / `patrol_core` 依然 0 行改动**：

- [ ] **1. 实现或选用 `hardware_interface::SystemInterface` 插件**：封装电机编码器读数（`state_interface`: `position`, `velocity`）与速度下发（`command_interface`: `velocity`），通过 `pluginlib` 导出。
- [ ] **2. 替换 `patrol_description/urdf/ros2_control_stub.xacro` 中的参数**：将 `<plugin>` 改为真实厂商驱动库名（可先用 `mock_components/GenericSystem` 做无硬件闭环干跑），更新真实轮径 `wheel_radius`、轮距 `wheel_separation` 与传感器外参（`laser_link`, `camera_link`, `imu_link`）。
- [ ] **3. 配置 `ros2_controllers` YAML**：启动 `joint_state_broadcaster` 与 `diff_drive_controller/DiffDriveController`；确认发布 `/odom`、订阅 `/cmd_vel`（Humble 用 `Twist`，Jazzy 按 Profile 对齐 `use_stamped_vel: false`）。
- [ ] **4. 拷贝并填写 `real_generic_ros2_control.yaml`**：写入新机器人最大线/角速度、雷达/相机驱动节点名、机器人半径 `robot_radius`、`use_sim_time: false`。
- [ ] **5. 完整复跑第五章 Pre-flight Checklist**：架空轮向 → 雷达极性 → 里程计标定 → 看门狗/急停 → 低速地面测试。

---

## 八、常见真车排障速查表

| 现象 | 最可能原因 | 排查与修复命令 |
| :--- | :--- | :--- |
| PC 端 `ros2 topic list` 看不到小车话题 | 虚拟机非桥接 / 不在同一 WiFi / `ROS_DOMAIN_ID` 不同 / 一端未开 CycloneDDS | 检查 VMware 桥接模式、`ping <小车IP>`、`echo $ROS_DOMAIN_ID`、确认两端 `RMW_IMPLEMENTATION` 一致 |
| 图像话题极卡或 `rqt_image_view` 黑屏 | CycloneDDS `<NetworkInterfaceAddress>` 写错或未启用 | `ifconfig` 查真实网卡名，两端重新导出 `CYCLONEDDS_URI` |
| 启动视觉报 `Device or resource busy` | 上一个相机进程（如 `camera_websoket_display`）没关 | 在小车端 `ps aux | grep cam` 并 `Ctrl+C` / 结束残留进程 |
| Nav2 启动后刷屏等待 pose 或小车不动 | 忘记标定 `2D Pose Estimate`，或 Jazzy/Humble `Twist` vs `TwistStamped` 不匹配 | 在 RViz2 标初始位姿；检查 `ros2 topic info /cmd_vel -v` 类型是否均为 `Twist` |
| 建出来的地图重影或墙歪 | 遥控车速/转速太快、忘开 `use_imu:=true`、或玻璃反射穿透 | 降速慢开；确认 `use_imu:=true`；玻璃下沿贴纸胶带 |
| 执行 `map_saver_cli` 超时 | 已提前关掉 SLAM 节点或默认超时太短 | 保持 SLAM 运行，加 `--ros-args -p save_map_timeout:=10000.0` |
| 迁移到 `mode:=real` 后原地打转角度不准 | 仍沿用了错误的轮距或未标定 `correct_factor_vth` | 核对 `wheel_separation`（OriginBot 为 `0.1078 m`）并按检查 3 重测 |
