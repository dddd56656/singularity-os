# `ros2_bridge/` — Embodied Robotics Edge Bridge

`singularity-os` 的具身巡检机器人边缘桥接层，整合自 `embodied-patrol-suite` 的 7 包 ROS 2 工作空间（Jazzy / Humble 双发行版兼容）与纯 Python 可选 `rclpy` 遥测签名适配器 [`singularity_ros2_adapter.py`](singularity_ros2_adapter.py)。

上层 SLAM / Nav2 / 视觉识别 / 安全看门狗 / 巡检状态机在三种运行模式间 **0 行代码改动**，仅通过 `bringup.launch.py` 的 `mode:=` 与硬件 Profile YAML 切换底层驱动。

---

## 一、目录结构

```text
ros2_bridge/
├── README.md                          # 本文档（三模切换与签名契约说明）
├── singularity_ros2_adapter.py        # 可选 rclpy 桥接节点 & 纯 Python HMAC-SHA256 签名导出器
├── ros2_ws/                           # 7 包 ROS 2 Jazzy/Humble 工作空间（无构建/缓存产物）
│   ├── run_mock_demo.py               # 无 ROS 2 / 无 GPU 独立闭环演示入口
│   ├── docker/
│   │   ├── Dockerfile                 # 多阶段镜像：test (ros:jazzy-ros-base) / full (Gazebo+Nav2+SLAM)
│   │   └── docker-compose.yml         # 一键编译与联调容器编排
│   └── src/
│       ├── patrol_interfaces/         # 6 个自定义 msg / srv / action (RobotStatus, VisionDetection...)
│       ├── patrol_description/        # 模块化 URDF / Xacro 与 RViz2 配置
│       ├── patrol_core/               # A* 规划、Pure-Pursuit、360° LiDAR、安全看门狗、FSM、6 节点
│       ├── patrol_vision/             # 自适应 HSV 色标、QR/AprilTag 与 PD 视觉伺服
│       ├── patrol_gazebo/             # patrol_office.sdf 10×8m 室内世界与 ros_gz_bridge 配置
│       ├── patrol_navigation/         # Cartographer / slam_toolbox 与 Jazzy/Humble 双版 Nav2 YAML
│       └── patrol_bringup/            # 统一三模 bringup.launch.py、CycloneDDS 与 4 份硬件 Profile
└── project_docs/                      # 00–04 完整架构、教程、验证日志与真车迁移文档（纯相对路径）
    ├── 00_项目总设计_架构与论文依据.md
    ├── 01_环境准备与从零搭建步骤.md
    ├── 02_逐文件代码编写教程.md
    ├── 03_仿真运行与联调验证日志.md
    └── 04_实物硬件迁移指南_OriginBot.md
```

---

## 二、三模切换：`mode:=mock` → `mode:=sim` → `mode:=real`

| 模式 | 默认 Profile YAML | ROS 发行版 | `use_sim_time` | `rosbag2` 存储 | DDS 中间件 | 底层驱动替换 |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **`mode:=mock`** | [`sim_mock.yaml`](ros2_ws/src/patrol_bringup/config/profiles/sim_mock.yaml) | `jazzy` | `true` | `mcap` | `rmw_fastrtps_cpp` | `mock_robot_sim_node`（纯 Python 运动学 + 合成 360° LiDAR / IMU / 相机） |
| **`mode:=sim`** | [`sim_gazebo.yaml`](ros2_ws/src/patrol_bringup/config/profiles/sim_gazebo.yaml) | `jazzy` | `true` | `mcap` | `rmw_fastrtps_cpp` | Gazebo Harmonic (`patrol_office.sdf`) + `ros_gz_bridge` |
| **`mode:=real`** | [`real_originbot_x5.yaml`](ros2_ws/src/patrol_bringup/config/profiles/real_originbot_x5.yaml) | `humble` | `false` | `sqlite3` | `rmw_cyclonedds_cpp` | OriginBot RDK X5 (`originbot_bringup`) + `hardware_adapter_node`（`originbot_status` → `/robot_status`，标定系数 `correct_factor_vx=0.898`, `correct_factor_vth=0.874`） |
| **`mode:=real`**（通用） | [`real_generic_ros2_control.yaml`](ros2_ws/src/patrol_bringup/config/profiles/real_generic_ros2_control.yaml) | `jazzy` | `false` | `mcap` | `rmw_cyclonedds_cpp` | `ros2_control` + `diff_drive_controller`（替换 vendor `SystemInterface` 插件） |

> 统一上层话题契约（三模完全一致）：`/cmd_vel`（unstamped `geometry_msgs/msg/Twist`）、`/odom`、`/scan`、`/imu`、`/camera/image_raw`、`/robot_status`、`/vision/detection` 及 TF 链 `map -> odom -> base_footprint -> base_link -> laser_link / camera_link / imu_link`。

### 1. Mock 无头闭环（`mode:=mock`，无需 ROS 2 / Gazebo / GPU）

```bash
# 方式 A：宿主机纯 Python 直接运行（仅需 numpy）
python ros2_bridge/ros2_ws/run_mock_demo.py
python ros2_bridge/ros2_ws/run_mock_demo.py --json

# 方式 B：在 ROS 2 Jazzy 容器内启动完整 Mock 节点栈
cd ros2_bridge/ros2_ws
docker compose -f docker/docker-compose.yml run --rm patrol_bot_test bash -lc "
  source /opt/ros/jazzy/setup.bash &&
  colcon build --symlink-install &&
  source install/setup.bash &&
  python3 -m pytest src/patrol_core/test src/patrol_vision/test -v &&
  ros2 launch patrol_bringup bringup.launch.py mode:=mock enable_vision:=true enable_nav:=false
"
```

### 2. Gazebo Harmonic 3D 仿真（`mode:=sim`）

需在 Ubuntu 24.04 / WSL2 Ubuntu 24.04 或 `docker/Dockerfile` 的 `target: full` 镜像中执行：

```bash
ros2 launch patrol_bringup bringup.launch.py \
  mode:=sim headless:=false enable_vision:=true enable_nav:=true enable_slam:=false record_bag:=true
```

### 3. OriginBot RDK X5 实物小车迁移（`mode:=real`）

完整步骤、SD 卡镜像、STM32 注意事项与逐车标定流程见 [`project_docs/04_实物硬件迁移指南_OriginBot.md`](project_docs/04_实物硬件迁移指南_OriginBot.md)。核心切换要点：

1. **发行版对齐**：PC 上位机与 RDK X5 均使用 **Ubuntu 22.04 + ROS 2 Humble**（虚拟机网络须设桥接模式），保持 `ROS_DOMAIN_ID` 一致。
2. **绑定 CycloneDDS 真实网卡**（WiFi 图传必配；先用 `ifconfig` 确认网卡名）：

```bash
export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>wlan0</NetworkInterfaceAddress></General></Domain></CycloneDDS>'
```

3. **启动真车栈**（上层节点 0 行改动；安全限速自动收敛至 `0.30 m/s`、前向急停距 `0.22 m`）：

```bash
ros2 launch patrol_bringup bringup.launch.py \
  mode:=real profile:=real_originbot_x5.yaml distro:=humble \
  launch_originbot_driver:=false enable_vision:=true enable_nav:=false record_bag:=true bag_storage:=sqlite3
```

4. **挂载 `singularity-os` 实时桥接节点**：在已 source 的 ROS 2 环境中运行 [`singularity_ros2_adapter.py`](singularity_ros2_adapter.py)，订阅 `/odom`、`/scan`、`/robot_status`、`/vision/detection` 并向 `singularity-os` 推送 HMAC-SHA256 签名遥测与边沿触发告警（急停 / 障碍阻塞 / 低电量 `< 20%` / 视觉检测）。
5. **安全关机**：实验结束须执行 `sudo halt` 等待 ≥ 5 秒后再断电，防止 SD 卡文件系统损坏。

> **通用差速底盘**：改传 `profile:=real_generic_ros2_control.yaml distro:=jazzy` 并将 `ros2_control.hardware_plugin` 替换为厂商 `SystemInterface` 插件即可接入。

---

## 三、`singularity_ros2_adapter.py` 签名与兼容性契约

该适配器默认仅依赖 Python 3.10+ 标准库；`rclpy` 与 `singularity.kernel` 均为可选导入，可在无 ROS 2 的宿主机或独立边缘机上安全运行：

- **订阅话题**：`/odom` (`nav_msgs/msg/Odometry`)、`/scan` (`sensor_msgs/msg/LaserScan`)、`/robot_status` (`patrol_interfaces/msg/RobotStatus`)、`/vision/detection` (`patrol_interfaces/msg/VisionDetection`)。
- **双域兼容载荷**：
  - `telemetry_events`：对齐 `singularity/lakehouse/pipeline.py`（包含 `event_id`、`truck_id`、`event_time`、`speed_kmh`、`fuel_pct`、`corridor_deviation_m`、`lat`、`lon`、`route_id`，以及归一化 `ros2` 子对象）；本地 `patrol_office` 米制坐标 `(x, y)` 按可配置原点锚点（默认 `30.5928, 114.3055`）换算为 WGS84 `lat/lon`。
  - `ros2_report` / `twin_packet`：完整保留 `run_mock_demo.py --json` 原始字段（`overall_pass`、`patrol_mission`、`safety_watchdog`、`visual_servoing`），可直接送入 `singularity/twin/ros2_packet.py` 归一化为 `timeline_events`、`alerts` 与 `incidents`。
- **HMAC-SHA256 签名规范**（与 `singularity/kernel/crypto_auth.py` 及 `patrol_ops_bridge` 完全互通）：
  - 签名原文：`f"{timestamp}.{nonce}.".encode("utf-8") + raw_body`（`raw_body` 为确定性 UTF-8 JSON：`sort_keys=True, separators=(",", ":")`）。
  - 请求头：`X-Timestamp`、`X-Nonce`、`X-Signature`（小写 hex）、`X-Signature-Mode`（`hmac_sha256` 或 `feishu_v2`）、`X-Idempotency-Key`、`X-Delivery-Id`（可选 `traceparent`）。
  - 防重放校验：常量时间 `hmac.compare_digest` + 可配置时间戳偏差窗口（默认 `max_skew_sec=300`）。

### 常用命令

```bash
# 使用环境变量传递密钥（禁止将真实密钥写入仓库或命令行历史）
export SINGULARITY_WEBHOOK_SECRET="replace-with-random-secret"

# 1) 将已有 run_mock_demo.py --json 报告签名导出为 singularity-os Webhook 载荷
python ros2_bridge/singularity_ros2_adapter.py export-mock \
  --input mock_report.json \
  --out signed_packet.json

# 2) 直接运行 run_mock_demo.py 并生成签名载荷（可加 --post-url 推送到在线网关）
python ros2_bridge/singularity_ros2_adapter.py run-mock \
  --out signed_packet.json

# 3) 离线验签
python ros2_bridge/singularity_ros2_adapter.py verify \
  --input signed_packet.json \
  --max-skew-sec 300

# 4) 在已 source 的 ROS 2 环境中启动实时订阅节点
python ros2_bridge/singularity_ros2_adapter.py node \
  --robot-id patrol_bot-01 \
  --webhook-url http://127.0.0.1:8080/api/webhooks/ros2
```

---

## 四、诚实边界与参考文档

- **纯 Python 宿主机边界**：无 ROS 2 / 无 GPU 环境仅运行 `run_mock_demo.py`（确定性 2D 运动学与合成传感器）及 `singularity_ros2_adapter.py` 离线导出/验签；Gazebo Harmonic 3D、SLAM、Nav2、RViz2 需 Ubuntu 24.04 或 Docker `full` 镜像。
- **真车硬件边界**：`mode:=real` 依赖真实 OriginBot RDK X5 硬件、Ubuntu 22.04 + ROS 2 Humble 环境与逐车轮距/速度系数标定。
- **详细文档**：
  - [00_项目总设计_架构与论文依据.md](project_docs/00_项目总设计_架构与论文依据.md)
  - [01_环境准备与从零搭建步骤.md](project_docs/01_环境准备与从零搭建步骤.md)
  - [02_逐文件代码编写教程.md](project_docs/02_逐文件代码编写教程.md)
  - [03_仿真运行与联调验证日志.md](project_docs/03_仿真运行与联调验证日志.md)
  - [04_实物硬件迁移指南_OriginBot.md](project_docs/04_实物硬件迁移指南_OriginBot.md)
