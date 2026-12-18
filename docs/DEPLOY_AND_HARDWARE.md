# 部署与硬件演进路线图：从单机零依赖到 K8s / PXC / GPU / OriginBot X5

> **诚实声明**：本路线图按真实可落地阶段划分，并明确标注每阶段的 **验证级别**——**Stage 0** 为开箱即跑零依赖态；**Stage 1–4** 提供经过语法/模板/离线校验的企业级与算力扩展蓝图（需在具备 Docker / K8s / MSVC / GPU 环境的宿主机上实际拉起）；**Stage 5** 对齐 OriginBot（RDK X5）硬件与 ROS 2 双发行版差异（真车尚未实测，须严格执行上车安全标定）。

---

## 一、六阶段演进全景

```mermaid
flowchart LR
    S0["Stage 0 · 单机零依赖 (Python 3.10+ / SQLite WAL)"]
    S1["Stage 1 · Docker Compose (scale / gpu / lakehouse / pxc Profiles)"]
    S2["Stage 2 · K8s + Helm + Harbor + Jenkins (含 Truth-Gate)"]
    S3["Stage 3 · Rust / PyO3 加速 (infra/rust_ext/)"]
    S4["Stage 4 · GPU 微调量化 (Unsloth QLoRA / GGUF / Ollama)"]
    S5["Stage 5 · ROS 2 具身真车 (Mock -> Jazzy Sim -> OriginBot X5)"]

    S0 --> S1 --> S2
    S1 --> S3
    S1 --> S4
    S0 --> S5
```

| 阶段 | 核心目录 | 依赖硬件/环境 | 当前状态口径 |
| :--- | :--- | :--- | :--- |
| **Stage 0** | `singularity/` | 任意 Windows/Linux/macOS + Python 3.10+ | **开箱即跑，零强制 pip 依赖** |
| **Stage 1** | `infra/docker/`、`infra/sql/`、`infra/*.py` | Docker Engine + Compose v2（推荐 ≥ 16 GB 内存） | **配置蓝图与脚本**（待目标宿主机拉起） |
| **Stage 2** | `infra/k8s/`、`infra/helm/`、`infra/jenkins/`、`infra/harbor_offline_guide.md` | K8s 集群 + Harbor + Jenkins + Helm 3 | **YAML/Helm/Jenkinsfile 模板校验** |
| **Stage 3** | `infra/rust_ext/` | Rust 工具链 + MSVC（Win）或 GCC（Linux）+ `maturin` | **PyO3 扩展桩**（支持 `cargo check --offline`） |
| **Stage 4** | `infra/gpu_finetune/` | NVIDIA GPU（T4/RTX 3090+）+ CUDA + Unsloth | **含 `--dry-run` 预检**（真实训练需 GPU） |
| **Stage 5** | `ros2_bridge/` | Ubuntu 24.04（Jazzy 仿真）/ Ubuntu 22.04 + OriginBot RDK X5（Humble 真车） | **Mock 与适配器可本地跑；真车未实测** |

---

## 二、Stage 0：单机零依赖启动（10 秒验证）

```powershell
# Python 3.10+（推荐 3.11 / 3.12），零强制第三方包
python -m singularity.cli demo --out var/demo_out
python -m singularity.cli serve --port 8787
python -m singularity.cli mcp-stdio
python -m singularity.cli truth-audit --self --strict
python -m singularity.cli bench
```

可选增强包（按需安装，未安装会自动平滑降级）：
- `pypdf`：真实多页 PDF 文本提取与低文本页扫描；
- `numpy`：推荐系统 L2 逻辑回归向量化训练（缺省自动走纯 Python `math` 实现）。

---

## 三、Stage 1：Docker 多阶段构建与 Compose 多服务联调

`infra/docker/` 提供多阶段 `Dockerfile`（`slim` 纯标准库默认镜像 / `full` 可选依赖镜像，非 root UID `10001`）及 `docker-compose.yml`（通过 5 组 Compose `profiles:` 按需启停重型组件，避免单机爆内存）：

```bash
# default：仅启动 singularity-os 核心服务
docker compose -f infra/docker/docker-compose.yml up -d --build

# scale：横向扩展与知识图谱组件（Redis + Celery OCR Worker + Neo4j）
docker compose -f infra/docker/docker-compose.yml --profile scale up -d

# gpu：本地大模型推理（Ollama）
docker compose -f infra/docker/docker-compose.yml --profile gpu up -d

# lakehouse：实时湖仓栈（Kafka KRaft + ClickHouse + Superset）
docker compose -f infra/docker/docker-compose.yml --profile lakehouse up -d

# pxc：3 节点 MySQL PXC 8.0 高可用实验集群
docker compose -f infra/docker/docker-compose.yml --profile pxc up -d
```

配套数据链路资产（均位于 `infra/`）：
- **OLAP / 数仓**：`infra/sql/clickhouse_ddl.sql`、`infra/sql/hive_scd2_example.sql`、`infra/sql/flink_cdc_pipeline.sql`、`infra/spark_streaming_job.py`、`infra/datax_job_example.json`
- **知识图谱导入**：`infra/sql/neo4j_import.cypher`（对接 `KnowledgeEngine` 导出的 Cypher/CSV）
- **异步 OCR 任务**：`infra/celery_worker.py`
- **飞书 / OpenClaw 外部渠道适配**：`infra/feishu_openclaw_adapter.py`（支持 `--check` 签名干跑校验 `traceparent`、`X-Timestamp`、`X-Nonce`、`X-Signature`、`X-Idempotency-Key`）

> **安全提醒**：启动生产或外网暴露环境前，务必通过环境变量或 Secret 注入强随机 JWT 密钥、HMAC Webhook 密钥与数据库口令，**严禁复用示例默认值**。

---

## 四、Stage 2：K8s / Helm / Harbor / Jenkins / PXC 企业私有云交付

### 4.1 目录清单
- **Kubernetes 原生清单（`infra/k8s/`，共 6 份）**：`namespace.yaml`、`configmap.yaml`、`deployment.yaml`（受限 PSS、非 root UID `10001`、`automountServiceAccountToken: false`、`readOnlyRootFilesystem: true`、`capabilities.drop: [ALL]`、startup/readiness/liveness 探针、CPU/内存限额、**零 `kind: Secret`——仅 `secretKeyRef`**）、`service.yaml`、`ingress.yaml`、`hpa.yaml`。
- **Helm v2 Chart（`infra/helm/singularity-chart/`）**：`Chart.yaml`、`values.yaml` 及 `templates/{_helpers.tpl,deployment.yaml,service.yaml}`。
- **Jenkinsfile（`infra/jenkins/Jenkinsfile`）**：6 阶段流水线——**Build → Test → Truth-Gate（`truth-audit` 门禁阻断！）→ Harbor Push → Helm Rollout → Rollback**。
- **离线私有镜像仓**：详见 `infra/harbor_offline_guide.md`（覆盖内网封网环境下镜像打包、Harbor 推送、自签证书分发与国产化 Ubuntu/麒麟系统注意事项）。

### 4.2 部署参考命令

```bash
# 1. 原生 K8s 清单应用（先在 Secret 中注入真实密钥）
kubectl apply -f infra/k8s/

# 2. Helm 渲染检查与发布
helm template singularity infra/helm/singularity-chart/
helm upgrade --install singularity infra/helm/singularity-chart/ \
  --namespace singularity --create-namespace \
  --set image.repository=<harbor-host>/singularity/singularity-os \
  --set image.tag=<git-sha>

# 3. 异常一键回滚
helm rollback singularity --namespace singularity
```

### 4.3 存储层切换至 MySQL PXC / PostgreSQL 与国产化要点
- 将单机 `SingularityDB` 替换为 MySQL PXC 同步多主集群（注意 Galera 对大事务、显式表锁与 `AUTO_INCREMENT` 的限制），`TransactionalOutbox` 的轮询认领逻辑可平滑升级为 `SELECT ... FOR UPDATE SKIP LOCKED`（PostgreSQL / MySQL 8.0+）或 Debezium/Flink CDC 捕获 Binlog。
- 国产化环境（麒麟 V10 / UOS / 达梦 / 人大金仓）：重点核对驱动兼容、字符集 UTF-8、SQL 方言（`UPSERT`、`LIMIT/OFFSET`、JSON 字段）与离线 Harbor 证书信任链。

---

## 五、Stage 3：Rust / `PyO3` 性能加速扩展（可选）

对于 PII 高频正则扫描、大规模 A* 栅格寻路或空间网格查询，可通过 `infra/rust_ext/`（Crate 名 **`singularity_rs`**，可选 `pyo3 = "0.22"`）逐步下沉到 Rust 原生扩展：

```bash
cd infra/rust_ext
# 1. 无链接器时可先做语法与类型检查
cargo check --offline

# 2. 具备 MSVC（Windows）或 build-essential（Linux）后联编安装进 Python 环境
pip install maturin
maturin develop --release
```

> **诚实说明**：Windows 环境若缺少 Visual Studio C++ Build Tools（MSVC linker），仅能完成 `cargo check` 而无法产出 `.pyd` wheel；推荐在 Linux 容器或配置好 MSVC 的构建机上正式联编，并以真实基准压测决定哪些热点值得迁移。

---

## 六、Stage 4：GPU 微调（Unsloth QLoRA）与 Ollama GGUF 离线推理

`infra/gpu_finetune/` 继承自 `pocket-mind-llm-kit` 与 `nexus-agent-os`，提供从显存预估到离线量化的标准脚本：

```bash
# 1. 无 GPU 环境先干跑校验超参配置与数据格式
python infra/gpu_finetune/train_unsloth_qlora.py \
  --config infra/gpu_finetune/qlora_llama32_3b.yaml \
  --dry-run

# 2. 在具备 NVIDIA GPU（建议 T4 16GB / RTX 3090 24GB+）的机器上执行真实 QLoRA 微调
python infra/gpu_finetune/train_unsloth_qlora.py \
  --config infra/gpu_finetune/qlora_llama32_3b.yaml

# 3. 导出 GGUF 量化模型并导入本地 Ollama（参照 Modelfile.example）
bash infra/gpu_finetune/export_gguf_and_ollama.sh
```

完成后，在 `singularity-os` 的 `ModelRouter` 中将后端切为 `ollama`（所有请求依然**强制先过 `PIIScrubber` 脱敏前置**），即可实现完全断网的私有化大模型推理。

---

## 七、Stage 5：ROS 2 具身机器人迁移（`mock` → `sim` → OriginBot RDK X5）

完整 ROS 2 工作空间与文档见 [ros2_bridge/README.md](../ros2_bridge/README.md) 及 `ros2_bridge/project_docs/04_实物硬件迁移指南_OriginBot.md`。

### 7.1 三模无改动切换

| 模式 | 运行环境 | 底层驱动 | 上层业务改动 |
| :--- | :--- | :--- | :---: |
| **`mode:=mock`** | 任意 OS（无需 ROS 2） | `run_mock_demo.py` + `singularity_ros2_adapter.py` | **0 行** |
| **`mode:=sim`** | Ubuntu 24.04 + **ROS 2 Jazzy** + Gazebo Harmonic | `ros_gz_bridge`（`nav2_jazzy.yaml`，锁定 `enable_stamped_cmd_vel: false`） | **0 行** |
| **`mode:=real`** | Ubuntu 22.04 + **ROS 2 Humble** + OriginBot RDK X5 | `originbot_bringup` + `hardware_adapter_node`（`nav2_humble.yaml`） | **0 行** |

### 7.2 ROS 2 双发行版关键避坑（Jazzy ↔ Humble）

1. **禁止拿 Jazzy 虚拟机直接跨机连 Humble 真车**；PC 上位机与 OriginBot RDK X5 保持同发行版（Ubuntu 22.04 + Humble）。
2. **速度消息类型锁定**：`nav2_jazzy.yaml` 显式设 `enable_stamped_cmd_vel: false`，与真车 `geometry_msgs/msg/Twist` 100% 互通。
3. **`rosbag2` 存储自适应**：Jazzy 默认 `mcap`，Humble 默认 `sqlite3`。
4. **WiFi 图传必配 CycloneDDS 并绑定真实网卡**（两端都必须配，且将示例网卡替换为 `ifconfig` 查到的真实名）：
   ```bash
   # 小车端示例（常见 wlan0）
   export RMW_IMPLEMENTATION=rmw_cyclonedds_cpp
   export CYCLONEDDS_URI='<CycloneDDS><Domain><General><NetworkInterfaceAddress>wlan0</NetworkInterfaceAddress></General></Domain></CycloneDDS>'
   ```
5. **虚拟机网络必须用桥接模式（Bridged / `vmnet0`）**，严禁 NAT / Host-Only，且两端 `ROS_DOMAIN_ID` 一致。
6. **真车关机必须先 `sudo halt` 等 5 秒再断电**，避免损坏 SD 卡文件系统。

### 7.3 上车前 5 项安全与标定必检（Pre-flight Checklist）

- [ ] **1. 架空轮向极性测试**：双轮离地，`linear.x > 0` 双轮前转，`angular.z > 0` 俯视逆时针旋转。
- [ ] **2. 激光雷达极性校验**：车头正前 `0.5m` 放纸板确认点云位于 X 轴正方向，无遮挡线缆。
- [ ] **3. 里程计校正系数标定**：实测直行 `1.00m` 与原地旋转角重算 `correct_factor_vx` / `correct_factor_vth`，误差控制在 ±3% 内，同时核对真实轮距 **`0.1078m`**（非课程旧错值 `0.38m`）。
- [ ] **4. 看门狗与急停测试**：中断指令 **0.5 秒内**刹停；车头 `15cm` 内遮挡时前进速度被钳制为 `0.0`（允许后退脱困）。
- [ ] **5. 低速地面验证与适配器回传**：平地遥控 → 低速建图 → `2D Pose Estimate` + 近距导航 → 视觉阈值复核 → 启动 `singularity_ros2_adapter.py`（支持 `export-mock` / `run-mock` / `verify` / `node`）将 HMAC-SHA256 / 飞书 v2 签名报文回传 `singularity-os`。

### 7.4 通用 `ros2_control` 第三方底盘迁移
若更换为 TurtleBot / 自制 STM32 / ESP32 / CAN 差速底盘，只需实现或选用 `hardware_interface::SystemInterface` 插件、更新 URDF `wheel_radius` / `wheel_separation` / 传感器外参与 `DiffDriveController` YAML，并完整复跑上述 5 项安全检查。

---

## 八、自动化 CI/CD 与日常哨兵

- **`.github/workflows/ci.yml`**：覆盖 Python 3.11 / 3.12 单元测试、`python -m singularity.cli demo`、**`truth-audit --strict` 自证伪门禁阻断**、Infra 校验、`helm-lint`，以及可选的 `rust-ext`（`cargo test`）与 `ros2-jazzy-edge`（`ros:jazzy-ros-base`）Job。
- **`.github/workflows/daily_sentinel.yml`**：定时执行 Sentinel 研报抓取/去重/摘要归档与干跑验证。
