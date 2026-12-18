# `singularity-os` · 一统·Singularity OS：反幻觉具身自治中枢

> **一句话定位**：把苏炜炜过往分散的 **18+ 项工程经历与 ROS 2 具身实战**，经过 **18 → 8 → 3 → 2 → 1** 五阶蒸馏重构，最终收敛为 **1 套纯 Python 3.10+ 零强制依赖、单库 SQLite WAL、内置 SHA-256 自证伪证据门禁的端到端具身自治操作系统**。
>
> **核心信条**：**不吹 PB 级、不吹金融级、不拿幻觉糊弄人**——所有核心闭环均可单机 10 秒复现，每一条输出、告警、复盘报告与 `.pptx` 都可经过 **6 大阻断门禁 + SHA-256 哈希链** 自检自证；单机仿真与分布式集群/真车硬件的边界全部白纸黑字标明。

---

## 一、终极收敛：18 → 8 → 3 → 2 → 1 全景进化

> **数量口径透明说明**：原版简历共包含 **5 大模块 20 项零散经历**（外加 **1 项 ROS 2 系统课 Ch1–Ch11 实战**，常统称为“18+ 杂项”）；**Layer 3** 的三大纯金底座（`aiops-trust-kernel`、`doc-forge-verifier`、`ai-eval-arena`）作为共享内核与门禁被完整吸收进两大创意核及最终 **`singularity-os`**。零遗失逐项追溯请见 [docs/EVOLUTION_MAP.md](./docs/EVOLUTION_MAP.md)。

| 演进阶段 | 规模 | 代表产物 | 核心跃迁 |
| :--- | :---: | :--- | :--- |
| **Stage 0 · 原始素材** | **18+（实为 20 + 1）** | 原版简历 5 模块（CI/CD、PXC、燃气、GIS、SSO、电商、知远、教育、物流、推荐、数仓、Pocket-Mind、ChatPPT、LanguageMentor、Sentinel、客服 RAG、Med-Claw、Agent-Builder、OmniDocs、24h 数字员工）+ ROS 2 课程 | 零散脚本、半成品原型、部分“拍脑袋”目标与未经核验的描述 |
| **Layer 1 · 原子验证仓** | **8 仓** | `patrol-bot-ros2`、`omnidocs-pipeline`、`agent-flow-engine`、`github-sentinel-agent`、`language-mentor-rag`、`pocket-mind-llm-kit`、`realtime-lakehouse-lab`、`cloud-infra-sso-blueprint` | 拆解去伪、零泄漏重构、8/8 已 `PUBLIC` 上线 GitHub |
| **Layer 2 · 三大旗舰平台** | **3 仓** | `nexus-agent-os` v2.0、`ops-lakehouse-platform` v2.0、`embodied-patrol-suite` v1.0 | 跨模块合体打通端到端数据流、协议标准化（MCP / OpenAPI 3.1 / Prometheus / Jazzy） |
| **Layer 3.5 · 两大原创王炸**（底层吸收 3 个 L3 复用底座） | **2 核**（+ 3 底座） | **`autopilot-twin`**（数字孪生自治值班员）+ **`truth-harness`**（反幻觉 AI 交付质检台）<br>*(底座：`aiops-trust-kernel`、`doc-forge-verifier`、`ai-eval-arena`)* | 从“功能拼装”升维到“反事实混沌自治 + SHA-256 自证伪门禁” |
| **Final · 一统操作系统** | **1 体** | **`singularity-os`**（本仓库） | **单一 `SingularityDB` WAL 库 + 单一 `SingularityContext` + 统一 6 标签零 CDN 控制台 + 14 工具 MCP + ROS 2 边缘桥 + 企业级 Infra 蓝图** |

### 1.1 系统全景架构图

```mermaid
flowchart TB
    subgraph KERNEL["Shared Zero-Dependency Kernel (singularity/kernel/)"]
        DB["SingularityDB (单一 WAL SQLite 状态库)"]
        AUTH["crypto_auth (JWT/RBAC/Refresh/HMAC)"]
        PII["pii_guard (7+ 类脱敏与安全 Vault)"]
        OUTBOX["outbox (事务 Outbox / 幂等 / DLQ / 独立审计)"]
        RES["resilience (令牌桶 / 熔断 / 舱壁 / 退避)"]
        TEL["telemetry (W3C traceparent / Prometheus)"]
        SCD2["scd2 (拉链表 as_of 回溯与完整性审计)"]
        LEDGER["ledger (SHA-256 哈希链证据账本)"]
    end

    subgraph DOMAINS["四大核心自治域"]
        TWIN["Twin 混沌数字孪生 (singularity/twin/) · 10x8m A* / 8 故障 / 反事实回放"]
        LAKE["Lakehouse 实时湖仓 (singularity/lakehouse/) · GIS / 告警 / 20 线程 Saga / LR 推荐"]
        BRAIN["Brain AI 大脑 (singularity/brain/) · PII 路由 / KG-RAG / ReAct / DAG / PPTX"]
        TRUTH["Truth 自证伪质检 (singularity/truth/) · 6 门禁 / self_certify / 离线报告站"]
    end

    subgraph INTERFACES["统一协议与交互入口"]
        MCP["MCP stdio (14 工具, BOM 安全) + OpenAPI 3.1.0 (singularity/mcp/)"]
        WEB["HTTP 网关 + 零 CDN 6 标签控制台 (singularity/web/ + static/)"]
    end

    subgraph EDGE_INFRA["物理边缘与企业级扩展蓝图"]
        ROS2["ROS 2 Edge Bridge (ros2_bridge/) · 7 包 + HMAC 适配器 (mock/sim/real)"]
        INFRA["Infra 与扩展蓝图 (infra/ + .github/) · Docker / K8s / PXC / PyO3 / Unsloth"]
    end

    KERNEL --> TWIN
    KERNEL --> LAKE
    KERNEL --> BRAIN
    KERNEL --> TRUTH

    TWIN <--> LAKE
    LAKE <--> BRAIN
    TWIN <--> BRAIN
    TWIN & LAKE & BRAIN --> TRUTH

    TWIN & LAKE & BRAIN & TRUTH --> MCP
    TWIN & LAKE & BRAIN & TRUTH --> WEB

    ROS2 -->|"HMAC-SHA256 Telemetry / Vision"| WEB
    ROS2 -->|"run_mock_demo JSON"| TWIN
    INFRA -.->|"容器化 / 集群 / 加速 / 微调扩展路径"| WEB
```

---

## 二、核心能力矩阵（八大模块一览）

| 模块路径 | 核心职责 | 关键工程特性 |
| :--- | :--- | :--- |
| `singularity/kernel/` | **零依赖可信运行时内核** | 单一 WAL SQLite **36 表**（`ALL_TABLES`）、HS256 JWT（拒 `alg=none`、重放吊销家族）、7 角色多租户 RBAC、7 类 PII/密钥脱敏、事务 Outbox + 幂等键 + DLQ、熔断/限流、W3C Trace、SCD2 审计、SHA-256 证据链（含 `NaN`/删行检测） |
| `singularity/twin/` | **物理数字孪生与混沌引擎** | 对齐 `patrol_bot` 的 `10×8m` `patrol_office` 地图、射线法地理围栏、栅格膨胀 A* 避障、**8 类复合混沌故障**、关护栏反事实对比回放、ROS 2 报文归一化 |
| `singularity/lakehouse/` | **实时湖仓、GIS、Saga 与推荐** | `UniformGridSpatialIndex` 空间索引 + GeoJSON、遥测告警原子联动 Outbox/SCD2/订单乐观锁、**20 线程抢 5 库存零超卖 Saga**、无泄漏 LOO + L2 LR 排序 |
| `singularity/brain/` | **AI 大脑、知识图谱与编排** | 出站强制 PII 脱敏 `ModelRouter`、1B–32B 显存估算、PDF→低文本检测→Diff→双语 KG→BM25+TF-IDF+RRF+KG 混合 RAG、有界 ReAct 值班长、售前/售后/英语/哨兵 Agent、Kahn DAG 引擎、ECMA-376 `.pptx` 导出校验 |
| `singularity/truth/` | **反幻觉 AI 交付质检台** | 6 大硬门禁（文档完整性、逐字引用、密钥 PII、指标诚实、宣称核对、静默截断）、`self_certify` 给本系统自身签发密码学证书、零 CDN 离线报告站 |
| `singularity/mcp/` | **MCP 与 OpenAPI 协议层** | UTF-8 BOM 安全 MCP stdio JSON-RPC 2.0 服务端（暴露 **14 个跨全栈实时工具**，全量审计）、OpenAPI 3.1.0 动态规范生成（**48 条路由**与网关 1:1 对齐）、客户端配置样例 |
| `singularity/web/` & `static/` | **统一网关与 6 标签控制台** | `SingularityContext` 单例容器（别名 `SingularityApp`）、`ThreadingHTTPServer`、限流 429 / 鉴权 401·403 / CSP / Prometheus `/metrics`、**零外链零 CDN 6 标签内联 SVG 指挥台** |
| `ros2_bridge/` & `infra/` | **具身边缘桥与企业扩展** | **96** 份 ROS 2 资产（7 个功能包 + `project_docs/00–04` + HMAC 签名适配器 `mock`/`sim`/`real`）；**36** 份 Infra/CI 资产（Docker/Compose 5 profiles、K8s 6 清单、Helm、Jenkinsfile、PXC/大数据 SQL、Rust `singularity_rs` PyO3 桩、Unsloth QLoRA 脚本） |

---

## 三、10 秒极速上手（零外网、零强制 pip 依赖）

> **环境要求**：Python 3.10+（推荐 3.11 / 3.12）；核心运行态**仅依赖 Python 标准库**（`pypdf` 与 `numpy` 为可选增强，缺省自动优雅降级）。

```powershell
# 进入仓库根目录（Windows PowerShell / Linux Bash 通用）
cd singularity-os

# 1. 一键全栈端到端闭环演示（混沌注入 -> A* 绕行 -> 湖仓/GIS/SCD2/Saga -> RAG/KG ReAct -> 自证伪盖章 -> .pptx）
python -m singularity.cli demo --out var/demo_out

# 2. 启动统一 HTTP 网关与零 CDN 6 标签指挥台（默认 http://127.0.0.1:8787 ）
python -m singularity.cli serve --port 8787

# 3. 启动 UTF-8 BOM 安全的 MCP stdio JSON-RPC 2.0 服务端（14 个跨全栈工具）
python -m singularity.cli mcp-stdio

# 4. 运行反幻觉 6 门禁审计与本系统自证伪（严格阻断模式）
python -m singularity.cli truth-audit --self --strict

# 5. 运行单机性能微基准（输出真实吞吐与 p50/p95/p99 延迟，诚实注明单机 SQLite 口径）
python -m singularity.cli bench
# （另有 `scd2-audit` 与 `ros2-ingest` 子命令，以及独立脚本 `python scripts/bench_singularity.py`）
```

> **提示**：完整子命令与参数说明可执行 `python -m singularity.cli --help` 查看（安装 `pip install -e .` 后亦可直接调用 `singularity` 入口）。

---

## 四、独立验证与单机基准看板（全量实测证据）

> [!IMPORTANT]
> 下表数值由独立验证角色 **`portfolio-verifier`**（`#181`，**Python `3.11.5` / SQLite `3.42.0` / 40 CPU / Windows 10**）与 **`proj-verifier`**（`#184`，**Linux `ros:jazzy-ros-base` / Python `3.12.3`** 只读容器）在 `PYTHONDONTWRITEBYTECODE=1`、零源码修改下实跑得出；**所有单机基准均为合成确定性负载，绝不代表分布式集群 SLA 或真车实测性能**。

### 4.1 `singularity-os` 本仓独立验证总表（`#181`）

| 验证维度 | 实测结果 | 精确口径与核验明细 |
| :--- | :---: | :--- |
| 单元测试总通过数（`unittest`） | **PASS · `35/35 OK`** | `93.430s`（wall `95.812s`，exit `0`），覆盖 E2E / 并发 Fuzz / 安全与协议 3 大测试套件 |
| `singularity.cli demo` 端到端闭环 | **PASS · `8/8` 步** | exit `0`（`15.606s` / wall `17.907s`，`WAL=wal`）；含 8/8 故障、反事实对比（`col=25, gf=21, pii=5, inj=4, dlq=3, saga=15, mttr_saved=59`）、`postmortem.md` (`4,018 B`)、`postmortem.pptx` (`26,803 B`, `valid=True`, `8` 页, `48` XML, `53` `.rels`) |
| `truth-audit`（Honest vs Slop） | **PASS · 阻断有效** | `demo` 内联：`honest=VERIFIED` vs `slop=BLOCKED (blocks=30)`；独立 `--manifest --strict`（`#168`）：Honest `exit 0` (`6/6`) vs Slop `exit 1` (`0/6, blocks=32, warns=1`) |
| `self_certify` 自证伪盖章 | **PASS · `VERIFIED (9/9)`** | `blocks=0, warns=0, avg_score=1.0`；`demo` 实测 `incidents_checked=8, head=a4e57695b3c3`；`truth-audit --self --strict` exit `0` (`10.156s`, `incidents_checked=5, head=7af80b7cb484`)；1 字符篡改 `tamper_valid=False (seq=3)` |
| 20 线程抢 5 库存 Saga 秒杀 | **PASS · 零超卖** | 单轮 `confirmed=5, oos=15, oversold=0`；基准 5 轮累计 `confirmed=25/25, oos=75, oversold=0` |
| SCD2 拉链表全量审计 | **PASS · `3/3` 表 0 缺陷** | `dim_entity_scd2=True`、`dim_truck_scd2=True`、`dim_shipment_scd2=True`（0 重叠 / 0 多当前 / 0 缺口 / 0 非法边界） |
| RAG 5 策略消融（16 题双语） | **PASS · 精确 IDCG** | `demo`：`hybrid_kg_expand` `R@1=0.9375, MRR=0.9688, NDCG@3=0.9528`（*诚实披露：内置小语料 `R@3` 饱和为 `1.0000`；单模块 `#160` 测得 `bm25`/`tfidf`/`weighted`/`rrf` 为 `R@1=1.0000, NDCG@3=0.9758`，仅作消融与回归对照，非 SOTA*） |
| RecSys LR 排序 | **PASS · 无泄漏** | **`AUC=0.8250, NDCG@5=0.7832`**（用户级 70/30 切分 + 仅训练集 LOO 流行度；NumPy 与纯 Python 逐位一致） |
| MCP stdio 14 工具 & OpenAPI 3.1.0 | **PASS · `48/48` 对齐** | `14/14` 工具全通、BOM 安全管道 exit `0`、`48` 条路由与 `web/server.py` 1:1 对齐、`36` 张表统一落库（纳入 `35/35` 单测） |
| 安全 / 卫生 / 链接审计 | **PASS · 零泄漏** | `185` 文件、`0` UTF-8 错误、`0` 真实密钥、`0` 简历/PDF/数据库泄漏、`32/32` MD 链接 OK、`0` 本地绝对协议链接 |
| `ros2_bridge` 适配器签名烟测 | **PASS** | `demo` `[8]`：`status=ok, mode=synthetic_mock_packet, sig_ok=True, events=6, rclpy=False`；独立验签覆盖篡改/时间窗/防重放/飞书 v2（`#159`） |
| `infra/` YAML/JSON/Py/Bash/Cargo/GPU | **PASS** | `cargo check --offline --all-targets` **`0.90s`（0 错误 0 警告）**；`train_unsloth_qlora.py --dry-run` **`dry-run-ok`**；`12/12` YAML、`1/1` JSON、`4/4` `ast.parse`、`bash -n` OK（`#154`/`#181`） |
| Linux ROS 2 Jazzy 容器复验（`ros2_bridge/`） | **PASS · `7/7` + `46/46`** | `ros:jazzy-ros-base` / Py `3.12.3` 只读挂载（`#184`）：`colcon build` **`7/7`（`71.55s`）**、`pytest` **`46/46`（`89.86s`：`32` core + `14` vision）**、`singularity_ros2_adapter.py` 烟测 exit `0`（`47.24s`，`6/6` wp、`4` 色信标、`0` 碰撞、篡改拦截 rc=`2` `signature_mismatch`、**`HAS_RCLPY=True`** 真 `SingularityROS2BridgeNode` 启停通过） |

### 4.2 单机性能微基准（`scripts/bench_singularity.py`，`#181`，**非分布式 SLA**）

| 基准项 | 样本量 | 耗时 (ms) | 吞吐 | p50 (ms) | p95 (ms) | p99 (ms) | 备注 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `token_bucket` | 10,000 | 52.78 | **189,476.8 ops/s** | 0.0040 | 0.0070 | 0.0104 | 令牌桶限流 |
| `trace_span` | 5,000 | 123.67 | **40,430.5 ops/s** | 0.0277 | 0.0301 | 0.0457 | W3C Span 上下文 |
| `pii_scrub` | 2,000 | 243.64 | **8,208.8 ops/s** | 0.1240 | 0.1421 | 0.2901 | 7+ 类脱敏扫描 |
| `jwt_sign_verify` | 2,000 | 338.58 | **5,907.1 ops/s** | 0.1774 | 0.2075 | 0.2677 | HS256 签发与验签 |
| `scd2_upsert` | 500 | 338.59 | **1,476.7 ops/s** | 0.5771 | 0.8915 | 1.3813 | SQLite WAL 拉链写入 |
| `outbox_enq_claim_ack` | 400 | 673.52 | **593.9 cycles/s** | 1.4632 | 1.9964 | 9.1512 | 入队-认领-确认 3 事务 |
| `telemetry_e2e_wal_ingest` | 360 | 110.95 | **3,244.6 events/s** | 0.0227 | 0.0468 | 0.0569 | `alerts=2` |
| `http_8thread_concurrency` | 160 | 841.55 | **190.1 req/s** | 29.6008 | 96.0266 | 115.7884 | 8 线程 / 8 路由 / `errors=0` |
| `flash_sale_saga_20t_5stock` | 5 轮 | 360.09 | **13.9 races/s** | 70.5658 | 80.3278 | 81.7572 | `confirmed=25/25, oos=75, oversold=0` |

### 4.3 上游源仓已独立验证基线（历史对照）

- **全量 16 个源仓**：`222/222` `unittest` PASS + `embodied-patrol-suite` Linux `ros:jazzy-ros-base` **`7/7` `colcon build`（75.91s）+ `46/46` `pytest`（87.64s）+ `8/8` `unittest`（176.803s）**。
- **`autopilot-twin`（6 故障源仓）**：开护栏 vs 关护栏反事实对比——碰撞 `25→0`、PII 泄漏 `5→0`、注入突破 `4→0`、DLQ 挽回 `3`、电池趴窝 `1→0`、总 MTTR `57→11` 步。
- **`truth-harness`（源仓）**：Honest `VERIFIED (exit 0)` vs Slop `BLOCKED (exit 1, 31 blocks / 1 warn)`，翻转 1 字符检出 `chain_valid=False`。
- **`ops-lakehouse-platform` v2.0（源仓）**：单机 WAL `3,838.6 events/s`（`p95=0.0427ms`）、HTTP 8 并发 `164.3 req/s`、LR `AUC=0.825` / `NDCG@5=0.7832`。
- **`nexus-agent-os` v2.0（源仓）**：18 题双语 RAG 消融 `hybrid_kg_expand` `R@1=1.0000 / MRR=1.0000 / NDCG@3=0.9655`（如实披露 20 chunk 语料 R@3 饱和为 1.0）。

---

## 五、诚实边界：单机可复现态 vs 生产集群 / 真实硬件

| 能力域 | 本仓库默认单机实跑（零外部成本） | 生产级 / 真实硬件替换路径（见 `infra/` 与 `ros2_bridge/`） |
| :--- | :--- | :--- |
| **存储与事务** | 单文件 SQLite WAL（`SingularityDB`）+ 线程锁模拟并发语义 | MySQL PXC 3 节点 / PostgreSQL + Redis + 分布式锁 |
| **消息与流处理** | 内存/SQLite 事务 Outbox + 重试/DLQ + 确定性滑窗 | Kafka KRaft + Flink CDC / Spark Streaming + ClickHouse |
| **Web 网关** | Python stdlib `ThreadingHTTPServer`（仅适用本地/演示） | Gunicorn/Uvicorn + Nginx/Ingress + K8s HPA（非 root、探针） |
| **LLM 与视觉** | `local_deterministic` 确定性应答器 + `MockOCRAdapter` | Ollama 本地 GGUF / OpenAI / DeepSeek API + Tesseract/PaddleOCR/MiniCPM-V |
| **消息通知** | `.eml` 邮件干跑 + 可选离线 Sentinel 快照 | TLS SMTP、飞书开放平台/OpenClaw 真实 Webhook |
| **高性能扩展** | 纯 Python 3.10+ 标准库 | `infra/rust_ext/` Rust + PyO3（需 MSVC 或 Linux 工具链联编） |
| **模型微调** | 1B–32B 显存预算公式 + `--dry-run` 脚本 | GPU 机器运行 `infra/gpu_finetune/` Unsloth QLoRA 训练与导出 |
| **具身机器人** | 纯 Python 2D 运动学/光线投射/合成相机（`mode:=mock`） | Gazebo Harmonic（Jazzy `mode:=sim`）→ **OriginBot RDK X5**（Ubuntu 22.04 + Humble `mode:=real`，需完成上车安全标定） |

---

## 六、文档导航

- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — 八大模块深度设计、统一 SQLite Schema、端到端全链路闭环时序图与安全不变量
- [docs/DEMO_AND_INTERVIEW_SCRIPT.md](./docs/DEMO_AND_INTERVIEW_SCRIPT.md) — 3 分钟 CTO / 招聘主管现场实演逐字稿 + 10 张尖锐追问防守卡
- [docs/DEPLOY_AND_HARDWARE.md](./docs/DEPLOY_AND_HARDWARE.md) — 单机 → Docker Compose → K8s/Helm/PXC/Harbor → Rust/PyO3 → GPU Unsloth → OriginBot X5 Humble 全路径迁移手册
- [docs/EVOLUTION_MAP.md](./docs/EVOLUTION_MAP.md) — 苏炜炜原版 20 项经历 + ROS 2 课程到 `singularity-os` 精确模块的零遗失映射与历史仓存档表
- [ros2_bridge/README.md](./ros2_bridge/README.md) — ROS 2 工作空间（7 包）与 `mock` / `sim` / `real` 适配器说明

---

## 七、作者说明与开源协议

- **作者**：苏炜炜（湖南科技大学 · 土木工程 2022 届转行 AI 全栈 / 具身智能方向，现居岳阳，支持远程/线上面试）
- **坦诚声明**：本人自 2023 年起采用 **AI 协同开发（Vibe Coding / Harness 工程化）**，核心竞争力在于**需求拆解、真实缺陷排查、不变量测试、反事实对照与防幻觉证据链**，绝不虚报脱离工具的手写记忆或未验证的集群/真车数据。
- **联系**：微信 `15675291235`（优先微信或邮箱）| 邮箱 `sww1248002362@163.com` | 博客 `https://dddd56656.github.io/suweiwei-notes/`
- **协议**：MIT License © 2026 苏炜炜（详见 [LICENSE](./LICENSE)）
