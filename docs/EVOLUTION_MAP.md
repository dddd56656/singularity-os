# 苏炜炜全旅程进化映射表（零遗失追溯 · 18 → 8 → 3 → 2 → 1）

> **文档目的**：证明苏炜炜原版简历中**每一条经历与学习项目**、以及 2026.12 新增的 **ROS 2 系统课实战**，在 `singularity-os` 中都有**精确对应的可运行模块、契约或部署蓝图**——零遗失、零吹牛、每一笔“去伪存真”的修改都公开透明。

---

## 一、数量口径透明对照（为什么叫 18 → 8 → 3 → 2 → 1）

| 口径 | 精确明细 | 说明 |
| :--- | :--- | :--- |
| **“18” / 18+** | 原版简历 5 大模块共 **20 个项目条目标题** + 2026.12 **1 项 ROS 2 系统课 Ch1–Ch11 实战** = **21 项原始素材** | 早期总结常以“18+ 项杂项”概括；下表逐条列出全部 21 项，无一遗漏 |
| **“8”** | `portfolio/` **8 个 Layer-1 原子验证仓** | 全部已 `PUBLIC` 上线 GitHub `main`（独立核验 `106/106 unittest` + ROS 2 Mock PASS） |
| **“3”** | `flagships/` **3 个 Layer-2 旗舰平台** | `nexus-agent-os` v2.0、`ops-lakehouse-platform` v2.0、`embodied-patrol-suite` v1.0 |
| **“2”**（+ 3 复用底座） | `apex/` **2 个 Layer-3.5 原创王炸**（底层吸收 3 个 Layer-3 零依赖底座） | 王炸：`autopilot-twin` + `truth-harness`；底座：`aiops-trust-kernel`、`doc-forge-verifier`、`ai-eval-arena` |
| **“1”** | **`singularity-os`**（本仓库） | 单一 `SingularityDB` WAL 库 + 单一 `SingularityContext` + 6 标签指挥台 + 14 工具 MCP + ROS 2 桥 + Infra 蓝图 |

---

## 二、逐项零遗失追踪总表（21 项原始素材 → `singularity-os` 精确模块）

| # | 原始模块 / 归属 | 原版简历项目名 | 过往真实痛点 | Layer 1 原子仓 | Layer 2 / 3 过渡仓 | **`singularity-os` 精确落点** |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 模块一 · 城地公司 | 企业级全封闭 CI/CD 运维流水线 | 纯文字描述，缺少可校验模板 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `infra/k8s/`、`infra/helm/`、`infra/jenkins/Jenkinsfile`、`infra/harbor_offline_guide.md`、`.github/workflows/ci.yml` |
| 2 | 模块一 · 城地公司 | 高可用数据库集群（PXC / MSSQL） | 原写“金融级”，缺部署校验与语义验证 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `infra/docker/docker-compose.yml`（PXC profile）+ `singularity/kernel/db.py`（单机 WAL 替代语义） |
| 3 | 模块一 · 城地公司 | 燃气管理工作流系统 | 孤立 CRUD 概念 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `singularity/lakehouse/pipeline.py`（订单乐观锁状态机）+ `singularity/brain/orchestrator.py`（DAG 工作流） |
| 4 | 模块一 · 城地公司 | 市政地图地理信息系统（GIS） | 依赖重、无空间索引验证 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `singularity/lakehouse/geo_gis.py`（Haversine/射线围栏/网格索引/GeoJSON）+ `singularity/twin/facility.py` + Web Tab 1/2 SVG 地图 |
| 5 | 模块二 · 上云公司 | 全链路 SSO 与多源数据同步 | 缺防重放/RBAC 单测 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` / `aiops-trust-kernel` | `singularity/kernel/crypto_auth.py`（HS256/Refresh 吊销家族/7 角色 RBAC）+ `singularity/kernel/outbox.py`（幂等/DLQ） |
| 6 | 模块二 · 个人/学习 | 现代全栈多端购物平台 | 单体 Demo 无并发防超卖 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `singularity/lakehouse/saga.py`（20 线程/5 库存 Saga 补偿防超卖）+ `infra/docker/` |
| 7 | 模块二 · 个人/学习 | 知远（天文数据信息终端） | 多端原型无后端契约保留 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `GET /api/nasa/apod` 保留接口契约（`singularity/web/server.py`） |
| 8 | 模块二 · 个人/学习 | 在线教育平台（微服务重构） | 仅概念描述 | `cloud-infra-sso-blueprint` | `ops-lakehouse-platform` | `singularity/kernel/resilience.py`（令牌桶/熔断/舱壁）+ `singularity/kernel/outbox.py` + `singularity/brain/agents.py`（教育场景） |
| 9 | 模块二 · 学习实验 | 大型物流流批一体化数据平台 | 缺本地可复验闭环 | `realtime-lakehouse-lab` | `ops-lakehouse-platform` / `aiops-trust-kernel` | `singularity/lakehouse/pipeline.py`（滑窗告警/Outbox/升级）+ `singularity/kernel/scd2.py`（双拉链表审计）+ `infra/spark_streaming_job.py` |
| 10 | 模块二 · 学习实验 | 企业级用户画像与智能推荐系统 | 原吹“PB 级”，易出现数据泄漏 | `realtime-lakehouse-lab` | `ops-lakehouse-platform` / `ai-eval-arena` | `singularity/lakehouse/recommender.py`（无泄漏 LOO + L2 LR）+ `singularity/truth/gates.py`（泄漏审计门禁） |
| 11 | 模块二 · 学习实验 | 企业数据中台（采集与 OLAP） | 全家桶难以单机演示 | `realtime-lakehouse-lab` | `ops-lakehouse-platform` | `infra/sql/{clickhouse_ddl,hive_scd2_example,flink_cdc_pipeline}.sql`、`infra/datax_job_example.json`、`infra/docker/`（lakehouse profile） |
| 12 | 模块三 · 个人学习 | Pocket-Mind（本地化 AI 助手） | 原称“毫无延迟”，缺隐私网关与显存核算 | `pocket-mind-llm-kit` | `nexus-agent-os` | `singularity/kernel/pii_guard.py` + `singularity/brain/router.py`（显存估算/强制脱敏路由）+ `infra/gpu_finetune/` |
| 13 | 模块三 · 个人学习 | ChatPPT / ChatPPT2 | 缺少无依赖导出与归档校验 | `pocket-mind-llm-kit` + `language-mentor-rag` | `nexus-agent-os` / `autopilot-twin` | `singularity/brain/pptx_exporter.py`（纯 stdlib ECMA-376 `.pptx` + ZIP/XML/`.rels` 完整性校验） |
| 14 | 模块三 · 个人学习 | LanguageMentor（英语教育智能体） | 独立小 Demo | `language-mentor-rag` | `nexus-agent-os` | `singularity/brain/agents.py`（`english_tutor` + 语法 Diff + SM-2-lite `vocab_book`）+ Web Tab 5 |
| 15 | 模块三 · 个人学习 | GitHubSentinel（开源研报机器人） | 无增量去重测试与安全干跑 | `github-sentinel-agent` | `nexus-agent-os` | `singularity/brain/agents.py`（`sentinel_radar` + SQLite Diff + `.eml`/SMTP）+ `.github/workflows/daily_sentinel.yml` |
| 16 | 模块三 · 个人学习 | 电商专业客服多智能体 RAG 矩阵 | 有 SQLi 风险与否定词误判 Bug | `language-mentor-rag` | `nexus-agent-os` | `singularity/brain/agents.py`（参数化 `ecommerce_presales` + 修复“非人为故障” `ecommerce_aftersales`）+ `infra/feishu_openclaw_adapter.py` |
| 17 | 模块四 · 烁乐公司 | Med-Claw（长连接数据抓取引擎） | 原二开 RustClaw 中断未完 | `agent-flow-engine` | `nexus-agent-os` | `singularity/brain/orchestrator.py`（断线重连 TCP 流模拟器）+ `infra/rust_ext/`（PyO3 扩展桩） |
| 18 | 模块四 · 烁乐公司 | Agent-Builder（动态工作流调度） | 原 MVP 无环检测/DLQ/审计 | `agent-flow-engine` | `nexus-agent-os` | `singularity/brain/orchestrator.py`（Kahn DAG/环拒绝/条件分支/退避 DLQ）+ `infra/rust_ext/` + Web Tab 3 SVG DAG |
| 19 | 模块四 · 烁乐公司 | OmniDocs（医疗文档结构化引擎） | 典型“拍脑袋项目”，三元组都没给 | `omnidocs-pipeline` | `nexus-agent-os` / `doc-forge-verifier` / `truth-harness` | `singularity/brain/knowledge.py`（PDF/低文本页/Diff/KG 三元组/混合 RAG）+ `singularity/truth/gates.py`（文档完整性门禁）+ `infra/celery_worker.py` |
| 20 | 模块五 · 个人课程 | 24 小时数字员工 | 缺防重放、幂等与值班闭环 | `agent-flow-engine` | `nexus-agent-os` / `embodied-patrol-suite` / `autopilot-twin` | `singularity/brain/commander.py`（ReAct 自治值班长）+ `singularity/brain/orchestrator.py`（HMAC/飞书 v2 防重放 Webhook/Cron）+ `singularity/mcp/` |
| 21 | 2026.12 具身实战 | ROS 2 系统课 Ch1–Ch11 & OriginBot | 课程原版含 6 个真实 Bug，缺运营与回归闭环 | `patrol-bot-ros2` | `embodied-patrol-suite` / `autopilot-twin` | `ros2_bridge/`（7 包工作空间 + HMAC 适配器）+ `singularity/twin/`（同尺寸 `10×8m` A* 数字孪生 + 8 故障 + 反事实回放 + ROS 2 报文归一） |

---

## 三、Layer 3 纯金底座 & Layer 3.5 原创王炸 → `singularity-os` 模块映射

| 源仓库 | 核心抽象 | 合入 `singularity-os` 精确位置 |
| :--- | :--- | :--- |
| `aiops-trust-kernel` (`ba39702`) | JWT/RBAC、PII、Outbox、熔断、限流、SCD2、W3C Trace | **`singularity/kernel/`**（升级新增 `db.py` 统一库与 `ledger.py` 哈希链） |
| `doc-forge-verifier` (`21917f2`) | 抽取/去噪/5 项文档门禁/零 CDN 离线报告站 | **`singularity/brain/knowledge.py`** + **`singularity/truth/{gates,site_export}.py`** |
| `ai-eval-arena` (`7b7df1b`) | LLM / RAG / RecSys / Robotics 四域评测与回归阻断 | **`singularity/truth/gates.py`**（`metric_honesty`）+ **`singularity/brain/router.py`** + **`singularity/lakehouse/recommender.py`** + **`singularity/twin/ros2_packet.py`** |
| `autopilot-twin` (`96c1407`) | 物理数字孪生 + 混沌注入 + 逐字引用 ReAct + 反事实回放 | **`singularity/twin/`**（故障 6 → 8 升级）+ **`singularity/brain/commander.py`** + **`singularity/brain/pptx_exporter.py`** |
| `truth-harness` (`a475141`) | SHA-256 哈希链证据账本 + 6 大阻断门禁 + MCP | **`singularity/kernel/ledger.py`** + **`singularity/truth/`**（新增 `self_certify.py` 吃自己狗粮）+ **`singularity/mcp/`** |

---

## 四、“去伪存真”关键改造与真实 Bug 修复留痕

| 类别 | 原始问题 / 夸大表述 | `singularity-os` 诚实重构后 |
| :--- | :--- | :--- |
| **指标口径** | “PB 级实时流处理 / 画像推荐” | 明确标注为合成数据集单机验证（无泄漏 70/30 + LOO 流行度），非生产 PB 级治理 |
| **高可用口径** | “金融级 MySQL PXC 离线高可用” | 单机运行态采用 SQLite WAL 验证事务/幂等/补偿语义；PXC/K8s/Harbor 明确标记为经语法校验的部署蓝图 |
| **推理口径** | “纯断网毫秒级无延迟推理响应” | 默认使用 `local_deterministic` 确定性应答器供离线复验；真实 Ollama/GGUF/Unsloth GPU 训练标为可选扩展 |
| **RAG 评测 Bug** | `idcg` 计算错误导致 `NDCG@3 > 1.0` | 修正为精确 IDCG 计算并加单测断言；主动披露内置小语料下 `R@3` 饱和现象 |
| **售后语义 Bug** | 子串匹配将 `"非人为故障"` 误判为 `"人为"` | 修复否定词语义逻辑，防止误拒赔 |
| **审计事务 Bug** | 业务事务回滚导致安全审计记录一起丢失 | `AuditLog` 采用独立提交语义，确保失败与攻击痕迹必落盘 |
| **MCP 管道 Bug** | Windows PowerShell 管道注入 UTF-8 BOM `\ufeff` 导致 JSON-RPC 解析失败 | 服务端入口剥离前导 `\ufeff` 并做专项管道测试 |
| **ROS 2 课程 6 Bug** | `jonit_state_pub` 双 RSP 拼写错、320px/RGB 硬编码巡线、`with_odom_2d.lua` 关里程计、bridge 重复小写 `clock` 且缺 `/imu`、`wheel_separation=0.38m`、Nav2 混用坐标系 | 全部在 `ros2_bridge/` 修正（真实轮距 **`0.1078m`**、`robot_radius=0.14m`、统一 `Twist` 与 `base_footprint`） |

---

## 五、上游 16 个历史仓库存档索引（严格区分已上线 vs 待冷却续推）

> **诚实状态声明**：以下 10 个仓库已 `PUBLIC` 上线 GitHub `main`（均附真实可访问 URL）；其余 6 个已本地独立验证提交，因短时连续建仓触发 GitHub `createRepository` 滚动限流暂未推送，**绝不编造虚假线上 URL**。

| # | 层级 | 仓库名 | 本地 Commit (`main`) | GitHub 状态 | 真实公开链接 / 状态说明 |
| :-: | :-: | :--- | :---: | :---: | :--- |
| 1 | L1 | `patrol-bot-ros2` | `238cbce` | `PUBLIC` | https://github.com/dddd56656/patrol-bot-ros2 |
| 2 | L1 | `omnidocs-pipeline` | `2a8f09b` | `PUBLIC` | https://github.com/dddd56656/omnidocs-pipeline |
| 3 | L1 | `agent-flow-engine` | `8af5bf0` | `PUBLIC` | https://github.com/dddd56656/agent-flow-engine |
| 4 | L1 | `github-sentinel-agent` | `bd69b0f` | `PUBLIC` | https://github.com/dddd56656/github-sentinel-agent |
| 5 | L1 | `language-mentor-rag` | `08f03fc` | `PUBLIC` | https://github.com/dddd56656/language-mentor-rag |
| 6 | L1 | `pocket-mind-llm-kit` | `c01729a` | `PUBLIC` | https://github.com/dddd56656/pocket-mind-llm-kit |
| 7 | L1 | `realtime-lakehouse-lab` | `a862a95` | `PUBLIC` | https://github.com/dddd56656/realtime-lakehouse-lab |
| 8 | L1 | `cloud-infra-sso-blueprint` | `59d0d94` | `PUBLIC` | https://github.com/dddd56656/cloud-infra-sso-blueprint |
| 9 | L2 | `nexus-agent-os` | `f782d53` | `PUBLIC` | https://github.com/dddd56656/nexus-agent-os |
| 10 | L2 | `ops-lakehouse-platform` | `3bc0f22` | `PUBLIC` | https://github.com/dddd56656/ops-lakehouse-platform |
| 11 | L2 | `embodied-patrol-suite` | `393a2cd` | 待冷却续推 | 本地已验证 PASS（含 Linux Jazzy `7/7`、`46/46`、`8/8`） |
| 12 | L3 | `aiops-trust-kernel` | `ba39702` | 待冷却续推 | 本地已验证 `22/22` PASS |
| 13 | L3 | `doc-forge-verifier` | `21917f2` | 待冷却续推 | 本地已验证 `12/12` PASS |
| 14 | L3 | `ai-eval-arena` | `7b7df1b` | 待冷却续推 | 本地已验证 `16/16` PASS |
| 15 | L3.5 | `autopilot-twin` | `96c1407` | 待冷却续推 | 本地已验证 `10/10` PASS |
| 16 | L3.5 | `truth-harness` | `a475141` | 待冷却续推 | 本地已验证 `13/13` PASS |
