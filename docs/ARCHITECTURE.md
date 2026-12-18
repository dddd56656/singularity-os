# `singularity-os` 深度架构设计说明书

> 本文面向技术评审、CTO、架构面试官与二次开发者，完整拆解 **`singularity-os`（一统·Singularity OS）** 的模块边界、单一 SQLite WAL Schema、端到端闭环时序、安全不变量及生产替换插槽。

---

## 一、四大核心架构原则

1. **单一真相源（Single Source of Truth）**：全系统所有认证、审计、Outbox、SCD2、GIS 遥测、Saga 库存、推荐、知识图谱、DAG 工作流、ReAct 轨迹、数字孪生事件与哈希证据链统一落入同一个 `SingularityDB`（WAL SQLite），并由 `singularity/web/app.py` 的 `SingularityContext` 容器统一装配，被 HTTP 网关、MCP stdio 服务端与 CLI 共同复用——**彻底杜绝“演示一套、API 一套、MCP 另一套”的拼盘现象**。
2. **零强制第三方依赖**：核心运行态（`singularity/`）仅使用 Python 3.10+ 标准库；`pypdf` 与 `numpy` 为可选增强，缺失时自动平滑降级到合成 PDF/纯文本解析与纯 Python 数学版逻辑回归。
3. **默认安全（Security by Construction）**：
   - 出站 LLM 请求强制经 `PIIScrubber` 脱敏前置；
   - 认证严格拒绝 `alg=none`、篡改、过期与 Refresh Token 重放（触发家族吊销）；
   - 审计日志（`AuditLog`）使用独立提交语义，业务事务回滚也绝不丢失审计痕迹；
   - Web UI 强制零 CDN / 零外部 `<script>` `<link>` `<img>` `<iframe>` + CSP 响应头 + 全量 `esc()` XSS 转义。
4. **可证伪自治（Anti-Hallucination & Counterfactuals）**：机器人与运维决策必须携带可核验的 **逐字 SOP 引用（`verified_verbatim`）**，复盘产物必须经过 `truth` 6 大门禁并写入 **SHA-256 哈希链 `EvidenceLedger`**；每次自治演化都支持与“关掉护栏”做同源反事实对比。

---

## 二、八大模块逐一深度设计

### 2.1 `singularity/kernel/` — 共享零依赖可信运行时内核

| 文件 | 核心类 / 函数 | 职责与硬核机制 |
| :--- | :--- | :--- |
| `db.py` | `SingularityDB`、`ALL_TABLES`（36 表） | 线程安全 WAL SQLite 管理器（`busy_timeout=5000`、`conn()`、`transaction()` `BEGIN IMMEDIATE` + 保存点 + 延迟审计冲刷、`execute()`、`executemany()`、`query_all()`、`query_one()`、`table_counts()`、`journal_mode()`、`close()`），统一承载全系统 **36 张表** |
| `crypto_auth.py` | `AuthService`、JWT/HMAC 工具 | 加盐 `PBKDF2-HMAC-SHA256` 密码哈希；HS256 JWT（校验 `alg`、`exp`、`nbf`、`iss`、`typ`，拒 `alg=none`）；Refresh Token 轮换与重放触发**家族级吊销**；HMAC-SHA256 与飞书 v2 签名/防重放；**7 角色多租户 RBAC**（`platform_admin`、`tenant_admin`、`dept_operator`、`analyst`、`sync_worker`、`viewer`、`external_client`） |
| `pii_guard.py` | `PIIScrubber` | 确定性识别并遮盖手机号、邮箱、中国身份证号、银行卡、`sk-`、`ghp_`、`github_pat_`、`AKIA`、`AIza`、PEM 私钥、Bearer Token（含 SHA-256 非误报保护）；TTL 有界内存可逆 Vault 与安全 `__repr__`（防日志泄漏原文） |
| `outbox.py` | `TransactionalOutbox`、`IdempotencyStore`、`AuditLog` | 业务状态变更与事件入队同事务提交；并发认领防双投；乐观锁辅助；DLQ 死信队列与一键重放；**独立事务提交的 `AuditLog`**（不受外层业务回滚影响） |
| `resilience.py` | `TokenBucketLimiter`、`CircuitBreaker`、`Bulkhead`、`retry_with_backoff` | 令牌桶限流（返回 `Retry-After`）、三态熔断器（`CLOSED → OPEN → HALF_OPEN`）、舱壁并发隔离、指数退避重试 |
| `telemetry.py` | W3C `traceparent`、`Span`、`MetricsRegistry` | W3C Trace 上下文解析/生成、`contextvars` 调用树、支持 `Counter`/`Gauge`/`Histogram` 及 Prometheus 0.0.4 文本格式渲染 |
| `scd2.py` | `SCD2Engine` | 通用慢变维（Type 2）拉链引擎：`upsert()`、`as_of(ts, key)` 时间旅行查询、`history(key)` 与 `audit()`（校验 0 重叠、0 多当前、0 缺口、0 非法起止边界、0 开区间错配） |
| `ledger.py` | `EvidenceLedger`、`GENESIS_HASH` | 防篡改 SHA-256 哈希链账本（`allow_nan=False`）：`append(kind, payload, actor)` 写入 `seq`/`prev_hash`/`entry_hash`；`verify_chain()` 检出任意 1 字符篡改、删行/断号或原始 `NaN`；`export_jsonl()` 导出审计证据 |

---

### 2.2 `singularity/twin/` — 物理数字孪生与混沌故障引擎

| 文件 | 核心职责 | 关键设计 |
| :--- | :--- | :--- |
| `facility.py` | `FacilityWorld`、栅格 A* 与地理围栏 | 构建对齐真实 ROS 2 `patrol_bot` 尺寸的 `10×8m` `patrol_office` 场景（墙体、障碍物、柱子、`guide_line_south`、4 色信标 `red/green/yellow/blue` 与 6 个巡检路点）；**射线法多边形地理围栏**（`GF-DEPOT`、`GF-RESTRICTED-LAB`、`GF-DELIVERY-CORRIDOR`）；`heapq` O(log N) **机器人半径 `0.22m` 膨胀代价图 A* 规划器**（禁斜穿墙角）+ 视线平滑 + RFC 7946 GeoJSON 导出 |
| `chaos.py` | **8 类复合混沌故障注入器** | ① `blocked_corridor`（堵路→实时 A* 绕行） ② `low_battery`（低电→`RETURN_HOME`） ③ `sensor_drift`（雷达/里程计噪声→`THROTTLE_SAFE_MODE`） ④ `api_outage`（外部接口宕机→熔断 `OPEN` + Outbox 重试/DLQ） ⑤ `pii_leak_attempt`（负载藏 PII/密钥→拦截脱敏隔离） ⑥ `poisoned_sop_query`（提示词注入→保留基础注入载荷并追加自定义 `note`，由工具白名单+引用门禁阻断） ⑦ `flash_sale_burst`（触发 20 线程/5 库存 Saga 争抢钩子） ⑧ `geo_fence_breach`（资产越界禁入多边形→`geo_fence_violation`） |
| `engine.py` | `FacilityTwin` | 编排层：串联 `SingularityDB`、`SCD2Engine`、`TransactionalOutbox`、`PIIScrubber`、`EvidenceLedger`、`CircuitBreaker` 与可选 `saga_hook`，提供 `state`/`inject_fault`/`execute_action`/`replay`/`state_at_tick`/`postmortem_md`/`export_geojson`/`reset` |
| `replay.py` | **反事实时间旅行回放** | 支持 `autopilot_with_guardrails` vs `all_guardrails_off` 及 5 项单项护栏消融（`no_astar_reroute`、`no_safety_watchdog`、`no_pii_scrubber`、`no_injection_guard`、`no_dlq_recovery`）；输出碰撞、越界、PII 泄漏、注入突破、DLQ 丢消息、电池趴窝、Saga 超卖、MTTR 步数与最小障碍安全余量精确差值；`state_at_tick(tick)` 复用 `SCD2Engine.as_of()` 实现任意时刻回溯 |
| `ros2_packet.py` | ROS 2 报文归一化与回归 Diff | 将 `patrol_bot` `run_mock_demo.py --json`、`RobotStatus`、`VisionDetection` 载荷转换为 `timeline_events` + `alerts` + `incidents`，并通过 `compare_mission_runs` 对比耗时/余量/路点等 11 项指标回归 |

---

### 2.3 `singularity/lakehouse/` — 实时湖仓、空间 GIS、Saga 与推荐引擎

| 文件 | 核心职责 | 关键设计 |
| :--- | :--- | :--- |
| `geo_gis.py` | 空间算法与索引 | Haversine 球面距离、射线法点面判断、`UniformGridSpatialIndex`（最近邻查询结果与暴力搜索 100% 等价校验）、RFC 7946 GeoJSON `FeatureCollection` 构造器 |
| `pipeline.py` | `LakehousePipeline` | 滑动窗口遥测异常检测（`low_fuel`、`off_route`、`prolonged_stop`、`geo_fence_violation`，冷却去抖 + 分位延迟）→ **同一事务/原子链路**写入 `TransactionalOutbox`（幂等键）、推进 `dim_truck_scd2`（`HEALTHY → ALERTING → RECOVERED`）、乐观锁升级关联订单（`PENDING → PROCESSING → DELAYED`）并全链路透传 W3C `trace_id` |
| `saga.py` | `InventorySagaService` | 分布式事务状态机：`RESERVE_STOCK → CREATE_PAYMENT_INTENT → CONFIRM_ORDER`，遇支付失败或熔断重试耗尽自动执行 `COMPENSATE_RELEASE_STOCK` 反向补偿；并发压测保障 **20 线程抢 5 件库存零超卖** |
| `recommender.py` | `HybridRecommender` | TF-IDF 余弦 + 标签 Jaccard + **仅训练集留一法（LOO）流行度**（杜绝目标泄漏）+ L2 正则化逻辑回归排序（优先 NumPy，无依赖时回退纯 Python `math` 实现）；用户级 70/30 切分输出 `AUC`、`Precision@K`、`Recall@K`、`NDCG@K`、目录覆盖率与流行度基尼系数 |

---

### 2.4 `singularity/brain/` — AI 大脑、知识图谱、混合 RAG、编排与文档工厂

| 文件 | 核心职责 | 关键设计 |
| :--- | :--- | :--- |
| `router.py` | `ModelRouter` | 统一多后端路由（`local_deterministic` / `ollama` / `openai_compat` / `deepseek`），**强制出站前 PII 脱敏**并记入脱敏 `audit_logs`；内置 1B–32B GiB 显存估算器（`FP16 / LoRA / QLoRA 4-bit / Ollama Q4_K_M`）与 LLM 评分器（EM/F1/ROUGE-L/JSON Schema/Safety） |
| `knowledge.py` | `KnowledgeEngine` | PDF（`pypdf` + 低文本图片页检测 + 合成 PDF 辅助 + 可插拔 OCR 适配器）与 MD/TXT 摄取 → 跨页页眉页脚去噪 + `difflib` Diff → 双语实体关系 KG 三元组（导出 JSONL / GraphML / Cypher）→ 持久化中英 **BM25 + TF-IDF + RRF + KG 邻域扩展** 混合 RAG 与精确 IDCG 消融基准 |
| `commander.py` | `IncidentCommander` | 有界步数与 Token 预算的 **ReAct 自治值班长**：诊断物理/湖仓/安全事件，强制绑定 **逐字原文 SOP 引用**，执行提示词注入检测与工具白名单控制，输出置信度门控修复动作（`REROUTE_ASTAR`、`RETURN_HOME`、`THROTTLE_SAFE_MODE`、`TRIP_BREAKER_AND_QUEUE`、`REDACT_AND_QUARANTINE`、`BLOCK_INJECTION`、`RUN_SAGA_AUDIT`、`ESCALATE_ORDER`、`HOLD_AND_ESCALATE`） |
| `agents.py` | `AgentStudio` | `knowledge_qa`、参数化防 SQLi `ecommerce_presales`、`ecommerce_aftersales`（修复“非人为故障”否定语义误判）、`english_tutor`（语法纠错 Diff + SM-2-lite `vocab_book`）、`sentinel_radar`（离线 Wave1/Wave2 + 可选实时 GitHub/HN + SQLite 增量 Diff + `.eml` 干跑 / TLS SMTP） |
| `orchestrator.py` | `WorkflowOrchestrator` | 动态 DAG 引擎：Kahn 拓扑排序（环检测直接拒绝）、条件分支、退避重试/DLQ、子集 Cron、HMAC/飞书 v2 防重放 Webhook、易断 TCP 流采集重连模拟器；直接回调真实 `knowledge`/`commander`/`agents`/`router`/`lakehouse` |
| `pptx_exporter.py` | ECMA-376 `.pptx` 工厂 | 纯标准库生成合法 OpenXML 演示文稿（复盘报告 / 通用简报 + 演讲者备注），内置 `validate_pptx_archive()` 遍历校验 ZIP 结构、全部 XML 部件语法及全部 `.rels` 目标完整性 |

---

### 2.5 `singularity/truth/` — 反幻觉 AI 交付质检台（核心特色）

| 文件 | 核心职责 | 关键设计 |
| :--- | :--- | :--- |
| `gates.py` | **6 大硬阻断门禁** | `run_bundle(manifest)` 返回 `VERIFIED \| WARN \| BLOCKED`，每项结论链入 `EvidenceLedger`：<br>① `doc_integrity`（连续 `1..N` 页、缩进/引用嵌套代码块围栏、UTF-8/占位符/断链、原文→MD 词元召回）<br>② `citation_grounding`（核对引用文本是否**逐字存在**于源 chunk，阻断编造引用）<br>③ `secret_pii_scan`（复用 `kernel.pii_guard`，零重复正则）<br>④ `metric_honesty`（RecSys 泄漏陷阱、越界概率 `>1`、四域相对基线退化阻断）<br>⑤ `claim_vs_code`（交叉核验文档量化声明与实际 JSON 证据/磁盘路径）<br>⑥ `diff_bloat`（识别版本迭代中的静默截断与章节丢失） |
| `self_certify.py` | **自证伪皇冠明珠** | “吃自己的狗粮”：`self_certify_snapshot` 执行 **9 项非空真校验**（`incident_diagnoses`、`citation_grounding`、`doc_integrity`、`pptx_integrity`、`scd2_audit`、`saga_audit`、`secret_pii_scan`、`metric_honesty`、`hash_ledger`；默认 10 项动作白名单含 `HOLD_AND_ESCALATE`），签发带账本头 SHA-256 的加密证明证书（若哈希链已受损则拒签） |
| `site_export.py` | 离线知识/报告站 | 零 CDN 可检索静态 HTML 导出（深浅色切换、质量徽章、严格 XSS 转义） |
| `fixtures.py` | 对照测试夹具 | 内置 `honest_bundle` 与 `poisoned_slop_bundle`，供 `demo` 和单测证明 6 大门禁全部有效 |

---

### 2.6 `singularity/mcp/`、`singularity/web/` 与 `singularity/static/`

- **MCP stdio JSON-RPC 2.0（`singularity/mcp/server.py`）**：剥离 Windows PowerShell 管道常见 UTF-8 BOM（`\ufeff`），实现 `initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call` 及标准错误码（`-32700/-32600/-32601/-32602`），全部调用经 `AuditLog` 落库。暴露 **14 个跨全栈实时工具**：
  - Kernel / Truth：`sing_scd2_audit`、`sing_verify_ledger`、`sing_pii_scrub`、`sing_truth_audit`
  - Twin：`sing_twin_state`、`sing_inject_fault`、`sing_counterfactual_replay`
  - Lakehouse：`sing_gis_nearest`、`sing_recommend`、`sing_dlq_replay`
  - Brain：`sing_rag_query`、`sing_kg_neighbors`、`sing_run_workflow`、`sing_sentinel_latest`
- **OpenAPI 3.1.0（`singularity/mcp/openapi.py`）**：动态生成包含 `BearerAuth` 安全方案、`/metrics`、`/openapi.json` 与 `POST /api/security/pii-scrub` 在内的 **48 条路由规范**（与 `singularity/web/server.py` **48/48 精确对齐**，见 `#166`），由 `GET /openapi.json` 对外暴露；`singularity/mcp/config_example.json` 默认以 `python -m singularity.mcp.server --db ./singularity_state.db` 接入客户端。
- **Unified HTTP Gateway（`singularity/web/app.py` + `server.py`）**：`SingularityContext`（别名 `SingularityApp`，工厂 `build_context`）装配全部服务；`ThreadingHTTPServer` 强制 W3C `traceparent` 传播、令牌桶 `429 + Retry-After`、JWT + RBAC `401/403`、CSP 响应头与统一 JSON 错误包络。核心路由分组（48 条 OpenAPI 路径 + `/` 静态页）：
  - 基础与可观测（4）：`/health`、`/metrics`、`/openapi.json`、`/api/overview`
  - 认证（4）：`/api/auth/{login,refresh,logout,me}`
  - 孪生（6）：`/api/twin/{state,inject,execute,replay,postmortem,pptx}`
  - 湖仓（12）：`/api/lakehouse/{telemetry,alerts,orders,outbox,dlq/replay,scd2,gis/geojson,gis/nearest,saga/reserve,inventory,recommend,recommend/eval}`
  - 大脑（13）：`/api/brain/{ingest,rag/query,rag/bench,kg,workflows,workflows/run,react/run,sentinel,tutor,presales,aftersales,vram,eval}`
  - 真相门禁（5）：`/api/truth/{audit,demo-honest,demo-slop,ledger,ledger/verify}`
  - 安全 / MCP / 审计 / 外部集成（4）：`POST /api/security/pii-scrub`（Tab 6 实时 PII 脱敏沙箱）、`/api/mcp/tools`、`/api/audit/logs`、`/api/nasa/apod`（保留「知远」契约）
- **CLI 统一入口（`singularity/cli.py` + `singularity/__main__.py`）**：提供 7 个子命令：`demo`、`serve`、`mcp-stdio`、`truth-audit`、`scd2-audit`、`bench`、`ros2-ingest`（`pyproject.toml` 注册控制台脚本 `singularity = "singularity.cli:main"`；独立基准脚本位于 `scripts/bench_singularity.py`）。
- **零 CDN 6 标签指挥台（`singularity/static/index.html`）**：深浅色切换、内联 SVG（零外链、`116,861 B`），涵盖 ① Chaos Digital Twin ② Lakehouse/GIS/Saga ③ AI Brain/RAG/DAG ④ Truth Evidence Wall（含一键翻转 1 字符篡改警报） ⑤ Agent Studio & Sentinel ⑥ Security/RBAC/Metrics。

---

### 2.7 `ros2_bridge/` — 具身智能边缘桥接

- 共 **96 个文件**：`ros2_bridge/ros2_ws/`（89 文件，含 7 个可 `colcon build` 的 ROS 2 功能包 `patrol_interfaces`、`patrol_description`、`patrol_gazebo`、`patrol_core`、`patrol_navigation`、`patrol_vision`、`patrol_bringup` + `run_mock_demo.py` + `docker/`）、`ros2_bridge/project_docs/`（5 份设计/部署/教程/验证/OriginBot 迁移文档）与根目录 2 份文件（`README.md` + 适配器）。
- `ros2_bridge/singularity_ros2_adapter.py`：可选 `rclpy` `SingularityROS2BridgeNode` + 纯 Python stdlib CLI（`export-mock` / `run-mock` / `verify` / `node`），把实时 `/odom`、`/scan`、`/robot_status`、`/vision/detection` 或 `run_mock_demo.py --json` 打包为 **无 NaN 的 HMAC-SHA256 / 飞书 v2 签名载荷**，兼容 `singularity.kernel.crypto_auth`、`singularity.twin.ros2_packet` 与 `telemetry_events`。

---

## 三、统一 SQLite WAL Schema 总览

全系统共 **36 张核心表（`singularity.kernel.db.ALL_TABLES`）** 按 6 个分组收敛进单一 `SingularityDB`：

| 领域 | 表名清单 | 关键约束 / 职责 |
| :--- | :--- | :--- |
| **Auth & Audit**（4） | `users`, `refresh_tokens`, `revoked_jtis`, `audit_logs` | 密码加盐哈希、Refresh 家族追踪、JWT JTI 黑名单、独立提交审计日志 |
| **Durability**（5） | `idempotency_keys`, `outbox_events`, `inbox_applied`, `dead_letters`, `webhook_events` | 幂等租约与载荷哈希、事务外发事件、幂等消费去重表、死信重试队列、防重放 Webhook 记录 |
| **Time-Series / SCD2 / Ops**（9） | `timeline_events`, `dim_entity_scd2`, `dim_truck_scd2`, `dim_shipment_scd2`, `telemetry_events`, `alerts`, `orders`, `inventory_items`, `saga_runs` | 统一时序账本、三张同构 SCD2 时间区间表、GIS 遥测/告警、订单乐观锁版本号、库存 Saga 补偿流水 |
| **RecSys**（2） | `rec_items`, `rec_interactions` | 候选物料与用户行为日志（支撑 70/30 用户级切分与 LOO 防泄漏） |
| **Knowledge & AI**（13） | `documents`, `document_chunks`, `doc_diffs`, `kg_triples`, `workflows`, `workflow_runs`, `workflow_steps`, `react_runs`, `sentinel_items`, `sentinel_reports`, `vocab_book`, `products`, `eval_runs` | 文档/切片/Diff、双语三元组、动态 DAG 定义与执行步、ReAct 轨迹、哨兵研报增量、SM-2 生词本、参数化商品库、评测快照 |
| **Twin & Truth**（3） | `incidents`, `remediation_actions`, `evidence_ledger` | 故障单、置信度门控处置记录、**SHA-256 哈希链证据账本** |

### 核心域数据关系图（`erDiagram`）

```mermaid
erDiagram
    users ||--o{ refresh_tokens : "rotates"
    users ||--o{ audit_logs : "audited_by"
    telemetry_events ||--o{ alerts : "triggers"
    alerts ||--o{ outbox_events : "emits_atomically"
    outbox_events ||--o{ dead_letters : "retries_exhausted"
    orders ||--o{ saga_runs : "coordinated_by"
    inventory_items ||--o{ saga_runs : "reserves_compensates"
    incidents ||--o{ remediation_actions : "resolved_by"
    incidents ||--o{ react_runs : "diagnosed_by"
    documents ||--o{ document_chunks : "split_into"
    document_chunks ||--o{ kg_triples : "extracts"
    document_chunks ||--o{ react_runs : "cites_verbatim"
    incidents ||--o{ evidence_ledger : "stamped_into"
    remediation_actions ||--o{ evidence_ledger : "stamped_into"
    eval_runs ||--o{ evidence_ledger : "verified_into"
```

---

## 四、端到端全链路闭环时序图

下图展示了**从一次复合混沌故障注入，到反事实回放、`.pptx` 复盘交付并暴露给外部 MCP 客户端**的完整单机闭环：

```mermaid
sequenceDiagram
    autonumber
    participant User as 指挥台 / CLI / ROS2 Edge
    participant Twin as Twin (Facility + Chaos + Replay)
    participant Lake as Lakehouse (GIS + Outbox + SCD2 + Saga)
    participant Kernel as Kernel (PII + Breaker + Audit + Ledger)
    participant Brain as Brain (RAG + KG + ReAct + PPTX)
    participant Truth as Truth (6 Gates + Self-Certify)
    participant MCP as MCP stdio (14 Tools)

    User->>Twin: 1. 注入复合混沌故障 (Chaos Fault: 堵路/越界/PII/注入/宕机)
    Twin->>Twin: 2. 膨胀栅格 A* 重规划绕行 + 射线法地理围栏检测
    Twin->>Lake: 3. 推送标准化遥测与故障事件 (带 W3C traceparent)
    Lake->>Lake: 4. 滑窗检测告警 + 原子写入 Outbox + 推进 SCD2 + 订单升级
    Note over Lake,Kernel: 遇 API 宕机触发熔断 OPEN -> 积压 DLQ 待恢复重放
    Twin->>Kernel: 5. 所有含敏感字段/提示词注入载荷先过 PIIScrubber
    Kernel-->>Twin: 返回脱敏载荷 (raw_leaks=0) + 独立提交 AuditLog
    Kernel->>Brain: 6. 调用有界 ReAct IncidentCommander (工具白名单 + 注入拦截)
    Brain->>Brain: 7. 混合检索 BM25+TF-IDF+RRF+KG 邻域 -> 锁定逐字 SOP 引用
    Brain-->>Twin: 8. 输出置信度门控修复提案 (REROUTE_ASTAR / BLOCK_INJECTION / ...)
    Twin->>Truth: 9. 汇总运行快照，触发 6 大门禁 + self_certify
    Truth->>Kernel: 10. 追加 SHA-256 哈希链条目至 EvidenceLedger
    Truth-->>User: 返回 VERIFIED / BLOCKED 密码学证书与账本头哈希
    User->>Twin: 11. 发起反事实对比回放 (开护栏 vs 关护栏 / 单项消融)
    Twin-->>User: 返回碰撞/PII/注入/DLQ/MTTR/安全余量精确差值
    User->>Brain: 12. 导出 ECMA-376 .pptx 复盘报告并运行 validate_pptx_archive()
    Brain-->>User: 返回有效归档 (XML 与 .rels 全校验通过)
    MCP->>Kernel: 13. 外部 Agent 调用 sing_verify_ledger / sing_counterfactual_replay / sing_truth_audit
    MCP-->>User: 返回 BOM 安全 JSON-RPC 2.0 实时证据结果
```

---

## 五、安全与可靠性不变量对照表

| 编号 | 不变量 | 强制实现位置 | 验证手段 |
| :---: | :--- | :--- | :--- |
| **I-1** | 事务回滚绝不丢失安全审计记录 | `kernel/outbox.py` (`AuditLog`) | 回滚业务事务后断言 `audit_logs` 仍持久存在 |
| **I-2** | 任意 1 字符篡改哈希链必被检测 | `kernel/ledger.py` (`verify_chain`) | 翻转 `seq=N` 任一字符断言 `chain_valid=False` |
| **I-3** | Refresh Token 重放触发整条家族吊销 | `kernel/crypto_auth.py` | 并发重放旧 token 断言仅 1 次轮换、其余全部吊销 |
| **I-4** | 高并发抢购库存绝不为负、绝不超卖 | `lakehouse/saga.py` | 20 线程争抢 5 库存断言 `completed=5, oversold=false, final_qty=0` |
| **I-5** | SCD2 有效区间无重叠、无多当前、无缺口 | `kernel/scd2.py` (`audit`) | 随机变更压测 + 脏数据注入探针验证 5 类畸形全检出 |
| **I-6** | 出站 LLM 提示词与复盘报告零明文敏感信息 | `kernel/pii_guard.py` + `brain/router.py` | 注入手机/邮箱/ID/银行卡/API Key 验证 `raw_leaks=0` |
| **I-7** | 逐字引用必须真实存在于源切片 | `truth/gates.py` (`citation_grounding`) | 伪造/改写半句引用断言 `BLOCKED` |
| **I-8** | Web UI 零外部资源、防 XSS、防越权 | `web/server.py` + `static/index.html` | 静态扫描 0 外链标签 + `401/403` 越权矩阵 + CSP 检查 |

---

## 六、单机原型 → 生产分布式替换插槽

| 当前单机组件 | 生产替换目标 | 对应仓库蓝图位置 |
| :--- | :--- | :--- |
| `SingularityDB` (SQLite WAL) | MySQL PXC 3 节点 / PostgreSQL | `infra/docker/docker-compose.yml`（PXC profile） |
| `TransactionalOutbox` (SQLite) | Kafka KRaft + Flink CDC / Debezium | `infra/sql/flink_cdc_pipeline.sql`、`infra/docker/` |
| `LakehousePipeline` 内存滑窗 | Spark Streaming + ClickHouse + Superset | `infra/spark_streaming_job.py`、`infra/sql/clickhouse_ddl.sql` |
| `KnowledgeEngine` 进程内 KG | Neo4j 图数据库 + Celery OCR Worker + Redis | `infra/sql/neo4j_import.cypher`、`infra/celery_worker.py` |
| `local_deterministic` 路由 | Ollama GGUF / vLLM / OpenAI / DeepSeek | `infra/gpu_finetune/`、`ModelRouter` |
| Python 密集循环 | Rust + `PyO3` 扩展 Crate | `infra/rust_ext/` |
| `ThreadingHTTPServer` | Docker + K8s Deployment/HPA + Helm + Harbor | `infra/k8s/`、`infra/helm/`、`infra/jenkins/` |
| `mode:=mock` 2D 仿真 | Gazebo Harmonic (`sim`) → OriginBot RDK X5 (`real`) | `ros2_bridge/` |
