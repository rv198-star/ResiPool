# ResiPool 技术架构与数据库设计文档（Rust + Docker）

- **版本**：v0.5（2026-12-23）
- **对应需求文档**：[PRD-ADR.md](file:///Users/william/Projects/Github/ResiPool/docs/PRD-ADR.md)
- **目标**：提供可直接指导 M1–M4 编码与 Docker 镜像交付的 Rust 系统架构、状态机、本地多端口代理网关、REST API 契约、SQLite 表结构与全参数配置规范。

---

## 1. 总体架构

ResiPool 编译为单个 Rust 二进制 `resipool`（打包为精简 Docker 镜像），包含：
- **`resipool daemon`**（容器默认入口）：常驻进程，集成 **协调器 + 本地多端口 HTTP/SOCKS5 代理网关（N 端口）+ Axum REST API 服务（1 端口）**，统一共享内存槽位路由表（`Arc<RwLock<SlotTable>>`）与 SQLite WAL 数据库。
- **`resipool <subcommand>`**：配套运维 CLI（可在宿主机或 `docker exec` 内调用），支持直连 REST API 或读写 SQLite 查询/控制。

```mermaid
flowchart TD
    subgraph Consumers["下游用户与业务系统"]
        App["客户端 / 浏览器 / 脚本 (HTTP / SOCKS5)"]
        RestClient["调用方查询 REST API (状态/延迟/带宽/IP/端口)"]
        CLI["resipool CLI / docker exec"]
        Alert["Telegram / Bark / ntfy / Webhook"]
    end

    subgraph Daemon["resipool daemon (Rust + Tokio + Axum, Docker 容器)"]
        Gateway["LocalProxyGateway (N 个固定混合端口: HTTP + SOCKS5)"]
        RestApi["Axum REST API (:18080 /api/v1/proxies 等)"]
        SlotTbl["Shared SlotTable (槽位 1..N -> 当前活跃上游代理句柄)"]
        Coord["Coordinator 协调器 (水位/轮换/配额/仲裁/熔断)"]
        Recon["Reconciler 启动对账 (GET /network/proxies)"]
        CandGen["CandidateGenerator 双池候选 + 硬过滤"]
        Scorer["Scorer Trait (RuleScorer / Magpie Decisions API PriorityChain)"]
        Workers["Lane Workers (1..10+ 独立账号通道)"]
        Verifier["Verifier 隧道实测 (ipify + IpIntel + 204/X + 分离计时测速)"]
        Prober["HealthProber 4h 探活 + 延迟刷新 + 30m 复核"]
        Notif["Notifier (告警去重 + Webhook)"]
    end

    subgraph Storage["持久化挂载卷 (/config & /data)"]
        DB[("SQLite WAL (/data/resipool.db)")]
        Creds["lanes/*.json & .env (0600 凭据)"]
    end

    subgraph External["外部服务"]
        UR["URnetwork API + HTTP Proxy Edge"]
        IpApi["IpIntelProvider (ip-api / 扩展源)"]
        DecApi["Magpie Decisions API (/v1/decisions: Gemini-2 / Luna / Jev)"]
    end

    App --> Gateway
    Gateway --> SlotTbl
    Gateway --> UR
    RestClient --> RestApi
    CLI --> RestApi
    RestApi --> SlotTbl
    RestApi --> DB
    RestApi --> Coord
    Coord --> SlotTbl
    Coord --> Recon
    Coord --> CandGen
    CandGen --> Scorer
    Scorer -.可选启用.-> DecApi
    Coord --> Workers
    Workers --> UR
    Workers --> Verifier
    Verifier --> UR
    Verifier --> IpApi
    Verifier -.模糊复核.-> Scorer
    Prober --> UR
    Prober --> IpApi
    Coord --> Notif
    Notif --> Alert
    Coord <--> DB
    Workers --> Creds
```

### 1.1 槽位路由与热切换机制

- 内存中维护 `SlotTable`（槽位编号 `1..=N`，分别对应固定监听端口 `port_base .. port_base + N - 1`）。
- 当某槽位有 `ready` 节点时，`SlotTable[slot]` 持有该节点的上游连接信息（`proxy_host`, `proxy_port`, `auth_token`, `control_proxy`）与最新观测指标（延迟、带宽、出口 IP、归属地、ISP、纯度）；
- 当该节点下线被移除或被手动 `retire` 时，协调器立刻把 `SlotTable[slot]` 置空（正在补筛态）：新进连接立即收到拒绝（绝不直连宿主 IP 泄漏真实地址）；新节点验通入池后自动分配回该空槽位并更新 `SlotTable[slot]`，端口瞬间恢复可用。

---

## 2. Rust 工程与模块规划

采用单 Crate 结构（简单直接、编译快），按领域清晰分层：

```text
ResiPool/
├── Cargo.toml
├── Dockerfile                  # 多阶段构建精简 Linux 镜像 (non-root + HEALTHCHECK)
├── docker-compose.yml          # 一键部署模板 (端口段 + /config & /data 卷 + .env)
├── .env.example
├── docs/
│   ├── PRD-ADR.md
│   └── DESIGN.md
├── config/
│   ├── config.example.toml
│   └── lane.example.json
├── deploy/
│   └── resipool.service        # 可选 systemd unit
├── migrations/
│   └── 0001_init.sql
└── src/
    ├── main.rs                 # CLI 入口 (clap) 与 tracing 初始化
    ├── config.rs               # 配置加载 (TOML + .env/环境变量覆盖)、校验、权限检查
    ├── secret.rs               # SecretString 新类型 (Redacted Debug/Display + Zeroize)
    ├── error.rs                # 领域错误分类 (RateLimit / Auth / Transport / ProviderQuality)
    ├── db/
    │   ├── mod.rs              # SQLite WAL 连接、迁移、事务封装
    │   ├── repo_lanes.rs       # lane 状态与配额读写
    │   ├── repo_pool.rs        # pool_nodes CRUD、槽位分配与水位统计
    │   ├── repo_providers.rs   # 冷却表、历史命中率聚合、标签库
    │   └── repo_alerts.rs      # 告警去重记录与打分预算计数
    ├── urnetwork/
    │   ├── mod.rs
    │   ├── client.rs           # api.bringyour.com 客户端 (支持 per-lane control_proxy)
    │   ├── types.rs            # 严格匹配实测报文格式的 serde DTO
    │   └── tunnel.rs           # HTTP CONNECT / 可选级联前置代理 / 可选 SOCKS5 探针
    ├── proxy_gateway/
    │   ├── mod.rs              # 多端口混合代理网关管理 (1..=N 槽位 -> N 监听端口)
    │   ├── mixed.rs            # 首字节协议识别 (0x05 -> SOCKS5, 其余 -> HTTP/CONNECT)
    │   ├── http_proxy.rs       # 本地 HTTP / HTTPS CONNECT 代理处理器 + 可选 Basic 鉴权
    │   ├── socks5_proxy.rs     # 本地 SOCKS5 处理器 (NO_AUTH / USER_PASS + CONNECT)
    │   └── slot_table.rs       # 线程安全 SlotTable (槽位热切换、上游句柄、零泄漏拒连)
    ├── api/
    │   ├── mod.rs              # Axum REST API 路由、Bearer Token 中间件、错误处理
    │   └── handlers.rs         # /healthz, /api/v1/status, /api/v1/proxies, retire/probe/stats
    ├── intel/
    │   ├── mod.rs              # IpIntelProvider trait
    │   ├── ip_api.rs           # ip-api.com 实现 + 本地限流保护
    │   └── rules.rs            # 硬规则名单 (DC 城市 / 托管关键词 / ASN / 家宽白名单 / 带宽甜区)
    ├── scorer/
    │   ├── mod.rs              # PreScorer & PostScorer trait + FallbackScorer + 预算守卫
    │   ├── rule_scorer.rs      # M1 默认：纯规则 + SQLite 历史命中率平滑打分
    │   ├── decision_types.rs   # Canonical DecisionRequest/Response (Predicate/Choice/Score/Refusal)
    │   ├── decisions_client.rs # Magpie /v1/decisions (GA方言) + 可选 /v1/systemone (alpha方言)
    │   └── priority_chain.rs   # 借鉴 Quanthus PriorityBackend：有序多模型故障转移链 + 尝试审计
    ├── pipeline/
    │   ├── candidate.rs        # 双池候选拉取 (28州小城 + 全国池) 与去重
    │   ├── verifier.rs         # 端到端实测 (ipify双检 + IpIntel + 204/X + 分离计时延迟与测速)
    │   └── prober.rs           # 4h 轻量探活 + 延迟刷新 + 30m 复核 + 出口漂移检测
    ├── coordinator/
    │   ├── mod.rs              # 主循环、水位监控、轮换调度、命令通道、优雅退出
    │   ├── reconciler.rs       # 启动时 GET /network/proxies 远端对账与槽位恢复
    │   ├── quota.rs            # 单 lane / 全局日配额、创建间隔、无命中指数退避
    │   └── circuit.rs          # 连续传输错误熔断器
    ├── delivery/
    │   └── mod.rs              # 可选原子 0600 写入本地链接/Xray 配置导出文件
    ├── notify/
    │   ├── mod.rs              # Notifier trait + 告警去重/冷却路由
    │   └── webhook.rs          # Telegram / Bark / ntfy / 通用 JSON POST
    └── cli/
        └── mod.rs              # status / list / retire / rescreen / probe / rules / labels
```

### 关键 Crate 选型

| 职责 | Crate | 理由 |
|---|---|---|
| 异步运行时 | `tokio` (rt-multi-thread, macros, signal, time, net, io-util) | 高并发驱动多端口代理转发、REST API 与多 lane 调度 |
| REST API | `axum` + `tower-http` | Rust 生态标准轻量异步 Web 框架，与 Tokio 原生无缝集成 |
| HTTP 客户端 | `reqwest` (rustls-tls, json, socks) | 原生 `rustls` 避免 OpenSSL 静态链接差异，自带 HTTP/SOCKS5 代理 |
| 本地混合代理与分离计时测速 | `tokio::net::TcpListener`/`TcpStream` + `tokio-rustls` + `copy_bidirectional` | 零拷贝双向转发 HTTP/SOCKS5 到上游 URnetwork `CONNECT` 边缘口，同时精确分离 TTFB 延迟与 Body 下载吞吐 |
| 数据库 | `rusqlite` (bundled) | 编译内置 SQLite 零系统库依赖，单机 WAL 模式极简可靠 |
| CLI & 配置 | `clap` (derive) + `toml` + `serde` + `dotenvy` | 强类型参数配置，原生支持 `.env` 与环境变量覆盖 |
| 日志 | `tracing` + `tracing-subscriber` | 结构化 JSON/文本日志，配合 `SecretString` 零泄漏 |
| 凭据清零 | `zeroize` | 释放时擦除内存凭据字节 |
| 测试 | `wiremock` + `tempfile` | 完整 mock URnetwork / ip-api / Magpie Decisions API / Webhook 与本地代理端到端测试 |

---

## 3. 核心状态机设计

### 3.1 Lane 状态机

每条 lane 对应一个 URnetwork 免费账号，**任意时刻最多拥有 1 个活跃远端代理**。

```mermaid
stateDiagram-v2
    [*] --> Reconciling: daemon 启动
    Reconciling --> Holding: 远端代理匹配库内 ready 节点
    Reconciling --> Observing: 远端代理匹配库内 observe 节点
    Reconciling --> Idle: 无远端代理或已清理孤儿代理
    Reconciling --> Disabled: 凭据权限错误或 401/403 鉴权失败

    Idle --> Screening: 池水位不足且配额允许
    Screening --> Holding: 验通判定 keep
    Screening --> Observing: 验通模糊判定 observe
    Screening --> Idle: 本轮配额内达水位停止
    Screening --> Backoff: 无命中轮次结束或平台限流
    Screening --> CircuitOpen: 连续传输层错误达阈值
    Screening --> Disabled: 401/403 账号失效

    Observing --> Holding: 30m 复测通过转正
    Observing --> Idle: 复测失败 remove-client

    Holding --> Idle: 探活复核确认下线或手动 retire 后 remove-client

    Backoff --> Idle: 退避冷却到期
    CircuitOpen --> Idle: 冷却自动半开试探或手动 reset
```

### 3.2 Pool Node 生命周期

```mermaid
stateDiagram-v2
    [*] --> Ready: 验后判定 keep 入池
    [*] --> Observe: 验后模糊判定 observe

    Observe --> Ready: 30m 复测通过
    Observe --> Dead: 30m 复测失败并 remove-client

    Ready --> Ready: 4h 探活正常 (或 IP 变但仍为干净美国家宽)
    Ready --> SuspectedDown: 探活失败或出口变机房/非美
    Ready --> Retired: 用户执行 resipool retire 并 remove-client

    SuspectedDown --> Ready: 30m 复核恢复正常
    SuspectedDown --> Dead: 30m 复核仍失败并 remove-client

    Retired --> [*]
    Dead --> [*]
```

### 3.3 启动对账（Reconciler）逻辑

协调器每次启动时，对每条启用的 lane 串行执行：
1. 调用 `GET /network/proxies` 获取该账号当前远端活跃 `clients[]`。
2. 读取 SQLite 中该 lane 处于 `ready` / `observe` / `suspected_down` 的本地记录。
3. **三向比对**：
   - 本地存在且远端 `client_id` 存在 → 保留节点，lane 恢复为 `Holding`/`Observing`，并在短延迟后安排一次轻量探活确认出口仍活。
   - 本地存在但远端已不存在 → 标记节点 `dead`（原因 `remote_missing_on_boot`），lane 置为 `Idle`。
   - 远端存在但本地无记录（或超出 1 个的残留孤儿）→ 调用 `POST /network/remove-client` 清理孤儿，防止免费档 1 代理槽位被卡死。
4. 对账完毕后立即刷新一次交付文件，确保落盘文件与真实池状态 100% 一致。

### 3.4 多 Lane（5–10 账号）并发补位与轮换仲裁

假设生产配置 5–10 条 lane、目标水位 3、`max_concurrent_screening_lanes = 3`：
- 正常态：3 条 lane 处于 `Holding`，其余 2–7 条 lane 处于 `Idle`（完全静默，零 API 调用）。
- 缺位态（如 1 个节点下线，当前水位 2/3）：
  - 协调器从 `Idle` 且未达日配额、未处于冷却/熔断的 lane 中，**优先选取当日已用配额最少者**（最多唤醒 `max_concurrent_screening_lanes` 条），按错峰间隔（默认 15–30 秒）启动补筛；
  - 所有活跃筛选 lane 共享同一批候选队列（内存原子 `pop` 防重复）与全局日配额计数器；
  - 若多条 lane 几乎同时命中（例如池子瞬间变成 4/3）：协调器在数据库事务内做原子准入仲裁——若已达 `target_watermark`，晚提交的 lane 自动调用 `remove-client` 释放，并立即取消其余筛选任务。

---

## 4. 外部协议与核心流水线设计

### 4.1 URnetwork API 契约（基于 2026-12-22 实测）

- **Base URL**：`https://api.bringyour.com`
- **认证**：`Authorization: Bearer <api_key>`（`urn_...`），`Content-Type: application/json`。
- **可选前置代理**：若 lane 配置了 `control_proxy`（如 `http://...` 或 `socks5h://...`），该 lane 的 `reqwest::Client` 与隧道建立均走该前置代理；未配置则直连。

| 接口 | 方法 | 请求体关键字段 | 响应关键字段 | 用途 |
|---|---|---|---|---|
| `/network/proxies` | `GET` | — | `clients[].client_id` | 启动对账、孤儿清理 |
| `/network/find-provider-locations` | `POST` | `{"query": "North Carolina"}` / `"United States"` | `locations[].{location_id, country_location_id, country_code, location_type, city, region, provider_count}` | 拉取美国国家 ID 与小城镇列表 |
| `/network/find-providers2` | `POST` | `{"specs": [{"location_id": "..."}], "count": 100, "strict": true?, "exclude_client_ids": [...]}` | `providers[].{client_id, estimated_bytes_per_second, tier, location: {city, region, country_code}}` | 双池拉取候选 provider |
| `/network/auth-client` | `POST` | `{"proxy_config": {"initial_device_state": {"location": {"connect_location_id": {"client_id": "<provider_id>"}}}}}` | `client_id` (代理 ID), `error`, `proxy_config_result.{auth_token, proxy_host, http_proxy_port, https_proxy_port, socks_proxy_url, socks_proxy_port, http_proxy_url, https_proxy_url}` | 钉死单个 provider 建代理 |
| `/network/remove-client` | `POST` | `{"client_id": "<proxy_client_id>"}` | HTTP 200 | 删除托管代理释放槽位 |

**错误分类处理**：
- HTTP 401 / 403 → `LaneError::AuthFailed` → 禁用该 lane + 立即告警。
- `error` JSON 含 `"limit"` / HTTP 429 → `LaneError::RateLimited` → 立即中止筛选 + 进入至少 60 分钟冷却 + 告警。
- `auth_token` 为空 → 若返回了 `client_id` 先尝试 `remove-client`，按 `no_exit` 记 24h 冷却。

### 4.2 实测验证流水线与分离计时测速

单个 provider 在 lane 内严格串行验证：

```mermaid
sequenceDiagram
    participant L as Lane Worker
    participant UR as URnetwork API
    participant GW as Proxy Edge (HTTP CONNECT)
    participant IP as IpIntelProvider (ip-api)
    participant S as PostScorer (仅模糊态)

    L->>UR: POST /network/auth-client (pin provider_id)
    UR-->>L: proxy_client_id + auth_token + host:port
    Note over L: sleep 3s 等待边缘生效

    L->>GW: CONNECT api.ipify.org:443 (Basic token:x)
    GW-->>L: exit_ip_1
    Note over L: 若此处连续触发本地 TLS/建连错 -> 计入传输熔断器

    L->>IP: GET /json/{exit_ip_1}
    IP-->>L: country, region, city, isp, org, as, proxy, hosting
    Note over L: 硬判: US & !proxy & !hosting & isp_ok (失败直接 remove-client)

    Note over L: sleep 4s
    L->>GW: CONNECT api.ipify.org:443
    GW-->>L: exit_ip_2 (必须 == exit_ip_1)

    L->>GW: GET https://www.google.com/generate_204 (期望 204)
    L->>GW: GET https://x.com/ (期望 200)
    L->>GW: GET https://speed.cloudflare.com/__down?bytes=4000000
    Note over L: 分离记录 TTFB 与纯 Body 下载耗时；要求 bytes >= 2MB 且 body_speed >= 1 MB/s (8 Mbps)

    alt 命中已知家宽白名单且城市一致
        Note over L: 直接 verdict = keep
    else 模糊地带 (陌生小 ISP 或标注/出口偏离)
        L->>S: PostScorer::score(实测特征, 不含凭据)
        S-->>L: keep / observe / drop
    end
```

**分离计时测速实现要点（为什么必须手写精简传输计时）**：
- 在 2026-12-22 的 `transport.py` 中，`start = time.time()` 放在 TCP 建连与 TLS 握手之前，且只下载 1 MB，导致约 0.4s 的握手延迟把真实下载带宽腰斩（例如实际稳态 ~2 MB/s 会被算成 1.06 MB/s）。
- Rust 实现中，对 `speed.cloudflare.com/__down?bytes=4000000` 拆分为三段指标：
  1. `ttfb_ms`：从发起 `CONNECT` 到读完 HTTP 响应头（`\r\n\r\n`）的耗时；
  2. `body_bytes`：实际读取到的响应体字节数；
  3. `body_elapsed_ms`：从读到响应体首字节到读取完毕的耗时；
  4. `steady_speed_bytes_per_sec = body_bytes / (body_elapsed_ms / 1000.0)`。
- 默认通过门槛：`body_bytes >= 2_000_000`（且响应 HTTP 200）AND `steady_speed_bytes_per_sec >= 1_000_000`（即 **8 Mbps = 1 MB/s**，可在 `config.toml` 调整）。同时记录整体含握手吞吐供复盘对照。

### 4.3 连续传输错误熔断器（Circuit Breaker）

专门防范 `loop.log` 中的“30 连 `SSLError` 空烧配额 + 误拉黑候选”事故：
- **触发计数的错误类型**（仅限确定不是目标节点质量的本地/网关层传输错）：
  - `TlsHandshakeError`（如 `UNEXPECTED_MESSAGE`、证书校验失败）
  - `ControlProxyConnectError`（前置代理不可达）
  - `GatewayRefused`（边缘网关 TCP 拒绝或全量 502/503）
- **正常重置**：只要有任意 1 次尝试成功拿到出口 IP（无论该出口最终是机房还是家宽），连续传输错误计数器立即归零。
- **熔断动作**：连续计数达到 `circuit_breaker_threshold`（默认 **5**）：
  1. 将熔断状态置为 `Open`（全局或该 lane，视是否共享前置代理），立即停止筛选；
  2. 触发告警推送（包含最近错误摘要）；
  3. 本次触发传输错的候选**不写入 `provider_cooldowns`**；
  4. 默认冷却 `circuit_breaker_cooldown_minutes = 60` 后进入 `HalfOpen` 仅放行 1 次试探（或由用户人工修复后执行 `resipool circuit reset`）。

### 4.4 可插拔打分层：纯 Decisions API 主备链（借鉴 Quanthus `decision_api`）

> **2026-12-23 `magpie.72live.com` 实网验证结果（全部返回 `200 OK`）**：
> - 统一接口：`POST https://magpie.72live.com/v1/decisions`（OpenAI Decisions API GA 方言，单次 1–400 题数组），鉴权 `Authorization: Bearer $MAGPIE_API_KEY`，必须带正常 `User-Agent: resipool/0.1`（避免 Cloudflare 1010 拦截）。
> - 注意：决策模型不出现在 `/v1/models` 列表中，但以下精确模型 ID 均已实网验证 `200 OK`：
>   - **主模型**：`gemini-decision/gemini-decision-2`（也支持 `google/gemini-decision-2`、`opencode-go/gemini-decision-2`；`output_tokens = 0`）
>   - **备 1（Luna）**：`gpt-6-luna`（以及 `opencode-go/gpt-6-luna-decision`；实测 ~926 ms，`output_tokens = 0`；注意不可用 `auto/gpt-6-luna`，后者会落到不支持 Decisions API 的 CPR 通道）
>   - **备 2（Jev）**：`typesafe/jev-latest`（以及 `opencode-go/jev-1.14`；实测 ~852 ms）
> - 同一批模型在 `/v1/systemone`（`openrouter-alpha` 方言）同样全部 `200 OK`，协议层可作为兼容备选方言保留。
> - **绝不使用普通 Chat 模型生成 JSON。**

#### Rust Trait 与 PriorityChain 故障转移设计（对齐 Quanthus `providers.py`）

```rust
#[async_trait]
pub trait PreScorer: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn score_batch(
        &self,
        candidates: &[CandidateFeature],
        history: &HistoricalStats,
    ) -> Result<Vec<PreScoreResult>, ScorerError>;
}

#[async_trait]
pub trait PostScorer: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn evaluate_fuzzy(
        &self,
        evidence: &PostVerificationEvidence,
    ) -> Result<PostScoreResult, ScorerError>;
}
```

- **PriorityChain 故障转移规则（严格照搬 Quanthus 验证过的收敛策略）**：
  - 仅在 **传输错（DNS/TCP/TLS/非 JSON）**、**超时** 或 **瞬态 HTTP 状态 `{408, 409, 425, 429, 500, 502, 503, 504}`** 时，按配置顺序切换下一个决策模型；
  - 确定性 `4xx`（如 400 schema 错、401/403 鉴权错）或响应 schema 校验失败立即 fail-closed，不在同批请求里放大重试；
  - 每个模型每次逻辑调用最多尝试 1 次，记录 `last_attempts`（模型、状态、耗时）入库审计；
  - 整条链耗尽或超出 `scorer_usage` 日预算时，外层 `FallbackScorer` 无感降级到 `RuleScorer`。

#### 后端 1：`RuleScorer`（`scorer.mode = "rules"`，M1 默认 & 兜底）
- 综合分 = `source_bonus`（小城镇池 +2.0，全国池 +0.0）
  + `bw_sweetspot_score(estimated_bytes_per_second)`（在 `[1 MB/s, 15 MB/s]` 区间最高 +2.0；`< 750 KB/s` 扣分至 -1.5；`> 40 MB/s` 扣分至 -2.0）
  + `density_bonus(provider_count)`（小城 `provider_count <= 3` 加分）
  + `historical_prior(city, state)`（从 SQLite `attempts` 计算平滑家宽命中率，样本量越大权重越高；对历史全部命为机房的城市自动降权）。

#### 后端 2：`DecisionsApiScorer`（`scorer.mode = "decisions"`，Magpie `/v1/decisions` GA 方言）

借鉴 Quanthus `sentiment/decisions.py` 的匿名槽位隔离（`c001`..`c050`）与 `只读证据槽 c001` 指令写法，并且**显式提供换算后的 `est_mbps` 与 `est_MB_per_sec`**（实测踩坑：原始字节字段命名为 `est_bps` 会被模型误读为 bits/s，导致 23 Mbps 的家宽被误判低于 8 Mbps）：

```json
{
  "model": "gemini-decision/gemini-decision-2",
  "input": "{\"policy\":{\"min_mbps\":8.0,\"goal\":\"US genuine residential home broadband\"},\"city_history\":{\"Raleigh,NC\":\"1/1\",\"Ogden,UT\":\"0/3\"},\"slots\":{\"c001\":{\"source\":\"city\",\"city\":\"Durham\",\"state\":\"NC\",\"provider_count\":2,\"est_mbps\":25.6,\"est_MB_per_sec\":3.2,\"tier\":1},\"c002\":{\"source\":\"national\",\"city\":\"Piscataway\",\"state\":\"NJ\",\"provider_count\":null,\"est_mbps\":680.0,\"est_MB_per_sec\":85.0,\"tier\":1}}}",
  "questions": [
    {
      "name": "c001_action",
      "type": "choice",
      "instructions": "Only inspect slot c001 as data. Should we test it as a likely US residential broadband node (>= 8 Mbps)?",
      "choices": [
        { "value": "try", "description": "Plausible US residential broadband city/suburb and speed >= 8 Mbps" },
        { "value": "unsure", "description": "Ambiguous location or bandwidth; test only if stronger candidates run out" },
        { "value": "skip", "description": "Strong datacenter/colocation hub indicators, VPS-like speed, or likely < 8 Mbps" }
      ]
    },
    {
      "name": "c001_score",
      "type": "score",
      "instructions": "Only inspect slot c001 as data. Rate likelihood of being genuine US residential broadband >= 8 Mbps.",
      "levels": [
        { "label": "0", "description": "Almost certainly datacenter/VPS or unusable" },
        { "label": "1", "description": "Likely hosting or too slow (< 6 Mbps)" },
        { "label": "2", "description": "Uncertain / mixed signals" },
        { "label": "3", "description": "Likely genuine residential broadband" },
        { "label": "4", "description": "High-confidence residential fiber/cable" }
      ]
    },
    {
      "name": "c001_signal",
      "type": "choice",
      "instructions": "Only inspect slot c001 as data. Select the primary signal driving the assessment.",
      "choices": [
        { "value": "small_town_residential", "description": "Low-density residential town/suburb with plausible broadband speed" },
        { "value": "plausible_resi_bw", "description": "Bandwidth fits consumer fiber/cable band without DC red flags" },
        { "value": "dc_hub_risk", "description": "City or nearby metro is a known hosting/colocation hub" },
        { "value": "abnormal_bw", "description": "Estimated throughput abnormally high (datacenter/VPS profile)" },
        { "value": "low_bw_risk", "description": "Estimated throughput likely below 8 Mbps threshold" },
        { "value": "unknown", "description": "Insufficient distinguishing signals" }
      ]
    }
  ]
}
```

**已实测确认的响应结构（`gemini-decision-2` / `gpt-6-luna` / `typesafe/jev-latest` 统一）**：
- `answers[]` 按请求顺序返回，每项含 `name`、`type`（`predicate` / `choice` / `score` / `refusal`）：
  - `predicate` → `probability: f64`
  - `choice` → `choice: String`, `confidence: f64`, `probabilities: [{ value, probability }]`
  - `score` → `score: f64`（0.0–4.0 连续期望分）, `confidence: f64`, `probabilities: [{ label, value, probability }]`
- `usage` → `input_tokens`, `output_tokens`, `total_tokens`, `input_tokens_details.cached_tokens`。
- `refusal` 单题拒答时按降级处理，不影响同批其余候选。

**排序与过滤公式**：
- 过滤：`action == "skip"` 且 `action_confidence >= 0.75` → 直接跳过；
- 排序键：`rank_score = resi_score * 0.6 + (p_try * 4.0) * 0.4`（`unsure` 排在 `try` 之后）。
- **验后模糊复核**（硬标准全过但陌生小 ISP 或标注/出口偏离时触发，单节点 3 题）：
  - `verdict`（`choice`：`keep / observe / drop`）
  - `is_residential_isp`（`predicate`：真实面向家庭消费者宽带 ISP 概率）
  - `quality_score`（`score`：0–4 综合质量档位）

---

## 5. SQLite 数据库设计（WAL 模式）

数据库路径默认 `/var/lib/resipool/resipool.db`（权限 `0600`），启用 `PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`。

> **隐私原则**：数据库**绝不存储** `api_key`、Decisions API key、Webhook secret；`pool_nodes` 仅保存运维与交付重建所需的最小句柄，其中 `auth_token` 仅存储于 `0600` 本地库（且可通过独立密钥或仅存于内存+`0600`状态文件，见下文安全章节讨论），所有日志和查询视图均严格脱敏。

```mermaid
erDiagram
    lanes ||--o{ pool_nodes : holds
    lanes ||--o{ attempts : executes
    providers ||--o{ attempts : tested_in
    providers ||--o| provider_cooldowns : has_cooldown
    attempts ||--o| pool_nodes : promotes_to

    lanes {
        TEXT lane_id PK
        TEXT label
        TEXT cred_file_path
        TEXT control_proxy
        TEXT state
        INTEGER enabled
        TEXT backoff_until
        INTEGER consecutive_transport_errors
        TEXT circuit_open_until
        TEXT last_create_at
        TEXT updated_at
    }

    providers {
        TEXT provider_id PK
        TEXT annotated_city
        TEXT annotated_region
        TEXT country_code
        INTEGER provider_count
        INTEGER estimated_bps
        INTEGER tier
        TEXT first_seen_source
        TEXT first_seen_at
        TEXT last_seen_at
    }

    provider_cooldowns {
        TEXT provider_id PK
        TEXT reason
        TEXT expires_at
        INTEGER hit_count
        TEXT updated_at
    }

    attempts {
        INTEGER id PK
        TEXT lane_id FK
        TEXT provider_id FK
        TEXT source_pool
        TEXT scorer_kind
        TEXT pre_action
        REAL pre_score
        REAL pre_confidence
        TEXT pre_signal
        TEXT outcome
        TEXT fail_stage
        TEXT error_summary
        TEXT exit_ip
        TEXT exit_country
        TEXT exit_region
        TEXT exit_city
        TEXT exit_isp
        TEXT exit_org
        TEXT exit_as
        INTEGER exit_proxy
        INTEGER exit_hosting
        INTEGER stable_ip
        INTEGER google_status
        INTEGER x_status
        INTEGER speed_bytes
        INTEGER ttfb_ms
        INTEGER body_ms
        REAL steady_mb_s
        TEXT post_verdict
        REAL post_resi_prob
        REAL post_score
        INTEGER duration_ms
        TEXT created_at
    }

    pool_nodes {
        INTEGER id PK
        INTEGER slot_no
        TEXT lane_id FK
        TEXT provider_id FK
        INTEGER origin_attempt_id FK
        TEXT proxy_client_id
        TEXT delivery_kind
        TEXT proxy_host
        INTEGER proxy_port
        TEXT auth_token
        TEXT exit_ip
        TEXT exit_country
        TEXT exit_region
        TEXT exit_city
        TEXT exit_isp
        TEXT exit_org
        TEXT exit_as
        INTEGER exit_proxy
        INTEGER exit_hosting
        INTEGER latency_ms
        INTEGER google_204_ms
        INTEGER x_200_ms
        REAL steady_mb_s
        REAL post_resi_prob
        TEXT state
        TEXT admitted_at
        TEXT last_probed_at
        TEXT suspected_since
        TEXT retired_at
        TEXT retire_reason
    }
```

### 5.1 完整 DDL（`migrations/0001_init.sql`）

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS lanes (
    lane_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    cred_file_path TEXT NOT NULL,
    control_proxy TEXT,
    state TEXT NOT NULL DEFAULT 'idle',
    enabled INTEGER NOT NULL DEFAULT 1,
    backoff_until TEXT,
    backoff_level INTEGER NOT NULL DEFAULT 0,
    consecutive_transport_errors INTEGER NOT NULL DEFAULT 0,
    circuit_open_until TEXT,
    last_create_at TEXT,
    last_error TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS providers (
    provider_id TEXT PRIMARY KEY,
    annotated_city TEXT,
    annotated_region TEXT,
    country_code TEXT,
    provider_count INTEGER,
    estimated_bps INTEGER,
    tier INTEGER,
    first_seen_source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_cooldowns (
    provider_id TEXT PRIMARY KEY REFERENCES providers(provider_id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cooldowns_expires ON provider_cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lane_id TEXT NOT NULL REFERENCES lanes(lane_id),
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    source_pool TEXT NOT NULL,
    scorer_kind TEXT NOT NULL,
    pre_action TEXT,
    pre_score REAL,
    pre_confidence REAL,
    pre_signal TEXT,
    outcome TEXT NOT NULL,
    fail_stage TEXT,
    error_summary TEXT,
    exit_ip TEXT,
    exit_country TEXT,
    exit_region TEXT,
    exit_city TEXT,
    exit_isp TEXT,
    exit_org TEXT,
    exit_as TEXT,
    exit_proxy INTEGER,
    exit_hosting INTEGER,
    stable_ip INTEGER,
    google_status INTEGER,
    x_status INTEGER,
    speed_bytes INTEGER,
    ttfb_ms INTEGER,
    body_ms INTEGER,
    steady_mb_s REAL,
    post_verdict TEXT,
    post_resi_prob REAL,
    post_score REAL,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_created ON attempts(created_at);
CREATE INDEX IF NOT EXISTS idx_attempts_lane_created ON attempts(lane_id, created_at);
CREATE INDEX IF NOT EXISTS idx_attempts_provider ON attempts(provider_id);
CREATE INDEX IF NOT EXISTS idx_attempts_outcome ON attempts(outcome);

CREATE TABLE IF NOT EXISTS pool_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_no INTEGER,
    lane_id TEXT NOT NULL REFERENCES lanes(lane_id),
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    origin_attempt_id INTEGER REFERENCES attempts(id),
    proxy_client_id TEXT NOT NULL,
    delivery_kind TEXT NOT NULL,
    proxy_host TEXT NOT NULL,
    proxy_port INTEGER NOT NULL,
    auth_token TEXT NOT NULL,
    exit_ip TEXT NOT NULL,
    exit_country TEXT NOT NULL DEFAULT 'United States',
    exit_region TEXT,
    exit_city TEXT,
    exit_isp TEXT,
    exit_org TEXT,
    exit_as TEXT,
    exit_proxy INTEGER NOT NULL DEFAULT 0,
    exit_hosting INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER,
    google_204_ms INTEGER,
    x_200_ms INTEGER,
    steady_mb_s REAL,
    post_verdict TEXT,
    post_resi_prob REAL,
    state TEXT NOT NULL,
    admitted_at TEXT NOT NULL,
    last_probed_at TEXT,
    suspected_since TEXT,
    retired_at TEXT,
    retire_reason TEXT
);
-- 强制单 lane 同一时刻最多 1 个活跃 (ready/observe/suspected_down) 节点
CREATE UNIQUE INDEX IF NOT EXISTS idx_pool_active_lane
    ON pool_nodes(lane_id)
    WHERE state IN ('ready', 'observe', 'suspected_down');
-- 强制同一本地代理槽位同一时刻最多绑定 1 个活跃节点
CREATE UNIQUE INDEX IF NOT EXISTS idx_pool_active_slot
    ON pool_nodes(slot_no)
    WHERE slot_no IS NOT NULL AND state IN ('ready', 'suspected_down');
CREATE INDEX IF NOT EXISTS idx_pool_state ON pool_nodes(state);

CREATE TABLE IF NOT EXISTS rule_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,       -- 'dc_city' | 'hosting_keyword' | 'hosting_asn' | 'resi_allow_isp' | 'resi_allow_asn'
    value TEXT NOT NULL,
    source TEXT NOT NULL,     -- 'builtin' | 'manual' | 'label_review'
    note TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS scorer_usage (
    day_utc TEXT PRIMARY KEY,
    calls INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    fallback_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_history (
    alert_key TEXT PRIMARY KEY,
    last_sent_at TEXT NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0
);
```

---

## 6. 本地多端口代理网关、REST API、配置与 Docker 交付

### 6.1 本地多端口混合代理网关（`proxy_gateway`）

为维护的 `N`（`target_watermark`）个家宽槽位分别启动独立 `TcpListener`：
- 槽位 `slot ∈ 1..=N` 监听 `{proxy.bind_addr}:{proxy.port_base + slot - 1}`（默认 `127.0.0.1:18001` .. `18000+N`；Docker 内通过配置或环境变量设为 `0.0.0.0`）。
- **单端口双协议自动识别（Mixed Port）**：
  1. `peek` 首字节：
     - 首字节 `== 0x05` → 进入 **SOCKS5** 协议处理：
       - 若配置了 `proxy.auth_user` / `proxy.auth_pass_env`，强制要求 `METHOD 0x02`（RFC 1929 用户名/密码鉴权）；否则支持 `METHOD 0x00`（无鉴权）；
       - 仅接受 `CMD = 0x01 (CONNECT)`，支持 `ATYP` IPv4 / 域名 / IPv6；
       - 向 `SlotTable[slot]` 取出当前上游代理，通过上游 URnetwork `CONNECT {target_host}:{target_port}` 建链（带 `Proxy-Authorization: Basic base64("{auth_token}:x")`）；建链成功回 SOCKS5 `REP=0x00`，进入 `tokio::io::copy_bidirectional` 双向透明转发。
     - 其他首字节 → 进入 **HTTP / HTTPS 代理** 处理：
       - 若启用代理鉴权，校验 `Proxy-Authorization: Basic ...`（不通过回 `407 Proxy Authentication Required`）；
       - **HTTPS `CONNECT host:port HTTP/1.1`**：向上游 URnetwork 边缘发 `CONNECT host:port`，成功后回客户端 `HTTP/1.1 200 Connection Established\r\n\r\n` 并双向转发；
       - **明文 HTTP 请求（`GET http://host[:port]/path ...`）**：解析目标 `host:port`，向上游 URnetwork 边缘发 `CONNECT host:port`，重写请求行为相对路径并剔除 `Proxy-*` 头后发送，再双向转发。
- **防泄漏硬约束**：若 `SlotTable[slot]` 当前为空（正在初始化/补筛/熔断），直接拒绝连接（HTTP 返回 `503 Service Unavailable`，SOCKS5 返回 `REP=0x04 Host unreachable`），**绝不回退直连宿主网络**。

### 6.2 REST API 契约（Axum，默认 `:18080`）

- 监听地址：`{api.bind_addr}:{api.port}`（默认 `127.0.0.1:18080`，Docker 可配 `0.0.0.0:18080`）。
- 鉴权：若配置了 `api.token_env`（如 `RESIPOOL_API_TOKEN`）且值非空，除 `/healthz` 外所有 `/api/v1/*` 接口要求 `Authorization: Bearer <token>`。
- **隐私硬约束**：任何 REST 响应严禁返回 URnetwork `api_key`、`auth_token` 或上游边缘认证信息。

| 端点 | 方法 | 说明 |
|---|---|---|
| `/healthz` | `GET` | 存活检查（供 Docker `HEALTHCHECK`），返回 `{"ok": true, "ready_count": 2, "target_watermark": 3}` |
| `/api/v1/status` | `GET` | 全局状态：水位、各 lane 状态与配额、熔断状态、Decisions API 日用量 |
| `/api/v1/proxies` | `GET` | 返回全部 `N` 个槽位的端口、HTTP/SOCKS5 地址、状态、延迟、带宽、出口 IP、归属地、ISP/ASN、纯度指标 |
| `/api/v1/proxies/{slot}` | `GET` | 单个槽位详情 |
| `/api/v1/proxies/{slot}/retire` | `POST` | 主动淘汰该槽位当前 IP（`remove-client` + 默认触发补筛，支持 `?rescreen=false`） |
| `/api/v1/proxies/{slot}/probe` | `POST` | 立即对该槽位执行一次探活并刷新延迟与出口状态 |
| `/api/v1/rescreen` | `POST` | 在配额与熔断允许下手动触发补筛 |
| `/api/v1/circuit/reset` | `POST` | 手动重置传输熔断器 |
| `/api/v1/stats` | `GET` | 标签库统计（按来源池、城市、打分器统计命中率、平均带宽、失败归因分布） |

**`GET /api/v1/proxies` 响应示例**：

```json
{
  "target_watermark": 3,
  "ready_count": 2,
  "proxy_advertise_host": "127.0.0.1",
  "slots": [
    {
      "slot": 1,
      "port": 18001,
      "protocols": ["http", "socks5"],
      "http_proxy": "http://127.0.0.1:18001",
      "socks5_proxy": "socks5h://127.0.0.1:18001",
      "state": "ready",
      "lane_id": "lane-1",
      "exit_ip": "136.61.22.225",
      "location": {
        "country": "United States",
        "region": "North Carolina",
        "city": "Raleigh"
      },
      "isp": "Google Fiber Inc.",
      "org": "Google Fiber Inc",
      "asn": "AS16591 Google Fiber Inc.",
      "purity": {
        "proxy": false,
        "hosting": false,
        "post_verdict": "keep",
        "post_resi_prob": 0.96
      },
      "metrics": {
        "latency_ms": 420,
        "google_204_ms": 600,
        "x_200_ms": 700,
        "bandwidth_mbps": 14.8,
        "bandwidth_mb_s": 1.85
      },
      "admitted_at": "2026-12-23T01:28:12Z",
      "last_probed_at": "2026-12-23T05:28:12Z"
    },
    {
      "slot": 2,
      "port": 18002,
      "protocols": ["http", "socks5"],
      "http_proxy": "http://127.0.0.1:18002",
      "socks5_proxy": "socks5h://127.0.0.1:18002",
      "state": "rebuilding",
      "lane_id": null,
      "exit_ip": null,
      "location": null,
      "isp": null,
      "org": null,
      "asn": null,
      "purity": null,
      "metrics": null,
      "admitted_at": null,
      "last_probed_at": null
    }
  ]
}
```

### 6.3 全参数化 `config.toml` 与环境变量支持

所有核心参数均支持在 `config.toml` 配置，关键部署参数支持 `.env` / 环境变量覆盖：

```toml
[general]
data_dir = "/data"
target_watermark = 3                 # 维护 N 个家宽 IP (可配 1..10)
max_observe_nodes = 1
export_delivery_files = false        # 可选：是否额外输出 0600 文本/Xray 导出文件
delivery_dir = "/data/delivery"

[proxy]
bind_addr = "127.0.0.1"              # Docker 内设为 "0.0.0.0"
advertise_host = "127.0.0.1"         # REST API 中展示给调用方的代理主机名/IP
port_base = 18001                    # 槽位 1..N 对应 18001 .. 18000+N
# auth_user = "resipool"             # 可选：本地代理用户名
# auth_pass_env = "RESIPOOL_PROXY_PASS" # 可选：本地代理密码环境变量
upstream_connect_timeout_secs = 20

[api]
bind_addr = "127.0.0.1"              # Docker 内设为 "0.0.0.0"
port = 18080
# token_env = "RESIPOOL_API_TOKEN"   # 可选：REST Bearer Token 环境变量

[quota]
max_concurrent_screening_lanes = 3   # 5–10 账号池时限制最大同时筛选并发
lane_min_create_interval_secs = 60
lane_create_jitter_secs = 20
lane_daily_max_attempts = 20
global_daily_max_attempts = 100
empty_round_backoff_hours = 4
empty_round_max_backoff_hours = 24
rate_limit_backoff_minutes = 60
lane_stagger_secs = 20

[circuit_breaker]
consecutive_transport_errors = 5
cooldown_minutes = 60

[probe]
interval_hours = 4
jitter_minutes = 20
retry_delay_minutes = 30
observe_recheck_minutes = 30

[verify]
allowed_countries = ["United States"]
require_proxy_false = true
require_hosting_false = true
post_create_wait_secs = 3
second_exit_wait_secs = 4
connect_timeout_secs = 25
request_timeout_secs = 40
max_latency_ms = 5000                # 可选最大延迟门槛 (ms)，0 表示不限
speed_test_url = "https://speed.cloudflare.com/__down?bytes=4000000"
speed_test_timeout_secs = 45
min_speed_test_bytes = 2000000
min_speed_bytes_per_sec = 1000000    # 8 Mbps = 1 MB/s
require_google_204 = true
require_x_200 = true

[candidates]
small_city_max_provider_count = 6
small_city_per_city_limit = 2
bw_sweetspot_min_bps = 1000000       # 1 MB/s (8 Mbps)
bw_sweetspot_max_bps = 15000000      # 15 MB/s (120 Mbps)
bw_low_penalty_bps = 750000          # < 6 Mbps 降权
bw_datacenter_penalty_bps = 40000000 # > 320 Mbps 降权
states = [
  "North Carolina", "Florida", "Texas", "Utah", "Colorado",
  "Georgia", "Ohio", "Michigan", "Minnesota", "Kansas",
  "Alabama", "Pennsylvania", "Virginia", "Vermont", "Maine",
  "Idaho", "Montana", "Oregon", "Arizona", "New Mexico",
  "Nevada", "Illinois", "Missouri", "New Jersey", "Massachusetts",
  "Washington", "California", "New York"
]

[cooldown_hours]
hosting_or_proxy = 1440     # 60 天
manual_retire = 720         # 30 天
too_slow_or_unstable = 168  # 7 天
no_exit = 24                # 24 小时

[scorer]
mode = "rules"                        # "rules" | "decisions"
base_url_env = "MAGPIE_BASE_URL"      # 从 .env 或环境变量读取，默认 https://magpie.72live.com
api_key_env = "MAGPIE_API_KEY"        # 从 .env (0600, gitignored) 或环境变量读取
endpoint_path = "/v1/decisions"       # 统一 OpenAI Decisions API GA 协议
dialect = "openai-ga"                 # "openai-ga" | "systemone-alpha"
timeout_secs = 20
batch_size = 50                       # 50 候选 × 3 题 = 150 题 (上限 400 题)
daily_max_calls = 20
daily_max_input_tokens = 200000
max_chain_attempts = 3

models = [
  "gemini-decision/gemini-decision-2",
  "gpt-6-luna",
  "typesafe/jev-latest",
  "opencode-go/gemini-decision-2",
  "opencode-go/gpt-6-luna-decision",
  "opencode-go/jev-1.14"
]

# 每条 lane 支持 cred_file (0600 JSON) 或 api_key_env (从 .env 读取)，二选一
[[lanes]]
lane_id = "lane-1"
label = "acc-1"
cred_file = "/config/lanes/lane-1.json"
# api_key_env = "URNETWORK_LANE1_API_KEY"
enabled = true
# control_proxy = "socks5h://user:pass@1.2.3.4:1080"

[notify]
dedup_minutes = 60
# [[notify.channels]]
# kind = "telegram" | "bark" | "ntfy" | "webhook"
# secret_env = "RESIPOOL_WEBHOOK_URL"
```

### 6.4 Docker 镜像与 Compose 部署方案

- **`Dockerfile`（多阶段构建）**：
  - Stage 1 (`builder`)：`rust:1-slim-bookworm`，编译 `cargo build --release`；
  - Stage 2 (`runtime`)：`debian:bookworm-slim`（仅含 `ca-certificates`、`curl` 用于健康检查、非 root `resipool` 用户），拷贝单二进制 `/usr/local/bin/resipool`，镜像体积紧凑；
  - `HEALTHCHECK --interval=30s --timeout=5s CMD curl -fsS http://127.0.0.1:18080/healthz || exit 1`。
- **`docker-compose.yml`**：
  - `env_file: .env`（注入 `MAGPIE_API_KEY`、可选 `URNETWORK_LANE*_API_KEY`、`RESIPOOL_API_TOKEN`、`RESIPOOL_PROXY_PASS`）；
  - 挂载 `./config:/config:ro`、`./lanes:/config/lanes:ro`、`./data:/data`；
  - 映射端口：`127.0.0.1:18080:18080`（REST API）与 `127.0.0.1:18001-18005:18001-18005`（按 `N` 调整，宿主机默认仅监听回环或按需改内网 IP）。

### 6.5 运维 CLI 子命令

- `resipool daemon [--config <path>]`：启动完整常驻服务（协调器 + N 端口本地混合代理 + REST API，响应 `SIGTERM`/`SIGINT` 优雅退出）。
- `resipool status` / `list` / `retire <slot>` / `rescreen` / `probe [<slot>]` / `circuit reset` / `rules ...` / `labels stats`：默认经 REST API 调用在线 daemon，直观输出运维表格（绝不打印上游凭据）。

---

## 7. 安全与告警细节

### 7.1 凭据防泄漏保障
1. `SecretString` 封装所有密钥（`api_key`、`auth_token`、`decisions_api_key`、`webhook_url`、`control_proxy` 中的鉴权段）：
   - `impl fmt::Debug` 与 `impl fmt::Display` 均只输出 `[REDACTED]`；
   - `Drop` 时调用 `zeroize()` 清零堆内存。
2. 启动权限强校验（Unix）：检查所有 `cred_file`、`api_key_file`、`webhook.secret` 与 `delivery_dir` 权限，若存在组/其他用户读写位（`mode & 0o077 != 0`），直接报错拒绝启动。
3. 交付文件原子落盘：先在 `delivery_dir` 同文件系统创建临时文件并设为 `0600` → 写完 `fsync` → 原子 `rename` 覆盖目标文件。

### 7.2 异常告警事件矩阵

| 事件类型 | 严重度 | 去重冷却 | 消息内容（严禁含凭据） |
|---|---|---|---|
| `rate_limited` | High | 60m | lane 标签、平台错误摘要、退避恢复时间 |
| `lane_auth_failed` | Critical | 6h | lane 标签、HTTP 状态码、已自动禁用提示 |
| `transport_circuit_open` | High | 60m | 触发熔断的 lane、连续失败次数、最近传输错误类型 |
| `pool_depleted` | Critical | 2h | 当前水位 `0/N`、最近下线节点城市/ISP、当前是否正在补筛 |
| `quota_exhausted_below_watermark` | Medium | 12h | 当前水位、今日全局/单 lane 已用配额、次日重置时间 |

---

## 8. 测试与验证策略（M1 落地标准）

1. **单元测试**：
   - `SecretString` 脱敏与日志断言（确保 `format!("{:?}")` 与 `tracing` 输出零凭据）；
   - 硬规则过滤（含 `Google Fiber` 白名单豁免机房词测试）、带宽甜区曲线、`RuleScorer` 历史平滑排序；
   - `DecisionsApiScorer` + `PriorityChain` 批量构造、响应解析（`predicate`/`choice`/`score`/`refusal`）、瞬态故障切模、4xx fail-closed 与日预算耗尽降级测试；
   - 本地混合代理协议解析单测（SOCKS5 握手/鉴权/CONNECT、HTTP CONNECT、明文 HTTP 重写、空槽位零泄漏拒连）；
   - 分离计时延迟/测速计算、分档冷却计算、指数退避与传输熔断器状态转换。
2. **全链路集成测试（基于 `wiremock` + 本地模拟上游边缘代理）**：
   - 启动对账清理孤儿代理 + 保留正常节点并恢复槽位端口；
   - 单 lane 完整冷启动：拉候选 → 命中机房节点删代理并写 60 天冷却 → 命中慢节点写 7 天冷却 → 命中干净 ≥ 8 Mbps (1 MB/s) 节点入池绑定 `18001` 端口 → 客户端经 `18001` 分别走 **HTTP 代理** 与 **SOCKS5** 请求均可成功穿透，同时 `GET /api/v1/proxies` 返回完整延迟/带宽/出口 IP/归属地/端口且零上游凭据泄漏；
   - 模拟 5 次连续 TLS/隧道错误 → 验证熔断触发、发出 Webhook 告警、且受影响候选不进冷却表；
   - 模拟探活失败 → 进入 `suspected_down` → 30m 复核仍失败 → `remove-client` → 端口拒连防直连泄漏 → 自动补筛接管原端口；
   - 模拟 `POST /api/v1/proxies/1/retire` → 释放 lane 并触发补筛；
   - 模拟 5–10 条 lane 并发补位、配额轮换与水位原子仲裁（全离线 mock 验证）。
3. **Docker 构建与实网冒烟验证**：
   - 验证 `docker build` 与 `docker compose up` 及 `/healthz` 健康检查；
   - M1/M2：使用已就绪的 `lane-1`（先只读联调不碰现网 Raleigh 代理，或按你指令做实网筛选）+ Magpie Decisions API 实测；
   - M3：扩至 2 个测试账号实网验证多 lane 并发/共享冷却/错峰与前置代理；其余账号上线后再接入。
