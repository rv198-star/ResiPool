# ResiPool（URnetwork 家宽节点筛选器）PRD + ADR

- **版本**：v0.5（2026-12-23）
- **状态**：最终诉求与架构完全对齐，准备进入 M1 实施
- **定位**：低频维护一个小规模美国真实住宅（家宽）节点池，常持保活、失效自动补新；以 Docker 镜像交付，对外通过多端口本地 HTTP/SOCKS5 代理 + REST 状态接口提供服务。
- **技术栈与载体**：Rust 单二进制常驻服务（Tokio + Axum + SQLite WAL）+ 多阶段构建 Docker 镜像（`Dockerfile` + `docker-compose.yml`）+ 运维 CLI。

### 变更摘要（v0.1 → v0.5）

1. **最终交付形态升级为“Docker 镜像 + 本地多端口 HTTP/SOCKS5 代理 + REST API”**：
   - 池内 `N` 个常持家宽槽位分别绑定 `N` 个固定本地端口（如 `18001..18000+N`），每个端口支持 **HTTP 代理与 SOCKS5 自动协议识别（Mixed Port）**，后端透明桥接到对应槽位的 URnetwork 托管边缘代理（底层节点失效替换时，对外端口不变、客户端零改配置、下游不接触上游 `auth_token`）。
   - 内置 REST API（如 `:18080`）提供结构化节点状态查询（延迟、带宽、出口 IP、归属地、ISP/纯度、对应本地端口）与人工淘汰/探活/补筛控制接口。
   - 交付开箱即用的多阶段构建 `Dockerfile` 与 `docker-compose.yml`，支持挂载配置/数据目录与 `.env` 注入。
2. **节点生命周期修订为“常持 + 失效补新 + 手动淘汰”**：节点入池后持续保活，探活复核确认失效/出口变脏或通过 REST API / CLI 手动 `retire` 后自动低速补筛新 IP。
3. **全参数可配置化与 5–10 账号池支持**：账号 `api_key`（支持 `.env` 或独立 `0600` 文件）、维护数量 `N`、筛选硬门槛（国家、双 false、最低带宽、最大延迟、探针开关、城市/ISP/ASN 名单）、配额与冷却、端口段与 REST 鉴权全量可配置；架构弹性支持 1–10+ 条 lane（并发筛选上限默认 3）。
4. **纯 Decisions API 主备链（实测通过，绝不用普通 Chat 模型）**：`https://magpie.72live.com/v1/decisions`（GA 协议）实测验证 `gemini-decision/gemini-decision-2` → `gpt-6-luna` → `typesafe/jev-latest` → `opencode-go/*` 全通，借鉴 Quanthus `PriorityBackend` 故障转移，全链不可用自动降级纯规则 `RuleScorer`。
5. **实测工程防呆与 8 Mbps 门槛**：纳入 `GET /network/proxies` 启动对账、连续传输错误熔断器、按失败原因分档冷却、每 lane 可选 `control_proxy`，以及剥离握手 TTFB 的 4 MB 稳态测速（默认 ≥ 8 Mbps / 1 MB/s，可配）。

---

## 第一部分：PRD

### 1. 背景与问题

URnetwork（ur.io，运营方 BringYour）是众包住宅代理网络：真实用户在自家宽带上运行 provider 程序共享带宽。平台默认托管代理会把流量分散到多个 provider，出口漂移且混入大量机房 VPS，无法直接使用。正确用法是通过 API 把托管代理钉死在单个 provider 上，逐个实测出口，命中真家宽后长期持有。

2026-12-22 实测暴露了四个核心问题：

1. **美国全国池以机房 VPS 为主**：按平台默认预估带宽/质量排名靠前的大多是 Fremont、Ashburn、Secaucus 等机房节点（实测抽到 Akamai/Linode、IONOS、RouterHosting/FranTech、Interserver、Hetzner、Limestone，均 `hosting=true`）。
2. **provider 标注城市不可信**：标 Harrisville 出口在 Ogden 机房，标 Eastport 出口在 Secaucus 机房，标 Dulles 出口在 Ashburn Hetzner。验前过滤只能提升命中概率，不能替代实测。
3. **验证成本高且受限额约束**：免费档单账号同时最多 **1 个活跃托管代理**、新建上限 **5 个/分钟**；单个 provider 建代理、生效、查出口、二次确认、连通性与测速需数十秒。
4. **本地传输故障易引发配额雪崩**：实测 `loop.log` 中因传输层配置问题连续 30 次触发 `SSL: UNEXPECTED_MESSAGE`，不仅浪费 30 次创建配额，还把后续一发命中的 Raleigh Google Fiber 等 30 个小城候选误写进永久已试名单。

最终命中的 Raleigh, NC（Google Fiber，`proxy=false`、`hosting=false`，二次出口一致，Google 204 / X 200，测速 8.48 Mbps）验证了链路完全可行，需要工程化、低频克制的常驻筛选协调器来自动化运维。

### 2. 目标

- 常驻维护一个可配置数量 **`N` 个**（默认 3，可配 1–10，受限于可用账号 lane 数）高纯度美国家宽节点池，达到水位立即停筛。
- **常持保活、失效补新**：健康节点只要在线就一直持有并定期探活；探活复核确认失效/出口变脏，或人工触发 `retire` 后，自动低速补筛恢复水位。
- **全参数可配置化**：账号 API Key、维护数量 `N`、筛选硬门槛（延迟上限、带宽下限、目标国家、双 false、黑白名单）、探活/冷却/配额、打分链与端口段均由配置与环境变量驱动。
- **Docker 一键部署 + 本地多端口 HTTP/SOCKS5 代理 + REST 状态接口**：`N` 个池槽位分别映射 `N` 个固定本地代理端口（每端口同时支持 HTTP 与 SOCKS5），并提供 REST API 输出所有槽位的延迟、带宽、出口 IP、归属地、ISP/纯度与对应端口。
- 筛选决策严格采用 **Decisions API**（绝不用普通 Chat 模型）：经 `magpie.72live.com/v1/decisions` 驱动 `gemini-decision-2`（主）+ `gpt-6-luna` / `typesafe/jev-latest`（主备链），不可用时自动降级纯规则。
- 全程免费档、频率克制、日常静默（仅异常告警）。

### 3. 非目标

- 不做大规模商业代理池、不做公网匿名开放代理（默认绑定 `127.0.0.1` 或 Docker 内网 + 可选代理鉴权与 REST Bearer Token）。
- 不依赖 URnetwork 官方付费 SOCKS：上游仍走免费档实测可用的 HTTP `CONNECT` 边缘口，由 ResiPool 本地代理网关透明向上游桥接，从而对外同时提供本地 HTTP 与 SOCKS5 协议（见 ADR-004）。
- 不保证单节点长期在线 SLA：provider 是真人家庭设备，随时可能下线，系统只负责确认下线后低速补位。
- 不绕过平台限额：所有频率与配额参数留足余量，遇平台限流立即停止并退避。

### 4. 用户与场景

单用户（所有者本人及其自动化/浏览器客户端）。ResiPool 以 Docker 容器或 systemd 服务常驻运行在 Linux 主机 / VPS / NAS 上：
- **业务接入**：通过 `GET /api/v1/proxies` 获取当前全部槽位状态（端口、延迟、带宽、出口 IP、归属地、ISP），直接把浏览器 / Xray / 脚本指向对应本地 `http://host:18001` 或 `socks5h://host:18001` 端口使用；底层节点更换时端口不变。
- **持有与换新**：节点只要活着就持续保活；失效时后台自动补新并无缝接管原槽位端口；若某个 IP 已用完不想复用，调用 `POST /api/v1/proxies/{slot}/retire` 或 CLI `resipool retire {slot}` 主动换新。
- **异常感知**：平时静默；仅在平台限流、账号失效、连续传输熔断、池子见底或配额耗尽仍缺水位时推送告警。

### 5. 核心概念与槽位关系

| 概念 | 定义 |
|---|---|
| 账号 Lane | 一个 URnetwork 免费账号（独立 `api_key` `urn_...`）= 一条独立通道。免费档每账号最多 1 个活跃代理，故 **1 条 lane 同时只能持有 1 个节点或执行 1 次筛选** |
| 节点池水位 | 目标 `ready` 健康节点数（默认 3，可配 1–5）。有效水位不超过可用 lane 数；生产规划 **5–10 条 lane** 支撑水位 3（3 条常持 + 其余空闲轮换冗余，并限制同时筛选并发度 ≤ 3） |
| 候选 Provider | 从 `find-providers2` 拉取到的待验 provider（附带标注城市/州、`provider_count`、`estimated_bytes_per_second`、`tier`、来源池） |
| 验前打分 | 批量对候选做决策排序（规则打分或 `gemini-decision-2`）：输出 `try / unsure / skip`、期望分与主因信号 |
| 验后打分 | 对通过硬标准但落入模糊地带的实测出口做复核：输出 `keep / observe / drop` 与家宽概率 |
| 常持节点 (`ready`) | 已验通并持续保活的池内节点，按 4h ± 抖动探活，直至确认下线或手动 `retire` |
| 观察节点 (`observe`) | 实测通过硬标准但 ISP/城市特征模糊的短期观察节点（占 1 条 lane 槽位，超时未转正即销毁） |
| 传输熔断器 | 连续出现本地隧道/TLS 层错误达到阈值时暂停筛选并告警，防止空烧配额与误拉黑候选 |

### 6. 功能需求

#### 6.1 候选生成（双池并行）

1. **小城镇定向池**：按可配置的美国州列表（初始沿用实测 28 州，可扩展至 50 州）调用 `POST /network/find-provider-locations`，筛选 `country_code == "us"`、`location_type == "city"` 且 `provider_count <= 6`（可配）的小城市；再逐城调用 `POST /network/find-providers2`（`strict=true`）拉取候选。
2. **全国兜底池**：以美国国家 `country_location_id` 调用 `POST /network/find-providers2`（支持 `exclude_client_ids` 排除近期已试/冷却中 provider），过滤掉已知机房大城。
3. **全局共享冷却名单（分档冷却）**：多 lane 共享 SQLite 冷却表，不重复验证同一 provider，并按失败原因区分冷却时长（见下表），防止机房节点反复占配额、同时避免偶发超时节点被永久误杀：

| 失败/淘汰原因 | 默认冷却时间 | 说明 |
|---|---|---|
| `hosting_or_proxy` / `non_us` / `dc_isp` | 60 天（可配 30–90 天） | 实测机房/非美/托管商，长周期排除 |
| `manual_retire` | 30 天 | 用户主动淘汰的已用节点，避免短期抽回同 IP |
| `too_slow` / `unstable` / `exit_changed` | 7 天 | 速度不足 8 Mbps（1 MB/s）、探针失败或出口漂移 |
| `no_exit` / `provider_timeout` | 24 小时 | provider 可能临时离线或网络抖动 |
| `transport_circuit_error` | **不记录冷却** | 触发本地传输熔断的尝试不污染已试名单 |

#### 6.2 硬规则预过滤（不调用模型）

- **已知机房城市直拒**：Fremont、Alviso、Ashburn、San Jose、Santa Clara、Sunnyvale、Secaucus、Dulles、Ogden 等（基础名单内置，支持配置文件和 CLI 维护）。
- **已知托管 ASN / ISP 关键词黑名单**：Amazon/AWS、Google Cloud、Azure、OVH、Hetzner、DigitalOcean、Linode/Akamai、Vultr、Cloudflare、IONOS、Interserver、FranTech/RouterHosting、Limestone 等（同时作用于验后硬判，保留白名单特例如 `Google Fiber`）。
- **家宽带宽甜区启发式**（适配 ≥ 8 Mbps / 1 MB/s 实测门槛）：
  - `estimated_bytes_per_second` 处于家宽甜区（默认约 **1 MB/s – 15 MB/s**，即 8–120 Mbps）优先加权；
  - 明显过低（如 `< 750 KB/s`，约 6 Mbps 以下，大概率过不了 8 Mbps 实测下限）与异常超高（如 `> 40 MB/s`，高度疑似机房对称千兆/万兆口）均降权。

#### 6.3 可插拔验前打分（纯规则 + Magpie Decisions API 主备链）

- **硬约束：只使用专用 Decisions API，不使用普通 Chat 模型生成 JSON。**
- 统一抽象 `PreScorer` 接口（输入绝不含任何凭据，统一输出结构化 `action: try/unsure/skip`、`resi_score`、`confidence`、`signal` 标签）：
  - **`rules`（M1 默认）**：基于来源池加权（小城镇优先）+ 带宽甜区曲线 + `provider_count` 密度 + SQLite 历史同城/同州实测命中率平滑先验计算综合排序分。
  - **`decisions`（Magpie `POST /v1/decisions`，统一 OpenAI Decisions API GA 协议，借鉴 Quanthus `decision_api` 主备链）**：
    - 主备模型优先级链（均已实测返回 `200 OK`，无需切协议）：
      1. `gemini-decision/gemini-decision-2`（主用，零输出 token）
      2. `gpt-6-luna`（备 1，OpenAI Luna Decision API，零输出 token）
      3. `typesafe/jev-latest`（备 2，Typesafe Jev Decision API）
      4. `opencode-go/gemini-decision-2` / `opencode-go/gpt-6-luna-decision` / `opencode-go/jev-1.14`（可选二级备通道）
    - 批量评估：单次请求支持 **1–400 题数组**，每批 50–100 个候选 × 3 题 = 150–300 题，1 次请求完成：
      - 共享 `input` 放匿名证据槽 `c001`..`c050`（含来源池、城市/州、`provider_count`、显式换算后的 `est_mbps` 与 `est_MB_per_sec`、tier 及 SQLite 历史城市命中率，借鉴 Quanthus 的 `只读证据槽 c001` 槽位隔离提示）；
      - 每槽 3 道题：`{slot}_action`（`choice`：`try/unsure/skip`）、`{slot}_score`（`score`：0–4 有序量表）、`{slot}_signal`（`choice`：结构化主因标签，取代自由文本“一句理由”）。
    - 故障转移与降级：仅对传输错误、超时与瞬态 HTTP 状态（`408/409/425/429/500/502/503/504`）自动切链上个模型，4xx 鉴权/schema 错立即失败不放大成本；整链耗尽或触达日预算上限时无感降级 `rules`。
    - 兼容保留 `/v1/systemone`（`openrouter-alpha` 方言）作为协议级可选适配。

#### 6.4 实测验证流水线（每 lane 串行）

1. **钉死单 provider 建代理**：`POST /network/auth-client` 传入 `connect_location_id.client_id = provider_client_id`，获取代理 `client_id`（用于后续 `remove-client`）与 `proxy_config_result`（含 `auth_token`、`proxy_host`、`http_proxy_port` 等）。
2. **等待生效**：等待 3 秒（可配），让托管边缘节点就绪。
3. **首次出口 IP 查询与分类**：
   - 经代理通道（HTTP `CONNECT`，`Basic base64("{auth_token}:x")`；若配置了 lane 级 `control_proxy` 则经前置代理级联）访问 `https://api.ipify.org?format=json`（备用 `https://1.1.1.1/cdn-cgi/trace`）取出口 IP。
   - 调用 `IpIntelProvider` 分类出口 IP：M1 默认 `ip-api.com`（国家、州、城市、ISP、Org、AS、`proxy`、`hosting`），预留第二 IP 情报源扩展插槽。
   - **硬标准 1**：`country == "United States"`、`proxy == false`、`hosting == false`、ISP/Org/AS 通过本地托管黑名单检查（白名单如 `Google Fiber` 豁免）。任一不满足直接 `remove-client` 并记录对应长冷却。
4. **二次出口一致性检查**：间隔 4 秒再查一次出口 IP，必须与第一次完全一致（确认已钉死单节点且无漂移）。
5. **稳定性与带宽实测**：
   - `https://www.google.com/generate_204` → 期望 HTTP `204`；
   - `https://x.com/` → 期望 HTTP `200`；
   - 带宽与延迟实测：拉取 `https://speed.cloudflare.com/__down?bytes=4000000`（默认 4 MB，可配）。为避免 TCP/CONNECT/TLS 握手耗时拉低实测吞吐，**严格分离建连 TTFB（延迟指标）与纯响应体下载耗时（带宽指标）**；硬门槛要求下载完整/有效字节 ≥ `min_speed_bytes`（默认 2 MB）、**稳态下载速度 ≥ 8 Mbps（`1 MB/s`，可配）**，且可选满足最大延迟门槛 `max_latency_ms`（如默认 `5000 ms`，可配）。
   - 任一硬项不通过，调用 `POST /network/remove-client`（传入代理自身的 `client_id`）释放槽位并记录冷却。
6. **传输故障识别与熔断**：若步骤 3 在本地建连/TLS 握手阶段连续失败（如 `loop.log` 的连续 SSL 错误），累计达到阈值（默认 5 次）立即触发传输熔断器，暂停筛选并告警，不再空耗配额。

#### 6.5 可插拔验后打分（仅处理模糊地带）

- **硬标准不可推翻（ADR-001）**：6.4 任一硬标准失败直接 `drop`，不调用模型。
- **模糊地带触发条件**：通过 6.4 全部硬标准，但出现以下情形之一：
  - ISP/AS 不在已知真实家宽白名单中（陌生小运营商）；
  - provider 标注城市与实测出口城市/州跨区偏离较大；
  - Org/AS 名称含边缘商业/企业宽带字样。
- **打分逻辑**：
  - 纯规则模式下：标注城市与出口同州且无黑名单词默认 `keep`，否则可按配置直接 `keep`（打 `fuzzy` 标记）或进入 `observe`。
  - Decisions API 模式下：发 1 次请求，输入实测出口字段与标注差异（绝不含凭据），问 3 题：`verdict`（`choice`: `keep / observe / drop`）、`is_residential_isp`（`noul`）、`quality_score`（`score`: 0–4）。
- **`observe` 节点处置**：短期保留占用该 lane，默认 30 分钟后复测一次出口一致性与连通性，通过则转正 `ready`，否则 `remove-client` 释放。

#### 6.6 节点池维护、探活与交付

- **常持与水位驱动**：达到目标水位（默认 3）即完全停止筛选，仅维持探活。
- **启动对账（Reconciliation）**：协调器启动时对每条启用 lane 调用 `GET /network/proxies`，比对数据库记录：
  - 库中标记 `ready`/`observe` 但远端已不存在的节点标记失效；
  - 远端存在但库中无记录的孤儿代理自动 `remove-client` 清理，确保不占死槽位。
- **轻量探活与延迟刷新**：每 **4 小时 ± 20 分钟随机抖动** 对每个 `ready` 节点执行一次轻量出口检查（经代理查 `api.ipify.org`，不做 4 MB 测速），并同步更新该槽位的 `latency_ms` 与 `last_probed_at`：
  - 若出口 IP 不变：直接标记健康并刷新延迟；
  - 若出口 IP 变化：重新跑一次 IP 情报源硬检（确认未漂移到机房/非美），仍为干净美国家宽则更新记录，否则进入失败复核；
  - 若连通失败：节点进入 `suspected_down`，等待 **30 分钟** 后复核一次，仍失败才调用 `remove-client` 移出池子并触发补筛，避免短暂抖动导致换池风暴。
- **本地多端口代理网关（N 个槽位 → N 个固定端口）**：
  - 槽位 `1..=N` 固定映射端口 `port_base .. port_base + N - 1`（默认 `18001..18003`）；
  - 每个端口支持 **HTTP 代理与 SOCKS5 自动识别（Mixed Port）**：首字节 `0x05` 走 SOCKS5（支持无鉴权或可选账密鉴权，`CONNECT` 命令），其余走 HTTP/HTTPS `CONNECT` 代理；底层统一桥接到该槽位当前健康节点的 URnetwork 上游 HTTP `CONNECT` 隧道（或未来实测可用的上游 SOCKS）；
  - 槽位为空或正在补筛时，端口直接返回拒绝（HTTP `503` / SOCKS5 `0x04`），**绝不降级直连宿主 IP 泄漏真实地址**；
  - 节点替换后，新节点自动绑定回该空闲槽位端口，下游客户端无感切换且全程接触不到上游 `auth_token`。
- **REST API 状态与控制接口（默认 `:18080`，可选 Bearer Token 鉴权）**：
  - `GET /healthz`：容器健康检查；
  - `GET /api/v1/status`：水位、各 lane 状态、配额、熔断与打分预算总览；
  - `GET /api/v1/proxies` & `GET /api/v1/proxies/{slot}`：返回每个槽位的**本地端口、HTTP/SOCKS5 连接串、健康状态、延迟（ms）、带宽（Mbps & MB/s）、出口 IP、归属地（国家/州/城市）、ISP/Org/ASN、纯度标记（`proxy`/`hosting`/家宽概率）、入池与上次探活时间**（严禁返回上游 `api_key` 或 `auth_token`）；
  - `POST /api/v1/proxies/{slot}/retire`、`/probe`、`POST /api/v1/rescreen`、`POST /api/v1/circuit/reset`、`GET /api/v1/stats`。
- **运维 CLI 与可选交付文件**：保留 `resipool status/list/retire/rescreen/probe/rules/labels` CLI，以及可选开关的 `0600` 本地导出文件。
- **Docker 镜像交付**：提供多阶段构建 `Dockerfile`（精简运行镜像、非 root 用户、内置 `/healthz` `HEALTHCHECK`）与 `docker-compose.yml`，支持挂载配置/SQLite 数据卷并通过 `.env` 注入敏感 Key。

#### 6.7 频率、配额与风控控制（核心约束）

| 参数 | 默认值 | 说明 |
|---|---|---|
| 目标水位 | 3（M1 单 lane 为 1） | 达到即停筛 |
| 支持账号池规模 | 1–10+ 条 lane（生产规划 5–10 条） | 多账号轮换降低单号筛选压力与风控暴露 |
| 最大并发筛选 lane 数 | 3（可配） | 即使配了 10 个账号，同一时刻最多 3 条 lane 错峰并发补筛 |
| 单 lane 创建间隔 | ≥ 60 秒 + 0–20 秒随机抖动 | 远低于平台 5 次/分钟硬限 |
| 单 lane 每日筛选上限 | 20 次尝试 | 用完即停止至次日重置 |
| 全局每日筛选上限 | 100 次尝试（5–10 账号合计） | 按账号规模可调，达到水位即停 |
| 无命中轮次冷却 | 4 小时起，指数退避至 24 小时 | 一轮扫完无命中不死磕 |
| 平台限流退避 | 立即停筛 + 告警，至少冷却 60 分钟 | 严禁换花样高频重试 |
| 连续传输错误熔断 | 连续 5 次触发熔断暂停 + 告警 | 需人工排查或冷却后恢复 |
| 探活间隔 / 复核延迟 | 4 小时 ± 20 分钟 / 30 分钟 | 轻量出口检查 |
| 外部打分器日预算 | 默认 20 次调用 / 200k input tokens | 平时零调用，超额自动降级纯规则 |

- **多 lane 错峰与隔离**：5–10 条 lane 优先轮换当日已用配额最少的空闲账号参与补筛（进一步稀释单账号行为指纹）；每条 lane 使用独立邮箱域账号与独立 `0600` 凭据文件；每条 lane 支持可选 `control_proxy`（HTTP/SOCKS5 前置代理），默认直连主机，5–10 账号规模下强烈建议后续按需分组配置不同前置出口 IP。

#### 6.8 标签库、记录与通知

- 每次实测尝试落库（候选特征、验前分、实测出口、速度/延迟、验后分、最终处置、失败原因、耗时），形成长期标签库用于更新城市/ASN 规则、给打分器提供历史命中率、对照评估“Decisions API vs 纯规则”的命中率与成本。
- **异常推送（通用 Webhook）**：支持 Telegram Bot、Bark、ntfy 及通用 JSON POST Webhook（可多路选配，带去重冷却），仅在以下事件推送：
  1. 平台返回限流/限额错误；
  2. 某 lane 鉴权失效（401/403）；
  3. 触发连续传输错误熔断器；
  4. 节点池水位归零（0 个可用节点）；
  5. 低于水位且当日筛选配额耗尽。

### 7. 非功能需求

- **安全（编译期 + 运行期双保险）**：Rust 封装 `SecretString`（`Debug`/`Display` 恒输出 `[REDACTED]`），确保 `api_key`、`auth_token`、Webhook token、Decisions API key 绝不进入日志、SQLite 非敏感表或外部模型输入；凭据与交付文件强制 `0600` 权限，启动时校验权限不严直接拒绝加载。
- **低资源常驻**：Rust 单静态二进制 + SQLite WAL，常驻内存占用极低，支持 `systemd` 与 `Docker`，进程重启后无缝对账恢复状态。
- **可降级与容错**：Decisions API 不可用时自动退回纯规则；单 lane 异常不影响其余 lane；所有网络 I/O 均有严格超时与可取消控制。

### 8. 验收标准

1. 冷启动后，单 lane（M1）能完成“对账 → 拉候选 → 规则预筛 → 建代理 → 出口/双检/Google 204/X 200/≥8 Mbps (1 MB/s) 与延迟达标 → 入池绑定固定本地端口”闭环；经该本地端口分别发 HTTP 代理与 SOCKS5 请求均可正常经家宽出口转发，且 `GET /api/v1/proxies` 准确返回延迟、带宽、出口 IP、归属地与对应端口。
2. 达到水位后 24 小时内零 `auth-client` 创建动作，仅按 4h ± 抖动执行轻量探活并刷新延迟。
3. 池内节点人为下线或调用 `POST /api/v1/proxies/{slot}/retire`（或 CLI）后，系统按复核/冷却与配额约束自动清理旧代理、在原端口不可用期间严格拒绝直连泄漏、并自动补筛新节点无缝接管原端口。
4. 模拟连续传输层 SSL/建连错误达到 5 次时，自动触发熔断暂停并发送告警，且不把受影响候选写入长冷却名单。
5. Decisions API 链故障、超时或超日预算时，系统无感降级纯规则继续运行。
6. `docker build` 与 `docker compose up` 一键启动正常，`/healthz` 通过；全程零付费、零绑卡；日志、REST API、Decisions API 请求体与告警消息中均不出现凭据原文。

### 9. 里程碑

- **M1（单 Lane 完整闭环 + 本地多端口 HTTP/SOCKS5 代理 + REST API）**：Rust 工程初始化、全参数化配置、SQLite Schema 与迁移、URnetwork 客户端与启动对账、双池候选生成、`RuleScorer`、实测验证（含分离计时延迟/测速与传输熔断器）、常持探活、本地混合协议代理网关（HTTP + SOCKS5 per slot）、Axum REST API、CLI 与通用 Webhook 告警、全链路 mock 集成测试。
- **M2（接入 Magpie Decisions API 主备链并做对照）**：对接已实测通过的 `https://magpie.72live.com/v1/decisions`（主用 `gemini-decision/gemini-decision-2`，主备链含 `gpt-6-luna`、`typesafe/jev-latest` 与 `opencode-go/*`），在真实标签库上与 `RuleScorer` 做命中率、延迟与成本对照。
- **M3（多 Lane 并发协调 5–10 账号）**：多账号 lane 轮换调度、并发上限仲裁、共享冷却库、错峰启动与 per-lane `control_proxy` 验证（开发联调仅需 2 个测试账号即可验证全套逻辑）。
- **M4（Docker 镜像交付与运营调优）**：多阶段构建精简 `Dockerfile` + `docker-compose.yml` + 健康检查验证，基于真实标签数据回流迭代机房城市/ASN 名单与带宽甜区参数。

### 10. 风险与已知约束

- **5–10 多账号风控**：同一宿主公网 IP 挂载 5–10 个免费账号比 3–5 个更容易触发同 IP 关联风控。缓解：通过 `max_concurrent_screening_lanes = 3` 限制瞬时并发、空闲 lane 轮换稀释单号频次、水位即停，并利用预留的 per-lane `control_proxy` 将账号分组分散到不同前置出口 IP。
- **`magpie.72live.com` Decisions API 实测备忘（2026-12-23 已全部验证 200 OK）**：
  - 网关经 Cloudflare 防护，客户端必须显式设置标准 `User-Agent`（如 `resipool/0.1`），否则默认脚本 UA 返回 `403 (1010)`；
  - 决策模型不会出现在 `/v1/models` 列表中，须显式指定带前缀或精确模型名调用 `POST /v1/decisions`（GA 方言）：`gemini-decision/gemini-decision-2`、`gpt-6-luna`、`typesafe/jev-latest`、`opencode-go/gemini-decision-2`、`opencode-go/gpt-6-luna-decision`、`opencode-go/jev-1.14` 均已实测返回 `200 OK`（`/v1/systemone` 同样 `200 OK`）；
  - 实测发现若输入字段命名为 `est_bps` 传原始字节数，模型易误解为 bits/s 从而误判低于 8 Mbps，因此请求体必须显式输出 `est_mbps` 与 `est_MB_per_sec`。
- **出口分类数据源误差**：`ip-api` 对部分住宅宽带或小型机房存在误判，靠本地黑白名单 + 验后打分 + 预留第二情报源插槽兜底。
- **平台可用性与隐私边界**：URnetwork 免费托管代理路径不提供端到端隐私保障，严格限定一次性注册/普通浏览用途。

---

## 第二部分：ADR（架构决策记录）

### ADR-001：严格采用专用 Decisions API 主备链打分（不用普通 Chat 模型），且不推翻硬规则

- **背景**：验前阶段信息不完整（标注城市常漂移），需要批量语义常识排序；验后阶段硬指标（双 false、美国、出口稳定、≥8 Mbps）是确定性的。与普通 Chat 模型生成 JSON 相比，专用 Decisions API 零自由文本漂移、直接输出校准概率与连续期望分，且 2026-12-23 已在 `magpie.72live.com/v1/decisions` 实测验证 `gemini-decision/gemini-decision-2`、`gpt-6-luna`、`typesafe/jev-latest` 全链畅通。
- **决策**：绝不采用普通 Chat 模型补全；采用 `PreScorer` / `PostScorer` 可插拔 trait，外部打分统一走 Magpie `/v1/decisions`（OpenAI Decisions GA 协议）+ 借鉴 Quanthus 的有序主备故障转移链（主 `gemini-decision/gemini-decision-2` → 备 `gpt-6-luna` → `typesafe/jev-latest` → `opencode-go/*`）。硬规则不可被模型推翻；整链不可用或超预算自动降级 `RuleScorer`。
- **后果**：零 JSON 解析漂移、百毫秒至秒级单批评估 50–100 个候选、多模型自动高可用；需要持续维护硬规则名单与标签库。

### ADR-002：多账号并行 Lane（弹性支持 5–10 账号）+ 并发上限与轮换仲裁

- **背景**：免费档单账号同时仅允许 1 个活跃托管代理，每个常持节点独占 1 条 lane；实际运行需 5–10 个账号提供冗余、轮换稀释单号配额并在个别账号失效时无缝顶上。
- **决策**：架构弹性支持 1–10+ 条 lane，统一由协调器管理槽位状态，通过 `max_concurrent_screening_lanes`（默认 3）限制瞬时筛选并发度，优先调度当日配额消耗最少的空闲 lane 错峰补位；满水位时多余空闲 lane 完全静默。M1 先以 1 条 lane 跑通，M3 用 2 条测试 lane 实网验证多账号并发逻辑。
- **后果**：启动时必须经 `GET /network/proxies` 逐 lane 远端对账；5–10 账号同机运行时需配合 ADR-008 的前置代理按需分散控制面出口。

### ADR-003：常持保活 + 水位驱动，取代“取用即销毁”

- **背景**：v0.1 原设计“取用后一次性不回池并立即补筛”，不仅会造成“取用瞬间代理被删”的冲突，且高质美国家宽稀缺，高频销毁重建反而增加平台风控信号。
- **决策**：改为“只要健康就一直持有，下线确认或手动 `retire` 才释放换新”。系统以水位为唯一自动补筛触发器，配合单 lane/全局日配额、创建间隔与无命中指数退避，最小化 API 行为指纹。
- **后果**：同一干净家宽可在存活期内反复使用；需要全新 IP 时由用户显式执行 `resipool retire <slot>`。

### ADR-004：本地多端口 HTTP/SOCKS5 混合代理网关 + REST API，上游透明桥接 URnetwork HTTP 代理

- **背景**：URnetwork 免费档 `socks_proxy_url` 为空且 `crisp.bringyour.com:7117` SOCKS 认证失败，仅 HTTP `CONNECT` 边缘口实测稳定；而下游业务与 Docker 部署期望稳定端口、同时兼容 HTTP 与 SOCKS5 代理，并通过 REST API 动态获取延迟、带宽、出口 IP、归属地与端口映射，且节点失效替换时无需修改客户端配置。
- **决策**：ResiPool 内置本地多端口代理网关，为 `N` 个池槽位分配 `N` 个固定端口（`port_base .. port_base + N - 1`），每个端口基于首字节自动识别 **SOCKS5（`0x05`）与 HTTP/HTTPS 代理**，底层统一桥接到对应槽位健康节点的 URnetwork 上游 HTTP `CONNECT` 隧道（未来若上游 SOCKS 实测可用则自动优先）。同时内置 Axum REST API 对外交付实时状态与槽位端口映射。默认绑定 `127.0.0.1`（Docker 环境下可配绑定地址、可选本地代理账密与 REST Bearer Token 鉴权）。
- **后果**：上游换节点对客户端完全透明，且下游完全隔离 URnetwork `auth_token`；槽位空缺时本地端口严格拒连防止真实 IP 泄漏。

### ADR-005：双池候选 + 带宽甜区 + 分档冷却与传输熔断

- **背景**：2026-12-22 实测表明小城镇（`provider_count <= 6`）命中率显著高于全国池，而在 8 Mbps（1 MB/s）实测下限下，“最慢优先”会把配额浪费在低速节点上；同时 `loop.log` 证明连续本地 TLS 故障会瞬间烧空配额并污染永久黑名单。
- **决策**：延续“按州小城镇池 + 全国去 DC 池”双池策略；排序改为家宽带宽甜区（1–15 MB/s 优先）；冷却库按失败原因分档（机房 60 天、手动淘汰 30 天、慢/不稳 7 天、无出口 24 小时）；引入连续传输错误熔断器，熔断时不记录候选冷却。
- **后果**：显著降低配额浪费与误杀，需维护州/城市与黑白名单配置。

### ADR-006：Rust + SQLite 单机常驻架构

- **背景**：需 24/7 常驻在 Linux 小主机/VPS/NAS，对内存占用、网络并发稳定性、强类型状态机与凭据防泄漏要求高。
- **决策**：使用 Rust（`tokio` + `reqwest` + `rusqlite`/SQLite WAL + `clap` + `tracing`）构建单一可执行文件（同时承载 `daemon` 与运维 CLI），单机本地部署，配合 `systemd` / Docker 运行。
- **后果**：单二进制部署零运行时依赖，借助 `SecretString` 新类型在编译期杜绝凭据意外打印/落日志。

### ADR-007：凭据边界与最小暴露面

- **背景**：`api_key`、`auth_token`、Magpie API Key、Webhook URL 均属敏感凭据。
- **决策**：所有凭据存放在 gitignored 的 `.env` 或独立 `0600` 文件中，启动时强制校验敏感文件权限；内存以 `SecretString` 封装（`Debug`/`Display` 脱敏，`zeroize` 清零）；日志、REST API 响应、CLI 默认输出、Decisions API 请求体与告警通知严禁出现上游凭据原文。借助本地代理网关，下游消费者无需接触上游 `auth_token`。
- **后果**：凭据零出圈；对外暴露 REST 与代理端口在非回环监听时配合可选 Bearer Token / 代理账密鉴权防止未授权访问。

### ADR-008：每 Lane 可选前置代理隔离控制面

- **背景**：所有 lane 部署于同一台 Linux 主机，默认共用宿主公网 IP 访问 `api.bringyour.com` 和边缘网关，未来多账号规模下存在同 IP 关联风险。
- **决策**：M1 默认宿主直连以降低运维复杂度，但在每条 lane 配置结构中原生预留可选 `control_proxy`（HTTP/SOCKS5），控制面 API 与该 lane 代理隧道均尊重此设置。
- **后果**：零侵入支持后续随时为不同账号绑定独立出口 IP。

---

## 附录：实测依据摘要（2026-12-22）

- **免费档实测**：邮箱注册即可，无手机无绑卡；长效 `api_key`（`urn_...`）通过 `POST /account/api-key` 生成；同时最多 1 个活跃托管代理，创建上限 5 次/分钟。
- **已验证接口**：`GET /network/proxies`、`POST /network/find-provider-locations`、`POST /network/find-providers2`、`POST /network/auth-client`、`POST /network/remove-client`。
- **代理连接格式**：`http://{auth_token}:x@{proxy_host}:{http_proxy_port}`（`CONNECT` + `Basic base64("{auth_token}:x")`）；免费档 `socks_proxy_url=""`、`socks_proxy_port=0`，`crisp.bringyour.com:7117` 返回认证拒绝 `0x01 0x01`。
- **实测样本**：
  - 机房样本（`hosting=true`）：Akamai/Linode（Fremont）、IONOS（Kansas City）、RouterHosting/FranTech（Ogden）、Interserver（Secaucus）、Hetzner（Ashburn）、Limestone（Salt Lake City）。
  - 家宽命中样本：Google Fiber（Raleigh, NC，IP `136.61.22.225`，`proxy=false`、`hosting=false`，二次出口一致，Google 204 / 0.6s，X 200 / 0.7s，1 MB 下载含建连耗时 0.94s ≈ 8.48 Mbps）。
