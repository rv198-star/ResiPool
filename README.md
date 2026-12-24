# ResiPool

低频克制的 URnetwork 真实住宅（家宽）节点池服务（Rust + SQLite WAL + Docker）：
- **多账号 Lane**：支持 1–10+ 个账号 `api_key` 轮换筛选，低频水位驱动，达到水位即停筛；
- **默认直连 + 可配置多中继回退**：控制面与数据面均**默认直连**，可按需通过配置文件或环境变量（`RESIPOOL_DATA_PLANE_RELAYS`、`control_proxy_env`）配置多个备用中继代理，不写死任何节点；
- **双源纯净度与双轨测速留存**：`ip-api.com` + `ip.net.coffee` 硬过滤（拒绝 Proxy/VPN/Tor/DC）；`5m ± 45s` 轻量保活 + `60m ± 5m` 4MB 定期测速（准入 `6 Mbps` / 留存 `3 Mbps × 2` 防抖 + 原地切线自愈 + `N+2` 热备）；
- **零外部 AI 依赖开箱即用**：默认纯规则打分（`mode = "rules"`）；可选对接任意兼容 **Decisions API** 的服务，只需提供 `DECISION_API_BASE_URL`、`DECISION_API_KEY` 与单个 `DECISION_API_MODEL`（异常自动降级纯规则）；
- **本地多端口混合协议代理网关**：维护 `N` 个槽位对应 `N` 个固定本地端口（如 `18001..18000+N`），每端口同时支持 **HTTP/HTTPS 与 SOCKS5**，底层换 IP 时端口不变且零凭据出圈；
- **REST API**（`:18080`）：实时返回端口、延迟、带宽、出口 IP、归属地、ISP/纯度及淘汰/探活/补筛控制接口。

## 快速开始（Docker）

```bash
cp .env.example .env && chmod 600 .env
cp config/config.example.toml config/config.toml
# 将 URnetwork 账号凭据按 0600 权限放入 ./lanes/lane-1.json（或在 .env 中通过 api_key_env 配置）
docker compose up -d --build
```

### 可选：启用 Decisions API 打分

在 `.env` 中设置通用变量并将 `config/config.toml` 中 `[scorer].mode` 设为 `"decisions"`：

```bash
DECISION_API_BASE_URL=https://your-decisions-gateway.example.com
DECISION_API_KEY=sk-replace-me
DECISION_API_MODEL=your-decision-model
```

### 可选：独立账号注册脚本（无外部 CLI 依赖）

[scripts/provision_urnetwork_account.py](scripts/provision_urnetwork_account.py) 为纯 Python 标准库实现，支持多种可配置的匿名邮箱系统：
- `mailtm`（默认）：直接调用 Mail.tm / Mail.gw 兼容 HTTP API（支持 `--mail-api-base` 指向自建实例）；
- `http_api`：通过 `--mail-config`（参考 [config/mail.example.json](config/mail.example.json)）接入任意自定义 REST 匿名邮箱系统；
- `imap`：通过标准 IMAP 收件箱或 catch-all 域名收验证码；
- `manual`：手动提供邮箱并交互式输入验证码。

```bash
# 示例 1：Mail.tm 兼容 API（默认直连，可用 --proxy 指定注册出口代理）
python3 scripts/provision_urnetwork_account.py --lane-id lane-1 --mail-provider mailtm

# 示例 2：自定义 REST 匿名邮箱系统
python3 scripts/provision_urnetwork_account.py --lane-id lane-2 --mail-provider http_api --mail-config config/mail.example.json
```

## REST API 速查

- `GET /healthz` — 容器存活检查
- `GET /api/v1/status` — 池水位、各 lane 状态、今日配额与打分预算
- `GET /api/v1/proxies` — 全部 `N` 个槽位及热备的端口、HTTP/SOCKS5 地址、延迟、带宽、出口 IP、归属地、ISP 与纯度
- `GET /api/v1/proxies/{slot}` — 单个槽位详情
- `POST /api/v1/proxies/{slot}/retire` — 主动淘汰并触发补筛（加 `?rescreen=false` 可仅淘汰）
- `POST /api/v1/proxies/{slot}/probe` / `POST /api/v1/probe` — 立即探活指定槽位或全部槽位并刷新延迟
- `POST /api/v1/rescreen` — 在配额允许下手动触发补筛
- `POST /api/v1/circuit/reset` — 手动重置连续传输错误熔断器
- `GET /api/v1/stats?days=30` — 历史标签库命中率与失败归因统计

## 文档

- [PRD + ADR](docs/PRD-ADR.md)
- [技术架构与数据库设计](docs/DESIGN.md)
