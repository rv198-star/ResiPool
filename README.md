# ResiPool

低频克制的 URnetwork 美国真实住宅（家宽）节点池服务（Rust + SQLite WAL + Docker）：
- 多账号 Lane（支持 1–10+ 个免费账号 `api_key` 轮换筛选，低频水位驱动，达到水位即停筛）；
- 常持保活 + 定时探活（4h ± 抖动）+ 30m 复核确认失效后自动补新；
- 专用 **Decisions API** 主备链排序与模糊复核（`gemini-decision/gemini-decision-2` → `gpt-6-luna` → `typesafe/jev-latest`，异常自动降级纯规则）；
- **本地多端口混合协议代理网关**：维护 `N` 个家宽槽位对应 `N` 个固定本地端口（如 `18001..18000+N`），每个端口同时支持 **HTTP/HTTPS 代理与 SOCKS5（自动协议识别）**，底层换 IP 时端口不变且零凭据出圈；
- **REST API**（`:18080`）：实时返回每个槽位的端口、延迟、带宽、出口 IP、归属地、ISP/纯度及主动淘汰/探活/补筛控制接口。

## 快速开始（Docker）

```bash
cp .env.example .env && chmod 600 .env
cp config/config.example.toml config/config.toml
# 将 URnetwork 账号凭据按 0600 权限放入 ./lanes/lane-1.json（或在 .env 中通过 api_key_env 配置）
docker compose up -d --build
```

## REST API 速查

- `GET /healthz` — 容器存活检查
- `GET /api/v1/status` — 池水位、各 lane 状态、今日配额与打分预算
- `GET /api/v1/proxies` — 全部 `N` 个槽位的端口、HTTP/SOCKS5 地址、延迟、带宽、出口 IP、归属地、ISP 与纯度
- `GET /api/v1/proxies/{slot}` — 单个槽位详情
- `POST /api/v1/proxies/{slot}/retire` — 主动淘汰并触发补筛（加 `?rescreen=false` 可仅淘汰）
- `POST /api/v1/proxies/{slot}/probe` / `POST /api/v1/probe` — 立即探活指定槽位或全部槽位并刷新延迟
- `POST /api/v1/rescreen` — 在配额允许下手动触发补筛
- `POST /api/v1/circuit/reset` — 手动重置连续传输错误熔断器
- `GET /api/v1/stats?days=30` — 历史标签库命中率与失败归因统计

## 文档

- [PRD + ADR v0.5](docs/PRD-ADR.md)
- [技术架构与数据库设计 v0.5](docs/DESIGN.md)
- [urnet-manager 本地桥接（绕开 Hosted Proxy 收费限制）](bridge/urnet-manager/README.md)
