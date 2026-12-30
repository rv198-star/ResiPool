# urnet-manager

Zero-dependency Go sidecar that lets ResiPool (`v0.1.x`) run on URnetwork's free native client protocol (`urnetwork/connect` + `urnetwork/proxy/socks`) instead of URnetwork Hosted Proxies (`POST /network/proxies`).

## Why

Starting 2026-12-26, URnetwork moved Hosted Proxies to the paid UR Pro plan (with a 30-day grace period until 2027-01-25 for legacy verified free accounts). The native client protocol remains usable on the free tier (30 GiB/day, up to 2 concurrent client devices per account) without consuming `hosted_proxies` quota.

`urnet-manager` emulates the minimal subset of `api.bringyour.com` endpoints that ResiPool expects (`GET /network/proxies`, `POST /network/auth-client`, `POST /network/remove-client`), spawns one user-space `urnet-socks` subprocess per active node pinned to `--provider-id`, and exposes a per-node Basic-auth HTTP CONNECT listener on `127.0.0.1`. All other API endpoints (`/network/find-provider-locations`, `/network/find-providers2`, etc.) are proxied upstream through each lane's configured `control_proxy`.

**No Rust changes to ResiPool are required.**

## Build

Requires Go `1.27.4+` to build `urnet-socks` and Go `1.24+` (stdlib only) to build `urnet-manager`.

### 1. Build `urnet-socks`

```bash
mkdir -p urnet-build && cd urnet-build
for repo in connect proxy glog quic-go gvisor userwireguard; do
  git clone --depth 1 "https://github.com/urnetwork/${repo}.git"
done
cd proxy/socks
go build -o /usr/local/bin/urnet-socks .
```

### 2. Build `urnet-manager`

```bash
cd bridge/urnet-manager
go build -o /usr/local/bin/urnet-manager .
```

## Configure

1. Copy `config.example.json` to `/opt/urnet-manager/config.json` (`chmod 600`) and point each lane's `cred_file` at the same `lane-*.json` files used by ResiPool.
2. Install and start `urnet-manager.service.example` as `/etc/systemd/system/urnet-manager.service`:
   ```bash
   systemctl daemon-reload
   systemctl enable --now urnet-manager
   curl -fsS http://127.0.0.1:18090/healthz
   ```
3. In ResiPool's `config/config.toml`:
   - Set `urnetwork_base_url = "http://127.0.0.1:18090"`
   - Remove `control_proxy` lines from `[[lanes]]` (control-plane proxying is handled per lane by `urnet-manager` so loopback `127.0.0.1:18090` is never proxied)
   - Remove `[[data_plane.relays]]` if `urnet-socks` connects directly (e.g., over dual-stack/IPv6)
4. Run the ResiPool container with `--network host` (or reachable loopback/bridge) so it can reach `127.0.0.1:18090` and the dynamically allocated `127.0.0.1:19001-19099` ports.

## Operational notes

- On startup, `urnet-manager` queries `GET /network/clients` per lane and removes any stale `device_spec == "socks5"` orphans left behind by a previous hard crash.
- On `SIGTERM` / `SIGINT`, it terminates all child `urnet-socks` processes and calls upstream `POST /network/remove-client` to avoid exhausting the per-account device slot limit.
- `GET /healthz` returns `{"ok": true, "active_clients": N, "clients": [...]}`.
- To roll back to Hosted Proxies, stop `urnet-manager`, restore `urnetwork_base_url = "https://api.bringyour.com"`, and re-add `control_proxy` / relays in `config.toml`.
