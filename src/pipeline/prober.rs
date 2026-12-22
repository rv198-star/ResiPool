use std::time::Duration;

use crate::config::{DataPlaneConfig, VerifyConfig};
use crate::db::PoolNodeRecord;
use crate::intel::rules::RuleSet;
use crate::intel::{IpInfo, IpIntelProvider};
use crate::pipeline::verifier::{build_data_routes, query_exit_ip, query_exit_ip_attempts, ChosenDataRoute};
use crate::secret::SecretString;
use crate::urnetwork::tunnel::{fetch_via_tunnel, UpstreamProxySpec};

#[derive(Debug)]
pub enum ProbeOutcome {
    Healthy {
        latency_ms: u64,
        new_exit: Option<IpInfo>,
        new_route: Option<ChosenDataRoute>,
    },
    Failed {
        reason: String,
    },
}

/// Lightweight health probe: queries exit IP via the node's pinned data-plane route first
/// (no 4MB speed test). If the pinned route fails, tries configured alternative routes
/// (`direct` HTTPS first, then relays) and fails over seamlessly if another healthy route works.
pub async fn probe_pool_node(
    node: &PoolNodeRecord,
    lane_control_proxy: Option<SecretString>,
    verify_cfg: &VerifyConfig,
    dp_cfg: &DataPlaneConfig,
    rules: &RuleSet,
    intel: &dyn IpIntelProvider,
) -> ProbeOutcome {
    let current_spec = UpstreamProxySpec {
        proxy_host: node.proxy_host.clone(),
        proxy_port: node.proxy_port,
        use_tls: node.edge_use_tls,
        auth_token: node.auth_token.clone(),
        data_proxy: node.data_proxy_url.clone(),
    };
    let connect_to = Duration::from_secs(verify_cfg.connect_timeout_secs.min(20));
    let req_to = Duration::from_secs(verify_cfg.request_timeout_secs.min(25));

    if let Ok((exit_ip, latency_ms)) =
        query_exit_ip(&current_spec, &verify_cfg.ipify_url, connect_to, req_to).await
    {
        return verify_probe_exit(node, exit_ip, latency_ms, None, verify_cfg, rules, intel).await;
    }

    // Current pinned route failed: try alternative routes (direct HTTPS first, then relays)
    let http_port = node.edge_http_port.unwrap_or(node.proxy_port);
    let candidates = build_data_routes(
        &node.proxy_host,
        http_port,
        node.edge_https_port,
        &node.auth_token,
        lane_control_proxy.as_ref(),
        dp_cfg,
    );

    let fast_ct = Duration::from_secs(verify_cfg.connect_timeout_secs.min(dp_cfg.probe_timeout_secs.max(6)));
    let fast_rt = Duration::from_secs(verify_cfg.request_timeout_secs.min(dp_cfg.probe_timeout_secs.max(8)));
    let mut best_alt: Option<(u64, String, ChosenDataRoute)> = None;
    let mut errs: Vec<String> = Vec::new();

    for cand in candidates {
        // Skip exact route that just failed
        let same_port = cand.spec.proxy_port == current_spec.proxy_port;
        let same_tls = cand.spec.use_tls == current_spec.use_tls;
        let same_proxy = cand.spec.data_proxy.as_ref().map(|s| s.expose())
            == current_spec.data_proxy.as_ref().map(|s| s.expose());
        if same_port && same_tls && same_proxy {
            errs.push(format!("{} (current failed)", cand.name));
            continue;
        }

        let (exit_ip, mut lat_ms) = match query_exit_ip_attempts(
            &cand.spec,
            &verify_cfg.ipify_url,
            fast_ct,
            fast_rt,
            1,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                errs.push(format!("{}: {e}", cand.name));
                continue;
            }
        };

        if verify_cfg.require_google_204 {
            match fetch_via_tunnel(&cand.spec, &verify_cfg.google_204_url, fast_ct, fast_rt, 16_384).await {
                Ok(r) if r.status == 204 => {
                    lat_ms = r.ttfb_ms;
                }
                Ok(r) => {
                    errs.push(format!("{}: g204 HTTP {}", cand.name, r.status));
                    continue;
                }
                Err(e) => {
                    errs.push(format!("{}: g204 {e}", cand.name));
                    continue;
                }
            }
        }
        if verify_cfg.require_x_200 {
            match fetch_via_tunnel(&cand.spec, &verify_cfg.x_url, fast_ct, fast_rt, 262_144).await {
                Ok(r) if r.status == 200 => {}
                Ok(r) => {
                    errs.push(format!("{}: x HTTP {}", cand.name, r.status));
                    continue;
                }
                Err(e) => {
                    errs.push(format!("{}: x {e}", cand.name));
                    continue;
                }
            }
        }

        let chosen = ChosenDataRoute {
            name: cand.name.clone(),
            proxy_port: cand.spec.proxy_port,
            use_tls: cand.spec.use_tls,
            data_proxy_url: cand.spec.data_proxy.clone(),
        };

        // Prefer direct immediately if healthy and within direct latency budget
        let direct_cap = if dp_cfg.direct_max_latency_ms > 0 {
            dp_cfg.direct_max_latency_ms
        } else {
            verify_cfg.max_latency_ms
        };
        if cand.is_direct && (direct_cap == 0 || lat_ms <= direct_cap) {
            return verify_probe_exit(node, exit_ip, lat_ms, Some(chosen), verify_cfg, rules, intel).await;
        }

        let replace = match &best_alt {
            None => true,
            Some((best_lat, _, _)) => lat_ms < *best_lat,
        };
        if replace {
            best_alt = Some((lat_ms, exit_ip, chosen));
        }
    }

    if let Some((lat_ms, exit_ip, chosen)) = best_alt {
        return verify_probe_exit(node, exit_ip, lat_ms, Some(chosen), verify_cfg, rules, intel).await;
    }

    ProbeOutcome::Failed {
        reason: format!("probe failed on all routes: {}", errs.join("; ")),
    }
}

async fn verify_probe_exit(
    node: &PoolNodeRecord,
    exit_ip: String,
    latency_ms: u64,
    new_route: Option<ChosenDataRoute>,
    verify_cfg: &VerifyConfig,
    rules: &RuleSet,
    intel: &dyn IpIntelProvider,
) -> ProbeOutcome {
    if exit_ip == node.exit_ip {
        return ProbeOutcome::Healthy {
            latency_ms,
            new_exit: None,
            new_route,
        };
    }

    // Exit IP changed: re-verify country + proxy/hosting=false + ISP allowlist
    match intel.lookup(&exit_ip).await {
        Ok(info) => {
            let country_ok = verify_cfg.allowed_countries.is_empty()
                || verify_cfg
                    .allowed_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&info.country));
            let purity_ok = country_ok
                && (!verify_cfg.require_proxy_false || !info.proxy)
                && (!verify_cfg.require_hosting_false || !info.hosting)
                && (!verify_cfg.require_net_coffee_no_vpn || !info.vpn)
                && (!verify_cfg.require_net_coffee_no_tor || !info.tor)
                && rules.is_isp_allowed(&info);
            if purity_ok {
                ProbeOutcome::Healthy {
                    latency_ms,
                    new_exit: Some(info),
                    new_route,
                }
            } else {
                ProbeOutcome::Failed {
                    reason: format!(
                        "exit IP drifted to impure IP {} (country={}, {}, isp={})",
                        info.ip,
                        info.country,
                        info.purity_summary(),
                        info.isp
                    ),
                }
            }
        }
        Err(e) => ProbeOutcome::Failed {
            reason: format!("exit IP drifted to {exit_ip} and intel lookup failed: {e}"),
        },
    }
}
