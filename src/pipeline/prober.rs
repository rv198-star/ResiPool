use std::time::Duration;

use crate::config::VerifyConfig;
use crate::db::PoolNodeRecord;
use crate::intel::rules::RuleSet;
use crate::intel::{IpInfo, IpIntelProvider};
use crate::pipeline::verifier::query_exit_ip;
use crate::secret::SecretString;
use crate::urnetwork::tunnel::UpstreamProxySpec;

#[derive(Debug)]
pub enum ProbeOutcome {
    Healthy {
        latency_ms: u64,
        new_exit: Option<IpInfo>,
    },
    Failed {
        reason: String,
    },
}

/// Lightweight health probe: queries exit IP via proxy (no 4MB speed test),
/// measures fresh latency, and re-checks IP purity only if exit IP drifted.
pub async fn probe_pool_node(
    node: &PoolNodeRecord,
    control_proxy: Option<SecretString>,
    verify_cfg: &VerifyConfig,
    rules: &RuleSet,
    intel: &dyn IpIntelProvider,
) -> ProbeOutcome {
    let spec = UpstreamProxySpec {
        proxy_host: node.proxy_host.clone(),
        proxy_port: node.proxy_port,
        auth_token: node.auth_token.clone(),
        control_proxy,
    };
    let connect_to = Duration::from_secs(verify_cfg.connect_timeout_secs.min(20));
    let req_to = Duration::from_secs(verify_cfg.request_timeout_secs.min(25));

    let (exit_ip, latency_ms) = match query_exit_ip(&spec, &verify_cfg.ipify_url, connect_to, req_to).await {
        Ok(v) => v,
        Err(e) => {
            return ProbeOutcome::Failed {
                reason: format!("probe exit check failed: {e}"),
            };
        }
    };

    if exit_ip == node.exit_ip {
        return ProbeOutcome::Healthy {
            latency_ms,
            new_exit: None,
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
                && rules.is_isp_allowed(&info);
            if purity_ok {
                ProbeOutcome::Healthy {
                    latency_ms,
                    new_exit: Some(info),
                }
            } else {
                ProbeOutcome::Failed {
                    reason: format!(
                        "exit IP drifted to impure IP {} (country={}, proxy={}, hosting={}, isp={})",
                        info.ip, info.country, info.proxy, info.hosting, info.isp
                    ),
                }
            }
        }
        Err(e) => ProbeOutcome::Failed {
            reason: format!("exit IP drifted to {exit_ip} and intel lookup failed: {e}"),
        },
    }
}
