use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::config::{DataPlaneConfig, VerifyConfig};
use crate::error::CooldownReason;
use crate::intel::rules::RuleSet;
use crate::intel::{IpInfo, IpIntelProvider};
use crate::scorer::{
    CandidateFeature, PostScoreResult, PostVerificationEvidence, PostVerdict, ResilientScorer,
};
use crate::secret::SecretString;
use crate::urnetwork::tunnel::{fetch_via_tunnel, TunnelError, UpstreamProxySpec};

#[derive(Debug, Clone)]
pub struct DataRouteCandidate {
    pub name: String,
    pub is_direct: bool,
    pub spec: UpstreamProxySpec,
}

#[derive(Debug, Clone)]
pub struct ChosenDataRoute {
    pub name: String,
    pub proxy_port: u16,
    pub use_tls: bool,
    pub data_proxy_url: Option<SecretString>,
}

/// Builds the ordered list of data-plane routes for a pinned URnetwork proxy:
/// 1. `direct` (when `prefer_direct = true`, preferring `https_proxy_port` with outer TLS when available)
/// 2. Configured `[[data_plane.relays]]` (typically using `http_proxy_port` inside the encrypted relay)
/// 3. Optional `control_proxy` fallback only if `relays` is empty and `fallback_to_control_proxy = true`
pub fn build_data_routes(
    proxy_host: &str,
    http_port: u16,
    https_port: Option<u16>,
    auth_token: &SecretString,
    lane_control_proxy: Option<&SecretString>,
    dp: &DataPlaneConfig,
) -> Vec<DataRouteCandidate> {
    let mut routes = Vec::new();

    if dp.prefer_direct {
        let (port, use_tls) = if dp.direct_use_https_proxy {
            if let Some(hp) = https_port.filter(|p| *p > 0) {
                (hp, true)
            } else {
                (http_port, false)
            }
        } else {
            (http_port, false)
        };
        routes.push(DataRouteCandidate {
            name: "direct".to_string(),
            is_direct: true,
            spec: UpstreamProxySpec {
                proxy_host: proxy_host.to_string(),
                proxy_port: port,
                use_tls,
                auth_token: auth_token.clone(),
                data_proxy: None,
            },
        });
    }

    for relay in &dp.relays {
        let (port, use_tls) = if relay.use_tls {
            if let Some(hp) = https_port.filter(|p| *p > 0) {
                (hp, true)
            } else {
                (http_port, false)
            }
        } else {
            (http_port, false)
        };
        routes.push(DataRouteCandidate {
            name: relay.name.clone(),
            is_direct: false,
            spec: UpstreamProxySpec {
                proxy_host: proxy_host.to_string(),
                proxy_port: port,
                use_tls,
                auth_token: auth_token.clone(),
                data_proxy: Some(SecretString::new(relay.proxy.clone())),
            },
        });
    }

    if dp.relays.is_empty() && dp.fallback_to_control_proxy {
        if let Some(cp) = lane_control_proxy {
            routes.push(DataRouteCandidate {
                name: "control_proxy".to_string(),
                is_direct: false,
                spec: UpstreamProxySpec {
                    proxy_host: proxy_host.to_string(),
                    proxy_port: http_port,
                    use_tls: false,
                    auth_token: auth_token.clone(),
                    data_proxy: Some(cp.clone()),
                },
            });
        }
    }

    // Safety fallback: if prefer_direct=false and no relays configured, still allow direct.
    if routes.is_empty() {
        routes.push(DataRouteCandidate {
            name: "direct".to_string(),
            is_direct: true,
            spec: UpstreamProxySpec {
                proxy_host: proxy_host.to_string(),
                proxy_port: http_port,
                use_tls: false,
                auth_token: auth_token.clone(),
                data_proxy: None,
            },
        });
    }

    routes
}

#[derive(Debug, Clone)]
pub struct VerifiedNodeMetrics {
    pub exit_info: IpInfo,
    pub chosen_route: ChosenDataRoute,
    pub latency_ms: u64,
    pub google_status: Option<u16>,
    pub google_ms: Option<u64>,
    pub x_status: Option<u16>,
    pub x_ms: Option<u64>,
    pub speed_bytes: usize,
    pub ttfb_ms: u64,
    pub body_ms: u64,
    pub steady_mb_s: f64,
    pub post_score: Option<PostScoreResult>,
    pub verdict: PostVerdict,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub enum VerifyOutcome {
    Accepted(VerifiedNodeMetrics),
    Rejected {
        outcome: &'static str,
        fail_stage: &'static str,
        cooldown_reason: CooldownReason,
        error_summary: String,
        exit_info: Option<IpInfo>,
        stable_ip: Option<bool>,
        google_status: Option<u16>,
        x_status: Option<u16>,
        speed_bytes: Option<usize>,
        ttfb_ms: Option<u64>,
        body_ms: Option<u64>,
        steady_mb_s: Option<f64>,
        post_score: Option<PostScoreResult>,
        duration_ms: u64,
    },
    /// Systemic local transport/TLS error (counts toward transport circuit breaker; does NOT poison provider cooldown).
    TransportCircuitError {
        fail_stage: &'static str,
        error_summary: String,
        duration_ms: u64,
    },
}

#[derive(Debug, Deserialize)]
struct IpifyResp {
    ip: String,
}

pub async fn query_exit_ip(
    spec: &UpstreamProxySpec,
    ipify_url: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<(String, u64), TunnelError> {
    query_exit_ip_attempts(spec, ipify_url, connect_timeout, request_timeout, 2).await
}

pub async fn query_exit_ip_attempts(
    spec: &UpstreamProxySpec,
    ipify_url: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
    attempts: usize,
) -> Result<(String, u64), TunnelError> {
    let mut last_err = None;
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        match fetch_via_tunnel(spec, ipify_url, connect_timeout, request_timeout, 16_384).await {
            Ok(resp) => {
                if resp.status != 200 {
                    last_err = Some(TunnelError::ProviderOrTimeout(format!(
                        "ipify HTTP {}",
                        resp.status
                    )));
                    continue;
                }
                let text = String::from_utf8_lossy(&resp.body);
                if let Ok(parsed) = serde_json::from_str::<IpifyResp>(&text) {
                    if !parsed.ip.trim().is_empty() {
                        return Ok((parsed.ip.trim().to_string(), resp.ttfb_ms));
                    }
                }
                // Fallback: plain text IP or cloudflare trace `ip=...`
                for line in text.lines() {
                    if let Some(ip) = line.strip_prefix("ip=") {
                        let ip = ip.trim();
                        if !ip.is_empty() {
                            return Ok((ip.to_string(), resp.ttfb_ms));
                        }
                    }
                }
                let trimmed = text.trim();
                if trimmed.parse::<std::net::IpAddr>().is_ok() {
                    return Ok((trimmed.to_string(), resp.ttfb_ms));
                }
                last_err = Some(TunnelError::ProviderOrTimeout(
                    "unparseable exit IP response".into(),
                ));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| TunnelError::ProviderOrTimeout("exit IP query failed".into())))
}

#[derive(Debug)]
struct RouteEvalResult {
    route_idx: usize,
    route_name: String,
    google_status: Option<u16>,
    google_avg_ms: Option<u64>,
    x_status: Option<u16>,
    x_avg_ms: Option<u64>,
    jitter_ms: u64,
    speed_bytes: Option<usize>,
    ttfb_ms: Option<u64>,
    body_ms: Option<u64>,
    steady_mb_s: Option<f64>,
    latency_ms: u64,
    fail_stage: &'static str,
    outcome: &'static str,
    cooldown_reason: CooldownReason,
    error_summary: String,
    qualified: bool,
    score: f64,
}

async fn evaluate_route_quality(
    route_idx: usize,
    route: &DataRouteCandidate,
    cfg: &VerifyConfig,
    dp: &DataPlaneConfig,
    ip1_latency_ms: u64,
    max_latency_override_ms: Option<u64>,
) -> RouteEvalResult {
    let rounds = dp.benchmark_rounds.max(1);
    let probe_to = Duration::from_secs(dp.probe_timeout_secs.max(4).min(cfg.request_timeout_secs));
    let conn_to = Duration::from_secs(cfg.connect_timeout_secs.min(dp.probe_timeout_secs.max(6)));
    let speed_conn_to = Duration::from_secs(cfg.connect_timeout_secs);
    let speed_to = Duration::from_secs(cfg.speed_test_timeout_secs);
    let max_read = (cfg.min_speed_test_bytes * 2).max(4_500_000);

    let mut g_status = None;
    let mut x_status = None;
    let mut g_samples: Vec<u64> = Vec::with_capacity(rounds);
    let mut x_samples: Vec<u64> = Vec::with_capacity(rounds);
    let mut all_samples: Vec<u64> = Vec::with_capacity(rounds * 2);

    for r in 0..rounds {
        if cfg.require_google_204 {
            match fetch_via_tunnel(&route.spec, &cfg.google_204_url, conn_to, probe_to, 16_384).await
            {
                Ok(resp) if resp.status == 204 => {
                    g_status = Some(resp.status);
                    g_samples.push(resp.ttfb_ms);
                    all_samples.push(resp.ttfb_ms);
                }
                Ok(resp) => {
                    return RouteEvalResult {
                        route_idx,
                        route_name: route.name.clone(),
                        google_status: Some(resp.status),
                        google_avg_ms: avg_u64(&g_samples),
                        x_status,
                        x_avg_ms: avg_u64(&x_samples),
                        jitter_ms: 0,
                        speed_bytes: None,
                        ttfb_ms: Some(resp.ttfb_ms),
                        body_ms: None,
                        steady_mb_s: None,
                        latency_ms: resp.ttfb_ms,
                        fail_stage: "google_204",
                        outcome: "unstable",
                        cooldown_reason: CooldownReason::Unstable,
                        error_summary: format!(
                            "round {}/{}: google_204 HTTP {}",
                            r + 1,
                            rounds,
                            resp.status
                        ),
                        qualified: false,
                        score: f64::NEG_INFINITY,
                    };
                }
                Err(e) => {
                    return RouteEvalResult {
                        route_idx,
                        route_name: route.name.clone(),
                        google_status: None,
                        google_avg_ms: avg_u64(&g_samples),
                        x_status,
                        x_avg_ms: avg_u64(&x_samples),
                        jitter_ms: 0,
                        speed_bytes: None,
                        ttfb_ms: None,
                        body_ms: None,
                        steady_mb_s: None,
                        latency_ms: 0,
                        fail_stage: "google_204",
                        outcome: "unstable",
                        cooldown_reason: CooldownReason::Unstable,
                        error_summary: format!("round {}/{}: google_204 {e}", r + 1, rounds),
                        qualified: false,
                        score: f64::NEG_INFINITY,
                    };
                }
            }
        }

        if cfg.require_x_200 {
            match fetch_via_tunnel(&route.spec, &cfg.x_url, conn_to, probe_to, 262_144).await {
                Ok(resp) if resp.status == 200 => {
                    x_status = Some(resp.status);
                    x_samples.push(resp.ttfb_ms);
                    all_samples.push(resp.ttfb_ms);
                }
                Ok(resp) => {
                    return RouteEvalResult {
                        route_idx,
                        route_name: route.name.clone(),
                        google_status: g_status,
                        google_avg_ms: avg_u64(&g_samples),
                        x_status: Some(resp.status),
                        x_avg_ms: avg_u64(&x_samples),
                        jitter_ms: 0,
                        speed_bytes: None,
                        ttfb_ms: Some(resp.ttfb_ms),
                        body_ms: None,
                        steady_mb_s: None,
                        latency_ms: resp.ttfb_ms,
                        fail_stage: "x_200",
                        outcome: "unstable",
                        cooldown_reason: CooldownReason::Unstable,
                        error_summary: format!(
                            "round {}/{}: x.com HTTP {}",
                            r + 1,
                            rounds,
                            resp.status
                        ),
                        qualified: false,
                        score: f64::NEG_INFINITY,
                    };
                }
                Err(e) => {
                    return RouteEvalResult {
                        route_idx,
                        route_name: route.name.clone(),
                        google_status: g_status,
                        google_avg_ms: avg_u64(&g_samples),
                        x_status: None,
                        x_avg_ms: avg_u64(&x_samples),
                        jitter_ms: 0,
                        speed_bytes: None,
                        ttfb_ms: None,
                        body_ms: None,
                        steady_mb_s: None,
                        latency_ms: 0,
                        fail_stage: "x_200",
                        outcome: "unstable",
                        cooldown_reason: CooldownReason::Unstable,
                        error_summary: format!("round {}/{}: x.com {e}", r + 1, rounds),
                        qualified: false,
                        score: f64::NEG_INFINITY,
                    };
                }
            }
        }
    }

    let google_avg_ms = avg_u64(&g_samples);
    let x_avg_ms = avg_u64(&x_samples);
    let latency_ms = google_avg_ms.unwrap_or(ip1_latency_ms);
    let jitter_ms = if all_samples.len() >= 2 {
        let min_v = *all_samples.iter().min().unwrap_or(&0);
        let max_v = *all_samples.iter().max().unwrap_or(&0);
        max_v.saturating_sub(min_v)
    } else {
        0
    };

    // Separated-timing speed test (default 4MB download, >= 8 Mbps = 1 MB/s)
    let sp = match fetch_via_tunnel(
        &route.spec,
        &cfg.speed_test_url,
        speed_conn_to,
        speed_to,
        max_read,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return RouteEvalResult {
                route_idx,
                route_name: route.name.clone(),
                google_status: g_status,
                google_avg_ms,
                x_status,
                x_avg_ms,
                jitter_ms,
                speed_bytes: None,
                ttfb_ms: None,
                body_ms: None,
                steady_mb_s: None,
                latency_ms,
                fail_stage: "speed_test",
                outcome: "too_slow",
                cooldown_reason: CooldownReason::TooSlow,
                error_summary: e.to_string(),
                qualified: false,
                score: f64::NEG_INFINITY,
            };
        }
    };

    let steady_bps = sp.steady_bytes_per_sec();
    let steady_mb_s = sp.steady_mb_per_sec();
    let steady_mbps = steady_mb_s * 8.0;

    let effective_max_lat = max_latency_override_ms.unwrap_or(cfg.max_latency_ms);
    if effective_max_lat > 0 && latency_ms > effective_max_lat {
        return RouteEvalResult {
            route_idx,
            route_name: route.name.clone(),
            google_status: g_status,
            google_avg_ms,
            x_status,
            x_avg_ms,
            jitter_ms,
            speed_bytes: Some(sp.bytes_read),
            ttfb_ms: Some(sp.ttfb_ms),
            body_ms: Some(sp.body_ms),
            steady_mb_s: Some(steady_mb_s),
            latency_ms,
            fail_stage: "latency",
            outcome: "too_slow",
            cooldown_reason: CooldownReason::TooSlow,
            error_summary: format!("latency {latency_ms}ms > max {effective_max_lat}ms"),
            qualified: false,
            score: f64::NEG_INFINITY,
        };
    }

    if sp.status != 200
        || sp.bytes_read < cfg.min_speed_test_bytes
        || steady_bps < (cfg.min_speed_bytes_per_sec as f64)
    {
        return RouteEvalResult {
            route_idx,
            route_name: route.name.clone(),
            google_status: g_status,
            google_avg_ms,
            x_status,
            x_avg_ms,
            jitter_ms,
            speed_bytes: Some(sp.bytes_read),
            ttfb_ms: Some(sp.ttfb_ms),
            body_ms: Some(sp.body_ms),
            steady_mb_s: Some(steady_mb_s),
            latency_ms,
            fail_stage: "speed_test",
            outcome: "too_slow",
            cooldown_reason: CooldownReason::TooSlow,
            error_summary: format!(
                "speed={:.2}Mbps bytes={} (min {:.2}Mbps/{}B)",
                steady_mbps,
                sp.bytes_read,
                (cfg.min_speed_bytes_per_sec as f64) * 8.0 / 1_000_000.0,
                cfg.min_speed_test_bytes
            ),
            qualified: false,
            score: f64::NEG_INFINITY,
        };
    }

    // Higher is better: cap speed contribution so stability/latency dominate tie-breaking.
    let score = (steady_mbps.min(40.0) * 10.0) - (latency_ms as f64 / 50.0) - (jitter_ms as f64 / 25.0);

    RouteEvalResult {
        route_idx,
        route_name: route.name.clone(),
        google_status: g_status,
        google_avg_ms,
        x_status,
        x_avg_ms,
        jitter_ms,
        speed_bytes: Some(sp.bytes_read),
        ttfb_ms: Some(sp.ttfb_ms),
        body_ms: Some(sp.body_ms),
        steady_mb_s: Some(steady_mb_s),
        latency_ms,
        fail_stage: "",
        outcome: "keep",
        cooldown_reason: CooldownReason::NoExit,
        error_summary: String::new(),
        qualified: true,
        score,
    }
}

fn avg_u64(samples: &[u64]) -> Option<u64> {
    if samples.is_empty() {
        None
    } else {
        Some(samples.iter().copied().sum::<u64>() / samples.len() as u64)
    }
}

pub async fn verify_pinned_proxy(
    candidate: &CandidateFeature,
    routes: &[DataRouteCandidate],
    cfg: &VerifyConfig,
    dp: &DataPlaneConfig,
    rules: &RuleSet,
    intel: &dyn IpIntelProvider,
    scorer: &ResilientScorer,
) -> VerifyOutcome {
    let started = Instant::now();
    if routes.is_empty() {
        return VerifyOutcome::TransportCircuitError {
            fail_stage: "exit_ip_1",
            error_summary: "no data-plane routes configured".into(),
            duration_ms: 0,
        };
    }

    let connect_to = Duration::from_secs(cfg.connect_timeout_secs);
    let req_to = Duration::from_secs(cfg.request_timeout_secs);
    let fast_conn_to = Duration::from_secs(cfg.connect_timeout_secs.min(dp.probe_timeout_secs.max(6)));
    let fast_req_to = Duration::from_secs(cfg.request_timeout_secs.min(dp.probe_timeout_secs.max(8)));

    if cfg.post_create_wait_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.post_create_wait_secs)).await;
    }

    // 1) Exit IP #1: try direct first, then relay fallbacks without discarding a good IP.
    let mut initial_route_idx = None;
    let mut ip1 = String::new();
    let mut ip1_latency_ms = 0u64;
    let mut all_transport_errors = true;
    let mut route_errors: Vec<String> = Vec::new();

    for (idx, r) in routes.iter().enumerate() {
        let attempts = if routes.len() == 1 { 2 } else { 1 };
        let (ct, rt) = if routes.len() == 1 {
            (connect_to, req_to)
        } else {
            (fast_conn_to, fast_req_to)
        };
        match query_exit_ip_attempts(&r.spec, &cfg.ipify_url, ct, rt, attempts).await {
            Ok((ip, lat)) => {
                initial_route_idx = Some(idx);
                ip1 = ip;
                ip1_latency_ms = lat;
                all_transport_errors = false;
                break;
            }
            Err(TunnelError::Transport(msg)) => {
                route_errors.push(format!("{}: {msg}", r.name));
            }
            Err(TunnelError::ProviderOrTimeout(msg)) => {
                all_transport_errors = false;
                route_errors.push(format!("{}: {msg}", r.name));
            }
        }
    }

    let Some(active_idx) = initial_route_idx else {
        let summary = route_errors.join("; ");
        if all_transport_errors {
            return VerifyOutcome::TransportCircuitError {
                fail_stage: "exit_ip_1",
                error_summary: summary,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
        return VerifyOutcome::Rejected {
            outcome: "no_exit",
            fail_stage: "exit_ip_1",
            cooldown_reason: CooldownReason::NoExit,
            error_summary: summary,
            exit_info: None,
            stable_ip: None,
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    };

    // 2) IP classification & hard purity checks (short-circuit before any relay benchmarking!)
    let info = match intel.lookup(&ip1).await {
        Ok(info) => info,
        Err(e) => {
            return VerifyOutcome::Rejected {
                outcome: "intel_error",
                fail_stage: "ip_intel",
                cooldown_reason: CooldownReason::NoExit,
                error_summary: e.to_string(),
                exit_info: None,
                stable_ip: None,
                google_status: None,
                x_status: None,
                speed_bytes: None,
                ttfb_ms: None,
                body_ms: None,
                steady_mb_s: None,
                post_score: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    };

    let country_ok = cfg.allowed_countries.is_empty()
        || cfg
            .allowed_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&info.country));
    if !country_ok {
        return VerifyOutcome::Rejected {
            outcome: "rejected_country",
            fail_stage: "hard_rules",
            cooldown_reason: CooldownReason::NonUs,
            error_summary: format!("country={} not allowed", info.country),
            exit_info: Some(info),
            stable_ip: None,
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    if (cfg.require_proxy_false && info.proxy)
        || (cfg.require_hosting_false && info.hosting)
        || (cfg.require_net_coffee_no_vpn && info.vpn)
        || (cfg.require_net_coffee_no_tor && info.tor)
    {
        return VerifyOutcome::Rejected {
            outcome: "rejected_hosting_proxy",
            fail_stage: "hard_rules",
            cooldown_reason: CooldownReason::HostingOrProxy,
            error_summary: info.purity_summary(),
            exit_info: Some(info),
            stable_ip: None,
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    if !rules.is_isp_allowed(&info) {
        return VerifyOutcome::Rejected {
            outcome: "rejected_isp",
            fail_stage: "hard_rules",
            cooldown_reason: CooldownReason::DcIsp,
            error_summary: format!("hosting/blocked ISP: {} ({})", info.isp, info.asn),
            exit_info: Some(info),
            stable_ip: None,
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    // 3) Second exit IP stability check (allow relay failover if initial route glitches)
    if cfg.second_exit_wait_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.second_exit_wait_secs)).await;
    }
    let mut ip2_res = query_exit_ip_attempts(
        &routes[active_idx].spec,
        &cfg.ipify_url,
        fast_conn_to,
        fast_req_to,
        1,
    )
    .await;
    if ip2_res.is_err() && routes.len() > 1 {
        for (idx, r) in routes.iter().enumerate() {
            if idx == active_idx {
                continue;
            }
            if let Ok(v) = query_exit_ip_attempts(&r.spec, &cfg.ipify_url, fast_conn_to, fast_req_to, 1).await {
                ip2_res = Ok(v);
                break;
            }
        }
    }
    let ip2 = match ip2_res {
        Ok((ip, _)) => ip,
        Err(e) => {
            return VerifyOutcome::Rejected {
                outcome: "unstable",
                fail_stage: "exit_ip_2",
                cooldown_reason: CooldownReason::Unstable,
                error_summary: e.to_string(),
                exit_info: Some(info),
                stable_ip: Some(false),
                google_status: None,
                x_status: None,
                speed_bytes: None,
                ttfb_ms: None,
                body_ms: None,
                steady_mb_s: None,
                post_score: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    };
    if ip2 != info.ip {
        return VerifyOutcome::Rejected {
            outcome: "exit_changed",
            fail_stage: "exit_ip_2",
            cooldown_reason: CooldownReason::ExitChanged,
            error_summary: format!("exit IP drifted: {} -> {}", info.ip, ip2),
            exit_info: Some(info),
            stable_ip: Some(false),
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    // 4) Direct-first quality check, falling back to benchmarking all relay hops if direct fails or is poor quality.
    let mut diag_parts: Vec<String> = Vec::new();
    let mut selected_eval: Option<RouteEvalResult> = None;

    if let Some((direct_idx, direct_route)) = routes.iter().enumerate().find(|(_, r)| r.is_direct) {
        let direct_lat_cap = if dp.direct_max_latency_ms > 0 {
            Some(dp.direct_max_latency_ms.min(if cfg.max_latency_ms > 0 { cfg.max_latency_ms } else { u64::MAX }))
        } else {
            None
        };
        let ev = evaluate_route_quality(
            direct_idx,
            direct_route,
            cfg,
            dp,
            ip1_latency_ms,
            direct_lat_cap,
        )
        .await;
        if ev.qualified {
            tracing::info!(
                exit_ip = %info.ip,
                latency_ms = ev.latency_ms,
                jitter_ms = ev.jitter_ms,
                steady_mbps = ev.steady_mb_s.unwrap_or(0.0) * 8.0,
                "direct HTTPS route passed quality gate; keeping direct"
            );
            selected_eval = Some(ev);
        } else {
            tracing::info!(
                exit_ip = %info.ip,
                fail_stage = ev.fail_stage,
                error = %ev.error_summary,
                "direct route unavailable or poor quality; benchmarking relay hops"
            );
            diag_parts.push(format!("direct: {} ({})", ev.fail_stage, ev.error_summary));
        }
    }

    if selected_eval.is_none() {
        let mut best_relay: Option<RouteEvalResult> = None;
        let mut last_relay_fail: Option<RouteEvalResult> = None;

        for (idx, r) in routes.iter().enumerate() {
            if r.is_direct {
                continue;
            }
            let ev = evaluate_route_quality(idx, r, cfg, dp, ip1_latency_ms, None).await;
            if ev.qualified {
                tracing::info!(
                    exit_ip = %info.ip,
                    relay = %ev.route_name,
                    latency_ms = ev.latency_ms,
                    jitter_ms = ev.jitter_ms,
                    steady_mbps = ev.steady_mb_s.unwrap_or(0.0) * 8.0,
                    score = format!("{:.1}", ev.score),
                    "relay route qualified"
                );
                let replace = match &best_relay {
                    None => true,
                    Some(cur) => ev.score > cur.score,
                };
                if replace {
                    best_relay = Some(ev);
                }
            } else {
                diag_parts.push(format!("{}: {} ({})", ev.route_name, ev.fail_stage, ev.error_summary));
                last_relay_fail = Some(ev);
            }
        }

        if let Some(best) = best_relay {
            tracing::info!(
                exit_ip = %info.ip,
                chosen_relay = %best.route_name,
                latency_ms = best.latency_ms,
                jitter_ms = best.jitter_ms,
                steady_mbps = best.steady_mb_s.unwrap_or(0.0) * 8.0,
                "selected best relay route for residential node"
            );
            selected_eval = Some(best);
        } else {
            let fallback_fail = last_relay_fail;
            let (outcome, fail_stage, cooldown_reason, g_st, x_st, spd_b, ttfb, body, mb_s) =
                if let Some(f) = fallback_fail {
                    (
                        f.outcome,
                        f.fail_stage,
                        f.cooldown_reason,
                        f.google_status,
                        f.x_status,
                        f.speed_bytes,
                        f.ttfb_ms,
                        f.body_ms,
                        f.steady_mb_s,
                    )
                } else {
                    (
                        "too_slow",
                        "route_select",
                        CooldownReason::TooSlow,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                };
            return VerifyOutcome::Rejected {
                outcome,
                fail_stage,
                cooldown_reason,
                error_summary: diag_parts.join("; "),
                exit_info: Some(info),
                stable_ip: Some(true),
                google_status: g_st,
                x_status: x_st,
                speed_bytes: spd_b,
                ttfb_ms: ttfb,
                body_ms: body,
                steady_mb_s: mb_s,
                post_score: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    }

    let ev = selected_eval.expect("checked above");
    let chosen_candidate = &routes[ev.route_idx];
    let chosen_route = ChosenDataRoute {
        name: chosen_candidate.name.clone(),
        proxy_port: chosen_candidate.spec.proxy_port,
        use_tls: chosen_candidate.spec.use_tls,
        data_proxy_url: chosen_candidate.spec.data_proxy.clone(),
    };
    let steady_mb_s = ev.steady_mb_s.unwrap_or(0.0);
    let latency_ms = ev.latency_ms;

    // 5) Post-verification scoring ONLY for fuzzy cases (hard checks cannot be overridden)
    let is_fuzzy = rules.is_fuzzy_case(
        &info,
        candidate.annotated_city.as_deref(),
        candidate.annotated_region.as_deref(),
    );
    let (verdict, post_score) = if is_fuzzy {
        let evidence = PostVerificationEvidence {
            annotated_city: candidate.annotated_city.clone(),
            annotated_region: candidate.annotated_region.clone(),
            exit_info: info.clone(),
            steady_mb_s,
            latency_ms,
            google_status: ev.google_status.unwrap_or(204),
            x_status: ev.x_status.unwrap_or(200),
            stable_ip: true,
        };
        let scored = scorer.score_post_fuzzy(&evidence).await;
        let v = scored.verdict;
        (v, Some(scored))
    } else {
        (PostVerdict::Keep, None)
    };

    if verdict == PostVerdict::Drop {
        return VerifyOutcome::Rejected {
            outcome: "dropped_post_scorer",
            fail_stage: "post_scorer",
            cooldown_reason: CooldownReason::DcIsp,
            error_summary: "post-verification scorer classified fuzzy ISP as non-residential".into(),
            exit_info: Some(info),
            stable_ip: Some(true),
            google_status: ev.google_status,
            x_status: ev.x_status,
            speed_bytes: ev.speed_bytes,
            ttfb_ms: ev.ttfb_ms,
            body_ms: ev.body_ms,
            steady_mb_s: ev.steady_mb_s,
            post_score,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    VerifyOutcome::Accepted(VerifiedNodeMetrics {
        exit_info: info,
        chosen_route,
        latency_ms,
        google_status: ev.google_status,
        google_ms: ev.google_avg_ms,
        x_status: ev.x_status,
        x_ms: ev.x_avg_ms,
        speed_bytes: ev.speed_bytes.unwrap_or(0),
        ttfb_ms: ev.ttfb_ms.unwrap_or(0),
        body_ms: ev.body_ms.unwrap_or(0),
        steady_mb_s,
        post_score,
        verdict,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}
