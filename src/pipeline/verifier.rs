use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::config::VerifyConfig;
use crate::error::CooldownReason;
use crate::intel::rules::RuleSet;
use crate::intel::{IpInfo, IpIntelProvider};
use crate::scorer::{
    CandidateFeature, PostScoreResult, PostVerificationEvidence, PostVerdict, ResilientScorer,
};
use crate::urnetwork::tunnel::{fetch_via_tunnel, TunnelError, UpstreamProxySpec};

#[derive(Debug, Clone)]
pub struct VerifiedNodeMetrics {
    pub exit_info: IpInfo,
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
    let mut last_err = None;
    for attempt in 0..2 {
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
                // Don't mask local transport/TLS failures; return immediately on second failure
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| TunnelError::ProviderOrTimeout("exit IP query failed".into())))
}

pub async fn verify_pinned_proxy(
    candidate: &CandidateFeature,
    spec: &UpstreamProxySpec,
    cfg: &VerifyConfig,
    rules: &RuleSet,
    intel: &dyn IpIntelProvider,
    scorer: &ResilientScorer,
) -> VerifyOutcome {
    let started = Instant::now();
    let connect_to = Duration::from_secs(cfg.connect_timeout_secs);
    let req_to = Duration::from_secs(cfg.request_timeout_secs);

    if cfg.post_create_wait_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.post_create_wait_secs)).await;
    }

    // 1) Exit IP #1
    let (ip1, ip1_latency_ms) = match query_exit_ip(spec, &cfg.ipify_url, connect_to, req_to).await {
        Ok(v) => v,
        Err(TunnelError::Transport(msg)) => {
            return VerifyOutcome::TransportCircuitError {
                fail_stage: "exit_ip_1",
                error_summary: msg,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
        Err(TunnelError::ProviderOrTimeout(msg)) => {
            return VerifyOutcome::Rejected {
                outcome: "no_exit",
                fail_stage: "exit_ip_1",
                cooldown_reason: CooldownReason::NoExit,
                error_summary: msg,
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

    // 2) IP classification & hard purity checks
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

    if (cfg.require_proxy_false && info.proxy) || (cfg.require_hosting_false && info.hosting) {
        return VerifyOutcome::Rejected {
            outcome: "rejected_hosting_proxy",
            fail_stage: "hard_rules",
            cooldown_reason: CooldownReason::HostingOrProxy,
            error_summary: format!("proxy={}, hosting={}", info.proxy, info.hosting),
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

    // 3) Second exit IP stability check
    if cfg.second_exit_wait_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.second_exit_wait_secs)).await;
    }
    let ip2 = match query_exit_ip(spec, &cfg.ipify_url, connect_to, req_to).await {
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

    // 4) Google 204 connectivity probe
    let (google_status, google_ms) = if cfg.require_google_204 {
        match fetch_via_tunnel(spec, &cfg.google_204_url, connect_to, req_to, 16_384).await {
            Ok(r) if r.status == 204 => (Some(r.status), Some(r.ttfb_ms)),
            Ok(r) => {
                return VerifyOutcome::Rejected {
                    outcome: "unstable",
                    fail_stage: "google_204",
                    cooldown_reason: CooldownReason::Unstable,
                    error_summary: format!("google_204 returned HTTP {}", r.status),
                    exit_info: Some(info),
                    stable_ip: Some(true),
                    google_status: Some(r.status),
                    x_status: None,
                    speed_bytes: None,
                    ttfb_ms: Some(r.ttfb_ms),
                    body_ms: None,
                    steady_mb_s: None,
                    post_score: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                };
            }
            Err(e) => {
                return VerifyOutcome::Rejected {
                    outcome: "unstable",
                    fail_stage: "google_204",
                    cooldown_reason: CooldownReason::Unstable,
                    error_summary: e.to_string(),
                    exit_info: Some(info),
                    stable_ip: Some(true),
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
        }
    } else {
        (None, None)
    };

    // 5) X.com 200 connectivity probe
    let (x_status, x_ms) = if cfg.require_x_200 {
        match fetch_via_tunnel(spec, &cfg.x_url, connect_to, req_to, 262_144).await {
            Ok(r) if r.status == 200 => (Some(r.status), Some(r.ttfb_ms)),
            Ok(r) => {
                return VerifyOutcome::Rejected {
                    outcome: "unstable",
                    fail_stage: "x_200",
                    cooldown_reason: CooldownReason::Unstable,
                    error_summary: format!("x.com returned HTTP {}", r.status),
                    exit_info: Some(info),
                    stable_ip: Some(true),
                    google_status,
                    x_status: Some(r.status),
                    speed_bytes: None,
                    ttfb_ms: Some(r.ttfb_ms),
                    body_ms: None,
                    steady_mb_s: None,
                    post_score: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                };
            }
            Err(e) => {
                return VerifyOutcome::Rejected {
                    outcome: "unstable",
                    fail_stage: "x_200",
                    cooldown_reason: CooldownReason::Unstable,
                    error_summary: e.to_string(),
                    exit_info: Some(info),
                    stable_ip: Some(true),
                    google_status,
                    x_status: None,
                    speed_bytes: None,
                    ttfb_ms: None,
                    body_ms: None,
                    steady_mb_s: None,
                    post_score: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                };
            }
        }
    } else {
        (None, None)
    };

    // 6) Separated-timing speed & latency check (default 4MB download, >= 8 Mbps = 1 MB/s)
    let speed_to = Duration::from_secs(cfg.speed_test_timeout_secs);
    let max_read = (cfg.min_speed_test_bytes * 2).max(4_500_000);
    let sp = match fetch_via_tunnel(spec, &cfg.speed_test_url, connect_to, speed_to, max_read).await {
        Ok(r) => r,
        Err(e) => {
            return VerifyOutcome::Rejected {
                outcome: "too_slow",
                fail_stage: "speed_test",
                cooldown_reason: CooldownReason::TooSlow,
                error_summary: e.to_string(),
                exit_info: Some(info),
                stable_ip: Some(true),
                google_status,
                x_status,
                speed_bytes: None,
                ttfb_ms: None,
                body_ms: None,
                steady_mb_s: None,
                post_score: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    };

    let steady_bps = sp.steady_bytes_per_sec();
    let steady_mb_s = sp.steady_mb_per_sec();
    let latency_ms = google_ms.unwrap_or(ip1_latency_ms);

    if cfg.max_latency_ms > 0 && latency_ms > cfg.max_latency_ms {
        return VerifyOutcome::Rejected {
            outcome: "too_slow",
            fail_stage: "latency",
            cooldown_reason: CooldownReason::TooSlow,
            error_summary: format!("latency {}ms > max {}ms", latency_ms, cfg.max_latency_ms),
            exit_info: Some(info),
            stable_ip: Some(true),
            google_status,
            x_status,
            speed_bytes: Some(sp.bytes_read),
            ttfb_ms: Some(sp.ttfb_ms),
            body_ms: Some(sp.body_ms),
            steady_mb_s: Some(steady_mb_s),
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    if sp.status != 200
        || sp.bytes_read < cfg.min_speed_test_bytes
        || steady_bps < (cfg.min_speed_bytes_per_sec as f64)
    {
        return VerifyOutcome::Rejected {
            outcome: "too_slow",
            fail_stage: "speed_test",
            cooldown_reason: CooldownReason::TooSlow,
            error_summary: format!(
                "speed check failed: status={} bytes={} (min {}), steady={:.2} MB/s ({:.2} Mbps, min {:.2} Mbps)",
                sp.status,
                sp.bytes_read,
                cfg.min_speed_test_bytes,
                steady_mb_s,
                steady_mb_s * 8.0,
                (cfg.min_speed_bytes_per_sec as f64) * 8.0 / 1_000_000.0
            ),
            exit_info: Some(info),
            stable_ip: Some(true),
            google_status,
            x_status,
            speed_bytes: Some(sp.bytes_read),
            ttfb_ms: Some(sp.ttfb_ms),
            body_ms: Some(sp.body_ms),
            steady_mb_s: Some(steady_mb_s),
            post_score: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    // 7) Post-verification scoring ONLY for fuzzy cases (hard checks cannot be overridden)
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
            google_status: google_status.unwrap_or(204),
            x_status: x_status.unwrap_or(200),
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
            google_status,
            x_status,
            speed_bytes: Some(sp.bytes_read),
            ttfb_ms: Some(sp.ttfb_ms),
            body_ms: Some(sp.body_ms),
            steady_mb_s: Some(steady_mb_s),
            post_score,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    VerifyOutcome::Accepted(VerifiedNodeMetrics {
        exit_info: info,
        latency_ms,
        google_status,
        google_ms,
        x_status,
        x_ms,
        speed_bytes: sp.bytes_read,
        ttfb_ms: sp.ttfb_ms,
        body_ms: sp.body_ms,
        steady_mb_s,
        post_score,
        verdict,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}
