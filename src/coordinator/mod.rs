pub mod reconciler;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::Rng;
use tokio::sync::{mpsc, watch, Mutex};

use crate::api::CoordinatorCommand;
use crate::config::{Config, ResolvedLane};
use crate::db::repo_pool::AdmitResult;
use crate::db::{parse_dt, Database, NewAttempt, NewPoolNode};
use crate::delivery::write_delivery_files;
use crate::error::{CooldownReason, ResiPoolError, UrNetworkError};
use crate::intel::rules::RuleSet;
use crate::intel::IpIntelProvider;
use crate::notify::{AlertEvent, AlertSeverity, NotifierManager};
use crate::pipeline::candidate::generate_candidates;
use crate::pipeline::prober::{probe_pool_node, ProbeOutcome};
use crate::pipeline::verifier::{build_data_routes, verify_pinned_proxy, VerifyOutcome};
use crate::proxy_gateway::slot_table::SlotTable;
use crate::scorer::{
    CandidateFeature, HistoricalStats, PostVerdict, PreScoreAction, PreScoreResult, ResilientScorer,
};
use crate::secret::SecretString;
use crate::urnetwork::client::UrNetworkClient;
use crate::urnetwork::tunnel::{fetch_via_tunnel, UpstreamProxySpec};

#[derive(Clone)]
pub struct Coordinator {
    pub cfg: Arc<Config>,
    pub db: Database,
    pub slot_table: SlotTable,
    pub intel: Arc<dyn IpIntelProvider>,
    pub scorer: ResilientScorer,
    pub notifier: NotifierManager,
    clients: Arc<HashMap<String, UrNetworkClient>>,
    lane_control_proxies: Arc<HashMap<String, Option<SecretString>>>,
    lane_labels: Arc<HashMap<String, String>>,
    screening_lock: Arc<Mutex<()>>,
    /// Per-node randomized next keepalive due time (avoids thundering herd).
    next_probe_at: Arc<Mutex<HashMap<i64, DateTime<Utc>>>>,
    /// Per-node randomized next 4MB speed-test due time (active `ready`, `standby`, and `suspected_down (slow)` slots).
    next_speed_test_at: Arc<Mutex<HashMap<i64, DateTime<Utc>>>>,
}

impl Coordinator {
    pub fn new(
        cfg: Arc<Config>,
        resolved_lanes: Vec<ResolvedLane>,
        db: Database,
        slot_table: SlotTable,
        intel: Arc<dyn IpIntelProvider>,
        scorer: ResilientScorer,
        notifier: NotifierManager,
    ) -> Result<Self, ResiPoolError> {
        db.sync_lanes_from_config(&resolved_lanes)?;

        let mut clients = HashMap::new();
        let mut control_proxies = HashMap::new();
        let mut labels = HashMap::new();

        for lane in resolved_lanes {
            let client = UrNetworkClient::new(
                &cfg.general.urnetwork_base_url,
                lane.api_key.clone(),
                lane.control_proxy.as_ref(),
                60,
            )?;
            clients.insert(lane.lane_id.clone(), client);
            control_proxies.insert(lane.lane_id.clone(), lane.control_proxy);
            labels.insert(lane.lane_id, lane.label);
        }

        let coord = Self {
            cfg,
            db,
            slot_table,
            intel,
            scorer,
            notifier,
            clients: Arc::new(clients),
            lane_control_proxies: Arc::new(control_proxies),
            lane_labels: Arc::new(labels),
            screening_lock: Arc::new(Mutex::new(())),
            next_probe_at: Arc::new(Mutex::new(HashMap::new())),
            next_speed_test_at: Arc::new(Mutex::new(HashMap::new())),
        };
        coord.sync_slot_table_and_delivery();
        Ok(coord)
    }

    /// Computes whether screening is currently required under the N+2 scheme:
    /// - Always screen when primary slots (`ready` + `suspected_down`) < `target_watermark`.
    /// - When any primary slot is `suspected_down`, immediately activate up to `standby_slots`
    ///   warm backup screening to find replacements (or keep as keepalive-only standby if recovered).
    pub fn is_screening_needed(&self) -> Result<bool, ResiPoolError> {
        let ready_slots = self.db.count_ready_nodes()?;
        if ready_slots < self.cfg.general.target_watermark {
            return Ok(true);
        }
        let suspected = self.db.count_suspected_down_nodes()?;
        if suspected > 0 {
            let standby = self.db.count_standby_nodes()?;
            if standby < self.cfg.general.standby_slots {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn next_jittered_probe_at(&self, now: DateTime<Utc>, initial: bool) -> DateTime<Utc> {
        let base = self.cfg.probe.interval_secs.max(30) as i64;
        if initial {
            let offset = rand::thread_rng().gen_range(10..=base.max(10));
            now + ChronoDuration::seconds(offset)
        } else {
            let jitter = self.cfg.probe.jitter_secs as i64;
            let delta = if jitter > 0 {
                rand::thread_rng().gen_range(-jitter..=jitter)
            } else {
                0
            };
            now + ChronoDuration::seconds((base + delta).max(30))
        }
    }

    fn next_jittered_speed_test_at(&self, now: DateTime<Utc>, initial: bool) -> DateTime<Utc> {
        let base = (self.cfg.probe.speed_test_interval_mins.max(1) * 60) as i64;
        if initial {
            let offset = rand::thread_rng().gen_range(60..=base.max(60));
            now + ChronoDuration::seconds(offset)
        } else {
            let jitter = (self.cfg.probe.speed_test_jitter_mins * 60) as i64;
            let delta = if jitter > 0 {
                rand::thread_rng().gen_range(-jitter..=jitter)
            } else {
                0
            };
            now + ChronoDuration::seconds((base + delta).max(60))
        }
    }

    pub fn sync_slot_table_and_delivery(&self) {
        self.slot_table.sync_from_db(&self.db);
        if let Err(e) = write_delivery_files(&self.cfg, &self.slot_table) {
            tracing::warn!(error = %e, "failed writing optional delivery files");
        }
    }

    pub async fn reconcile_startup(&self) -> reconciler::ReconcileReport {
        let report = reconciler::reconcile_all_lanes(&self.db, &self.clients, &self.notifier).await;
        self.sync_slot_table_and_delivery();
        report
    }

    /// Runs one screening round if pool watermark is not met, respecting daily quotas,
    /// max concurrent screening lanes, per-lane rotation, staggered starts, and transport circuit breaker.
    pub async fn run_screening_round(&self, requested_lane: Option<&str>) -> Result<usize, ResiPoolError> {
        let _guard = self.screening_lock.lock().await;

        let ready_now = self.db.count_ready_nodes()?;
        if !self.is_screening_needed()? {
            tracing::debug!(
                ready = ready_now,
                target = self.cfg.general.target_watermark,
                "watermark reached and no unbacked suspected_down slots; screening skipped"
            );
            return Ok(0);
        }

        let global_used = self.db.count_global_attempts_today()?;
        if global_used >= self.cfg.quota.global_daily_max_attempts {
            self.notifier
                .notify(AlertEvent {
                    key: "quota_exhausted_below_watermark".into(),
                    severity: AlertSeverity::Medium,
                    title: "Daily screening quota exhausted while below watermark".into(),
                    body: format!(
                        "Pool ready {}/{}, global daily attempts {}/{}. Screening paused until UTC reset.",
                        ready_now,
                        self.cfg.general.target_watermark,
                        global_used,
                        self.cfg.quota.global_daily_max_attempts
                    ),
                })
                .await;
            return Ok(0);
        }

        let selected_lanes: Vec<String> = if let Some(lid) = requested_lane {
            let idle = self
                .db
                .pick_idle_lanes_for_screening(self.cfg.quota.lane_daily_max_attempts, 32)?;
            idle.into_iter().filter(|id| id == lid).collect()
        } else {
            let max_par = self
                .cfg
                .quota
                .max_concurrent_screening_lanes
                .max(1);
            self.db
                .pick_idle_lanes_for_screening(self.cfg.quota.lane_daily_max_attempts, max_par)?
        };

        if selected_lanes.is_empty() {
            tracing::debug!("no eligible idle lanes available for screening");
            return Ok(0);
        }

        let db_rules = self.db.list_rules(true).unwrap_or_default();
        let rules = Arc::new(RuleSet::from_db_entries(&db_rules));

        // 1) Candidate generation (small-town + national dual pool) with automatic fallback
        //    across healthy idle lanes when a lane's control_proxy hits a transient transport error.
        let mut raw_candidates = Vec::new();
        let mut healthy_lanes = Vec::with_capacity(selected_lanes.len());
        let mut generated = false;
        for lid in &selected_lanes {
            let Some(client) = self.clients.get(lid) else {
                continue;
            };
            if generated {
                healthy_lanes.push(lid.clone());
                continue;
            }
            match generate_candidates(client, &self.cfg.candidates, &rules, &self.db).await {
                Ok(c) => {
                    raw_candidates = c;
                    generated = true;
                    healthy_lanes.push(lid.clone());
                }
                Err(UrNetworkError::AuthFailed { status, message }) => {
                    let _ = self.db.set_lane_state(lid, "disabled", Some(&message));
                    self.notify_auth_failed(lid, status).await;
                }
                Err(UrNetworkError::RateLimited { message }) => {
                    let until = Utc::now()
                        + ChronoDuration::minutes(self.cfg.quota.rate_limit_backoff_minutes as i64);
                    let _ = self.db.set_lane_backoff(lid, until, 1, &message);
                    self.notify_rate_limited(lid, &message).await;
                }
                Err(e) => {
                    tracing::warn!(
                        lane_id = %lid,
                        error = %e,
                        "candidate generation failed on lane; trying next idle lane"
                    );
                }
            }
        }
        let selected_lanes = healthy_lanes;
        if !generated || selected_lanes.is_empty() {
            return Ok(0);
        }

        if raw_candidates.is_empty() {
            tracing::info!("candidate pool empty after cooldown/DC filtering");
            return Ok(0);
        }

        // 2) Pre-verification batch scoring (Decisions API PriorityChain with RuleScorer fallback)
        let history = HistoricalStats {
            city_rates: self.db.city_hit_rates(40).unwrap_or_default(),
        };
        let scores = self.scorer.score_pre_batch(&raw_candidates, &history).await;
        let score_map: HashMap<String, PreScoreResult> = scores
            .into_iter()
            .map(|s| (s.provider_id.clone(), s))
            .collect();

        let skip_thresh = self.scorer.skip_confidence_threshold();
        let mut ranked: Vec<(CandidateFeature, PreScoreResult)> = raw_candidates
            .into_iter()
            .filter_map(|c| {
                let sc = score_map.get(&c.provider_id)?.clone();
                if sc.action == PreScoreAction::Skip && sc.confidence >= skip_thresh {
                    return None;
                }
                Some((c, sc))
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.1.rank_score
                .partial_cmp(&a.1.rank_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        tracing::info!(
            candidates = ranked.len(),
            lanes = selected_lanes.len(),
            "starting screening round"
        );

        let queue = Arc::new(Mutex::new(VecDeque::from(ranked)));
        let mut handles = Vec::new();

        for (idx, lane_id) in selected_lanes.into_iter().enumerate() {
            let stagger_secs = (idx as u64) * self.cfg.quota.lane_stagger_secs;
            let coord = self.clone();
            let q = queue.clone();
            let r = rules.clone();
            handles.push(tokio::spawn(async move {
                if stagger_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(stagger_secs)).await;
                }
                coord.run_single_lane_screening(&lane_id, q, r).await
            }));
        }

        let mut total_admitted = 0usize;
        for h in handles {
            if let Ok(admitted) = h.await {
                total_admitted += admitted;
            }
        }

        self.sync_slot_table_and_delivery();
        Ok(total_admitted)
    }

    async fn run_single_lane_screening(
        &self,
        lane_id: &str,
        queue: Arc<Mutex<VecDeque<(CandidateFeature, PreScoreResult)>>>,
        rules: Arc<RuleSet>,
    ) -> usize {
        let Some(client) = self.clients.get(lane_id) else {
            return 0;
        };
        let control_proxy = self.lane_control_proxies.get(lane_id).cloned().flatten();
        let _ = self.db.set_lane_state(lane_id, "screening", None);

        let mut admitted_here = 0usize;
        let mut attempts_this_round = 0u32;

        loop {
            // Stop immediately if target watermark & any needed N+2 standby slots are satisfied
            if !self.is_screening_needed().unwrap_or(false) {
                let _ = self.db.set_lane_state(lane_id, "idle", None);
                break;
            }
            // Enforce global & per-lane daily quota
            if self.db.count_global_attempts_today().unwrap_or(u32::MAX)
                >= self.cfg.quota.global_daily_max_attempts
            {
                let _ = self.db.set_lane_state(lane_id, "idle", None);
                break;
            }
            if self.db.count_lane_attempts_today(lane_id).unwrap_or(u32::MAX)
                >= self.cfg.quota.lane_daily_max_attempts
            {
                let _ = self.db.set_lane_state(lane_id, "idle", None);
                break;
            }

            // Respect minimum create interval + random jitter between attempts
            if attempts_this_round > 0 && self.cfg.quota.lane_min_create_interval_secs > 0 {
                let jitter = if self.cfg.quota.lane_create_jitter_secs > 0 {
                    rand::thread_rng().gen_range(0..=self.cfg.quota.lane_create_jitter_secs)
                } else {
                    0
                };
                tokio::time::sleep(Duration::from_secs(
                    self.cfg.quota.lane_min_create_interval_secs + jitter,
                ))
                .await;
            }

            let next_item = {
                let mut guard = queue.lock().await;
                guard.pop_front()
            };
            let Some((cand, pre)) = next_item else {
                // Queue exhausted without finding a node -> apply exponential empty-round backoff
                if self.db.count_ready_nodes().unwrap_or(0) < self.cfg.general.target_watermark
                    && attempts_this_round > 0
                {
                    let cur_level = self
                        .db
                        .get_lane(lane_id)
                        .ok()
                        .flatten()
                        .map(|l| l.backoff_level)
                        .unwrap_or(0);
                    let mult = 1u64.checked_shl(cur_level.clamp(0, 6) as u32).unwrap_or(16);
                    let hours = (self.cfg.quota.empty_round_backoff_hours * mult)
                        .min(self.cfg.quota.empty_round_max_backoff_hours);
                    let until = Utc::now() + ChronoDuration::hours(hours as i64);
                    let _ = self.db.set_lane_backoff(
                        lane_id,
                        until,
                        cur_level + 1,
                        "empty screening round",
                    );
                } else {
                    let _ = self.db.set_lane_state(lane_id, "idle", None);
                }
                break;
            };

            attempts_this_round += 1;
            let _ = self.db.mark_lane_create_attempt(lane_id);

            // 1) Pin provider via POST /network/auth-client
            let auth_resp = match client.auth_client_pinned(&cand.provider_id).await {
                Ok(r) => r,
                Err(UrNetworkError::AuthFailed { status, message }) => {
                    let _ = self.db.set_lane_state(lane_id, "disabled", Some(&message));
                    self.notify_auth_failed(lane_id, status).await;
                    break;
                }
                Err(UrNetworkError::RateLimited { message }) => {
                    let until = Utc::now()
                        + ChronoDuration::minutes(self.cfg.quota.rate_limit_backoff_minutes as i64);
                    let _ = self.db.set_lane_backoff(lane_id, until, 1, &message);
                    self.notify_rate_limited(lane_id, &message).await;
                    break;
                }
                Err(e) => {
                    tracing::warn!(lane_id, provider_id = %cand.provider_id, error = %e, "auth-client failed");
                    let _ = self.db.record_attempt(&NewAttempt {
                        lane_id: lane_id.to_string(),
                        provider_id: cand.provider_id.clone(),
                        source_pool: cand.source_pool.clone(),
                        scorer_kind: pre.scorer_kind.clone(),
                        pre_action: Some(pre.action.as_str().into()),
                        pre_score: Some(pre.resi_score),
                        pre_confidence: Some(pre.confidence),
                        pre_signal: Some(pre.signal.clone()),
                        outcome: "api_error".into(),
                        fail_stage: Some("auth_client".into()),
                        error_summary: Some(e.to_string()),
                        exit_ip: None,
                        exit_country: None,
                        exit_region: None,
                        exit_city: None,
                        exit_isp: None,
                        exit_org: None,
                        exit_as: None,
                        exit_proxy: None,
                        exit_hosting: None,
                        stable_ip: None,
                        google_status: None,
                        x_status: None,
                        speed_bytes: None,
                        ttfb_ms: None,
                        body_ms: None,
                        steady_mb_s: None,
                        post_verdict: None,
                        post_resi_prob: None,
                        post_score: None,
                        duration_ms: 0,
                    });
                    continue;
                }
            };

            let Some(proxy_client_id) = auth_resp.client_id.clone() else {
                let _ = self.db.set_provider_cooldown(
                    &cand.provider_id,
                    CooldownReason::NoExit,
                    self.cfg.cooldown_hours.no_exit,
                );
                continue;
            };

            let proxy_cfg = auth_resp.proxy_config_result.as_ref();
            let token_opt = proxy_cfg.and_then(|p| p.auth_token.clone()).filter(|s| !s.is_empty());
            let host_opt = proxy_cfg.and_then(|p| p.proxy_host.clone()).filter(|s| !s.is_empty());
            let http_port_opt = proxy_cfg.and_then(|p| p.http_proxy_port).filter(|p| *p > 0);
            let https_port_opt = proxy_cfg.and_then(|p| p.https_proxy_port).filter(|p| *p > 0);

            let (Some(auth_token_raw), Some(proxy_host), Some(http_port)) =
                (token_opt, host_opt, http_port_opt)
            else {
                let _ = client.remove_client(&proxy_client_id).await;
                let _ = self.db.set_provider_cooldown(
                    &cand.provider_id,
                    CooldownReason::NoExit,
                    self.cfg.cooldown_hours.no_exit,
                );
                continue;
            };

            let auth_token = SecretString::new(auth_token_raw);
            let routes = build_data_routes(
                &proxy_host,
                http_port,
                https_port_opt,
                &auth_token,
                control_proxy.as_ref(),
                &self.cfg.data_plane,
            );

            // 2) Full real-world verification pipeline (direct-first HTTPS -> relay failover)
            let outcome = verify_pinned_proxy(
                &cand,
                &routes,
                &self.cfg.verify,
                &self.cfg.data_plane,
                &rules,
                self.intel.as_ref(),
                &self.scorer,
            )
            .await;

            match outcome {
                VerifyOutcome::TransportCircuitError {
                    fail_stage,
                    error_summary,
                    duration_ms,
                } => {
                    // Always clean remote proxy; NEVER record provider cooldown on transport error!
                    let _ = client.remove_client(&proxy_client_id).await;
                    let _ = self.db.record_attempt(&NewAttempt {
                        lane_id: lane_id.to_string(),
                        provider_id: cand.provider_id.clone(),
                        source_pool: cand.source_pool.clone(),
                        scorer_kind: pre.scorer_kind.clone(),
                        pre_action: Some(pre.action.as_str().into()),
                        pre_score: Some(pre.resi_score),
                        pre_confidence: Some(pre.confidence),
                        pre_signal: Some(pre.signal.clone()),
                        outcome: "transport_error".into(),
                        fail_stage: Some(fail_stage.into()),
                        error_summary: Some(error_summary.clone()),
                        exit_ip: None,
                        exit_country: None,
                        exit_region: None,
                        exit_city: None,
                        exit_isp: None,
                        exit_org: None,
                        exit_as: None,
                        exit_proxy: None,
                        exit_hosting: None,
                        stable_ip: None,
                        google_status: None,
                        x_status: None,
                        speed_bytes: None,
                        ttfb_ms: None,
                        body_ms: None,
                        steady_mb_s: None,
                        post_verdict: None,
                        post_resi_prob: None,
                        post_score: None,
                        duration_ms,
                    });

                    if let Ok((count, tripped)) = self.db.record_lane_transport_error(
                        lane_id,
                        self.cfg.circuit_breaker.consecutive_transport_errors,
                        self.cfg.circuit_breaker.cooldown_minutes,
                        &error_summary,
                    ) {
                        if tripped {
                            let label = self
                                .lane_labels
                                .get(lane_id)
                                .map(String::as_str)
                                .unwrap_or(lane_id);
                            self.notifier
                                .notify(AlertEvent {
                                    key: format!("transport_circuit_open:{lane_id}"),
                                    severity: AlertSeverity::High,
                                    title: format!("Transport circuit breaker tripped on {label}"),
                                    body: format!(
                                        "Lane {lane_id} ({label}) hit {count} consecutive transport errors (last: {error_summary}). Screening paused for {}m; candidates were NOT blacklisted.",
                                        self.cfg.circuit_breaker.cooldown_minutes
                                    ),
                                })
                                .await;
                            break;
                        }
                    }
                }

                VerifyOutcome::Rejected {
                    outcome: out_str,
                    fail_stage,
                    cooldown_reason,
                    error_summary,
                    exit_info,
                    stable_ip,
                    google_status,
                    x_status,
                    speed_bytes,
                    ttfb_ms,
                    body_ms,
                    steady_mb_s,
                    post_score,
                    duration_ms,
                } => {
                    let _ = self.db.reset_lane_transport_errors(lane_id);
                    let _ = client.remove_client(&proxy_client_id).await;
                    let cooldown_h = self.cooldown_hours_for(cooldown_reason);
                    let _ = self
                        .db
                        .set_provider_cooldown(&cand.provider_id, cooldown_reason, cooldown_h);

                    let _ = self.db.record_attempt(&NewAttempt {
                        lane_id: lane_id.to_string(),
                        provider_id: cand.provider_id.clone(),
                        source_pool: cand.source_pool.clone(),
                        scorer_kind: pre.scorer_kind.clone(),
                        pre_action: Some(pre.action.as_str().into()),
                        pre_score: Some(pre.resi_score),
                        pre_confidence: Some(pre.confidence),
                        pre_signal: Some(pre.signal.clone()),
                        outcome: out_str.into(),
                        fail_stage: Some(fail_stage.into()),
                        error_summary: Some(error_summary),
                        exit_ip: exit_info.as_ref().map(|i| i.ip.clone()),
                        exit_country: exit_info.as_ref().map(|i| i.country.clone()),
                        exit_region: exit_info.as_ref().map(|i| i.region.clone()),
                        exit_city: exit_info.as_ref().map(|i| i.city.clone()),
                        exit_isp: exit_info.as_ref().map(|i| i.isp.clone()),
                        exit_org: exit_info.as_ref().map(|i| i.org.clone()),
                        exit_as: exit_info.as_ref().map(|i| i.asn.clone()),
                        exit_proxy: exit_info.as_ref().map(|i| i.proxy),
                        exit_hosting: exit_info.as_ref().map(|i| i.hosting),
                        stable_ip,
                        google_status,
                        x_status,
                        speed_bytes,
                        ttfb_ms,
                        body_ms,
                        steady_mb_s,
                        post_verdict: post_score.as_ref().map(|p| p.verdict.as_str().into()),
                        post_resi_prob: post_score.as_ref().map(|p| p.is_residential_prob),
                        post_score: post_score.as_ref().map(|p| p.quality_score),
                        duration_ms,
                    });
                }

                VerifyOutcome::Accepted(m) => {
                    let _ = self.db.reset_lane_transport_errors(lane_id);
                    let _ = self.db.clear_lane_backoff(lane_id);

                    let attempt_id = self
                        .db
                        .record_attempt(&NewAttempt {
                            lane_id: lane_id.to_string(),
                            provider_id: cand.provider_id.clone(),
                            source_pool: cand.source_pool.clone(),
                            scorer_kind: pre.scorer_kind.clone(),
                            pre_action: Some(pre.action.as_str().into()),
                            pre_score: Some(pre.resi_score),
                            pre_confidence: Some(pre.confidence),
                            pre_signal: Some(pre.signal.clone()),
                            outcome: m.verdict.as_str().into(),
                            fail_stage: None,
                            error_summary: None,
                            exit_ip: Some(m.exit_info.ip.clone()),
                            exit_country: Some(m.exit_info.country.clone()),
                            exit_region: Some(m.exit_info.region.clone()),
                            exit_city: Some(m.exit_info.city.clone()),
                            exit_isp: Some(m.exit_info.isp.clone()),
                            exit_org: Some(m.exit_info.org.clone()),
                            exit_as: Some(m.exit_info.asn.clone()),
                            exit_proxy: Some(m.exit_info.proxy),
                            exit_hosting: Some(m.exit_info.hosting),
                            stable_ip: Some(true),
                            google_status: m.google_status,
                            x_status: m.x_status,
                            speed_bytes: Some(m.speed_bytes),
                            ttfb_ms: Some(m.ttfb_ms),
                            body_ms: Some(m.body_ms),
                            steady_mb_s: Some(m.steady_mb_s),
                            post_verdict: m.post_score.as_ref().map(|p| p.verdict.as_str().into()),
                            post_resi_prob: m.post_score.as_ref().map(|p| p.is_residential_prob),
                            post_score: m.post_score.as_ref().map(|p| p.quality_score),
                            duration_ms: m.duration_ms,
                        })
                        .ok();

                    let node_state = if m.verdict == PostVerdict::Keep {
                        "ready"
                    } else {
                        "observe"
                    };

                    let new_node = NewPoolNode {
                        lane_id: lane_id.to_string(),
                        provider_id: cand.provider_id.clone(),
                        origin_attempt_id: attempt_id,
                        proxy_client_id: proxy_client_id.clone(),
                        delivery_kind: "http_proxy".into(),
                        proxy_host,
                        proxy_port: m.chosen_route.proxy_port,
                        edge_use_tls: m.chosen_route.use_tls,
                        edge_http_port: Some(http_port),
                        edge_https_port: https_port_opt,
                        data_route_name: Some(m.chosen_route.name.clone()),
                        data_proxy_url: m.chosen_route.data_proxy_url.clone(),
                        auth_token,
                        exit_ip: m.exit_info.ip.clone(),
                        exit_country: m.exit_info.country.clone(),
                        exit_region: Some(m.exit_info.region.clone()),
                        exit_city: Some(m.exit_info.city.clone()),
                        exit_isp: Some(m.exit_info.isp.clone()),
                        exit_org: Some(m.exit_info.org.clone()),
                        exit_as: Some(m.exit_info.asn.clone()),
                        exit_proxy: m.exit_info.proxy,
                        exit_hosting: m.exit_info.hosting,
                        latency_ms: Some(m.latency_ms),
                        google_204_ms: m.google_ms,
                        x_200_ms: m.x_ms,
                        steady_mb_s: Some(m.steady_mb_s),
                        post_verdict: Some(m.verdict.as_str().into()),
                        post_resi_prob: m.post_score.as_ref().map(|p| p.is_residential_prob),
                        state: node_state.into(),
                    };

                    match self.db.admit_or_replace_suspected_atomic(
                        &new_node,
                        self.cfg.general.target_watermark,
                        self.cfg.general.standby_slots,
                        self.cfg.general.max_observe_nodes,
                    ) {
                        Ok(AdmitResult::Admitted(admitted)) => {
                            let now = Utc::now();
                            {
                                let mut pmap = self.next_probe_at.lock().await;
                                pmap.insert(admitted.id, self.next_jittered_probe_at(now, false));
                            }
                            if matches!(admitted.state.as_str(), "ready" | "standby") {
                                let mut smap = self.next_speed_test_at.lock().await;
                                smap.insert(
                                    admitted.id,
                                    self.next_jittered_speed_test_at(now, false),
                                );
                            }
                            tracing::info!(
                                lane_id,
                                slot = ?admitted.slot_no,
                                state = %admitted.state,
                                exit_ip = %admitted.exit_ip,
                                city = ?admitted.exit_city,
                                isp = ?admitted.exit_isp,
                                steady_mb_s = ?admitted.steady_mb_s,
                                data_route = ?admitted.data_route_name,
                                edge_tls = admitted.edge_use_tls,
                                "admitted verified US residential node into pool"
                            );
                            self.sync_slot_table_and_delivery();
                            admitted_here += 1;
                            break;
                        }
                        Ok(AdmitResult::ReplacedSuspected { admitted, replaced }) => {
                            let now = Utc::now();
                            {
                                let mut pmap = self.next_probe_at.lock().await;
                                pmap.remove(&replaced.id);
                                pmap.insert(admitted.id, self.next_jittered_probe_at(now, false));
                            }
                            {
                                let mut smap = self.next_speed_test_at.lock().await;
                                smap.remove(&replaced.id);
                                smap.insert(
                                    admitted.id,
                                    self.next_jittered_speed_test_at(now, false),
                                );
                            }
                            if let Some(old_client) = self.clients.get(&replaced.lane_id) {
                                let _ = old_client.remove_client(&replaced.proxy_client_id).await;
                            }
                            let _ = self.db.set_provider_cooldown(
                                &replaced.provider_id,
                                CooldownReason::Unstable,
                                self.cfg.cooldown_hours.too_slow_or_unstable,
                            );
                            tracing::info!(
                                slot = ?admitted.slot_no,
                                new_lane = %admitted.lane_id,
                                new_ip = %admitted.exit_ip,
                                old_lane = %replaced.lane_id,
                                old_ip = %replaced.exit_ip,
                                data_route = ?admitted.data_route_name,
                                "immediately replaced unrecovered suspected_down slot with fresh node"
                            );
                            self.sync_slot_table_and_delivery();
                            admitted_here += 1;
                            break;
                        }
                        Ok(AdmitResult::PoolFull) => {
                            // Watermark & standby pool filled concurrently -> release cleanly!
                            tracing::info!(
                                lane_id,
                                "watermark and standby slots filled concurrently; releasing extra proxy"
                            );
                            let _ = client.remove_client(&proxy_client_id).await;
                            let _ = self.db.set_lane_state(lane_id, "idle", None);
                            break;
                        }
                        Err(e) => {
                            tracing::error!(lane_id, error = %e, "failed admitting node to DB");
                            let _ = client.remove_client(&proxy_client_id).await;
                            let _ = self.db.set_lane_state(lane_id, "idle", Some(&e.to_string()));
                            break;
                        }
                    }
                }
            }
        }

        admitted_here
    }

    /// Probes active pool nodes (`ready`, `suspected_down`, `standby`, `observe`) with per-node
    /// randomized jitter (`interval_secs ± jitter_secs`). When a primary transitions to
    /// `suspected_down`, immediately activates warm standby promotion or N+2 backup screening.
    pub async fn run_probe_cycle(
        &self,
        forced_slot: Option<usize>,
        force_confirm_suspected: bool,
    ) -> Result<String, ResiPoolError> {
        let nodes = self.db.list_active_pool_nodes()?;
        let db_rules = self.db.list_rules(true).unwrap_or_default();
        let rules = RuleSet::from_db_entries(&db_rules);
        let now = Utc::now();

        let mut probed = 0usize;
        let mut removed = 0usize;
        let mut trigger_standby_screen = false;

        for node in nodes {
            if let Some(target_slot) = forced_slot {
                if node.slot_no != Some(target_slot) {
                    continue;
                }
            } else {
                let due = match node.state.as_str() {
                    "ready" | "standby" => {
                        let mut map = self.next_probe_at.lock().await;
                        match map.get(&node.id).copied() {
                            Some(t) => now >= t,
                            None => {
                                // First time seen after boot: assign randomized staggered offset.
                                let t = self.next_jittered_probe_at(now, true);
                                map.insert(node.id, t);
                                false
                            }
                        }
                    }
                    "suspected_down" => {
                        let since = node.suspected_since.as_deref().and_then(parse_dt);
                        match since {
                            Some(t) => {
                                force_confirm_suspected
                                    || now - t
                                        >= ChronoDuration::minutes(
                                            self.cfg.probe.retry_delay_minutes as i64,
                                        )
                            }
                            None => true,
                        }
                    }
                    "observe" => {
                        let admitted = parse_dt(&node.admitted_at);
                        match admitted {
                            Some(t) => {
                                now - t
                                    >= ChronoDuration::minutes(
                                        self.cfg.probe.observe_recheck_minutes as i64,
                                    )
                            }
                            None => true,
                        }
                    }
                    _ => false,
                };
                if !due {
                    continue;
                }
            }

            probed += 1;
            let cp = self
                .lane_control_proxies
                .get(&node.lane_id)
                .cloned()
                .flatten();

            match probe_pool_node(
                &node,
                cp,
                &self.cfg.verify,
                &self.cfg.data_plane,
                &rules,
                self.intel.as_ref(),
            )
            .await
            {
                ProbeOutcome::Healthy {
                    latency_ms,
                    new_exit,
                    new_route,
                } => {
                    if let Some(nr) = new_route {
                        tracing::info!(
                            node_id = node.id,
                            slot = ?node.slot_no,
                            old_route = ?node.data_route_name,
                            new_route = %nr.name,
                            edge_tls = nr.use_tls,
                            latency_ms,
                            "probe failed over node to healthier data route"
                        );
                        let _ = self.db.update_node_data_route(
                            node.id,
                            nr.proxy_port,
                            nr.use_tls,
                            &nr.name,
                            nr.data_proxy_url.as_ref(),
                        );
                    }
                    {
                        let mut map = self.next_probe_at.lock().await;
                        map.insert(node.id, self.next_jittered_probe_at(Utc::now(), false));
                    }
                    if node.state == "observe" {
                        match self
                            .db
                            .promote_observe_to_ready(node.id, self.cfg.general.target_watermark)?
                        {
                            Some(promoted) => {
                                let mut smap = self.next_speed_test_at.lock().await;
                                smap.insert(
                                    promoted.id,
                                    self.next_jittered_speed_test_at(Utc::now(), true),
                                );
                                tracing::info!(
                                    node_id = node.id,
                                    slot = ?promoted.slot_no,
                                    "observe node promoted to ready"
                                );
                            }
                            None => {
                                if let Some(c) = self.clients.get(&node.lane_id) {
                                    let _ = c.remove_client(&node.proxy_client_id).await;
                                }
                                let _ = self.db.deactivate_pool_node(
                                    node.id,
                                    "retired",
                                    "pool_full_on_observe_promote",
                                );
                            }
                        }
                    } else {
                        let exit_tuple = new_exit.as_ref().map(|i| {
                            (
                                i.ip.as_str(),
                                i.country.as_str(),
                                Some(i.region.as_str()),
                                Some(i.city.as_str()),
                                Some(i.isp.as_str()),
                                Some(i.org.as_str()),
                                Some(i.asn.as_str()),
                            )
                        });
                        if node.state == "suspected_down" {
                            tracing::info!(
                                node_id = node.id,
                                slot = ?node.slot_no,
                                "suspected_down node recovered; keeping any warm standby nodes"
                            );
                        }
                        let _ = self.db.update_node_probe_ok(node.id, latency_ms, exit_tuple);
                    }
                }
                ProbeOutcome::Failed { reason } => {
                    if node.state == "standby" {
                        if node.suspected_since.is_none() && !force_confirm_suspected {
                            tracing::warn!(
                                node_id = node.id,
                                lane_id = %node.lane_id,
                                reason = %reason,
                                "standby keepalive failed; marking suspected for recheck"
                            );
                            let _ = self.db.mark_standby_suspected(node.id);
                            let mut map = self.next_probe_at.lock().await;
                            map.insert(node.id, self.next_jittered_probe_at(Utc::now(), false));
                        } else {
                            tracing::warn!(
                                node_id = node.id,
                                lane_id = %node.lane_id,
                                reason = %reason,
                                "standby keepalive confirmation failed; removing standby node"
                            );
                            self.next_probe_at.lock().await.remove(&node.id);
                            if let Some(c) = self.clients.get(&node.lane_id) {
                                let _ = c.remove_client(&node.proxy_client_id).await;
                            }
                            let _ = self.db.deactivate_pool_node(node.id, "dead", &reason);
                            let _ = self.db.set_provider_cooldown(
                                &node.provider_id,
                                CooldownReason::Unstable,
                                self.cfg.cooldown_hours.too_slow_or_unstable,
                            );
                            removed += 1;
                        }
                    } else if node.state == "ready" && !force_confirm_suspected {
                        tracing::warn!(
                            node_id = node.id,
                            slot = ?node.slot_no,
                            reason = %reason,
                            "probe failed; marking suspected_down and activating N+2 standby replacement"
                        );
                        let _ = self.db.mark_node_suspected_down(node.id);
                        // If a healthy warm standby already exists, promote it immediately!
                        if let Ok(Some((promoted, old))) =
                            self.db.promote_standby_for_suspected(node.id)
                        {
                            let mut pmap = self.next_probe_at.lock().await;
                            pmap.remove(&old.id);
                            pmap.insert(promoted.id, self.next_jittered_probe_at(Utc::now(), false));
                            drop(pmap);
                            let mut smap = self.next_speed_test_at.lock().await;
                            smap.remove(&old.id);
                            smap.insert(promoted.id, self.next_jittered_speed_test_at(Utc::now(), true));
                            drop(smap);
                            if let Some(c) = self.clients.get(&old.lane_id) {
                                let _ = c.remove_client(&old.proxy_client_id).await;
                            }
                            let _ = self.db.set_provider_cooldown(
                                &old.provider_id,
                                CooldownReason::Unstable,
                                self.cfg.cooldown_hours.too_slow_or_unstable,
                            );
                            tracing::info!(
                                slot = ?promoted.slot_no,
                                new_lane = %promoted.lane_id,
                                new_ip = %promoted.exit_ip,
                                old_lane = %old.lane_id,
                                "warm standby immediately replaced suspected_down slot"
                            );
                        } else {
                            trigger_standby_screen = true;
                        }
                    } else {
                        tracing::warn!(
                            node_id = node.id,
                            slot = ?node.slot_no,
                            reason = %reason,
                            "probe confirmation failed; removing proxy and releasing lane"
                        );
                        if let Some(slot) = node.slot_no {
                            self.slot_table.clear(slot);
                        }
                        self.next_probe_at.lock().await.remove(&node.id);
                        self.next_speed_test_at.lock().await.remove(&node.id);
                        if let Some(c) = self.clients.get(&node.lane_id) {
                            let _ = c.remove_client(&node.proxy_client_id).await;
                        }
                        let _ = self.db.deactivate_pool_node(node.id, "dead", &reason);
                        let _ = self.db.set_provider_cooldown(
                            &node.provider_id,
                            CooldownReason::Unstable,
                            self.cfg.cooldown_hours.too_slow_or_unstable,
                        );
                        removed += 1;
                    }
                }
            }
        }

        self.sync_slot_table_and_delivery();

        if trigger_standby_screen {
            let coord = self.clone();
            tokio::spawn(async move {
                let _ = coord.run_screening_round(None).await;
            });
        }

        if removed > 0 && self.db.count_ready_nodes()? == 0 {
            self.notifier
                .notify(AlertEvent {
                    key: "pool_depleted".into(),
                    severity: AlertSeverity::Critical,
                    title: "Residential proxy pool depleted (0 ready nodes)".into(),
                    body: format!(
                        "All pooled nodes went offline (0/{}). Background rescreening will attempt recovery.",
                        self.cfg.general.target_watermark
                    ),
                })
                .await;
        }

        Ok(format!("probed={probed}, removed={removed}"))
    }

    /// Periodic 4MB speed test with per-node randomized jitter (`60m ± 5m`).
    /// Runs on active `ready` primary slots, `standby` warm-backup slots, and `suspected_down (reason=slow)`
    /// slots — explicitly skips `observe` and `suspected_down (reason=offline)`.
    ///
    /// Retention policy (route-first, 2-strike debounce):
    /// 1. If current route measures >= `speed_test_min_bytes_per_sec` (default 3 Mbps): reset strikes, recover if `slow`.
    /// 2. Else try all alternate data-plane routes (`direct` HTTPS + relays) on the SAME exit IP;
    ///    if any alternate route hits >= 3 Mbps, switch route in place (0 quota burned) and reset strikes.
    /// 3. Only if all routes are slow, increment `slow_speed_strikes`; once `>= speed_test_fail_strikes` (default 2):
    ///    - For `standby`: retire the slow standby node cleanly so it can never replace a primary slot.
    ///    - For primary: mark `suspected_down (reason=slow)` and immediately promote the healthiest warm standby or kick off N+2 screening.
    pub async fn run_speed_test_cycle(&self, forced_slot: Option<usize>) -> Result<usize, ResiPoolError> {
        if self.cfg.probe.speed_test_interval_mins == 0 && forced_slot.is_none() {
            return Ok(0);
        }
        let nodes = self.db.list_active_pool_nodes()?;
        let now = Utc::now();
        let conn_to = Duration::from_secs(self.cfg.verify.connect_timeout_secs);
        let speed_to = Duration::from_secs(self.cfg.verify.speed_test_timeout_secs);
        let max_read = (self.cfg.verify.min_speed_test_bytes * 2).max(4_500_000);
        let min_bps = self.cfg.probe.speed_test_min_bytes_per_sec as f64;
        let max_strikes = self.cfg.probe.speed_test_fail_strikes.max(1);
        let mut tested = 0usize;
        let mut trigger_standby_screen = false;

        for node in nodes {
            // Test active primary slots (`ready` / `suspected_down (slow)`) AND warm `standby` nodes
            // so a degraded standby is never promoted onto a live slot.
            let is_standby = node.state == "standby";
            let eligible_state = node.state == "ready"
                || is_standby
                || (node.state == "suspected_down"
                    && node.suspected_reason.as_deref() == Some("slow"));
            if !eligible_state || (!is_standby && node.slot_no.is_none()) {
                continue;
            }
            if let Some(target_slot) = forced_slot {
                if node.slot_no != Some(target_slot) {
                    continue;
                }
            } else {
                let mut map = self.next_speed_test_at.lock().await;
                let due = match map.get(&node.id).copied() {
                    Some(t) => now >= t,
                    None => {
                        let t = self.next_jittered_speed_test_at(now, true);
                        map.insert(node.id, t);
                        false
                    }
                };
                if !due {
                    continue;
                }
            }

            tested += 1;
            let spec = UpstreamProxySpec {
                proxy_host: node.proxy_host.clone(),
                proxy_port: node.proxy_port,
                use_tls: node.edge_use_tls,
                auth_token: node.auth_token.clone(),
                data_proxy: node.data_proxy_url.clone(),
            };
            let current_result = fetch_via_tunnel(
                &spec,
                &self.cfg.verify.speed_test_url,
                conn_to,
                speed_to,
                max_read,
            )
            .await;

            let (passed_current, current_mb_s, fail_reason) = match current_result {
                Ok(sp) if sp.status == 200 && sp.bytes_read >= self.cfg.verify.min_speed_test_bytes => {
                    let mb_s = sp.steady_mb_per_sec();
                    if mb_s * 1_000_000.0 >= min_bps {
                        (true, Some(mb_s), None)
                    } else {
                        (
                            false,
                            Some(mb_s),
                            Some(format!(
                                "speed={:.2}Mbps < retention floor {:.2}Mbps",
                                mb_s * 8.0,
                                min_bps * 8.0 / 1_000_000.0
                            )),
                        )
                    }
                }
                Ok(sp) => (
                    false,
                    None,
                    Some(format!("speed test incomplete: HTTP {} bytes={}", sp.status, sp.bytes_read)),
                ),
                Err(e) => (false, None, Some(format!("speed test error: {e}"))),
            };

            if passed_current {
                let mb_s = current_mb_s.unwrap_or(0.0);
                let _ = self.db.record_node_speed_ok(node.id, mb_s);
                tracing::info!(
                    slot = ?node.slot_no,
                    exit_ip = %node.exit_ip,
                    route = ?node.data_route_name,
                    steady_mbps = format!("{:.2}", mb_s * 8.0),
                    "periodic 4MB speed test completed"
                );
            } else {
                // Layer 1: Try alternate data-plane routes (direct <-> configured fallback relays) on the SAME exit IP first!
                let http_port = node.edge_http_port.unwrap_or(node.proxy_port);
                let cp = self
                    .lane_control_proxies
                    .get(&node.lane_id)
                    .cloned()
                    .flatten();
                let alt_routes = build_data_routes(
                    &node.proxy_host,
                    http_port,
                    node.edge_https_port,
                    &node.auth_token,
                    cp.as_ref(),
                    &self.cfg.data_plane,
                );
                let fast_ct = Duration::from_secs(self.cfg.verify.connect_timeout_secs.min(12));
                let fast_st = Duration::from_secs(self.cfg.verify.speed_test_timeout_secs.min(25));
                let mut best_alt: Option<(f64, crate::pipeline::verifier::DataRouteCandidate)> = None;

                for cand in alt_routes {
                    let same_port = cand.spec.proxy_port == spec.proxy_port;
                    let same_tls = cand.spec.use_tls == spec.use_tls;
                    let same_proxy = cand.spec.data_proxy.as_ref().map(|s| s.expose())
                        == spec.data_proxy.as_ref().map(|s| s.expose());
                    if same_port && same_tls && same_proxy {
                        continue;
                    }
                    if let Ok(sp) = fetch_via_tunnel(
                        &cand.spec,
                        &self.cfg.verify.speed_test_url,
                        fast_ct,
                        fast_st,
                        max_read,
                    )
                    .await
                    {
                        if sp.status == 200 && sp.bytes_read >= self.cfg.verify.min_speed_test_bytes {
                            let mb_s = sp.steady_mb_per_sec();
                            if mb_s * 1_000_000.0 >= min_bps {
                                let replace = match &best_alt {
                                    None => true,
                                    Some((cur, _)) => mb_s > *cur,
                                };
                                if replace {
                                    best_alt = Some((mb_s, cand));
                                }
                            }
                        }
                    }
                }

                if let Some((alt_mb_s, chosen)) = best_alt {
                    let _ = self.db.update_node_data_route(
                        node.id,
                        chosen.spec.proxy_port,
                        chosen.spec.use_tls,
                        &chosen.name,
                        chosen.spec.data_proxy.as_ref(),
                    );
                    let _ = self.db.record_node_speed_ok(node.id, alt_mb_s);
                    tracing::info!(
                        slot = ?node.slot_no,
                        exit_ip = %node.exit_ip,
                        old_route = ?node.data_route_name,
                        new_route = %chosen.name,
                        steady_mbps = format!("{:.2}", alt_mb_s * 8.0),
                        "periodic speed test switched node to faster data route"
                    );
                } else {
                    // Layer 2: All routes are slow -> increment strike counter; only replace after `max_strikes`!
                    if let Some(mb_s) = current_mb_s {
                        let _ = self.db.update_node_speed_test(node.id, mb_s);
                    }
                    let strikes = self.db.increment_node_slow_strikes(node.id).unwrap_or(max_strikes);
                    let reason = fail_reason.unwrap_or_else(|| "slow speed across all routes".into());
                    if strikes < max_strikes {
                        tracing::warn!(
                            slot = ?node.slot_no,
                            exit_ip = %node.exit_ip,
                            route = ?node.data_route_name,
                            strikes,
                            max_strikes,
                            reason = %reason,
                            "periodic 4MB speed test slow on all routes; awaiting confirmation strike"
                        );
                    } else if is_standby {
                        tracing::warn!(
                            lane_id = %node.lane_id,
                            exit_ip = %node.exit_ip,
                            route = ?node.data_route_name,
                            strikes,
                            reason = %reason,
                            "standby 4MB speed test slow on all routes (confirmed); retiring slow standby node"
                        );
                        if let Some(c) = self.clients.get(&node.lane_id) {
                            let _ = c.remove_client(&node.proxy_client_id).await;
                        }
                        let _ = self
                            .db
                            .deactivate_pool_node(node.id, "dead", "standby_speed_test_failed");
                        let _ = self.db.set_provider_cooldown(
                            &node.provider_id,
                            CooldownReason::TooSlow,
                            self.cfg.cooldown_hours.too_slow_or_unstable,
                        );
                        self.next_probe_at.lock().await.remove(&node.id);
                        self.next_speed_test_at.lock().await.remove(&node.id);
                        continue;
                    } else {
                        tracing::warn!(
                            slot = ?node.slot_no,
                            exit_ip = %node.exit_ip,
                            route = ?node.data_route_name,
                            strikes,
                            reason = %reason,
                            "periodic 4MB speed test slow on all routes (confirmed); marking suspected_down (slow)"
                        );
                        let _ = self.db.mark_node_suspected_down_with_reason(node.id, "slow");
                        if let Ok(Some((promoted, old))) =
                            self.db.promote_standby_for_suspected(node.id)
                        {
                            let mut pmap = self.next_probe_at.lock().await;
                            pmap.remove(&old.id);
                            pmap.insert(promoted.id, self.next_jittered_probe_at(Utc::now(), false));
                            drop(pmap);
                            let mut smap = self.next_speed_test_at.lock().await;
                            smap.remove(&old.id);
                            smap.insert(promoted.id, self.next_jittered_speed_test_at(Utc::now(), true));
                            drop(smap);
                            if let Some(c) = self.clients.get(&old.lane_id) {
                                let _ = c.remove_client(&old.proxy_client_id).await;
                            }
                            let _ = self.db.set_provider_cooldown(
                                &old.provider_id,
                                CooldownReason::TooSlow,
                                self.cfg.cooldown_hours.too_slow_or_unstable,
                            );
                            tracing::info!(
                                slot = ?promoted.slot_no,
                                new_lane = %promoted.lane_id,
                                new_ip = %promoted.exit_ip,
                                old_lane = %old.lane_id,
                                "warm standby immediately replaced slow suspected_down slot"
                            );
                        } else {
                            trigger_standby_screen = true;
                        }
                    }
                }
            }

            self.next_speed_test_at
                .lock()
                .await
                .insert(node.id, self.next_jittered_speed_test_at(Utc::now(), false));
        }

        if tested > 0 {
            self.sync_slot_table_and_delivery();
        }
        if trigger_standby_screen {
            let coord = self.clone();
            tokio::spawn(async move {
                let _ = coord.run_screening_round(None).await;
            });
        }
        Ok(tested)
    }

    pub async fn retire_slot(&self, slot: usize, rescreen: bool) -> Result<String, String> {
        let Some(node) = self
            .db
            .get_active_node_by_slot(slot)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("slot {slot} has no active node"));
        };

        // Immediately clear local routing so no new requests use the retiring proxy
        self.slot_table.clear(slot);

        if let Some(client) = self.clients.get(&node.lane_id) {
            if let Err(e) = client.remove_client(&node.proxy_client_id).await {
                tracing::warn!(
                    slot,
                    lane_id = %node.lane_id,
                    error = %e,
                    "remove-client error during manual retire (proceeding with local cleanup)"
                );
            }
        }

        let _ = self
            .db
            .deactivate_pool_node(node.id, "retired", "manual_retire");
        let _ = self.db.set_provider_cooldown(
            &node.provider_id,
            CooldownReason::ManualRetire,
            self.cfg.cooldown_hours.manual_retire,
        );
        self.sync_slot_table_and_delivery();

        if rescreen {
            let coord = self.clone();
            tokio::spawn(async move {
                let _ = coord.run_screening_round(None).await;
            });
        }

        Ok(format!(
            "retired slot {slot} (lane {}, ip {}), rescreen={rescreen}",
            node.lane_id, node.exit_ip
        ))
    }

    pub async fn run_daemon_loop(
        self,
        mut cmd_rx: mpsc::Receiver<CoordinatorCommand>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let report = self.reconcile_startup().await;
        tracing::info!(?report, "startup reconciliation completed");

        // Trigger initial screening check shortly after boot if below watermark
        if self.db.count_ready_nodes().unwrap_or(0) < self.cfg.general.target_watermark {
            let coord = self.clone();
            tokio::spawn(async move {
                if let Err(e) = coord.run_screening_round(None).await {
                    tracing::warn!(error = %e, "initial screening round error");
                }
            });
        }

        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("coordinator shutting down gracefully");
                        break;
                    }
                }
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        CoordinatorCommand::RetireSlot { slot, rescreen, reply } => {
                            let res = self.retire_slot(slot, rescreen).await;
                            let _ = reply.send(res);
                        }
                        CoordinatorCommand::ProbeSlot { slot, reply } => {
                            let res = self.run_probe_cycle(slot, false).await.map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        CoordinatorCommand::Rescreen { lane_id, reply } => {
                            let coord = self.clone();
                            let lid = lane_id.clone();
                            tokio::spawn(async move {
                                let _ = coord.run_screening_round(lid.as_deref()).await;
                            });
                            let _ = reply.send(Ok("rescreen triggered".to_string()));
                        }
                        CoordinatorCommand::ResetCircuit { lane_id, reply } => {
                            let res = self
                                .db
                                .reset_all_circuit_breakers(lane_id.as_deref())
                                .map(|n| format!("reset {n} lane circuit breaker(s)"))
                                .map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                    }
                }
                _ = tick.tick() => {
                    if let Err(e) = self.run_probe_cycle(None, false).await {
                        tracing::warn!(error = %e, "periodic probe cycle error");
                    }
                    if let Err(e) = self.run_speed_test_cycle(None).await {
                        tracing::warn!(error = %e, "periodic speed test cycle error");
                    }
                    if self.is_screening_needed().unwrap_or(false) {
                        let coord = self.clone();
                        tokio::spawn(async move {
                            let _ = coord.run_screening_round(None).await;
                        });
                    }
                }
            }
        }
    }

    fn cooldown_hours_for(&self, reason: CooldownReason) -> i64 {
        match reason {
            CooldownReason::HostingOrProxy | CooldownReason::NonUs | CooldownReason::DcIsp => {
                self.cfg.cooldown_hours.hosting_or_proxy
            }
            CooldownReason::ManualRetire => self.cfg.cooldown_hours.manual_retire,
            CooldownReason::TooSlow | CooldownReason::Unstable | CooldownReason::ExitChanged => {
                self.cfg.cooldown_hours.too_slow_or_unstable
            }
            CooldownReason::NoExit | CooldownReason::ProviderTimeout => {
                self.cfg.cooldown_hours.no_exit
            }
        }
    }

    async fn notify_auth_failed(&self, lane_id: &str, status: u16) {
        let label = self
            .lane_labels
            .get(lane_id)
            .map(String::as_str)
            .unwrap_or(lane_id);
        self.notifier
            .notify(AlertEvent {
                key: format!("lane_auth_failed:{lane_id}"),
                severity: AlertSeverity::Critical,
                title: format!("Lane {label} authentication failed"),
                body: format!(
                    "Lane {lane_id} ({label}) received HTTP {status} from URnetwork and has been disabled."
                ),
            })
            .await;
    }

    async fn notify_rate_limited(&self, lane_id: &str, msg: &str) {
        let label = self
            .lane_labels
            .get(lane_id)
            .map(String::as_str)
            .unwrap_or(lane_id);
        self.notifier
            .notify(AlertEvent {
                key: format!("rate_limited:{lane_id}"),
                severity: AlertSeverity::High,
                title: format!("URnetwork rate limit hit on {label}"),
                body: format!(
                    "Lane {lane_id} ({label}) hit platform rate limit ({msg}). Backing off for {}m.",
                    self.cfg.quota.rate_limit_backoff_minutes
                ),
            })
            .await;
    }
}
