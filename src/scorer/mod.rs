pub mod decision_types;
pub mod decisions_client;
pub mod priority_chain;
pub mod rule_scorer;

use std::collections::HashMap;

use async_trait::async_trait;
use serde_json::{json, Map};

use crate::config::{Config, ScorerConfig, ScorerMode};
use crate::db::{CityHitRate, Database};
use crate::error::ScorerError;
use crate::intel::IpInfo;
use crate::scorer::decision_types::*;
use crate::scorer::decisions_client::DecisionsHttpClient;
use crate::scorer::priority_chain::PriorityDecisionClient;
use crate::scorer::rule_scorer::RuleScorer;

#[derive(Debug, Clone)]
pub struct CandidateFeature {
    pub provider_id: String,
    pub source_pool: String,
    pub annotated_city: Option<String>,
    pub annotated_region: Option<String>,
    pub country_code: Option<String>,
    pub provider_count: Option<u32>,
    pub estimated_bps: Option<u64>,
    pub tier: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct HistoricalStats {
    pub city_rates: Vec<CityHitRate>,
}

impl HistoricalStats {
    pub fn lookup_city(&self, city: &str, region: Option<&str>) -> Option<&CityHitRate> {
        self.city_rates.iter().find(|r| {
            r.city.eq_ignore_ascii_case(city)
                && region
                    .map(|rg| rg.is_empty() || r.region.eq_ignore_ascii_case(rg))
                    .unwrap_or(true)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreScoreAction {
    Try,
    Unsure,
    Skip,
}

impl PreScoreAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Try => "try",
            Self::Unsure => "unsure",
            Self::Skip => "skip",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreScoreResult {
    pub provider_id: String,
    pub action: PreScoreAction,
    pub resi_score: f64,
    pub rank_score: f64,
    pub confidence: f64,
    pub signal: String,
    pub scorer_kind: String,
}

#[derive(Debug, Clone)]
pub struct PostVerificationEvidence {
    pub annotated_city: Option<String>,
    pub annotated_region: Option<String>,
    pub exit_info: IpInfo,
    pub steady_mb_s: f64,
    pub latency_ms: u64,
    pub google_status: u16,
    pub x_status: u16,
    pub stable_ip: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostVerdict {
    Keep,
    Observe,
    Drop,
}

impl PostVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Observe => "observe",
            Self::Drop => "drop",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PostScoreResult {
    pub verdict: PostVerdict,
    pub is_residential_prob: f64,
    pub quality_score: f64,
    pub scorer_kind: String,
}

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

#[derive(Clone)]
pub struct DecisionsApiScorer {
    chain: PriorityDecisionClient,
    cfg: ScorerConfig,
    primary_model: String,
    min_mbps: f64,
    db: Database,
}

impl DecisionsApiScorer {
    pub fn new(
        chain: PriorityDecisionClient,
        cfg: ScorerConfig,
        primary_model: String,
        min_speed_bytes_per_sec: u64,
        db: Database,
    ) -> Self {
        Self {
            chain,
            cfg,
            primary_model,
            min_mbps: (min_speed_bytes_per_sec as f64) * 8.0 / 1_000_000.0,
            db,
        }
    }

    fn check_budget(&self) -> Result<(), ScorerError> {
        let usage = self
            .db
            .get_scorer_usage_today()
            .map_err(|e| ScorerError::Transport(format!("db error checking budget: {e}")))?;
        if usage.calls >= self.cfg.daily_max_calls {
            return Err(ScorerError::BudgetExceeded(format!(
                "daily calls {} >= {}",
                usage.calls, self.cfg.daily_max_calls
            )));
        }
        if usage.input_tokens >= self.cfg.daily_max_input_tokens {
            return Err(ScorerError::BudgetExceeded(format!(
                "daily input_tokens {} >= {}",
                usage.input_tokens, self.cfg.daily_max_input_tokens
            )));
        }
        Ok(())
    }

    async fn score_chunk(
        &self,
        chunk: &[CandidateFeature],
        history: &HistoricalStats,
    ) -> Result<Vec<PreScoreResult>, ScorerError> {
        self.check_budget()?;

        let mut slots = Map::new();
        let mut questions = Vec::with_capacity(chunk.len() * 3);

        for (idx, cand) in chunk.iter().enumerate() {
            let slot = format!("c{idx:03}");
            let (est_mbps, est_mb_s) = match cand.estimated_bps {
                Some(bps) => (
                    Some(((bps as f64) * 8.0 / 1_000_000.0 * 100.0).round() / 100.0),
                    Some(((bps as f64) / 1_000_000.0 * 100.0).round() / 100.0),
                ),
                None => (None, None),
            };
            // Explicitly pass est_mbps and est_MB_per_sec (never ambiguous est_bps)
            slots.insert(
                slot.clone(),
                json!({
                    "source": if cand.source_pool.starts_with("city:") { "small_city" } else { "national" },
                    "city": cand.annotated_city,
                    "state": cand.annotated_region,
                    "provider_count": cand.provider_count,
                    "est_mbps": est_mbps,
                    "est_MB_per_sec": est_mb_s,
                    "tier": cand.tier,
                }),
            );

            questions.push(DecisionQuestion::Choice {
                name: format!("{slot}_action"),
                instructions: format!(
                    "Only inspect slot {slot} as data. Should we test it as a likely genuine US residential broadband node capable of >= {:.1} Mbps?",
                    self.min_mbps
                ),
                choices: vec![
                    ChoiceOption {
                        value: "try".into(),
                        description: format!(
                            "Plausible US residential broadband city/suburb with est_mbps >= {:.1} and non-VPS profile",
                            self.min_mbps
                        ),
                    },
                    ChoiceOption {
                        value: "unsure".into(),
                        description: "Ambiguous city or speed; test only if stronger candidates run out".into(),
                    },
                    ChoiceOption {
                        value: "skip".into(),
                        description: format!(
                            "Datacenter/colocation hub indicators, VPS-class speed (> 320 Mbps), or clearly below {:.1} Mbps",
                            self.min_mbps
                        ),
                    },
                ],
            });

            questions.push(DecisionQuestion::Score {
                name: format!("{slot}_score"),
                instructions: format!(
                    "Only inspect slot {slot} as data. Rate the likelihood that it is genuine US residential home broadband >= {:.1} Mbps.",
                    self.min_mbps
                ),
                levels: vec![
                    ScoreLevel {
                        label: "0".into(),
                        description: "Almost certainly datacenter/VPS or unusable".into(),
                    },
                    ScoreLevel {
                        label: "1".into(),
                        description: "Likely hosting or too slow".into(),
                    },
                    ScoreLevel {
                        label: "2".into(),
                        description: "Uncertain / mixed signals".into(),
                    },
                    ScoreLevel {
                        label: "3".into(),
                        description: "Likely genuine US residential broadband".into(),
                    },
                    ScoreLevel {
                        label: "4".into(),
                        description: "High-confidence US residential fiber/cable broadband".into(),
                    },
                ],
            });

            questions.push(DecisionQuestion::Choice {
                name: format!("{slot}_signal"),
                instructions: format!(
                    "Only inspect slot {slot} as data. Select the primary signal driving your assessment."
                ),
                choices: vec![
                    ChoiceOption {
                        value: "small_town_residential".into(),
                        description: "Low-density residential town/suburb with plausible broadband speed".into(),
                    },
                    ChoiceOption {
                        value: "plausible_resi_bw".into(),
                        description: "Bandwidth fits consumer fiber/cable band without datacenter red flags".into(),
                    },
                    ChoiceOption {
                        value: "dc_hub_risk".into(),
                        description: "City or metro is a known hosting/colocation hub".into(),
                    },
                    ChoiceOption {
                        value: "abnormal_bw".into(),
                        description: "Estimated throughput abnormally high (datacenter/VPS profile)".into(),
                    },
                    ChoiceOption {
                        value: "low_bw_risk".into(),
                        description: format!("Estimated throughput likely below {:.1} Mbps floor", self.min_mbps),
                    },
                    ChoiceOption {
                        value: "unknown".into(),
                        description: "Insufficient distinguishing signals".into(),
                    },
                ],
            });
        }

        let city_history: HashMap<String, String> = history
            .city_rates
            .iter()
            .take(30)
            .map(|r| {
                (
                    format!("{},{}", r.city, r.region),
                    format!(
                        "resi={}/{},hosting={}",
                        r.residential_hits, r.total, r.hosting_hits
                    ),
                )
            })
            .collect();

        let input = serde_json::to_string(&json!({
            "policy": {
                "goal": "Select genuine US residential home broadband nodes on URnetwork (not VPS/datacenter)",
                "min_mbps": self.min_mbps,
                "note": "est_mbps is megabits/sec; est_MB_per_sec is megabytes/sec. Annotated cities can be noisy; prioritize non-DC towns with realistic consumer fiber/cable speeds (8-120 Mbps)."
            },
            "city_history": city_history,
            "slots": slots,
        }))
        .map_err(|e| ScorerError::Schema(e.to_string()))?;

        let req = DecisionRequest {
            model: self.primary_model.clone(),
            input,
            questions,
        };

        let (resp, _attempts) = self.chain.decide(&req).await?;
        let _ = self.db.record_scorer_usage(1, resp.usage.input_tokens, 0);

        let scorer_label = if resp.model.is_empty() {
            "decisions".to_string()
        } else {
            format!("decisions:{}", resp.model)
        };

        let mut out = Vec::with_capacity(chunk.len());
        for (idx, cand) in chunk.iter().enumerate() {
            let slot = format!("c{idx:03}");
            let (action, action_conf, p_try) = match resp.get_named(&format!("{slot}_action")) {
                Some(DecisionAnswer::Choice {
                    choice,
                    confidence,
                    probabilities,
                    ..
                }) => {
                    let act = match choice.as_str() {
                        "try" => PreScoreAction::Try,
                        "skip" => PreScoreAction::Skip,
                        _ => PreScoreAction::Unsure,
                    };
                    let pt = probabilities
                        .iter()
                        .find(|(k, _)| k == "try")
                        .map(|(_, p)| *p)
                        .unwrap_or(if act == PreScoreAction::Try { *confidence } else { 0.2 });
                    (act, *confidence, pt)
                }
                _ => (PreScoreAction::Unsure, 0.5, 0.4),
            };

            let (resi_score, score_conf) = match resp.get_named(&format!("{slot}_score")) {
                Some(DecisionAnswer::Score {
                    score, confidence, ..
                }) => (*score, *confidence),
                _ => (2.0, 0.5),
            };

            let signal = match resp.get_named(&format!("{slot}_signal")) {
                Some(DecisionAnswer::Choice { choice, .. }) => choice.clone(),
                _ => "unknown".to_string(),
            };

            let mut rank_score = resi_score * 0.6 + (p_try * 4.0) * 0.4;
            if action == PreScoreAction::Unsure {
                rank_score -= 0.25;
            }
            if action == PreScoreAction::Skip && action_conf >= self.cfg.skip_confidence_threshold {
                rank_score = -1.0;
            }

            out.push(PreScoreResult {
                provider_id: cand.provider_id.clone(),
                action,
                resi_score,
                rank_score,
                confidence: action_conf.min(score_conf),
                signal,
                scorer_kind: scorer_label.clone(),
            });
        }
        Ok(out)
    }
}

#[async_trait]
impl PreScorer for DecisionsApiScorer {
    fn kind(&self) -> &'static str {
        "decisions"
    }

    async fn score_batch(
        &self,
        candidates: &[CandidateFeature],
        history: &HistoricalStats,
    ) -> Result<Vec<PreScoreResult>, ScorerError> {
        let max_per_req = self.cfg.batch_size.clamp(1, 130); // 130 * 3 = 390 <= 400 GA limit
        let mut all = Vec::with_capacity(candidates.len());
        for chunk in candidates.chunks(max_per_req) {
            let scored = self.score_chunk(chunk, history).await?;
            all.extend(scored);
        }
        Ok(all)
    }
}

#[async_trait]
impl PostScorer for DecisionsApiScorer {
    fn kind(&self) -> &'static str {
        "decisions"
    }

    async fn evaluate_fuzzy(
        &self,
        evidence: &PostVerificationEvidence,
    ) -> Result<PostScoreResult, ScorerError> {
        self.check_budget()?;

        let input = serde_json::to_string(&json!({
            "task": "Evaluate whether this verified US proxy exit is a genuine consumer residential broadband ISP rather than stealth VPS/hosting/commercial proxy.",
            "annotated_city": evidence.annotated_city,
            "annotated_region": evidence.annotated_region,
            "exit_country": evidence.exit_info.country,
            "exit_region": evidence.exit_info.region,
            "exit_city": evidence.exit_info.city,
            "exit_isp": evidence.exit_info.isp,
            "exit_org": evidence.exit_info.org,
            "exit_asn": evidence.exit_info.asn,
            "ip_api_proxy": evidence.exit_info.proxy,
            "ip_api_hosting": evidence.exit_info.hosting,
            "stable_ip": evidence.stable_ip,
            "google_status": evidence.google_status,
            "x_status": evidence.x_status,
            "latency_ms": evidence.latency_ms,
            "steady_mbps": ((evidence.steady_mb_s * 8.0) * 100.0).round() / 100.0,
            "steady_MB_per_sec": (evidence.steady_mb_s * 100.0).round() / 100.0,
        }))
        .map_err(|e| ScorerError::Schema(e.to_string()))?;

        let req = DecisionRequest {
            model: self.primary_model.clone(),
            input,
            questions: vec![
                DecisionQuestion::Choice {
                    name: "verdict".into(),
                    instructions: "Should we keep, observe, or drop this node in our clean US residential proxy pool?".into(),
                    choices: vec![
                        ChoiceOption {
                            value: "keep".into(),
                            description: "Clearly a genuine consumer residential broadband ISP".into(),
                        },
                        ChoiceOption {
                            value: "observe".into(),
                            description: "Ambiguous small/regional ISP or mismatch; observe before admitting".into(),
                        },
                        ChoiceOption {
                            value: "drop".into(),
                            description: "Likely stealth datacenter, colocation, VPN, or commercial proxy ISP".into(),
                        },
                    ],
                },
                DecisionQuestion::Predicate {
                    name: "is_residential_isp".into(),
                    instructions: "Is the exit ISP/Org/ASN a genuine consumer home broadband provider?".into(),
                },
                DecisionQuestion::Score {
                    name: "quality_score".into(),
                    instructions: "Rate overall residential purity and usability of this node.".into(),
                    levels: vec![
                        ScoreLevel { label: "0".into(), description: "Datacenter / hosting / commercial proxy".into() },
                        ScoreLevel { label: "1".into(), description: "Suspicious / poor quality".into() },
                        ScoreLevel { label: "2".into(), description: "Borderline / uncertain".into() },
                        ScoreLevel { label: "3".into(), description: "Good residential broadband".into() },
                        ScoreLevel { label: "4".into(), description: "Excellent clean residential fiber/cable".into() },
                    ],
                },
            ],
        };

        let (resp, _attempts) = self.chain.decide(&req).await?;
        let _ = self.db.record_scorer_usage(1, resp.usage.input_tokens, 0);

        let verdict = match resp.get_named("verdict") {
            Some(DecisionAnswer::Choice { choice, .. }) => match choice.as_str() {
                "keep" => PostVerdict::Keep,
                "drop" => PostVerdict::Drop,
                _ => PostVerdict::Observe,
            },
            _ => PostVerdict::Observe,
        };
        let is_residential_prob = match resp.get_named("is_residential_isp") {
            Some(DecisionAnswer::Predicate { probability, .. }) => *probability,
            _ => 0.5,
        };
        let quality_score = match resp.get_named("quality_score") {
            Some(DecisionAnswer::Score { score, .. }) => *score,
            _ => 2.0,
        };

        let scorer_label = if resp.model.is_empty() {
            "decisions".to_string()
        } else {
            format!("decisions:{}", resp.model)
        };

        Ok(PostScoreResult {
            verdict,
            is_residential_prob,
            quality_score,
            scorer_kind: scorer_label,
        })
    }
}

/// Resilient wrapper: uses DecisionsApiScorer when configured & available,
/// transparently falling back to RuleScorer on error, timeout, or daily budget exhaustion.
#[derive(Clone)]
pub struct ResilientScorer {
    decisions: Option<DecisionsApiScorer>,
    rules: RuleScorer,
    db: Database,
    skip_confidence_threshold: f64,
}

impl ResilientScorer {
    pub fn from_config(cfg: &Config, db: Database) -> Self {
        let rules = RuleScorer::new(cfg.candidates.clone());
        let decisions = if cfg.scorer.mode == ScorerMode::Decisions {
            let models = cfg.resolved_scorer_models();
            match (
                cfg.resolved_scorer_base_url(),
                cfg.resolved_scorer_api_key(),
                models.first().cloned(),
            ) {
                (Some(base), Some(key), Some(primary_model)) => {
                    match DecisionsHttpClient::new(
                        &base,
                        &cfg.scorer.endpoint_path,
                        key,
                        cfg.scorer.dialect.clone(),
                        cfg.scorer.timeout_secs,
                    ) {
                        Ok(client) => {
                            let chain = PriorityDecisionClient::new(
                                client,
                                models,
                                cfg.scorer.max_chain_attempts,
                            );
                            Some(DecisionsApiScorer::new(
                                chain,
                                cfg.scorer.clone(),
                                primary_model,
                                cfg.verify.min_speed_bytes_per_sec,
                                db.clone(),
                            ))
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "failed initializing DecisionsApiScorer; falling back to rules");
                            None
                        }
                    }
                }
                (None, _, _) => {
                    tracing::warn!(
                        env_var = %cfg.scorer.base_url_env,
                        "scorer.mode=decisions but base_url is not configured; falling back to rules"
                    );
                    None
                }
                (_, None, _) => {
                    tracing::warn!(
                        env_var = %cfg.scorer.api_key_env,
                        "scorer.mode=decisions but API key env is missing; falling back to rules"
                    );
                    None
                }
                (_, _, None) => {
                    tracing::warn!(
                        env_var = %cfg.scorer.model_env,
                        "scorer.mode=decisions but no Decision model is configured; falling back to rules"
                    );
                    None
                }
            }
        } else {
            None
        };

        Self {
            decisions,
            rules,
            db,
            skip_confidence_threshold: cfg.scorer.skip_confidence_threshold,
        }
    }

    pub fn skip_confidence_threshold(&self) -> f64 {
        self.skip_confidence_threshold
    }

    pub async fn score_pre_batch(
        &self,
        candidates: &[CandidateFeature],
        history: &HistoricalStats,
    ) -> Vec<PreScoreResult> {
        if candidates.is_empty() {
            return Vec::new();
        }
        if let Some(dec) = &self.decisions {
            match dec.score_batch(candidates, history).await {
                Ok(res) => return res,
                Err(e) => {
                    tracing::warn!(error = %e, "Decisions API pre-scoring failed; falling back to RuleScorer");
                    let _ = self.db.record_scorer_usage(0, 0, 1);
                }
            }
        }
        self.rules
            .score_batch(candidates, history)
            .await
            .unwrap_or_default()
    }

    pub async fn score_post_fuzzy(&self, evidence: &PostVerificationEvidence) -> PostScoreResult {
        if let Some(dec) = &self.decisions {
            match dec.evaluate_fuzzy(evidence).await {
                Ok(res) => return res,
                Err(e) => {
                    tracing::warn!(error = %e, "Decisions API post-scoring failed; falling back to RuleScorer");
                    let _ = self.db.record_scorer_usage(0, 0, 1);
                }
            }
        }
        self.rules
            .evaluate_fuzzy(evidence)
            .await
            .unwrap_or(PostScoreResult {
                verdict: PostVerdict::Observe,
                is_residential_prob: 0.5,
                quality_score: 2.0,
                scorer_kind: "rules".to_string(),
            })
    }
}
