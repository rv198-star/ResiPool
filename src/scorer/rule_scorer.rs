use async_trait::async_trait;

use crate::config::CandidatesConfig;
use crate::error::ScorerError;
use crate::intel::rules::{bandwidth_sweetspot_score, RuleSet};
use crate::scorer::{
    CandidateFeature, HistoricalStats, PostScoreResult, PostScorer, PostVerificationEvidence,
    PostVerdict, PreScoreAction, PreScoreResult, PreScorer,
};

#[derive(Clone)]
pub struct RuleScorer {
    candidates_cfg: CandidatesConfig,
}

impl RuleScorer {
    pub fn new(candidates_cfg: CandidatesConfig) -> Self {
        Self { candidates_cfg }
    }
}

#[async_trait]
impl PreScorer for RuleScorer {
    fn kind(&self) -> &'static str {
        "rules"
    }

    async fn score_batch(
        &self,
        candidates: &[CandidateFeature],
        history: &HistoricalStats,
    ) -> Result<Vec<PreScoreResult>, ScorerError> {
        let mut results = Vec::with_capacity(candidates.len());
        for cand in candidates {
            let source_bonus = if cand.source_pool.starts_with("city:") {
                2.0
            } else {
                0.0
            };
            let bw_score = bandwidth_sweetspot_score(cand.estimated_bps, &self.candidates_cfg);
            let density_bonus = match cand.provider_count {
                Some(1..=3) => 0.8,
                Some(4..=6) => 0.4,
                _ => 0.0,
            };

            let mut hist_bonus = 0.0;
            if let Some(city) = &cand.annotated_city {
                if let Some(stat) = history.lookup_city(city, cand.annotated_region.as_deref()) {
                    // Laplace smoothed residential hit rate centered at 0.5
                    let smoothed = (f64::from(stat.residential_hits) + 0.5)
                        / (f64::from(stat.total) + 1.0);
                    hist_bonus = (smoothed - 0.5) * 2.0;
                    if stat.total >= 2 && stat.residential_hits == 0 && stat.hosting_hits == stat.total {
                        hist_bonus -= 1.0;
                    }
                }
            }

            let raw = source_bonus + bw_score + density_bonus + hist_bonus;
            // Map roughly [-3.5, 5.5] -> [0.0, 4.0]
            let resi_score = ((raw + 2.0) / 7.0 * 4.0).clamp(0.0, 4.0);
            let (action, signal) = if bw_score <= -2.0 {
                (PreScoreAction::Skip, "abnormal_bw")
            } else if bw_score <= -1.5 && !cand.source_pool.starts_with("city:") {
                (PreScoreAction::Unsure, "low_bw_risk")
            } else if cand.source_pool.starts_with("city:") {
                (PreScoreAction::Try, "small_town_residential")
            } else if bw_score >= 2.0 {
                (PreScoreAction::Try, "plausible_resi_bw")
            } else {
                (PreScoreAction::Unsure, "unknown")
            };

            results.push(PreScoreResult {
                provider_id: cand.provider_id.clone(),
                action,
                resi_score,
                rank_score: resi_score,
                confidence: 0.70,
                signal: signal.to_string(),
                scorer_kind: "rules".to_string(),
            });
        }
        Ok(results)
    }
}

#[async_trait]
impl PostScorer for RuleScorer {
    fn kind(&self) -> &'static str {
        "rules"
    }

    async fn evaluate_fuzzy(
        &self,
        evidence: &PostVerificationEvidence,
    ) -> Result<PostScoreResult, ScorerError> {
        let rules = RuleSet::from_db_entries(&[]);
        if rules.is_known_residential_isp(&evidence.exit_info) {
            return Ok(PostScoreResult {
                verdict: PostVerdict::Keep,
                is_residential_prob: 0.90,
                quality_score: 3.5,
                scorer_kind: "rules".to_string(),
            });
        }
        // Unknown small ISP that already passed proxy=false, hosting=false, US, stability, 8Mbps:
        // keep if state matches annotation (or no annotation), otherwise observe.
        let same_region = match (&evidence.annotated_region, &evidence.exit_info.region) {
            (Some(ar), er) if !ar.is_empty() && !er.is_empty() => ar.eq_ignore_ascii_case(er),
            _ => true,
        };
        if same_region {
            Ok(PostScoreResult {
                verdict: PostVerdict::Keep,
                is_residential_prob: 0.72,
                quality_score: 2.8,
                scorer_kind: "rules".to_string(),
            })
        } else {
            Ok(PostScoreResult {
                verdict: PostVerdict::Observe,
                is_residential_prob: 0.55,
                quality_score: 2.2,
                scorer_kind: "rules".to_string(),
            })
        }
    }
}
