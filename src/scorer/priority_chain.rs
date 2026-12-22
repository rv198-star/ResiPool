use std::time::Instant;

use crate::error::ScorerError;
use crate::scorer::decision_types::{DecisionRequest, DecisionResponse};
use crate::scorer::decisions_client::DecisionsHttpClient;

#[derive(Debug, Clone)]
pub struct ChainAttemptRecord {
    pub model: String,
    pub outcome: String,
    pub elapsed_ms: u64,
}

#[derive(Clone)]
pub struct PriorityDecisionClient {
    client: DecisionsHttpClient,
    models: Vec<String>,
    max_attempts: usize,
}

impl PriorityDecisionClient {
    pub fn new(client: DecisionsHttpClient, models: Vec<String>, max_attempts: usize) -> Self {
        let cap = if max_attempts == 0 {
            models.len().max(1)
        } else {
            max_attempts.min(models.len().max(1))
        };
        Self {
            client,
            models,
            max_attempts: cap,
        }
    }

    /// Dispatches one canonical DecisionRequest across the ordered model chain
    /// (e.g. gemini-decision/gemini-decision-2 -> gpt-6-luna -> typesafe/jev-latest).
    /// Fails over ONLY on transport/timeout/transient HTTP statuses; 4xx schema/auth errors fail closed.
    pub async fn decide(
        &self,
        request: &DecisionRequest,
    ) -> Result<(DecisionResponse, Vec<ChainAttemptRecord>), ScorerError> {
        if self.models.is_empty() {
            return Err(ScorerError::Config("empty Decisions API model chain".into()));
        }

        let mut attempts = Vec::new();
        for model in self.models.iter().take(self.max_attempts) {
            let started = Instant::now();
            let req_for_model = request.with_model(model.clone());
            match self.client.decide(&req_for_model).await {
                Ok(resp) => {
                    attempts.push(ChainAttemptRecord {
                        model: model.clone(),
                        outcome: "answer".to_string(),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    });
                    return Ok((resp, attempts));
                }
                Err(err) => {
                    let outcome = match &err {
                        ScorerError::Timeout(_) => "timeout".to_string(),
                        ScorerError::Transport(_) => "transport".to_string(),
                        ScorerError::Http { status, .. } => format!("http_{status}"),
                        ScorerError::Schema(_) => "schema".to_string(),
                        _ => "error".to_string(),
                    };
                    attempts.push(ChainAttemptRecord {
                        model: model.clone(),
                        outcome,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    });

                    if !err.is_failover_class() {
                        return Err(err);
                    }
                    tracing::warn!(
                        model = %model,
                        error = %err,
                        "decision chain failover to next model"
                    );
                }
            }
        }

        let summary = attempts
            .iter()
            .map(|a| format!("{}={}", a.model, a.outcome))
            .collect::<Vec<_>>()
            .join("; ");
        Err(ScorerError::ChainExhausted(summary))
    }
}
