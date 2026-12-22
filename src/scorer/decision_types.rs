use serde::{Deserialize, Serialize};

use crate::error::ScorerError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChoiceOption {
    pub value: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreLevel {
    pub label: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub enum DecisionQuestion {
    Predicate {
        name: String,
        instructions: String,
    },
    Choice {
        name: String,
        instructions: String,
        choices: Vec<ChoiceOption>,
    },
    Score {
        name: String,
        instructions: String,
        levels: Vec<ScoreLevel>,
    },
}

impl DecisionQuestion {
    pub fn name(&self) -> &str {
        match self {
            Self::Predicate { name, .. }
            | Self::Choice { name, .. }
            | Self::Score { name, .. } => name,
        }
    }

    pub fn validate(&self) -> Result<(), ScorerError> {
        match self {
            Self::Predicate { name, instructions } => {
                if name.trim().is_empty() || instructions.trim().is_empty() {
                    return Err(ScorerError::Schema("empty predicate name/instructions".into()));
                }
            }
            Self::Choice {
                name,
                instructions,
                choices,
            } => {
                if name.trim().is_empty() || instructions.trim().is_empty() {
                    return Err(ScorerError::Schema("empty choice name/instructions".into()));
                }
                if !(2..=255).contains(&choices.len()) {
                    return Err(ScorerError::Schema("choice question requires 2..=255 options".into()));
                }
            }
            Self::Score {
                name,
                instructions,
                levels,
            } => {
                if name.trim().is_empty() || instructions.trim().is_empty() {
                    return Err(ScorerError::Schema("empty score name/instructions".into()));
                }
                if !(2..=255).contains(&levels.len()) {
                    return Err(ScorerError::Schema("score question requires 2..=255 levels".into()));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DecisionRequest {
    pub model: String,
    pub input: String,
    pub questions: Vec<DecisionQuestion>,
}

impl DecisionRequest {
    pub fn validate(&self) -> Result<(), ScorerError> {
        if self.model.trim().is_empty() {
            return Err(ScorerError::Schema("decision request model is empty".into()));
        }
        if self.questions.is_empty() || self.questions.len() > 400 {
            return Err(ScorerError::Schema(format!(
                "decision request must have 1..=400 questions, got {}",
                self.questions.len()
            )));
        }
        for q in &self.questions {
            q.validate()?;
        }
        Ok(())
    }

    pub fn with_model(&self, model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            input: self.input.clone(),
            questions: self.questions.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum DecisionAnswer {
    Predicate {
        name: Option<String>,
        probability: f64,
    },
    Choice {
        name: Option<String>,
        choice: String,
        confidence: f64,
        probabilities: Vec<(String, f64)>,
    },
    Score {
        name: Option<String>,
        score: f64,
        confidence: f64,
        probabilities: Vec<(String, usize, f64)>,
    },
    Refusal {
        name: Option<String>,
    },
}

impl DecisionAnswer {
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Predicate { name, .. }
            | Self::Choice { name, .. }
            | Self::Score { name, .. }
            | Self::Refusal { name } => name.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
    pub cached_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct DecisionResponse {
    pub model: String,
    pub answers: Vec<DecisionAnswer>,
    pub usage: TokenUsage,
}

impl DecisionResponse {
    pub fn get_named(&self, name: &str) -> Option<&DecisionAnswer> {
        self.answers.iter().find(|a| a.name() == Some(name))
    }
}
