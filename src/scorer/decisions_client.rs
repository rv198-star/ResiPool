use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde_json::{json, Map, Value};

use crate::config::DecisionDialect;
use crate::error::ScorerError;
use crate::scorer::decision_types::*;
use crate::secret::SecretString;

const UA: &str = "resipool/0.1";

#[derive(Clone)]
pub struct DecisionsHttpClient {
    url: String,
    api_key: SecretString,
    dialect: DecisionDialect,
    timeout_secs: u64,
    http: reqwest::Client,
}

impl DecisionsHttpClient {
    pub fn new(
        base_url: &str,
        endpoint_path: &str,
        api_key: SecretString,
        dialect: DecisionDialect,
        timeout_secs: u64,
    ) -> Result<Self, ScorerError> {
        if api_key.is_empty() {
            return Err(ScorerError::Config("empty Decisions API key".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| ScorerError::Config(format!("failed to build http client: {e}")))?;

        let url = format!(
            "{}/{}",
            base_url.trim_end_matches('/'),
            endpoint_path.trim_start_matches('/')
        );
        Ok(Self {
            url,
            api_key,
            dialect,
            timeout_secs,
            http,
        })
    }

    pub async fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, ScorerError> {
        request.validate()?;
        let payload = match self.dialect {
            DecisionDialect::OpenAiGa => encode_openai_ga(request),
            DecisionDialect::SystemOneAlpha => encode_systemone_alpha(request),
        };

        let resp = self
            .http
            .post(&self.url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_key.expose()))
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, UA)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    ScorerError::Timeout(self.timeout_secs)
                } else {
                    ScorerError::Transport(e.to_string())
                }
            })?;

        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| ScorerError::Transport(format!("failed reading response body: {e}")))?;

        if !(200..300).contains(&status) {
            let truncated = if text.len() > 400 {
                format!("{}...", &text[..400])
            } else {
                text
            };
            return Err(ScorerError::Http {
                status,
                body: truncated,
            });
        }

        let body: Value = serde_json::from_str(&text)
            .map_err(|e| ScorerError::Schema(format!("response not valid json: {e}")))?;

        match self.dialect {
            DecisionDialect::OpenAiGa => parse_openai_ga_response(&body),
            DecisionDialect::SystemOneAlpha => parse_systemone_alpha_response(&body, request),
        }
    }
}

pub fn encode_openai_ga(request: &DecisionRequest) -> Value {
    let questions: Vec<Value> = request
        .questions
        .iter()
        .map(|q| match q {
            DecisionQuestion::Predicate { name, instructions } => json!({
                "name": name,
                "type": "predicate",
                "instructions": instructions,
            }),
            DecisionQuestion::Choice {
                name,
                instructions,
                choices,
            } => json!({
                "name": name,
                "type": "choice",
                "instructions": instructions,
                "choices": choices,
            }),
            DecisionQuestion::Score {
                name,
                instructions,
                levels,
            } => json!({
                "name": name,
                "type": "score",
                "instructions": instructions,
                "levels": levels,
            }),
        })
        .collect();

    json!({
        "model": request.model,
        "input": request.input,
        "questions": questions,
    })
}

pub fn encode_systemone_alpha(request: &DecisionRequest) -> Value {
    let mut questions = Map::new();
    for q in &request.questions {
        let entry = match q {
            DecisionQuestion::Predicate { instructions, .. } => json!({
                "type": "noul",
                "instructions": instructions,
            }),
            DecisionQuestion::Choice {
                instructions,
                choices,
                ..
            } => {
                let mut criteria = BTreeMap::new();
                for opt in choices {
                    criteria.insert(opt.value.clone(), opt.description.clone());
                }
                json!({
                    "type": "choice",
                    "instructions": instructions,
                    "criteria": criteria,
                })
            }
            DecisionQuestion::Score {
                instructions,
                levels,
                ..
            } => {
                let criteria: Vec<String> = levels
                    .iter()
                    .map(|l| {
                        if l.description.is_empty() {
                            l.label.clone()
                        } else {
                            l.description.clone()
                        }
                    })
                    .collect();
                json!({
                    "type": "score",
                    "instructions": instructions,
                    "criteria": criteria,
                })
            }
        };
        questions.insert(q.name().to_string(), entry);
    }

    json!({
        "model": request.model,
        "state": request.input,
        "questions": questions,
    })
}

pub fn parse_openai_ga_response(body: &Value) -> Result<DecisionResponse, ScorerError> {
    let arr = body
        .get("answers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ScorerError::Schema("missing answers array in GA response".into()))?;

    let mut answers = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| ScorerError::Schema(format!("answer[{idx}] is not an object")))?;
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let atype = obj
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ScorerError::Schema(format!("answer[{idx}] missing type")))?;

        let ans = match atype {
            "refusal" => DecisionAnswer::Refusal { name },
            "predicate" => {
                let prob = as_prob(obj.get("probability"), idx)?;
                DecisionAnswer::Predicate {
                    name,
                    probability: prob,
                }
            }
            "choice" => {
                let choice = obj
                    .get("choice")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ScorerError::Schema(format!("answer[{idx}] missing choice")))?
                    .to_string();
                let confidence = as_prob(obj.get("confidence"), idx).unwrap_or(0.5);
                let mut probs = Vec::new();
                if let Some(p_arr) = obj.get("probabilities").and_then(|v| v.as_array()) {
                    for p_item in p_arr {
                        if let (Some(val), Some(pr)) = (
                            p_item.get("value").and_then(|v| v.as_str()),
                            p_item.get("probability").and_then(|v| v.as_f64()),
                        ) {
                            probs.push((val.to_string(), pr.clamp(0.0, 1.0)));
                        }
                    }
                }
                DecisionAnswer::Choice {
                    name,
                    choice,
                    confidence,
                    probabilities: probs,
                }
            }
            "score" => {
                let score = obj
                    .get("score")
                    .and_then(|v| v.as_f64())
                    .ok_or_else(|| ScorerError::Schema(format!("answer[{idx}] missing score")))?;
                let confidence = as_prob(obj.get("confidence"), idx).unwrap_or(0.5);
                let mut probs = Vec::new();
                if let Some(p_arr) = obj.get("probabilities").and_then(|v| v.as_array()) {
                    for p_item in p_arr {
                        let label = p_item
                            .get("label")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let val = p_item.get("value").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                        let pr = p_item
                            .get("probability")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0)
                            .clamp(0.0, 1.0);
                        probs.push((label, val, pr));
                    }
                }
                DecisionAnswer::Score {
                    name,
                    score,
                    confidence,
                    probabilities: probs,
                }
            }
            other => {
                return Err(ScorerError::Schema(format!(
                    "answer[{idx}] unknown type: {other}"
                )));
            }
        };
        answers.push(ans);
    }

    Ok(DecisionResponse {
        model: body
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        answers,
        usage: parse_usage(body.get("usage")),
    })
}

pub fn parse_systemone_alpha_response(
    body: &Value,
    request: &DecisionRequest,
) -> Result<DecisionResponse, ScorerError> {
    let map = body
        .get("answers")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ScorerError::Schema("missing answers object in systemone response".into()))?;

    let mut answers = Vec::with_capacity(request.questions.len());
    for (idx, q) in request.questions.iter().enumerate() {
        let name = Some(q.name().to_string());
        let Some(obj) = map.get(q.name()).and_then(|v| v.as_object()) else {
            answers.push(DecisionAnswer::Refusal { name });
            continue;
        };
        let atype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let ans = match (atype, q) {
            ("refusal", _) => DecisionAnswer::Refusal { name },
            ("noul", DecisionQuestion::Predicate { .. }) => {
                let p = as_prob(obj.get("noul"), idx)?;
                DecisionAnswer::Predicate {
                    name,
                    probability: p,
                }
            }
            ("choice", DecisionQuestion::Choice { .. }) => {
                let choice = obj
                    .get("choice")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| ScorerError::Schema(format!("alpha[{idx}] missing choice")))?
                    .to_string();
                let confidence = as_prob(obj.get("confidence"), idx).unwrap_or(0.5);
                let mut probs = Vec::new();
                if let Some(pmap) = obj.get("probabilities").and_then(|v| v.as_object()) {
                    for (k, v) in pmap {
                        if let Some(p) = v.as_f64() {
                            probs.push((k.clone(), p.clamp(0.0, 1.0)));
                        }
                    }
                }
                DecisionAnswer::Choice {
                    name,
                    choice,
                    confidence,
                    probabilities: probs,
                }
            }
            ("score", DecisionQuestion::Score { levels, .. }) => {
                let score = obj
                    .get("score")
                    .and_then(|v| v.as_f64())
                    .ok_or_else(|| ScorerError::Schema(format!("alpha[{idx}] missing score")))?;
                let confidence = as_prob(obj.get("confidence"), idx).unwrap_or(0.5);
                let mut probs = Vec::new();
                if let Some(pmap) = obj.get("probabilities").and_then(|v| v.as_object()) {
                    for (k, v) in pmap {
                        if let (Ok(level_idx), Some(p)) = (k.parse::<usize>(), v.as_f64()) {
                            let label = levels
                                .get(level_idx)
                                .map(|l| l.label.clone())
                                .unwrap_or_else(|| k.clone());
                            probs.push((label, level_idx, p.clamp(0.0, 1.0)));
                        }
                    }
                }
                DecisionAnswer::Score {
                    name,
                    score,
                    confidence,
                    probabilities: probs,
                }
            }
            // Some Magpie/systemone gateways omit explicit "type" on score entries
            ("", DecisionQuestion::Score { levels, .. }) if obj.get("score").is_some() => {
                let score = obj.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let confidence = as_prob(obj.get("confidence"), idx).unwrap_or(0.5);
                let mut probs = Vec::new();
                if let Some(pmap) = obj.get("probabilities").and_then(|v| v.as_object()) {
                    for (k, v) in pmap {
                        if let (Ok(level_idx), Some(p)) = (k.parse::<usize>(), v.as_f64()) {
                            let label = levels
                                .get(level_idx)
                                .map(|l| l.label.clone())
                                .unwrap_or_else(|| k.clone());
                            probs.push((label, level_idx, p.clamp(0.0, 1.0)));
                        }
                    }
                }
                DecisionAnswer::Score {
                    name,
                    score,
                    confidence,
                    probabilities: probs,
                }
            }
            _ => {
                return Err(ScorerError::Schema(format!(
                    "alpha[{idx}] unexpected answer type={atype}"
                )));
            }
        };
        answers.push(ans);
    }

    Ok(DecisionResponse {
        model: body
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        answers,
        usage: parse_usage(body.get("usage")),
    })
}

fn as_prob(v: Option<&Value>, idx: usize) -> Result<f64, ScorerError> {
    let val = v
        .and_then(|x| x.as_f64())
        .ok_or_else(|| ScorerError::Schema(format!("answer[{idx}] probability missing/invalid")))?;
    if !(0.0..=1.0).contains(&val) {
        return Err(ScorerError::Schema(format!(
            "answer[{idx}] probability out of range: {val}"
        )));
    }
    Ok(val)
}

fn parse_usage(raw: Option<&Value>) -> TokenUsage {
    let Some(obj) = raw.and_then(|v| v.as_object()) else {
        return TokenUsage::default();
    };
    let cached = obj
        .get("input_tokens_details")
        .and_then(|v| v.get("cached_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    TokenUsage {
        input_tokens: obj.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
        output_tokens: obj
            .get("output_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        total_tokens: obj.get("total_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
        cached_tokens: cached,
    }
}
