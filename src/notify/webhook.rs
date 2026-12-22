use serde_json::json;

use crate::notify::{AlertEvent, AlertSeverity};
use crate::secret::SecretString;

#[derive(Clone)]
pub enum ResolvedChannel {
    Webhook {
        url: SecretString,
    },
    Telegram {
        bot_token: SecretString,
        chat_id: String,
    },
    Bark {
        url: SecretString,
    },
    Ntfy {
        url: SecretString,
    },
}

pub async fn dispatch(
    http: &reqwest::Client,
    channel: &ResolvedChannel,
    event: &AlertEvent,
) -> Result<(), String> {
    match channel {
        ResolvedChannel::Webhook { url } => {
            let resp = http
                .post(url.expose())
                .json(&json!({
                    "service": "resipool",
                    "key": event.key,
                    "severity": event.severity.as_str(),
                    "title": event.title,
                    "body": event.body,
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("webhook HTTP {}", resp.status()));
            }
        }
        ResolvedChannel::Telegram { bot_token, chat_id } => {
            let endpoint = format!(
                "https://api.telegram.org/bot{}/sendMessage",
                bot_token.expose()
            );
            let text = format!(
                "[ResiPool][{}] {}\n{}",
                event.severity.as_str().to_uppercase(),
                event.title,
                event.body
            );
            let resp = http
                .post(&endpoint)
                .json(&json!({
                    "chat_id": chat_id,
                    "text": text,
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("telegram HTTP {}", resp.status()));
            }
        }
        ResolvedChannel::Bark { url } => {
            let resp = http
                .post(url.expose())
                .json(&json!({
                    "title": format!("[ResiPool] {}", event.title),
                    "body": event.body,
                    "group": "ResiPool",
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("bark HTTP {}", resp.status()));
            }
        }
        ResolvedChannel::Ntfy { url } => {
            let priority = match event.severity {
                AlertSeverity::Critical => "urgent",
                AlertSeverity::High => "high",
                AlertSeverity::Medium => "default",
            };
            let resp = http
                .post(url.expose())
                .header("Title", format!("[ResiPool] {}", event.title))
                .header("Priority", priority)
                .body(event.body.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("ntfy HTTP {}", resp.status()));
            }
        }
    }
    Ok(())
}
