pub mod webhook;

use std::time::Duration;

use crate::config::{NotifyChannelKind, NotifyConfig};
use crate::db::Database;
use crate::notify::webhook::ResolvedChannel;
use crate::secret::SecretString;

#[derive(Debug, Clone, Copy)]
pub enum AlertSeverity {
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AlertEvent {
    pub key: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub body: String,
}

#[derive(Clone)]
pub struct NotifierManager {
    db: Database,
    dedup_minutes: i64,
    channels: Vec<ResolvedChannel>,
    http: reqwest::Client,
}

impl NotifierManager {
    pub fn from_config(cfg: &NotifyConfig, db: Database) -> Self {
        let mut channels = Vec::new();
        for ch in &cfg.channels {
            let resolved_url = ch
                .url_env
                .as_deref()
                .and_then(|env| std::env::var(env).ok())
                .filter(|v| !v.trim().is_empty())
                .or_else(|| ch.url.clone());

            match ch.kind {
                NotifyChannelKind::Telegram => {
                    let token = ch
                        .bot_token_env
                        .as_deref()
                        .and_then(|e| std::env::var(e).ok())
                        .filter(|v| !v.trim().is_empty());
                    if let (Some(tok), Some(chat_id)) = (token, ch.chat_id.clone()) {
                        channels.push(ResolvedChannel::Telegram {
                            bot_token: SecretString::new(tok),
                            chat_id,
                        });
                    }
                }
                NotifyChannelKind::Webhook => {
                    if let Some(u) = resolved_url {
                        channels.push(ResolvedChannel::Webhook {
                            url: SecretString::new(u),
                        });
                    }
                }
                NotifyChannelKind::Bark => {
                    if let Some(u) = resolved_url {
                        channels.push(ResolvedChannel::Bark {
                            url: SecretString::new(u),
                        });
                    }
                }
                NotifyChannelKind::Ntfy => {
                    if let Some(u) = resolved_url {
                        channels.push(ResolvedChannel::Ntfy {
                            url: SecretString::new(u),
                        });
                    }
                }
            }
        }

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("resipool/0.1")
            .build()
            .expect("notifier reqwest client");

        Self {
            db,
            dedup_minutes: cfg.dedup_minutes,
            channels,
            http,
        }
    }

    pub async fn notify(&self, event: AlertEvent) {
        let should_send = self
            .db
            .should_send_alert(&event.key, self.dedup_minutes)
            .unwrap_or(true);
        if !should_send {
            tracing::debug!(alert_key = %event.key, "alert suppressed by dedup window");
            return;
        }

        tracing::warn!(
            alert_key = %event.key,
            severity = event.severity.as_str(),
            title = %event.title,
            body = %event.body,
            "emitting ResiPool alert"
        );

        for channel in &self.channels {
            if let Err(e) = webhook::dispatch(&self.http, channel, &event).await {
                tracing::warn!(alert_key = %event.key, error = %e, "webhook alert dispatch failed");
            }
        }
    }
}
