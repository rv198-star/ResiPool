use chrono::{Duration, Utc};
use rusqlite::{params, OptionalExtension};

use crate::db::{format_dt, now_rfc3339, parse_dt, Database, ScorerUsageRecord};
use crate::error::ResiPoolError;

impl Database {
    pub fn get_scorer_usage_today(&self) -> Result<ScorerUsageRecord, ResiPoolError> {
        let conn = self.lock()?;
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let row: Option<(u32, u64, u32)> = conn
            .query_row(
                "SELECT calls, input_tokens, fallback_count FROM scorer_usage WHERE day_utc = ?1",
                params![day],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (calls, input_tokens, fallback_count) = row.unwrap_or((0, 0, 0));
        Ok(ScorerUsageRecord {
            day_utc: day,
            calls,
            input_tokens,
            fallback_count,
        })
    }

    pub fn record_scorer_usage(
        &self,
        calls_delta: u32,
        input_tokens_delta: u64,
        fallback_delta: u32,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO scorer_usage (day_utc, calls, input_tokens, fallback_count, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(day_utc) DO UPDATE SET
                calls = scorer_usage.calls + excluded.calls,
                input_tokens = scorer_usage.input_tokens + excluded.input_tokens,
                fallback_count = scorer_usage.fallback_count + excluded.fallback_count,
                updated_at = excluded.updated_at",
            params![
                day,
                calls_delta as i64,
                input_tokens_delta as i64,
                fallback_delta as i64,
                now
            ],
        )?;
        Ok(())
    }

    /// Returns `true` if alert should be sent (not inside dedup window), and records timestamp.
    pub fn should_send_alert(
        &self,
        alert_key: &str,
        dedup_minutes: i64,
    ) -> Result<bool, ResiPoolError> {
        let conn = self.lock()?;
        let now = Utc::now();
        let last: Option<String> = conn
            .query_row(
                "SELECT last_sent_at FROM alert_history WHERE alert_key = ?1",
                params![alert_key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(last_str) = last {
            if let Some(dt) = parse_dt(&last_str) {
                if now - dt < Duration::minutes(dedup_minutes) {
                    conn.execute(
                        "UPDATE alert_history SET suppressed_count = suppressed_count + 1 WHERE alert_key = ?1",
                        params![alert_key],
                    )?;
                    return Ok(false);
                }
            }
        }
        conn.execute(
            "INSERT INTO alert_history (alert_key, last_sent_at, suppressed_count)
             VALUES (?1, ?2, 0)
             ON CONFLICT(alert_key) DO UPDATE SET
                last_sent_at = excluded.last_sent_at,
                suppressed_count = 0",
            params![alert_key, format_dt(now)],
        )?;
        Ok(true)
    }
}
