use std::collections::HashSet;

use chrono::{Duration, Utc};
use rusqlite::params;

use crate::db::{
    format_dt, now_rfc3339, BreakdownItem, CityHitRate, Database, LabelStatsSummary, NewAttempt,
    ProviderUpsert, RuleEntry,
};
use crate::error::{CooldownReason, ResiPoolError};

impl Database {
    pub fn upsert_provider(&self, p: &ProviderUpsert) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO providers (
                provider_id, annotated_city, annotated_region, country_code,
                provider_count, estimated_bps, tier, first_seen_source, first_seen_at, last_seen_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(provider_id) DO UPDATE SET
                annotated_city = COALESCE(excluded.annotated_city, providers.annotated_city),
                annotated_region = COALESCE(excluded.annotated_region, providers.annotated_region),
                country_code = COALESCE(excluded.country_code, providers.country_code),
                provider_count = COALESCE(excluded.provider_count, providers.provider_count),
                estimated_bps = COALESCE(excluded.estimated_bps, providers.estimated_bps),
                tier = COALESCE(excluded.tier, providers.tier),
                last_seen_at = excluded.last_seen_at",
            params![
                p.provider_id,
                p.annotated_city,
                p.annotated_region,
                p.country_code,
                p.provider_count.map(|v| v as i64),
                p.estimated_bps.map(|v| v as i64),
                p.tier,
                p.source_pool,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn set_provider_cooldown(
        &self,
        provider_id: &str,
        reason: CooldownReason,
        hours: i64,
    ) -> Result<(), ResiPoolError> {
        if hours <= 0 {
            return Ok(());
        }
        let conn = self.lock()?;
        let now = Utc::now();
        let expires = now + Duration::hours(hours);
        conn.execute(
            "INSERT INTO provider_cooldowns (provider_id, reason, expires_at, hit_count, updated_at)
             VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT(provider_id) DO UPDATE SET
                reason = excluded.reason,
                expires_at = excluded.expires_at,
                hit_count = provider_cooldowns.hit_count + 1,
                updated_at = excluded.updated_at",
            params![
                provider_id,
                reason.as_str(),
                format_dt(expires),
                format_dt(now),
            ],
        )?;
        Ok(())
    }

    pub fn active_cooldown_provider_ids(&self) -> Result<HashSet<String>, ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        let mut stmt = conn.prepare(
            "SELECT provider_id FROM provider_cooldowns WHERE expires_at > ?1
             UNION
             SELECT provider_id FROM pool_nodes WHERE state IN ('ready', 'observe', 'suspected_down')",
        )?;
        let set = stmt
            .query_map(params![now], |r| r.get::<_, String>(0))?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(set)
    }

    pub fn record_attempt(&self, a: &NewAttempt) -> Result<i64, ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO attempts (
                lane_id, provider_id, source_pool, scorer_kind,
                pre_action, pre_score, pre_confidence, pre_signal,
                outcome, fail_stage, error_summary,
                exit_ip, exit_country, exit_region, exit_city,
                exit_isp, exit_org, exit_as, exit_proxy, exit_hosting,
                stable_ip, google_status, x_status, speed_bytes,
                ttfb_ms, body_ms, steady_mb_s,
                post_verdict, post_resi_prob, post_score, duration_ms, created_at
             ) VALUES (
                ?1, ?2, ?3, ?4,
                ?5, ?6, ?7, ?8,
                ?9, ?10, ?11,
                ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24,
                ?25, ?26, ?27,
                ?28, ?29, ?30, ?31, ?32
             )",
            params![
                a.lane_id,
                a.provider_id,
                a.source_pool,
                a.scorer_kind,
                a.pre_action,
                a.pre_score,
                a.pre_confidence,
                a.pre_signal,
                a.outcome,
                a.fail_stage,
                a.error_summary,
                a.exit_ip,
                a.exit_country,
                a.exit_region,
                a.exit_city,
                a.exit_isp,
                a.exit_org,
                a.exit_as,
                a.exit_proxy.map(i32::from),
                a.exit_hosting.map(i32::from),
                a.stable_ip.map(i32::from),
                a.google_status.map(i64::from),
                a.x_status.map(i64::from),
                a.speed_bytes.map(|v| v as i64),
                a.ttfb_ms.map(|v| v as i64),
                a.body_ms.map(|v| v as i64),
                a.steady_mb_s,
                a.post_verdict,
                a.post_resi_prob,
                a.post_score,
                a.duration_ms as i64,
                now,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn city_hit_rates(&self, limit: usize) -> Result<Vec<CityHitRate>, ResiPoolError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT
                COALESCE(p.annotated_city, '') AS city,
                COALESCE(p.annotated_region, '') AS region,
                COUNT(*) AS total,
                SUM(CASE WHEN a.outcome IN ('keep', 'observe') THEN 1 ELSE 0 END) AS resi_hits,
                SUM(CASE WHEN a.exit_hosting = 1 OR a.exit_proxy = 1 THEN 1 ELSE 0 END) AS hosting_hits
             FROM attempts a
             JOIN providers p ON p.provider_id = a.provider_id
             WHERE COALESCE(p.annotated_city, '') != ''
             GROUP BY p.annotated_city, p.annotated_region
             ORDER BY total DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(CityHitRate {
                    city: r.get(0)?,
                    region: r.get(1)?,
                    total: r.get(2)?,
                    residential_hits: r.get(3)?,
                    hosting_hits: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn label_stats_summary(&self, days: u32) -> Result<LabelStatsSummary, ResiPoolError> {
        let conn = self.lock()?;
        let cutoff = format_dt(Utc::now() - Duration::days(days as i64));

        let (total_attempts, total_kept): (u32, u32) = conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN outcome = 'keep' THEN 1 ELSE 0 END), 0)
             FROM attempts WHERE created_at >= ?1",
            params![cutoff],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let mut by_outcome_stmt = conn.prepare(
            "SELECT outcome, COUNT(*),
                    SUM(CASE WHEN outcome = 'keep' THEN 1 ELSE 0 END),
                    AVG(steady_mb_s)
             FROM attempts WHERE created_at >= ?1
             GROUP BY outcome ORDER BY COUNT(*) DESC",
        )?;
        let by_outcome = by_outcome_stmt
            .query_map(params![cutoff], |r| {
                Ok(BreakdownItem {
                    key: r.get(0)?,
                    total: r.get(1)?,
                    kept: r.get(2)?,
                    avg_mb_s: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut by_scorer_stmt = conn.prepare(
            "SELECT scorer_kind, COUNT(*),
                    SUM(CASE WHEN outcome = 'keep' THEN 1 ELSE 0 END),
                    AVG(steady_mb_s)
             FROM attempts WHERE created_at >= ?1
             GROUP BY scorer_kind ORDER BY COUNT(*) DESC",
        )?;
        let by_scorer = by_scorer_stmt
            .query_map(params![cutoff], |r| {
                Ok(BreakdownItem {
                    key: r.get(0)?,
                    total: r.get(1)?,
                    kept: r.get(2)?,
                    avg_mb_s: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut by_source_stmt = conn.prepare(
            "SELECT CASE WHEN source_pool LIKE 'city:%' THEN 'small_city' ELSE 'national' END AS grp,
                    COUNT(*),
                    SUM(CASE WHEN outcome = 'keep' THEN 1 ELSE 0 END),
                    AVG(steady_mb_s)
             FROM attempts WHERE created_at >= ?1
             GROUP BY grp ORDER BY COUNT(*) DESC",
        )?;
        let by_source = by_source_stmt
            .query_map(params![cutoff], |r| {
                Ok(BreakdownItem {
                    key: r.get(0)?,
                    total: r.get(1)?,
                    kept: r.get(2)?,
                    avg_mb_s: r.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let hit_rate = if total_attempts > 0 {
            f64::from(total_kept) / f64::from(total_attempts)
        } else {
            0.0
        };

        Ok(LabelStatsSummary {
            days,
            total_attempts,
            total_kept,
            hit_rate,
            by_outcome,
            by_scorer,
            by_source,
        })
    }

    pub fn list_rules(&self, only_enabled: bool) -> Result<Vec<RuleEntry>, ResiPoolError> {
        let conn = self.lock()?;
        let sql = if only_enabled {
            "SELECT id, kind, value, source, note, enabled, created_at FROM rule_entries WHERE enabled = 1 ORDER BY kind, value"
        } else {
            "SELECT id, kind, value, source, note, enabled, created_at FROM rule_entries ORDER BY kind, value"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RuleEntry {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    value: r.get(2)?,
                    source: r.get(3)?,
                    note: r.get(4)?,
                    enabled: r.get::<_, i32>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn add_rule(
        &self,
        kind: &str,
        value: &str,
        source: &str,
        note: Option<&str>,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO rule_entries (kind, value, source, note, enabled, created_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT(kind, value) DO UPDATE SET
                enabled = 1,
                note = COALESCE(excluded.note, rule_entries.note)",
            params![kind, value.trim(), source, note, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn disable_rule(&self, id: i64) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE rule_entries SET enabled = 0 WHERE id = ?1",
            params![id],
        )?;
        Ok(n)
    }
}
