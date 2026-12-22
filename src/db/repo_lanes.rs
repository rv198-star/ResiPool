use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension};

use crate::config::ResolvedLane;
use crate::db::{format_dt, now_rfc3339, Database, LaneRecord};
use crate::error::ResiPoolError;

impl Database {
    pub fn sync_lanes_from_config(&self, lanes: &[ResolvedLane]) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        for lane in lanes {
            let proxy_marker = lane.control_proxy.as_ref().map(|_| "configured".to_string());
            conn.execute(
                "INSERT INTO lanes (lane_id, label, cred_source, control_proxy, state, enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'idle', ?5, ?6)
                 ON CONFLICT(lane_id) DO UPDATE SET
                    label = excluded.label,
                    cred_source = excluded.cred_source,
                    control_proxy = excluded.control_proxy,
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at",
                params![
                    lane.lane_id,
                    lane.label,
                    lane.cred_source,
                    proxy_marker,
                    i32::from(lane.enabled),
                    now
                ],
            )?;
        }
        Ok(())
    }

    pub fn list_lanes(&self) -> Result<Vec<LaneRecord>, ResiPoolError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT lane_id, label, cred_source, control_proxy, state, enabled,
                    backoff_until, backoff_level, consecutive_transport_errors,
                    circuit_open_until, last_create_at, last_error, updated_at
             FROM lanes ORDER BY lane_id ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let cp: Option<String> = row.get(3)?;
                Ok(LaneRecord {
                    lane_id: row.get(0)?,
                    label: row.get(1)?,
                    cred_source: row.get(2)?,
                    has_control_proxy: cp.is_some(),
                    state: row.get(4)?,
                    enabled: row.get::<_, i32>(5)? != 0,
                    backoff_until: row.get(6)?,
                    backoff_level: row.get(7)?,
                    consecutive_transport_errors: row.get::<_, u32>(8)?,
                    circuit_open_until: row.get(9)?,
                    last_create_at: row.get(10)?,
                    last_error: row.get(11)?,
                    updated_at: row.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_lane(&self, lane_id: &str) -> Result<Option<LaneRecord>, ResiPoolError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT lane_id, label, cred_source, control_proxy, state, enabled,
                    backoff_until, backoff_level, consecutive_transport_errors,
                    circuit_open_until, last_create_at, last_error, updated_at
             FROM lanes WHERE lane_id = ?1",
            params![lane_id],
            |row| {
                let cp: Option<String> = row.get(3)?;
                Ok(LaneRecord {
                    lane_id: row.get(0)?,
                    label: row.get(1)?,
                    cred_source: row.get(2)?,
                    has_control_proxy: cp.is_some(),
                    state: row.get(4)?,
                    enabled: row.get::<_, i32>(5)? != 0,
                    backoff_until: row.get(6)?,
                    backoff_level: row.get(7)?,
                    consecutive_transport_errors: row.get::<_, u32>(8)?,
                    circuit_open_until: row.get(9)?,
                    last_create_at: row.get(10)?,
                    last_error: row.get(11)?,
                    updated_at: row.get(12)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_lane_state(
        &self,
        lane_id: &str,
        state: &str,
        last_error: Option<&str>,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE lanes SET state = ?2, last_error = ?3, updated_at = ?4 WHERE lane_id = ?1",
            params![lane_id, state, last_error, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn mark_lane_create_attempt(&self, lane_id: &str) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE lanes SET last_create_at = ?2, updated_at = ?2 WHERE lane_id = ?1",
            params![lane_id, now],
        )?;
        Ok(())
    }

    pub fn set_lane_backoff(
        &self,
        lane_id: &str,
        until: DateTime<Utc>,
        level: i64,
        reason: &str,
    ) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE lanes
             SET state = 'backoff', backoff_until = ?2, backoff_level = ?3, last_error = ?4, updated_at = ?5
             WHERE lane_id = ?1",
            params![lane_id, format_dt(until), level, reason, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn clear_lane_backoff(&self, lane_id: &str) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE lanes
             SET backoff_until = NULL, backoff_level = 0, updated_at = ?2
             WHERE lane_id = ?1",
            params![lane_id, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn record_lane_transport_error(
        &self,
        lane_id: &str,
        threshold: u32,
        cooldown_minutes: u64,
        err_summary: &str,
    ) -> Result<(u32, bool), ResiPoolError> {
        let conn = self.lock()?;
        let cur: u32 = conn
            .query_row(
                "SELECT consecutive_transport_errors FROM lanes WHERE lane_id = ?1",
                params![lane_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let next = cur.saturating_add(1);
        let now = Utc::now();
        if next >= threshold {
            let open_until = now + Duration::minutes(cooldown_minutes as i64);
            conn.execute(
                "UPDATE lanes
                 SET state = 'circuit_open',
                     consecutive_transport_errors = ?2,
                     circuit_open_until = ?3,
                     last_error = ?4,
                     updated_at = ?5
                 WHERE lane_id = ?1",
                params![
                    lane_id,
                    next,
                    format_dt(open_until),
                    err_summary,
                    format_dt(now)
                ],
            )?;
            Ok((next, true))
        } else {
            conn.execute(
                "UPDATE lanes
                 SET consecutive_transport_errors = ?2,
                     last_error = ?3,
                     updated_at = ?4
                 WHERE lane_id = ?1",
                params![lane_id, next, err_summary, format_dt(now)],
            )?;
            Ok((next, false))
        }
    }

    pub fn reset_lane_transport_errors(&self, lane_id: &str) -> Result<(), ResiPoolError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE lanes
             SET consecutive_transport_errors = 0,
                 circuit_open_until = NULL,
                 updated_at = ?2
             WHERE lane_id = ?1",
            params![lane_id, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn reset_all_circuit_breakers(&self, lane_filter: Option<&str>) -> Result<usize, ResiPoolError> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        let affected = if let Some(lid) = lane_filter {
            conn.execute(
                "UPDATE lanes
                 SET consecutive_transport_errors = 0,
                     circuit_open_until = NULL,
                     state = CASE WHEN state = 'circuit_open' THEN 'idle' ELSE state END,
                     updated_at = ?2
                 WHERE lane_id = ?1",
                params![lid, now],
            )?
        } else {
            conn.execute(
                "UPDATE lanes
                 SET consecutive_transport_errors = 0,
                     circuit_open_until = NULL,
                     state = CASE WHEN state = 'circuit_open' THEN 'idle' ELSE state END,
                     updated_at = ?1",
                params![now],
            )?
        };
        Ok(affected)
    }

    pub fn count_lane_attempts_today(&self, lane_id: &str) -> Result<u32, ResiPoolError> {
        let conn = self.lock()?;
        let day_prefix = Utc::now().format("%Y-%m-%d").to_string() + "%";
        let count: u32 = conn.query_row(
            "SELECT COUNT(*) FROM attempts WHERE lane_id = ?1 AND created_at LIKE ?2",
            params![lane_id, day_prefix],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    pub fn count_global_attempts_today(&self) -> Result<u32, ResiPoolError> {
        let conn = self.lock()?;
        let day_prefix = Utc::now().format("%Y-%m-%d").to_string() + "%";
        let count: u32 = conn.query_row(
            "SELECT COUNT(*) FROM attempts WHERE created_at LIKE ?1",
            params![day_prefix],
            |r| r.get(0),
        )?;
        Ok(count)
    }

    /// Select eligible idle lanes sorted by least attempts used today (rotates 5-10 accounts evenly).
    pub fn pick_idle_lanes_for_screening(
        &self,
        lane_daily_max: u32,
        limit: usize,
    ) -> Result<Vec<String>, ResiPoolError> {
        let lanes = self.list_lanes()?;
        let now = Utc::now();
        let mut eligible: Vec<(u32, String)> = Vec::new();
        for lane in lanes {
            if !lane.enabled {
                continue;
            }
            match lane.state.as_str() {
                "idle" => {}
                "backoff" => {
                    if let Some(until) = lane.backoff_until.as_deref().and_then(crate::db::parse_dt) {
                        if until > now {
                            continue;
                        }
                    }
                }
                "circuit_open" => {
                    if let Some(until) = lane
                        .circuit_open_until
                        .as_deref()
                        .and_then(crate::db::parse_dt)
                    {
                        if until > now {
                            continue;
                        }
                    }
                }
                _ => continue,
            }
            let used = self.count_lane_attempts_today(&lane.lane_id)?;
            if used >= lane_daily_max {
                continue;
            }
            eligible.push((used, lane.lane_id));
        }
        eligible.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(eligible.into_iter().take(limit).map(|(_, id)| id).collect())
    }
}
