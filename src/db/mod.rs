pub mod repo_alerts;
pub mod repo_lanes;
pub mod repo_pool;
pub mod repo_providers;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::Serialize;

use crate::error::ResiPoolError;
use crate::secret::SecretString;

const INIT_SQL: &str = include_str!("../../migrations/0001_init.sql");

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, ResiPoolError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        configure_connection(&conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, ResiPoolError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Connection>, ResiPoolError> {
        self.conn
            .lock()
            .map_err(|e| ResiPoolError::Internal(format!("db mutex poisoned: {e}")))
    }
}

fn configure_connection(conn: &Connection) -> Result<(), ResiPoolError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    conn.execute_batch(INIT_SQL)?;
    ensure_pool_node_route_columns(conn)?;
    Ok(())
}

fn ensure_pool_node_route_columns(conn: &Connection) -> Result<(), ResiPoolError> {
    let mut stmt = conn.prepare("PRAGMA table_info(pool_nodes)")?;
    let cols: std::collections::HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<_, _>>()?;
    drop(stmt);

    let additions = [
        ("edge_use_tls", "INTEGER NOT NULL DEFAULT 0"),
        ("edge_http_port", "INTEGER"),
        ("edge_https_port", "INTEGER"),
        ("data_route_name", "TEXT"),
        ("data_proxy_url", "TEXT"),
        ("last_speed_test_at", "TEXT"),
        ("suspected_reason", "TEXT"),
        ("slow_speed_strikes", "INTEGER NOT NULL DEFAULT 0"),
    ];
    for (name, spec) in additions {
        if !cols.contains(name) {
            conn.execute(&format!("ALTER TABLE pool_nodes ADD COLUMN {name} {spec}"), [])?;
        }
    }
    Ok(())
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

pub fn format_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339()
}

pub fn parse_dt(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

#[derive(Debug, Clone, Serialize)]
pub struct LaneRecord {
    pub lane_id: String,
    pub label: String,
    pub cred_source: String,
    pub has_control_proxy: bool,
    pub state: String,
    pub enabled: bool,
    pub backoff_until: Option<String>,
    pub backoff_level: i64,
    pub consecutive_transport_errors: u32,
    pub circuit_open_until: Option<String>,
    pub last_create_at: Option<String>,
    pub last_error: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ProviderUpsert {
    pub provider_id: String,
    pub annotated_city: Option<String>,
    pub annotated_region: Option<String>,
    pub country_code: Option<String>,
    pub provider_count: Option<u32>,
    pub estimated_bps: Option<u64>,
    pub tier: Option<i64>,
    pub source_pool: String,
}

#[derive(Debug, Clone)]
pub struct NewAttempt {
    pub lane_id: String,
    pub provider_id: String,
    pub source_pool: String,
    pub scorer_kind: String,
    pub pre_action: Option<String>,
    pub pre_score: Option<f64>,
    pub pre_confidence: Option<f64>,
    pub pre_signal: Option<String>,
    pub outcome: String,
    pub fail_stage: Option<String>,
    pub error_summary: Option<String>,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub exit_region: Option<String>,
    pub exit_city: Option<String>,
    pub exit_isp: Option<String>,
    pub exit_org: Option<String>,
    pub exit_as: Option<String>,
    pub exit_proxy: Option<bool>,
    pub exit_hosting: Option<bool>,
    pub stable_ip: Option<bool>,
    pub google_status: Option<u16>,
    pub x_status: Option<u16>,
    pub speed_bytes: Option<usize>,
    pub ttfb_ms: Option<u64>,
    pub body_ms: Option<u64>,
    pub steady_mb_s: Option<f64>,
    pub post_verdict: Option<String>,
    pub post_resi_prob: Option<f64>,
    pub post_score: Option<f64>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct NewPoolNode {
    pub lane_id: String,
    pub provider_id: String,
    pub origin_attempt_id: Option<i64>,
    pub proxy_client_id: String,
    pub delivery_kind: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub edge_use_tls: bool,
    pub edge_http_port: Option<u16>,
    pub edge_https_port: Option<u16>,
    pub data_route_name: Option<String>,
    pub data_proxy_url: Option<SecretString>,
    pub auth_token: SecretString,
    pub exit_ip: String,
    pub exit_country: String,
    pub exit_region: Option<String>,
    pub exit_city: Option<String>,
    pub exit_isp: Option<String>,
    pub exit_org: Option<String>,
    pub exit_as: Option<String>,
    pub exit_proxy: bool,
    pub exit_hosting: bool,
    pub latency_ms: Option<u64>,
    pub google_204_ms: Option<u64>,
    pub x_200_ms: Option<u64>,
    pub steady_mb_s: Option<f64>,
    pub post_verdict: Option<String>,
    pub post_resi_prob: Option<f64>,
    pub state: String, // "ready" | "observe"
}

#[derive(Debug, Clone)]
pub struct PoolNodeRecord {
    pub id: i64,
    pub slot_no: Option<usize>,
    pub lane_id: String,
    pub provider_id: String,
    pub origin_attempt_id: Option<i64>,
    pub proxy_client_id: String,
    pub delivery_kind: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub edge_use_tls: bool,
    pub edge_http_port: Option<u16>,
    pub edge_https_port: Option<u16>,
    pub data_route_name: Option<String>,
    pub data_proxy_url: Option<SecretString>,
    pub auth_token: SecretString,
    pub exit_ip: String,
    pub exit_country: String,
    pub exit_region: Option<String>,
    pub exit_city: Option<String>,
    pub exit_isp: Option<String>,
    pub exit_org: Option<String>,
    pub exit_as: Option<String>,
    pub exit_proxy: bool,
    pub exit_hosting: bool,
    pub latency_ms: Option<u64>,
    pub google_204_ms: Option<u64>,
    pub x_200_ms: Option<u64>,
    pub steady_mb_s: Option<f64>,
    pub post_verdict: Option<String>,
    pub post_resi_prob: Option<f64>,
    pub state: String,
    pub admitted_at: String,
    pub last_probed_at: Option<String>,
    pub last_speed_test_at: Option<String>,
    pub suspected_since: Option<String>,
    pub suspected_reason: Option<String>,
    pub slow_speed_strikes: u32,
    pub retired_at: Option<String>,
    pub retire_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleEntry {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub source: String,
    pub note: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScorerUsageRecord {
    pub day_utc: String,
    pub calls: u32,
    pub input_tokens: u64,
    pub fallback_count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CityHitRate {
    pub city: String,
    pub region: String,
    pub total: u32,
    pub residential_hits: u32,
    pub hosting_hits: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownItem {
    pub key: String,
    pub total: u32,
    pub kept: u32,
    pub avg_mb_s: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabelStatsSummary {
    pub days: u32,
    pub total_attempts: u32,
    pub total_kept: u32,
    pub hit_rate: f64,
    pub by_outcome: Vec<BreakdownItem>,
    pub by_scorer: Vec<BreakdownItem>,
    pub by_source: Vec<BreakdownItem>,
}
