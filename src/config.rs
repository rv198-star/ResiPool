use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::ResiPoolError;
use crate::secret::SecretString;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub quota: QuotaConfig,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default)]
    pub verify: VerifyConfig,
    #[serde(default)]
    pub data_plane: DataPlaneConfig,
    #[serde(default)]
    pub candidates: CandidatesConfig,
    #[serde(default)]
    pub cooldown_hours: CooldownHoursConfig,
    #[serde(default)]
    pub scorer: ScorerConfig,
    #[serde(default)]
    pub lanes: Vec<LaneConfig>,
    #[serde(default)]
    pub notify: NotifyConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub data_dir: PathBuf,
    pub target_watermark: usize,
    pub standby_slots: usize,
    pub max_observe_nodes: usize,
    pub export_delivery_files: bool,
    pub delivery_dir: PathBuf,
    pub urnetwork_base_url: String,
    pub ip_intel_base_url: String,
    pub enforce_secret_file_permissions: bool,
    /// Optional default control-plane proxy URL (default None = direct connection).
    pub default_control_proxy: Option<String>,
    /// Optional env var holding default control-plane proxy URL.
    pub default_control_proxy_env: Option<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            target_watermark: 3,
            standby_slots: 2,
            max_observe_nodes: 1,
            export_delivery_files: false,
            delivery_dir: PathBuf::from("./data/delivery"),
            urnetwork_base_url: "https://api.bringyour.com".to_string(),
            ip_intel_base_url: "http://ip-api.com".to_string(),
            enforce_secret_file_permissions: true,
            default_control_proxy: None,
            default_control_proxy_env: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub advertise_host: String,
    pub port_base: u16,
    pub auth_user: Option<String>,
    pub auth_pass_env: Option<String>,
    pub upstream_connect_timeout_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1".to_string(),
            advertise_host: "127.0.0.1".to_string(),
            port_base: 18001,
            auth_user: None,
            auth_pass_env: None,
            upstream_connect_timeout_secs: 20,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub bind_addr: String,
    pub port: u16,
    pub token_env: Option<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1".to_string(),
            port: 18080,
            token_env: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct QuotaConfig {
    pub max_concurrent_screening_lanes: usize,
    pub lane_min_create_interval_secs: u64,
    pub lane_create_jitter_secs: u64,
    pub lane_daily_max_attempts: u32,
    pub global_daily_max_attempts: u32,
    pub empty_round_backoff_hours: u64,
    pub empty_round_max_backoff_hours: u64,
    pub rate_limit_backoff_minutes: u64,
    pub lane_stagger_secs: u64,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            max_concurrent_screening_lanes: 3,
            lane_min_create_interval_secs: 60,
            lane_create_jitter_secs: 20,
            lane_daily_max_attempts: 20,
            global_daily_max_attempts: 100,
            empty_round_backoff_hours: 4,
            empty_round_max_backoff_hours: 24,
            rate_limit_backoff_minutes: 60,
            lane_stagger_secs: 20,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    pub consecutive_transport_errors: u32,
    pub cooldown_minutes: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_transport_errors: 5,
            cooldown_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProbeConfig {
    /// Lightweight keepalive interval in seconds (default 300 = 5 minutes).
    pub interval_secs: u64,
    /// Random jitter applied as +/- jitter_secs around `interval_secs` (default 45s).
    pub jitter_secs: u64,
    /// Periodic 4MB speed-test interval in minutes for active `ready` slots only (default 60m).
    pub speed_test_interval_mins: u64,
    /// Random jitter applied as +/- speed_test_jitter_mins around `speed_test_interval_mins` (default 5m).
    pub speed_test_jitter_mins: u64,
    /// Legacy field kept for backward config compatibility; ignored when `interval_secs > 0`.
    pub interval_hours: u64,
    pub jitter_minutes: u64,
    /// Retry delay for `suspected_down` confirmation when no standby replaces it (default 5m).
    pub retry_delay_minutes: u64,
    pub observe_recheck_minutes: u64,
    /// Retention minimum steady speed in bytes/sec for periodic 4MB speed tests (default 375_000 = 3 Mbps).
    pub speed_test_min_bytes_per_sec: u64,
    /// Consecutive slow speed-test failures (after trying alternate routes) before marking `suspected_down (slow)`.
    pub speed_test_fail_strikes: u32,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            jitter_secs: 45,
            speed_test_interval_mins: 60,
            speed_test_jitter_mins: 5,
            interval_hours: 4,
            jitter_minutes: 20,
            retry_delay_minutes: 5,
            observe_recheck_minutes: 30,
            speed_test_min_bytes_per_sec: 375_000, // 3 Mbps retention floor
            speed_test_fail_strikes: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct VerifyConfig {
    pub allowed_countries: Vec<String>,
    pub require_proxy_false: bool,
    pub require_hosting_false: bool,
    pub ip_net_coffee_enabled: bool,
    pub ip_net_coffee_base_url: String,
    pub require_net_coffee_no_proxy: bool,
    pub require_net_coffee_no_vpn: bool,
    pub require_net_coffee_no_tor: bool,
    pub require_net_coffee_no_datacenter: bool,
    pub post_create_wait_secs: u64,
    pub second_exit_wait_secs: u64,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub max_latency_ms: u64,
    pub ipify_url: String,
    pub google_204_url: String,
    pub x_url: String,
    pub speed_test_url: String,
    pub speed_test_timeout_secs: u64,
    pub min_speed_test_bytes: usize,
    pub min_speed_bytes_per_sec: u64,
    pub require_google_204: bool,
    pub require_x_200: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            allowed_countries: vec!["United States".to_string()],
            require_proxy_false: true,
            require_hosting_false: true,
            ip_net_coffee_enabled: true,
            ip_net_coffee_base_url: "https://ip.net.coffee".to_string(),
            require_net_coffee_no_proxy: true,
            require_net_coffee_no_vpn: true,
            require_net_coffee_no_tor: true,
            require_net_coffee_no_datacenter: true,
            post_create_wait_secs: 3,
            second_exit_wait_secs: 4,
            connect_timeout_secs: 25,
            request_timeout_secs: 40,
            max_latency_ms: 5000,
            ipify_url: "https://api.ipify.org?format=json".to_string(),
            google_204_url: "https://www.google.com/generate_204".to_string(),
            x_url: "https://x.com/".to_string(),
            speed_test_url: "https://speed.cloudflare.com/__down?bytes=4000000".to_string(),
            speed_test_timeout_secs: 45,
            min_speed_test_bytes: 2_000_000,
            min_speed_bytes_per_sec: 750_000, // 6 Mbps admission floor
            require_google_204: true,
            require_x_200: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DataPlaneConfig {
    /// Try connecting directly to the URnetwork edge before falling back to relays.
    pub prefer_direct: bool,
    /// Use URnetwork `https_proxy_port` (outer TLS) for direct connections so plaintext CONNECT/SNI is not reset.
    pub direct_use_https_proxy: bool,
    /// Number of stability probe rounds (google_204 + x_200) per route during route selection.
    pub benchmark_rounds: usize,
    /// Direct latency threshold (ms). If direct exceeds this, fall back to benchmarking relays.
    /// 0 means reuse `verify.max_latency_ms`.
    pub direct_max_latency_ms: u64,
    /// Per-request timeout (secs) for fast route probing before speed testing.
    pub probe_timeout_secs: u64,
    /// If true and no `[[data_plane.relays]]` are configured, allow falling back to the lane's `control_proxy`.
    pub fallback_to_control_proxy: bool,
    /// Ordered optional fallback relay pool (empty by default = direct connection).
    pub relays: Vec<RelayConfig>,
}

impl Default for DataPlaneConfig {
    fn default() -> Self {
        Self {
            prefer_direct: true,
            direct_use_https_proxy: true,
            benchmark_rounds: 2,
            direct_max_latency_ms: 3500,
            probe_timeout_secs: 12,
            fallback_to_control_proxy: false,
            relays: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayConfig {
    pub name: String,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub proxy_env: Option<String>,
    #[serde(default)]
    pub use_tls: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CandidatesConfig {
    pub small_city_max_provider_count: u32,
    pub small_city_per_city_limit: usize,
    pub national_fetch_rounds: usize,
    pub national_fetch_count: usize,
    pub bw_sweetspot_min_bps: u64,
    pub bw_sweetspot_max_bps: u64,
    pub bw_low_penalty_bps: u64,
    pub bw_datacenter_penalty_bps: u64,
    pub states: Vec<String>,
}

impl Default for CandidatesConfig {
    fn default() -> Self {
        Self {
            small_city_max_provider_count: 6,
            small_city_per_city_limit: 2,
            national_fetch_rounds: 3,
            national_fetch_count: 100,
            bw_sweetspot_min_bps: 1_000_000,
            bw_sweetspot_max_bps: 15_000_000,
            bw_low_penalty_bps: 750_000,
            bw_datacenter_penalty_bps: 40_000_000,
            states: vec![
                "North Carolina",
                "Florida",
                "Texas",
                "Utah",
                "Colorado",
                "Georgia",
                "Ohio",
                "Michigan",
                "Minnesota",
                "Kansas",
                "Alabama",
                "Pennsylvania",
                "Virginia",
                "Vermont",
                "Maine",
                "Idaho",
                "Montana",
                "Oregon",
                "Arizona",
                "New Mexico",
                "Nevada",
                "Illinois",
                "Missouri",
                "New Jersey",
                "Massachusetts",
                "Washington",
                "California",
                "New York",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CooldownHoursConfig {
    pub hosting_or_proxy: i64,
    pub manual_retire: i64,
    pub too_slow_or_unstable: i64,
    pub no_exit: i64,
}

impl Default for CooldownHoursConfig {
    fn default() -> Self {
        Self {
            hosting_or_proxy: 1440,
            manual_retire: 720,
            too_slow_or_unstable: 168,
            no_exit: 24,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScorerMode {
    Rules,
    Decisions,
}

impl Default for ScorerMode {
    fn default() -> Self {
        Self::Rules
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub enum DecisionDialect {
    #[serde(rename = "openai-ga")]
    OpenAiGa,
    #[serde(rename = "systemone-alpha")]
    SystemOneAlpha,
}

impl Default for DecisionDialect {
    fn default() -> Self {
        Self::OpenAiGa
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScorerConfig {
    pub mode: ScorerMode,
    /// Optional inline Decisions API base URL (overridden by env var if set).
    pub base_url: Option<String>,
    /// Env var name for Decisions API base URL (default: `DECISION_API_BASE_URL`).
    pub base_url_env: String,
    /// Legacy alias for `base_url`; kept empty by default.
    pub default_base_url: String,
    /// Env var name for Decisions API bearer token (default: `DECISION_API_KEY`).
    pub api_key_env: String,
    pub endpoint_path: String,
    pub dialect: DecisionDialect,
    pub timeout_secs: u64,
    pub batch_size: usize,
    pub daily_max_calls: u32,
    pub daily_max_input_tokens: u64,
    pub max_chain_attempts: usize,
    pub skip_confidence_threshold: f64,
    /// Primary Decision model name (single model is sufficient for most deployments).
    pub model: Option<String>,
    /// Env var name for primary Decision model (default: `DECISION_API_MODEL`).
    pub model_env: String,
    /// Optional fallback models tried only if primary fails (also accepts legacy `models` key).
    #[serde(default, alias = "models")]
    pub fallback_models: Vec<String>,
}

impl Default for ScorerConfig {
    fn default() -> Self {
        Self {
            mode: ScorerMode::Rules,
            base_url: None,
            base_url_env: "DECISION_API_BASE_URL".to_string(),
            default_base_url: String::new(),
            api_key_env: "DECISION_API_KEY".to_string(),
            endpoint_path: "/v1/decisions".to_string(),
            dialect: DecisionDialect::OpenAiGa,
            timeout_secs: 20,
            batch_size: 50,
            daily_max_calls: 100,
            daily_max_input_tokens: 2_000_000,
            max_chain_attempts: 3,
            skip_confidence_threshold: 0.75,
            model: None,
            model_env: "DECISION_API_MODEL".to_string(),
            fallback_models: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LaneConfig {
    pub lane_id: String,
    pub label: String,
    pub cred_file: Option<PathBuf>,
    pub api_key_env: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional per-lane control-plane proxy URL (default None = direct).
    #[serde(default)]
    pub control_proxy: Option<String>,
    /// Optional env var name holding this lane's control-plane proxy URL.
    #[serde(default)]
    pub control_proxy_env: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct LaneCredentialFile {
    pub api_key: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedLane {
    pub lane_id: String,
    pub label: String,
    pub cred_source: String,
    pub api_key: SecretString,
    pub enabled: bool,
    pub control_proxy: Option<SecretString>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    pub dedup_minutes: i64,
    pub channels: Vec<NotifyChannelConfig>,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            dedup_minutes: 60,
            channels: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NotifyChannelConfig {
    pub kind: NotifyChannelKind,
    pub url_env: Option<String>,
    pub url: Option<String>,
    pub chat_id: Option<String>,
    pub bot_token_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NotifyChannelKind {
    Webhook,
    Telegram,
    Bark,
    Ntfy,
}

impl Config {
    pub fn load_from_path(path: &Path) -> Result<Self, ResiPoolError> {
        // Load .env if present (silently ignore if absent).
        let _ = dotenvy::dotenv();

        let raw = std::fs::read_to_string(path).map_err(|e| {
            ResiPoolError::Config(format!("failed to read config {}: {e}", path.display()))
        })?;
        let mut cfg: Config = toml::from_str(&raw).map_err(|e| {
            ResiPoolError::Config(format!("invalid TOML in {}: {e}", path.display()))
        })?;
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("RESIPOOL_DATA_DIR") {
            if !v.is_empty() {
                self.general.data_dir = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_TARGET_WATERMARK") {
            if let Ok(n) = v.parse::<usize>() {
                self.general.target_watermark = n;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_STANDBY_SLOTS") {
            if let Ok(n) = v.parse::<usize>() {
                self.general.standby_slots = n;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_PROXY_BIND_ADDR") {
            if !v.is_empty() {
                self.proxy.bind_addr = v;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_PROXY_ADVERTISE_HOST") {
            if !v.is_empty() {
                self.proxy.advertise_host = v;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_PROXY_PORT_BASE") {
            if let Ok(p) = v.parse::<u16>() {
                self.proxy.port_base = p;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_API_BIND_ADDR") {
            if !v.is_empty() {
                self.api.bind_addr = v;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_API_PORT") {
            if let Ok(p) = v.parse::<u16>() {
                self.api.port = p;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_MIN_SPEED_BYTES_PER_SEC") {
            if let Ok(n) = v.parse::<u64>() {
                self.verify.min_speed_bytes_per_sec = n;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_MAX_LATENCY_MS") {
            if let Ok(n) = v.parse::<u64>() {
                self.verify.max_latency_ms = n;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_SCORER_MODE") {
            match v.to_lowercase().as_str() {
                "rules" => self.scorer.mode = ScorerMode::Rules,
                "decisions" => self.scorer.mode = ScorerMode::Decisions,
                _ => {}
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_IP_NET_COFFEE_ENABLED") {
            if let Some(b) = parse_env_bool(&v) {
                self.verify.ip_net_coffee_enabled = b;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_DATA_PLANE_PREFER_DIRECT") {
            if let Some(b) = parse_env_bool(&v) {
                self.data_plane.prefer_direct = b;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_DATA_PLANE_DIRECT_USE_HTTPS_PROXY") {
            if let Some(b) = parse_env_bool(&v) {
                self.data_plane.direct_use_https_proxy = b;
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_DATA_PLANE_BENCHMARK_ROUNDS") {
            if let Ok(n) = v.parse::<usize>() {
                if n >= 1 {
                    self.data_plane.benchmark_rounds = n;
                }
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_DATA_PLANE_DIRECT_MAX_LATENCY_MS") {
            if let Ok(n) = v.parse::<u64>() {
                self.data_plane.direct_max_latency_ms = n;
            }
        }
        // Resolve per-relay proxy_env references before optional full-list env override.
        for relay in &mut self.data_plane.relays {
            if let Some(env_name) = &relay.proxy_env {
                if let Ok(val) = std::env::var(env_name) {
                    if !val.trim().is_empty() {
                        relay.proxy = val.trim().to_string();
                    }
                }
            }
        }
        if let Ok(v) = std::env::var("RESIPOOL_DATA_PLANE_RELAYS") {
            if !v.trim().is_empty() {
                match parse_relays_env(&v) {
                    Ok(relays) => self.data_plane.relays = relays,
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring invalid RESIPOOL_DATA_PLANE_RELAYS");
                    }
                }
            }
        }
    }

    pub fn validate(&self) -> Result<(), ResiPoolError> {
        if self.general.target_watermark == 0 || self.general.target_watermark > 32 {
            return Err(ResiPoolError::Config(
                "general.target_watermark must be between 1 and 32".into(),
            ));
        }
        let max_slot_port = self
            .proxy
            .port_base
            .checked_add(self.general.target_watermark as u16)
            .ok_or_else(|| ResiPoolError::Config("proxy port range overflow".into()))?;
        if self.proxy.port_base == 0 || max_slot_port == 0 {
            return Err(ResiPoolError::Config("invalid proxy.port_base".into()));
        }
        if self.quota.max_concurrent_screening_lanes == 0 {
            return Err(ResiPoolError::Config(
                "quota.max_concurrent_screening_lanes must be >= 1".into(),
            ));
        }
        if self.scorer.batch_size == 0 || self.scorer.batch_size > 130 {
            return Err(ResiPoolError::Config(
                "scorer.batch_size must be between 1 and 130 (<= 400 questions per batch)".into(),
            ));
        }
        if self.data_plane.benchmark_rounds == 0 {
            return Err(ResiPoolError::Config(
                "data_plane.benchmark_rounds must be >= 1".into(),
            ));
        }
        let mut relay_names = std::collections::HashSet::new();
        for relay in &self.data_plane.relays {
            if relay.name.trim().is_empty() || relay.proxy.trim().is_empty() {
                return Err(ResiPoolError::Config(
                    "data_plane.relays entries require non-empty name and proxy".into(),
                ));
            }
            if !relay_names.insert(&relay.name) {
                return Err(ResiPoolError::Config(format!(
                    "duplicate data_plane relay name: {}",
                    relay.name
                )));
            }
        }
        if self.lanes.is_empty() {
            return Err(ResiPoolError::Config(
                "at least one [[lanes]] entry is required".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for lane in &self.lanes {
            if lane.lane_id.trim().is_empty() {
                return Err(ResiPoolError::Config("lane_id cannot be empty".into()));
            }
            if !seen.insert(&lane.lane_id) {
                return Err(ResiPoolError::Config(format!(
                    "duplicate lane_id: {}",
                    lane.lane_id
                )));
            }
            if lane.cred_file.is_none() && lane.api_key_env.is_none() {
                return Err(ResiPoolError::Config(format!(
                    "lane {} must specify cred_file or api_key_env",
                    lane.lane_id
                )));
            }
        }
        Ok(())
    }

    pub fn resolve_lanes(&self) -> Result<Vec<ResolvedLane>, ResiPoolError> {
        let mut out = Vec::with_capacity(self.lanes.len());
        for lane in &self.lanes {
            let (api_key, cred_source) = if let Some(env_name) = &lane.api_key_env {
                match std::env::var(env_name) {
                    Ok(v) if !v.trim().is_empty() => (SecretString::new(v.trim()), format!("env:{env_name}")),
                    _ => {
                        if let Some(path) = &lane.cred_file {
                            load_lane_key_from_file(path, self.general.enforce_secret_file_permissions)?
                        } else {
                            return Err(ResiPoolError::Config(format!(
                                "lane {} missing env var {env_name}",
                                lane.lane_id
                            )));
                        }
                    }
                }
            } else if let Some(path) = &lane.cred_file {
                load_lane_key_from_file(path, self.general.enforce_secret_file_permissions)?
            } else {
                unreachable!("validated")
            };

            if !api_key.expose().starts_with("urn_") {
                tracing::warn!(
                    lane_id = %lane.lane_id,
                    "URnetwork api_key does not start with expected 'urn_' prefix"
                );
            }

            let default_cp = self.resolved_default_control_proxy();
            let lane_cp = lane
                .control_proxy_env
                .as_deref()
                .and_then(|env| std::env::var(env).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    lane.control_proxy
                        .as_deref()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .map(SecretString::new)
                .or(default_cp);

            out.push(ResolvedLane {
                lane_id: lane.lane_id.clone(),
                label: lane.label.clone(),
                cred_source,
                api_key,
                enabled: lane.enabled,
                control_proxy: lane_cp,
            });
        }
        Ok(out)
    }

    pub fn resolved_default_control_proxy(&self) -> Option<SecretString> {
        non_empty_env("RESIPOOL_DEFAULT_CONTROL_PROXY")
            .or_else(|| {
                self.general
                    .default_control_proxy_env
                    .as_deref()
                    .and_then(non_empty_env)
            })
            .or_else(|| {
                self.general
                    .default_control_proxy
                    .as_deref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .map(SecretString::new)
    }

    pub fn resolved_api_token(&self) -> Option<SecretString> {
        self.api
            .token_env
            .as_deref()
            .and_then(|env| std::env::var(env).ok())
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
    }

    pub fn resolved_proxy_auth(&self) -> Option<(String, SecretString)> {
        let user = self.proxy.auth_user.as_ref()?.trim();
        if user.is_empty() {
            return None;
        }
        let pass_env = self.proxy.auth_pass_env.as_deref()?;
        let pass = std::env::var(pass_env).ok()?;
        if pass.is_empty() {
            return None;
        }
        Some((user.to_string(), SecretString::new(pass)))
    }

    pub fn resolved_scorer_base_url(&self) -> Option<String> {
        non_empty_env("RESIPOOL_SCORER_BASE_URL")
            .or_else(|| non_empty_env(&self.scorer.base_url_env))
            .or_else(|| {
                self.scorer
                    .base_url
                    .as_deref()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            })
            .or_else(|| {
                let d = self.scorer.default_base_url.trim();
                if d.is_empty() {
                    None
                } else {
                    Some(d.to_string())
                }
            })
    }

    pub fn resolved_scorer_models(&self) -> Vec<String> {
        let mut out = Vec::new();
        let primary = non_empty_env("RESIPOOL_SCORER_MODEL")
            .or_else(|| non_empty_env(&self.scorer.model_env))
            .or_else(|| {
                self.scorer
                    .model
                    .as_deref()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            });
        if let Some(m) = primary {
            out.push(m);
        }
        for fb in &self.scorer.fallback_models {
            let trimmed = fb.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    pub fn resolved_scorer_api_key(&self) -> Option<SecretString> {
        non_empty_env("RESIPOOL_SCORER_API_KEY")
            .or_else(|| non_empty_env(&self.scorer.api_key_env))
            .map(SecretString::new)
    }

    /// Returns `"decisions"` only when Decisions mode is configured AND all required
    /// parameters (`base_url`, `api_key`, and at least one `model`) are present;
    /// otherwise `"rules"` (matching `ResilientScorer` runtime degradation).
    pub fn effective_scorer_mode(&self) -> &'static str {
        if self.scorer.mode == ScorerMode::Decisions
            && self.resolved_scorer_base_url().is_some()
            && self.resolved_scorer_api_key().is_some()
            && !self.resolved_scorer_models().is_empty()
        {
            "decisions"
        } else {
            "rules"
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.general.data_dir.join("resipool.db")
    }
}

fn load_lane_key_from_file(
    path: &Path,
    enforce_perms: bool,
) -> Result<(SecretString, String), ResiPoolError> {
    if enforce_perms {
        check_file_mode_0600(path)?;
    }
    let raw = std::fs::read_to_string(path).map_err(|e| {
        ResiPoolError::Config(format!("failed to read lane credential {}: {e}", path.display()))
    })?;
    let parsed: LaneCredentialFile = serde_json::from_str(&raw).map_err(|e| {
        ResiPoolError::Config(format!(
            "invalid JSON in lane credential {}: {e}",
            path.display()
        ))
    })?;
    if parsed.api_key.trim().is_empty() {
        return Err(ResiPoolError::Config(format!(
            "empty api_key in {}",
            path.display()
        )));
    }
    Ok((
        SecretString::new(parsed.api_key.trim()),
        format!("file:{}", path.display()),
    ))
}

#[cfg(unix)]
pub fn check_file_mode_0600(path: &Path) -> Result<(), ResiPoolError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| {
        ResiPoolError::Config(format!("cannot stat secret file {}: {e}", path.display()))
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(ResiPoolError::Config(format!(
            "secret file {} has insecure permissions {:04o}; expected 0600",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_file_mode_0600(_path: &Path) -> Result<(), ResiPoolError> {
    Ok(())
}

fn non_empty_env(name: &str) -> Option<String> {
    if name.trim().is_empty() {
        return None;
    }
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Parses `RESIPOOL_DATA_PLANE_RELAYS` from either:
/// - JSON array: `[{"name":"relay-a","proxy":"http://host:port","use_tls":false}]`
/// - Comma-separated pairs or URLs: `relay-a=http://host:port,http://host2:port2`
pub fn parse_relays_env(raw: &str) -> Result<Vec<RelayConfig>, ResiPoolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let mut list: Vec<RelayConfig> = serde_json::from_str(trimmed).map_err(|e| {
            ResiPoolError::Config(format!("invalid JSON in RESIPOOL_DATA_PLANE_RELAYS: {e}"))
        })?;
        for relay in &mut list {
            if let Some(env_name) = &relay.proxy_env {
                if let Ok(val) = std::env::var(env_name) {
                    if !val.trim().is_empty() {
                        relay.proxy = val.trim().to_string();
                    }
                }
            }
        }
        return Ok(list);
    }

    let mut out = Vec::new();
    for (idx, item) in trimmed.split(',').enumerate() {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        let (name, proxy) = if let Some((lhs, rhs)) = entry.split_once('=') {
            if lhs.contains("://") {
                (format!("relay-{}", idx + 1), entry.to_string())
            } else {
                (lhs.trim().to_string(), rhs.trim().to_string())
            }
        } else {
            (format!("relay-{}", idx + 1), entry.to_string())
        };
        if name.is_empty() || proxy.is_empty() {
            return Err(ResiPoolError::Config(format!(
                "invalid relay entry in RESIPOOL_DATA_PLANE_RELAYS: {entry}"
            )));
        }
        out.push(RelayConfig {
            name,
            proxy,
            proxy_env: None,
            use_tls: false,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_insecure_credential_file_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("lane-1.json");
        std::fs::write(&cred, r#"{"api_key":"urn_test_1234567890"}"#).unwrap();
        std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o644)).unwrap();

        let err = check_file_mode_0600(&cred).unwrap_err();
        assert!(err.to_string().contains("insecure permissions"));

        std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_file_mode_0600(&cred).is_ok());
    }

    #[test]
    fn parses_example_config() {
        let raw = include_str!("../config/config.example.toml");
        let cfg: Config = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.general.target_watermark, 3);
        assert_eq!(cfg.verify.min_speed_bytes_per_sec, 750_000);
        assert_eq!(cfg.proxy.port_base, 18001);
        assert_eq!(cfg.api.port, 18080);
    }

    #[test]
    fn parses_relays_from_env_formats() {
        let csv = parse_relays_env(
            "relay-a=http://127.0.0.1:10801, http://127.0.0.1:10802",
        )
        .unwrap();
        assert_eq!(csv.len(), 2);
        assert_eq!(csv[0].name, "relay-a");
        assert_eq!(csv[0].proxy, "http://127.0.0.1:10801");
        assert_eq!(csv[1].name, "relay-2");
        assert_eq!(csv[1].proxy, "http://127.0.0.1:10802");

        let json_list = parse_relays_env(
            r#"[{"name":"us-1","proxy":"socks5h://127.0.0.1:1080","use_tls":true}]"#,
        )
        .unwrap();
        assert_eq!(json_list.len(), 1);
        assert_eq!(json_list[0].name, "us-1");
        assert!(json_list[0].use_tls);
    }

    #[test]
    fn scorer_resolves_single_model_without_hardcoded_defaults() {
        let mut cfg: Config = toml::from_str(include_str!("../config/config.example.toml")).unwrap();
        cfg.scorer.base_url_env = "TEST_SCORER_BASE_URL_A".into();
        cfg.scorer.api_key_env = "TEST_SCORER_API_KEY_A".into();
        cfg.scorer.model_env = "TEST_SCORER_MODEL_A".into();

        assert_eq!(cfg.scorer.mode, ScorerMode::Rules);
        assert_eq!(cfg.effective_scorer_mode(), "rules");
        assert!(cfg.resolved_scorer_models().is_empty());
        assert!(cfg.resolved_scorer_base_url().is_none());

        // Configured as decisions without API key degrades effective_scorer_mode to "rules"
        cfg.scorer.mode = ScorerMode::Decisions;
        cfg.scorer.base_url = Some("https://decisions.example.com".into());
        cfg.scorer.model = Some("my-decision-model".into());
        assert_eq!(cfg.effective_scorer_mode(), "rules");

        std::env::set_var("TEST_SCORER_API_KEY_A", "sk-test-a");
        assert_eq!(cfg.effective_scorer_mode(), "decisions");

        // Explicit RESIPOOL_SCORER_* overrides take precedence over *_env
        std::env::set_var("TEST_SCORER_MODEL_A", "from-dotenv-model");
        std::env::set_var("RESIPOOL_SCORER_MODEL", "from-cli-override-model");
        assert_eq!(
            cfg.resolved_scorer_models(),
            vec!["from-cli-override-model"]
        );
        std::env::remove_var("RESIPOOL_SCORER_MODEL");
        std::env::remove_var("TEST_SCORER_MODEL_A");
        std::env::remove_var("TEST_SCORER_API_KEY_A");
    }
}
