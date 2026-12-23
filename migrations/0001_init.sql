PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS lanes (
    lane_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    cred_source TEXT NOT NULL,
    control_proxy TEXT,
    state TEXT NOT NULL DEFAULT 'idle',
    enabled INTEGER NOT NULL DEFAULT 1,
    backoff_until TEXT,
    backoff_level INTEGER NOT NULL DEFAULT 0,
    consecutive_transport_errors INTEGER NOT NULL DEFAULT 0,
    circuit_open_until TEXT,
    last_create_at TEXT,
    last_error TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS providers (
    provider_id TEXT PRIMARY KEY,
    annotated_city TEXT,
    annotated_region TEXT,
    country_code TEXT,
    provider_count INTEGER,
    estimated_bps INTEGER,
    tier INTEGER,
    first_seen_source TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_cooldowns (
    provider_id TEXT PRIMARY KEY REFERENCES providers(provider_id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cooldowns_expires ON provider_cooldowns(expires_at);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lane_id TEXT NOT NULL REFERENCES lanes(lane_id),
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    source_pool TEXT NOT NULL,
    scorer_kind TEXT NOT NULL,
    pre_action TEXT,
    pre_score REAL,
    pre_confidence REAL,
    pre_signal TEXT,
    outcome TEXT NOT NULL,
    fail_stage TEXT,
    error_summary TEXT,
    exit_ip TEXT,
    exit_country TEXT,
    exit_region TEXT,
    exit_city TEXT,
    exit_isp TEXT,
    exit_org TEXT,
    exit_as TEXT,
    exit_proxy INTEGER,
    exit_hosting INTEGER,
    stable_ip INTEGER,
    google_status INTEGER,
    x_status INTEGER,
    speed_bytes INTEGER,
    ttfb_ms INTEGER,
    body_ms INTEGER,
    steady_mb_s REAL,
    post_verdict TEXT,
    post_resi_prob REAL,
    post_score REAL,
    duration_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_created ON attempts(created_at);
CREATE INDEX IF NOT EXISTS idx_attempts_lane_created ON attempts(lane_id, created_at);
CREATE INDEX IF NOT EXISTS idx_attempts_provider ON attempts(provider_id);
CREATE INDEX IF NOT EXISTS idx_attempts_outcome ON attempts(outcome);

CREATE TABLE IF NOT EXISTS pool_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_no INTEGER,
    lane_id TEXT NOT NULL REFERENCES lanes(lane_id),
    provider_id TEXT NOT NULL REFERENCES providers(provider_id),
    origin_attempt_id INTEGER REFERENCES attempts(id),
    proxy_client_id TEXT NOT NULL,
    delivery_kind TEXT NOT NULL,
    proxy_host TEXT NOT NULL,
    proxy_port INTEGER NOT NULL,
    edge_use_tls INTEGER NOT NULL DEFAULT 0,
    edge_http_port INTEGER,
    edge_https_port INTEGER,
    data_route_name TEXT,
    data_proxy_url TEXT,
    auth_token TEXT NOT NULL,
    exit_ip TEXT NOT NULL,
    exit_country TEXT NOT NULL DEFAULT 'United States',
    exit_region TEXT,
    exit_city TEXT,
    exit_isp TEXT,
    exit_org TEXT,
    exit_as TEXT,
    exit_proxy INTEGER NOT NULL DEFAULT 0,
    exit_hosting INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER,
    google_204_ms INTEGER,
    x_200_ms INTEGER,
    steady_mb_s REAL,
    post_verdict TEXT,
    post_resi_prob REAL,
    state TEXT NOT NULL,
    admitted_at TEXT NOT NULL,
    last_probed_at TEXT,
    last_speed_test_at TEXT,
    suspected_since TEXT,
    suspected_reason TEXT,
    slow_speed_strikes INTEGER NOT NULL DEFAULT 0,
    retired_at TEXT,
    retire_reason TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pool_active_lane
    ON pool_nodes(lane_id)
    WHERE state IN ('ready', 'observe', 'suspected_down');
CREATE UNIQUE INDEX IF NOT EXISTS idx_pool_active_slot
    ON pool_nodes(slot_no)
    WHERE slot_no IS NOT NULL AND state IN ('ready', 'suspected_down');
CREATE INDEX IF NOT EXISTS idx_pool_state ON pool_nodes(state);

CREATE TABLE IF NOT EXISTS rule_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    note TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS scorer_usage (
    day_utc TEXT PRIMARY KEY,
    calls INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    fallback_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_history (
    alert_key TEXT PRIMARY KEY,
    last_sent_at TEXT NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0
);
