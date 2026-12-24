use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::oneshot;

use crate::api::{ApiState, CoordinatorCommand};
use crate::proxy_gateway::slot_table::SlotEntry;

#[derive(Debug, Serialize)]
pub struct HealthzResponse {
    pub ok: bool,
    pub ready_count: usize,
    pub target_watermark: usize,
}

#[derive(Debug, Serialize)]
pub struct LocationDto {
    pub country: String,
    pub region: Option<String>,
    pub city: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PurityDto {
    pub proxy: bool,
    pub hosting: bool,
    pub post_verdict: Option<String>,
    pub post_resi_prob: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct MetricsDto {
    pub latency_ms: Option<u64>,
    pub google_204_ms: Option<u64>,
    pub x_200_ms: Option<u64>,
    pub bandwidth_mbps: Option<f64>,
    pub bandwidth_mb_s: Option<f64>,
}

/// Public representation of a local proxy slot. NEVER contains upstream `api_key` or `auth_token`.
#[derive(Debug, Serialize)]
pub struct ProxySlotDto {
    pub slot: usize,
    pub port: u16,
    pub protocols: Vec<&'static str>,
    pub http_proxy: String,
    pub socks5_proxy: String,
    pub state: String,
    pub lane_id: Option<String>,
    pub data_route: Option<String>,
    pub edge_tls: Option<bool>,
    pub exit_ip: Option<String>,
    pub location: Option<LocationDto>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub purity: Option<PurityDto>,
    pub metrics: Option<MetricsDto>,
    pub admitted_at: Option<String>,
    pub last_probed_at: Option<String>,
    pub last_speed_test_at: Option<String>,
    pub suspected_reason: Option<String>,
    pub slow_speed_strikes: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct StandbyNodeDto {
    pub lane_id: String,
    pub data_route: Option<String>,
    pub edge_tls: bool,
    pub exit_ip: String,
    pub location: LocationDto,
    pub isp: Option<String>,
    pub latency_ms: Option<u64>,
    pub bandwidth_mbps: Option<f64>,
    pub admitted_at: String,
    pub last_probed_at: Option<String>,
    pub suspected: bool,
}

#[derive(Debug, Serialize)]
pub struct ProxiesListResponse {
    pub target_watermark: usize,
    pub ready_count: usize,
    pub standby_slots: usize,
    pub standby_count: usize,
    pub proxy_advertise_host: String,
    pub slots: Vec<ProxySlotDto>,
    pub standby: Vec<StandbyNodeDto>,
}

fn build_slot_dto(
    advertise_host: &str,
    slot: usize,
    port: u16,
    entry: Option<&SlotEntry>,
) -> ProxySlotDto {
    let http_proxy = format!("http://{advertise_host}:{port}");
    let socks5_proxy = format!("socks5h://{advertise_host}:{port}");

    if let Some(e) = entry {
        let bw_mb_s = e.steady_mb_s.map(|v| (v * 100.0).round() / 100.0);
        let bw_mbps = e.steady_mb_s.map(|v| (v * 8.0 * 100.0).round() / 100.0);
        ProxySlotDto {
            slot,
            port,
            protocols: vec!["http", "socks5"],
            http_proxy,
            socks5_proxy,
            state: e.state.clone(),
            lane_id: Some(e.lane_id.clone()),
            data_route: e.data_route_name.clone(),
            edge_tls: Some(e.edge_use_tls),
            exit_ip: Some(e.exit_ip.clone()),
            location: Some(LocationDto {
                country: e.exit_country.clone(),
                region: e.exit_region.clone(),
                city: e.exit_city.clone(),
            }),
            isp: e.exit_isp.clone(),
            org: e.exit_org.clone(),
            asn: e.exit_as.clone(),
            purity: Some(PurityDto {
                proxy: e.exit_proxy,
                hosting: e.exit_hosting,
                post_verdict: e.post_verdict.clone(),
                post_resi_prob: e.post_resi_prob,
            }),
            metrics: Some(MetricsDto {
                latency_ms: e.latency_ms,
                google_204_ms: e.google_204_ms,
                x_200_ms: e.x_200_ms,
                bandwidth_mbps: bw_mbps,
                bandwidth_mb_s: bw_mb_s,
            }),
            admitted_at: Some(e.admitted_at.clone()),
            last_probed_at: e.last_probed_at.clone(),
            last_speed_test_at: e.last_speed_test_at.clone(),
            suspected_reason: e.suspected_reason.clone(),
            slow_speed_strikes: Some(e.slow_speed_strikes),
        }
    } else {
        ProxySlotDto {
            slot,
            port,
            protocols: vec!["http", "socks5"],
            http_proxy,
            socks5_proxy,
            state: "rebuilding".to_string(),
            lane_id: None,
            data_route: None,
            edge_tls: None,
            exit_ip: None,
            location: None,
            isp: None,
            org: None,
            asn: None,
            purity: None,
            metrics: None,
            admitted_at: None,
            last_probed_at: None,
            last_speed_test_at: None,
            suspected_reason: None,
            slow_speed_strikes: None,
        }
    }
}

pub async fn healthz(State(state): State<ApiState>) -> impl IntoResponse {
    Json(HealthzResponse {
        ok: true,
        ready_count: state.slot_table.ready_count(),
        target_watermark: state.slot_table.target_watermark(),
    })
}

pub async fn list_proxies(State(state): State<ApiState>) -> impl IntoResponse {
    let snap = state.slot_table.snapshot();
    let ready_count = state.slot_table.ready_count();
    let slots = snap
        .into_iter()
        .map(|(slot, port, entry)| {
            build_slot_dto(&state.cfg.proxy.advertise_host, slot, port, entry.as_ref())
        })
        .collect();
    let standby_rows = state.db.list_standby_nodes().unwrap_or_default();
    let standby: Vec<StandbyNodeDto> = standby_rows
        .into_iter()
        .map(|n| StandbyNodeDto {
            lane_id: n.lane_id,
            data_route: n.data_route_name,
            edge_tls: n.edge_use_tls,
            exit_ip: n.exit_ip,
            location: LocationDto {
                country: n.exit_country,
                region: n.exit_region,
                city: n.exit_city,
            },
            isp: n.exit_isp,
            latency_ms: n.latency_ms,
            bandwidth_mbps: n.steady_mb_s.map(|v| (v * 8.0 * 100.0).round() / 100.0),
            admitted_at: n.admitted_at,
            last_probed_at: n.last_probed_at,
            suspected: n.suspected_since.is_some(),
        })
        .collect();
    Json(ProxiesListResponse {
        target_watermark: state.slot_table.target_watermark(),
        ready_count,
        standby_slots: state.cfg.general.standby_slots,
        standby_count: standby.len(),
        proxy_advertise_host: state.cfg.proxy.advertise_host.clone(),
        slots,
        standby,
    })
}

pub async fn get_proxy_slot(
    State(state): State<ApiState>,
    Path(slot): Path<usize>,
) -> impl IntoResponse {
    if slot == 0 || slot > state.slot_table.target_watermark() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("invalid slot {slot}")})),
        )
            .into_response();
    }
    let port = state.slot_table.port_for_slot(slot);
    let entry = state.slot_table.get(slot);
    let dto = build_slot_dto(&state.cfg.proxy.advertise_host, slot, port, entry.as_ref());
    (StatusCode::OK, Json(dto)).into_response()
}

pub async fn get_status(State(state): State<ApiState>) -> impl IntoResponse {
    let lanes = state.db.list_lanes().unwrap_or_default();
    let global_used = state.db.count_global_attempts_today().unwrap_or(0);
    let scorer_usage = state.db.get_scorer_usage_today().ok();
    let observe_count = state.db.count_observe_nodes().unwrap_or(0);
    let standby_count = state.db.count_standby_nodes().unwrap_or(0);
    let suspected_down_count = state.db.count_suspected_down_nodes().unwrap_or(0);

    let lane_views: Vec<_> = lanes
        .into_iter()
        .map(|l| {
            let today_used = state.db.count_lane_attempts_today(&l.lane_id).unwrap_or(0);
            json!({
                "lane_id": l.lane_id,
                "label": l.label,
                "state": l.state,
                "enabled": l.enabled,
                "has_control_proxy": l.has_control_proxy,
                "attempts_today": today_used,
                "daily_limit": state.cfg.quota.lane_daily_max_attempts,
                "backoff_until": l.backoff_until,
                "consecutive_transport_errors": l.consecutive_transport_errors,
                "circuit_open_until": l.circuit_open_until,
                "last_create_at": l.last_create_at,
                "last_error": l.last_error,
            })
        })
        .collect();

    Json(json!({
        "target_watermark": state.slot_table.target_watermark(),
        "ready_count": state.slot_table.ready_count(),
        "standby_slots": state.cfg.general.standby_slots,
        "standby_count": standby_count,
        "suspected_down_count": suspected_down_count,
        "observe_count": observe_count,
        "probe_interval_secs": state.cfg.probe.interval_secs,
        "probe_jitter_secs": state.cfg.probe.jitter_secs,
        "speed_test_interval_mins": state.cfg.probe.speed_test_interval_mins,
        "speed_test_jitter_mins": state.cfg.probe.speed_test_jitter_mins,
        "global_attempts_today": global_used,
        "global_daily_limit": state.cfg.quota.global_daily_max_attempts,
        "scorer_mode": state.cfg.effective_scorer_mode(),
        "scorer_configured_mode": format!("{:?}", state.cfg.scorer.mode).to_lowercase(),
        "scorer_usage": scorer_usage,
        "lanes": lane_views,
    }))
}

#[derive(Debug, Deserialize)]
pub struct RetireQuery {
    #[serde(default = "default_true")]
    pub rescreen: bool,
}

fn default_true() -> bool {
    true
}

pub async fn retire_slot(
    State(state): State<ApiState>,
    Path(slot): Path<usize>,
    Query(q): Query<RetireQuery>,
) -> impl IntoResponse {
    if slot == 0 || slot > state.slot_table.target_watermark() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("invalid slot {slot}")})),
        )
            .into_response();
    }
    let (tx, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(CoordinatorCommand::RetireSlot {
            slot,
            rescreen: q.rescreen,
            reply: tx,
        })
        .await
        .is_err()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "coordinator unavailable"})),
        )
            .into_response();
    }
    match rx.await {
        Ok(Ok(msg)) => (StatusCode::OK, Json(json!({"ok": true, "message": msg}))).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": err}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "coordinator dropped reply"})),
        )
            .into_response(),
    }
}

pub async fn probe_slot(
    State(state): State<ApiState>,
    Path(slot): Path<usize>,
) -> impl IntoResponse {
    if slot == 0 || slot > state.slot_table.target_watermark() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("invalid slot {slot}")})),
        )
            .into_response();
    }
    let (tx, rx) = oneshot::channel();
    let _ = state
        .cmd_tx
        .send(CoordinatorCommand::ProbeSlot {
            slot: Some(slot),
            reply: tx,
        })
        .await;
    match rx.await {
        Ok(Ok(msg)) => (StatusCode::OK, Json(json!({"ok": true, "message": msg}))).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": err}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "coordinator dropped reply"})),
        )
            .into_response(),
    }
}

pub async fn probe_all(State(state): State<ApiState>) -> impl IntoResponse {
    let (tx, rx) = oneshot::channel();
    let _ = state
        .cmd_tx
        .send(CoordinatorCommand::ProbeSlot {
            slot: None,
            reply: tx,
        })
        .await;
    match rx.await {
        Ok(Ok(msg)) => (StatusCode::OK, Json(json!({"ok": true, "message": msg}))).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": err}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "coordinator dropped reply"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct LaneQuery {
    pub lane_id: Option<String>,
}

pub async fn trigger_rescreen(
    State(state): State<ApiState>,
    Query(q): Query<LaneQuery>,
) -> impl IntoResponse {
    let (tx, rx) = oneshot::channel();
    let _ = state
        .cmd_tx
        .send(CoordinatorCommand::Rescreen {
            lane_id: q.lane_id,
            reply: tx,
        })
        .await;
    match rx.await {
        Ok(Ok(msg)) => (StatusCode::OK, Json(json!({"ok": true, "message": msg}))).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": err}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "coordinator dropped reply"})),
        )
            .into_response(),
    }
}

pub async fn reset_circuit(
    State(state): State<ApiState>,
    Query(q): Query<LaneQuery>,
) -> impl IntoResponse {
    let (tx, rx) = oneshot::channel();
    let _ = state
        .cmd_tx
        .send(CoordinatorCommand::ResetCircuit {
            lane_id: q.lane_id,
            reply: tx,
        })
        .await;
    match rx.await {
        Ok(Ok(msg)) => (StatusCode::OK, Json(json!({"ok": true, "message": msg}))).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": err}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok": false, "error": "coordinator dropped reply"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    #[serde(default = "default_days")]
    pub days: u32,
}

fn default_days() -> u32 {
    30
}

pub async fn get_stats(
    State(state): State<ApiState>,
    Query(q): Query<StatsQuery>,
) -> impl IntoResponse {
    match state.db.label_stats_summary(q.days.clamp(1, 365)) {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub async fn list_rules(State(state): State<ApiState>) -> impl IntoResponse {
    match state.db.list_rules(false) {
        Ok(rules) => (StatusCode::OK, Json(json!({"rules": rules}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct AddRuleBody {
    pub kind: String,
    pub value: String,
    pub note: Option<String>,
}

pub async fn add_rule(
    State(state): State<ApiState>,
    Json(body): Json<AddRuleBody>,
) -> impl IntoResponse {
    let valid_kind = matches!(
        body.kind.as_str(),
        "dc_city" | "hosting_keyword" | "hosting_asn" | "resi_allow_isp" | "resi_allow_asn"
    );
    if !valid_kind || body.value.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid kind or empty value"})),
        )
            .into_response();
    }
    match state
        .db
        .add_rule(&body.kind, &body.value, "manual", body.note.as_deref())
    {
        Ok(()) => (StatusCode::CREATED, Json(json!({"ok": true}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}
