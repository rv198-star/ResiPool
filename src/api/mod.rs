pub mod handlers;

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header::AUTHORIZATION, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

use crate::config::Config;
use crate::db::Database;
use crate::proxy_gateway::slot_table::SlotTable;
use crate::secret::SecretString;

#[derive(Debug)]
pub enum CoordinatorCommand {
    RetireSlot {
        slot: usize,
        rescreen: bool,
        reply: oneshot::Sender<Result<String, String>>,
    },
    ProbeSlot {
        slot: Option<usize>,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Rescreen {
        lane_id: Option<String>,
        reply: oneshot::Sender<Result<String, String>>,
    },
    ResetCircuit {
        lane_id: Option<String>,
        reply: oneshot::Sender<Result<String, String>>,
    },
}

#[derive(Clone)]
pub struct ApiState {
    pub cfg: Arc<Config>,
    pub db: Database,
    pub slot_table: SlotTable,
    pub cmd_tx: mpsc::Sender<CoordinatorCommand>,
    pub api_token: Option<SecretString>,
}

pub fn build_router(state: ApiState) -> Router {
    let protected = Router::new()
        .route("/api/v1/status", get(handlers::get_status))
        .route("/api/v1/proxies", get(handlers::list_proxies))
        .route("/api/v1/proxies/{slot}", get(handlers::get_proxy_slot))
        .route("/api/v1/proxies/{slot}/retire", post(handlers::retire_slot))
        .route("/api/v1/proxies/{slot}/probe", post(handlers::probe_slot))
        .route("/api/v1/probe", post(handlers::probe_all))
        .route("/api/v1/rescreen", post(handlers::trigger_rescreen))
        .route("/api/v1/circuit/reset", post(handlers::reset_circuit))
        .route("/api/v1/stats", get(handlers::get_stats))
        .route("/api/v1/rules", get(handlers::list_rules).post(handlers::add_rule))
        .layer(middleware::from_fn_with_state(state.clone(), bearer_auth));

    Router::new()
        .route("/healthz", get(handlers::healthz))
        .merge(protected)
        .with_state(state)
}

async fn bearer_auth(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(expected) = &state.api_token {
        let provided = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        if provided != Some(expected.expose()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response();
        }
    }
    next.run(req).await
}
