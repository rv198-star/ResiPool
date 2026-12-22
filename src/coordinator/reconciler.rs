use std::collections::{HashMap, HashSet};

use crate::db::Database;
use crate::error::UrNetworkError;
use crate::notify::{AlertEvent, AlertSeverity, NotifierManager};
use crate::urnetwork::client::UrNetworkClient;

#[derive(Debug, Default)]
pub struct ReconcileReport {
    pub preserved_nodes: usize,
    pub deactivated_missing: usize,
    pub cleaned_orphans: usize,
    pub auth_failed_lanes: usize,
}

/// Reconciles remote active proxies (`GET /network/proxies`) with local SQLite state on boot:
/// - Preserves nodes whose `proxy_client_id` still exists remotely;
/// - Marks DB nodes whose remote proxy disappeared as `dead`;
/// - Removes unknown orphan proxies so the 1-active-proxy free-tier slot is never stuck.
pub async fn reconcile_all_lanes(
    db: &Database,
    clients: &HashMap<String, UrNetworkClient>,
    notifier: &NotifierManager,
) -> ReconcileReport {
    let mut report = ReconcileReport::default();
    let lanes = db.list_lanes().unwrap_or_default();

    for lane in lanes {
        if !lane.enabled {
            continue;
        }
        let Some(client) = clients.get(&lane.lane_id) else {
            continue;
        };

        let remote_ids: HashSet<String> = match client.list_proxies().await {
            Ok(resp) => resp.clients.into_iter().map(|c| c.client_id).collect(),
            Err(UrNetworkError::AuthFailed { status, message }) => {
                tracing::error!(lane_id = %lane.lane_id, status, "lane auth failed during startup reconcile");
                let _ = db.set_lane_state(&lane.lane_id, "disabled", Some(&message));
                report.auth_failed_lanes += 1;
                notifier
                    .notify(AlertEvent {
                        key: format!("lane_auth_failed:{}", lane.lane_id),
                        severity: AlertSeverity::Critical,
                        title: format!("Lane {} authentication failed", lane.label),
                        body: format!(
                            "Lane {} ({}) returned HTTP {} on startup reconcile and has been disabled.",
                            lane.lane_id, lane.label, status
                        ),
                    })
                    .await;
                continue;
            }
            Err(e) => {
                tracing::warn!(lane_id = %lane.lane_id, error = %e, "reconcile skipped due to transient API error");
                continue;
            }
        };

        let local_active = db.get_active_node_by_lane(&lane.lane_id).ok().flatten();
        let mut expected_remote_id: Option<String> = None;

        if let Some(node) = local_active {
            if remote_ids.contains(&node.proxy_client_id) {
                expected_remote_id = Some(node.proxy_client_id.clone());
                let lane_state = match node.state.as_str() {
                    "observe" => "observing",
                    "standby" => "standby",
                    _ => "holding",
                };
                let _ = db.set_lane_state(&lane.lane_id, lane_state, None);
                report.preserved_nodes += 1;
            } else {
                tracing::info!(
                    lane_id = %lane.lane_id,
                    node_id = node.id,
                    proxy_client_id = %node.proxy_client_id,
                    "local active node missing on remote; marking dead"
                );
                let _ = db.deactivate_pool_node(node.id, "dead", "remote_missing_on_boot");
                report.deactivated_missing += 1;
            }
        } else if matches!(lane.state.as_str(), "holding" | "observing" | "screening" | "standby") {
            let _ = db.set_lane_state(&lane.lane_id, "idle", None);
        }

        // Remove any unknown orphan proxies on this account
        for rid in remote_ids {
            if expected_remote_id.as_deref() == Some(rid.as_str()) {
                continue;
            }
            tracing::info!(
                lane_id = %lane.lane_id,
                orphan_client_id = %rid,
                "removing orphan remote proxy on startup reconcile"
            );
            if let Err(e) = client.remove_client(&rid).await {
                tracing::warn!(
                    lane_id = %lane.lane_id,
                    orphan_client_id = %rid,
                    error = %e,
                    "failed removing orphan proxy"
                );
            } else {
                report.cleaned_orphans += 1;
            }
        }
    }

    report
}
