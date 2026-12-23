use std::sync::{Arc, RwLock};

use crate::db::{Database, PoolNodeRecord};
use crate::urnetwork::tunnel::UpstreamProxySpec;

#[derive(Debug, Clone)]
pub struct SlotEntry {
    pub slot: usize,
    pub port: u16,
    pub node_id: i64,
    pub lane_id: String,
    pub state: String,
    pub data_route_name: Option<String>,
    pub edge_use_tls: bool,
    pub upstream: UpstreamProxySpec,
    pub exit_ip: String,
    pub exit_country: String,
    pub exit_region: Option<String>,
    pub exit_city: Option<String>,
    pub exit_isp: Option<String>,
    pub exit_org: Option<String>,
    pub exit_as: Option<String>,
    pub exit_proxy: bool,
    pub exit_hosting: bool,
    pub post_verdict: Option<String>,
    pub post_resi_prob: Option<f64>,
    pub latency_ms: Option<u64>,
    pub google_204_ms: Option<u64>,
    pub x_200_ms: Option<u64>,
    pub steady_mb_s: Option<f64>,
    pub admitted_at: String,
    pub last_probed_at: Option<String>,
    pub last_speed_test_at: Option<String>,
    pub suspected_reason: Option<String>,
    pub slow_speed_strikes: u32,
}

impl SlotEntry {
    pub fn from_pool_node(
        node: &PoolNodeRecord,
        slot: usize,
        port: u16,
    ) -> Self {
        Self {
            slot,
            port,
            node_id: node.id,
            lane_id: node.lane_id.clone(),
            state: node.state.clone(),
            data_route_name: node.data_route_name.clone(),
            edge_use_tls: node.edge_use_tls,
            upstream: UpstreamProxySpec {
                proxy_host: node.proxy_host.clone(),
                proxy_port: node.proxy_port,
                use_tls: node.edge_use_tls,
                auth_token: node.auth_token.clone(),
                data_proxy: node.data_proxy_url.clone(),
            },
            exit_ip: node.exit_ip.clone(),
            exit_country: node.exit_country.clone(),
            exit_region: node.exit_region.clone(),
            exit_city: node.exit_city.clone(),
            exit_isp: node.exit_isp.clone(),
            exit_org: node.exit_org.clone(),
            exit_as: node.exit_as.clone(),
            exit_proxy: node.exit_proxy,
            exit_hosting: node.exit_hosting,
            post_verdict: node.post_verdict.clone(),
            post_resi_prob: node.post_resi_prob,
            latency_ms: node.latency_ms,
            google_204_ms: node.google_204_ms,
            x_200_ms: node.x_200_ms,
            steady_mb_s: node.steady_mb_s,
            admitted_at: node.admitted_at.clone(),
            last_probed_at: node.last_probed_at.clone(),
            last_speed_test_at: node.last_speed_test_at.clone(),
            suspected_reason: node.suspected_reason.clone(),
            slow_speed_strikes: node.slow_speed_strikes,
        }
    }
}

#[derive(Clone)]
pub struct SlotTable {
    port_base: u16,
    target_watermark: usize,
    slots: Arc<RwLock<Vec<Option<SlotEntry>>>>,
}

impl SlotTable {
    pub fn new(target_watermark: usize, port_base: u16) -> Self {
        Self {
            port_base,
            target_watermark,
            slots: Arc::new(RwLock::new(vec![None; target_watermark])),
        }
    }

    pub fn target_watermark(&self) -> usize {
        self.target_watermark
    }

    pub fn port_for_slot(&self, slot: usize) -> u16 {
        self.port_base.saturating_add((slot.saturating_sub(1)) as u16)
    }

    pub fn get(&self, slot: usize) -> Option<SlotEntry> {
        if slot == 0 || slot > self.target_watermark {
            return None;
        }
        self.slots.read().ok()?.get(slot - 1).cloned().flatten()
    }

    pub fn set(&self, slot: usize, entry: SlotEntry) {
        if slot == 0 || slot > self.target_watermark {
            return;
        }
        if let Ok(mut guard) = self.slots.write() {
            guard[slot - 1] = Some(entry);
        }
    }

    pub fn clear(&self, slot: usize) {
        if slot == 0 || slot > self.target_watermark {
            return;
        }
        if let Ok(mut guard) = self.slots.write() {
            guard[slot - 1] = None;
        }
    }

    pub fn snapshot(&self) -> Vec<(usize, u16, Option<SlotEntry>)> {
        let guard = self.slots.read().expect("slot_table lock");
        (1..=self.target_watermark)
            .map(|slot| (slot, self.port_for_slot(slot), guard[slot - 1].clone()))
            .collect()
    }

    pub fn ready_count(&self) -> usize {
        let guard = self.slots.read().expect("slot_table lock");
        guard
            .iter()
            .filter(|s| {
                s.as_ref()
                    .map(|e| e.state == "ready" || e.state == "suspected_down")
                    .unwrap_or(false)
            })
            .count()
    }

    pub fn sync_from_db(&self, db: &Database) {
        let Ok(nodes) = db.list_active_pool_nodes() else {
            return;
        };
        let mut next = vec![None; self.target_watermark];
        for node in nodes {
            if let Some(slot) = node.slot_no {
                if slot >= 1 && slot <= self.target_watermark
                    && (node.state == "ready" || node.state == "suspected_down")
                {
                    let port = self.port_for_slot(slot);
                    next[slot - 1] = Some(SlotEntry::from_pool_node(&node, slot, port));
                }
            }
        }
        if let Ok(mut guard) = self.slots.write() {
            *guard = next;
        }
    }
}
