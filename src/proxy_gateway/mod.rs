pub mod http_proxy;
pub mod mixed;
pub mod slot_table;
pub mod socks5_proxy;

use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::Config;
use crate::error::ResiPoolError;
use crate::proxy_gateway::mixed::handle_mixed_connection;
use crate::proxy_gateway::slot_table::SlotTable;
use crate::secret::SecretString;

/// Starts `N` mixed HTTP/SOCKS5 TCP listeners (`slot 1..=N` -> `port_base .. port_base + N - 1`).
pub async fn start_proxy_gateway(
    cfg: &Config,
    slot_table: SlotTable,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<u16>, ResiPoolError> {
    let auth = cfg.resolved_proxy_auth();
    let upstream_timeout = Duration::from_secs(cfg.proxy.upstream_connect_timeout_secs);
    let mut bound_ports = Vec::with_capacity(cfg.general.target_watermark);

    for slot in 1..=cfg.general.target_watermark {
        let port = slot_table.port_for_slot(slot);
        let addr = format!("{}:{port}", cfg.proxy.bind_addr);
        let listener = TcpListener::bind(&addr).await.map_err(|e| {
            ResiPoolError::Config(format!("failed binding proxy slot {slot} on {addr}: {e}"))
        })?;
        let actual_port = listener.local_addr()?.port();
        bound_ports.push(actual_port);

        let st = slot_table.clone();
        let slot_auth = auth.clone();
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            tracing::info!(slot, addr = %addr, "local mixed HTTP/SOCKS5 proxy slot listening");
            spawn_accept_loop(listener, slot, st, slot_auth, upstream_timeout, &mut rx).await;
        });
    }

    // Keep shutdown_rx alive only as long as callers need; clones handle each listener.
    let _ = shutdown_rx.borrow();
    Ok(bound_ports)
}

pub async fn spawn_accept_loop(
    listener: TcpListener,
    slot: usize,
    slot_table: SlotTable,
    auth: Option<(String, SecretString)>,
    upstream_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!(slot, "stopping proxy slot listener");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let st = slot_table.clone();
                        let a = auth.clone();
                        tokio::spawn(async move {
                            handle_mixed_connection(stream, slot, st, a, upstream_timeout).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(slot, error = %e, "proxy listener accept error");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}
