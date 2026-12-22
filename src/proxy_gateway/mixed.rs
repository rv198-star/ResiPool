use std::time::Duration;

use tokio::net::TcpStream;

use crate::proxy_gateway::http_proxy::handle_http_proxy;
use crate::proxy_gateway::slot_table::SlotTable;
use crate::proxy_gateway::socks5_proxy::handle_socks5;
use crate::secret::SecretString;

/// Mixed-port dispatcher: peeks first byte of incoming TCP stream.
/// `0x05` -> SOCKS5; anything else -> HTTP/HTTPS CONNECT proxy.
pub async fn handle_mixed_connection(
    stream: TcpStream,
    slot: usize,
    slot_table: SlotTable,
    auth: Option<(String, SecretString)>,
    upstream_timeout: Duration,
) {
    let _ = stream.set_nodelay(true);
    let mut peek_buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut peek_buf)).await {
        Ok(Ok(1)) => {
            let res = if peek_buf[0] == 0x05 {
                handle_socks5(stream, slot, slot_table, auth, upstream_timeout).await
            } else {
                handle_http_proxy(stream, slot, slot_table, auth, upstream_timeout).await
            };
            if let Err(e) = res {
                tracing::debug!(slot, error = %e, "mixed proxy connection closed with error");
            }
        }
        _ => {}
    }
}
