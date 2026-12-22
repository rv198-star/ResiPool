use std::time::Duration;

use base64::Engine;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use url::Url;

use crate::proxy_gateway::slot_table::SlotTable;
use crate::secret::SecretString;
use crate::urnetwork::tunnel::{open_upstream_connect_tunnel, read_http_head};

pub async fn handle_http_proxy(
    mut client: TcpStream,
    slot: usize,
    slot_table: SlotTable,
    auth: Option<(String, SecretString)>,
    upstream_timeout: Duration,
) -> std::io::Result<()> {
    let Ok((head, leftover)) = read_http_head(&mut client, Duration::from_secs(15)).await else {
        return Ok(());
    };

    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    // Optional Basic Proxy-Authorization check
    if let Some((expected_user, expected_pass)) = &auth {
        let authorized = headers.iter().any(|line| {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                    if let Some(b64) = v.trim().strip_prefix("Basic ") {
                        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                            let expected = format!("{expected_user}:{}", expected_pass.expose());
                            return decoded == expected.as_bytes();
                        }
                    }
                }
            }
            false
        });
        if !authorized {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ResiPool\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    }

    // Look up active slot; NEVER fall back to direct connection!
    let Some(entry) = slot_table.get(slot) else {
        client
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 28\r\nConnection: close\r\n\r\nResiPool slot not ready yet\n",
            )
            .await?;
        return Ok(());
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port(target, 443) else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };

        match open_upstream_connect_tunnel(&entry.upstream, &host, port, upstream_timeout).await {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !leftover.is_empty() {
                    upstream.write_all(&leftover).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(e) => {
                tracing::debug!(slot, target = %target, error = %e, "http CONNECT upstream failed");
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
            }
        }
        return Ok(());
    }

    // Plain HTTP proxy request (e.g. GET http://example.com/foo HTTP/1.1)
    let (host, port, origin_path) = if let Ok(url) = Url::parse(target) {
        let Some(h) = url.host_str() else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        let p = url.port_or_known_default().unwrap_or(80);
        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        (h.to_string(), p, path)
    } else {
        // Relative URI with Host header
        let host_hdr = headers.iter().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                Some(v.trim())
            } else {
                None
            }
        });
        let Some((h, p)) = host_hdr.and_then(|h| split_host_port(h, 80)) else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        (h, p, target.to_string())
    };

    match open_upstream_connect_tunnel(&entry.upstream, &host, port, upstream_timeout).await {
        Ok(mut upstream) => {
            let mut rebuilt = format!("{method} {origin_path} {version}\r\n");
            let mut has_host = false;
            for line in headers {
                if let Some((k, _)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "proxy-authorization" || kl == "proxy-connection" {
                        continue;
                    }
                    if kl == "host" {
                        has_host = true;
                    }
                }
                rebuilt.push_str(line);
                rebuilt.push_str("\r\n");
            }
            if !has_host {
                if port == 80 {
                    rebuilt.push_str(&format!("Host: {host}\r\n"));
                } else {
                    rebuilt.push_str(&format!("Host: {host}:{port}\r\n"));
                }
            }
            rebuilt.push_str("\r\n");

            upstream.write_all(rebuilt.as_bytes()).await?;
            if !leftover.is_empty() {
                upstream.write_all(&leftover).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(e) => {
            tracing::debug!(slot, host = %host, error = %e, "plain HTTP upstream tunnel failed");
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
        }
    }

    Ok(())
}

fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if s.starts_with('[') {
        let end = s.find(']')?;
        let host = s[1..end].to_string();
        let rest = &s[end + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host, port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    if s.is_empty() {
        None
    } else {
        Some((s.to_string(), default_port))
    }
}
