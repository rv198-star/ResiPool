use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::secret::SecretString;

pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

pub type ProxyStream = Box<dyn AsyncIo>;

#[derive(Debug, Clone)]
pub struct UpstreamProxySpec {
    pub proxy_host: String,
    pub proxy_port: u16,
    /// When true, wrap the connection to the URnetwork edge in TLS (`https_proxy_port`).
    pub use_tls: bool,
    pub auth_token: SecretString,
    /// Optional chained relay proxy (`http://` or `socks5h://`) used ONLY for the data plane.
    /// `None` connects directly to the URnetwork edge.
    pub data_proxy: Option<SecretString>,
}

#[derive(Debug)]
pub enum TunnelError {
    /// Local / gateway TLS or TCP failure that may indicate systemic transport malfunction
    /// (feeds the consecutive transport-error circuit breaker).
    Transport(String),
    /// Provider-side timeout, 504 gateway timeout, or remote refusal.
    ProviderOrTimeout(String),
}

impl std::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(s) => write!(f, "transport error: {s}"),
            Self::ProviderOrTimeout(s) => write!(f, "provider/timeout error: {s}"),
        }
    }
}

impl std::error::Error for TunnelError {}

#[derive(Debug, Clone)]
pub struct TunnelHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub bytes_read: usize,
    /// Time from start of CONNECT to end of response HTTP headers (excludes body transfer).
    pub ttfb_ms: u64,
    /// Time spent exclusively reading the HTTP response body.
    pub body_ms: u64,
}

impl TunnelHttpResponse {
    /// Steady-state body download speed in bytes/sec (excludes TCP/CONNECT/TLS handshake TTFB).
    pub fn steady_bytes_per_sec(&self) -> f64 {
        let secs = (self.body_ms.max(1) as f64) / 1000.0;
        (self.bytes_read as f64) / secs
    }

    pub fn steady_mb_per_sec(&self) -> f64 {
        self.steady_bytes_per_sec() / 1_000_000.0
    }
}

fn tls_connector() -> TlsConnector {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let cfg = CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(config)
    });
    TlsConnector::from(cfg.clone())
}

/// Opens a stream tunneled through the URnetwork HTTP/HTTPS CONNECT proxy
/// (optionally chained via a data-plane relay proxy) to `target_host:target_port`.
pub async fn open_upstream_connect_tunnel(
    spec: &UpstreamProxySpec,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<ProxyStream, TunnelError> {
    let tcp = if let Some(dp) = &spec.data_proxy {
        open_via_hop_proxy(dp.expose(), &spec.proxy_host, spec.proxy_port, timeout).await?
    } else {
        tokio::time::timeout(
            timeout,
            TcpStream::connect((spec.proxy_host.as_str(), spec.proxy_port)),
        )
        .await
        .map_err(|_| TunnelError::ProviderOrTimeout("connect to proxy edge timed out".into()))?
        .map_err(|e| TunnelError::Transport(format!("connect to proxy edge failed: {e}")))?
    };

    let _ = tcp.set_nodelay(true);

    let mut stream: ProxyStream = if spec.use_tls {
        let server_name = ServerName::try_from(spec.proxy_host.clone())
            .map_err(|e| TunnelError::Transport(format!("invalid edge TLS SNI {}: {e}", spec.proxy_host)))?;
        let tls = tokio::time::timeout(timeout, tls_connector().connect(server_name, tcp))
            .await
            .map_err(|_| TunnelError::ProviderOrTimeout("proxy edge TLS handshake timed out".into()))?
            .map_err(|e| TunnelError::Transport(format!("proxy edge TLS handshake failed: {e}")))?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };

    // Send HTTP CONNECT with Basic base64("{auth_token}:x")
    let creds = format!("{}:x", spec.auth_token.expose());
    let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Authorization: Basic {b64}\r\nUser-Agent: resipool/0.1\r\n\r\n"
    );

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| TunnelError::ProviderOrTimeout("proxy CONNECT write timed out".into()))?
        .map_err(|e| TunnelError::Transport(format!("proxy CONNECT write failed: {e}")))?;

    let (head, leftover) = read_http_head(&mut stream, timeout).await?;
    let first_line = head.lines().next().unwrap_or("");
    let status = parse_status_code(first_line);
    if status != 200 {
        return match status {
            504 | 408 => Err(TunnelError::ProviderOrTimeout(format!(
                "proxy CONNECT status {status}: {first_line}"
            ))),
            502 | 503 => Err(TunnelError::ProviderOrTimeout(format!(
                "proxy CONNECT status {status}: {first_line}"
            ))),
            _ => Err(TunnelError::Transport(format!(
                "proxy CONNECT refused ({status}): {first_line}"
            ))),
        };
    }
    if !leftover.is_empty() {
        return Err(TunnelError::Transport(
            "unexpected trailing bytes after proxy CONNECT 200".into(),
        ));
    }
    Ok(stream)
}

async fn open_via_hop_proxy(
    proxy_url: &str,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, TunnelError> {
    let parsed = Url::parse(proxy_url)
        .map_err(|e| TunnelError::Transport(format!("invalid data_proxy URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| TunnelError::Transport("data_proxy missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| TunnelError::Transport("data_proxy missing port".into()))?;

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| TunnelError::Transport("data_proxy connect timed out".into()))?
        .map_err(|e| TunnelError::Transport(format!("data_proxy connect failed: {e}")))?;

    match parsed.scheme() {
        "http" => {
            let mut auth_hdr = String::new();
            if !parsed.username().is_empty() {
                let pass = parsed.password().unwrap_or("");
                let raw = format!("{}:{pass}", parsed.username());
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                auth_hdr = format!("Proxy-Authorization: Basic {b64}\r\n");
            }
            let req = format!(
                "CONNECT {dest_host}:{dest_port} HTTP/1.1\r\nHost: {dest_host}:{dest_port}\r\n{auth_hdr}\r\n"
            );
            tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
                .await
                .map_err(|_| TunnelError::Transport("data_proxy CONNECT write timeout".into()))?
                .map_err(|e| TunnelError::Transport(format!("data_proxy CONNECT write: {e}")))?;
            let (head, leftover) = read_http_head(&mut stream, timeout).await?;
            let status = parse_status_code(head.lines().next().unwrap_or(""));
            if status != 200 || !leftover.is_empty() {
                return Err(TunnelError::Transport(format!(
                    "data_proxy HTTP CONNECT failed: status={status}"
                )));
            }
            Ok(stream)
        }
        "socks5" | "socks5h" => {
            let has_auth = !parsed.username().is_empty();
            let greeting = if has_auth {
                vec![0x05, 0x02, 0x00, 0x02]
            } else {
                vec![0x05, 0x01, 0x00]
            };
            tokio::time::timeout(timeout, stream.write_all(&greeting))
                .await
                .map_err(|_| TunnelError::Transport("data_proxy socks5 greeting timeout".into()))?
                .map_err(|e| TunnelError::Transport(format!("data_proxy socks5 write: {e}")))?;
            let mut resp = [0u8; 2];
            tokio::time::timeout(timeout, stream.read_exact(&mut resp))
                .await
                .map_err(|_| TunnelError::Transport("data_proxy socks5 greeting read timeout".into()))?
                .map_err(|e| TunnelError::Transport(format!("data_proxy socks5 read: {e}")))?;
            if resp[0] != 0x05 {
                return Err(TunnelError::Transport("data_proxy bad socks5 version".into()));
            }
            if resp[1] == 0x02 {
                let u = parsed.username().as_bytes();
                let p = parsed.password().unwrap_or("").as_bytes();
                let mut buf = Vec::with_capacity(3 + u.len() + p.len());
                buf.push(0x01);
                buf.push(u.len() as u8);
                buf.extend_from_slice(u);
                buf.push(p.len() as u8);
                buf.extend_from_slice(p);
                stream
                    .write_all(&buf)
                    .await
                    .map_err(|e| TunnelError::Transport(format!("socks5 auth write: {e}")))?;
                let mut auth_r = [0u8; 2];
                stream
                    .read_exact(&mut auth_r)
                    .await
                    .map_err(|e| TunnelError::Transport(format!("socks5 auth read: {e}")))?;
                if auth_r[1] != 0x00 {
                    return Err(TunnelError::Transport("data_proxy socks5 auth failed".into()));
                }
            } else if resp[1] != 0x00 {
                return Err(TunnelError::Transport("data_proxy socks5 method rejected".into()));
            }

            let h = dest_host.as_bytes();
            let mut req = Vec::with_capacity(7 + h.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, h.len() as u8]);
            req.extend_from_slice(h);
            req.extend_from_slice(&dest_port.to_be_bytes());
            stream
                .write_all(&req)
                .await
                .map_err(|e| TunnelError::Transport(format!("socks5 connect write: {e}")))?;

            let mut head = [0u8; 4];
            tokio::time::timeout(timeout, stream.read_exact(&mut head))
                .await
                .map_err(|_| TunnelError::Transport("data_proxy socks5 connect timeout".into()))?
                .map_err(|e| TunnelError::Transport(format!("socks5 connect read: {e}")))?;
            if head[0] != 0x05 || head[1] != 0x00 {
                return Err(TunnelError::Transport(format!(
                    "data_proxy socks5 connect failed: rep={}",
                    head[1]
                )));
            }
            match head[3] {
                0x01 => {
                    let mut b = [0u8; 6];
                    stream.read_exact(&mut b).await.map_err(|e| TunnelError::Transport(e.to_string()))?;
                }
                0x03 => {
                    let mut l = [0u8; 1];
                    stream.read_exact(&mut l).await.map_err(|e| TunnelError::Transport(e.to_string()))?;
                    let mut b = vec![0u8; l[0] as usize + 2];
                    stream.read_exact(&mut b).await.map_err(|e| TunnelError::Transport(e.to_string()))?;
                }
                0x04 => {
                    let mut b = [0u8; 18];
                    stream.read_exact(&mut b).await.map_err(|e| TunnelError::Transport(e.to_string()))?;
                }
                _ => return Err(TunnelError::Transport("data_proxy invalid socks5 atyp".into())),
            }
            Ok(stream)
        }
        other => Err(TunnelError::Transport(format!(
            "unsupported data_proxy scheme: {other}"
        ))),
    }
}

/// Issues an HTTP/1.1 GET over the URnetwork CONNECT tunnel (supporting both http:// and https://),
/// measuring `ttfb_ms` (connect + TLS + response headers) separately from `body_ms` (pure body download).
pub async fn fetch_via_tunnel(
    spec: &UpstreamProxySpec,
    url_str: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_bytes: usize,
) -> Result<TunnelHttpResponse, TunnelError> {
    let url = Url::parse(url_str)
        .map_err(|e| TunnelError::Transport(format!("invalid url {url_str}: {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| TunnelError::Transport("url missing host".into()))?
        .to_string();
    let is_https = url.scheme() == "https";
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let started = Instant::now();
    let tcp = open_upstream_connect_tunnel(spec, &host, port, connect_timeout).await?;

    let host_header = if url.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let req_bytes = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    if is_https {
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| TunnelError::Transport(format!("invalid TLS SNI {host}: {e}")))?;
        let tls = tokio::time::timeout(connect_timeout, tls_connector().connect(server_name, tcp))
            .await
            .map_err(|_| TunnelError::ProviderOrTimeout("TLS handshake timed out".into()))?
            .map_err(|e| TunnelError::Transport(format!("TLS handshake error: {e}")))?;
        execute_http_exchange(tls, req_bytes.as_bytes(), started, request_timeout, max_bytes).await
    } else {
        execute_http_exchange(tcp, req_bytes.as_bytes(), started, request_timeout, max_bytes).await
    }
}

async fn execute_http_exchange<S>(
    mut stream: S,
    req_bytes: &[u8],
    started: Instant,
    timeout: Duration,
    max_bytes: usize,
) -> Result<TunnelHttpResponse, TunnelError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, stream.write_all(req_bytes))
        .await
        .map_err(|_| TunnelError::ProviderOrTimeout("HTTP request write timed out".into()))?
        .map_err(|e| TunnelError::ProviderOrTimeout(format!("HTTP request write failed: {e}")))?;

    let (head_text, initial_body) = read_http_head(&mut stream, timeout).await?;
    let ttfb_ms = started.elapsed().as_millis() as u64;
    let body_started = Instant::now();

    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("");
    let status = parse_status_code(status_line);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: Option<usize> = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let mut raw_body = initial_body;
    if status != 204 && content_length != Some(0) {
        let mut buf = vec![0u8; 32 * 1024];
        let deadline = Instant::now() + timeout;
        while raw_body.len() < max_bytes {
            if let Some(cl) = content_length {
                if raw_body.len() >= cl {
                    break;
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if raw_body.is_empty() {
                    return Err(TunnelError::ProviderOrTimeout("HTTP body read timed out".into()));
                }
                break;
            }
            match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let take = n.min(max_bytes - raw_body.len());
                    raw_body.extend_from_slice(&buf[..take]);
                }
                Ok(Err(e)) => {
                    if raw_body.is_empty() {
                        return Err(TunnelError::ProviderOrTimeout(format!(
                            "HTTP body read failed: {e}"
                        )));
                    }
                    break;
                }
                Err(_) => {
                    if raw_body.is_empty() {
                        return Err(TunnelError::ProviderOrTimeout("HTTP body read timed out".into()));
                    }
                    break;
                }
            }
        }
    }

    let body_ms = body_started.elapsed().as_millis() as u64;
    let body = if is_chunked {
        dechunk(&raw_body)
    } else {
        raw_body
    };
    let bytes_read = body.len();

    Ok(TunnelHttpResponse {
        status,
        headers,
        body,
        bytes_read,
        ttfb_ms,
        body_ms,
    })
}

pub async fn read_http_head<S>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(String, Vec<u8>), TunnelError>
where
    S: AsyncRead + Unpin,
{
    let mut data = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(pos) = find_header_end(&data) {
            let head = String::from_utf8_lossy(&data[..pos]).into_owned();
            let rest = data[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if data.len() > 65536 {
            return Err(TunnelError::Transport("HTTP response header exceeded 64KB".into()));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(TunnelError::ProviderOrTimeout("HTTP header read timed out".into()));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| TunnelError::ProviderOrTimeout("HTTP header read timed out".into()))?
            .map_err(|e| TunnelError::ProviderOrTimeout(format!("HTTP header read failed: {e}")))?;
        if n == 0 {
            if data.is_empty() {
                return Err(TunnelError::ProviderOrTimeout("EOF before HTTP headers".into()));
            }
            let head = String::from_utf8_lossy(&data).into_owned();
            return Ok((head, Vec::new()));
        }
        data.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_code(line: &str) -> u16 {
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rest.len());
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = pos + 2;
        if rest.len() < start + size {
            out.extend_from_slice(&rest[start..]);
            break;
        }
        out.extend_from_slice(&rest[start..start + size]);
        rest = if rest.len() >= start + size + 2 {
            &rest[start + size + 2..]
        } else {
            &[]
        };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steady_speed_excludes_ttfb() {
        let resp = TunnelHttpResponse {
            status: 200,
            headers: HashMap::new(),
            body: vec![0u8; 2_000_000],
            bytes_read: 2_000_000,
            ttfb_ms: 1500, // slow handshake shouldn't drag down steady transfer speed
            body_ms: 1000, // 2 MB in 1s = 2 MB/s = 16 Mbps
        };
        assert!((resp.steady_mb_per_sec() - 2.0).abs() < 0.01);
    }

    #[test]
    fn dechunk_decodes_valid_stream() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(dechunk(raw), b"hello world");
    }
}
