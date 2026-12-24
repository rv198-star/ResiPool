use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use resipool::api::{build_router, ApiState};
use resipool::config::{
    Config, DecisionDialect, LaneConfig, NotifyChannelConfig, NotifyChannelKind, ResolvedLane,
    ScorerMode,
};
use resipool::coordinator::Coordinator;
use resipool::db::{Database, NewPoolNode, ProviderUpsert};
use resipool::intel::ip_api::IpApiClient;
use resipool::notify::NotifierManager;
use resipool::proxy_gateway::slot_table::SlotTable;
use resipool::proxy_gateway::spawn_accept_loop;
use resipool::scorer::decisions_client::DecisionsHttpClient;
use resipool::scorer::priority_chain::PriorityDecisionClient;
use resipool::scorer::{CandidateFeature, DecisionsApiScorer, HistoricalStats, PreScoreAction, PreScorer, ResilientScorer};
use resipool::secret::SecretString;

/// Starts a lightweight local target HTTP server serving:
/// - `/ipify` -> `{"ip":"<ip_for_token>"}` (or default IP)
/// - `/generate_204` -> HTTP 204
/// - `/x` -> HTTP 200
/// - `/speed_fast` -> HTTP 200 + 2.5MB zeros (fast)
/// - `/speed_slow` -> HTTP 200 + 100KB (fails min_bytes & speed)
/// - `/echo` -> HTTP 200 + "HELLO_THROUGH_RESIPOOL"
async fn start_mock_target_server(
    ip_to_return: Arc<Mutex<String>>,
    speed_bytes: Arc<Mutex<usize>>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let ip_ref = ip_to_return.clone();
            let sb_ref = speed_bytes.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                if target.starts_with("/ipify") {
                    let ip = ip_ref.lock().unwrap().clone();
                    let body = format!("{{\"ip\":\"{ip}\"}}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if target.starts_with("/generate_204") {
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if target.starts_with("/x") {
                    let body = "<html>x ok</html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if target.starts_with("/speed") {
                    let sz = *sb_ref.lock().unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {sz}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let chunk = vec![b'A'; 65536];
                    let mut left = sz;
                    while left > 0 {
                        let take = left.min(chunk.len());
                        if s.write_all(&chunk[..take]).await.is_err() {
                            break;
                        }
                        left -= take;
                    }
                } else if target.starts_with("/echo") {
                    let body = "HELLO_THROUGH_RESIPOOL";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });
    port
}

/// Starts a mock URnetwork HTTP CONNECT edge proxy that checks `Proxy-Authorization: Basic base64("{token}:x")`,
/// tracks which token was used, and forwards TCP streams to the requested `host:port` (switching mock exit IP/speed by token).
async fn start_mock_urnetwork_edge(
    token_behaviors: Arc<HashMap<String, (String, usize)>>,
    ip_slot: Arc<Mutex<String>>,
    speed_slot: Arc<Mutex<usize>>,
    seen_tokens: Arc<Mutex<Vec<String>>>,
    alive_flag: Arc<Mutex<bool>>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let behaviors = token_behaviors.clone();
            let ip_ref = ip_slot.clone();
            let sb_ref = speed_slot.clone();
            let seen = seen_tokens.clone();
            let alive = alive_flag.clone();
            tokio::spawn(async move {
                if !*alive.lock().unwrap() {
                    let _ = client
                        .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let mut data = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let Ok(n) = client.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&tmp[..n]);
                    if data.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&data);
                let first = head.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("");

                // Extract Basic token
                let token = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                            let b64 = v.trim().strip_prefix("Basic ")?;
                            let dec = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
                            let s = String::from_utf8(dec).ok()?;
                            s.split_once(':').map(|(u, _)| u.to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();

                if let Some((ip, speed_sz)) = behaviors.get(&token) {
                    *ip_ref.lock().unwrap() = ip.clone();
                    *sb_ref.lock().unwrap() = *speed_sz;
                    seen.lock().unwrap().push(token);
                } else {
                    let _ = client
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }

                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        .await;
                    return;
                };
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

fn base_test_config(ur_base: String, ip_api_base: String, target_port: u16) -> Config {
    let mut cfg = Config {
        general: Default::default(),
        proxy: Default::default(),
        api: Default::default(),
        quota: Default::default(),
        circuit_breaker: Default::default(),
        probe: Default::default(),
        verify: Default::default(),
        data_plane: Default::default(),
        candidates: Default::default(),
        cooldown_hours: Default::default(),
        scorer: Default::default(),
        lanes: vec![LaneConfig {
            lane_id: "lane-1".into(),
            label: "test-acc-1".into(),
            cred_file: None,
            api_key_env: Some("TEST_UNUSED".into()),
            enabled: true,
            control_proxy: None,
            control_proxy_env: None,
        }],
        notify: Default::default(),
    };
    cfg.general.target_watermark = 1;
    cfg.general.urnetwork_base_url = ur_base;
    cfg.general.ip_intel_base_url = ip_api_base;
    cfg.quota.lane_min_create_interval_secs = 0;
    cfg.quota.lane_create_jitter_secs = 0;
    cfg.quota.lane_stagger_secs = 0;
    cfg.verify.post_create_wait_secs = 0;
    cfg.verify.second_exit_wait_secs = 0;
    cfg.verify.ipify_url = format!("http://127.0.0.1:{target_port}/ipify");
    cfg.verify.google_204_url = format!("http://127.0.0.1:{target_port}/generate_204");
    cfg.verify.x_url = format!("http://127.0.0.1:{target_port}/x");
    cfg.verify.speed_test_url = format!("http://127.0.0.1:{target_port}/speed");
    cfg.verify.min_speed_test_bytes = 2_000_000;
    cfg.verify.min_speed_bytes_per_sec = 1_000_000; // 8 Mbps = 1 MB/s
    cfg.verify.ip_net_coffee_enabled = false;
    cfg.candidates.states = vec!["North Carolina".into()];
    cfg.candidates.national_fetch_rounds = 1;
    cfg.scorer.mode = ScorerMode::Rules;
    cfg
}

#[tokio::test]
async fn test_startup_reconcile_cleans_orphan_and_preserves_valid_node() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/network/proxies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clients": [
                {"client_id": "proxy-valid-1"},
                {"client_id": "proxy-orphan-99"}
            ]
        })))
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/remove-client"))
        .and(body_string_contains("proxy-orphan-99"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&ur_mock)
        .await;

    let cfg = Arc::new(base_test_config(ur_mock.uri(), ip_mock.uri(), 1));
    let db = Database::open_in_memory().unwrap();
    let lanes = vec![ResolvedLane {
        lane_id: "lane-1".into(),
        label: "acc-1".into(),
        cred_source: "test".into(),
        api_key: SecretString::new("urn_test_key_abc"),
        enabled: true,
        control_proxy: None,
    }];
    db.sync_lanes_from_config(&lanes).unwrap();
    db.upsert_provider(&ProviderUpsert {
        provider_id: "prov-good".into(),
        annotated_city: Some("Raleigh".into()),
        annotated_region: Some("North Carolina".into()),
        country_code: Some("US".into()),
        provider_count: Some(2),
        estimated_bps: Some(3_000_000),
        tier: Some(1),
        source_pool: "city:Raleigh,North Carolina".into(),
    })
    .unwrap();
    db.admit_pool_node_atomic(
        &NewPoolNode {
            lane_id: "lane-1".into(),
            provider_id: "prov-good".into(),
            origin_attempt_id: None,
            proxy_client_id: "proxy-valid-1".into(),
            delivery_kind: "http_proxy".into(),
            proxy_host: "127.0.0.1".into(),
            proxy_port: 7124,
            edge_use_tls: false,
            edge_http_port: Some(7124),
            edge_https_port: None,
            data_route_name: Some("direct".into()),
            data_proxy_url: None,
            auth_token: SecretString::new("tok_valid"),
            exit_ip: "136.61.22.225".into(),
            exit_country: "United States".into(),
            exit_region: Some("North Carolina".into()),
            exit_city: Some("Raleigh".into()),
            exit_isp: Some("Google Fiber Inc.".into()),
            exit_org: Some("Google Fiber Inc".into()),
            exit_as: Some("AS16591".into()),
            exit_proxy: false,
            exit_hosting: false,
            latency_ms: Some(200),
            google_204_ms: Some(250),
            x_200_ms: Some(300),
            steady_mb_s: Some(2.1),
            post_verdict: Some("keep".into()),
            post_resi_prob: Some(0.95),
            state: "ready".into(),
        },
        1,
        1,
    )
    .unwrap();

    let slot_table = SlotTable::new(1, 18001);
    let intel = Arc::new(IpApiClient::new(ip_mock.uri()));
    let scorer = ResilientScorer::from_config(&cfg, db.clone());
    let notifier = NotifierManager::from_config(&cfg.notify, db.clone());

    let coord = Coordinator::new(cfg, lanes, db.clone(), slot_table.clone(), intel, scorer, notifier).unwrap();
    let report = coord.reconcile_startup().await;

    assert_eq!(report.preserved_nodes, 1);
    assert_eq!(report.cleaned_orphans, 1);
    assert_eq!(report.deactivated_missing, 0);
    assert_eq!(slot_table.ready_count(), 1);
}

#[tokio::test]
async fn test_full_e2e_screening_local_http_and_socks5_gateway_and_rest_api() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;

    let ip_slot = Arc::new(Mutex::new("1.2.3.4".to_string()));
    let speed_slot = Arc::new(Mutex::new(2_500_000usize));
    let target_port = start_mock_target_server(ip_slot.clone(), speed_slot.clone()).await;

    let mut behaviors = HashMap::new();
    behaviors.insert("tok_vps".to_string(), ("45.33.10.1".to_string(), 2_500_000));
    behaviors.insert("tok_slow".to_string(), ("73.10.20.2".to_string(), 100_000)); // fails min_speed_test_bytes
    behaviors.insert("tok_good_secret_xyz".to_string(), ("136.61.22.225".to_string(), 2_500_000));
    let seen_tokens = Arc::new(Mutex::new(Vec::new()));
    let alive = Arc::new(Mutex::new(true));

    let edge_port = start_mock_urnetwork_edge(
        Arc::new(behaviors),
        ip_slot,
        speed_slot,
        seen_tokens.clone(),
        alive,
    )
    .await;

    // Mock URnetwork candidate discovery: 1 small city (Raleigh) with 3 providers
    Mock::given(method("POST"))
        .and(path("/network/find-provider-locations"))
        .and(body_string_contains("North Carolina"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "locations": [{
                "location_id": "loc-raleigh",
                "country_code": "US",
                "location_type": "city",
                "city": "Raleigh",
                "region": "North Carolina",
                "provider_count": 3
            }]
        })))
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/find-provider-locations"))
        .and(body_string_contains("United States"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "locations": [{
                "location_id": "loc-us",
                "country_location_id": "loc-us",
                "country_code": "US",
                "location_type": "country"
            }]
        })))
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/find-providers2"))
        .and(body_string_contains("loc-raleigh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "providers": [
                {"client_id": "prov-vps", "estimated_bytes_per_second": 5000000, "tier": 1, "location": {"city": "Raleigh", "region": "North Carolina", "country_code": "US"}},
                {"client_id": "prov-slow", "estimated_bytes_per_second": 4000000, "tier": 1, "location": {"city": "Raleigh", "region": "North Carolina", "country_code": "US"}},
                {"client_id": "prov-good", "estimated_bytes_per_second": 3000000, "tier": 1, "location": {"city": "Raleigh", "region": "North Carolina", "country_code": "US"}}
            ]
        })))
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/find-providers2"))
        .and(body_string_contains("loc-us"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"providers": []})))
        .mount(&ur_mock)
        .await;

    // Mock auth-client for each provider
    for (prov_id, client_id, tok) in [
        ("prov-vps", "pc-vps", "tok_vps"),
        ("prov-slow", "pc-slow", "tok_slow"),
        ("prov-good", "pc-good", "tok_good_secret_xyz"),
    ] {
        Mock::given(method("POST"))
            .and(path("/network/auth-client"))
            .and(body_string_contains(prov_id))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "client_id": client_id,
                "proxy_config_result": {
                    "auth_token": tok,
                    "proxy_host": "127.0.0.1",
                    "http_proxy_port": edge_port,
                    "socks_proxy_url": "",
                    "socks_proxy_port": 0
                }
            })))
            .mount(&ur_mock)
            .await;
    }

    Mock::given(method("POST"))
        .and(path("/network/remove-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&ur_mock)
        .await;

    // Mock ip-api responses
    Mock::given(method("GET"))
        .and(path("/json/45.33.10.1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "California",
            "city": "Fremont", "isp": "Akamai Connected Cloud", "org": "Linode",
            "as": "AS63949 Akamai", "proxy": false, "hosting": true, "query": "45.33.10.1"
        })))
        .mount(&ip_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/json/73.10.20.2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "North Carolina",
            "city": "Raleigh", "isp": "Comcast Cable", "org": "Comcast",
            "as": "AS7922 Comcast", "proxy": false, "hosting": false, "query": "73.10.20.2"
        })))
        .mount(&ip_mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/json/136.61.22.225"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "North Carolina",
            "city": "Raleigh", "isp": "Google Fiber Inc.", "org": "Google Fiber Inc",
            "as": "AS16591 Google Fiber Inc.", "proxy": false, "hosting": false, "query": "136.61.22.225"
        })))
        .mount(&ip_mock)
        .await;

    let mut cfg = base_test_config(ur_mock.uri(), ip_mock.uri(), target_port);
    cfg.candidates.small_city_per_city_limit = 3;

    // Bind ephemeral local mixed proxy port for Slot 1
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = local_listener.local_addr().unwrap().port();
    cfg.proxy.port_base = local_port;
    let cfg = Arc::new(cfg);

    let db = Database::open_in_memory().unwrap();
    let slot_table = SlotTable::new(1, local_port);
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Spawn real local mixed HTTP/SOCKS5 proxy for Slot 1
    let st_clone = slot_table.clone();
    tokio::spawn(async move {
        spawn_accept_loop(
            local_listener,
            1,
            st_clone,
            None,
            Duration::from_secs(10),
            &mut shutdown_rx,
        )
        .await;
    });

    // Verify EMPTY slot strictly rejects HTTP (503) and SOCKS5 (0x04) — NEVER leaks direct IP!
    {
        let mut s = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        s.write_all(
            format!("GET http://127.0.0.1:{target_port}/echo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 512];
        let n = s.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.contains("503 Service Unavailable"), "got: {text}");
    }
    {
        let mut s = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x04, "empty slot must return SOCKS5 Host unreachable");
    }

    // Run full screening round
    let lanes = vec![ResolvedLane {
        lane_id: "lane-1".into(),
        label: "acc-1".into(),
        cred_source: "test".into(),
        api_key: SecretString::new("urn_super_secret_key_999"),
        enabled: true,
        control_proxy: None,
    }];
    let intel = Arc::new(IpApiClient::new(ip_mock.uri()));
    let scorer = ResilientScorer::from_config(&cfg, db.clone());
    let notifier = NotifierManager::from_config(&cfg.notify, db.clone());
    let coord = Coordinator::new(
        cfg.clone(),
        lanes,
        db.clone(),
        slot_table.clone(),
        intel,
        scorer,
        notifier,
    )
    .unwrap();

    let admitted = coord.run_screening_round(None).await.unwrap();
    assert_eq!(admitted, 1, "should admit the clean Raleigh Google Fiber node");
    assert_eq!(slot_table.ready_count(), 1);

    // 1) Test local HTTP proxy forwarding on Slot 1 port
    {
        let mut s = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        s.write_all(
            format!("GET http://127.0.0.1:{target_port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("HELLO_THROUGH_RESIPOOL"), "HTTP proxy failed: {out}");
    }

    // 2) Test local SOCKS5 proxy forwarding on the EXACT SAME Slot 1 port (Mixed Port!)
    {
        let mut s = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT should succeed");

        s.write_all(
            format!("GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("HELLO_THROUGH_RESIPOOL"), "SOCKS5 proxy failed: {out}");
    }

    // 3) Test REST API GET /api/v1/proxies & verify ZERO secret leakage!
    let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
    let coord_for_cmd = coord.clone();
    tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let resipool::api::CoordinatorCommand::RetireSlot { slot, rescreen, reply } = cmd {
                let res = coord_for_cmd.retire_slot(slot, rescreen).await;
                let _ = reply.send(res);
            }
        }
    });

    let router = build_router(ApiState {
        cfg: cfg.clone(),
        db: db.clone(),
        slot_table: slot_table.clone(),
        cmd_tx,
        api_token: Some(SecretString::new("rest_bearer_secret")),
    });

    // Unauthorized request must fail 401
    let unauth_resp = router
        .clone()
        .oneshot(Request::builder().uri("/api/v1/proxies").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // Authorized GET /api/v1/proxies
    let auth_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/proxies")
                .header("Authorization", "Bearer rest_bearer_secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(auth_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(!body_str.contains("tok_good_secret_xyz"), "REST API leaked auth_token!");
    assert!(!body_str.contains("urn_super_secret_key_999"), "REST API leaked api_key!");

    let json_val: Value = serde_json::from_str(&body_str).unwrap();
    assert_eq!(json_val["ready_count"], 1);
    assert_eq!(json_val["slots"][0]["slot"], 1);
    assert_eq!(json_val["slots"][0]["port"], local_port);
    assert_eq!(json_val["slots"][0]["exit_ip"], "136.61.22.225");
    assert_eq!(json_val["slots"][0]["location"]["city"], "Raleigh");
    assert_eq!(json_val["slots"][0]["isp"], "Google Fiber Inc.");
    assert_eq!(json_val["slots"][0]["purity"]["hosting"], false);
    assert!(json_val["slots"][0]["metrics"]["bandwidth_mbps"].as_f64().unwrap() >= 8.0);

    // 4) Manual retire via REST API clears slot & sets 30d cooldown
    let retire_resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/proxies/1/retire?rescreen=false")
                .header("Authorization", "Bearer rest_bearer_secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retire_resp.status(), StatusCode::OK);
    assert_eq!(slot_table.ready_count(), 0);
    let cooldowns = db.active_cooldown_provider_ids().unwrap();
    assert!(cooldowns.contains("prov-vps"));
    assert!(cooldowns.contains("prov-slow"));
    assert!(cooldowns.contains("prov-good"));
}

#[tokio::test]
async fn test_consecutive_transport_errors_trip_circuit_breaker_without_poisoning_cooldowns() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;
    let webhook_mock = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/alert"))
        .and(body_string_contains("transport_circuit_open"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&webhook_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/find-provider-locations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "locations": [{
                "location_id": "loc-raleigh",
                "country_location_id": "loc-us",
                "country_code": "US",
                "location_type": "city",
                "city": "Raleigh",
                "region": "North Carolina",
                "provider_count": 5
            }]
        })))
        .mount(&ur_mock)
        .await;

    let providers: Vec<Value> = (1..=6)
        .map(|i| {
            json!({
                "client_id": format!("prov-{i}"),
                "estimated_bytes_per_second": 3000000,
                "tier": 1,
                "location": {"city": "Raleigh", "region": "North Carolina", "country_code": "US"}
            })
        })
        .collect();
    Mock::given(method("POST"))
        .and(path("/network/find-providers2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"providers": providers})))
        .mount(&ur_mock)
        .await;

    // Bind & immediately drop a port so TCP connect fails with ConnectionRefused (TransportError!)
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    Mock::given(method("POST"))
        .and(path("/network/auth-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "client_id": "pc-dead",
            "proxy_config_result": {
                "auth_token": "tok_dead",
                "proxy_host": "127.0.0.1",
                "http_proxy_port": dead_port
            }
        })))
        .expect(3) // MUST STOP AT 3 (circuit breaker threshold), NOT burn all 6!
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/network/remove-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&ur_mock)
        .await;

    let mut cfg = base_test_config(ur_mock.uri(), ip_mock.uri(), 1);
    cfg.candidates.small_city_per_city_limit = 6;
    cfg.circuit_breaker.consecutive_transport_errors = 3;
    cfg.notify.channels = vec![NotifyChannelConfig {
        kind: NotifyChannelKind::Webhook,
        url_env: None,
        url: Some(format!("{}/alert", webhook_mock.uri())),
        chat_id: None,
        bot_token_env: None,
    }];
    let cfg = Arc::new(cfg);

    let db = Database::open_in_memory().unwrap();
    let lanes = vec![ResolvedLane {
        lane_id: "lane-1".into(),
        label: "acc-1".into(),
        cred_source: "test".into(),
        api_key: SecretString::new("urn_test_key"),
        enabled: true,
        control_proxy: None,
    }];
    let coord = Coordinator::new(
        cfg.clone(),
        lanes,
        db.clone(),
        SlotTable::new(1, 18001),
        Arc::new(IpApiClient::new(ip_mock.uri())),
        ResilientScorer::from_config(&cfg, db.clone()),
        NotifierManager::from_config(&cfg.notify, db.clone()),
    )
    .unwrap();

    let admitted = coord.run_screening_round(None).await.unwrap();
    assert_eq!(admitted, 0);

    let lane = db.get_lane("lane-1").unwrap().unwrap();
    assert_eq!(lane.state, "circuit_open");
    assert_eq!(lane.consecutive_transport_errors, 3);

    // Crucial invariant from loop.log postmortem: NO candidate was poisoned into provider_cooldowns!
    let cooldowns = db.active_cooldown_provider_ids().unwrap();
    assert!(cooldowns.is_empty(), "transport circuit errors must NOT poison cooldowns!");
}

#[tokio::test]
async fn test_decisions_api_priority_chain_failover_and_budget_fallback() {
    let decision_mock = MockServer::start().await;

    // Primary model returns transient 503 -> should failover to configured fallback model
    Mock::given(method("POST"))
        .and(path("/v1/decisions"))
        .and(header("User-Agent", "resipool/0.1"))
        .and(body_string_contains("\"decision-primary\""))
        .respond_with(ResponseTemplate::new(503).set_body_string("upstream busy"))
        .expect(1)
        .mount(&decision_mock)
        .await;

    // Fallback model succeeds with real GA response shape
    Mock::given(method("POST"))
        .and(path("/v1/decisions"))
        .and(body_string_contains("\"decision-fallback\""))
        .and(body_string_contains("est_mbps")) // verifies unambiguous Mbps unit!
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "decision-fallback",
            "answers": [
                {"name": "c000_action", "type": "choice", "choice": "try", "confidence": 0.90, "probabilities": [{"value": "try", "probability": 0.90}, {"value": "unsure", "probability": 0.06}, {"value": "skip", "probability": 0.04}]},
                {"name": "c000_score", "type": "score", "score": 3.5, "confidence": 0.85, "probabilities": [{"label": "3", "value": 3, "probability": 0.5}, {"label": "4", "value": 4, "probability": 0.5}]},
                {"name": "c000_signal", "type": "choice", "choice": "small_town_residential", "confidence": 0.88, "probabilities": [{"value": "small_town_residential", "probability": 0.88}]},
                {"name": "c001_action", "type": "choice", "choice": "skip", "confidence": 0.92, "probabilities": [{"value": "try", "probability": 0.03}, {"value": "unsure", "probability": 0.05}, {"value": "skip", "probability": 0.92}]},
                {"name": "c001_score", "type": "score", "score": 0.3, "confidence": 0.91, "probabilities": [{"label": "0", "value": 0, "probability": 0.8}, {"label": "1", "value": 1, "probability": 0.2}]},
                {"name": "c001_signal", "type": "choice", "choice": "dc_hub_risk", "confidence": 0.90, "probabilities": [{"value": "dc_hub_risk", "probability": 0.90}]}
            ],
            "usage": {"input_tokens": 600, "output_tokens": 0, "total_tokens": 600}
        })))
        .expect(1)
        .mount(&decision_mock)
        .await;

    let db = Database::open_in_memory().unwrap();
    let http_client = DecisionsHttpClient::new(
        &decision_mock.uri(),
        "/v1/decisions",
        SecretString::new("sk-test-key"),
        DecisionDialect::OpenAiGa,
        15,
    )
    .unwrap();
    let chain = PriorityDecisionClient::new(
        http_client,
        vec![
            "decision-primary".into(),
            "decision-fallback".into(),
        ],
        3,
    );
    let mut sc_cfg = resipool::config::ScorerConfig::default();
    sc_cfg.daily_max_calls = 1; // exhausts after 1 call
    let scorer = DecisionsApiScorer::new(
        chain,
        sc_cfg,
        "decision-primary".into(),
        1_000_000,
        db.clone(),
    );

    let cands = vec![
        CandidateFeature {
            provider_id: "p-raleigh".into(),
            source_pool: "city:Raleigh,North Carolina".into(),
            annotated_city: Some("Raleigh".into()),
            annotated_region: Some("North Carolina".into()),
            country_code: Some("US".into()),
            provider_count: Some(2),
            estimated_bps: Some(2_884_725),
            tier: Some(1),
        },
        CandidateFeature {
            provider_id: "p-ashburn".into(),
            source_pool: "national:Ashburn".into(),
            annotated_city: Some("Ashburn".into()),
            annotated_region: Some("Virginia".into()),
            country_code: Some("US".into()),
            provider_count: Some(50),
            estimated_bps: Some(95_000_000),
            tier: Some(1),
        },
    ];

    let results = scorer
        .score_batch(&cands, &HistoricalStats::default())
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].action, PreScoreAction::Try);
    assert_eq!(results[0].scorer_kind, "decisions:decision-fallback");
    assert_eq!(results[1].action, PreScoreAction::Skip);
    assert!(results[0].rank_score > results[1].rank_score);

    // Second call hits daily_max_calls=1 budget guard -> returns BudgetExceeded
    let err = scorer
        .score_batch(&cands, &HistoricalStats::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("budget exceeded"));
}

#[tokio::test]
async fn test_probe_suspected_down_then_confirm_removal_and_multi_lane_rotation() {
    let db = Database::open_in_memory().unwrap();
    let lanes: Vec<ResolvedLane> = (1..=5)
        .map(|i| ResolvedLane {
            lane_id: format!("lane-{i}"),
            label: format!("acc-{i}"),
            cred_source: "test".into(),
            api_key: SecretString::new(format!("urn_key_{i}")),
            enabled: true,
            control_proxy: None,
        })
        .collect();
    db.sync_lanes_from_config(&lanes).unwrap();

    // Record 2 attempts on lane-1, 1 on lane-2, 0 on lane-3..5
    db.upsert_provider(&ProviderUpsert {
        provider_id: "p1".into(),
        annotated_city: Some("Durham".into()),
        annotated_region: Some("North Carolina".into()),
        country_code: Some("US".into()),
        provider_count: Some(2),
        estimated_bps: Some(3_000_000),
        tier: Some(1),
        source_pool: "city:Durham,North Carolina".into(),
    })
    .unwrap();
    for lid in ["lane-1", "lane-1", "lane-2"] {
        db.record_attempt(&resipool::db::NewAttempt {
            lane_id: lid.into(),
            provider_id: "p1".into(),
            source_pool: "city:Durham,North Carolina".into(),
            scorer_kind: "rules".into(),
            pre_action: None,
            pre_score: None,
            pre_confidence: None,
            pre_signal: None,
            outcome: "rejected_isp".into(),
            fail_stage: Some("hard_rules".into()),
            error_summary: None,
            exit_ip: None,
            exit_country: None,
            exit_region: None,
            exit_city: None,
            exit_isp: None,
            exit_org: None,
            exit_as: None,
            exit_proxy: None,
            exit_hosting: None,
            stable_ip: None,
            google_status: None,
            x_status: None,
            speed_bytes: None,
            ttfb_ms: None,
            body_ms: None,
            steady_mb_s: None,
            post_verdict: None,
            post_resi_prob: None,
            post_score: None,
            duration_ms: 10,
        })
        .unwrap();
    }

    // Rotation must pick least-used accounts first (lane-3, lane-4, lane-5)
    let picked = db.pick_idle_lanes_for_screening(20, 3).unwrap();
    assert_eq!(picked, vec!["lane-3", "lane-4", "lane-5"]);

    // Atomic watermark enforcement: watermark = 2 allows admitting 2 nodes, 3rd returns Ok(None)
    for (idx, lid) in ["lane-1", "lane-2", "lane-3"].iter().enumerate() {
        let admitted = db
            .admit_pool_node_atomic(
                &NewPoolNode {
                    lane_id: (*lid).into(),
                    provider_id: "p1".into(),
                    origin_attempt_id: None,
                    proxy_client_id: format!("pc-{idx}"),
                    delivery_kind: "http_proxy".into(),
                    proxy_host: "127.0.0.1".into(),
                    proxy_port: 7124,
                    edge_use_tls: false,
                    edge_http_port: Some(7124),
                    edge_https_port: None,
                    data_route_name: Some("direct".into()),
                    data_proxy_url: None,
                    auth_token: SecretString::new("tok"),
                    exit_ip: format!("136.61.22.{}", 10 + idx),
                    exit_country: "United States".into(),
                    exit_region: Some("North Carolina".into()),
                    exit_city: Some("Durham".into()),
                    exit_isp: Some("Google Fiber Inc.".into()),
                    exit_org: None,
                    exit_as: None,
                    exit_proxy: false,
                    exit_hosting: false,
                    latency_ms: Some(150),
                    google_204_ms: None,
                    x_200_ms: None,
                    steady_mb_s: Some(1.8),
                    post_verdict: Some("keep".into()),
                    post_resi_prob: None,
                    state: "ready".into(),
                },
                2,
                1,
            )
            .unwrap();
        if idx < 2 {
            assert_eq!(admitted.unwrap().slot_no, Some(idx + 1));
        } else {
            assert!(admitted.is_none(), "3rd concurrent hit must be rejected by watermark=2");
        }
    }
}

#[tokio::test]
async fn test_probe_two_stage_removal_and_pool_depleted_webhook() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;
    let webhook_mock = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/network/remove-client"))
        .and(body_string_contains("pc-probe-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&ur_mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/alert"))
        .and(body_string_contains("pool_depleted"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&webhook_mock)
        .await;

    let ip_slot = Arc::new(Mutex::new("136.61.22.225".to_string()));
    let speed_slot = Arc::new(Mutex::new(2_500_000usize));
    let target_port = start_mock_target_server(ip_slot.clone(), speed_slot.clone()).await;

    let mut behaviors = HashMap::new();
    behaviors.insert("tok_probe".to_string(), ("136.61.22.225".to_string(), 2_500_000));
    let alive = Arc::new(Mutex::new(false)); // Simulate provider went offline!
    let edge_port = start_mock_urnetwork_edge(
        Arc::new(behaviors),
        ip_slot,
        speed_slot,
        Arc::new(Mutex::new(Vec::new())),
        alive,
    )
    .await;

    let mut cfg = base_test_config(ur_mock.uri(), ip_mock.uri(), target_port);
    cfg.notify.channels = vec![NotifyChannelConfig {
        kind: NotifyChannelKind::Webhook,
        url_env: None,
        url: Some(format!("{}/alert", webhook_mock.uri())),
        chat_id: None,
        bot_token_env: None,
    }];
    let cfg = Arc::new(cfg);

    let db = Database::open_in_memory().unwrap();
    let lanes = vec![ResolvedLane {
        lane_id: "lane-1".into(),
        label: "acc-1".into(),
        cred_source: "test".into(),
        api_key: SecretString::new("urn_test_key"),
        enabled: true,
        control_proxy: None,
    }];
    db.sync_lanes_from_config(&lanes).unwrap();
    db.upsert_provider(&ProviderUpsert {
        provider_id: "prov-p1".into(),
        annotated_city: Some("Raleigh".into()),
        annotated_region: Some("North Carolina".into()),
        country_code: Some("US".into()),
        provider_count: Some(2),
        estimated_bps: Some(3_000_000),
        tier: Some(1),
        source_pool: "city:Raleigh,North Carolina".into(),
    })
    .unwrap();
    db.admit_pool_node_atomic(
        &NewPoolNode {
            lane_id: "lane-1".into(),
            provider_id: "prov-p1".into(),
            origin_attempt_id: None,
            proxy_client_id: "pc-probe-1".into(),
            delivery_kind: "http_proxy".into(),
            proxy_host: "127.0.0.1".into(),
            proxy_port: edge_port,
            edge_use_tls: false,
            edge_http_port: Some(edge_port),
            edge_https_port: None,
            data_route_name: Some("direct".into()),
            data_proxy_url: None,
            auth_token: SecretString::new("tok_probe"),
            exit_ip: "136.61.22.225".into(),
            exit_country: "United States".into(),
            exit_region: Some("North Carolina".into()),
            exit_city: Some("Raleigh".into()),
            exit_isp: Some("Google Fiber Inc.".into()),
            exit_org: None,
            exit_as: None,
            exit_proxy: false,
            exit_hosting: false,
            latency_ms: Some(180),
            google_204_ms: None,
            x_200_ms: None,
            steady_mb_s: Some(2.0),
            post_verdict: Some("keep".into()),
            post_resi_prob: None,
            state: "ready".into(),
        },
        1,
        1,
    )
    .unwrap();

    let slot_table = SlotTable::new(1, 18001);
    let coord = Coordinator::new(
        cfg.clone(),
        lanes,
        db.clone(),
        slot_table.clone(),
        Arc::new(IpApiClient::new(ip_mock.uri())),
        ResilientScorer::from_config(&cfg, db.clone()),
        NotifierManager::from_config(&cfg.notify, db.clone()),
    )
    .unwrap();

    // 1st probe fails -> must mark suspected_down, NOT remove yet
    coord.run_probe_cycle(Some(1), false).await.unwrap();
    let n1 = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(n1.state, "suspected_down");
    assert_eq!(slot_table.ready_count(), 1);

    // 2nd confirmation probe fails -> removes proxy, clears slot, emits pool_depleted webhook
    coord.run_probe_cycle(Some(1), true).await.unwrap();
    assert!(db.get_active_node_by_slot(1).unwrap().is_none());
    assert_eq!(slot_table.ready_count(), 0);
    assert_eq!(db.get_lane("lane-1").unwrap().unwrap().state, "idle");
}

/// Starts a simple HTTP CONNECT forward proxy (simulating an upstream relay listener).
async fn start_mock_relay_proxy(
    alive_flag: Arc<Mutex<bool>>,
    seen_hits: Arc<Mutex<usize>>,
    delay_ms: u64,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let alive = alive_flag.clone();
            let hits = seen_hits.clone();
            tokio::spawn(async move {
                if !*alive.lock().unwrap() {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let mut data = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let Ok(n) = client.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&tmp[..n]);
                    if data.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&data);
                let target = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("");
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                *hits.lock().unwrap() += 1;
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn test_data_plane_falls_back_from_broken_direct_to_best_relay_and_probe_failover() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;

    let ip_slot = Arc::new(Mutex::new("136.61.22.225".to_string()));
    let speed_slot = Arc::new(Mutex::new(2_500_000usize));
    let target_port = start_mock_target_server(ip_slot.clone(), speed_slot.clone()).await;

    let mut behaviors = HashMap::new();
    behaviors.insert("tok_relay_node".to_string(), ("136.61.22.225".to_string(), 2_500_000));
    let edge_alive = Arc::new(Mutex::new(true));
    let edge_port = start_mock_urnetwork_edge(
        Arc::new(behaviors),
        ip_slot,
        speed_slot,
        Arc::new(Mutex::new(Vec::new())),
        edge_alive,
    )
    .await;

    // Two relays: "slow-relay" (alive, 120ms latency) and "fast-relay" (alive, 0ms latency),
    // plus "dead-relay" (returns 502). Direct points to a closed dead port so direct MUST fail!
    let dead_direct_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let dead_relay_alive = Arc::new(Mutex::new(false));
    let dead_relay_port = start_mock_relay_proxy(dead_relay_alive, Arc::new(Mutex::new(0)), 0).await;
    let slow_relay_alive = Arc::new(Mutex::new(true));
    let slow_relay_hits = Arc::new(Mutex::new(0usize));
    let slow_relay_port = start_mock_relay_proxy(slow_relay_alive, slow_relay_hits.clone(), 120).await;
    let fast_relay_alive = Arc::new(Mutex::new(true));
    let fast_relay_hits = Arc::new(Mutex::new(0usize));
    let fast_relay_port = start_mock_relay_proxy(fast_relay_alive.clone(), fast_relay_hits.clone(), 0).await;

    // Note: URnetwork edge listens on edge_port (http), while direct https_proxy_port is dead_direct_port!
    Mock::given(method("POST"))
        .and(path("/network/find-provider-locations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "locations": [{
                "location_id": "loc-ral", "country_code": "US", "location_type": "city",
                "city": "Raleigh", "region": "North Carolina", "provider_count": 1
            }]
        })))
        .mount(&ur_mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/network/find-providers2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "providers": [{
                "client_id": "prov-r1", "estimated_bytes_per_second": 3000000, "tier": 1,
                "location": {"city": "Raleigh", "region": "North Carolina", "country_code": "US"}
            }]
        })))
        .mount(&ur_mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/network/auth-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "client_id": "pc-r1",
            "proxy_config_result": {
                "auth_token": "tok_relay_node",
                "proxy_host": "127.0.0.1",
                "http_proxy_port": edge_port,
                "https_proxy_port": dead_direct_port
            }
        })))
        .mount(&ur_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/json/136.61.22.225"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "North Carolina",
            "city": "Raleigh", "isp": "Google Fiber Inc.", "org": "Google Fiber Inc",
            "as": "AS16591 Google Fiber Inc.", "proxy": false, "hosting": false, "query": "136.61.22.225"
        })))
        .mount(&ip_mock)
        .await;

    let mut cfg = base_test_config(ur_mock.uri(), ip_mock.uri(), target_port);
    cfg.data_plane.prefer_direct = true;
    cfg.data_plane.direct_use_https_proxy = true;
    cfg.data_plane.benchmark_rounds = 2;
    cfg.data_plane.probe_timeout_secs = 5;
    cfg.data_plane.relays = vec![
        resipool::config::RelayConfig {
            name: "dead-relay".into(),
            proxy: format!("http://127.0.0.1:{dead_relay_port}"),
            proxy_env: None,
            use_tls: false,
        },
        resipool::config::RelayConfig {
            name: "slow-relay".into(),
            proxy: format!("http://127.0.0.1:{slow_relay_port}"),
            proxy_env: None,
            use_tls: false,
        },
        resipool::config::RelayConfig {
            name: "fast-relay".into(),
            proxy: format!("http://127.0.0.1:{fast_relay_port}"),
            proxy_env: None,
            use_tls: false,
        },
    ];
    let cfg = Arc::new(cfg);

    let db = Database::open_in_memory().unwrap();
    let lanes = vec![ResolvedLane {
        lane_id: "lane-1".into(),
        label: "acc-1".into(),
        cred_source: "test".into(),
        api_key: SecretString::new("urn_test_key"),
        enabled: true,
        // Deliberately unreachable control proxy for API? No, API uses mock ur_mock.
        control_proxy: None,
    }];
    let slot_table = SlotTable::new(1, 18001);
    let coord = Coordinator::new(
        cfg.clone(),
        lanes,
        db.clone(),
        slot_table.clone(),
        Arc::new(IpApiClient::new(ip_mock.uri())),
        ResilientScorer::from_config(&cfg, db.clone()),
        NotifierManager::from_config(&cfg.notify, db.clone()),
    )
    .unwrap();

    let admitted = coord.run_screening_round(None).await.unwrap();
    assert_eq!(admitted, 1);

    let node = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(
        node.data_route_name.as_deref(),
        Some("fast-relay"),
        "should select fastest/highest-score healthy relay after direct failed"
    );
    assert!(!node.edge_use_tls);
    assert_eq!(node.proxy_port, edge_port);
    assert_eq!(node.edge_https_port, Some(dead_direct_port));

    // Verify REST API exposes route name ("fast-relay") but NOT the internal proxy URL!
    let (cmd_tx, _cmd_rx) = mpsc::channel(4);
    let router = build_router(ApiState {
        cfg: cfg.clone(),
        db: db.clone(),
        slot_table: slot_table.clone(),
        cmd_tx,
        api_token: None,
    });
    let resp = router
        .oneshot(Request::builder().uri("/api/v1/proxies/1").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body = String::from_utf8(axum::body::to_bytes(resp.into_body(), 65536).await.unwrap().to_vec()).unwrap();
    let val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(val["data_route"], "fast-relay");
    assert_eq!(val["edge_tls"], false);
    assert!(!body.contains(&format!(":{fast_relay_port}")), "must not leak internal relay URL");

    // Simulate fast-relay outage -> probe MUST seamlessly fail over to slow-relay without killing the node!
    *fast_relay_alive.lock().unwrap() = false;
    let probe_msg = coord.run_probe_cycle(Some(1), false).await.unwrap();
    assert!(probe_msg.contains("removed=0"), "probe should fail over, not remove: {probe_msg}");

    let node_after = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(node_after.state, "ready");
    assert_eq!(node_after.data_route_name.as_deref(), Some("slow-relay"));
    assert_eq!(
        slot_table.get(1).unwrap().data_route_name.as_deref(),
        Some("slow-relay")
    );
}

#[tokio::test]
async fn test_net_coffee_rejects_proxy_and_vpn_even_when_ip_api_is_clean() {
    use resipool::intel::net_coffee::{CompositeIpIntel, NetCoffeeClient, NetCoffeePolicy};
    use resipool::intel::IpIntelProvider;

    let ip_api_mock = MockServer::start().await;
    let nc_mock = MockServer::start().await;

    // ip-api says clean for both IPs
    Mock::given(method("GET"))
        .and(path("/json/173.66.95.226"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "Virginia",
            "city": "Arlington", "isp": "Verizon Business", "org": "Verizon Business",
            "as": "AS701 Verizon Business", "proxy": false, "hosting": false, "query": "173.66.95.226"
        })))
        .mount(&ip_api_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/json/136.61.22.225"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "North Carolina",
            "city": "Raleigh", "isp": "Google Fiber Inc.", "org": "Google Fiber Inc",
            "as": "AS16591 Google Fiber Inc.", "proxy": false, "hosting": false, "query": "136.61.22.225"
        })))
        .mount(&ip_api_mock)
        .await;

    // ip.net.coffee flags 173.66.95.226 as Proxy, and 136.61.22.225 as clean
    Mock::given(method("GET"))
        .and(path("/api/ip/lookup/173.66.95.226"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ip": "173.66.95.226", "isResidential": true, "is_datacenter": false,
            "is_proxy": true, "is_vpn": false, "is_tor": false, "trust_score": 94
        })))
        .mount(&nc_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/ip/lookup/136.61.22.225"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ip": "136.61.22.225", "isResidential": true, "is_datacenter": false,
            "is_proxy": false, "is_vpn": false, "is_tor": false, "trust_score": 100
        })))
        .mount(&nc_mock)
        .await;

    let intel = CompositeIpIntel::new(
        Arc::new(IpApiClient::new(ip_api_mock.uri())),
        Some(NetCoffeeClient::new(nc_mock.uri())),
        NetCoffeePolicy::default(),
    );

    let bad = intel.lookup("173.66.95.226").await.unwrap();
    assert!(bad.proxy, "net.coffee is_proxy=true must mark proxy=true");
    assert_eq!(bad.net_coffee_score, Some(94));
    assert!(bad.purity_summary().contains("net.coffee"));

    let good = intel.lookup("136.61.22.225").await.unwrap();
    assert!(!good.proxy && !good.vpn && !good.tor && !good.hosting);
    assert_eq!(good.net_coffee_score, Some(100));

    // Also verify VPN-only flag rejects via full verify_pinned_proxy!
    Mock::given(method("GET"))
        .and(path("/json/99.190.44.223"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success", "country": "United States", "regionName": "North Carolina",
            "city": "Cornelius", "isp": "AT&T", "org": "AT&T", "as": "AS7018",
            "proxy": false, "hosting": false, "query": "99.190.44.223"
        })))
        .mount(&ip_api_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/ip/lookup/99.190.44.223"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ip": "99.190.44.223", "isResidential": true, "is_datacenter": false,
            "is_proxy": false, "is_vpn": true, "is_tor": false, "trust_score": 95
        })))
        .mount(&nc_mock)
        .await;

    let vpn_info = intel.lookup("99.190.44.223").await.unwrap();
    assert!(!vpn_info.proxy);
    assert!(vpn_info.vpn, "net.coffee is_vpn=true must mark vpn=true");
}

#[tokio::test]
async fn test_n_plus_2_standby_replace_keepalive_only_and_slow_speed_test_trigger() {
    let ur_mock = MockServer::start().await;
    let ip_mock = MockServer::start().await;

    let ip_slot = Arc::new(Mutex::new("136.61.22.225".to_string()));
    let speed_slot = Arc::new(Mutex::new(2_500_000usize));
    let target_port = start_mock_target_server(ip_slot.clone(), speed_slot.clone()).await;

    let mut behaviors = HashMap::new();
    behaviors.insert("tok_p1".to_string(), ("136.61.22.225".to_string(), 2_500_000));
    behaviors.insert("tok_st1".to_string(), ("73.10.20.99".to_string(), 2_500_000));
    behaviors.insert("tok_st2".to_string(), ("73.10.20.100".to_string(), 2_500_000));
    let alive = Arc::new(Mutex::new(true));
    let edge_port = start_mock_urnetwork_edge(
        Arc::new(behaviors),
        ip_slot.clone(),
        speed_slot.clone(),
        Arc::new(Mutex::new(Vec::new())),
        alive,
    )
    .await;

    Mock::given(method("POST"))
        .and(path("/network/remove-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&ur_mock)
        .await;

    let mut cfg = base_test_config(ur_mock.uri(), ip_mock.uri(), target_port);
    cfg.general.target_watermark = 1;
    cfg.general.standby_slots = 2;
    cfg.probe.interval_secs = 300;
    cfg.probe.jitter_secs = 45;
    cfg.probe.speed_test_interval_mins = 60;
    cfg.probe.speed_test_jitter_mins = 5;
    let cfg = Arc::new(cfg);

    let db = Database::open_in_memory().unwrap();
    let lanes: Vec<ResolvedLane> = ["lane-1", "lane-2", "lane-3"]
        .into_iter()
        .map(|id| ResolvedLane {
            lane_id: id.into(),
            label: id.into(),
            cred_source: "test".into(),
            api_key: SecretString::new(format!("urn_test_{id}")),
            enabled: true,
            control_proxy: None,
        })
        .collect();
    db.sync_lanes_from_config(&lanes).unwrap();
    for pid in ["prov-1", "prov-2", "prov-3"] {
        db.upsert_provider(&ProviderUpsert {
            provider_id: pid.into(),
            annotated_city: Some("Raleigh".into()),
            annotated_region: Some("North Carolina".into()),
            country_code: Some("US".into()),
            provider_count: Some(2),
            estimated_bps: Some(3_000_000),
            tier: Some(1),
            source_pool: "city:Raleigh,North Carolina".into(),
        })
        .unwrap();
    }

    let mk_node = |lane_id: &str, pid: &str, pcid: &str, tok: &str, ip: &str| NewPoolNode {
        lane_id: lane_id.into(),
        provider_id: pid.into(),
        origin_attempt_id: None,
        proxy_client_id: pcid.into(),
        delivery_kind: "http_proxy".into(),
        proxy_host: "127.0.0.1".into(),
        proxy_port: edge_port,
        edge_use_tls: false,
        edge_http_port: Some(edge_port),
        edge_https_port: None,
        data_route_name: Some("direct".into()),
        data_proxy_url: None,
        auth_token: SecretString::new(tok),
        exit_ip: ip.into(),
        exit_country: "United States".into(),
        exit_region: Some("North Carolina".into()),
        exit_city: Some("Raleigh".into()),
        exit_isp: Some("Google Fiber Inc.".into()),
        exit_org: None,
        exit_as: None,
        exit_proxy: false,
        exit_hosting: false,
        latency_ms: Some(100),
        google_204_ms: None,
        x_200_ms: None,
        steady_mb_s: Some(2.0),
        post_verdict: Some("keep".into()),
        post_resi_prob: None,
        state: "ready".into(),
    };

    // 1) Admit primary slot 1 (lane-1)
    let slot_table = SlotTable::new(1, 18001);
    let coord = Coordinator::new(
        cfg.clone(),
        lanes,
        db.clone(),
        slot_table.clone(),
        Arc::new(IpApiClient::new(ip_mock.uri())),
        ResilientScorer::from_config(&cfg, db.clone()),
        NotifierManager::from_config(&cfg.notify, db.clone()),
    )
    .unwrap();
    let r1 = db
        .admit_or_replace_suspected_atomic(
            &mk_node("lane-1", "prov-1", "pc-1", "tok_p1", "136.61.22.225"),
            1,
            2,
            1,
        )
        .unwrap();
    let p1_id = match r1 {
        resipool::db::repo_pool::AdmitResult::Admitted(n) => {
            assert_eq!(n.state, "ready");
            assert_eq!(n.slot_no, Some(1));
            n.id
        }
        other => panic!("expected Admitted ready, got {other:?}"),
    };
    assert!(!coord.is_screening_needed().unwrap());

    // 2) Mark primary slot 1 suspected_down -> N+2 screening MUST turn ON immediately!
    db.mark_node_suspected_down(p1_id).unwrap();
    assert!(coord.is_screening_needed().unwrap());

    // 3) While slot 1 is still suspected_down, lane-2 finishes -> MUST immediately replace slot 1!
    let r2 = db
        .admit_or_replace_suspected_atomic(
            &mk_node("lane-2", "prov-2", "pc-2", "tok_st1", "73.10.20.99"),
            1,
            2,
            1,
        )
        .unwrap();
    match r2 {
        resipool::db::repo_pool::AdmitResult::ReplacedSuspected { admitted, replaced } => {
            assert_eq!(admitted.slot_no, Some(1));
            assert_eq!(admitted.lane_id, "lane-2");
            assert_eq!(replaced.id, p1_id);
        }
        other => panic!("expected ReplacedSuspected, got {other:?}"),
    }
    assert_eq!(db.get_lane("lane-1").unwrap().unwrap().state, "idle");
    assert_eq!(db.get_lane("lane-2").unwrap().unwrap().state, "holding");

    // 4) If primary is healthy (recovered) when lane-3 finishes -> MUST be kept as warm standby!
    let r3 = db
        .admit_or_replace_suspected_atomic(
            &mk_node("lane-3", "prov-3", "pc-3", "tok_st2", "73.10.20.100"),
            1,
            2,
            1,
        )
        .unwrap();
    match r3 {
        resipool::db::repo_pool::AdmitResult::Admitted(st) => {
            assert_eq!(st.state, "standby");
            assert_eq!(st.slot_no, None);
        }
        other => panic!("expected Admitted standby, got {other:?}"),
    }
    assert_eq!(db.count_standby_nodes().unwrap(), 1);
    assert_eq!(db.get_lane("lane-3").unwrap().unwrap().state, "standby");
    // Standby must NEVER be picked as an idle lane for screening!
    let idle = db.pick_idle_lanes_for_screening(20, 5).unwrap();
    assert_eq!(idle, vec!["lane-1"]);

    // 5) Periodic speed test for forced slot 1 runs only on slot 1 (not standby).
    coord.sync_slot_table_and_delivery();
    let tested = coord.run_speed_test_cycle(Some(1)).await.unwrap();
    assert_eq!(tested, 1);

    // 6) Simulate slow/incomplete speed test (< retention floor) on primary slot 1:
    //    - 1st strike: MUST stay `ready` with slow_speed_strikes=1 (debounce!)
    //    - 2nd strike: MUST mark suspected_down(reason=slow), NOT be washed back by ipify keepalive,
    //      and IMMEDIATELY promote warm standby (lane-3) into slot 1!
    let mut bad_behaviors = HashMap::new();
    bad_behaviors.insert("tok_st1".to_string(), ("73.10.20.99".to_string(), 100_000usize)); // < 2MB min!
    let slow_edge = start_mock_urnetwork_edge(
        Arc::new(bad_behaviors),
        ip_slot,
        speed_slot,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(true)),
    )
    .await;
    let cur = db.get_active_node_by_slot(1).unwrap().unwrap();
    // Simulate all routes to this residential node being slow by pointing both proxy_port and edge_http_port at slow_edge.
    let slow_node = NewPoolNode {
        lane_id: cur.lane_id.clone(),
        provider_id: cur.provider_id.clone(),
        origin_attempt_id: None,
        proxy_client_id: cur.proxy_client_id.clone(),
        delivery_kind: "http_proxy".into(),
        proxy_host: "127.0.0.1".into(),
        proxy_port: slow_edge,
        edge_use_tls: false,
        edge_http_port: Some(slow_edge),
        edge_https_port: None,
        data_route_name: Some("direct".into()),
        data_proxy_url: None,
        auth_token: cur.auth_token.clone(),
        exit_ip: cur.exit_ip.clone(),
        exit_country: cur.exit_country.clone(),
        exit_region: cur.exit_region.clone(),
        exit_city: cur.exit_city.clone(),
        exit_isp: cur.exit_isp.clone(),
        exit_org: cur.exit_org.clone(),
        exit_as: cur.exit_as.clone(),
        exit_proxy: false,
        exit_hosting: false,
        latency_ms: Some(100),
        google_204_ms: None,
        x_200_ms: None,
        steady_mb_s: Some(2.0),
        post_verdict: Some("keep".into()),
        post_resi_prob: None,
        state: "ready".into(),
    };
    db.deactivate_pool_node(cur.id, "retired", "test_swap").unwrap();
    let cur = db.admit_pool_node_atomic(&slow_node, 1, 1).unwrap().unwrap();

    // 1st strike: still ready, strikes == 1
    coord.run_speed_test_cycle(Some(1)).await.unwrap();
    let after_1 = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(after_1.state, "ready", "1st slow strike must debounce before replacing");
    assert_eq!(after_1.slow_speed_strikes, 1);

    // Verify keepalive update_node_probe_ok does NOT clear a `slow` suspected_down node
    db.mark_node_suspected_down_with_reason(cur.id, "slow").unwrap();
    db.update_node_probe_ok(cur.id, 120, None).unwrap();
    let still_slow = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(still_slow.state, "suspected_down");
    assert_eq!(still_slow.suspected_reason.as_deref(), Some("slow"));

    // 2nd strike: confirmed slow -> warm standby (lane-3) immediately replaces slot 1!
    coord.run_speed_test_cycle(Some(1)).await.unwrap();
    let after = db.get_active_node_by_slot(1).unwrap().unwrap();
    assert_eq!(after.lane_id, "lane-3", "warm standby must immediately replace slow primary slot");
    assert_eq!(after.state, "ready");
    assert_eq!(db.count_standby_nodes().unwrap(), 0);
}
