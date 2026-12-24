//! Read-only live smoke test against real URnetwork API + configured Decisions API.
//! Strictly READ-ONLY: NEVER calls `auth-client` or `remove-client`, leaving any active
//! residential proxy untouched.
//!
//! Run manually with:
//!   DECISION_API_BASE_URL=https://... DECISION_API_KEY=... DECISION_API_MODEL=... \
//!   cargo test --test live_readonly_smoke -- --ignored --nocapture

use std::path::PathBuf;

use resipool::config::{CandidatesConfig, Config, DecisionDialect, LaneConfig, ScorerMode};
use resipool::db::Database;
use resipool::intel::rules::RuleSet;
use resipool::pipeline::candidate::generate_candidates;
use resipool::scorer::{HistoricalStats, ResilientScorer};
use resipool::urnetwork::client::UrNetworkClient;

#[tokio::test]
#[ignore]
async fn live_readonly_urnetwork_candidates_to_decisions_api() {
    let _ = dotenvy::dotenv();

    let mut cfg = Config {
        general: Default::default(),
        proxy: Default::default(),
        api: Default::default(),
        quota: Default::default(),
        circuit_breaker: Default::default(),
        probe: Default::default(),
        verify: Default::default(),
        data_plane: Default::default(),
        candidates: CandidatesConfig {
            states: vec!["North Carolina".into()],
            national_fetch_rounds: 0,
            ..Default::default()
        },
        cooldown_hours: Default::default(),
        scorer: Default::default(),
        lanes: vec![LaneConfig {
            lane_id: "lane-1".into(),
            label: "acc-1".into(),
            cred_file: Some(PathBuf::from("./lanes/lane-1.json")),
            api_key_env: None,
            enabled: true,
            control_proxy: None,
            control_proxy_env: None,
        }],
        notify: Default::default(),
    };
    cfg.scorer.mode = ScorerMode::Decisions;
    cfg.scorer.dialect = DecisionDialect::OpenAiGa;
    cfg.scorer.batch_size = 10;

    let lanes = cfg.resolve_lanes().expect("resolve lanes/lane-1.json");
    let lane = &lanes[0];
    let ur = UrNetworkClient::new(
        &cfg.general.urnetwork_base_url,
        lane.api_key.clone(),
        lane.control_proxy.as_ref(),
        30,
    )
    .expect("build UrNetworkClient");

    // 1. Read-only GET /network/proxies
    let proxies = ur.list_proxies().await.expect("GET /network/proxies");
    println!(
        "LIVE URnetwork /network/proxies OK: active_count={}",
        proxies.clients.len()
    );

    // 2. Read-only candidate fetch for North Carolina small cities
    let db = Database::open_in_memory().unwrap();
    let rules = RuleSet::from_db_entries(&[]);
    let cands = generate_candidates(&ur, &cfg.candidates, &rules, &db)
        .await
        .expect("generate_candidates");
    println!(
        "LIVE URnetwork NC small-city candidates fetched: {}",
        cands.len()
    );
    assert!(!cands.is_empty(), "expected at least 1 NC candidate");

    let sample: Vec<_> = cands.into_iter().take(5).collect();

    // 3. Score real candidates via configured Decisions API
    let scorer = ResilientScorer::from_config(&cfg, db.clone());
    let scored = scorer
        .score_pre_batch(&sample, &HistoricalStats::default())
        .await;
    assert_eq!(scored.len(), sample.len());
    for (c, s) in sample.iter().zip(scored.iter()) {
        let mbps = c.estimated_bps.unwrap_or(0) as f64 * 8.0 / 1_000_000.0;
        println!(
            "  city={:?} est={:.1}Mbps -> scorer={} action={:?} score={:.2} conf={:.2} signal={}",
            c.annotated_city, mbps, s.scorer_kind, s.action, s.resi_score, s.confidence, s.signal
        );
    }
    assert!(
        scored[0].scorer_kind.starts_with("decisions:"),
        "expected Decisions API scorer, got {}",
        scored[0].scorer_kind
    );
    let usage = db.get_scorer_usage_today().unwrap();
    println!(
        "LIVE Decisions API usage recorded: calls={} input_tokens={} fallbacks={}",
        usage.calls, usage.input_tokens, usage.fallback_count
    );
    assert_eq!(usage.calls, 1);
    assert_eq!(usage.fallback_count, 0);
}
