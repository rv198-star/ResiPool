use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use reqwest::header::AUTHORIZATION;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use crate::api::{build_router, ApiState};
use crate::config::Config;
use crate::coordinator::Coordinator;
use crate::db::Database;
use crate::intel::ip_api::IpApiClient;
use crate::intel::net_coffee::{CompositeIpIntel, NetCoffeeClient, NetCoffeePolicy};
use crate::intel::IpIntelProvider;
use crate::notify::NotifierManager;
use crate::proxy_gateway::slot_table::SlotTable;
use crate::proxy_gateway::start_proxy_gateway;
use crate::scorer::ResilientScorer;

#[derive(Debug, Parser)]
#[command(
    name = "resipool",
    version,
    about = "URnetwork US residential proxy pool with local HTTP/SOCKS5 gateway, REST API, and Decisions API scoring"
)]
pub struct Cli {
    /// Path to config.toml
    #[arg(short, long, env = "RESIPOOL_CONFIG", default_value = "./config/config.toml")]
    pub config: PathBuf,

    /// REST API base URL for management CLI commands
    #[arg(long, env = "RESIPOOL_API_URL", default_value = "http://127.0.0.1:18080")]
    pub api_url: String,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the daemon (Coordinator + N local HTTP/SOCKS5 proxy ports + REST API)
    Daemon,
    /// Show pool watermark, lane states, quota usage, and scorer budget
    Status,
    /// List all local proxy slots with ports, latency, bandwidth, exit IP, and location
    List,
    /// Retire a slot's active proxy and optionally rescreen a replacement
    Retire {
        slot: usize,
        #[arg(long)]
        no_rescreen: bool,
    },
    /// Trigger an immediate health probe for a slot (or all slots)
    Probe { slot: Option<usize> },
    /// Manually trigger screening if pool is below watermark
    Rescreen {
        #[arg(long)]
        lane: Option<String>,
    },
    /// Reset transport circuit breaker for one or all lanes
    CircuitReset {
        #[arg(long)]
        lane: Option<String>,
    },
    /// Show historical label statistics (hit rate by outcome, scorer, source)
    Stats {
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
    /// Manage dynamic hard rules (dc_city, hosting_keyword, hosting_asn, resi_allow_isp, resi_allow_asn)
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    List,
    Add {
        kind: String,
        value: String,
        #[arg(long)]
        note: Option<String>,
    },
}

pub async fn run(cli: Cli) -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    match cli.command {
        Commands::Daemon => run_daemon(&cli.config).await,
        Commands::Status => {
            let v = api_request(&cli.api_url, reqwest::Method::GET, "/api/v1/status", None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::List => {
            let v = api_request(&cli.api_url, reqwest::Method::GET, "/api/v1/proxies", None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::Retire { slot, no_rescreen } => {
            let path = format!("/api/v1/proxies/{slot}/retire?rescreen={}", !no_rescreen);
            let v = api_request(&cli.api_url, reqwest::Method::POST, &path, None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::Probe { slot } => {
            let path = match slot {
                Some(s) => format!("/api/v1/proxies/{s}/probe"),
                None => "/api/v1/probe".to_string(),
            };
            let v = api_request(&cli.api_url, reqwest::Method::POST, &path, None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::Rescreen { lane } => {
            let path = match lane {
                Some(l) => format!("/api/v1/rescreen?lane_id={l}"),
                None => "/api/v1/rescreen".to_string(),
            };
            let v = api_request(&cli.api_url, reqwest::Method::POST, &path, None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::CircuitReset { lane } => {
            let path = match lane {
                Some(l) => format!("/api/v1/circuit/reset?lane_id={l}"),
                None => "/api/v1/circuit/reset".to_string(),
            };
            let v = api_request(&cli.api_url, reqwest::Method::POST, &path, None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::Stats { days } => {
            let path = format!("/api/v1/stats?days={days}");
            let v = api_request(&cli.api_url, reqwest::Method::GET, &path, None).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Commands::Rules { action } => match action {
            RulesAction::List => {
                let v = api_request(&cli.api_url, reqwest::Method::GET, "/api/v1/rules", None).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                Ok(())
            }
            RulesAction::Add { kind, value, note } => {
                let body = serde_json::json!({ "kind": kind, "value": value, "note": note });
                let v = api_request(&cli.api_url, reqwest::Method::POST, "/api/v1/rules", Some(body)).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
                Ok(())
            }
        },
    }
}

async fn run_daemon(config_path: &PathBuf) -> anyhow::Result<()> {
    let cfg = Arc::new(Config::load_from_path(config_path)?);
    let resolved_lanes = cfg.resolve_lanes()?;
    let db = Database::open(&cfg.db_path())?;
    let slot_table = SlotTable::new(cfg.general.target_watermark, cfg.proxy.port_base);
    let primary_intel: Arc<dyn IpIntelProvider> =
        Arc::new(IpApiClient::new(cfg.general.ip_intel_base_url.clone()));
    let intel: Arc<dyn IpIntelProvider> = if cfg.verify.ip_net_coffee_enabled {
        Arc::new(CompositeIpIntel::new(
            primary_intel,
            Some(NetCoffeeClient::new(cfg.verify.ip_net_coffee_base_url.clone())),
            NetCoffeePolicy {
                reject_proxy: cfg.verify.require_net_coffee_no_proxy,
                reject_vpn: cfg.verify.require_net_coffee_no_vpn,
                reject_tor: cfg.verify.require_net_coffee_no_tor,
                reject_datacenter: cfg.verify.require_net_coffee_no_datacenter,
            },
        ))
    } else {
        primary_intel
    };
    let scorer = ResilientScorer::from_config(&cfg, db.clone());
    let notifier = NotifierManager::from_config(&cfg.notify, db.clone());

    let coordinator = Coordinator::new(
        cfg.clone(),
        resolved_lanes,
        db.clone(),
        slot_table.clone(),
        intel,
        scorer,
        notifier,
    )?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = mpsc::channel(64);

    // 1) Start N local mixed HTTP/SOCKS5 proxy slot listeners
    let ports = start_proxy_gateway(&cfg, slot_table.clone(), shutdown_rx.clone()).await?;
    tracing::info!(?ports, bind = %cfg.proxy.bind_addr, "local proxy gateway started");

    // 2) Start Axum REST API server
    let api_addr = format!("{}:{}", cfg.api.bind_addr, cfg.api.port);
    let api_listener = TcpListener::bind(&api_addr).await?;
    let api_state = ApiState {
        cfg: cfg.clone(),
        db: db.clone(),
        slot_table: slot_table.clone(),
        cmd_tx,
        api_token: cfg.resolved_api_token(),
    };
    let router = build_router(api_state);
    let mut api_shutdown = shutdown_rx.clone();
    let api_handle = tokio::spawn(async move {
        tracing::info!(addr = %api_addr, "REST API server listening");
        let _ = axum::serve(api_listener, router)
            .with_graceful_shutdown(async move {
                let _ = api_shutdown.changed().await;
            })
            .await;
    });

    // 3) Start Coordinator background loop
    let coord_handle = tokio::spawn(coordinator.run_daemon_loop(cmd_rx, shutdown_rx));

    // 4) Wait for SIGINT / SIGTERM
    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received; stopping services");
    let _ = shutdown_tx.send(true);
    let _ = tokio::join!(api_handle, coord_handle);
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn api_request(
    base_url: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let client = reqwest::Client::builder()
        .user_agent("resipool-cli/0.1")
        .build()?;
    let mut req = client.request(method, &url);
    if let Ok(tok) = std::env::var("RESIPOOL_API_TOKEN") {
        if !tok.trim().is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", tok.trim()));
        }
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let val: Value = resp.json().await?;
    if !status.is_success() {
        anyhow::bail!("API HTTP {status}: {val}");
    }
    Ok(val)
}
