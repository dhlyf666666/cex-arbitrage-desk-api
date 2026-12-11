use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use cex_arbitrage_desk_api::config::{
    resolve_cluster_secret, validate_upstream_transport, DeskCliArgs,
};
use cex_arbitrage_desk_api::handlers::build_desk_router;
use cex_arbitrage_desk_api::models::DeskAppState;
use cex_arbitrage_desk_api::rcu::RcuSnapshotBroadcaster;
use cex_arbitrage_desk_api::sync::spawn_sanitized_telemetry_poller;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,arb_desk_api=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    let args = DeskCliArgs::parse();
    validate_upstream_transport(&args.admin_upstream, args.allow_insecure_http)?;
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_millis(2_500))
        .build()?;

    let state = DeskAppState {
        upstream_base: args.admin_upstream.trim_end_matches('/').to_string(),
        cluster_secret: resolve_cluster_secret(),
        http_client,
        sessions: Arc::new(DashMap::new()),
        latest_snapshot: Arc::new(RwLock::new(json!({}))),
        rcu_broadcaster: RcuSnapshotBroadcaster::new(),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sync_handle = spawn_sanitized_telemetry_poller(state.clone(), shutdown_rx);
    let app = build_desk_router(state);

    let addr: SocketAddr = format!("{}:{}", args.host, args.port).parse()?;
    let listener = TcpListener::bind(addr).await?;
    info!(
        "Standalone Read-Only arb-desk-api listening on http://{} (Upstream cluster: {})",
        addr, args.admin_upstream
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        })
        .await?;

    let _ = sync_handle.await;
    Ok(())
}
