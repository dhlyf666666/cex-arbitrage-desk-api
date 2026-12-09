use clap::Parser;
use std::env;

pub const CLUSTER_TOKEN_HEADER: &str = "x-cluster-node-token";
pub const DESK_SESSION_TTL_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "arb-desk-api",
    version = "4.0.0",
    about = "ArbitrageOS v4.0 Standalone Read-Only Observation Desk API Service (:8081)"
)]
pub struct DeskCliArgs {
    #[arg(long, default_value = "0.0.0.0")]
    pub host: String,

    #[arg(long, default_value_t = 8081)]
    pub port: u16,

    #[arg(long, default_value = "http://127.0.0.1:8080")]
    pub admin_upstream: String,
}

pub fn resolve_cluster_secret() -> String {
    env::var("ARB_CLUSTER_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "arb-cluster-hmac-v3-default".to_string())
}
