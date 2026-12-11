use clap::Parser;
use std::env;

pub const CLUSTER_TOKEN_HEADER: &str = "x-cluster-node-token";
pub const CLUSTER_TIMESTAMP_HEADER: &str = "x-cluster-timestamp";
pub const CLUSTER_SIGNATURE_HEADER: &str = "x-cluster-signature";
pub const DESK_SESSION_TTL_MS: i64 = 86_400_000;
pub const DESK_WS_TICKET_TTL_MS: i64 = 30_000;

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

    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,
}

/// 校验非回环控制面上游地址必须启用 `https://` 传输加密。
pub fn validate_upstream_transport(upstream_url: &str, allow_insecure: bool) -> anyhow::Result<()> {
    let allow_env = env::var("ARB_ALLOW_INSECURE_CLUSTER_HTTP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if allow_insecure || allow_env || upstream_url.trim().is_empty() {
        return Ok(());
    }
    let parsed = url::Url::parse(upstream_url.trim())?;
    let host = parsed.host_str().unwrap_or_default().to_lowercase();
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if !is_loopback && parsed.scheme() != "https" {
        anyhow::bail!(
            "Security Policy: non-loopback admin_upstream '{}' must use https://",
            upstream_url
        );
    }
    Ok(())
}

/// 为发往控制面的内部只读 RPC 附加节点令牌与 `±30s` 时间窗防重放 `HMAC-SHA-256` 签名头。
pub fn attach_cluster_hmac_headers(
    req: reqwest::RequestBuilder,
    secret: &str,
    method: &str,
    path: &str,
) -> reqwest::RequestBuilder {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let ts_ms = chrono::Utc::now().timestamp_millis();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts arbitrary secret length");
    mac.update(format!("{}:{}:{}", ts_ms, method.to_uppercase(), path).as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    req.header(CLUSTER_TOKEN_HEADER, secret)
        .header(CLUSTER_TIMESTAMP_HEADER, ts_ms.to_string())
        .header(CLUSTER_SIGNATURE_HEADER, sig)
}

pub fn resolve_cluster_secret() -> String {
    match env::var("ARB_CLUSTER_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(secret) => secret,
        None => {
            tracing::warn!(
                "ARB_CLUSTER_SECRET is not set — falling back to local development cluster secret. Configure ARB_CLUSTER_SECRET in production!"
            );
            "arb-cluster-hmac-v3-default".to_string()
        }
    }
}
