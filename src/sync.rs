use serde_json::Value;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::config::attach_cluster_hmac_headers;
use crate::models::DeskAppState;

const DESK_UPSTREAM_ACTIVE_POLL_MS: u64 = 1_500;
const DESK_IDLE_POLL_SKIP_MULTIPLIER: u64 = 3;

/// 单向后台遥测同步协程：从管控端拉取已剥离密钥与内部路由规则的只读脱敏快照，有活跃订阅时按 `1.5s` 同步，无订阅时自动降频至 `4.5s` 并在帧未变更时跳过广播。
pub fn spawn_sanitized_telemetry_poller(
    sync_state: DeskAppState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let snap_url = format!(
            "{}/api/v1/cluster/internal/desk-snapshot",
            sync_state.upstream_base
        );
        let mut ticker = tokio::time::interval(Duration::from_millis(DESK_UPSTREAM_ACTIVE_POLL_MS));
        let mut tick_seq: u64 = 0;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = ticker.tick() => {
                    tick_seq = tick_seq.wrapping_add(1);
                    let has_subs = sync_state.rcu_broadcaster.subscriber_count() > 0;
                    let cache_warm = !sync_state.rcu_broadcaster.latest_cached_json().is_empty();
                    if !has_subs && cache_warm && !tick_seq.is_multiple_of(DESK_IDLE_POLL_SKIP_MULTIPLIER) {
                        continue;
                    }
                    match attach_cluster_hmac_headers(
                        sync_state.http_client.get(&snap_url),
                        &sync_state.cluster_secret,
                        "GET",
                        "/api/v1/cluster/internal/desk-snapshot",
                    )
                    .send()
                    .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            if let Ok(raw_text) = resp.text().await {
                                if let Ok(parsed) = serde_json::from_str::<Value>(&raw_text) {
                                    *sync_state.latest_snapshot.write() = parsed;
                                    sync_state.rcu_broadcaster.publish_frame(raw_text);
                                }
                            }
                        }
                        Ok(resp) => {
                            warn!(status = %resp.status(), "Upstream desk-snapshot sync non-200");
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    })
}
