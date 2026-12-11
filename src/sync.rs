use serde_json::Value;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::config::attach_cluster_hmac_headers;
use crate::models::DeskAppState;

/// Background single-direction poller fetching sanitized read-only cluster snapshots
/// (with `accounts` vault entries and internal `rules` already stripped upstream).
pub fn spawn_sanitized_telemetry_poller(
    sync_state: DeskAppState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let snap_url = format!(
            "{}/api/v1/cluster/internal/desk-snapshot",
            sync_state.upstream_base
        );
        let mut ticker = tokio::time::interval(Duration::from_millis(350));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = ticker.tick() => {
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
