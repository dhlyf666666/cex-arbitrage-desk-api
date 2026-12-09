use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

use crate::rcu::RcuSnapshotBroadcaster;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    SuperAdmin,
    RiskOfficer,
    QuantOperator,
    Viewer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacUserPublic {
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub enabled: bool,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default)]
    pub last_login_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeskSession {
    pub session_id: String,
    pub token: String,
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub portal: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Deserialize)]
pub struct DeskLoginPayload {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct WsTokenQuery {
    pub token: Option<String>,
}

#[derive(Clone)]
pub struct DeskAppState {
    pub upstream_base: String,
    pub cluster_secret: String,
    pub http_client: reqwest::Client,
    pub sessions: Arc<DashMap<String, DeskSession>>,
    pub latest_snapshot: Arc<RwLock<Value>>,
    pub rcu_broadcaster: RcuSnapshotBroadcaster,
}
