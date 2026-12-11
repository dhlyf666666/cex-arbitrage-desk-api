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
    pub ticket: Option<String>,
    #[serde(default)]
    pub view: Option<String>,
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

impl DeskAppState {
    /// 计算观测端会话令牌或一次性临时票据的不可逆 `HMAC-SHA-256` 存储键。
    pub fn hash_token_key(&self, raw_token: &str) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.cluster_secret.as_bytes())
            .expect("HMAC accepts arbitrary key length");
        mac.update(b"desk_session_hmac_v1:");
        mac.update(raw_token.trim().as_bytes());
        format!("dhmac:{}", hex::encode(mac.finalize().into_bytes()))
    }

    /// 以 `HMAC-SHA-256` 摘要键保存会话，并擦除服务端结构体内原始 `token` 字段。
    pub fn store_session(&self, raw_token: &str, mut sess: DeskSession) {
        let key = self.hash_token_key(raw_token);
        sess.token = String::new();
        self.sessions.insert(key, sess);
    }

    /// 按原始令牌计算 `HMAC-SHA-256` 摘要键并移除会话。
    pub fn remove_session_by_token(&self, raw_token: &str) {
        let key = self.hash_token_key(raw_token);
        self.sessions.remove(&key);
    }
}
