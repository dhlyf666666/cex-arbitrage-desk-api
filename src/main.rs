use std::env;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use clap::Parser;
use dashmap::DashMap;
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tower_http::cors::CorsLayer;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

pub const CLUSTER_TOKEN_HEADER: &str = "x-cluster-node-token";
const DESK_SESSION_TTL_MS: i64 = 86_400_000;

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

/// Zero-Lock Read-Copy-Update (RCU) shared JSON frame broadcaster for high-fanout Observation Desk WebSockets.
#[derive(Clone)]
pub struct RcuSnapshotBroadcaster {
    tx: Arc<watch::Sender<Arc<String>>>,
    rx: watch::Receiver<Arc<String>>,
    active_subscribers: Arc<AtomicUsize>,
}

pub struct RcuSubscription {
    pub rx: watch::Receiver<Arc<String>>,
    active_subscribers: Arc<AtomicUsize>,
}

impl Drop for RcuSubscription {
    fn drop(&mut self) {
        self.active_subscribers.fetch_sub(1, Ordering::Relaxed);
    }
}

impl RcuSnapshotBroadcaster {
    pub fn new() -> Self {
        let initial = Arc::new(String::new());
        let (tx, rx) = watch::channel(initial);
        Self {
            tx: Arc::new(tx),
            rx,
            active_subscribers: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn publish_frame(&self, json_frame: String) {
        let _ = self.tx.send(Arc::new(json_frame));
    }

    pub fn latest_cached_json(&self) -> Arc<String> {
        Arc::clone(&self.rx.borrow())
    }

    pub fn subscribe(&self) -> RcuSubscription {
        self.active_subscribers.fetch_add(1, Ordering::Relaxed);
        RcuSubscription {
            rx: self.rx.clone(),
            active_subscribers: Arc::clone(&self.active_subscribers),
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.active_subscribers.load(Ordering::Relaxed)
    }
}

impl Default for RcuSnapshotBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "arb-desk-api",
    version = "4.0.0",
    about = "ArbitrageOS v4.0 Standalone Read-Only Observation Desk API Service (:8081) — Zero Admin/Vault/Order Code"
)]
struct CliArgs {
    /// Bind host address
    #[arg(long, default_value = "0.0.0.0")]
    host: String,

    /// Read-Only Observation Desk API port
    #[arg(long, default_value_t = 8081)]
    port: u16,

    /// Upstream Admin Control-Plane internal endpoint for read-only sanitized telemetry sync & login verification
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    admin_upstream: String,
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

#[derive(Clone)]
pub struct DeskAppState {
    pub upstream_base: String,
    pub cluster_secret: String,
    pub http_client: reqwest::Client,
    pub sessions: Arc<DashMap<String, DeskSession>>,
    pub latest_snapshot: Arc<RwLock<Value>>,
    pub rcu_broadcaster: RcuSnapshotBroadcaster,
}

#[derive(Debug, Deserialize)]
struct DeskLoginPayload {
    username: String,
    password: String,
}

#[derive(Debug, Default, Deserialize)]
struct WsTokenQuery {
    token: Option<String>,
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn verify_desk_session(
    token_opt: Option<&str>,
    state: &DeskAppState,
) -> Result<DeskSession, (StatusCode, Json<Value>)> {
    let Some(tok) = token_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "auth_required": true,
                "error": "Unauthorized: valid Observation Desk session required"
            })),
        ));
    };

    let now = Utc::now().timestamp_millis();
    let Some(sess) = state.sessions.get(tok).map(|e| e.value().clone()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "auth_required": true,
                "error": "Unauthorized: session expired or signed out"
            })),
        ));
    };

    if sess.expires_at_ms <= now {
        state.sessions.remove(tok);
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "auth_required": true,
                "error": "Unauthorized: session expired"
            })),
        ));
    }

    // Real-time upstream status check: revoke session immediately if account was disabled by SuperAdmin
    if !state.upstream_base.is_empty() {
        let check_url = format!(
            "{}/api/v1/cluster/internal/user-status/{}",
            state.upstream_base, sess.username
        );
        if let Ok(resp) = state
            .http_client
            .get(&check_url)
            .header(CLUSTER_TOKEN_HEADER, &state.cluster_secret)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<Value>().await {
                    if body["user"]["enabled"].as_bool() == Some(false) {
                        state.sessions.remove(tok);
                        return Err((
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "ok": false,
                                "auth_required": true,
                                "error": "Account has been disabled by administrator"
                            })),
                        ));
                    }
                }
            } else if resp.status() == StatusCode::NOT_FOUND {
                state.sessions.remove(tok);
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "ok": false,
                        "auth_required": true,
                        "error": "Account no longer exists"
                    })),
                ));
            }
        }
    }

    Ok(sess)
}

async fn desk_discovery(State(state): State<DeskAppState>) -> impl IntoResponse {
    let online = state
        .latest_snapshot
        .read()
        .get("fleet")
        .and_then(|f| f.get("online_workers_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Json(json!({
        "service": "arb-desk-api",
        "repository": "cex-arbitrage-desk-api",
        "version": "4.0.0",
        "standalone_process": true,
        "read_only": true,
        "auth_required": true,
        "online_workers": online,
        "endpoints": [
            "/api/health",
            "/api/desk/auth/login",
            "/api/desk/auth/me",
            "/api/desk/auth/logout",
            "/api/desk/state",
            "/api/desk/fleet",
            "/api/desk/export/executions.csv",
            "/ws?token=<session_token>",
            "/metrics"
        ]
    }))
}

async fn desk_health(State(state): State<DeskAppState>) -> impl IntoResponse {
    let snap = state.latest_snapshot.read();
    let online = snap
        .get("fleet")
        .and_then(|f| f.get("online_workers_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Json(json!({
        "status": "ok",
        "service": "arb-desk-api",
        "version": "4.0.0",
        "read_only": true,
        "online_workers": online
    }))
}

async fn desk_login(
    State(state): State<DeskAppState>,
    Json(req): Json<DeskLoginPayload>,
) -> impl IntoResponse {
    let verify_url = format!(
        "{}/api/v1/cluster/internal/auth-verify",
        state.upstream_base
    );
    match state
        .http_client
        .post(&verify_url)
        .header(CLUSTER_TOKEN_HEADER, &state.cluster_secret)
        .json(&json!({
            "username": req.username,
            "password": req.password
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let Ok(body) = resp.json::<Value>().await else {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": "Malformed upstream auth response" })),
                )
                    .into_response();
            };
            let Ok(user) = serde_json::from_value::<RbacUserPublic>(body["user"].clone()) else {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": "Invalid user profile payload" })),
                )
                    .into_response();
            };

            let now = Utc::now().timestamp_millis();
            let mut rnd = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut rnd);
            let token = format!("desk-sess-{}-{}", Uuid::new_v4(), hex::encode(rnd));
            let sess = DeskSession {
                session_id: format!("dsid-{}", &Uuid::new_v4().to_string()[..12]),
                token: token.clone(),
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                portal: "desk".to_string(),
                created_at_ms: now,
                expires_at_ms: now + DESK_SESSION_TTL_MS,
            };
            state.sessions.insert(token, sess.clone());

            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "session": sess,
                    "permissions": {
                        "read_only": true,
                        "can_access_desk": true,
                        "can_mutate_anything": false
                    }
                })),
            )
                .into_response()
        }
        Ok(resp) => {
            let code =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::UNAUTHORIZED);
            let body = resp
                .json::<Value>()
                .await
                .unwrap_or_else(|_| json!({ "ok": false, "error": "Authentication failed" }));
            (code, Json(body)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "error": format!("Cluster auth directory unreachable: {}", err)
            })),
        )
            .into_response(),
    }
}

async fn desk_auth_me(headers: HeaderMap, State(state): State<DeskAppState>) -> impl IntoResponse {
    let tok = extract_bearer_token(&headers);
    match verify_desk_session(tok.as_deref(), &state).await {
        Ok(sess) => Json(json!({
            "ok": true,
            "auth_required": true,
            "authenticated": true,
            "session_id": sess.session_id,
            "username": sess.username,
            "display_name": sess.display_name,
            "role": sess.role,
            "portal": "desk",
            "read_only": true
        })),
        Err(_) => Json(json!({
            "ok": true,
            "auth_required": true,
            "authenticated": false
        })),
    }
}

async fn desk_logout(headers: HeaderMap, State(state): State<DeskAppState>) -> impl IntoResponse {
    if let Some(tok) = extract_bearer_token(&headers) {
        state.sessions.remove(&tok);
    }
    Json(json!({ "ok": true, "message": "Signed out from Observation Desk" }))
}

async fn desk_state(headers: HeaderMap, State(state): State<DeskAppState>) -> impl IntoResponse {
    let tok = extract_bearer_token(&headers);
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let snap = state.latest_snapshot.read().clone();
    Json(snap).into_response()
}

async fn desk_fleet(headers: HeaderMap, State(state): State<DeskAppState>) -> impl IntoResponse {
    let tok = extract_bearer_token(&headers);
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let fleet = state
        .latest_snapshot
        .read()
        .get("fleet")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Json(json!({ "ok": true, "fleet": fleet })).into_response()
}

async fn desk_export_csv(
    headers: HeaderMap,
    Query(q): Query<WsTokenQuery>,
    State(state): State<DeskAppState>,
) -> impl IntoResponse {
    let tok = q.token.or_else(|| extract_bearer_token(&headers));
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let csv_url = format!(
        "{}/api/v1/cluster/internal/desk-executions.csv",
        state.upstream_base
    );
    match state
        .http_client
        .get(&csv_url)
        .header(CLUSTER_TOKEN_HEADER, &state.cluster_secret)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let csv = resp.text().await.unwrap_or_default();
            (
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"arbitrage_executions.csv\"",
                    ),
                ],
                csv,
            )
                .into_response()
        }
        _ => (
            StatusCode::BAD_GATEWAY,
            "Failed to fetch execution blotter CSV from cluster",
        )
            .into_response(),
    }
}

async fn desk_metrics(State(state): State<DeskAppState>) -> impl IntoResponse {
    let snap = state.latest_snapshot.read();
    let online = snap["fleet"]["online_workers_count"].as_u64().unwrap_or(0);
    let opps = snap["stats"]["opportunities_detected"]
        .as_u64()
        .unwrap_or(0);
    let fills = snap["stats"]["trades_filled"].as_u64().unwrap_or(0);
    let ws_subs = state.rcu_broadcaster.subscriber_count();
    let body = format!(
        "# TYPE arbitrageos_desk_online_workers gauge\narbitrageos_desk_online_workers {}\n\
         # TYPE arbitrageos_desk_opportunities_total counter\narbitrageos_desk_opportunities_total {}\n\
         # TYPE arbitrageos_desk_trades_filled_total counter\narbitrageos_desk_trades_filled_total {}\n\
         # TYPE arbitrageos_desk_ws_subscribers gauge\narbitrageos_desk_ws_subscribers {}\n",
        online, opps, fills, ws_subs
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body)
}

async fn desk_ws_handler(
    headers: HeaderMap,
    Query(q): Query<WsTokenQuery>,
    ws: WebSocketUpgrade,
    State(state): State<DeskAppState>,
) -> impl IntoResponse {
    let tok = q.token.or_else(|| extract_bearer_token(&headers));
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    ws.on_upgrade(move |socket| stream_desk_ws(socket, state))
        .into_response()
}

async fn stream_desk_ws(mut socket: WebSocket, state: DeskAppState) {
    let mut sub = state.rcu_broadcaster.subscribe();
    let first = state.rcu_broadcaster.latest_cached_json();
    if !first.is_empty() && socket.send(Message::Text((*first).clone())).await.is_err() {
        return;
    }
    while sub.rx.changed().await.is_ok() {
        let frame = Arc::clone(&sub.rx.borrow_and_update());
        if !frame.is_empty() && socket.send(Message::Text((*frame).clone())).await.is_err() {
            break;
        }
    }
}

pub fn build_desk_router(state: DeskAppState) -> Router {
    Router::new()
        .route("/", get(desk_discovery))
        .route("/ws", get(desk_ws_handler))
        .route("/metrics", get(desk_metrics))
        .route("/api/health", get(desk_health))
        .route("/api/desk/auth/login", post(desk_login))
        .route("/api/desk/auth/me", get(desk_auth_me))
        .route("/api/desk/auth/logout", post(desk_logout))
        .route("/api/desk/state", get(desk_state))
        .route("/api/desk/fleet", get(desk_fleet))
        .route("/api/desk/export/executions.csv", get(desk_export_csv))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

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

    let args = CliArgs::parse();
    let cluster_secret = env::var("ARB_CLUSTER_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "arb-cluster-hmac-v3-default".to_string());

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_millis(2_500))
        .build()?;

    let state = DeskAppState {
        upstream_base: args.admin_upstream.trim_end_matches('/').to_string(),
        cluster_secret,
        http_client,
        sessions: Arc::new(DashMap::new()),
        latest_snapshot: Arc::new(RwLock::new(json!({}))),
        rcu_broadcaster: RcuSnapshotBroadcaster::new(),
    };

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Background Read-Only Cluster Telemetry Sync -> Zero-Lock RCU Broadcaster
    let sync_state = state.clone();
    let sync_handle = tokio::spawn(async move {
        let snap_url = format!(
            "{}/api/v1/cluster/internal/desk-snapshot",
            sync_state.upstream_base
        );
        let mut ticker = tokio::time::interval(Duration::from_millis(350));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = ticker.tick() => {
                    match sync_state
                        .http_client
                        .get(&snap_url)
                        .header(CLUSTER_TOKEN_HEADER, &sync_state.cluster_secret)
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
                        Err(_) => {
                            // Upstream restarting; serve latest cached RCU frame seamlessly
                        }
                    }
                }
            }
        }
    });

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    fn make_test_state() -> DeskAppState {
        DeskAppState {
            upstream_base: String::new(),
            cluster_secret: "test-secret".to_string(),
            http_client: reqwest::Client::new(),
            sessions: Arc::new(DashMap::new()),
            latest_snapshot: Arc::new(RwLock::new(json!({
                "stats": { "opportunities_detected": 42, "trades_filled": 7 },
                "fleet": { "online_workers_count": 3 }
            }))),
            rcu_broadcaster: RcuSnapshotBroadcaster::new(),
        }
    }

    #[tokio::test]
    async fn test_readonly_desk_api_enforces_bearer_sessions_and_unmounts_admin_routes() {
        let state = make_test_state();
        let app = build_desk_router(state.clone());

        // 1. Discovery confirms standalone read_only & auth_required
        let disc = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(disc.status(), StatusCode::OK);

        // 2. Unauthenticated /api/desk/state returns 401 Unauthorized
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/desk/state")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 3. Admin & mutation routes are physically unmounted (404 Not Found)
        for path in [
            "/api/admin/accounts",
            "/api/admin/users",
            "/api/control/pause",
        ] {
            let res = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // 4. Valid Viewer session reads sanitized telemetry & revokes cleanly on logout
        let now = Utc::now().timestamp_millis();
        let tok = "desk-sess-unit-test";
        state.sessions.insert(
            tok.to_string(),
            DeskSession {
                session_id: "dsid-test".to_string(),
                token: tok.to_string(),
                username: "auditor".to_string(),
                display_name: "Audit Viewer".to_string(),
                role: UserRole::Viewer,
                portal: "desk".to_string(),
                created_at_ms: now,
                expires_at_ms: now + 60_000,
            },
        );

        let ok_state = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/desk/state")
                    .header("authorization", format!("Bearer {}", tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_state.status(), StatusCode::OK);
        let bytes = to_bytes(ok_state.into_body(), 16384).await.unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["fleet"]["online_workers_count"], 3);

        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/desk/auth/logout")
                    .header("authorization", format!("Bearer {}", tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let after_logout = app
            .oneshot(
                Request::builder()
                    .uri("/api/desk/state")
                    .header("authorization", format!("Bearer {}", tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
    }
}
