use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use rand::RngCore;
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

use crate::auth::{extract_bearer_token, verify_desk_session};
use crate::config::{attach_cluster_hmac_headers, DESK_SESSION_TTL_MS, DESK_WS_TICKET_TTL_MS};
use crate::models::{DeskAppState, DeskLoginPayload, DeskSession, RbacUserPublic, WsTokenQuery};

/// 根据环境变量 `ARB_ALLOWED_ORIGINS` 构建观测端跨域白名单策略。
fn build_desk_cors_layer() -> CorsLayer {
    use axum::http::{HeaderValue, Method};
    use tower_http::cors::AllowOrigin;

    if let Ok(raw) = std::env::var("ARB_ALLOWED_ORIGINS") {
        let origins: Vec<HeaderValue> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .filter_map(|s| HeaderValue::from_str(s).ok())
            .collect();
        if !origins.is_empty() {
            return CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT]);
        }
    }
    CorsLayer::permissive()
}

async fn desk_security_headers_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "x-frame-options",
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    res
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
        .route("/api/desk/auth/ws-ticket", post(desk_issue_ws_ticket))
        .route("/api/desk/state", get(desk_state))
        .route("/api/desk/exchange-ledger", get(desk_exchange_ledger))
        .route("/api/desk/fleet", get(desk_fleet))
        .route("/api/desk/export/executions.csv", get(desk_export_csv))
        .layer(axum::middleware::from_fn(desk_security_headers_middleware))
        .layer(build_desk_cors_layer())
        .with_state(state)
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
        "version": env!("CARGO_PKG_VERSION"),
        "standalone_process": true,
        "read_only": true,
        "auth_required": true,
        "online_workers": online,
    }))
}

async fn desk_health(State(state): State<DeskAppState>) -> impl IntoResponse {
    let online = state
        .latest_snapshot
        .read()
        .get("fleet")
        .and_then(|f| f.get("online_workers_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    Json(json!({
        "status": "ok",
        "service": "arb-desk-api",
        "version": env!("CARGO_PKG_VERSION"),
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
    match attach_cluster_hmac_headers(
        state.http_client.post(&verify_url),
        &state.cluster_secret,
        "POST",
        "/api/v1/cluster/internal/auth-verify",
    )
    .json(&json!({ "username": req.username, "password": req.password }))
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
            state.store_session(&token, sess.clone());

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
        state.remove_session_by_token(&tok);
    }
    Json(json!({ "ok": true, "message": "Signed out from Observation Desk" }))
}

/// 签发观测端有效期 30 秒、单次核销的 WebSocket / CSV 下载临时票据。
async fn desk_issue_ws_ticket(
    headers: HeaderMap,
    State(state): State<DeskAppState>,
) -> impl IntoResponse {
    let tok = extract_bearer_token(&headers);
    let sess = match verify_desk_session(tok.as_deref(), &state).await {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };
    let now = Utc::now().timestamp_millis();
    let mut rnd = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut rnd);
    let raw_ticket = format!("desk-tkt-{}-{}", Uuid::new_v4(), hex::encode(rnd));
    let mut tkt_sess = sess;
    tkt_sess.expires_at_ms = now + DESK_WS_TICKET_TTL_MS;
    state.store_session(&raw_ticket, tkt_sess);
    Json(json!({
        "ok": true,
        "ticket": raw_ticket,
        "expires_in_secs": 30
    }))
    .into_response()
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

/// 返回观测端已脱敏的交易所真实委托订单、成交明细与实时合约仓位快照。
async fn desk_exchange_ledger(
    headers: HeaderMap,
    State(state): State<DeskAppState>,
) -> impl IntoResponse {
    let tok = extract_bearer_token(&headers);
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let snap = state.latest_snapshot.read();
    let ledger = snap
        .get("exchange_ledger")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let wallets = snap.get("wallets").cloned().unwrap_or_else(|| json!([]));
    Json(json!({
        "ok": true,
        "exchange_ledger": ledger,
        "wallets": wallets
    }))
    .into_response()
}

async fn desk_export_csv(
    headers: HeaderMap,
    Query(q): Query<WsTokenQuery>,
    State(state): State<DeskAppState>,
) -> impl IntoResponse {
    let tok = q
        .ticket
        .or(q.token)
        .or_else(|| extract_bearer_token(&headers));
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let csv_url = format!(
        "{}/api/v1/cluster/internal/desk-executions.csv",
        state.upstream_base
    );
    match attach_cluster_hmac_headers(
        state.http_client.get(&csv_url),
        &state.cluster_secret,
        "GET",
        "/api/v1/cluster/internal/desk-executions.csv",
    )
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
        "# TYPE arbitrageos_desk_online_workers gauge\narbitrageos_desk_online_workers {}\n         # TYPE arbitrageos_desk_opportunities_total counter\narbitrageos_desk_opportunities_total {}\n         # TYPE arbitrageos_desk_trades_filled_total counter\narbitrageos_desk_trades_filled_total {}\n         # TYPE arbitrageos_desk_ws_subscribers gauge\narbitrageos_desk_ws_subscribers {}\n",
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
    let tok = q
        .ticket
        .or(q.token)
        .or_else(|| extract_bearer_token(&headers));
    if let Err(err) = verify_desk_session(tok.as_deref(), &state).await {
        return err.into_response();
    }
    let initial_view = crate::ws_scope::normalize_view_id(q.view.as_deref());
    ws.on_upgrade(move |socket| stream_desk_ws(socket, state, initial_view))
        .into_response()
}

/// 处理观测端 WebSocket 上行视图切换订阅指令或客户端关闭事件；返回 `false` 时结束当前连接。
async fn handle_desk_ws_incoming(
    incoming: Option<Result<Message, axum::Error>>,
    socket: &mut WebSocket,
    state: &DeskAppState,
    cursor: &mut crate::ws_scope::WsScopedCursor,
) -> bool {
    match incoming {
        Some(Ok(Message::Text(txt))) => {
            let Some(next_view) = crate::ws_scope::parse_ws_subscribe_view(&txt) else {
                return true;
            };
            cursor.switch_view(next_view);
            let latest = state.rcu_broadcaster.latest_cached_json();
            if let Some(payload) = cursor.build_immediate_frame(&latest) {
                return socket.send(Message::Text(payload)).await.is_ok();
            }
            true
        }
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => false,
        _ => true,
    }
}

async fn stream_desk_ws(
    mut socket: WebSocket,
    state: DeskAppState,
    initial_view: Option<String>,
) {
    let mut sub = state.rcu_broadcaster.subscribe();
    let mut cursor = crate::ws_scope::WsScopedCursor::new(initial_view);
    let first = state.rcu_broadcaster.latest_cached_json();
    if let Some(payload) = cursor.build_immediate_frame(&first) {
        if socket.send(Message::Text(payload)).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                if !handle_desk_ws_incoming(incoming, &mut socket, &state, &mut cursor).await {
                    break;
                }
            }
            changed = sub.rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let frame = Arc::clone(&sub.rx.borrow_and_update());
                if let Some(payload) = cursor.build_periodic_frame(&frame) {
                    if socket.send(Message::Text(payload)).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}
