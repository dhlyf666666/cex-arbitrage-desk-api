use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde_json::{json, Value};
use tower::ServiceExt;

use cex_arbitrage_desk_api::handlers::build_desk_router;
use cex_arbitrage_desk_api::models::{DeskAppState, DeskSession, UserRole};
use cex_arbitrage_desk_api::rcu::RcuSnapshotBroadcaster;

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

    // 明细汇总需要登录，只读服务拒绝写请求。
    for (method, status) in [("GET", StatusCode::UNAUTHORIZED), ("POST", StatusCode::METHOD_NOT_ALLOWED)] {
        let req = Request::builder()
            .method(method)
            .uri("/api/desk/strategy-records")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), status);
    }

    for path in [
        "/api/admin/strategy-records",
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

    let now = Utc::now().timestamp_millis();
    let tok = "desk-sess-unit-test";
    state.store_session(
        tok,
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
    assert!(!state.sessions.contains_key(tok));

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
}
