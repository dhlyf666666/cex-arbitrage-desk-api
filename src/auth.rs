use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde_json::{json, Value};

use crate::config::CLUSTER_TOKEN_HEADER;
use crate::models::{DeskAppState, DeskSession};

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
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

pub async fn verify_desk_session(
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
