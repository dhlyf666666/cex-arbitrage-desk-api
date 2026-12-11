use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde_json::{json, Value};

use crate::config::attach_cluster_hmac_headers;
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
    let hmac_key = state.hash_token_key(tok);
    let sess_opt = if tok.starts_with("desk-tkt-") {
        state.sessions.remove(&hmac_key).map(|(_, v)| v)
    } else {
        state.sessions.get(&hmac_key).map(|e| e.value().clone())
    };
    let Some(sess) = sess_opt else {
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
        state.sessions.remove(&hmac_key);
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
        let path = format!("/api/v1/cluster/internal/user-status/{}", sess.username);
        let check_url = format!("{}{}", state.upstream_base, path);
        if let Ok(resp) = attach_cluster_hmac_headers(
            state.http_client.get(&check_url),
            &state.cluster_secret,
            "GET",
            &path,
        )
        .send()
        .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<Value>().await {
                    if body["user"]["enabled"].as_bool() == Some(false) {
                        state.sessions.remove(&hmac_key);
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
                state.sessions.remove(&hmac_key);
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
