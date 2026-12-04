use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::http::{json_error, now, require_session};
use crate::AppState;

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.relays() {
        Ok(relays) => Json(json!({
            "data": relays,
            "argument": relays.join(",")
        }))
        .into_response(),
        Err(err) => database(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct RelayBody {
    address: String,
}

pub async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RelayBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let address = body.address.trim();
    if !valid_relay(address) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid relay address");
    }
    match state.inner().db.insert_relay(address, now()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) if err.starts_with("bad:") => json_error(StatusCode::BAD_REQUEST, "Too many relays"),
        Err(rusqlite_constraint) if rusqlite_constraint.contains("UNIQUE") => {
            json_error(StatusCode::CONFLICT, "Relay already exists")
        }
        Err(err) => database(err),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RelayBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.delete_relay(body.address.trim()) {
        Ok(true) => Json(json!({"ok": true})).into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Relay not found"),
        Err(err) => database(err),
    }
}

fn valid_relay(value: &str) -> bool {
    if value.len() > 253 || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return false;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return false;
        };
        if host.is_empty() || host.contains(']') {
            return false;
        }
        (host, port)
    } else {
        let Some((host, port)) = value.split_once(':') else {
            return false;
        };
        if host.is_empty() || host.contains(':') || port.is_empty() {
            return false;
        }
        (host, port)
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    host.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
}

fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let session = require_session(state, headers)?;
    if !session.is_admin {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin only"));
    }
    Ok(())
}

fn database(err: String) -> Response {
    log::error!("relay list failed: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}
