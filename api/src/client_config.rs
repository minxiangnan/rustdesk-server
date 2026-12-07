use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::http::require_session;
use crate::AppState;

/// hbbs writes its key pair into the data directory it shares with this service.
const HBBS_PUBLIC_KEY_FILE: &str = "id_ed25519.pub";

/// What a signed-in device needs besides this address: the ID server, the relay
/// server, and the key hbbs signs with. With it, a server address, a name and a
/// password are all a device has to be given.
pub async fn get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = require_session(&state, &headers) {
        return response;
    }
    let inner = state.inner();
    let key = std::fs::read_to_string(inner.data_dir.join(HBBS_PUBLIC_KEY_FILE))
        .map(|key| key.trim().to_owned())
        .unwrap_or_default();
    Json(json!({
        "host": inner.id_server,
        "relay": inner.relay_server,
        "key": key,
    }))
    .into_response()
}
