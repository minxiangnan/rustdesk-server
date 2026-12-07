use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::db::{FinishLogin, Session, SESSION_TTL_SECS};
use crate::trust::{self, valid_id, Claims, TRUST_TTL_SECS};
use crate::AppState;

const BAD_LOGIN: &str = "Incorrect username or password";
const AB_LIMIT: usize = 1_048_576;
const SYSINFO_LIMIT: usize = 64 * 1024;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn token_hash(token: &str) -> String {
    hex_encode(&Sha256::digest(token.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn valid_username(value: &str) -> bool {
    if !(1..=64).contains(&value.len()) {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return valid_slug(value);
    };
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
        })
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub(crate) fn valid_slug(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
        })
}

pub fn valid_password(value: &str) -> bool {
    let chars = value.chars().count();
    (8..=128).contains(&chars) && value.len() <= 512
}

/// The socket address is the client, unless a trusted proxy appended the
/// address it actually accepted. The left-most X-Forwarded-For value is
/// whatever the caller sent, so the rate limit uses the right-most address.
/// A proxy may append its address as a second header line instead of to the
/// first one, so the last line is read first.
pub(crate) fn client_ip(addr: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> String {
    if trust_proxy {
        let lines: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        if let Some(ip) = lines
            .iter()
            .rev()
            .flat_map(|line| line.rsplit(','))
            .map(str::trim)
            .find(|part| part.parse::<std::net::IpAddr>().is_ok())
        {
            return ip.to_owned();
        }
    }
    addr.ip().to_string()
}

fn user_json(session_user: &UserView, public_b64: &str) -> Value {
    json!({
        "name": session_user.username,
        "display_name": session_user.display_name,
        "avatar": "",
        "email": "",
        "note": "",
        "status": if session_user.status == 0 { 0 } else { 1 },
        "is_admin": session_user.is_admin,
        "trust_pubkey": public_b64,
        "info": {
            "email_verification": false,
            "email_alarm_notification": false
        }
    })
}

struct UserView {
    username: String,
    display_name: String,
    status: i64,
    is_admin: bool,
}

fn view_from_user(user: &crate::db::User) -> UserView {
    UserView {
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        status: user.status,
        is_admin: user.is_admin,
    }
}

fn view_from_session(session: &Session) -> UserView {
    UserView {
        username: session.username.clone(),
        display_name: session.display_name.clone(),
        status: session.status,
        is_admin: session.is_admin,
    }
}

fn login_response(token: &str, user: &UserView, public_b64: &str) -> Value {
    json!({
        "access_token": token,
        "type": "access_token",
        "tfa_type": "",
        "secret": "",
        "user": user_json(user, public_b64)
    })
}

pub(crate) fn require_session(state: &AppState, headers: &HeaderMap) -> Result<Session, Response> {
    let Some(token) = bearer(headers) else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    match state.inner().db.session(&token_hash(token), now()) {
        Ok(Some(session)) if session.status != 0 => Ok(session),
        Ok(_) => Err(json_error(StatusCode::UNAUTHORIZED, "Unauthorized")),
        Err(err) => {
            log::error!("session lookup failed: {err}");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error",
            ))
        }
    }
}

fn device_info_json(device_info: &Option<Value>, username: &str) -> String {
    let mut info = serde_json::Map::new();
    info.insert("username".to_owned(), Value::String(username.to_owned()));
    if let Some(Value::Object(device)) = device_info {
        if let Some(os) = device.get("os").and_then(Value::as_str) {
            info.insert("os".to_owned(), Value::String(os.to_owned()));
        }
        if let Some(name) = device.get("name").and_then(Value::as_str) {
            if !name.is_empty() {
                info.insert("device_name".to_owned(), Value::String(name.to_owned()));
            }
        }
    }
    serde_json::to_string(&Value::Object(info)).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Deserialize)]
pub struct Credentials {
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub id: Option<String>,
    pub uuid: Option<String>,
    #[serde(default, rename = "deviceInfo")]
    pub device_info: Option<Value>,
    #[serde(default)]
    pub secret: String,
    #[serde(default, rename = "tfaCode")]
    pub tfa_code: String,
    #[serde(default, rename = "verificationCode")]
    pub verification_code: String,
}

pub async fn health() -> Json<Value> {
    Json(json!({"ok": true}))
}

/// The client treats an empty body as success on some calls (`--assign`
/// prints "Done!"), so an unknown path answers with a JSON error, not the
/// framework's empty 404.
pub async fn not_found() -> Response {
    json_error(StatusCode::NOT_FOUND, "Not found")
}

pub async fn login_options(State(state): State<AppState>) -> Response {
    match state.inner().db.oidc_names() {
        Ok(names) => Json(
            names
                .into_iter()
                .map(|name| format!("oidc/{name}"))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(err) => {
            log::error!("login options failed: {err}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
        }
    }
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Credentials>,
) -> Response {
    if !valid_username(&body.username) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    if !valid_password(&body.password) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Password must be at least 8 characters",
        );
    }
    let count = match state.inner().db.user_count() {
        Ok(count) => count,
        Err(err) => {
            log::error!("user count failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if count > 0 && !state.inner().allow_register {
        return json_error(StatusCode::FORBIDDEN, "Registration is closed");
    }
    let ip = client_ip(addr, &headers, state.inner().trust_proxy);
    let limit_key = format!("register\n{ip}");
    if let Err(response) = check_limit(&state, &limit_key) {
        return response;
    }
    if state
        .inner()
        .db
        .user_by_username(&body.username)
        .ok()
        .flatten()
        .is_some()
    {
        let _ = state.inner().db.record_login_failure(&limit_key, now());
        return json_error(StatusCode::CONFLICT, "Username is taken");
    }
    let hash = match state.inner().passwords.hash(&body.password) {
        Ok(hash) => hash,
        Err(err) => {
            log::error!("password hash failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Password hash failed");
        }
    };
    let is_admin = count == 0;
    let user_id = match state
        .inner()
        .db
        .insert_user(&body.username, &hash, is_admin, now())
    {
        Ok(id) => id,
        Err(err) => {
            log::error!("insert user failed: {err}");
            return json_error(StatusCode::CONFLICT, "Username is taken");
        }
    };
    let _ = state.inner().db.clear_login_failures(&limit_key);
    issue_session(&state, user_id, &body)
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Credentials>,
) -> Response {
    if !body.secret.is_empty() {
        return crate::second_factor::complete(state, addr, headers, body).await;
    }
    // No account has a name outside this shape. Checking here keeps a megabyte
    // of junk out of the rate-limit table, where every distinct name is a row.
    if !valid_username(&body.username) || body.password.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, BAD_LOGIN);
    }
    if body.password.len() > 512 {
        return json_error(StatusCode::BAD_REQUEST, BAD_LOGIN);
    }
    let ip = client_ip(addr, &headers, state.inner().trust_proxy);
    let limit_key = format!("{ip}\n{}", body.username.to_ascii_lowercase());
    if let Err(response) = check_limit(&state, &limit_key) {
        return response;
    }
    let user = match state.inner().db.user_by_username(&body.username) {
        Ok(user) => user,
        Err(err) => {
            log::error!("user lookup failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    let stored = user.as_ref().map(|user| user.password_hash.clone());
    let password_ok = check_password(&state, body.password.clone(), stored).await;
    if !password_ok {
        if let Err(err) = state.inner().db.record_login_failure(&limit_key, now()) {
            log::error!("record login failure: {err}");
        }
        log::info!("login failed");
        return json_error(StatusCode::UNAUTHORIZED, BAD_LOGIN);
    }
    let user = match user {
        Some(user) => user,
        None => return json_error(StatusCode::UNAUTHORIZED, BAD_LOGIN),
    };
    if user.status == 0 {
        return json_error(StatusCode::UNAUTHORIZED, BAD_LOGIN);
    }
    if let Err(err) = state.inner().db.clear_login_failures(&limit_key) {
        log::error!("clear login failures: {err}");
    }
    match crate::second_factor::begin(&state, &user).await {
        crate::second_factor::Begin::Session => issue_session(&state, user.id, &body),
        crate::second_factor::Begin::Response(response) => response,
    }
}


/// Argon2 runs off the async workers, two at a time, so a burst of sign-ins does not
/// hold up heartbeats or the trust checks made while a connection is being opened.
async fn check_password(state: &AppState, password: String, stored: Option<String>) -> bool {
    let Some(_slot) = state.inner().passwords.slot().await else {
        return false;
    };
    let state = state.clone();
    tokio::task::spawn_blocking(move || {
        let passwords = &state.inner().passwords;
        match stored {
            Some(stored) => passwords.verify(&password, &stored),
            None => {
                passwords.verify_dummy(&password);
                false
            }
        }
    })
    .await
    .unwrap_or(false)
}
pub(crate) fn check_limit(state: &AppState, key: &str) -> Result<(), Response> {
    match state.inner().db.login_limited(key, now()) {
        Ok(true) => Err(json_error(StatusCode::TOO_MANY_REQUESTS, "Too many attempts")),
        Ok(false) => Ok(()),
        Err(err) => {
            log::error!("rate limit lookup failed: {err}");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error",
            ))
        }
    }
}

pub(crate) fn issue_session(state: &AppState, user_id: i64, body: &Credentials) -> Response {
    match login_json(state, user_id, body) {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

pub(crate) fn login_json(
    state: &AppState,
    user_id: i64,
    body: &Credentials,
) -> Result<Value, Response> {
    let id_owned;
    let uuid_owned;
    let info_owned;
    let device = match (&body.id, &body.uuid) {
        (Some(id), Some(uuid)) if !id.is_empty() => {
            if !valid_id(id) || uuid.is_empty() || uuid.len() > 128 || !valid_uuid(uuid) {
                return Err(json_error(StatusCode::BAD_REQUEST, "Invalid device id"));
            }
            id_owned = id.clone();
            uuid_owned = uuid.clone();
            info_owned = device_info_json(&body.device_info, &body.username);
            Some((
                id_owned.as_str(),
                uuid_owned.as_str(),
                info_owned.as_str(),
            ))
        }
        (Some(id), _) if !id.is_empty() => {
            return Err(json_error(StatusCode::BAD_REQUEST, "Invalid device id"));
        }
        _ => None,
    };
    let token = new_token();
    let expires = now().saturating_add(SESSION_TTL_SECS);
    match state
        .inner()
        .db
        .finish_login(user_id, device, &token_hash(&token), expires, now())
    {
        Ok(FinishLogin::Ok) => {}
        Ok(FinishLogin::IdTaken) => {
            return Err(json_error(
                StatusCode::CONFLICT,
                "This ID is already registered to another account",
            ));
        }
        Ok(FinishLogin::TooManyDevices) => {
            return Err(json_error(StatusCode::BAD_REQUEST, "Too many devices"));
        }
        Err(err) => {
            log::error!("finish login failed: {err}");
            return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"));
        }
    }
    let user = match state.inner().db.user_by_username(&body.username) {
        Ok(Some(user)) => user,
        Ok(None) => return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")),
        Err(err) => {
            log::error!("reload user failed: {err}");
            return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"));
        }
    };
    Ok(login_response(&token, &view_from_user(&user), &state.inner().keys.public_b64))
}

fn valid_uuid(value: &str) -> bool {
    value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
    })
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "Unauthorized");
    };
    if let Err(err) = state.inner().db.logout(&token_hash(token)) {
        log::error!("logout failed: {err}");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }
    Json(json!({"ok": true})).into_response()
}

pub async fn current_user(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require_session(&state, &headers) {
        Ok(session) => Json(user_json(&view_from_session(&session), &state.inner().keys.public_b64))
            .into_response(),
        Err(response) => response,
    }
}

#[derive(Deserialize)]
pub struct PageQuery {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    status: Option<i64>,
}

fn page(query: &PageQuery) -> (i64, i64) {
    let current = query.current.unwrap_or(1).max(1);
    let mut size = query.page_size.unwrap_or(100);
    if size < 1 || size > 500 {
        size = 100;
    }
    (size, (current - 1).saturating_mul(size))
}

pub async fn users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if query.status == Some(0) {
        return Json(json!({"total": 0, "data": []})).into_response();
    }
    let directory = match state.inner().db.accessible_directory(session.user_id) {
        Ok(directory) => directory,
        Err(err) => return directory_error(err),
    };
    let (limit, offset) = page(&query);
    let total = directory.users.len() as i64;
    let data: Vec<Value> = directory
        .users
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|user| {
            user_json(
                &UserView {
                    username: user.username,
                    display_name: user.display_name,
                    status: user.status,
                    is_admin: user.is_admin,
                },
                &state.inner().keys.public_b64,
            )
        })
        .collect();
    Json(json!({"total": total, "data": data})).into_response()
}

pub async fn peers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if query.status == Some(0) {
        return Json(json!({"total": 0, "data": []})).into_response();
    }
    let directory = match state.inner().db.accessible_directory(session.user_id) {
        Ok(directory) => directory,
        Err(err) => return directory_error(err),
    };
    let (limit, offset) = page(&query);
    let total = directory.devices.len() as i64;
    let data: Vec<Value> = directory
        .devices
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(peer_json)
        .collect();
    Json(json!({"total": total, "data": data})).into_response()
}

pub async fn accessible_device_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let directory = match state.inner().db.accessible_directory(session.user_id) {
        Ok(directory) => directory,
        Err(err) => return directory_error(err),
    };
    let (limit, offset) = page(&query);
    let total = directory.device_group_names.len() as i64;
    let data: Vec<Value> = directory
        .device_group_names
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|name| json!({"name": name}))
        .collect();
    Json(json!({"total": total, "data": data})).into_response()
}

fn peer_json(row: crate::org::DirectoryDevice) -> Value {
    let mut info: Value = serde_json::from_str(&row.info).unwrap_or_else(|_| json!({}));
    if let Some(object) = info.as_object_mut() {
        let missing_name = object
            .get("device_name")
            .and_then(Value::as_str)
            .map(|name| name.is_empty())
            .unwrap_or(true);
        if missing_name {
            object.insert(
                "device_name".to_owned(),
                Value::String(row.rustdesk_id.clone()),
            );
        }
        object
            .entry("username")
            .or_insert_with(|| Value::String(row.username.clone()));
    }
    json!({
        "id": row.rustdesk_id,
        "info": info,
        "status": 1,
        "user": row.username,
        "user_name": row.username,
        "device_group_name": row.device_group_name,
        "note": row.note
    })
}

fn directory_error(err: String) -> Response {
    if let Some(message) = err.strip_prefix("bad: ") {
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    log::error!("directory failed: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

#[derive(Deserialize)]
pub(crate) struct IdBody {
    id: String,
    uuid: String,
    #[serde(default)]
    modified_at: Option<i64>,
}

pub async fn heartbeat(State(state): State<AppState>, Json(body): Json<IdBody>) -> Response {
    if let Err(err) = state.inner().db.touch(&body.id, &body.uuid, now()) {
        log::error!("heartbeat failed: {err}");
    }
    let effective = match state.inner().db.effective_strategy(&body.id, &body.uuid) {
        Ok(effective) => effective,
        Err(err) => {
            log::error!("strategy lookup failed: {err}");
            return Json(json!({})).into_response();
        }
    };
    let client_stamp = body.modified_at.unwrap_or(0);
    match effective {
        Some(item) if item.stamp != client_stamp => Json(json!({
            "strategy": {"config_options": item.options},
            "modified_at": item.stamp
        }))
        .into_response(),
        None if client_stamp != 0 => Json(json!({"modified_at": 0})).into_response(),
        _ => Json(json!({})).into_response(),
    }
}

/// The client uploads again on its next 3 second tick when the answer is
/// `ID_NOT_FOUND`, and waits two minutes on any other text. A device that is
/// not signed in has no row here and never will from a sysinfo post, so it
/// gets the slow answer. `ID_NOT_FOUND` would make it post every 3 seconds
/// for as long as it runs.
const SYSINFO_NOT_BOUND: &str = "NOT_BOUND";

pub async fn sysinfo(State(state): State<AppState>, body: String) -> Response {
    if body.len() > SYSINFO_LIMIT {
        return SYSINFO_NOT_BOUND.into_response();
    }
    let value: Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(_) => return SYSINFO_NOT_BOUND.into_response(),
    };
    let id = value.get("id").and_then(Value::as_str).unwrap_or("");
    let uuid = value.get("uuid").and_then(Value::as_str).unwrap_or("");
    let hostname = value.get("hostname").and_then(Value::as_str).unwrap_or("");
    match state.inner().db.apply_sysinfo(id, uuid, hostname, now()) {
        Ok(true) => "SYSINFO_UPDATED".into_response(),
        Ok(false) => SYSINFO_NOT_BOUND.into_response(),
        Err(err) => {
            log::error!("sysinfo failed: {err}");
            SYSINFO_NOT_BOUND.into_response()
        }
    }
}

pub async fn ab_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    match state.inner().db.address_book(session.user_id) {
        Ok(Some(data)) => Json(json!({"data": data})).into_response(),
        Ok(None) => "null".into_response(),
        Err(err) => {
            log::error!("address book read failed: {err}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct AbBody {
    data: String,
}

pub async fn ab_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AbBody>,
) -> Response {
    if body.data.len() > AB_LIMIT {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Address book is too large");
    }
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if let Err(err) = state.inner().db.set_address_book(session.user_id, &body.data, now()) {
        log::error!("address book write failed: {err}");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }
    "null".into_response()
}

#[derive(Deserialize)]
pub(crate) struct PeerBody {
    peer_id: String,
}

pub async fn trust_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PeerBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(from) = session.rustdesk_id.clone() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "This login is not bound to a device",
        );
    };
    if !valid_id(&body.peer_id) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    let allowed = match state.inner().db.trust_allowed(&from, &body.peer_id) {
        Ok(allowed) => allowed,
        Err(err) => {
            log::error!("trust lookup failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if !allowed {
        return json_error(StatusCode::NOT_FOUND, "Device not found");
    }
    let exp = now().saturating_add(TRUST_TTL_SECS);
    let jti = Uuid::new_v4().to_string();
    match trust::issue(&state.inner().keys, &from, &body.peer_id, exp, &jti) {
        Ok(token) => Json(json!({"token": token})).into_response(),
        Err(err) => {
            log::error!("trust token failed: {err}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Token error")
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct TokenBody {
    token: String,
}

pub async fn trust_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(to) = session.rustdesk_id.clone() else {
        return Json(json!({"ok": false})).into_response();
    };
    let Some(claims) = trust::open(&state.inner().keys, &body.token, now()) else {
        return Json(json!({"ok": false})).into_response();
    };
    if claims.to != to {
        return Json(json!({"ok": false})).into_response();
    }
    let allowed = match state.inner().db.trust_allowed(&claims.from, &claims.to) {
        Ok(allowed) => allowed,
        Err(err) => {
            log::error!("trust verify lookup failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if !allowed {
        return Json(json!({"ok": false})).into_response();
    }
    let remember_until = claims.exp.saturating_add(trust::CLOCK_SKEW_SECS);
    let consumed = match state.inner().db.consume_jti(&claims.jti, remember_until, now()) {
        Ok(consumed) => consumed,
        Err(err) => {
            log::error!("trust jti failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if !consumed {
        return Json(json!({"ok": false})).into_response();
    }
    Json(json!({"ok": true, "from": claims.from})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct SettingBody {
    enabled: bool,
}

pub async fn trust_setting(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SettingBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(device_row) = session.device_row else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "This login is not bound to a device",
        );
    };
    if let Err(err) = state.inner().db.set_trust_enabled(device_row, body.enabled) {
        log::error!("trust setting failed: {err}");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }
    Json(json!({"ok": true})).into_response()
}

/// Used by tests to sign a token with this server's key.
pub fn sign_for_test(state: &AppState, claims: &Claims) -> Result<String, String> {
    trust::issue(
        &state.inner().keys,
        &claims.from,
        &claims.to,
        claims.exp,
        &claims.jti,
    )
}
