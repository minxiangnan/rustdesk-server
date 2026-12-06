use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::db::{OidcAccount, OidcProvider, User, OIDC_ALLOWED};
use crate::http::{
    check_limit, client_ip, json_error, login_json, now, require_session, valid_username,
    Credentials,
};
use crate::AppState;

const LOGIN_TTL_SECS: i64 = 5 * 60;
const WAITING: &str = "{\"error\":\"No authed oidc is found\"}";
const REJECTED: &str = "{\"error\":\"Sign-in was rejected\"}";
/// `/api/oidc/auth` is anonymous. Its body is a login option, a device id and a
/// short device description.
const MAX_AUTH_BODY: usize = 4096;
const MAX_DEVICE_INFO: usize = 1024;
/// Each start of a sign-in used to fetch the provider's discovery document.
const DISCOVERY_TTL: Duration = Duration::from_secs(10 * 60);

pub async fn auth(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if body.len() > MAX_AUTH_BODY {
        return error_body("Invalid request");
    }
    // Anyone can start a sign-in, and each one is a row and a request to the
    // login service, so a caller gets as many as a password sign-in allows.
    let limit_key = format!(
        "oidc\n{}",
        client_ip(addr, &headers, state.inner().trust_proxy)
    );
    if let Err(response) = check_limit(&state, &limit_key) {
        return response;
    }
    if let Err(err) = state.inner().db.record_login_failure(&limit_key, now()) {
        return database(err);
    }
    let request: AuthRequest = match serde_json::from_str(&body) {
        Ok(request) => request,
        Err(_) => return error_body("Invalid request"),
    };
    if !valid_username(&request.op) {
        return error_body("Unknown login option");
    }
    if !request.id.is_empty()
        && (!crate::trust::valid_id(&request.id)
            || request.uuid.is_empty()
            || request.uuid.len() > 128
            || !valid_device_uuid(&request.uuid))
    {
        return error_body("Invalid device id");
    }
    let provider = match state.inner().db.oidc_provider(&request.op) {
        Ok(Some(provider)) => provider,
        Ok(None) => return error_body("Unknown login option"),
        Err(err) => return database(err),
    };
    let document = match discovery(&provider.issuer).await {
        Ok(document) => document,
        Err(err) => {
            log::error!("oidc discovery failed: {err}");
            return error_body("Could not reach the login service");
        }
    };
    let verifier = random_token();
    let challenge = pkce(&verifier);
    let code = random_token();
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile%20email&state={}&code_challenge={}&code_challenge_method=S256",
        document.authorization,
        encode(&provider.client_id),
        encode(&provider.redirect_url),
        encode(&code),
        encode(&challenge)
    );
    let info = request
        .device_info
        .as_ref()
        .map(|value| value.to_string())
        .unwrap_or_else(|| "{}".to_owned());
    if info.len() > MAX_DEVICE_INFO {
        return error_body("Invalid request");
    }
    if let Err(err) = state.inner().db.insert_oidc_login(
        &sha256_hex(&code),
        &provider.name,
        &request.id,
        &request.uuid,
        &info,
        &verifier,
        now() + LOGIN_TTL_SECS,
        now(),
    ) {
        if let Some(message) = err.strip_prefix("bad: ") {
            return error_body(message);
        }
        return database(err);
    }
    Json(json!({"code": code, "url": url})).into_response()
}

/// The device polls with the code from `auth`. The answer is the body the
/// client parses, as for `/api/login`: the client's HTTP helper already wraps
/// it in `body` itself.
pub async fn query(
    State(state): State<AppState>,
    Query(query): Query<PollQuery>,
) -> Response {
    let code_hash = sha256_hex(&query.code);
    let found = match state.inner().db.oidc_login(&code_hash) {
        Ok(found) => found,
        Err(err) => return database(err),
    };
    let Some(found) = found else {
        return raw(WAITING);
    };
    if found.expires_at < now() {
        return raw(WAITING);
    }
    if query.id != found.device_id || query.uuid != found.device_uuid {
        return raw("{\"error\":\"Device does not match\"}");
    }
    if found.result.is_empty() {
        return raw(WAITING);
    }
    let taken = match state
        .inner()
        .db
        .take_oidc_login(&code_hash, &query.id, &query.uuid, now())
    {
        Ok(taken) => taken,
        Err(err) => return database(err),
    };
    // Collected already, by an earlier poll.
    let Some((result, user)) = taken else {
        return raw(WAITING);
    };
    if result != OIDC_ALLOWED {
        return raw(&result);
    }
    let Some(user) = user.filter(|user| user.status != 0) else {
        return raw("{\"error\":\"This account is disabled\"}");
    };
    let credentials = Credentials {
        username: user.username.clone(),
        password: String::new(),
        id: (!found.device_id.is_empty()).then(|| found.device_id.clone()),
        uuid: (!found.device_uuid.is_empty()).then(|| found.device_uuid.clone()),
        device_info: serde_json::from_str(&found.device_info).ok(),
        secret: String::new(),
        tfa_code: String::new(),
        verification_code: String::new(),
    };
    match login_json(&state, user.id, &credentials) {
        Ok(mut value) => {
            if let Some(user_json) = value.get_mut("user") {
                user_json["third_auth_type"] = json!("oidc");
            }
            Json(value).into_response()
        }
        Err(response) => response,
    }
}

pub async fn callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if query.state.is_empty() {
        return page("This sign-in link is not valid.");
    }
    let code_hash = sha256_hex(&query.state);
    let found = match state.inner().db.oidc_login(&code_hash) {
        Ok(found) => found,
        Err(err) => {
            log::error!("oidc callback lookup failed: {err}");
            return page("Sign-in could not be finished.");
        }
    };
    let Some(found) = found else {
        return page("This sign-in link is not valid.");
    };
    if found.expires_at < now() || !found.result.is_empty() || found.user_id != 0 {
        return page("This sign-in link is no longer valid.");
    }
    if !query.error.is_empty() || query.code.is_empty() {
        let _ = state.inner().db.set_oidc_result(&code_hash, REJECTED);
        return page("The login service rejected the sign-in.");
    }
    let user = match finish_callback(&state, &found, &query.code).await {
        Ok(OidcAccount::User(user)) => user,
        Ok(OidcAccount::Disabled) => {
            let _ = state
                .inner()
                .db
                .set_oidc_result(&code_hash, "{\"error\":\"This account is disabled\"}");
            return page("This account is disabled.");
        }
        Err(message) => {
            log::error!("oidc callback failed: {message}");
            let _ = state
                .inner()
                .db
                .set_oidc_result(&code_hash, "{\"error\":\"Sign-in could not be finished\"}");
            return page("Sign-in could not be finished.");
        }
    };
    // The sign-in link can come from someone else, who started it for their own
    // device. Nothing is handed to that device until the person who just signed
    // in has seen which device it is and allowed it.
    let nonce = random_token();
    match state
        .inner()
        .db
        .set_oidc_user(&code_hash, user.id, &sha256_hex(&nonce))
    {
        Ok(true) => confirm_page(&query.state, &nonce, &user, &found),
        Ok(false) => page("This sign-in link is no longer valid."),
        Err(err) => {
            log::error!("oidc callback failed: {err}");
            page("Sign-in could not be finished.")
        }
    }
}

pub async fn confirm(State(state): State<AppState>, Form(form): Form<ConfirmForm>) -> Response {
    if form.state.is_empty() || form.nonce.is_empty() {
        return page("This sign-in link is not valid.");
    }
    let allow = form.allow == "1";
    let result = if allow { OIDC_ALLOWED } else { REJECTED };
    match state.inner().db.confirm_oidc(
        &sha256_hex(&form.state),
        &sha256_hex(&form.nonce),
        result,
        now(),
    ) {
        Ok(true) if allow => page("Signed in. You can close this window."),
        Ok(true) => page("The sign-in was refused. You can close this window."),
        Ok(false) => page("This sign-in link is no longer valid."),
        Err(err) => {
            log::error!("oidc confirm failed: {err}");
            page("Sign-in could not be finished.")
        }
    }
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let names = match state.inner().db.oidc_names() {
        Ok(names) => names,
        Err(err) => return database(err),
    };
    let mut data = Vec::new();
    for name in names {
        match state.inner().db.oidc_provider(&name) {
            Ok(Some(provider)) => data.push(json!({
                "name": provider.name,
                "issuer": provider.issuer,
                "client_id": provider.client_id,
                "secret_set": !provider.client_secret.is_empty(),
                "redirect_url": provider.redirect_url
            })),
            Ok(None) => {}
            Err(err) => return database(err),
        }
    }
    Json(json!({"data": data})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ProviderBody {
    name: String,
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_secret: String,
    redirect_url: String,
}

pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ProviderBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = body.name.trim();
    if !valid_username(name) || !allowed_url(body.issuer.trim()) || !allowed_url(body.redirect_url.trim())
    {
        return json_error(StatusCode::BAD_REQUEST, "Invalid login option");
    }
    let existing = match state.inner().db.oidc_provider(name) {
        Ok(existing) => existing,
        Err(err) => return database(err),
    };
    if body.client_secret.is_empty()
        && existing
            .as_ref()
            .map(|provider| provider.client_secret.is_empty())
            .unwrap_or(true)
    {
        return json_error(StatusCode::BAD_REQUEST, "Invalid login option");
    }
    if body.client_id.trim().is_empty()
        || body.client_id.len() > 200
        || body.client_secret.len() > 200
        || body.client_id.bytes().any(|byte| byte.is_ascii_control())
    {
        return json_error(StatusCode::BAD_REQUEST, "Invalid login option");
    }
    let provider = OidcProvider {
        name: name.to_owned(),
        issuer: body.issuer.trim().trim_end_matches('/').to_owned(),
        client_id: body.client_id.trim().to_owned(),
        client_secret: body.client_secret.clone(),
        redirect_url: body.redirect_url.trim().to_owned(),
    };
    match state
        .inner()
        .db
        .upsert_oidc(&provider, body.client_secret.is_empty())
    {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) if err.starts_with("bad:") => json_error(StatusCode::BAD_REQUEST, "Too many login options"),
        Err(err) => database(err),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.delete_oidc(&name) {
        Ok(true) => Json(json!({"ok": true})).into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Unknown login option"),
        Err(err) => database(err),
    }
}

#[derive(Clone)]
struct Discovery {
    authorization: String,
    token: String,
    userinfo: String,
}

fn discovery_cache() -> &'static Mutex<HashMap<String, (Instant, Discovery)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Discovery)>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

async fn discovery(issuer: &str) -> Result<Discovery, String> {
    if let Ok(cache) = discovery_cache().lock() {
        if let Some((at, document)) = cache.get(issuer) {
            if at.elapsed() < DISCOVERY_TTL {
                return Ok(document.clone());
            }
        }
    }
    let document = fetch_discovery(issuer).await?;
    if let Ok(mut cache) = discovery_cache().lock() {
        // One entry per configured provider.
        cache.retain(|_, (at, _)| at.elapsed() < DISCOVERY_TTL);
        cache.insert(issuer.to_owned(), (Instant::now(), document.clone()));
    }
    Ok(document)
}

async fn fetch_discovery(issuer: &str) -> Result<Discovery, String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = http_client()?
        .get(url)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    if !response.status().is_success() {
        return Err(format!("discovery status {}", response.status()));
    }
    let body: Value = response.json().await.map_err(|err| err.to_string())?;
    let authorization = text(&body, "authorization_endpoint")?;
    let token = text(&body, "token_endpoint")?;
    let userinfo = text(&body, "userinfo_endpoint")?;
    if !same_service(issuer, &authorization)
        || !same_service(issuer, &token)
        || !same_service(issuer, &userinfo)
    {
        return Err("discovery endpoint is outside the issuer".to_owned());
    }
    Ok(Discovery {
        authorization,
        token,
        userinfo,
    })
}

async fn finish_callback(
    state: &AppState,
    pending: &crate::db::OidcPending,
    idp_code: &str,
) -> Result<OidcAccount, String> {
    let document = discovery(&pending.issuer).await?;
    let form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        encode(idp_code),
        encode(&pending.redirect_url),
        encode(&pending.client_id),
        encode(&pending.client_secret),
        encode(&pending.verifier)
    );
    let token_response = http_client()?
        .post(&document.token)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    if !token_response.status().is_success() {
        return Err(format!("token status {}", token_response.status()));
    }
    let token_body: Value = token_response.json().await.map_err(|err| err.to_string())?;
    let access = text(&token_body, "access_token")?;
    let profile = http_client()?
        .get(&document.userinfo)
        .bearer_auth(access)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    if !profile.status().is_success() {
        return Err(format!("userinfo status {}", profile.status()));
    }
    let profile: Value = profile.json().await.map_err(|err| err.to_string())?;
    let subject = text(&profile, "sub")?;
    if subject.is_empty() || subject.len() > 256 || subject.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err("invalid subject".to_owned());
    }
    let preferred = profile
        .get("preferred_username")
        .and_then(Value::as_str)
        .unwrap_or("");
    let password = state
        .inner()
        .passwords
        .hash(&random_token())
        .map_err(|err| err.to_string())?;
    let mut candidates = Vec::new();
    if valid_username(preferred) {
        candidates.push(preferred.to_owned());
    }
    let fallback = format!("oidc{}", &sha256_hex(&format!("{}\n{subject}", pending.issuer))[..8]);
    candidates.push(fallback.clone());
    for number in 2..20 {
        candidates.push(format!("{fallback}{number}"));
    }
    state.inner().db.oidc_account(
        &pending.issuer,
        &subject,
        &candidates,
        &password,
        now(),
    )
}

fn text(value: &Value, key: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing {key}"))
}

fn same_service(issuer: &str, endpoint: &str) -> bool {
    let Some(origin) = origin_of(issuer) else {
        return false;
    };
    endpoint == origin || endpoint.starts_with(&format!("{origin}/"))
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?;
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

fn allowed_url(url: &str) -> bool {
    let Some(origin) = origin_of(url) else {
        return false;
    };
    if url.len() > 500 || url.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return false;
    }
    if origin.starts_with("https://") {
        return true;
    }
    let host = origin.trim_start_matches("http://");
    let host = host.split(':').next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost"
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| err.to_string())
}

fn pkce(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256_hex(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(value.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn raw(body: &str) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], body.to_owned()).into_response()
}

fn error_body(message: &str) -> Response {
    Json(json!({"error": message})).into_response()
}

fn page(message: &str) -> Response {
    html(format!(
        "<!DOCTYPE html><html><body><p>{}</p></body></html>",
        escape_html(message)
    ))
}

/// Not framed by other sites, not cached, and nothing loaded from elsewhere:
/// the sign-in state and the confirmation secret are in these pages.
fn html(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

fn confirm_page(
    state_code: &str,
    nonce: &str,
    user: &User,
    pending: &crate::db::OidcPending,
) -> Response {
    let info: Value = serde_json::from_str(&pending.device_info).unwrap_or(Value::Null);
    let field = |key: &str| {
        info.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let device = format!(
        "{} ({}) ID {}",
        field("name"),
        field("os"),
        pending.device_id
    );
    html(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>RustDesk</title></head>\
<body style=\"font-family:sans-serif;max-width:32em;margin:3em auto;padding:0 1em\">\
<h2>Sign in to RustDesk on this device? / 在这台设备上登录 RustDesk？</h2>\
<p>Account / 账号: <b>{account}</b></p>\
<p>Device / 设备: <b>{device}</b></p>\
<p>Allow only if you just started this sign-in on that device yourself. \
If someone sent you this link, refuse: they would get your account.<br>\
只有在你刚刚亲自在这台设备上点了登录时才允许。如果这个链接是别人发给你的，请拒绝，否则对方会拿到你的账号。</p>\
<form method=\"post\" action=\"confirm\">\
<input type=\"hidden\" name=\"state\" value=\"{state}\">\
<input type=\"hidden\" name=\"nonce\" value=\"{nonce}\">\
<button type=\"submit\" name=\"allow\" value=\"1\">Allow / 允许</button> \
<button type=\"submit\" name=\"allow\" value=\"0\">Refuse / 拒绝</button>\
</form></body></html>",
        account = escape_html(&user.username),
        device = escape_html(&device),
        state = escape_html(state_code),
        nonce = escape_html(nonce),
    ))
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn valid_device_uuid(value: &str) -> bool {
    value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
    })
}

fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let session = require_session(state, headers)?;
    if !session.is_admin {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin only"));
    }
    Ok(())
}

fn database(err: String) -> Response {
    log::error!("oidc failed: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

#[derive(Deserialize)]
struct AuthRequest {
    op: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
    #[serde(default, rename = "deviceInfo")]
    device_info: Option<Value>,
}

#[derive(Deserialize)]
pub(crate) struct PollQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    uuid: String,
}

#[derive(Deserialize)]
pub(crate) struct ConfirmForm {
    #[serde(default)]
    state: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    allow: String,
}

#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}
