use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::db::{OidcAccount, OidcProvider};
use crate::http::{json_error, login_json, now, require_session, valid_username, Credentials};
use crate::AppState;

const LOGIN_TTL_SECS: i64 = 5 * 60;
const WAITING: &str = "{\"error\":\"No authed oidc is found\"}";

pub async fn auth(State(state): State<AppState>, body: String) -> Response {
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
        return database(err);
    }
    Json(json!({"code": code, "url": url})).into_response()
}

pub async fn query(
    State(state): State<AppState>,
    Query(query): Query<PollQuery>,
) -> Response {
    let found = match state.inner().db.oidc_login(&sha256_hex(&query.code)) {
        Ok(found) => found,
        Err(err) => return database(err),
    };
    let Some(found) = found else {
        return wrapped(WAITING);
    };
    if found.expires_at < now() {
        return wrapped(WAITING);
    }
    if !query.id.is_empty() && (query.id != found.device_id || query.uuid != found.device_uuid) {
        return wrapped("{\"error\":\"Device does not match\"}");
    }
    if found.result.is_empty() {
        return wrapped(WAITING);
    }
    wrapped(&found.result)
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
    if found.expires_at < now() || !found.result.is_empty() {
        return page("This sign-in link is no longer valid.");
    }
    if !query.error.is_empty() || query.code.is_empty() {
        let _ = state
            .inner()
            .db
            .set_oidc_result(&code_hash, "{\"error\":\"Sign-in was rejected\"}");
        return page("The login service rejected the sign-in.");
    }
    let outcome = finish_callback(&state, &found, &query.code).await;
    let stored = match outcome {
        Ok(body) => body,
        Err(message) => {
            log::error!("oidc callback failed: {message}");
            "{\"error\":\"Sign-in could not be finished\"}".to_owned()
        }
    };
    if let Err(err) = state.inner().db.set_oidc_result(&code_hash, &stored) {
        log::error!("oidc result failed: {err}");
        return page("Sign-in could not be finished.");
    }
    if stored.contains("\"error\"") {
        page("Sign-in could not be finished.")
    } else {
        page("Signed in. You can close this window.")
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

struct Discovery {
    authorization: String,
    token: String,
    userinfo: String,
}

async fn discovery(issuer: &str) -> Result<Discovery, String> {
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
) -> Result<String, String> {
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
    let account = state.inner().db.oidc_account(
        &pending.issuer,
        &subject,
        &candidates,
        &password,
        now(),
    )?;
    let user = match account {
        OidcAccount::Disabled => return Ok("{\"error\":\"This account is disabled\"}".to_owned()),
        OidcAccount::User(user) => user,
    };
    let device_info = serde_json::from_str(&pending.device_info).ok();
    let credentials = Credentials {
        username: user.username.clone(),
        password: String::new(),
        id: if pending.device_id.is_empty() {
            None
        } else {
            Some(pending.device_id.clone())
        },
        uuid: if pending.device_uuid.is_empty() {
            None
        } else {
            Some(pending.device_uuid.clone())
        },
        device_info,
        secret: String::new(),
        tfa_code: String::new(),
        verification_code: String::new(),
    };
    let mut value = login_json(state, user.id, &credentials).map_err(|_| "session failed".to_owned())?;
    if let Some(user_json) = value.get_mut("user") {
        user_json["third_auth_type"] = json!("oidc");
    }
    serde_json::to_string(&value).map_err(|err| err.to_string())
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

fn wrapped(body: &str) -> Response {
    Json(json!({"body": body})).into_response()
}

fn error_body(message: &str) -> Response {
    Json(json!({"error": message})).into_response()
}

fn page(message: &str) -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        format!("<!DOCTYPE html><html><body><p>{message}</p></body></html>"),
    )
        .into_response()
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
pub(crate) struct CallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}
