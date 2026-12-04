use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials as SmtpCredentials;
use lettre::{Message, SmtpTransport, Transport};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::db::{Challenge, SmtpSettings, User};
use crate::http::{self, json_error, now, require_session, Credentials};
use crate::{totp, AppState};

const CHALLENGE_TTL_SECS: i64 = 10 * 60;
const BAD_CODE: &str = "Incorrect verification code";

pub enum Begin {
    Session,
    Response(Response),
}

pub async fn begin(state: &AppState, user: &User) -> Begin {
    let factor = match state.inner().db.factor(user.id) {
        Ok(factor) => factor,
        Err(err) => {
            log::error!("sign-in factor lookup failed: {err}");
            return Begin::Response(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"));
        }
    };
    if !factor.totp_secret.is_empty() {
        return match store_challenge(state, user.id, "totp", "") {
            Ok(secret) => Begin::Response(challenge_response(user, "tfa_check", &secret)),
            Err(response) => Begin::Response(response),
        };
    }
    if !factor.email_login {
        return Begin::Session;
    }
    if factor.email.is_empty() {
        return Begin::Response(json_error(StatusCode::BAD_REQUEST, "No email address"));
    }
    let smtp = match state.inner().db.smtp() {
        Ok(smtp) if !smtp.host.is_empty() && !smtp.from.is_empty() => smtp,
        Ok(_) => {
            return Begin::Response(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Email is not configured",
            ))
        }
        Err(err) => {
            log::error!("smtp lookup failed: {err}");
            return Begin::Response(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"));
        }
    };
    let code = email_code();
    let to = factor.email.clone();
    let smtp_for_send = smtp.clone();
    let code_for_send = code.clone();
    let sent = tokio::task::spawn_blocking(move || send_email(&smtp_for_send, &to, &code_for_send)).await;
    match sent {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            log::error!("email send failed: {err}");
            return Begin::Response(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not send email",
            ));
        }
        Err(err) => {
            log::error!("email task failed: {err}");
            return Begin::Response(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not send email",
            ));
        }
    }
    match store_challenge(state, user.id, "email", &code) {
        Ok(secret) => Begin::Response(challenge_response(user, "email_check", &secret)),
        Err(response) => Begin::Response(response),
    }
}

pub async fn complete(
    state: AppState,
    addr: SocketAddr,
    headers: HeaderMap,
    body: Credentials,
) -> Response {
    if body.secret.len() > 128 {
        return json_error(StatusCode::BAD_REQUEST, BAD_CODE);
    }
    let secret_hash = sha256_hex(&body.secret);
    let found = match state.inner().db.challenge(&secret_hash) {
        Ok(found) => found,
        Err(err) => {
            log::error!("challenge lookup failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    let Some(found) = found else {
        return json_error(StatusCode::UNAUTHORIZED, BAD_CODE);
    };
    if found.expires_at < now() || found.status == 0 {
        let _ = state.inner().db.delete_challenge(&secret_hash);
        return json_error(StatusCode::UNAUTHORIZED, BAD_CODE);
    }
    if !body.username.eq_ignore_ascii_case(&found.username) {
        return json_error(StatusCode::UNAUTHORIZED, BAD_CODE);
    }
    let ip = client_ip(addr, &headers, state.inner().trust_proxy);
    let limit_key = format!("{ip}\n{}\ncode", found.username.to_ascii_lowercase());
    if let Err(response) = limited(&state, &limit_key) {
        return response;
    }
    let checked = match check_code(&state, &found, &body) {
        Ok(checked) => checked,
        Err(response) => return response,
    };
    let step = match checked {
        CodeCheck::Reject => {
            if let Err(err) = state.inner().db.record_login_failure(&limit_key, now()) {
                log::error!("record code failure: {err}");
            }
            return json_error(StatusCode::UNAUTHORIZED, BAD_CODE);
        }
        CodeCheck::Email => None,
        CodeCheck::Totp(step) => Some(step),
    };
    match state.inner().db.consume_challenge(&secret_hash, now(), step) {
        Ok(crate::db::Consume::Spent) => {}
        Ok(crate::db::Consume::Replayed) => {
            if let Err(err) = state.inner().db.record_login_failure(&limit_key, now()) {
                log::error!("record code failure: {err}");
            }
            return json_error(StatusCode::UNAUTHORIZED, BAD_CODE);
        }
        Ok(crate::db::Consume::Gone) => return json_error(StatusCode::UNAUTHORIZED, BAD_CODE),
        Err(err) => {
            log::error!("consume challenge failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    }
    if let Err(err) = state.inner().db.clear_login_failures(&limit_key) {
        log::error!("clear code failures: {err}");
    }
    http::issue_session(&state, found.user_id, &body)
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let smtp = match state.inner().db.smtp() {
        Ok(smtp) => smtp,
        Err(err) => return database(err),
    };
    let users = match state.inner().db.sign_in_users() {
        Ok(users) => users,
        Err(err) => return database(err),
    };
    Json(json!({
        "smtp": {
            "configured": !smtp.host.is_empty() && !smtp.from.is_empty(),
            "host": smtp.host,
            "port": smtp.port,
            "username": smtp.username,
            "password_set": !smtp.password.is_empty(),
            "from": smtp.from,
            "tls": smtp.tls
        },
        "users": users.iter().map(|user| json!({
            "name": user.username,
            "email": user.email,
            "email_login": user.email_login,
            "totp": user.totp
        })).collect::<Vec<_>>()
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct SmtpBody {
    host: String,
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    from: String,
    tls: String,
}

pub async fn save_smtp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SmtpBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let host = body.host.trim();
    let from = body.from.trim();
    if host.is_empty()
        || host.len() > 253
        || host.bytes().any(|byte| byte.is_ascii_whitespace())
        || !valid_email(from)
        || !matches!(body.tls.as_str(), "none" | "starttls" | "tls")
        || body.port == 0
    {
        return json_error(StatusCode::BAD_REQUEST, "Invalid mail server");
    }
    let settings = SmtpSettings {
        host: host.to_owned(),
        port: body.port,
        username: body.username.trim().to_owned(),
        password: body.password.clone(),
        from: from.to_owned(),
        tls: body.tls.clone(),
    };
    match state.inner().db.set_smtp(&settings, body.password.is_empty()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) => database(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct TotpBody {
    #[serde(default)]
    code: String,
}

pub async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<TotpBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let user = match named_user(&state, &name) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let code = body.code.trim();
    if code.is_empty() {
        let secret = totp::random_secret();
        if let Err(err) = state.inner().db.set_totp_pending(user.id, &secret) {
            return database(err);
        }
        let label = format!("RustDesk:{}", user.username);
        return Json(json!({
            "secret": secret,
            "url": format!("otpauth://totp/{label}?secret={secret}&issuer=RustDesk")
        }))
        .into_response();
    }
    let factor = match state.inner().db.factor(user.id) {
        Ok(factor) => factor,
        Err(err) => return database(err),
    };
    if factor.totp_pending.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "Authenticator setup has not started");
    }
    if !totp::matches(&factor.totp_pending, code, now()) {
        return json_error(StatusCode::BAD_REQUEST, BAD_CODE);
    }
    match state.inner().db.confirm_totp(user.id) {
        Ok(true) => Json(json!({"ok": true})).into_response(),
        Ok(false) => json_error(StatusCode::BAD_REQUEST, "Authenticator setup has not started"),
        Err(err) => database(err),
    }
}

pub async fn disable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let user = match named_user(&state, &name) {
        Ok(user) => user,
        Err(response) => return response,
    };
    match state.inner().db.clear_totp(user.id) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) => database(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct EmailBody {
    #[serde(default)]
    email: String,
    #[serde(default)]
    require: bool,
}

pub async fn save_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<EmailBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let user = match named_user(&state, &name) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let email = body.email.trim();
    if !email.is_empty() && !valid_email(email) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid email");
    }
    if body.require && email.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "No email address");
    }
    match state.inner().db.set_email(user.id, email, body.require) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) => database(err),
    }
}

fn user_named(state: &AppState, name: &str) -> Result<Option<User>, Response> {
    match state.inner().db.user_by_username(name) {
        Ok(user) => Ok(user),
        Err(err) => Err(database(err)),
    }
}

enum CodeCheck {
    Reject,
    Email,
    Totp(i64),
}

fn check_code(state: &AppState, found: &Challenge, body: &Credentials) -> Result<CodeCheck, Response> {
    if found.kind == "totp" {
        let factor = state.inner().db.factor(found.user_id).map_err(database)?;
        return Ok(match totp::matched_step(&factor.totp_secret, body.tfa_code.trim(), now()) {
            Some(step) => CodeCheck::Totp(step),
            None => CodeCheck::Reject,
        });
    }
    if found.kind == "email" {
        let presented = sha256_hex(body.verification_code.trim());
        return Ok(if same(&found.code_hash, &presented) {
            CodeCheck::Email
        } else {
            CodeCheck::Reject
        });
    }
    Ok(CodeCheck::Reject)
}

fn store_challenge(state: &AppState, user_id: i64, kind: &str, code: &str) -> Result<String, Response> {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    let secret = URL_SAFE_NO_PAD.encode(bytes);
    let code_hash = if code.is_empty() {
        String::new()
    } else {
        sha256_hex(code)
    };
    state
        .inner()
        .db
        .insert_challenge(&sha256_hex(&secret), user_id, kind, &code_hash, now() + CHALLENGE_TTL_SECS, now())
        .map_err(database)?;
    Ok(secret)
}

fn challenge_response(user: &User, tfa_type: &str, secret: &str) -> Response {
    Json(json!({
        "type": "email_check",
        "tfa_type": tfa_type,
        "secret": secret,
        "user": {
            "name": user.username,
            "display_name": user.display_name,
            "status": if user.status == 0 { 0 } else { 1 },
            "is_admin": user.is_admin
        }
    }))
    .into_response()
}

fn send_email(smtp: &SmtpSettings, to: &str, code: &str) -> Result<(), String> {
    let from: Mailbox = smtp.from.parse().map_err(|_| "Invalid from address".to_owned())?;
    let to: Mailbox = to.parse().map_err(|_| "Invalid email".to_owned())?;
    let message = Message::builder()
        .from(from)
        .to(to)
        .subject("Verification code")
        .body(format!(
            "Your verification code is {code}. It expires in 10 minutes."
        ))
        .map_err(|err| err.to_string())?;
    let mut builder = match smtp.tls.as_str() {
        "none" => SmtpTransport::builder_dangerous(&smtp.host).port(smtp.port),
        "tls" => SmtpTransport::relay(&smtp.host)
            .map_err(|err| err.to_string())?
            .port(smtp.port),
        _ => SmtpTransport::starttls_relay(&smtp.host)
            .map_err(|err| err.to_string())?
            .port(smtp.port),
    };
    builder = builder.timeout(Some(Duration::from_secs(15)));
    if !smtp.username.is_empty() {
        builder = builder.credentials(SmtpCredentials::new(
            smtp.username.clone(),
            smtp.password.clone(),
        ));
    }
    builder
        .build()
        .send(&message)
        .map_err(|err| err.to_string())?;
    Ok(())
}

fn email_code() -> String {
    let mut bytes = [0u8; 4];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    let value = u32::from_be_bytes(bytes) % 1_000_000;
    format!("{value:06}")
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

fn same(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn valid_email(value: &str) -> bool {
    let Some(at) = value.find('@') else {
        return false;
    };
    (3..=254).contains(&value.len())
        && at > 0
        && at < value.len() - 1
        && !value[at + 1..].contains('@')
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn limited(state: &AppState, key: &str) -> Result<(), Response> {
    match state.inner().db.login_limited(key, now()) {
        Ok(true) => Err(json_error(StatusCode::TOO_MANY_REQUESTS, "Too many attempts")),
        Ok(false) => Ok(()),
        Err(err) => {
            log::error!("rate limit lookup failed: {err}");
            Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error"))
        }
    }
}

fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let session = require_session(state, headers)?;
    if !session.is_admin {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin only"));
    }
    Ok(())
}

fn database(err: String) -> Response {
    log::error!("sign-in settings failed: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

fn named_user(state: &AppState, name: &str) -> Result<User, Response> {
    match user_named(state, name) {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err(json_error(StatusCode::NOT_FOUND, "User not found")),
        Err(response) => Err(response),
    }
}

fn client_ip(addr: SocketAddr, headers: &HeaderMap, trust_proxy: bool) -> String {
    http::client_ip(addr, headers, trust_proxy)
}

