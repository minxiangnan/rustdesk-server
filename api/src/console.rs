use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::access::{self, Grant};
use crate::http::{self, json_error, require_session, valid_password, valid_username};
use crate::org::{ConsoleDevice, ConsoleDeviceGroup, ConsoleUser, ConsoleUserGroup, DeviceAssign};
use crate::AppState;

const PAGE: &str = include_str!("console.html");

pub async fn page() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
        .into_response()
}

pub async fn users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.console_users() {
        Ok(users) => Json(json!({
            "total": users.len(),
            "data": users.iter().map(user_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct NewUser {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    is_admin: bool,
}

pub async fn user_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NewUser>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let username = body.username.trim();
    if !valid_username(username) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    if !valid_password(&body.password) {
        return json_error(StatusCode::BAD_REQUEST, "Password must be at least 8 characters");
    }
    let display_name = body.display_name.trim();
    if !valid_display(display_name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid display name");
    }
    match state.inner().db.user_by_username(username) {
        Ok(Some(_)) => return json_error(StatusCode::CONFLICT, "Username is taken"),
        Ok(None) => {}
        Err(err) => return fail(err),
    }
    let hash = match state.inner().passwords.hash(&body.password) {
        Ok(hash) => hash,
        Err(err) => {
            log::error!("password hash failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Password hash failed");
        }
    };
    let user_id = match state
        .inner()
        .db
        .insert_user(username, &hash, body.is_admin, http::now())
    {
        Ok(id) => id,
        Err(err) => {
            log::error!("insert user failed: {err}");
            return json_error(StatusCode::CONFLICT, "Username is taken");
        }
    };
    if !display_name.is_empty() {
        if let Err(err) = state.inner().db.set_display_name(user_id, display_name) {
            return fail(err);
        }
    }
    Json(json!({"name": username})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct StatusBody {
    status: i64,
}

pub async fn user_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<StatusBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if !valid_username(name.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    match state.inner().db.set_user_status(name.trim(), body.status) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct PasswordBody {
    password: String,
}

pub async fn user_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<PasswordBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if !valid_username(name.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    if !valid_password(&body.password) {
        return json_error(StatusCode::BAD_REQUEST, "Password must be at least 8 characters");
    }
    let hash = match state.inner().passwords.hash(&body.password) {
        Ok(hash) => hash,
        Err(err) => {
            log::error!("password hash failed: {err}");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Password hash failed");
        }
    };
    match state.inner().db.set_password_hash(name.trim(), &hash) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct AdminBody {
    is_admin: bool,
}

pub async fn user_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<AdminBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if !valid_username(name.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    match state.inner().db.set_user_admin(name.trim(), body.is_admin) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn user_groups(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.console_user_groups() {
        Ok(groups) => Json(json!({
            "data": groups.iter().map(user_group_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct GroupBody {
    name: String,
    #[serde(default)]
    note: String,
}

pub async fn user_group_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GroupBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = body.name.trim();
    if !access::valid_group_name(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid group name");
    }
    let note = body.note.trim();
    if !access::valid_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    match state.inner().db.insert_user_group(name, note, http::now()) {
        Ok(()) => Json(json!({"name": name})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct GrantBody {
    #[serde(rename = "type")]
    kind: i64,
    name: String,
}

#[derive(Deserialize)]
pub(crate) struct UserGroupUpdate {
    #[serde(default)]
    note: String,
    #[serde(default)]
    accessed_from: Vec<GrantBody>,
    #[serde(default)]
    access_to: Vec<GrantBody>,
}

pub async fn user_group_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<UserGroupUpdate>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = name.trim();
    if !access::valid_group_name(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid group name");
    }
    let note = body.note.trim();
    if !access::valid_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    let accessed_from = grant_list(&body.accessed_from);
    let access_to = grant_list(&body.access_to);
    if let Err(err) = access::check_grant_list(&accessed_from, &[0, 2]) {
        return fail(err);
    }
    if let Err(err) = access::check_grant_list(&access_to, &[0, 1]) {
        return fail(err);
    }
    match state
        .inner()
        .db
        .update_user_group(name, note, &accessed_from, &access_to)
    {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn user_group_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.delete_user_group(name.trim()) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct MemberBody {
    username: String,
}

pub async fn member_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<MemberBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let username = body.username.trim();
    if !valid_username(username) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid username");
    }
    let Some(group_id) = (match state.inner().db.group_id(name.trim()) {
        Ok(id) => id,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "Group not found");
    };
    let Some(user) = (match state.inner().db.user_by_username(username) {
        Ok(user) => user,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "User not found");
    };
    match state.inner().db.add_member(group_id, user.id) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn member_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, username)): Path<(String, String)>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.remove_member(name.trim(), username.trim()) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn device_groups(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.console_device_groups() {
        Ok(groups) => Json(json!({
            "data": groups.iter().map(device_group_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => fail(err),
    }
}

pub async fn device_group_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GroupBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = body.name.trim();
    if !access::valid_group_name(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid group name");
    }
    let note = body.note.trim();
    if !access::valid_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    match state.inner().db.insert_device_group(name, note, http::now()) {
        Ok(()) => Json(json!({"name": name})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct DeviceGroupUpdate {
    #[serde(default)]
    note: String,
    #[serde(default)]
    accessed_from: Vec<GrantBody>,
}

pub async fn device_group_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<DeviceGroupUpdate>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = name.trim();
    if !access::valid_group_name(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid group name");
    }
    let note = body.note.trim();
    if !access::valid_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    let accessed_from = grant_list(&body.accessed_from);
    if let Err(err) = access::check_grant_list(&accessed_from, &[0, 2]) {
        return fail(err);
    }
    match state
        .inner()
        .db
        .update_device_group(name, note, &accessed_from)
    {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn device_group_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.delete_device_group(name.trim()) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn devices(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.console_devices() {
        Ok(devices) => Json(json!({
            "data": devices.iter().map(device_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct AssignBody {
    user: Option<String>,
    device_group: Option<String>,
    note: Option<String>,
    enabled: Option<bool>,
}

pub async fn device_assign(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AssignBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if !crate::trust::valid_id(id.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    let user = match body.user.as_deref().map(str::trim) {
        Some("") => return json_error(StatusCode::BAD_REQUEST, "Invalid username"),
        Some(name) if !valid_username(name) => {
            return json_error(StatusCode::BAD_REQUEST, "Invalid username")
        }
        other => other,
    };
    let device_group = match body.device_group.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() && !access::valid_group_name(name) => {
            return json_error(StatusCode::BAD_REQUEST, "Invalid group name")
        }
        other => other,
    };
    if let Some(note) = body.note.as_deref() {
        if !access::valid_note(note.trim()) {
            return json_error(StatusCode::BAD_REQUEST, "Invalid note");
        }
    }
    let note = body.note.as_deref().map(str::trim);
    match state.inner().db.assign_device(
        id.trim(),
        DeviceAssign {
            user,
            device_group,
            note,
            enabled: body.enabled,
        },
    ) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

pub async fn device_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if !crate::trust::valid_id(id.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    match state.inner().db.delete_device(id.trim()) {
        Ok(()) => ok(),
        Err(err) => fail(err),
    }
}

fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let session = require_session(state, headers)?;
    if !session.is_admin {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin only"));
    }
    Ok(())
}

fn grant_list(items: &[GrantBody]) -> Vec<Grant> {
    items
        .iter()
        .map(|item| Grant {
            kind: item.kind,
            name: item.name.trim().to_owned(),
        })
        .collect()
}

fn valid_display(value: &str) -> bool {
    value.chars().count() <= 64 && value.chars().all(|ch| !ch.is_control())
}

fn user_json(user: &ConsoleUser) -> Value {
    json!({
        "name": user.username,
        "display_name": user.display_name,
        "is_admin": user.is_admin,
        "status": user.status,
    })
}

fn user_group_json(group: &ConsoleUserGroup) -> Value {
    json!({
        "name": group.name,
        "note": group.note,
        "members": group.members,
        "accessed_from": grant_json(&group.accessed_from),
        "access_to": grant_json(&group.access_to),
    })
}

fn device_group_json(group: &ConsoleDeviceGroup) -> Value {
    json!({
        "name": group.name,
        "note": group.note,
        "accessed_from": grant_json(&group.accessed_from),
    })
}

fn device_json(device: &ConsoleDevice) -> Value {
    json!({
        "id": device.rustdesk_id,
        "user": device.username,
        "device_group_name": device.device_group_name,
        "device_name": device_name(&device.info),
        "note": device.note,
        "enabled": device.enabled,
        "last_seen": device.last_seen,
    })
}

fn grant_json(grants: &[Grant]) -> Vec<Value> {
    grants
        .iter()
        .map(|grant| json!({"type": grant.kind, "name": grant.name}))
        .collect()
}

fn device_name(info: &str) -> String {
    serde_json::from_str::<Value>(info)
        .ok()
        .and_then(|value| {
            value
                .get("device_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn ok() -> Response {
    Json(json!({"ok": true})).into_response()
}

fn fail(err: String) -> Response {
    if let Some(message) = err.strip_prefix("bad: ") {
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    if let Some(message) = err.strip_prefix("notfound: ") {
        return json_error(StatusCode::NOT_FOUND, message);
    }
    if let Some(message) = err.strip_prefix("conflict: ") {
        return json_error(StatusCode::CONFLICT, message);
    }
    log::error!("console error: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}
