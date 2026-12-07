use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::ab::{self, Access};
use crate::ab_db::Book;
use crate::db::Session;
use crate::http::{self, json_error, require_session};
use crate::AppState;

pub async fn personal(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    match state.inner().db.ensure_personal(session.user_id, http::now()) {
        Ok(guid) => Json(json!({"guid": guid})).into_response(),
        Err(err) => fail(err),
    }
}

pub async fn settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = require_session(&state, &headers) {
        return response;
    }
    Json(json!({"max_peer_one_ab": 0})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct PageQuery {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
}

pub async fn shared_profiles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let profiles = match state.inner().db.shared_profiles(session.user_id, session.is_admin) {
        Ok(profiles) => profiles,
        Err(err) => return fail(err),
    };
    let total = profiles.len() as i64;
    let (limit, offset) = page(query.current, query.page_size);
    let data: Vec<Value> = profiles
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(book, rule)| profile_json(&book, rule))
        .collect();
    Json(json!({"total": total, "data": data})).into_response()
}

#[derive(Deserialize)]
pub(crate) struct PeerQuery {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
    ab: Option<String>,
}

pub async fn peers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PeerQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Some(guid) = query.ab else {
        return json_error(StatusCode::BAD_REQUEST, "Missing address book");
    };
    let (book, access) = match open_book(&state, &session, &guid) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if access < Access::Read {
        return fail("notfound".to_owned());
    }
    let (limit, offset) = page(query.current, query.page_size);
    let (total, rows) = match state.inner().db.list_peers(book.id, limit, offset) {
        Ok(rows) => rows,
        Err(err) => return fail(err),
    };
    let data: Vec<Value> = rows
        .into_iter()
        .map(|row| present_peer(&row.payload, &row.peer_id, book.personal))
        .collect();
    Json(json!({"total": total, "data": data})).into_response()
}

pub async fn tags(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Read) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state.inner().db.list_tags(book.id) {
        Ok(tags) => {
            let data: Vec<Value> = tags
                .into_iter()
                .map(|(name, color)| json!({"name": name, "color": color}))
                .collect();
            Json(data).into_response()
        }
        Err(err) => fail(err),
    }
}

pub async fn peer_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let peer = match ab::sanitize_peer(&body, book.personal) {
        Ok(peer) => peer,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let Some(peer_id) = peer.get("id").and_then(Value::as_str).map(str::to_owned) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    };
    let payload = match ab::payload_text(&peer) {
        Ok(payload) => payload,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    match state.inner().db.insert_peer(book.id, &peer_id, &payload) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

pub async fn peer_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let Some(peer_id) = body.get("id").and_then(Value::as_str) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    };
    if !ab::valid_peer_id(peer_id) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    let existing = match state.inner().db.peer_payload(book.id, peer_id) {
        Ok(Some(payload)) => payload,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Device not found"),
        Err(err) => return fail(err),
    };
    let existing: Value = serde_json::from_str(&existing).unwrap_or_else(|_| json!({"id": peer_id}));
    let merged = match ab::merge_peer(&existing, &body, book.personal) {
        Ok(peer) => peer,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let payload = match ab::payload_text(&merged) {
        Ok(payload) => payload,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    match state.inner().db.update_peer(book.id, peer_id, &payload) {
        Ok(true) => empty_ok(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Device not found"),
        Err(err) => fail(err),
    }
}

pub async fn peer_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    // The client sends a whole multi-selection in one request, so the cap is
    // the size of a full book.
    if ids.len() > ab::MAX_PEERS as usize {
        return json_error(StatusCode::BAD_REQUEST, "Too many devices");
    }
    for id in &ids {
        if !ab::valid_peer_id(id) {
            return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
        }
    }
    match state.inner().db.delete_peers(book.id, &ids) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct TagBody {
    name: String,
    color: Option<Value>,
}

pub async fn tag_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<TagBody>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let name = match ab::valid_tag_name(&body.name) {
        Ok(name) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let color = match body.color.as_ref() {
        Some(value) => match ab::color_value(value) {
            Some(color) => color,
            None => return json_error(StatusCode::BAD_REQUEST, "Invalid color"),
        },
        None => 0,
    };
    match state.inner().db.insert_tag(book.id, &name, color) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct RenameBody {
    old: String,
    new: String,
}

pub async fn tag_rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<RenameBody>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let old = match ab::valid_tag_name(&body.old) {
        Ok(name) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let new = match ab::valid_tag_name(&body.new) {
        Ok(name) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    match state.inner().db.rename_tag(book.id, &old, &new) {
        Ok(true) => empty_ok(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Tag not found"),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct TagColorBody {
    name: String,
    color: Value,
}

pub async fn tag_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<TagColorBody>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    let name = match ab::valid_tag_name(&body.name) {
        Ok(name) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let Some(color) = ab::color_value(&body.color) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid color");
    };
    match state.inner().db.update_tag_color(book.id, &name, color) {
        Ok(true) => empty_ok(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Tag not found"),
        Err(err) => fail(err),
    }
}

pub async fn tag_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(names): Json<Vec<String>>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Write) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if names.len() > 100 {
        return json_error(StatusCode::BAD_REQUEST, "Too many tags");
    }
    let mut clean = Vec::new();
    for name in &names {
        match ab::valid_tag_name(name) {
            Ok(name) => clean.push(name),
            Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
        }
    }
    match state.inner().db.delete_tags(book.id, &clean) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct SharedBody {
    name: String,
    note: Option<String>,
    password: Option<String>,
}

pub async fn shared_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SharedBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let name = match ab::valid_book_name(&body.name) {
        Ok(name) => name,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let note = body.note.unwrap_or_default();
    if let Err(err) = ab::valid_note(&note) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    let password = body.password.unwrap_or_default();
    if let Err(err) = ab::valid_shared_secret(&password) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    match state
        .inner()
        .db
        .create_shared(session.user_id, &name, &note, &password, http::now())
    {
        Ok(guid) => Json(json!({"guid": guid})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct SharedUpdate {
    name: Option<String>,
    note: Option<String>,
    password: Option<String>,
}

pub async fn shared_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<SharedUpdate>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Full) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if book.personal {
        return json_error(StatusCode::BAD_REQUEST, "The personal address book cannot be renamed");
    }
    let name = match body.name {
        Some(name) => match ab::valid_book_name(&name) {
            Ok(name) => Some(name),
            Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
        },
        None => None,
    };
    if let Some(note) = &body.note {
        if let Err(err) = ab::valid_note(note) {
            return json_error(StatusCode::BAD_REQUEST, err);
        }
    }
    if let Some(password) = &body.password {
        if let Err(err) = ab::valid_shared_secret(password) {
            return json_error(StatusCode::BAD_REQUEST, err);
        }
    }
    match state.inner().db.update_shared(
        book.id,
        name.as_deref(),
        body.note.as_deref(),
        body.password.as_deref(),
        http::now(),
    ) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

pub async fn shared_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Full) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if book.personal {
        return json_error(StatusCode::BAD_REQUEST, "The personal address book cannot be deleted");
    }
    match state.inner().db.delete_book(book.id) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

pub async fn rules_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Full) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    match state.inner().db.rules_of(book.id) {
        Ok(rules) => {
            let data: Vec<Value> = rules
                .into_iter()
                .map(|rule| {
                    json!({
                        "guid": rule.guid,
                        "type": rule.rule_type,
                        "user": rule.username,
                        "group": rule.group_name,
                        "permission": rule.permission,
                    })
                })
                .collect();
            Json(json!({"data": data})).into_response()
        }
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct RuleBody {
    #[serde(rename = "type")]
    rule_type: String,
    user: Option<String>,
    group: Option<String>,
    permission: Value,
}

pub async fn rule_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<RuleBody>,
) -> Response {
    let (book, _) = match writable(&state, &headers, &guid, Access::Full) {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    if book.personal {
        return json_error(StatusCode::BAD_REQUEST, "The personal address book is not shared");
    }
    let permission = match ab::permission_from_value(&body.permission) {
        Ok(permission) => permission,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let (rule_type, user_id, group_id) = match rule_target(&state, &body.rule_type, body.user.as_deref(), body.group.as_deref())
    {
        Ok(target) => target,
        Err(response) => return response,
    };
    match state.inner().db.add_rule(
        book.id,
        &rule_type,
        user_id,
        group_id,
        permission,
        http::now(),
    ) {
        Ok(guid) => Json(json!({"guid": guid})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct RuleUpdate {
    permission: Value,
}

pub async fn rule_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<RuleUpdate>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let permission = match ab::permission_from_value(&body.permission) {
        Ok(permission) => permission,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let rule = match state.inner().db.rule_by_guid(&guid) {
        Ok(Some(rule)) => rule,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Rule not found"),
        Err(err) => return fail(err),
    };
    let Some(book) = (match state.inner().db.book_by_id(rule.book_id) {
        Ok(book) => book,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "Address book not found");
    };
    match state.inner().db.access_for(&book, session.user_id, session.is_admin) {
        Ok(access) if access >= Access::Full => {}
        Ok(Access::None) => return fail("notfound".to_owned()),
        Ok(_) => return fail("forbidden".to_owned()),
        Err(err) => return fail(err),
    }
    match state.inner().db.update_rule(&guid, permission) {
        Ok(true) => empty_ok(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Rule not found"),
        Err(err) => fail(err),
    }
}

pub async fn rule_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let rule = match state.inner().db.rule_by_guid(&guid) {
        Ok(Some(rule)) => rule,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Rule not found"),
        Err(err) => return fail(err),
    };
    let Some(book) = (match state.inner().db.book_by_id(rule.book_id) {
        Ok(book) => book,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "Address book not found");
    };
    match state.inner().db.access_for(&book, session.user_id, session.is_admin) {
        Ok(access) if access >= Access::Full => {}
        Ok(Access::None) => return fail("notfound".to_owned()),
        Ok(_) => return fail("forbidden".to_owned()),
        Err(err) => return fail(err),
    }
    match state.inner().db.delete_rule(&guid) {
        Ok(_) => empty_ok(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct GroupBody {
    name: String,
}

pub async fn group_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GroupBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.is_admin {
        return json_error(StatusCode::FORBIDDEN, "Admin only");
    }
    let name = body.name.trim();
    if !crate::http::valid_username(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid group name");
    }
    let name = name.to_owned();
    match state.inner().db.create_group(&name, http::now()) {
        Ok(()) => Json(json!({"name": name})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct MemberBody {
    username: String,
}

pub async fn group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<MemberBody>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.is_admin {
        return json_error(StatusCode::FORBIDDEN, "Admin only");
    }
    let Some(group_id) = (match state.inner().db.group_id(&name) {
        Ok(id) => id,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "Group not found");
    };
    let Some(user) = (match state.inner().db.user_by_username(&body.username) {
        Ok(user) => user,
        Err(err) => return fail(err),
    }) else {
        return json_error(StatusCode::NOT_FOUND, "User not found");
    };
    match state.inner().db.add_member(group_id, user.id) {
        Ok(()) => empty_ok(),
        Err(err) => fail(err),
    }
}

fn rule_target(
    state: &AppState,
    rule_type: &str,
    user: Option<&str>,
    group: Option<&str>,
) -> Result<(String, Option<i64>, Option<i64>), Response> {
    match rule_type {
        "user" => {
            let Some(name) = user else {
                return Err(json_error(StatusCode::BAD_REQUEST, "Missing user"));
            };
            let user = match state.inner().db.user_by_username(name) {
                Ok(Some(user)) => user,
                Ok(None) => return Err(json_error(StatusCode::NOT_FOUND, "User not found")),
                Err(err) => return Err(fail(err)),
            };
            Ok(("user".to_owned(), Some(user.id), None))
        }
        "group" => {
            let Some(name) = group else {
                return Err(json_error(StatusCode::BAD_REQUEST, "Missing group"));
            };
            let group_id = match state.inner().db.group_id(name) {
                Ok(Some(id)) => id,
                Ok(None) => return Err(json_error(StatusCode::NOT_FOUND, "Group not found")),
                Err(err) => return Err(fail(err)),
            };
            Ok(("group".to_owned(), None, Some(group_id)))
        }
        "everyone" => Ok(("everyone".to_owned(), None, None)),
        _ => Err(json_error(StatusCode::BAD_REQUEST, "Invalid rule type")),
    }
}

fn open_book(state: &AppState, session: &Session, guid: &str) -> Result<(Book, Access), Response> {
    if Uuid::parse_str(guid).is_err() {
        return Err(fail("notfound".to_owned()));
    }
    let book = match state.inner().db.book_by_guid(guid) {
        Ok(Some(book)) => book,
        Ok(None) => return Err(fail("notfound".to_owned())),
        Err(err) => return Err(fail(err)),
    };
    if book.personal && book.owner_id != session.user_id {
        return Err(fail("notfound".to_owned()));
    }
    let access = match state.inner().db.access_for(&book, session.user_id, session.is_admin) {
        Ok(access) => access,
        Err(err) => return Err(fail(err)),
    };
    if access == Access::None {
        return Err(fail("notfound".to_owned()));
    }
    Ok((book, access))
}

fn writable(
    state: &AppState,
    headers: &HeaderMap,
    guid: &str,
    need: Access,
) -> Result<(Book, Access), Response> {
    let session = require_session(state, headers)?;
    let (book, access) = open_book(state, &session, guid)?;
    if access < need {
        return Err(fail("forbidden".to_owned()));
    }
    Ok((book, access))
}

fn page(current: Option<i64>, page_size: Option<i64>) -> (i64, i64) {
    let current = current.unwrap_or(1).max(1);
    let mut size = page_size.unwrap_or(100);
    if !(1..=500).contains(&size) {
        size = 100;
    }
    (size, (current - 1).saturating_mul(size))
}

fn profile_json(book: &Book, rule: i64) -> Value {
    let info = if book.password.is_empty() {
        Value::Null
    } else {
        json!({"password": book.password})
    };
    json!({
        "guid": book.guid,
        "name": book.name,
        "owner": book.owner_name,
        "note": book.note,
        "info": info,
        "rule": rule,
    })
}

fn present_peer(payload: &str, peer_id: &str, personal: bool) -> Value {
    let mut parsed: Value = serde_json::from_str(payload).unwrap_or_else(|_| json!({"id": peer_id}));
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("id".to_owned(), Value::String(peer_id.to_owned()));
    }
    ab::sanitize_peer(&parsed, personal).unwrap_or_else(|_| json!({"id": peer_id}))
}

fn empty_ok() -> Response {
    StatusCode::OK.into_response()
}

fn fail(err: String) -> Response {
    if err == "notfound" {
        return json_error(StatusCode::NOT_FOUND, "Address book not found");
    }
    if err == "forbidden" {
        return json_error(StatusCode::FORBIDDEN, "Not allowed for this address book");
    }
    if let Some(message) = err.strip_prefix("bad: ") {
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    if let Some(message) = err.strip_prefix("conflict: ") {
        return json_error(StatusCode::CONFLICT, message);
    }
    log::error!("address book error: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}
