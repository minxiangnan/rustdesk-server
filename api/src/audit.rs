use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::db::Db;
use crate::http::{self, json_error, require_session};
use crate::AppState;

const MAX_BODY: usize = 64 * 1024;
const NONCE_LIMIT: usize = 80;
const DEFAULT_RETENTION_DAYS: i64 = 180;
const DAY_SECS: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
pub(crate) struct ActiveQuery {
    id: Option<String>,
    session_id: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct NoteBody {
    guid: String,
    note: String,
}

#[derive(Deserialize)]
pub(crate) struct RetentionBody {
    days: i64,
}

pub(crate) struct AuditRow {
    pub kind: String,
    pub device_id: String,
    pub session_id: String,
    pub guid: String,
    pub action: String,
    pub note: String,
    pub body: String,
    pub created_at: i64,
}

impl Db {
    pub(crate) fn device_uuid_matches(&self, rustdesk_id: &str, uuid: &str) -> Result<bool, String> {
        if uuid == crate::db::UNBOUND_UUID {
            return Ok(false);
        }
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT id FROM devices WHERE rustdesk_id = ? AND uuid = ?",
                params![rustdesk_id, uuid],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        Ok(found.is_some())
    }

    pub(crate) fn insert_audit(
        &self,
        kind: &str,
        nonce: &str,
        device_id: &str,
        session_id: &str,
        action: &str,
        body: &str,
        now: i64,
    ) -> Result<bool, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        expire_audits(&tx, now)?;
        let guid = if kind == "conn" && !session_id.is_empty() {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT guid FROM audit_events
                     WHERE kind = 'conn' AND device_id = ? AND session_id = ? AND guid != ''
                     ORDER BY id DESC LIMIT 1",
                    params![device_id, session_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| err.to_string())?;
            existing.unwrap_or_else(|| Uuid::new_v4().to_string())
        } else {
            String::new()
        };
        match tx.execute(
            "INSERT INTO audit_events
             (kind, nonce, device_id, session_id, guid, action, body, note, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, '', ?)",
            params![kind, nonce, device_id, session_id, guid, action, body, now],
        ) {
            Ok(_) => {
                tx.commit().map_err(|err| err.to_string())?;
                Ok(true)
            }
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Ok(false)
            }
            Err(err) => Err(err.to_string()),
        }
    }

    pub(crate) fn active_audit_guid(
        &self,
        device_id: &str,
        session_id: &str,
    ) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT guid FROM audit_events
             WHERE kind = 'conn' AND device_id = ? AND session_id = ? AND guid != ''
             ORDER BY id DESC LIMIT 1",
            params![device_id, session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub(crate) fn set_audit_note(&self, guid: &str, note: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE audit_events SET note = ? WHERE guid = ?",
                params![note, guid],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    pub(crate) fn audit_retention_days(&self) -> Result<i64, String> {
        let conn = self.lock()?;
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'audit_retention_days'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        Ok(match value {
            Some(text) => text.parse().unwrap_or(DEFAULT_RETENTION_DAYS),
            None => DEFAULT_RETENTION_DAYS,
        })
    }

    pub(crate) fn set_audit_retention_days(&self, days: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('audit_retention_days', ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![days.to_string()],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn list_audits(&self, limit: i64) -> Result<Vec<AuditRow>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT kind, device_id, session_id, guid, action, note, body, created_at
                 FROM audit_events ORDER BY id DESC LIMIT ?",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([limit], |row| {
                Ok(AuditRow {
                    kind: row.get(0)?,
                    device_id: row.get(1)?,
                    session_id: row.get(2)?,
                    guid: row.get(3)?,
                    action: row.get(4)?,
                    note: row.get(5)?,
                    body: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| err.to_string())?);
        }
        Ok(out)
    }
}

fn expire_audits(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<(), String> {
    let value: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE key = 'audit_retention_days'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| err.to_string())?;
    let days = value
        .and_then(|text| text.parse().ok())
        .unwrap_or(DEFAULT_RETENTION_DAYS);
    if days <= 0 {
        return Ok(());
    }
    let cutoff = now.saturating_sub(days.saturating_mul(DAY_SECS));
    tx.execute("DELETE FROM audit_events WHERE created_at < ?", [cutoff])
        .map_err(|err| err.to_string())?;
    Ok(())
}

pub async fn post(
    State(state): State<AppState>,
    Path(path): Path<String>,
    body: String,
) -> Response {
    let kind = path.trim_matches('/');
    if !matches!(kind, "conn" | "file" | "alarm") {
        return json_error(StatusCode::BAD_REQUEST, "Unknown audit type");
    }
    if body.len() > MAX_BODY {
        return json_error(StatusCode::BAD_REQUEST, "Audit record is too large");
    }
    let value: Value = match serde_json::from_str(&body) {
        Ok(Value::Object(map)) => Value::Object(map),
        _ => return json_error(StatusCode::BAD_REQUEST, "Invalid audit record"),
    };
    if kind == "conn" && value.get("nonce").is_none() && value.get("note").is_some() {
        return toolbar_note(&state, &value);
    }
    let nonce = match value.get("nonce").and_then(Value::as_str) {
        Some(nonce) if valid_nonce(nonce) => nonce.to_owned(),
        _ => return json_error(StatusCode::BAD_REQUEST, "Invalid nonce"),
    };
    let device_id = json_string(&value, "id");
    let uuid = json_string(&value, "uuid");
    if device_id.is_empty() || uuid.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    let known = match state.inner().db.device_uuid_matches(&device_id, &uuid) {
        Ok(known) => known,
        Err(err) => return fail(err),
    };
    if !known {
        return json_error(StatusCode::NOT_FOUND, "Device not found");
    }
    let stored = match serde_json::to_string(&value) {
        Ok(stored) => stored,
        Err(err) => return fail(err.to_string()),
    };
    match state.inner().db.insert_audit(
        kind,
        &nonce,
        &device_id,
        &json_string(&value, "session_id"),
        &json_string(&value, "action"),
        &stored,
        http::now(),
    ) {
        Ok(_) => StatusCode::OK.into_response(),
        Err(err) => fail(err),
    }
}

/// The session toolbar's Note sends `{id, session_id, note}` to the conn path
/// with no nonce, uuid, or token. The controlling side has none of the
/// controlled device's credentials, so the session id, a random number only
/// the two ends of the connection hold, is what names the record. `0` is what
/// a record carries before the session has an id, so it never matches.
fn toolbar_note(state: &AppState, value: &Value) -> Response {
    let device_id = json_string(value, "id");
    let session_id = json_string(value, "session_id");
    if device_id.is_empty() || session_id.is_empty() || session_id == "0" {
        return json_error(StatusCode::BAD_REQUEST, "Invalid session");
    }
    let Some(note) = value.get("note").and_then(Value::as_str).map(str::trim) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    };
    if !valid_audit_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    let guid = match state.inner().db.active_audit_guid(&device_id, &session_id) {
        Ok(Some(guid)) => guid,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "Audit record not found"),
        Err(err) => return fail(err),
    };
    match state.inner().db.set_audit_note(&guid, note) {
        Ok(_) => StatusCode::OK.into_response(),
        Err(err) => fail(err),
    }
}

/// The client's note box is a multi-line field, so line breaks and tabs are
/// part of a note. Other control characters are not.
fn valid_audit_note(note: &str) -> bool {
    note.chars().count() <= 1024
        && !note
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
}

pub async fn query(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Query(query): Query<ActiveQuery>,
) -> Response {
    if path.trim_matches('/') != "conn/active" {
        return json_error(StatusCode::NOT_FOUND, "Unknown audit query");
    }
    let device_id = query.id.unwrap_or_default();
    let session_id = query.session_id.unwrap_or_default();
    if device_id.is_empty() || session_id.is_empty() {
        return Json(Value::Null).into_response();
    }
    match state.inner().db.active_audit_guid(&device_id, &session_id) {
        Ok(Some(guid)) => Json(Value::String(guid)).into_response(),
        Ok(None) => Json(Value::Null).into_response(),
        Err(err) => fail(err),
    }
}

pub async fn note(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NoteBody>,
) -> Response {
    if let Err(response) = require_session(&state, &headers) {
        return response;
    }
    let guid = body.guid.trim();
    if Uuid::parse_str(guid).is_err() {
        return json_error(StatusCode::BAD_REQUEST, "Invalid guid");
    }
    let note = body.note.trim();
    if !valid_audit_note(note) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid note");
    }
    match state.inner().db.set_audit_note(guid, note) {
        Ok(true) => StatusCode::OK.into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Audit record not found"),
        Err(err) => fail(err),
    }
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let days = match state.inner().db.audit_retention_days() {
        Ok(days) => days,
        Err(err) => return fail(err),
    };
    let rows = match state.inner().db.list_audits(100) {
        Ok(rows) => rows,
        Err(err) => return fail(err),
    };
    Json(json!({
        "retention_days": days,
        "data": rows.iter().map(|row| json!({
            "kind": row.kind,
            "device_id": row.device_id,
            "session_id": row.session_id,
            "guid": row.guid,
            "action": row.action,
            "note": row.note,
            "body": row.body,
            "created_at": row.created_at,
        })).collect::<Vec<_>>()
    }))
    .into_response()
}

pub async fn retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RetentionBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    if body.days < 0 || body.days > 3650 {
        return json_error(StatusCode::BAD_REQUEST, "Invalid retention");
    }
    match state.inner().db.set_audit_retention_days(body.days) {
        Ok(()) => Json(json!({"ok": true, "retention_days": body.days})).into_response(),
        Err(err) => fail(err),
    }
}

fn json_string(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

fn valid_nonce(nonce: &str) -> bool {
    let len = nonce.len();
    (1..=NONCE_LIMIT).contains(&len)
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let session = require_session(state, headers)?;
    if !session.is_admin {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin only"));
    }
    Ok(())
}

fn fail(err: String) -> Response {
    log::error!("audit error: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}
