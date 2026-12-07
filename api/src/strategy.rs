use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::json;

use crate::access::valid_group_name;
use crate::db::Db;
use crate::http::{self, json_error, require_session};
use crate::AppState;

const MAX_OPTIONS: usize = 100;
const MAX_VALUE_BYTES: usize = 4096;

const BLOCKED: &[&str] = &[
    "custom-rendezvous-server",
    "rendezvous-servers",
    "api-server",
    "relay-server",
    "key",
    "ice-servers",
    "allow-insecure-tls-fallback",
    "allow-websocket",
    "websocket-port",
    "2fa",
    "bot",
    "preset-address-book-password",
    "enable-trusted-devices",
    "trusted-device-expiration-days",
    "enable-account-trust",
    "account-trust-pubkey",
    "account-access-token",
    "preset-address-book-name",
    "preset-address-book-tag",
    "preset-address-book-alias",
    "preset-address-book-note",
    "preset-device-name",
    "preset-device-username",
    "preset-note",
    "windows-service-video-save-directory",
    "stop-service",
    "reg_recovery",
];

pub(crate) struct EffectiveStrategy {
    pub options: HashMap<String, String>,
    pub stamp: i64,
}

pub(crate) struct StoredStrategy {
    pub name: String,
    pub options: HashMap<String, String>,
    pub updated_at: i64,
}

pub(crate) fn check_options(options: &HashMap<String, String>) -> Result<(), String> {
    if options.len() > MAX_OPTIONS {
        return Err("bad: Too many options".to_owned());
    }
    for (key, value) in options {
        if !valid_option_key(key) {
            return Err("bad: Invalid option".to_owned());
        }
        if BLOCKED.contains(&key.as_str()) {
            return Err("bad: That option cannot be set from a strategy".to_owned());
        }
        if value.len() > MAX_VALUE_BYTES || value.chars().any(|ch| ch == '\0') {
            return Err("bad: Invalid option".to_owned());
        }
    }
    Ok(())
}

fn valid_option_key(key: &str) -> bool {
    let len = key.len();
    (1..=64).contains(&len)
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

impl Db {
    pub(crate) fn effective_strategy(
        &self,
        rustdesk_id: &str,
        uuid: &str,
    ) -> Result<Option<EffectiveStrategy>, String> {
        if uuid == crate::db::UNBOUND_UUID {
            return Ok(None);
        }
        let conn = self.lock()?;
        let row: Option<(Option<i64>, i64, Option<i64>, i64, Option<i64>, i64)> = conn
            .query_row(
                "SELECT d.strategy_id, d.strategy_assigned_at, u.strategy_id, u.strategy_assigned_at,
                        g.strategy_id, COALESCE(g.strategy_assigned_at, 0)
                 FROM devices d
                 JOIN users u ON u.id = d.user_id
                 LEFT JOIN device_groups g ON g.id = d.device_group_id
                 WHERE d.rustdesk_id = ? AND d.uuid = ?",
                params![rustdesk_id, uuid],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let Some((device_id, device_at, user_id, user_at, group_id, group_at)) = row else {
            return Ok(None);
        };
        for (strategy_id, assigned_at) in [
            (device_id, device_at),
            (user_id, user_at),
            (group_id, group_at),
        ] {
            let Some(strategy_id) = strategy_id else {
                continue;
            };
            let found: Option<(String, i64)> = conn
                .query_row(
                    "SELECT options, updated_at FROM strategies WHERE id = ?",
                    [strategy_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|err| err.to_string())?;
            if let Some((options, updated_at)) = found {
                let options = parse_options(&options)?;
                return Ok(Some(EffectiveStrategy {
                    options,
                    stamp: updated_at.max(assigned_at),
                }));
            }
        }
        Ok(None)
    }

    pub(crate) fn list_strategies(&self) -> Result<Vec<StoredStrategy>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT name, options, updated_at FROM strategies ORDER BY name COLLATE NOCASE LIMIT 501",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            let (name, options, updated_at) = row.map_err(|err| err.to_string())?;
            out.push(StoredStrategy {
                name,
                options: parse_options(&options)?,
                updated_at,
            });
        }
        if out.len() > 500 {
            return Err("bad: Too many strategies".to_owned());
        }
        Ok(out)
    }

    pub(crate) fn insert_strategy(
        &self,
        name: &str,
        options: &HashMap<String, String>,
        now: i64,
    ) -> Result<(), String> {
        check_options(options)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        crate::db::below_limit(
            &tx,
            "strategies",
            "1",
            crate::db::STRATEGY_LIMIT,
            "Too many strategies",
        )?;
        let stamp = next_stamp(&tx, now)?;
        tx.execute(
            "INSERT INTO strategies (name, options, updated_at) VALUES (?, ?, ?)",
            params![name, encode_options(options)?, stamp],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn update_strategy(
        &self,
        name: &str,
        options: &HashMap<String, String>,
        now: i64,
    ) -> Result<(), String> {
        check_options(options)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = tx
            .query_row(
                "SELECT id FROM strategies WHERE name = ?",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| err.to_string())?
        else {
            return Err("notfound: Strategy not found".to_owned());
        };
        let stamp = next_stamp(&tx, now)?;
        tx.execute(
            "UPDATE strategies SET options = ?, updated_at = ? WHERE id = ?",
            params![encode_options(options)?, stamp, id],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn delete_strategy(&self, name: &str, now: i64) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = tx
            .query_row(
                "SELECT id FROM strategies WHERE name = ?",
                [name],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| err.to_string())?
        else {
            return Err("notfound: Strategy not found".to_owned());
        };
        for table in ["devices", "users", "device_groups"] {
            tx.execute(
                &format!(
                    "UPDATE {table} SET strategy_id = NULL, strategy_assigned_at = ? WHERE strategy_id = ?"
                ),
                params![now, id],
            )
            .map_err(|err| err.to_string())?;
        }
        tx.execute("DELETE FROM strategies WHERE id = ?", [id])
            .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn assign_user_strategy(
        &self,
        username: &str,
        strategy: &str,
        now: i64,
    ) -> Result<(), String> {
        self.assign_strategy("users", "username", username, strategy, now)
    }

    pub(crate) fn assign_device_strategy(
        &self,
        rustdesk_id: &str,
        strategy: &str,
        now: i64,
    ) -> Result<(), String> {
        self.assign_strategy("devices", "rustdesk_id", rustdesk_id, strategy, now)
    }

    pub(crate) fn assign_device_group_strategy(
        &self,
        name: &str,
        strategy: &str,
        now: i64,
    ) -> Result<(), String> {
        self.assign_strategy("device_groups", "name", name, strategy, now)
    }

    fn assign_strategy(
        &self,
        table: &str,
        column: &str,
        key: &str,
        strategy: &str,
        now: i64,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let strategy_id = if strategy.is_empty() {
            None
        } else {
            let Some(id) = tx
                .query_row(
                    "SELECT id FROM strategies WHERE name = ?",
                    [strategy],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(|err| err.to_string())?
            else {
                return Err("notfound: Strategy not found".to_owned());
            };
            Some(id)
        };
        let stamp = next_stamp(&tx, now)?;
        let changed = tx
            .execute(
                &format!(
                    "UPDATE {table} SET strategy_id = ?, strategy_assigned_at = ? WHERE {column} = ?"
                ),
                params![strategy_id, stamp, key],
            )
            .map_err(|err| err.to_string())?;
        if changed == 0 {
            return Err(format!("notfound: {table}"));
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }
}

fn next_stamp(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<i64, String> {
    tx.execute(
        "INSERT INTO strategy_clock (id, stamp) VALUES (1, 0) ON CONFLICT(id) DO NOTHING",
        [],
    )
    .map_err(|err| err.to_string())?;
    let current: i64 = tx
        .query_row(
            "SELECT stamp FROM strategy_clock WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|err| err.to_string())?;
    let next = now.max(current.saturating_add(1));
    tx.execute("UPDATE strategy_clock SET stamp = ? WHERE id = 1", [next])
        .map_err(|err| err.to_string())?;
    Ok(next)
}

fn parse_options(raw: &str) -> Result<HashMap<String, String>, String> {
    serde_json::from_str(raw).map_err(|err| {
        log::error!("stored strategy: {err}");
        "stored strategy".to_owned()
    })
}

fn encode_options(options: &HashMap<String, String>) -> Result<String, String> {
    serde_json::to_string(options).map_err(|err| err.to_string())
}

fn map_sql(err: rusqlite::Error) -> String {
    match err {
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            "conflict: Already exists".to_owned()
        }
        other => other.to_string(),
    }
}

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state.inner().db.list_strategies() {
        Ok(rows) => Json(json!({
            "data": rows.iter().map(|row| json!({
                "name": row.name,
                "options": row.options,
                "updated_at": row.updated_at,
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct StrategyBody {
    name: String,
    #[serde(default)]
    options: HashMap<String, String>,
}

pub async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<StrategyBody>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    let name = body.name.trim();
    if !valid_group_name(name) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid strategy name");
    }
    match state
        .inner()
        .db
        .insert_strategy(name, &body.options, http::now())
    {
        Ok(()) => Json(json!({"name": name})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct StrategyUpdate {
    #[serde(default)]
    options: HashMap<String, String>,
}

pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<StrategyUpdate>,
) -> Response {
    if let Err(response) = admin(&state, &headers) {
        return response;
    }
    match state
        .inner()
        .db
        .update_strategy(name.trim(), &body.options, http::now())
    {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) => fail(err),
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
    match state.inner().db.delete_strategy(name.trim(), http::now()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
pub(crate) struct AssignBody {
    strategy: String,
}

pub async fn assign_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<AssignBody>,
) -> Response {
    assign(
        &state,
        &headers,
        body.strategy.trim(),
        |strategy, now| state.inner().db.assign_user_strategy(name.trim(), strategy, now),
        "notfound: users",
        "User not found",
    )
    .await
}

pub async fn assign_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AssignBody>,
) -> Response {
    if !crate::trust::valid_id(id.trim()) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid device id");
    }
    assign(
        &state,
        &headers,
        body.strategy.trim(),
        |strategy, now| state.inner().db.assign_device_strategy(id.trim(), strategy, now),
        "notfound: devices",
        "Device not found",
    )
    .await
}

pub async fn assign_device_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<AssignBody>,
) -> Response {
    assign(
        &state,
        &headers,
        body.strategy.trim(),
        |strategy, now| {
            state
                .inner()
                .db
                .assign_device_group_strategy(name.trim(), strategy, now)
        },
        "notfound: device_groups",
        "Device group not found",
    )
    .await
}

async fn assign<F>(
    state: &AppState,
    headers: &HeaderMap,
    strategy: &str,
    write: F,
    missing_token: &str,
    missing_message: &str,
) -> Response
where
    F: FnOnce(&str, i64) -> Result<(), String>,
{
    if let Err(response) = admin(state, headers) {
        return response;
    }
    if !strategy.is_empty() && !valid_group_name(strategy) {
        return json_error(StatusCode::BAD_REQUEST, "Invalid strategy name");
    }
    match write(strategy, http::now()) {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(err) if err == missing_token => json_error(StatusCode::NOT_FOUND, missing_message),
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
    log::error!("strategy error: {err}");
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_options_are_refused_and_a_policy_option_is_kept() {
        for key in ["relay-server", "enable-account-trust", "account-access-token"] {
            let mut options = HashMap::new();
            options.insert(key.to_owned(), "x".to_owned());
            assert!(check_options(&options).is_err());
        }
        let mut options = HashMap::new();
        options.insert("approve-mode".to_owned(), "password".to_owned());
        assert!(check_options(&options).is_ok());
    }
}
