use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

use crate::trust::valid_id;

const LOGIN_WINDOW_SECS: i64 = 15 * 60;
const LOGIN_MAX_FAILURES: i64 = 8;
/// Sign-ins started with a login service and not finished. Each is a row an
/// anonymous caller can add, so they are capped.
const OIDC_MAX_PENDING: i64 = 100;
/// The `result` of a sign-in the user allowed on the confirmation page. The
/// session is made when the device collects it, so no token is stored here.
pub(crate) const OIDC_ALLOWED: &str = "allowed";
/// The lists read these back whole and refuse when there are more, so adding
/// one more is refused instead: past the limit, every read of that list failed.
pub(crate) const USER_GROUP_LIMIT: i64 = 500;
pub(crate) const DEVICE_GROUP_LIMIT: i64 = 500;
pub(crate) const STRATEGY_LIMIT: i64 = 500;
pub(crate) const BOUND_DEVICE_LIMIT: i64 = 5000;

/// A session lasts this long after it was last used. A signed-in device that
/// keeps running keeps its session: same-account trust is checked with the
/// controlled device's own session, so a fixed 30 day life made an unattended
/// machine stop accepting its owner a month after sign-in, with no message.
pub(crate) const SESSION_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// The uuid of a device row whose device has signed out. A real uuid is never
/// empty, so every lookup by id and uuid misses such a row.
pub(crate) const UNBOUND_UUID: &str = "";

pub struct Db {
    conn: std::sync::Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub is_admin: bool,
    pub status: i64,
    pub display_name: String,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: i64,
    pub device_row: Option<i64>,
    pub username: String,
    pub is_admin: bool,
    pub status: i64,
    pub display_name: String,
    pub rustdesk_id: Option<String>,
}

pub enum FinishLogin {
    Ok,
    IdTaken,
    TooManyDevices,
}

/// Refuses an insert that would take `table` past `limit` rows matching `filter`.
pub(crate) fn below_limit(
    conn: &Connection,
    table: &str,
    filter: &str,
    limit: i64,
    message: &str,
) -> Result<(), String> {
    let count: i64 = conn
        .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {filter}"), [], |row| {
            row.get(0)
        })
        .map_err(|err| err.to_string())?;
    if count >= limit {
        return Err(format!("bad: {message}"));
    }
    Ok(())
}

pub(crate) enum Consume {
    Spent,
    Gone,
    Replayed,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        let conn = Connection::open(path).map_err(|err| err.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|err| err.to_string())?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                status INTEGER NOT NULL DEFAULT 1,
                display_name TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                rustdesk_id TEXT NOT NULL UNIQUE,
                uuid TEXT NOT NULL,
                info TEXT NOT NULL DEFAULT '{}',
                last_seen INTEGER,
                trust_enabled INTEGER NOT NULL DEFAULT 1,
                note TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                device_group_id INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                device_id INTEGER,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires_at);
            CREATE INDEX IF NOT EXISTS sessions_device ON sessions(device_id);
            CREATE TABLE IF NOT EXISTS address_books (
                user_id INTEGER PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS trust_jti (
                jti TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                key TEXT PRIMARY KEY,
                failures INTEGER NOT NULL,
                window_start INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
            CREATE TABLE IF NOT EXISTS user_groups (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                note TEXT NOT NULL DEFAULT '',
                accessed_from TEXT NOT NULL DEFAULT '[]',
                access_to TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_groups (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                note TEXT NOT NULL DEFAULT '',
                accessed_from TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_group_members (
                group_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                PRIMARY KEY (group_id, user_id)
            );
            CREATE INDEX IF NOT EXISTS user_group_members_user ON user_group_members(user_id);
            CREATE TABLE IF NOT EXISTS ab_books (
                id INTEGER PRIMARY KEY,
                guid TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL COLLATE NOCASE,
                owner_id INTEGER NOT NULL,
                personal INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS ab_books_one_personal ON ab_books(owner_id) WHERE personal = 1;
            CREATE UNIQUE INDEX IF NOT EXISTS ab_books_shared_name ON ab_books(name) WHERE personal = 0;
            CREATE TABLE IF NOT EXISTS ab_rules (
                id INTEGER PRIMARY KEY,
                guid TEXT NOT NULL UNIQUE,
                book_id INTEGER NOT NULL,
                rule_type TEXT NOT NULL,
                user_id INTEGER,
                group_id INTEGER,
                permission INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS ab_rules_user ON ab_rules(book_id, user_id) WHERE rule_type = 'user';
            CREATE UNIQUE INDEX IF NOT EXISTS ab_rules_group ON ab_rules(book_id, group_id) WHERE rule_type = 'group';
            CREATE UNIQUE INDEX IF NOT EXISTS ab_rules_everyone ON ab_rules(book_id) WHERE rule_type = 'everyone';
            CREATE INDEX IF NOT EXISTS ab_rules_book ON ab_rules(book_id);
            CREATE TABLE IF NOT EXISTS ab_peers (
                book_id INTEGER NOT NULL,
                peer_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (book_id, peer_id)
            );
            CREATE TABLE IF NOT EXISTS ab_tags (
                book_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                color INTEGER NOT NULL,
                PRIMARY KEY (book_id, name)
            );
            CREATE TABLE IF NOT EXISTS strategies (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                options TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS strategy_clock (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                stamp INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO strategy_clock (id, stamp) VALUES (1, 0);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                nonce TEXT NOT NULL UNIQUE,
                device_id TEXT NOT NULL,
                session_id TEXT NOT NULL DEFAULT '',
                guid TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_events_session ON audit_events(device_id, session_id);
            CREATE INDEX IF NOT EXISTS audit_events_created ON audit_events(created_at);
            CREATE TABLE IF NOT EXISTS oidc_providers (
                name TEXT PRIMARY KEY COLLATE NOCASE,
                issuer TEXT NOT NULL,
                client_id TEXT NOT NULL,
                client_secret TEXT NOT NULL,
                redirect_url TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oidc_logins (
                code_hash TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                device_id TEXT NOT NULL DEFAULT '',
                device_uuid TEXT NOT NULL DEFAULT '',
                device_info TEXT NOT NULL DEFAULT '',
                verifier TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                result TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS oidc_identities (
                issuer TEXT NOT NULL,
                subject TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                PRIMARY KEY (issuer, subject)
            );
            CREATE TABLE IF NOT EXISTS relays (
                address TEXT PRIMARY KEY COLLATE NOCASE,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS login_challenges (
                secret_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                code_hash TEXT NOT NULL DEFAULT '',
                expires_at INTEGER NOT NULL
            );
            ",
        )
        .map_err(|err| err.to_string())?;
        ensure_columns(&conn)?;
        Ok(Self {
            conn: std::sync::Mutex::new(conn),
        })
    }

    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|_| "database lock poisoned".to_owned())
    }

    pub fn user_count(&self) -> Result<i64, String> {
        let conn = self.lock()?;
        conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .map_err(|err| err.to_string())
    }

    pub fn user_by_username(&self, username: &str) -> Result<Option<User>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, username, password_hash, is_admin, status, display_name
             FROM users WHERE username = ?",
            [username],
            read_user,
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub fn insert_user(
        &self,
        username: &str,
        password_hash: &str,
        is_admin: bool,
        now: i64,
    ) -> Result<i64, String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin, status, display_name, created_at)
             VALUES (?, ?, ?, 1, '', ?)",
            params![username, password_hash, is_admin as i64, now],
        )
        .map_err(|err| err.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn login_limited(&self, key: &str, now: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT failures, window_start FROM login_attempts WHERE key = ?",
                [key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        Ok(match row {
            Some((failures, start)) => now.saturating_sub(start) < LOGIN_WINDOW_SECS && failures >= LOGIN_MAX_FAILURES,
            None => false,
        })
    }

    pub fn record_login_failure(&self, key: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT failures, window_start FROM login_attempts WHERE key = ?",
                [key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        match row {
            Some((failures, start)) if now.saturating_sub(start) < LOGIN_WINDOW_SECS => {
                conn.execute(
                    "UPDATE login_attempts SET failures = ? WHERE key = ?",
                    params![failures + 1, key],
                )
                .map_err(|err| err.to_string())?;
            }
            _ => {
                // A row only matters inside its window. Without this the table
                // kept one row per failed key for ever.
                conn.execute(
                    "DELETE FROM login_attempts WHERE window_start <= ?",
                    [now.saturating_sub(LOGIN_WINDOW_SECS)],
                )
                .map_err(|err| err.to_string())?;
                conn.execute(
                    "INSERT INTO login_attempts (key, failures, window_start) VALUES (?, 1, ?)
                     ON CONFLICT(key) DO UPDATE SET failures = 1, window_start = excluded.window_start",
                    params![key, now],
                )
                .map_err(|err| err.to_string())?;
            }
        }
        Ok(())
    }

    pub fn clear_login_failures(&self, key: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM login_attempts WHERE key = ?", [key])
            .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub fn finish_login(
        &self,
        user_id: i64,
        device: Option<(&str, &str, &str)>,
        token_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<FinishLogin, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let device_id = if let Some((rustdesk_id, uuid, info)) = device {
            if !valid_id(rustdesk_id) || uuid.is_empty() || uuid.len() > 128 {
                return Ok(FinishLogin::IdTaken);
            }
            let existing: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT id, user_id, uuid FROM devices WHERE rustdesk_id = ?",
                    [rustdesk_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|err| err.to_string())?;
            let id = if let Some((id, owner, stored_uuid)) = existing {
                // An empty uuid is a device that signed out. Its row is kept so
                // that what an admin set on it (disabled, group, strategy,
                // note) is still there when the id signs in again.
                if stored_uuid != UNBOUND_UUID && stored_uuid != uuid {
                    return Ok(FinishLogin::IdTaken);
                }
                if stored_uuid == UNBOUND_UUID && !bound_device_room(&tx)? {
                    return Ok(FinishLogin::TooManyDevices);
                }
                if owner == user_id {
                    tx.execute(
                        "UPDATE devices SET user_id = ?, uuid = ?, info = ?, last_seen = ? WHERE id = ?",
                        params![user_id, uuid, info, now, id],
                    )
                    .map_err(|err| err.to_string())?;
                } else {
                    tx.execute(
                        "UPDATE devices
                         SET user_id = ?, uuid = ?, info = ?, last_seen = ?, trust_enabled = 1
                         WHERE id = ?",
                        params![user_id, uuid, info, now, id],
                    )
                    .map_err(|err| err.to_string())?;
                }
                tx.execute("DELETE FROM sessions WHERE device_id = ?", [id])
                    .map_err(|err| err.to_string())?;
                id
            } else {
                if !bound_device_room(&tx)? {
                    return Ok(FinishLogin::TooManyDevices);
                }
                tx.execute(
                    "INSERT INTO devices (user_id, rustdesk_id, uuid, info, last_seen, trust_enabled, created_at)
                     VALUES (?, ?, ?, ?, ?, 1, ?)",
                    params![user_id, rustdesk_id, uuid, info, now, now],
                )
                .map_err(|err| err.to_string())?;
                tx.last_insert_rowid()
            };
            Some(id)
        } else {
            None
        };
        tx.execute("DELETE FROM sessions WHERE expires_at < ?", [now])
            .map_err(|err| err.to_string())?;
        tx.execute(
            "INSERT INTO sessions (token_hash, user_id, device_id, expires_at, created_at)
             VALUES (?, ?, ?, ?, ?)",
            params![token_hash, user_id, device_id, expires_at, now],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(FinishLogin::Ok)
    }

    pub fn session(&self, token_hash: &str, now: i64) -> Result<Option<Session>, String> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", [now])
            .map_err(|err| err.to_string())?;
        renew_sessions(&conn, "token_hash = ?1", token_hash, now)?;
        conn.query_row(
            "SELECT s.user_id, s.device_id, u.username, u.is_admin, u.status, u.display_name,
                    d.rustdesk_id
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             LEFT JOIN devices d ON d.id = s.device_id
             WHERE s.token_hash = ?",
            [token_hash],
            |row| {
                Ok(Session {
                    user_id: row.get(0)?,
                    device_row: row.get(1)?,
                    username: row.get(2)?,
                    is_admin: row.get::<_, i64>(3)? != 0,
                    status: row.get(4)?,
                    display_name: row.get(5)?,
                    rustdesk_id: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    /// Signing out unbinds the device: its sessions go and its uuid is
    /// cleared, so it drops out of every list, heartbeat, and trust check.
    /// The row stays. Deleting it let a device an admin had disabled come back
    /// enabled, and with no group or strategy, by signing out and in again.
    pub fn logout(&self, token_hash: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let device: Option<Option<i64>> = tx
            .query_row(
                "SELECT device_id FROM sessions WHERE token_hash = ?",
                [token_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM sessions WHERE token_hash = ?", [token_hash])
            .map_err(|err| err.to_string())?;
        if let Some(Some(device_id)) = device {
            tx.execute("DELETE FROM sessions WHERE device_id = ?", [device_id])
                .map_err(|err| err.to_string())?;
            tx.execute(
                "UPDATE devices SET uuid = ? WHERE id = ?",
                params![UNBOUND_UUID, device_id],
            )
            .map_err(|err| err.to_string())?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub fn touch(&self, rustdesk_id: &str, uuid: &str, now: i64) -> Result<bool, String> {
        if uuid == UNBOUND_UUID {
            return Ok(false);
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE devices SET last_seen = ? WHERE rustdesk_id = ? AND uuid = ?",
                params![now, rustdesk_id, uuid],
            )
            .map_err(|err| err.to_string())?;
        if changed == 1 {
            // The heartbeat is the only call an idle, unattended device makes.
            renew_sessions(
                &conn,
                "device_id = (SELECT id FROM devices WHERE rustdesk_id = ?1)",
                rustdesk_id,
                now,
            )?;
        }
        Ok(changed == 1)
    }

    pub fn apply_sysinfo(
        &self,
        rustdesk_id: &str,
        uuid: &str,
        hostname: &str,
        now: i64,
    ) -> Result<bool, String> {
        if uuid == UNBOUND_UUID {
            return Ok(false);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT id, info FROM devices WHERE rustdesk_id = ? AND uuid = ?",
                params![rustdesk_id, uuid],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let Some((id, info)) = existing else {
            return Ok(false);
        };
        let mut value: serde_json::Value =
            serde_json::from_str(&info).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(object) = value.as_object_mut() {
            if !hostname.is_empty() {
                object.insert(
                    "device_name".to_owned(),
                    serde_json::Value::String(hostname.to_owned()),
                );
            }
        }
        let stored = serde_json::to_string(&value).map_err(|err| err.to_string())?;
        tx.execute(
            "UPDATE devices SET info = ?, last_seen = ? WHERE id = ?",
            params![stored, now, id],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(true)
    }

    pub fn address_book(&self, user_id: i64) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT data FROM address_books WHERE user_id = ?",
            [user_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub fn set_address_book(&self, user_id: i64, data: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO address_books (user_id, data, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            params![user_id, data, now],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub fn set_trust_enabled(&self, device_row: i64, enabled: bool) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE devices SET trust_enabled = ? WHERE id = ?",
            params![enabled as i64, device_row],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Both devices must belong to the same user and still allow account trust.
    pub fn trust_allowed(&self, from_id: &str, to_id: &str) -> Result<bool, String> {
        if from_id == to_id || !valid_id(from_id) || !valid_id(to_id) {
            return Ok(false);
        }
        let conn = self.lock()?;
        let row: Option<(i64, i64, i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT a.user_id, b.user_id, a.trust_enabled, b.trust_enabled, a.enabled, b.enabled
                 FROM devices a, devices b
                 WHERE a.rustdesk_id = ? AND b.rustdesk_id = ?
                   AND a.uuid != '' AND b.uuid != ''",
                params![from_id, to_id],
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
        Ok(match row {
            Some((from_user, to_user, from_on, to_on, from_enabled, to_enabled)) => {
                from_user == to_user
                    && from_on != 0
                    && to_on != 0
                    && from_enabled != 0
                    && to_enabled != 0
            }
            None => false,
        })
    }

    pub fn consume_jti(&self, jti: &str, expires_at: i64, now: i64) -> Result<bool, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM trust_jti WHERE expires_at < ?", [now])
            .map_err(|err| err.to_string())?;
        match tx.execute(
            "INSERT INTO trust_jti (jti, expires_at) VALUES (?, ?)",
            params![jti, expires_at],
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

    pub(crate) fn factor(&self, user_id: i64) -> Result<Factor, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT totp_secret, totp_pending, email, email_login FROM users WHERE id = ?",
            [user_id],
            |row| {
                Ok(Factor {
                    totp_secret: row.get(0)?,
                    totp_pending: row.get(1)?,
                    email: row.get(2)?,
                    email_login: row.get::<_, i64>(3)? != 0,
                })
            },
        )
        .optional()
        .map_err(|err| err.to_string())?
        .ok_or_else(|| "notfound: users".to_owned())
    }

    pub(crate) fn set_totp_pending(&self, user_id: i64, pending: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET totp_pending = ? WHERE id = ?",
            params![pending, user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn confirm_totp(&self, user_id: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE users SET totp_secret = totp_pending, totp_pending = ''
                 WHERE id = ? AND totp_pending != ''",
                [user_id],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    pub(crate) fn clear_totp(&self, user_id: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET totp_secret = '', totp_pending = '' WHERE id = ?",
            [user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn set_email(&self, user_id: i64, email: &str, email_login: bool) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET email = ?, email_login = ? WHERE id = ?",
            params![email, if email_login { 1 } else { 0 }, user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn sign_in_users(&self) -> Result<Vec<SignInUser>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT username, email, email_login, CASE WHEN totp_secret = '' THEN 0 ELSE 1 END
                 FROM users ORDER BY username COLLATE NOCASE",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SignInUser {
                    username: row.get(0)?,
                    email: row.get(1)?,
                    email_login: row.get::<_, i64>(2)? != 0,
                    totp: row.get::<_, i64>(3)? != 0,
                })
            })
            .map_err(|err| err.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn smtp(&self) -> Result<SmtpSettings, String> {
        let conn = self.lock()?;
        Ok(SmtpSettings {
            host: setting(&conn, "smtp_host")?,
            port: setting(&conn, "smtp_port")?.parse().unwrap_or(587),
            username: setting(&conn, "smtp_username")?,
            password: setting(&conn, "smtp_password")?,
            from: setting(&conn, "smtp_from")?,
            tls: {
                let value = setting(&conn, "smtp_tls")?;
                if value.is_empty() {
                    "starttls".to_owned()
                } else {
                    value
                }
            },
        })
    }

    pub(crate) fn set_smtp(&self, settings: &SmtpSettings, keep_password: bool) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        put_setting(&tx, "smtp_host", &settings.host)?;
        put_setting(&tx, "smtp_port", &settings.port.to_string())?;
        put_setting(&tx, "smtp_username", &settings.username)?;
        if !keep_password {
            put_setting(&tx, "smtp_password", &settings.password)?;
        }
        put_setting(&tx, "smtp_from", &settings.from)?;
        put_setting(&tx, "smtp_tls", &settings.tls)?;
        tx.commit().map_err(|err| err.to_string())
    }

    pub(crate) fn insert_challenge(
        &self,
        secret_hash: &str,
        user_id: i64,
        kind: &str,
        code_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        tx.execute(
            "DELETE FROM login_challenges WHERE user_id = ? OR expires_at < ?",
            params![user_id, now],
        )
        .map_err(|err| err.to_string())?;
        tx.execute(
            "INSERT INTO login_challenges (secret_hash, user_id, kind, code_hash, expires_at)
             VALUES (?, ?, ?, ?, ?)",
            params![secret_hash, user_id, kind, code_hash, expires_at],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())
    }

    pub(crate) fn challenge(&self, secret_hash: &str) -> Result<Option<Challenge>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT c.user_id, u.username, u.status, c.kind, c.code_hash, c.expires_at
             FROM login_challenges c JOIN users u ON u.id = c.user_id
             WHERE c.secret_hash = ?",
            [secret_hash],
            |row| {
                Ok(Challenge {
                    user_id: row.get(0)?,
                    username: row.get(1)?,
                    status: row.get(2)?,
                    kind: row.get(3)?,
                    code_hash: row.get(4)?,
                    expires_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub(crate) fn delete_challenge(&self, secret_hash: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM login_challenges WHERE secret_hash = ?",
            [secret_hash],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Deletes the challenge. For an authenticator code, also records the time
    /// step so the same code cannot open another challenge.
    pub(crate) fn consume_challenge(
        &self,
        secret_hash: &str,
        now: i64,
        totp_step: Option<i64>,
    ) -> Result<Consume, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT user_id, expires_at FROM login_challenges WHERE secret_hash = ?",
                [secret_hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let Some((user_id, expires_at)) = row else {
            return Ok(Consume::Gone);
        };
        if expires_at < now {
            tx.execute(
                "DELETE FROM login_challenges WHERE secret_hash = ?",
                [secret_hash],
            )
            .map_err(|err| err.to_string())?;
            tx.commit().map_err(|err| err.to_string())?;
            return Ok(Consume::Gone);
        }
        if let Some(step) = totp_step {
            let advanced = tx
                .execute(
                    "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                    params![step, user_id, step],
                )
                .map_err(|err| err.to_string())?;
            if advanced == 0 {
                return Ok(Consume::Replayed);
            }
        }
        let deleted = tx
            .execute(
                "DELETE FROM login_challenges WHERE secret_hash = ?",
                [secret_hash],
            )
            .map_err(|err| err.to_string())?;
        if deleted != 1 {
            return Ok(Consume::Gone);
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(Consume::Spent)
    }

    pub(crate) fn oidc_names(&self) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT name FROM oidc_providers ORDER BY name COLLATE NOCASE")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn oidc_provider(&self, name: &str) -> Result<Option<OidcProvider>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT name, issuer, client_id, client_secret, redirect_url FROM oidc_providers WHERE name = ?",
            [name],
            read_provider,
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub(crate) fn upsert_oidc(&self, provider: &OidcProvider, keep_secret: bool) -> Result<(), String> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM oidc_providers", [], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM oidc_providers WHERE name = ?",
                [&provider.name],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        if exists == 0 && count >= 10 {
            return Err("bad: Too many login options".to_owned());
        }
        conn.execute(
            "INSERT INTO oidc_providers (name, issuer, client_id, client_secret, redirect_url)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET
               issuer = excluded.issuer,
               client_id = excluded.client_id,
               client_secret = CASE WHEN ? THEN oidc_providers.client_secret ELSE excluded.client_secret END,
               redirect_url = excluded.redirect_url",
            params![
                provider.name,
                provider.issuer,
                provider.client_id,
                provider.client_secret,
                provider.redirect_url,
                if keep_secret { 1 } else { 0 }
            ],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn delete_oidc(&self, name: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute("DELETE FROM oidc_providers WHERE name = ?", [name])
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    pub(crate) fn insert_oidc_login(
        &self,
        code_hash: &str,
        provider: &str,
        device_id: &str,
        device_uuid: &str,
        device_info: &str,
        verifier: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM oidc_logins WHERE expires_at < ?", [now])
            .map_err(|err| err.to_string())?;
        let pending: i64 = tx
            .query_row("SELECT COUNT(*) FROM oidc_logins", [], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        if pending >= OIDC_MAX_PENDING {
            return Err("bad: Too many sign-ins in progress".to_owned());
        }
        tx.execute(
            "INSERT INTO oidc_logins
             (code_hash, provider, device_id, device_uuid, device_info, verifier, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![code_hash, provider, device_id, device_uuid, device_info, verifier, expires_at],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())
    }

    pub(crate) fn oidc_login(&self, code_hash: &str) -> Result<Option<OidcPending>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT l.device_id, l.device_uuid, l.device_info, l.verifier, l.expires_at, l.result,
                    p.issuer, p.client_id, p.client_secret, p.redirect_url, l.user_id
             FROM oidc_logins l JOIN oidc_providers p ON p.name = l.provider
             WHERE l.code_hash = ?",
            [code_hash],
            |row| {
                Ok(OidcPending {
                    device_id: row.get(0)?,
                    device_uuid: row.get(1)?,
                    device_info: row.get(2)?,
                    verifier: row.get(3)?,
                    expires_at: row.get(4)?,
                    result: row.get(5)?,
                    issuer: row.get(6)?,
                    client_id: row.get(7)?,
                    client_secret: row.get(8)?,
                    redirect_url: row.get(9)?,
                    user_id: row.get(10)?,
                })
            },
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    /// The account the login service vouched for, waiting for the user to allow
    /// the device on the confirmation page that `confirm_hash` belongs to.
    pub(crate) fn set_oidc_user(
        &self,
        code_hash: &str,
        user_id: i64,
        confirm_hash: &str,
    ) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE oidc_logins SET user_id = ?, confirm_hash = ?
                 WHERE code_hash = ? AND result = '' AND user_id = 0",
                params![user_id, confirm_hash, code_hash],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    /// The answer on the confirmation page. Only the page the login service
    /// redirected to knows `confirm_hash`'s secret.
    pub(crate) fn confirm_oidc(
        &self,
        code_hash: &str,
        confirm_hash: &str,
        result: &str,
        now: i64,
    ) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE oidc_logins SET result = ?
                 WHERE code_hash = ? AND confirm_hash = ? AND confirm_hash != ''
                   AND user_id != 0 AND result = '' AND expires_at >= ?",
                params![result, code_hash, confirm_hash, now],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    /// Removes a finished sign-in for the device that started it and returns its
    /// result, so it can be collected once.
    pub(crate) fn take_oidc_login(
        &self,
        code_hash: &str,
        device_id: &str,
        device_uuid: &str,
        now: i64,
    ) -> Result<Option<(String, Option<User>)>, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let found: Option<(String, i64)> = tx
            .query_row(
                "SELECT result, user_id FROM oidc_logins
                 WHERE code_hash = ? AND device_id = ? AND device_uuid = ?
                   AND result != '' AND expires_at >= ?",
                params![code_hash, device_id, device_uuid, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let Some((result, user_id)) = found else {
            return Ok(None);
        };
        tx.execute("DELETE FROM oidc_logins WHERE code_hash = ?", [code_hash])
            .map_err(|err| err.to_string())?;
        let user = if result == OIDC_ALLOWED && user_id != 0 {
            Some(read_user_id(&tx, user_id)?)
        } else {
            None
        };
        tx.commit().map_err(|err| err.to_string())?;
        Ok(Some((result, user)))
    }

    pub(crate) fn set_oidc_result(&self, code_hash: &str, result: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE oidc_logins SET result = ? WHERE code_hash = ? AND result = ''",
                params![result, code_hash],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }

    pub(crate) fn oidc_account(
        &self,
        issuer: &str,
        subject: &str,
        candidates: &[String],
        password_hash: &str,
        now: i64,
    ) -> Result<OidcAccount, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT user_id FROM oidc_identities WHERE issuer = ? AND subject = ?",
                params![issuer, subject],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        if let Some(user_id) = existing {
            let user = read_user_id(&tx, user_id)?;
            let status = user.status;
            return if status == 0 {
                Ok(OidcAccount::Disabled)
            } else {
                Ok(OidcAccount::User(user))
            };
        }
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        let mut chosen = None;
        for name in candidates {
            let taken: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM users WHERE username = ?",
                    [name],
                    |row| row.get(0),
                )
                .map_err(|err| err.to_string())?;
            if taken == 0 {
                chosen = Some(name.clone());
                break;
            }
        }
        let Some(username) = chosen else {
            return Err("bad: Could not choose a username".to_owned());
        };
        tx.execute(
            "INSERT INTO users (username, password_hash, is_admin, status, display_name, created_at)
             VALUES (?, ?, ?, 1, '', ?)",
            params![username, password_hash, if count == 0 { 1 } else { 0 }, now],
        )
        .map_err(|err| err.to_string())?;
        let user_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO oidc_identities (issuer, subject, user_id) VALUES (?, ?, ?)",
            params![issuer, subject, user_id],
        )
        .map_err(|err| err.to_string())?;
        let user = read_user_id(&tx, user_id)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(OidcAccount::User(user))
    }

    pub(crate) fn relays(&self) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT address FROM relays ORDER BY address COLLATE NOCASE")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn insert_relay(&self, address: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM relays", [], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        if count >= 20 {
            return Err("bad: Too many relays".to_owned());
        }
        conn.execute(
            "INSERT INTO relays (address, created_at) VALUES (?, ?)",
            params![address, now],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn delete_relay(&self, address: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute("DELETE FROM relays WHERE address = ?", [address])
            .map_err(|err| err.to_string())?;
        Ok(changed > 0)
    }
}

fn read_provider(row: &rusqlite::Row<'_>) -> rusqlite::Result<OidcProvider> {
    Ok(OidcProvider {
        name: row.get(0)?,
        issuer: row.get(1)?,
        client_id: row.get(2)?,
        client_secret: row.get(3)?,
        redirect_url: row.get(4)?,
    })
}

fn read_user_id(conn: &Connection, user_id: i64) -> Result<User, String> {
    conn.query_row(
        "SELECT id, username, password_hash, is_admin, status, display_name FROM users WHERE id = ?",
        [user_id],
        read_user,
    )
    .map_err(|err| err.to_string())
}

pub(crate) struct Factor {
    pub totp_secret: String,
    pub totp_pending: String,
    pub email: String,
    pub email_login: bool,
}

pub(crate) struct SignInUser {
    pub username: String,
    pub email: String,
    pub email_login: bool,
    pub totp: bool,
}

#[derive(Clone)]
pub(crate) struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub tls: String,
}

#[derive(Clone)]
pub(crate) struct OidcProvider {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
}

pub(crate) struct OidcPending {
    pub user_id: i64,
    pub device_id: String,
    pub device_uuid: String,
    pub device_info: String,
    pub verifier: String,
    pub expires_at: i64,
    pub result: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
}

pub(crate) enum OidcAccount {
    User(User),
    Disabled,
}

pub(crate) struct Challenge {
    pub user_id: i64,
    pub username: String,
    pub status: i64,
    pub kind: String,
    pub code_hash: String,
    pub expires_at: i64,
}

fn setting(conn: &Connection, key: &str) -> Result<String, String> {
    conn.query_row("SELECT value FROM settings WHERE key = ?", [key], |row| {
        row.get(0)
    })
    .optional()
    .map_err(|err| err.to_string())
    .map(|value| value.unwrap_or_default())
}

fn put_setting(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|err| err.to_string())?;
    Ok(())
}

fn bound_device_room(conn: &Connection) -> Result<bool, String> {
    match below_limit(
        conn,
        "devices",
        "uuid != ''",
        BOUND_DEVICE_LIMIT,
        "Too many devices",
    ) {
        Ok(()) => Ok(true),
        Err(err) if err.starts_with("bad: ") => Ok(false),
        Err(err) => Err(err),
    }
}

fn ensure_columns(conn: &Connection) -> Result<(), String> {
    add_column(conn, "oidc_logins", "user_id", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(conn, "oidc_logins", "confirm_hash", "TEXT NOT NULL DEFAULT ''")?;
    // Older versions kept the issued session token in `result` until it was read.
    conn.execute("DELETE FROM oidc_logins WHERE result LIKE '%access_token%'", [])
        .map_err(|err| err.to_string())?;
    add_column(conn, "devices", "note", "TEXT NOT NULL DEFAULT ''")?;
    add_column(conn, "devices", "enabled", "INTEGER NOT NULL DEFAULT 1")?;
    add_column(conn, "devices", "device_group_id", "INTEGER")?;
    add_column(conn, "devices", "strategy_id", "INTEGER")?;
    add_column(
        conn,
        "devices",
        "strategy_assigned_at",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column(conn, "users", "strategy_id", "INTEGER")?;
    add_column(conn, "users", "totp_secret", "TEXT NOT NULL DEFAULT ''")?;
    add_column(conn, "users", "totp_pending", "TEXT NOT NULL DEFAULT ''")?;
    add_column(conn, "users", "email", "TEXT NOT NULL DEFAULT ''")?;
    add_column(conn, "users", "email_login", "INTEGER NOT NULL DEFAULT 0")?;
    add_column(
        conn,
        "users",
        "totp_last_step",
        "INTEGER NOT NULL DEFAULT -1",
    )?;
    add_column(
        conn,
        "users",
        "strategy_assigned_at",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column(conn, "device_groups", "strategy_id", "INTEGER")?;
    add_column(
        conn,
        "device_groups",
        "strategy_assigned_at",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column(conn, "user_groups", "note", "TEXT NOT NULL DEFAULT ''")?;
    add_column(
        conn,
        "user_groups",
        "accessed_from",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    add_column(
        conn,
        "user_groups",
        "access_to",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    Ok(())
}

/// Pushes a live session's end back to a full life once half of it is gone.
/// Writing only then keeps this to one write per session every two weeks.
/// An expired session is never brought back.
fn renew_sessions(conn: &Connection, filter: &str, value: &str, now: i64) -> Result<(), String> {
    conn.execute(
        &format!(
            "UPDATE sessions SET expires_at = ?2
             WHERE {filter} AND expires_at >= ?3 AND expires_at < ?4"
        ),
        params![
            value,
            now.saturating_add(SESSION_TTL_SECS),
            now,
            now.saturating_add(SESSION_TTL_SECS / 2)
        ],
    )
    .map_err(|err| err.to_string())?;
    Ok(())
}

fn add_column(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|err| err.to_string())?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|err| err.to_string())?;
    for name in names {
        if name.map_err(|err| err.to_string())? == column {
            return Ok(());
        }
    }
    conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
        .map_err(|err| err.to_string())
}

fn read_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        is_admin: row.get::<_, i64>(3)? != 0,
        status: row.get(4)?,
        display_name: row.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_past_the_limit_is_refused_and_the_list_still_reads() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hbbs-api.sqlite3")).unwrap();
        for n in 0..DEVICE_GROUP_LIMIT {
            db.insert_device_group(&format!("g{n}"), "", 1).unwrap();
        }
        let refused = db.insert_device_group("one-more", "", 1).unwrap_err();
        assert_eq!(refused, "bad: Too many device groups");
        assert!(db.console_device_groups().is_ok());
    }

    #[test]
    fn old_database_gains_device_and_group_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hbbs-api.sqlite3");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE devices (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    rustdesk_id TEXT NOT NULL UNIQUE,
                    uuid TEXT NOT NULL,
                    info TEXT NOT NULL DEFAULT '{}',
                    last_seen INTEGER,
                    trust_enabled INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO devices (user_id, rustdesk_id, uuid, info, created_at)
                VALUES (1, '1', 'u', '{}', 1);
                CREATE TABLE user_groups (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO user_groups (name, created_at) VALUES ('ops', 1);
                ",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let conn = db.lock().unwrap();
        let enabled: i64 = conn
            .query_row("SELECT enabled FROM devices", [], |row| row.get(0))
            .unwrap();
        assert_eq!(enabled, 1);
        let note: String = conn
            .query_row("SELECT note FROM devices", [], |row| row.get(0))
            .unwrap();
        assert_eq!(note, "");
        let access: String = conn
            .query_row("SELECT accessed_from FROM user_groups", [], |row| row.get(0))
            .unwrap();
        assert_eq!(access, "[]");
        let groups: i64 = conn
            .query_row("SELECT COUNT(*) FROM device_groups", [], |row| row.get(0))
            .unwrap();
        assert_eq!(groups, 0);
    }
}
