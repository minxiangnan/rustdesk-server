use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

use crate::trust::valid_id;

const LOGIN_WINDOW_SECS: i64 = 15 * 60;
const LOGIN_MAX_FAILURES: i64 = 8;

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
                if stored_uuid != uuid {
                    return Ok(FinishLogin::IdTaken);
                }
                if owner == user_id {
                    tx.execute(
                        "UPDATE devices SET user_id = ?, info = ?, last_seen = ? WHERE id = ?",
                        params![user_id, info, now, id],
                    )
                    .map_err(|err| err.to_string())?;
                } else {
                    tx.execute(
                        "UPDATE devices
                         SET user_id = ?, info = ?, last_seen = ?, trust_enabled = 1
                         WHERE id = ?",
                        params![user_id, info, now, id],
                    )
                    .map_err(|err| err.to_string())?;
                }
                tx.execute("DELETE FROM sessions WHERE device_id = ?", [id])
                    .map_err(|err| err.to_string())?;
                id
            } else {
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

    pub fn logout(&self, token_hash: &str) -> Result<(), String> {
        let conn = self.lock()?;
        let device: Option<Option<i64>> = conn
            .query_row(
                "SELECT device_id FROM sessions WHERE token_hash = ?",
                [token_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", [token_hash])
            .map_err(|err| err.to_string())?;
        if let Some(Some(device_id)) = device {
            conn.execute("DELETE FROM sessions WHERE device_id = ?", [device_id])
                .map_err(|err| err.to_string())?;
            conn.execute("DELETE FROM devices WHERE id = ?", [device_id])
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    pub fn touch(&self, rustdesk_id: &str, uuid: &str, now: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE devices SET last_seen = ? WHERE rustdesk_id = ? AND uuid = ?",
                params![now, rustdesk_id, uuid],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed == 1)
    }

    pub fn apply_sysinfo(
        &self,
        rustdesk_id: &str,
        uuid: &str,
        hostname: &str,
        now: i64,
    ) -> Result<bool, String> {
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
                 WHERE a.rustdesk_id = ? AND b.rustdesk_id = ?",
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
}

fn ensure_columns(conn: &Connection) -> Result<(), String> {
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
