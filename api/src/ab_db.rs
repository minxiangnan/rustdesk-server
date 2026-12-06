use rusqlite::{params, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

use crate::ab::{
    self, parse_legacy, Access, MAX_PEERS, MAX_RULES, MAX_SHARED_BOOKS, MAX_TAGS, PERSONAL_NAME,
};
use crate::db::Db;

#[derive(Clone)]
pub(crate) struct Book {
    pub id: i64,
    pub guid: String,
    pub name: String,
    pub owner_id: i64,
    pub owner_name: String,
    pub personal: bool,
    pub note: String,
    pub password: String,
}

pub(crate) struct RuleRow {
    pub guid: String,
    pub book_id: i64,
    pub rule_type: String,
    pub username: Option<String>,
    pub group_name: Option<String>,
    pub permission: i64,
}

pub(crate) struct StoredPeer {
    pub peer_id: String,
    pub payload: String,
}

impl Db {
    pub(crate) fn ensure_personal(&self, user_id: i64, now: i64) -> Result<String, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT id, guid FROM ab_books WHERE owner_id = ? AND personal = 1",
                [user_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let created = existing.is_none();
        let (book_id, guid) = if let Some(found) = existing {
            found
        } else {
            let guid = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO ab_books (guid, name, owner_id, personal, note, password, created_at, updated_at)
                 VALUES (?, ?, ?, 1, '', '', ?, ?)",
                params![guid, PERSONAL_NAME, user_id, now, now],
            )
            .map_err(map_sql)?;
            (tx.last_insert_rowid(), guid)
        };
        // The legacy book is copied once, when My address book is created.
        // Copying whenever the book is empty would bring back every device a
        // user had just deleted, because the legacy row is never removed.
        if created {
            let legacy: Option<String> = tx
                .query_row(
                    "SELECT data FROM address_books WHERE user_id = ?",
                    [user_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| err.to_string())?;
            if let Some(data) = legacy {
                if let Some(parsed) = parse_legacy(&data) {
                    for peer in parsed.peers.into_iter().take(MAX_PEERS as usize) {
                        let Some(peer_id) = peer.get("id").and_then(|value| value.as_str()) else {
                            continue;
                        };
                        let Ok(payload) = ab::payload_text(&peer) else {
                            continue;
                        };
                        tx.execute(
                            "INSERT OR IGNORE INTO ab_peers (book_id, peer_id, payload) VALUES (?, ?, ?)",
                            params![book_id, peer_id, payload],
                        )
                        .map_err(map_sql)?;
                    }
                    for (name, color) in parsed.tags.into_iter().take(MAX_TAGS as usize) {
                        tx.execute(
                            "INSERT OR IGNORE INTO ab_tags (book_id, name, color) VALUES (?, ?, ?)",
                            params![book_id, name, color],
                        )
                        .map_err(map_sql)?;
                    }
                }
            }
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(guid)
    }

    pub(crate) fn create_shared(
        &self,
        owner_id: i64,
        name: &str,
        note: &str,
        password: &str,
        now: i64,
    ) -> Result<String, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM ab_books WHERE owner_id = ? AND personal = 0",
                [owner_id],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        if count >= MAX_SHARED_BOOKS {
            return Err("conflict: Too many address books".to_owned());
        }
        let guid = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO ab_books (guid, name, owner_id, personal, note, password, created_at, updated_at)
             VALUES (?, ?, ?, 0, ?, ?, ?, ?)",
            params![guid, name, owner_id, note, password, now, now],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(guid)
    }

    pub(crate) fn book_by_guid(&self, guid: &str) -> Result<Option<Book>, String> {
        let conn = self.lock()?;
        conn.query_row(BOOK_SQL, [guid], read_book)
            .optional()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn book_by_id(&self, id: i64) -> Result<Option<Book>, String> {
        let conn = self.lock()?;
        conn.query_row(BOOK_SQL_BY_ID, [id], read_book)
            .optional()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn update_shared(
        &self,
        book_id: i64,
        name: Option<&str>,
        note: Option<&str>,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), String> {
        let conn = self.lock()?;
        if let Some(name) = name {
            conn.execute(
                "UPDATE ab_books SET name = ?, updated_at = ? WHERE id = ? AND personal = 0",
                params![name, now, book_id],
            )
            .map_err(map_sql)?;
        }
        if let Some(note) = note {
            conn.execute(
                "UPDATE ab_books SET note = ?, updated_at = ? WHERE id = ?",
                params![note, now, book_id],
            )
            .map_err(|err| err.to_string())?;
        }
        if let Some(password) = password {
            conn.execute(
                "UPDATE ab_books SET password = ?, updated_at = ? WHERE id = ?",
                params![password, now, book_id],
            )
            .map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    pub(crate) fn delete_book(&self, book_id: i64) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM ab_peers WHERE book_id = ?", [book_id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM ab_tags WHERE book_id = ?", [book_id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM ab_rules WHERE book_id = ?", [book_id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM ab_books WHERE id = ?", [book_id])
            .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn access_for(&self, book: &Book, user_id: i64, is_admin: bool) -> Result<Access, String> {
        if book.personal {
            return Ok(if book.owner_id == user_id {
                Access::Full
            } else {
                Access::None
            });
        }
        let conn = self.lock()?;
        let user_perm = user_perm(&conn, book.id, user_id)?;
        let group_perms = group_perms(&conn, book.id, user_id)?;
        let everyone = everyone_perm(&conn, book.id)?;
        Ok(ab::access_from_rules(
            book.owner_id == user_id,
            is_admin,
            user_perm,
            &group_perms,
            everyone,
        ))
    }

    pub(crate) fn shared_profiles(&self, user_id: i64, is_admin: bool) -> Result<Vec<(Book, i64)>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(&format!("{BOOK_LIST_SQL} ORDER BY b.name"))
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], read_book)
            .map_err(|err| err.to_string())?;
        let mut books = Vec::new();
        for book in rows {
            books.push(book.map_err(|err| err.to_string())?);
        }
        drop(stmt);
        let mut found = Vec::new();
        for book in books {
            let user_perm = user_perm(&conn, book.id, user_id)?;
            let group_perms = group_perms(&conn, book.id, user_id)?;
            let everyone = everyone_perm(&conn, book.id)?;
            let access = ab::access_from_rules(
                book.owner_id == user_id,
                is_admin,
                user_perm,
                &group_perms,
                everyone,
            );
            let rule = match access {
                Access::Read => 1,
                Access::Write => 2,
                Access::Full => 3,
                Access::None => continue,
            };
            found.push((book, rule));
            // The cap counts books this user can see. Taken before the access
            // check, it left out visible books once the server had 500 others.
            if found.len() >= SHARED_PROFILE_LIMIT {
                break;
            }
        }
        Ok(found)
    }

    pub(crate) fn add_rule(
        &self,
        book_id: i64,
        rule_type: &str,
        user_id: Option<i64>,
        group_id: Option<i64>,
        permission: i64,
        now: i64,
    ) -> Result<String, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM ab_rules WHERE book_id = ?",
                [book_id],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        if count >= MAX_RULES {
            return Err("conflict: Too many rules".to_owned());
        }
        let guid = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO ab_rules (guid, book_id, rule_type, user_id, group_id, permission, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![guid, book_id, rule_type, user_id, group_id, permission, now],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(guid)
    }

    pub(crate) fn rules_of(&self, book_id: i64) -> Result<Vec<RuleRow>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT r.guid, r.book_id, r.rule_type, u.username, g.name, r.permission
                 FROM ab_rules r
                 LEFT JOIN users u ON u.id = r.user_id
                 LEFT JOIN user_groups g ON g.id = r.group_id
                 WHERE r.book_id = ?
                 ORDER BY r.id",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([book_id], read_rule)
            .map_err(|err| err.to_string())?;
        let mut rules = Vec::new();
        for row in rows {
            rules.push(row.map_err(|err| err.to_string())?);
        }
        Ok(rules)
    }

    pub(crate) fn rule_by_guid(&self, guid: &str) -> Result<Option<RuleRow>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT r.guid, r.book_id, r.rule_type, u.username, g.name, r.permission
             FROM ab_rules r
             LEFT JOIN users u ON u.id = r.user_id
             LEFT JOIN user_groups g ON g.id = r.group_id
             WHERE r.guid = ?",
            [guid],
            read_rule,
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub(crate) fn update_rule(&self, guid: &str, permission: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE ab_rules SET permission = ? WHERE guid = ?",
                params![permission, guid],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed == 1)
    }

    pub(crate) fn delete_rule(&self, guid: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute("DELETE FROM ab_rules WHERE guid = ?", [guid])
            .map_err(|err| err.to_string())?;
        Ok(changed == 1)
    }

    pub(crate) fn list_peers(
        &self,
        book_id: i64,
        limit: i64,
        offset: i64,
    ) -> Result<(i64, Vec<StoredPeer>), String> {
        let conn = self.lock()?;
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ab_peers WHERE book_id = ?",
                [book_id],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, payload FROM ab_peers WHERE book_id = ? ORDER BY peer_id LIMIT ? OFFSET ?",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map(params![book_id, limit, offset], |row| {
                Ok(StoredPeer {
                    peer_id: row.get(0)?,
                    payload: row.get(1)?,
                })
            })
            .map_err(|err| err.to_string())?;
        let mut peers = Vec::new();
        for row in rows {
            peers.push(row.map_err(|err| err.to_string())?);
        }
        Ok((total, peers))
    }

    pub(crate) fn peer_payload(&self, book_id: i64, peer_id: &str) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT payload FROM ab_peers WHERE book_id = ? AND peer_id = ?",
            params![book_id, peer_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| err.to_string())
    }

    pub(crate) fn insert_peer(&self, book_id: i64, peer_id: &str, payload: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM ab_peers WHERE book_id = ? AND peer_id = ?",
                params![book_id, peer_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        if exists.is_some() {
            return Err("conflict: Device already exists".to_owned());
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM ab_peers WHERE book_id = ?",
                [book_id],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        if count >= MAX_PEERS {
            return Err("conflict: Too many devices".to_owned());
        }
        tx.execute(
            "INSERT INTO ab_peers (book_id, peer_id, payload) VALUES (?, ?, ?)",
            params![book_id, peer_id, payload],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn update_peer(&self, book_id: i64, peer_id: &str, payload: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE ab_peers SET payload = ? WHERE book_id = ? AND peer_id = ?",
                params![payload, book_id, peer_id],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed == 1)
    }

    pub(crate) fn delete_peers(&self, book_id: i64, ids: &[String]) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        for id in ids {
            tx.execute(
                "DELETE FROM ab_peers WHERE book_id = ? AND peer_id = ?",
                params![book_id, id],
            )
            .map_err(|err| err.to_string())?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn list_tags(&self, book_id: i64) -> Result<Vec<(String, i64)>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT name, color FROM ab_tags WHERE book_id = ? ORDER BY name")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([book_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|err| err.to_string())?;
        let mut tags = Vec::new();
        for row in rows {
            tags.push(row.map_err(|err| err.to_string())?);
        }
        Ok(tags)
    }

    pub(crate) fn insert_tag(&self, book_id: i64, name: &str, color: i64) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM ab_tags WHERE book_id = ?",
                [book_id],
                |row| row.get(0),
            )
            .map_err(|err| err.to_string())?;
        if count >= MAX_TAGS {
            return Err("conflict: Too many tags".to_owned());
        }
        tx.execute(
            "INSERT INTO ab_tags (book_id, name, color) VALUES (?, ?, ?)",
            params![book_id, name, color],
        )
        .map_err(map_sql)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn rename_tag(&self, book_id: i64, old: &str, new: &str) -> Result<bool, String> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| err.to_string())?;
        let changed = tx
            .execute(
                "UPDATE ab_tags SET name = ? WHERE book_id = ? AND name = ?",
                params![new, book_id, old],
            )
            .map_err(map_sql)?;
        if changed != 1 {
            return Ok(false);
        }
        rewrite_peer_tags(&tx, book_id, |tags| {
            for tag in tags {
                if tag == old {
                    *tag = new.to_owned();
                }
            }
        })?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(true)
    }

    pub(crate) fn update_tag_color(&self, book_id: i64, name: &str, color: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "UPDATE ab_tags SET color = ? WHERE book_id = ? AND name = ?",
                params![color, book_id, name],
            )
            .map_err(|err| err.to_string())?;
        Ok(changed == 1)
    }

    pub(crate) fn delete_tags(&self, book_id: i64, names: &[String]) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        // One pass over the book for the whole request. A pass per name held
        // the only connection for names x devices rewrites.
        let mut removed = std::collections::HashSet::new();
        for name in names {
            let deleted = tx
                .execute(
                    "DELETE FROM ab_tags WHERE book_id = ? AND name = ?",
                    params![book_id, name],
                )
                .map_err(|err| err.to_string())?;
            if deleted > 0 {
                removed.insert(name.as_str());
            }
        }
        if !removed.is_empty() {
            rewrite_peer_tags(&tx, book_id, |tags| {
                tags.retain(|tag| !removed.contains(tag.as_str()));
            })?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn create_group(&self, name: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        crate::db::below_limit(
            &conn,
            "user_groups",
            "1",
            crate::db::USER_GROUP_LIMIT,
            "Too many user groups",
        )?;
        conn.execute(
            "INSERT INTO user_groups (name, created_at) VALUES (?, ?)",
            params![name, now],
        )
        .map_err(map_sql)?;
        Ok(())
    }

    pub(crate) fn group_id(&self, name: &str) -> Result<Option<i64>, String> {
        let conn = self.lock()?;
        conn.query_row("SELECT id FROM user_groups WHERE name = ?", [name], |row| row.get(0))
            .optional()
            .map_err(|err| err.to_string())
    }

    pub(crate) fn add_member(&self, group_id: i64, user_id: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO user_group_members (group_id, user_id) VALUES (?, ?)",
            params![group_id, user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }
}

const BOOK_SQL: &str = "SELECT b.id, b.guid, b.name, b.owner_id, u.username, b.personal, b.note, b.password
     FROM ab_books b JOIN users u ON u.id = b.owner_id WHERE b.guid = ?";

const BOOK_SQL_BY_ID: &str = "SELECT b.id, b.guid, b.name, b.owner_id, u.username, b.personal, b.note, b.password
     FROM ab_books b JOIN users u ON u.id = b.owner_id WHERE b.id = ?";

const SHARED_PROFILE_LIMIT: usize = 500;

const BOOK_LIST_SQL: &str = "SELECT b.id, b.guid, b.name, b.owner_id, u.username, b.personal, b.note, b.password
     FROM ab_books b JOIN users u ON u.id = b.owner_id WHERE b.personal = 0";

fn read_book(row: &rusqlite::Row<'_>) -> rusqlite::Result<Book> {
    Ok(Book {
        id: row.get(0)?,
        guid: row.get(1)?,
        name: row.get(2)?,
        owner_id: row.get(3)?,
        owner_name: row.get(4)?,
        personal: row.get::<_, i64>(5)? != 0,
        note: row.get(6)?,
        password: row.get(7)?,
    })
}

fn read_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<RuleRow> {
    Ok(RuleRow {
        guid: row.get(0)?,
        book_id: row.get(1)?,
        rule_type: row.get(2)?,
        username: row.get(3)?,
        group_name: row.get(4)?,
        permission: row.get(5)?,
    })
}

fn user_perm(conn: &rusqlite::Connection, book_id: i64, user_id: i64) -> Result<Option<i64>, String> {
    conn.query_row(
        "SELECT permission FROM ab_rules WHERE book_id = ? AND rule_type = 'user' AND user_id = ?",
        params![book_id, user_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|err| err.to_string())
}

fn everyone_perm(conn: &rusqlite::Connection, book_id: i64) -> Result<Option<i64>, String> {
    conn.query_row(
        "SELECT permission FROM ab_rules WHERE book_id = ? AND rule_type = 'everyone'",
        [book_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|err| err.to_string())
}

fn group_perms(conn: &rusqlite::Connection, book_id: i64, user_id: i64) -> Result<Vec<i64>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT r.permission FROM ab_rules r
             JOIN user_group_members m ON m.group_id = r.group_id
             WHERE r.book_id = ? AND r.rule_type = 'group' AND m.user_id = ?",
        )
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map(params![book_id, user_id], |row| row.get(0))
        .map_err(|err| err.to_string())?;
    let mut perms = Vec::new();
    for row in rows {
        perms.push(row.map_err(|err| err.to_string())?);
    }
    Ok(perms)
}

fn rewrite_peer_tags(
    tx: &rusqlite::Transaction<'_>,
    book_id: i64,
    mut edit: impl FnMut(&mut Vec<String>),
) -> Result<(), String> {
    let mut stmt = tx
        .prepare("SELECT peer_id, payload FROM ab_peers WHERE book_id = ?")
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map([book_id], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
        .map_err(|err| err.to_string())?;
    let mut updates = Vec::new();
    for row in rows {
        let (peer_id, payload) = row.map_err(|err| err.to_string())?;
        let mut value: serde_json::Value =
            serde_json::from_str(&payload).unwrap_or_else(|_| serde_json::json!({}));
        let Some(tags) = value.get_mut("tags").and_then(|item| item.as_array_mut()) else {
            continue;
        };
        let mut names = Vec::new();
        for tag in tags.iter() {
            if let Some(name) = tag.as_str() {
                names.push(name.to_owned());
            }
        }
        let before = names.clone();
        edit(&mut names);
        if names == before && before.len() == tags.len() {
            continue;
        }
        *tags = names.into_iter().map(serde_json::Value::String).collect();
        let text = serde_json::to_string(&value).map_err(|err| err.to_string())?;
        updates.push((peer_id, text));
    }
    drop(stmt);
    for (peer_id, payload) in updates {
        tx.execute(
            "UPDATE ab_peers SET payload = ? WHERE book_id = ? AND peer_id = ?",
            params![payload, book_id, peer_id],
        )
        .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn map_sql(err: rusqlite::Error) -> String {
    match &err {
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            "conflict: Already exists".to_owned()
        }
        _ => err.to_string(),
    }
}
