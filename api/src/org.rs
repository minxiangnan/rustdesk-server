use std::collections::HashMap;

use rusqlite::{params, OptionalExtension};

use crate::access::{self, DeviceGroupRef, Grant, GroupRef};
use crate::db::Db;

const DEVICE_LIMIT: usize = 5000;

pub(crate) struct DirectoryUser {
    pub username: String,
    pub display_name: String,
    pub status: i64,
    pub is_admin: bool,
}

pub(crate) struct DirectoryDevice {
    pub rustdesk_id: String,
    pub info: String,
    pub username: String,
    pub device_group_name: String,
    pub note: String,
}

pub(crate) struct Directory {
    pub users: Vec<DirectoryUser>,
    pub devices: Vec<DirectoryDevice>,
    pub device_group_names: Vec<String>,
}

pub(crate) struct ConsoleUser {
    pub username: String,
    pub display_name: String,
    pub is_admin: bool,
    pub status: i64,
}

pub(crate) struct ConsoleUserGroup {
    pub name: String,
    pub note: String,
    pub members: Vec<String>,
    pub accessed_from: Vec<Grant>,
    pub access_to: Vec<Grant>,
}

pub(crate) struct ConsoleDeviceGroup {
    pub name: String,
    pub note: String,
    pub accessed_from: Vec<Grant>,
}

pub(crate) struct ConsoleDevice {
    pub rustdesk_id: String,
    pub username: String,
    pub device_group_name: String,
    pub note: String,
    pub enabled: bool,
    pub last_seen: Option<i64>,
    pub info: String,
}

pub(crate) struct DeviceAssign<'a> {
    pub user: Option<&'a str>,
    pub device_group: Option<&'a str>,
    pub note: Option<&'a str>,
    pub enabled: Option<bool>,
}

struct DeviceStored {
    rustdesk_id: String,
    info: String,
    username: String,
    display_name: String,
    is_admin: bool,
    user_status: i64,
    device_group_id: Option<i64>,
    device_group_name: String,
    note: String,
    enabled: i64,
    last_seen: Option<i64>,
}

struct GroupStored {
    name: String,
    note: String,
    accessed_from: Vec<Grant>,
    access_to: Vec<Grant>,
    members: Vec<String>,
}

struct DeviceGroupStored {
    id: i64,
    name: String,
    note: String,
    accessed_from: Vec<Grant>,
}

impl Db {
    pub(crate) fn accessible_directory(&self, caller_id: i64) -> Result<Directory, String> {
        let conn = self.lock()?;
        let groups = load_user_groups(&conn)?;
        let device_groups = load_device_groups(&conn)?;
        let devices = load_devices(&conn)?;
        let caller = conn
            .query_row(
                "SELECT username, display_name, is_admin, status FROM users WHERE id = ?",
                [caller_id],
                |row| {
                    Ok(DirectoryUser {
                        username: row.get(0)?,
                        display_name: row.get(1)?,
                        is_admin: row.get::<_, i64>(2)? != 0,
                        status: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(|err| err.to_string())?
            .ok_or_else(|| "missing caller".to_owned())?;
        let refs = group_refs(&groups);
        let device_refs = device_group_refs(&device_groups);
        let (owners, allowed) = access::visible(&caller.username, &refs, &device_refs);
        let mut seen = HashMap::<String, DirectoryUser>::new();
        let mut listed = Vec::new();
        for device in &devices {
            let owner_key = device.username.to_ascii_lowercase();
            let allowed_owner = owners.contains(&owner_key);
            let allowed_group = device
                .device_group_id
                .map(|id| allowed.contains(&id))
                .unwrap_or(false);
            if device.enabled == 0 || device.user_status == 0 || !(allowed_owner || allowed_group) {
                continue;
            }
            seen.entry(owner_key).or_insert_with(|| DirectoryUser {
                username: device.username.clone(),
                display_name: device.display_name.clone(),
                status: device.user_status,
                is_admin: device.is_admin,
            });
            listed.push(DirectoryDevice {
                rustdesk_id: device.rustdesk_id.clone(),
                info: device.info.clone(),
                username: device.username.clone(),
                device_group_name: device.device_group_name.clone(),
                note: device.note.clone(),
            });
        }
        let caller_name = caller.username.clone();
        seen.entry(caller_name.to_ascii_lowercase())
            .or_insert(caller);
        let mut users: Vec<DirectoryUser> = seen.into_values().collect();
        users.sort_by(|left, right| {
            let left_self = left.username.eq_ignore_ascii_case(&caller_name);
            let right_self = right.username.eq_ignore_ascii_case(&caller_name);
            right_self
                .cmp(&left_self)
                .then_with(|| {
                    left.username
                        .to_ascii_lowercase()
                        .cmp(&right.username.to_ascii_lowercase())
                })
        });
        let mut device_group_names: Vec<String> = device_groups
            .iter()
            .filter(|group| allowed.contains(&group.id))
            .map(|group| group.name.clone())
            .collect();
        device_group_names.sort_by(|left, right| {
            left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase())
        });
        Ok(Directory {
            users,
            devices: listed,
            device_group_names,
        })
    }

    pub(crate) fn console_users(&self) -> Result<Vec<ConsoleUser>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT username, display_name, is_admin, status FROM users ORDER BY username COLLATE NOCASE",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ConsoleUser {
                    username: row.get(0)?,
                    display_name: row.get(1)?,
                    is_admin: row.get::<_, i64>(2)? != 0,
                    status: row.get(3)?,
                })
            })
            .map_err(|err| err.to_string())?;
        collect(rows)
    }

    pub(crate) fn console_user_groups(&self) -> Result<Vec<ConsoleUserGroup>, String> {
        let conn = self.lock()?;
        let groups = load_user_groups(&conn)?;
        Ok(groups
            .into_iter()
            .map(|group| ConsoleUserGroup {
                name: group.name,
                note: group.note,
                members: group.members,
                accessed_from: group.accessed_from,
                access_to: group.access_to,
            })
            .collect())
    }

    pub(crate) fn console_device_groups(&self) -> Result<Vec<ConsoleDeviceGroup>, String> {
        let conn = self.lock()?;
        let groups = load_device_groups(&conn)?;
        Ok(groups
            .into_iter()
            .map(|group| ConsoleDeviceGroup {
                name: group.name,
                note: group.note,
                accessed_from: group.accessed_from,
            })
            .collect())
    }

    pub(crate) fn console_devices(&self) -> Result<Vec<ConsoleDevice>, String> {
        let conn = self.lock()?;
        let devices = load_devices(&conn)?;
        Ok(devices
            .into_iter()
            .map(|device| ConsoleDevice {
                rustdesk_id: device.rustdesk_id,
                username: device.username,
                device_group_name: device.device_group_name,
                note: device.note,
                enabled: device.enabled != 0,
                last_seen: device.last_seen,
                info: device.info,
            })
            .collect())
    }

    pub(crate) fn set_display_name(&self, user_id: i64, display_name: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE users SET display_name = ? WHERE id = ?",
            params![display_name, user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn set_user_status(&self, username: &str, status: i64) -> Result<(), String> {
        if status != 0 && status != 1 {
            return Err("bad: Invalid status".to_owned());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some((id, is_admin, current_status)) = lookup_user(&tx, username)? else {
            return Err("notfound: User not found".to_owned());
        };
        if status == 0 && is_admin && current_status != 0 && other_enabled_admins(&tx, id)? == 0 {
            return Err("bad: Last admin".to_owned());
        }
        tx.execute("UPDATE users SET status = ? WHERE id = ?", params![status, id])
            .map_err(|err| err.to_string())?;
        if status == 0 {
            tx.execute("DELETE FROM sessions WHERE user_id = ?", [id])
                .map_err(|err| err.to_string())?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn set_user_admin(&self, username: &str, is_admin: bool) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some((id, current, _)) = lookup_user(&tx, username)? else {
            return Err("notfound: User not found".to_owned());
        };
        // A disabled admin cannot sign in, so it does not count as a remaining one.
        if current && !is_admin && other_enabled_admins(&tx, id)? == 0 {
            return Err("bad: Last admin".to_owned());
        }
        tx.execute(
            "UPDATE users SET is_admin = ? WHERE id = ?",
            params![is_admin as i64, id],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn set_password_hash(&self, username: &str, password_hash: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let changed = tx
            .execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                params![password_hash, username],
            )
            .map_err(|err| err.to_string())?;
        if changed == 0 {
            return Err("notfound: User not found".to_owned());
        }
        tx.execute(
            "DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?)",
            [username],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn insert_user_group(&self, name: &str, note: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        crate::db::below_limit(
            &conn,
            "user_groups",
            "1",
            crate::db::USER_GROUP_LIMIT,
            "Too many user groups",
        )?;
        conn.execute(
            "INSERT INTO user_groups (name, note, created_at) VALUES (?, ?, ?)",
            params![name, note, now],
        )
        .map_err(map_sql)?;
        Ok(())
    }

    pub(crate) fn update_user_group(
        &self,
        name: &str,
        note: &str,
        accessed_from: &[Grant],
        access_to: &[Grant],
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = group_id_tx(&tx, name)? else {
            return Err("notfound: Group not found".to_owned());
        };
        let accessed_from = resolve_grants(&tx, accessed_from, &[0, 2])?;
        let access_to = resolve_grants(&tx, access_to, &[0, 1])?;
        tx.execute(
            "UPDATE user_groups SET note = ?, accessed_from = ?, access_to = ? WHERE id = ?",
            params![
                note,
                access::grants_to_json(&accessed_from)?,
                access::grants_to_json(&access_to)?,
                id
            ],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn delete_user_group(&self, name: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = group_id_tx(&tx, name)? else {
            return Err("notfound: Group not found".to_owned());
        };
        tx.execute("DELETE FROM ab_rules WHERE group_id = ?", [id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM user_group_members WHERE group_id = ?", [id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM user_groups WHERE id = ?", [id])
            .map_err(|err| err.to_string())?;
        drop_grants_to(&tx, 0, name)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn remove_member(&self, group: &str, username: &str) -> Result<(), String> {
        let conn = self.lock()?;
        let Some(group_id) = conn
            .query_row(
                "SELECT id FROM user_groups WHERE name = ?",
                [group],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| err.to_string())?
        else {
            return Err("notfound: Group not found".to_owned());
        };
        let Some(user_id): Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE username = ?",
                [username],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?
        else {
            return Err("notfound: User not found".to_owned());
        };
        conn.execute(
            "DELETE FROM user_group_members WHERE group_id = ? AND user_id = ?",
            params![group_id, user_id],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn insert_device_group(&self, name: &str, note: &str, now: i64) -> Result<(), String> {
        let conn = self.lock()?;
        crate::db::below_limit(
            &conn,
            "device_groups",
            "1",
            crate::db::DEVICE_GROUP_LIMIT,
            "Too many device groups",
        )?;
        conn.execute(
            "INSERT INTO device_groups (name, note, created_at) VALUES (?, ?, ?)",
            params![name, note, now],
        )
        .map_err(map_sql)?;
        Ok(())
    }

    pub(crate) fn update_device_group(
        &self,
        name: &str,
        note: &str,
        accessed_from: &[Grant],
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = device_group_id_tx(&tx, name)? else {
            return Err("notfound: Device group not found".to_owned());
        };
        let accessed_from = resolve_grants(&tx, accessed_from, &[0, 2])?;
        tx.execute(
            "UPDATE device_groups SET note = ?, accessed_from = ? WHERE id = ?",
            params![note, access::grants_to_json(&accessed_from)?, id],
        )
        .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn delete_device_group(&self, name: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id) = device_group_id_tx(&tx, name)? else {
            return Err("notfound: Device group not found".to_owned());
        };
        tx.execute(
            "UPDATE devices SET device_group_id = NULL WHERE device_group_id = ?",
            [id],
        )
        .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM device_groups WHERE id = ?", [id])
            .map_err(|err| err.to_string())?;
        drop_grants_to(&tx, 1, name)?;
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    pub(crate) fn assign_device(&self, rustdesk_id: &str, assign: DeviceAssign<'_>) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let current: Option<(i64, i64, Option<i64>, String, i64)> = tx
            .query_row(
                "SELECT id, user_id, device_group_id, note, enabled FROM devices WHERE rustdesk_id = ?",
                [rustdesk_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        let Some((id, mut user_id, mut device_group_id, mut note, mut enabled)) = current else {
            return Err("notfound: Device not found".to_owned());
        };
        let previous_user = user_id;
        if let Some(username) = assign.user {
            let Some(found) = tx
                .query_row(
                    "SELECT id FROM users WHERE username = ?",
                    [username],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| err.to_string())?
            else {
                return Err("notfound: User not found".to_owned());
            };
            user_id = found;
        }
        if let Some(group_name) = assign.device_group {
            if group_name.is_empty() {
                device_group_id = None;
            } else {
                let Some(found) = device_group_id_tx(&tx, group_name)? else {
                    return Err("notfound: Device group not found".to_owned());
                };
                device_group_id = Some(found);
            }
        }
        if let Some(next) = assign.note {
            note = next.to_owned();
        }
        if let Some(next) = assign.enabled {
            enabled = next as i64;
        }
        tx.execute(
            "UPDATE devices SET user_id = ?, device_group_id = ?, note = ?, enabled = ? WHERE id = ?",
            params![user_id, device_group_id, note, enabled, id],
        )
        .map_err(|err| err.to_string())?;
        if user_id != previous_user {
            // The old owner's session was bound to this device. Left alive, it
            // could still ask for trust tokens in the device's name, now
            // against the new owner's other devices.
            tx.execute("DELETE FROM sessions WHERE device_id = ?", [id])
                .map_err(|err| err.to_string())?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Removes a device and the sessions bound to it, so the device that really
    /// has this ID can sign in with it. A login from any account could claim an
    /// ID first, and the real device was then turned away as a takeover.
    pub(crate) fn delete_device(&self, rustdesk_id: &str) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        let Some(id): Option<i64> = tx
            .query_row(
                "SELECT id FROM devices WHERE rustdesk_id = ?",
                [rustdesk_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?
        else {
            return Err("notfound: Device not found".to_owned());
        };
        tx.execute("DELETE FROM sessions WHERE device_id = ?", [id])
            .map_err(|err| err.to_string())?;
        tx.execute("DELETE FROM devices WHERE id = ?", [id])
            .map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())
    }
}

fn group_refs(groups: &[GroupStored]) -> Vec<GroupRef> {
    groups
        .iter()
        .map(|group| GroupRef {
            name: group.name.clone(),
            members: group.members.clone(),
            accessed_from: group.accessed_from.clone(),
            access_to: group.access_to.clone(),
        })
        .collect()
}

fn device_group_refs(groups: &[DeviceGroupStored]) -> Vec<DeviceGroupRef> {
    groups
        .iter()
        .map(|group| DeviceGroupRef {
            id: group.id,
            name: group.name.clone(),
            accessed_from: group.accessed_from.clone(),
        })
        .collect()
}

fn load_user_groups(conn: &rusqlite::Connection) -> Result<Vec<GroupStored>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, name, note, accessed_from, access_to FROM user_groups ORDER BY name COLLATE NOCASE LIMIT 501",
        )
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|err| err.to_string())?;
    let raw = collect(rows)?;
    drop(stmt);
    if raw.len() > 500 {
        return Err("bad: Too many user groups".to_owned());
    }
    let mut members: HashMap<i64, Vec<String>> = HashMap::new();
    let mut member_stmt = conn
        .prepare(
            "SELECT m.group_id, u.username
             FROM user_group_members m
             JOIN users u ON u.id = m.user_id",
        )
        .map_err(|err| err.to_string())?;
    let member_rows = member_stmt
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
        .map_err(|err| err.to_string())?;
    for row in member_rows {
        let (group_id, username) = row.map_err(|err| err.to_string())?;
        members.entry(group_id).or_default().push(username);
    }
    drop(member_stmt);
    let mut groups = Vec::new();
    for (id, name, note, accessed_from, access_to) in raw {
        groups.push(GroupStored {
            name,
            note,
            accessed_from: stored_grants(accessed_from)?,
            access_to: stored_grants(access_to)?,
            members: members.remove(&id).unwrap_or_default(),
        });
    }
    Ok(groups)
}

fn load_device_groups(conn: &rusqlite::Connection) -> Result<Vec<DeviceGroupStored>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, name, note, accessed_from FROM device_groups ORDER BY name COLLATE NOCASE LIMIT 501",
        )
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|err| err.to_string())?;
    let raw = collect(rows)?;
    if raw.len() > 500 {
        return Err("bad: Too many device groups".to_owned());
    }
    let mut groups = Vec::new();
    for (id, name, note, accessed_from) in raw {
        groups.push(DeviceGroupStored {
            id,
            name,
            note,
            accessed_from: stored_grants(accessed_from)?,
        });
    }
    Ok(groups)
}

fn load_devices(conn: &rusqlite::Connection) -> Result<Vec<DeviceStored>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT d.rustdesk_id, d.info, u.username, u.display_name, u.is_admin, u.status,
                    d.device_group_id, COALESCE(g.name, ''), d.note, d.enabled, d.last_seen
             FROM devices d
             JOIN users u ON u.id = d.user_id
             LEFT JOIN device_groups g ON g.id = d.device_group_id
             WHERE d.uuid != ''
             ORDER BY d.rustdesk_id
             LIMIT 5001",
        )
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(DeviceStored {
                rustdesk_id: row.get(0)?,
                info: row.get(1)?,
                username: row.get(2)?,
                display_name: row.get(3)?,
                is_admin: row.get::<_, i64>(4)? != 0,
                user_status: row.get(5)?,
                device_group_id: row.get(6)?,
                device_group_name: row.get(7)?,
                note: row.get(8)?,
                enabled: row.get(9)?,
                last_seen: row.get(10)?,
            })
        })
        .map_err(|err| err.to_string())?;
    let devices = collect(rows)?;
    if devices.len() > DEVICE_LIMIT {
        return Err("bad: Too many devices".to_owned());
    }
    Ok(devices)
}

fn stored_grants(raw: String) -> Result<Vec<Grant>, String> {
    access::grants_from_json(&raw).map_err(|err| {
        log::error!("stored access list: {err}");
        "stored access list".to_owned()
    })
}

fn lookup_user(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
) -> Result<Option<(i64, bool, i64)>, String> {
    let row: Option<(i64, i64, i64)> = tx
        .query_row(
            "SELECT id, is_admin, status FROM users WHERE username = ?",
            [username],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|err| err.to_string())?;
    Ok(row.map(|(id, is_admin, status)| (id, is_admin != 0, status)))
}

fn other_enabled_admins(tx: &rusqlite::Transaction<'_>, except: i64) -> Result<i64, String> {
    tx.query_row(
        "SELECT COUNT(*) FROM users WHERE is_admin != 0 AND status != 0 AND id != ?",
        [except],
        |row| row.get(0),
    )
    .map_err(|err| err.to_string())
}

fn group_id_tx(tx: &rusqlite::Transaction<'_>, name: &str) -> Result<Option<i64>, String> {
    tx.query_row("SELECT id FROM user_groups WHERE name = ?", [name], |row| {
        row.get(0)
    })
    .optional()
    .map_err(|err| err.to_string())
}

fn device_group_id_tx(tx: &rusqlite::Transaction<'_>, name: &str) -> Result<Option<i64>, String> {
    tx.query_row(
        "SELECT id FROM device_groups WHERE name = ?",
        [name],
        |row| row.get(0),
    )
    .optional()
    .map_err(|err| err.to_string())
}

/// Access entries name their target. When a group is deleted, the entries that
/// point at it go too. Left behind, they would grant access to any later group
/// of the same name and make every group that still listed it fail to save.
fn drop_grants_to(tx: &rusqlite::Transaction<'_>, kind: i64, name: &str) -> Result<(), String> {
    for (table, columns) in [
        ("user_groups", &["accessed_from", "access_to"][..]),
        ("device_groups", &["accessed_from"][..]),
    ] {
        for column in columns {
            let mut stmt = tx
                .prepare(&format!("SELECT id, {column} FROM {table}"))
                .map_err(|err| err.to_string())?;
            let rows = stmt
                .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
                .map_err(|err| err.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| err.to_string())?;
            drop(stmt);
            for (id, raw) in rows {
                let Ok(grants) = access::grants_from_json(&raw) else {
                    continue;
                };
                let kept: Vec<Grant> = grants
                    .iter()
                    .filter(|grant| !(grant.kind == kind && grant.name.eq_ignore_ascii_case(name)))
                    .cloned()
                    .collect();
                if kept.len() == grants.len() {
                    continue;
                }
                tx.execute(
                    &format!("UPDATE {table} SET {column} = ? WHERE id = ?"),
                    params![access::grants_to_json(&kept)?, id],
                )
                .map_err(|err| err.to_string())?;
            }
        }
    }
    Ok(())
}

fn resolve_grants(
    tx: &rusqlite::Transaction<'_>,
    grants: &[Grant],
    allowed: &[i64],
) -> Result<Vec<Grant>, String> {
    if grants.len() > 100 {
        return Err("bad: Too many access entries".to_owned());
    }
    let mut resolved = Vec::new();
    for grant in grants {
        if !allowed.contains(&grant.kind) {
            return Err("bad: Invalid access entry".to_owned());
        }
        let name = match grant.kind {
            0 => name_of(tx, "SELECT name FROM user_groups WHERE name = ?", &grant.name)?
                .ok_or_else(|| "bad: Unknown user group".to_owned())?,
            1 => name_of(
                tx,
                "SELECT name FROM device_groups WHERE name = ?",
                &grant.name,
            )?
            .ok_or_else(|| "bad: Unknown device group".to_owned())?,
            2 => name_of(tx, "SELECT username FROM users WHERE username = ?", &grant.name)?
                .ok_or_else(|| "bad: Unknown user".to_owned())?,
            _ => return Err("bad: Invalid access entry".to_owned()),
        };
        if resolved
            .iter()
            .any(|item: &Grant| item.kind == grant.kind && item.name.eq_ignore_ascii_case(&name))
        {
            return Err("bad: Duplicate access entry".to_owned());
        }
        resolved.push(Grant { kind: grant.kind, name });
    }
    Ok(resolved)
}

fn name_of(
    tx: &rusqlite::Transaction<'_>,
    sql: &str,
    name: &str,
) -> Result<Option<String>, String> {
    tx.query_row(sql, [name], |row| row.get(0))
        .optional()
        .map_err(|err| err.to_string())
}

fn collect<T, I>(rows: I) -> Result<Vec<T>, String>
where
    I: IntoIterator<Item = Result<T, rusqlite::Error>>,
{
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| err.to_string())?);
    }
    Ok(out)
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
