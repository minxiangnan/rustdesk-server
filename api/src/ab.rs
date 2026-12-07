//! Shared and personal address books.
//!
//! The open client leaves legacy mode when `POST /api/ab/personal` returns a
//! guid. Shared books then come from `POST /api/ab/shared/profiles`. A user
//! rule replaces a group rule, and a group rule replaces everyone, even when
//! the more specific rule is weaker. The public docs describe the same order.

use serde_json::{Map, Value};

pub const PERSONAL_NAME: &str = "My address book";
pub const LEGACY_NAME: &str = "Legacy address book";
pub const MAX_SHARED_BOOKS: i64 = 50;
pub const MAX_PEERS: i64 = 2000;
pub const MAX_TAGS: i64 = 200;
pub const MAX_RULES: i64 = 100;
pub const MAX_PEER_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    None,
    Read,
    Write,
    Full,
}

pub fn access_from_rules(
    owner: bool,
    is_admin: bool,
    user_perm: Option<i64>,
    group_perms: &[i64],
    everyone: Option<i64>,
) -> Access {
    if owner {
        return Access::Full;
    }
    if let Some(permission) = user_perm {
        return access_of(permission);
    }
    if let Some(permission) = group_perms
        .iter()
        .copied()
        .filter(|permission| matches!(permission, 1 | 2 | 3))
        .max()
    {
        return access_of(permission);
    }
    if let Some(permission) = everyone {
        return access_of(permission);
    }
    if is_admin {
        Access::Full
    } else {
        Access::None
    }
}

fn access_of(permission: i64) -> Access {
    match permission {
        1 => Access::Read,
        2 => Access::Write,
        3 => Access::Full,
        _ => Access::None,
    }
}

pub fn permission_from_str(value: &str) -> Result<i64, &'static str> {
    match value {
        "ro" | "read" | "1" => Ok(1),
        "rw" | "readwrite" | "2" => Ok(2),
        "full" | "3" => Ok(3),
        _ => Err("Invalid permission"),
    }
}

pub fn permission_from_value(value: &Value) -> Result<i64, &'static str> {
    match value {
        Value::String(text) => permission_from_str(text),
        Value::Number(number) => match number.as_i64() {
            Some(permission) if matches!(permission, 1 | 2 | 3) => Ok(permission),
            _ => Err("Invalid permission"),
        },
        _ => Err("Invalid permission"),
    }
}

pub fn valid_book_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim();
    let len = name.chars().count();
    if !(1..=64).contains(&len) || name.chars().any(char::is_control) {
        return Err("Invalid name");
    }
    if name.eq_ignore_ascii_case(PERSONAL_NAME) || name.eq_ignore_ascii_case(LEGACY_NAME) {
        return Err("That name is reserved");
    }
    Ok(name.to_owned())
}

pub fn valid_tag_name(name: &str) -> Result<String, &'static str> {
    let name = name.trim();
    let len = name.chars().count();
    if !(1..=64).contains(&len) || name.chars().any(char::is_control) {
        return Err("Invalid tag");
    }
    Ok(name.to_owned())
}

pub fn valid_note(note: &str) -> Result<(), &'static str> {
    if note.chars().count() > 256 || note.len() > 1024 || note.chars().any(char::is_control) {
        return Err("Invalid note");
    }
    Ok(())
}

pub fn valid_shared_secret(value: &str) -> Result<(), &'static str> {
    if value.chars().count() > 128 || value.len() > 512 {
        return Err("Password is too long");
    }
    Ok(())
}

pub fn valid_peer_id(id: &str) -> bool {
    let len = id.len();
    (1..=128).contains(&len)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
        && !id.contains("..")
}

pub fn color_value(value: &Value) -> Option<i64> {
    let number = value.as_u64().or_else(|| {
        value
            .as_i64()
            .and_then(|number| if number >= 0 { Some(number as u64) } else { None })
    })?;
    if number > u32::MAX as u64 {
        return None;
    }
    Some(number as i64)
}

pub fn sanitize_peer(input: &Value, personal: bool) -> Result<Value, &'static str> {
    let obj = input.as_object().ok_or("Device must be an object")?;
    let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
    if !valid_peer_id(id) {
        return Err("Invalid device id");
    }
    let mut out = Map::new();
    out.insert("id".to_owned(), Value::String(id.to_owned()));
    for (key, max_chars, max_bytes) in [
        ("username", 256, 256),
        ("hostname", 256, 256),
        ("platform", 64, 64),
        ("alias", 256, 256),
        ("rdpPort", 16, 16),
        ("rdpUsername", 256, 256),
        ("loginName", 256, 256),
        ("device_group_name", 256, 256),
        ("note", 1024, 1024),
    ] {
        if let Some(text) = string_field(obj, key, max_chars, max_bytes)? {
            out.insert(key.to_owned(), Value::String(text));
        }
    }
    if personal {
        if let Some(hash) = string_field(obj, "hash", 256, 256)? {
            out.insert("hash".to_owned(), Value::String(hash));
        }
    } else if let Some(password) = string_field(obj, "password", 128, 512)? {
        out.insert("password".to_owned(), Value::String(password));
    }
    if obj.contains_key("tags") {
        out.insert("tags".to_owned(), tag_list(obj)?);
    }
    if let Some(value) = obj.get("forceAlwaysRelay") {
        let on = match value {
            Value::Bool(on) => *on,
            Value::String(text) => text == "true",
            _ => return Err("Invalid relay flag"),
        };
        out.insert(
            "forceAlwaysRelay".to_owned(),
            Value::String(if on { "true" } else { "false" }.to_owned()),
        );
    }
    // The client serializes an unset `bool? sameServer` as JSON null.
    match obj.get("same_server") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(same)) => {
            out.insert("same_server".to_owned(), Value::Bool(*same));
        }
        Some(_) => return Err("Invalid same_server"),
    }
    Ok(Value::Object(out))
}

pub fn merge_peer(existing: &Value, patch: &Value, personal: bool) -> Result<Value, &'static str> {
    let existing_id = existing.get("id").and_then(Value::as_str).unwrap_or("");
    if !valid_peer_id(existing_id) {
        return Err("Invalid device id");
    }
    let patch_obj = patch.as_object().ok_or("Device must be an object")?;
    if let Some(id) = patch_obj.get("id").and_then(Value::as_str) {
        if id != existing_id {
            return Err("Device id cannot change");
        }
    }
    let mut merged = existing.clone();
    let Some(obj) = merged.as_object_mut() else {
        return Err("Stored device is invalid");
    };
    for (key, value) in patch_obj {
        obj.insert(key.clone(), value.clone());
    }
    obj.insert("id".to_owned(), Value::String(existing_id.to_owned()));
    sanitize_peer(&merged, personal)
}

pub fn payload_text(value: &Value) -> Result<String, &'static str> {
    let text = serde_json::to_string(value).map_err(|_| "Device entry is invalid")?;
    if text.len() > MAX_PEER_BYTES {
        return Err("Device entry is too large");
    }
    Ok(text)
}

pub struct LegacyBook {
    pub peers: Vec<Value>,
    pub tags: Vec<(String, i64)>,
}

pub fn parse_legacy(data: &str) -> Option<LegacyBook> {
    let value: Value = serde_json::from_str(data).ok()?;
    let obj = value.as_object()?;
    let colors = match obj.get("tag_colors") {
        Some(Value::String(text)) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.as_object().cloned())
            .unwrap_or_default(),
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    let mut tags = Vec::new();
    if let Some(Value::Array(list)) = obj.get("tags") {
        for item in list {
            let Some(name) = item.as_str() else { continue };
            let Ok(name) = valid_tag_name(name) else { continue };
            let color = colors.get(&name).and_then(color_value).unwrap_or(0);
            tags.push((name, color));
        }
    }
    let mut peers = Vec::new();
    if let Some(Value::Array(list)) = obj.get("peers") {
        for item in list {
            if let Ok(peer) = sanitize_peer(item, true) {
                peers.push(peer);
            }
        }
    }
    Some(LegacyBook { peers, tags })
}

fn string_field(
    obj: &Map<String, Value>,
    key: &str,
    max_chars: usize,
    max_bytes: usize,
) -> Result<Option<String>, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            if text.chars().count() > max_chars || text.len() > max_bytes || text.chars().any(char::is_control)
            {
                return Err("A device field is too long");
            }
            Ok(Some(text.clone()))
        }
        Some(_) => Err("A device field must be a string"),
    }
}

fn tag_list(obj: &Map<String, Value>) -> Result<Value, &'static str> {
    let Some(Value::Array(items)) = obj.get("tags") else {
        return Err("Tags must be a list");
    };
    if items.len() > 32 {
        return Err("Too many tags");
    }
    let mut tags = Vec::new();
    for item in items {
        let Some(name) = item.as_str() else {
            return Err("Tag must be a string");
        };
        let name = valid_tag_name(name)?;
        if !tags.iter().any(|existing: &String| existing == &name) {
            tags.push(name);
        }
    }
    Ok(Value::Array(tags.into_iter().map(Value::String).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn user_rule_replaces_a_stronger_group_rule() {
        assert_eq!(
            access_from_rules(false, true, Some(1), &[3], Some(3)),
            Access::Read
        );
        assert_eq!(access_from_rules(false, false, None, &[1, 3], Some(1)), Access::Full);
        assert_eq!(access_from_rules(false, false, None, &[], Some(2)), Access::Write);
        assert_eq!(access_from_rules(true, false, Some(1), &[], None), Access::Full);
        assert_eq!(access_from_rules(false, true, None, &[], None), Access::Full);
        assert_eq!(access_from_rules(false, false, None, &[], None), Access::None);
        assert_eq!(access_from_rules(false, true, Some(9), &[3], Some(3)), Access::None);
    }

    #[test]
    fn personal_keeps_hash_and_shared_keeps_password() {
        let input = json!({
            "id": "123",
            "hash": "abc",
            "password": "secret",
            "forceAlwaysRelay": true,
            "tags": ["home", "home"]
        });
        let personal = sanitize_peer(&input, true).unwrap();
        assert_eq!(personal["hash"], "abc");
        assert!(personal.get("password").is_none());
        assert_eq!(personal["forceAlwaysRelay"], "true");
        assert_eq!(personal["tags"], json!(["home"]));
        let shared = sanitize_peer(&input, false).unwrap();
        assert!(shared.get("hash").is_none());
        assert_eq!(shared["password"], "secret");
        assert!(sanitize_peer(&json!({"id": "../x"}), true).is_err());
    }

    #[test]
    fn legacy_blob_becomes_peers_and_tags() {
        let data = r#"{"tags":["home"],"peers":[{"id":"222","hash":"abc","password":"no"}],"tag_colors":"{\"home\":255}"}"#;
        let book = parse_legacy(data).unwrap();
        assert_eq!(book.tags, vec![("home".to_owned(), 255)]);
        assert_eq!(book.peers[0]["id"], "222");
        assert_eq!(book.peers[0]["hash"], "abc");
        assert!(book.peers[0].get("password").is_none());
        assert!(valid_book_name("My address book").is_err());
        assert!(valid_book_name("Office").is_ok());
    }
}
