use std::path::Path;

use crate::ab::{self, permission_from_str};
use crate::db::Db;
use crate::http;

pub fn ab_command(data_dir: &Path, args: &mut Vec<String>) -> Result<(), String> {
    let command = args
        .first()
        .cloned()
        .ok_or_else(|| "usage: hbbs-api ab personal|add|rule".to_owned())?;
    args.remove(0);
    let db = Db::open(&data_dir.join("hbbs-api.sqlite3"))?;
    match command.as_str() {
        "personal" => personal(&db, args),
        "add" => add_book(&db, args),
        "rule" => rule(&db, args),
        _ => Err("usage: hbbs-api ab personal|add|rule".to_owned()),
    }
}

pub fn group_command(data_dir: &Path, args: &mut Vec<String>) -> Result<(), String> {
    let command = args
        .first()
        .cloned()
        .ok_or_else(|| "usage: hbbs-api group add|member".to_owned())?;
    args.remove(0);
    let db = Db::open(&data_dir.join("hbbs-api.sqlite3"))?;
    match command.as_str() {
        "add" => {
            let name = take_value(args, "--name")?.ok_or_else(|| "missing --name".to_owned())?;
            if !args.is_empty() {
                return Err(format!("unknown arguments: {}", args.join(" ")));
            }
            let name = if http::valid_username(&name) {
                name
            } else {
                return Err("Invalid group name".to_owned());
            };
            db.create_group(&name, http::now())?;
            println!("{{\"name\":{name:?}}}");
            Ok(())
        }
        "member" => {
            if args.first().map(String::as_str) != Some("add") {
                return Err("usage: hbbs-api group member add --group NAME --user NAME".to_owned());
            }
            args.remove(0);
            let group = take_value(args, "--group")?.ok_or_else(|| "missing --group".to_owned())?;
            let user = take_value(args, "--user")?.ok_or_else(|| "missing --user".to_owned())?;
            if !args.is_empty() {
                return Err(format!("unknown arguments: {}", args.join(" ")));
            }
            let group_id = db
                .group_id(&group)?
                .ok_or_else(|| "Group not found".to_owned())?;
            let user = db
                .user_by_username(&user)?
                .ok_or_else(|| "User not found".to_owned())?;
            db.add_member(group_id, user.id)?;
            let username = &user.username;
            println!("{{\"group\":{group:?},\"user\":{username:?}}}");
            Ok(())
        }
        _ => Err("usage: hbbs-api group add|member".to_owned()),
    }
}

fn personal(db: &Db, args: &mut Vec<String>) -> Result<(), String> {
    let name = take_value(args, "--user")?.ok_or_else(|| "missing --user".to_owned())?;
    if !args.is_empty() {
        return Err(format!("unknown arguments: {}", args.join(" ")));
    }
    let user = db
        .user_by_username(&name)?
        .ok_or_else(|| "User not found".to_owned())?;
    let guid = db.ensure_personal(user.id, http::now())?;
    println!("{{\"guid\":{guid:?}}}");
    Ok(())
}

fn add_book(db: &Db, args: &mut Vec<String>) -> Result<(), String> {
    let name = take_value(args, "--name")?.ok_or_else(|| "missing --name".to_owned())?;
    let owner = take_value(args, "--owner")?.ok_or_else(|| "missing --owner".to_owned())?;
    let note = take_value(args, "--note")?.unwrap_or_default();
    let password_file = take_value(args, "--password-file")?;
    if !args.is_empty() {
        return Err(format!("unknown arguments: {}", args.join(" ")));
    }
    let name = ab::valid_book_name(&name)?;
    ab::valid_note(&note)?;
    let password = match password_file {
        Some(path) => read_secret(&path)?,
        None => String::new(),
    };
    ab::valid_shared_secret(&password)?;
    let owner = db
        .user_by_username(&owner)?
        .ok_or_else(|| "User not found".to_owned())?;
    let guid = db.create_shared(owner.id, &name, &note, &password, http::now())?;
    println!("{{\"guid\":{guid:?}}}");
    Ok(())
}

fn rule(db: &Db, args: &mut Vec<String>) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("add") {
        return Err(
            "usage: hbbs-api ab rule add --guid GUID --type user|group|everyone --permission ro|rw|full"
                .to_owned(),
        );
    }
    args.remove(0);
    let guid = take_value(args, "--guid")?.ok_or_else(|| "missing --guid".to_owned())?;
    let rule_type = take_value(args, "--type")?.ok_or_else(|| "missing --type".to_owned())?;
    let user = take_value(args, "--user")?;
    let group = take_value(args, "--group")?;
    let permission = take_value(args, "--permission")?.ok_or_else(|| "missing --permission".to_owned())?;
    if !args.is_empty() {
        return Err(format!("unknown arguments: {}", args.join(" ")));
    }
    let permission = permission_from_str(&permission)?;
    let book = db
        .book_by_guid(&guid)?
        .ok_or_else(|| "Address book not found".to_owned())?;
    if book.personal {
        return Err("The personal address book is not shared".to_owned());
    }
    let (rule_type, user_id, group_id) = match rule_type.as_str() {
        "user" => {
            let name = user.ok_or_else(|| "missing --user".to_owned())?;
            let user = db
                .user_by_username(&name)?
                .ok_or_else(|| "User not found".to_owned())?;
            ("user", Some(user.id), None)
        }
        "group" => {
            let name = group.ok_or_else(|| "missing --group".to_owned())?;
            let group_id = db.group_id(&name)?.ok_or_else(|| "Group not found".to_owned())?;
            ("group", None, Some(group_id))
        }
        "everyone" => ("everyone", None, None),
        _ => return Err("Invalid rule type".to_owned()),
    };
    let rule_guid = db.add_rule(book.id, rule_type, user_id, group_id, permission, http::now())?;
    println!("{{\"guid\":{rule_guid:?}}}");
    Ok(())
}

fn read_secret(path: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("{path}: {err}"))?;
    Ok(text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .to_owned())
}

fn take_value(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, String> {
    let Some(index) = args.iter().position(|arg| arg == flag) else {
        return Ok(None);
    };
    if index + 1 >= args.len() {
        return Err(format!("missing value for {flag}"));
    }
    let value = args.remove(index + 1);
    args.remove(index);
    if value.starts_with("--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(Some(value))
}
