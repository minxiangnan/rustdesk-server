use std::collections::HashSet;

use serde_json::{json, Value};

/// One access entry. `kind` matches the public console docs: 0 is a user
/// group, 1 is a device group, and 2 is a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    pub kind: i64,
    pub name: String,
}

#[derive(Clone, Debug)]
pub(crate) struct GroupRef {
    pub name: String,
    pub members: Vec<String>,
    pub accessed_from: Vec<Grant>,
    pub access_to: Vec<Grant>,
}

#[derive(Clone, Debug)]
pub(crate) struct DeviceGroupRef {
    pub id: i64,
    pub name: String,
    pub accessed_from: Vec<Grant>,
}

pub(crate) fn valid_group_name(value: &str) -> bool {
    let len = value.chars().count();
    (1..=64).contains(&len)
        && value.len() <= 128
        && !value.starts_with(' ')
        && !value.ends_with(' ')
        && !value.contains("  ")
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || ch == ' ' || ch == '.' || ch == '_' || ch == '-'
        })
}

pub(crate) fn valid_note(value: &str) -> bool {
    value.chars().count() <= 1024 && value.chars().all(|ch| !ch.is_control())
}

pub(crate) fn grants_from_json(raw: &str) -> Result<Vec<Grant>, String> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "bad: Invalid access list".to_owned())?;
    let Some(items) = value.as_array() else {
        return Err("bad: Invalid access list".to_owned());
    };
    if items.len() > 100 {
        return Err("bad: Too many access entries".to_owned());
    }
    let mut grants = Vec::new();
    for item in items {
        let kind = item
            .get("type")
            .and_then(Value::as_i64)
            .ok_or_else(|| "bad: Invalid access list".to_owned())?;
        let name = item.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if name.is_empty() {
            return Err("bad: Invalid access list".to_owned());
        }
        if grants
            .iter()
            .any(|grant: &Grant| grant.kind == kind && grant.name.eq_ignore_ascii_case(name))
        {
            return Err("bad: Duplicate access entry".to_owned());
        }
        grants.push(Grant {
            kind,
            name: name.to_owned(),
        });
    }
    Ok(grants)
}

pub(crate) fn grants_to_json(grants: &[Grant]) -> Result<String, String> {
    let items: Vec<Value> = grants
        .iter()
        .map(|grant| json!({"type": grant.kind, "name": grant.name}))
        .collect();
    serde_json::to_string(&items).map_err(|err| err.to_string())
}

pub(crate) fn check_grant_list(grants: &[Grant], allowed: &[i64]) -> Result<(), String> {
    if grants.len() > 100 {
        return Err("bad: Too many access entries".to_owned());
    }
    for grant in grants {
        if !allowed.contains(&grant.kind) {
            return Err("bad: Invalid access entry".to_owned());
        }
        let name = grant.name.trim();
        let name_ok = if grant.kind == 2 {
            crate::http::valid_username(name)
        } else {
            valid_group_name(name)
        };
        if !name_ok {
            return Err("bad: Invalid access entry".to_owned());
        }
    }
    Ok(())
}

/// Owners are lowercased. Device-group ids are the groups this caller may see.
/// Membership alone grants nothing: a rule has to name the caller or one of
/// the caller's groups. A grant is one step, not a chain through other groups.
pub(crate) fn visible(
    caller: &str,
    groups: &[GroupRef],
    device_groups: &[DeviceGroupRef],
) -> (HashSet<String>, HashSet<i64>) {
    let caller_groups: Vec<&str> = groups
        .iter()
        .filter(|group| {
            group
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(caller))
        })
        .map(|group| group.name.as_str())
        .collect();
    let mut owners = HashSet::new();
    owners.insert(caller.to_ascii_lowercase());
    for group in groups {
        if can_access_user_group(caller, &caller_groups, group, groups) {
            for member in &group.members {
                owners.insert(member.to_ascii_lowercase());
            }
        }
    }
    let mut allowed_groups = HashSet::new();
    for device_group in device_groups {
        if can_access_device_group(caller, &caller_groups, device_group, groups) {
            allowed_groups.insert(device_group.id);
        }
    }
    (owners, allowed_groups)
}

fn can_access_user_group(
    caller: &str,
    caller_groups: &[&str],
    group: &GroupRef,
    groups: &[GroupRef],
) -> bool {
    for grant in &group.accessed_from {
        if grant.kind == 2 && grant.name.eq_ignore_ascii_case(caller) {
            return true;
        }
        if grant.kind == 0 && caller_groups.iter().any(|name| name.eq_ignore_ascii_case(&grant.name))
        {
            return true;
        }
    }
    for name in caller_groups {
        if let Some(mine) = groups.iter().find(|item| item.name.eq_ignore_ascii_case(name)) {
            if mine
                .access_to
                .iter()
                .any(|grant| grant.kind == 0 && grant.name.eq_ignore_ascii_case(&group.name))
            {
                return true;
            }
        }
    }
    false
}

fn can_access_device_group(
    caller: &str,
    caller_groups: &[&str],
    device_group: &DeviceGroupRef,
    groups: &[GroupRef],
) -> bool {
    for grant in &device_group.accessed_from {
        if grant.kind == 2 && grant.name.eq_ignore_ascii_case(caller) {
            return true;
        }
        if grant.kind == 0 && caller_groups.iter().any(|name| name.eq_ignore_ascii_case(&grant.name))
        {
            return true;
        }
    }
    for name in caller_groups {
        if let Some(mine) = groups.iter().find(|item| item.name.eq_ignore_ascii_case(name)) {
            if mine.access_to.iter().any(|grant| {
                grant.kind == 1 && grant.name.eq_ignore_ascii_case(&device_group.name)
            }) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(kind: i64, name: &str) -> Grant {
        Grant {
            kind,
            name: name.to_owned(),
        }
    }

    fn group(name: &str, members: &[&str], from: Vec<Grant>, to: Vec<Grant>) -> GroupRef {
        GroupRef {
            name: name.to_owned(),
            members: members.iter().map(|member| (*member).to_owned()).collect(),
            accessed_from: from,
            access_to: to,
        }
    }

    #[test]
    fn membership_does_not_share_until_a_rule_says_so() {
        let staff = group("Staff", &["alice", "bob"], vec![], vec![]);
        let (owners, device_groups) = visible("alice", &[staff.clone()], &[]);
        assert_eq!(owners, HashSet::from(["alice".to_owned()]));
        assert!(device_groups.is_empty());

        let staff = group(
            "Staff",
            &["alice", "bob"],
            vec![grant(2, "alice")],
            vec![],
        );
        let (owners, _) = visible("alice", &[staff.clone()], &[]);
        assert!(owners.contains("bob"));
        let (owners, _) = visible("cara", &[staff], &[]);
        assert!(!owners.contains("bob"));
        assert!(owners.contains("cara"));
    }

    #[test]
    fn access_to_reaches_user_groups_and_device_groups() {
        let staff = group(
            "Staff",
            &["alice"],
            vec![],
            vec![grant(0, "Other"), grant(1, "Servers")],
        );
        let other = group("Other", &["bob"], vec![], vec![]);
        let servers = DeviceGroupRef {
            id: 7,
            name: "Servers".to_owned(),
            accessed_from: vec![grant(2, "bob")],
        };
        let (owners, device_groups) = visible("alice", &[staff.clone(), other.clone()], &[servers.clone()]);
        assert!(owners.contains("bob"));
        assert!(device_groups.contains(&7));
        let (owners, device_groups) = visible("bob", &[staff, other], &[servers]);
        assert!(!owners.contains("alice"));
        assert!(device_groups.contains(&7));
    }

    #[test]
    fn group_accessed_from_is_case_insensitive() {
        let staff = group("Staff", &["Alice"], vec![], vec![]);
        let other = group(
            "Other",
            &["bob"],
            vec![grant(0, "staff")],
            vec![],
        );
        let (owners, _) = visible("alice", &[staff, other], &[]);
        assert!(owners.contains("bob"));
    }
}
