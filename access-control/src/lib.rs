#[cfg(not(target_os = "linux"))]
compile_error!("this crate only supports Linux");

use std::{path::Path, str::FromStr as _};

pub use exacl::{AclEntry, AclOption, Flag, Perm};
use exacl::{getfacl, setfacl};

pub mod config;

mod error;
pub use error::{Error, Result};

#[derive(Debug)]
pub enum Permission<P, F>
where
    P: Into<Perm>,
    F: Into<Flag>,
{
    Allow(Entry<P, F>),
    Deny(Entry<P, F>),
}

fn flags_of(bits: u32) -> Option<Flag> {
    let flags = Flag::from_bits_truncate(bits);
    if flags.is_empty() { None } else { Some(flags) }
}

impl TryFrom<config::Permission> for Permission<Perm, Flag> {
    type Error = crate::Error;

    fn try_from(perm: config::Permission) -> std::result::Result<Self, Self::Error> {
        let (deny, entry) = match perm {
            config::Permission::User {
                name,
                flags,
                perms,
                deny,
            } => (
                deny,
                Entry::User {
                    name,
                    perms: Perm::from_str(&perms).map_err(|_| Error::InvalidPermissions(perms))?,
                    flags: flags_of(flags),
                },
            ),
            config::Permission::Group {
                name,
                flags,
                perms,
                deny,
            } => (
                deny,
                Entry::Group {
                    name,
                    perms: Perm::from_str(&perms).map_err(|_| Error::InvalidPermissions(perms))?,
                    flags: flags_of(flags),
                },
            ),
        };
        let me = if deny {
            Permission::Deny(entry)
        } else {
            Permission::Allow(entry)
        };
        Ok(me)
    }
}

#[derive(Debug)]
pub enum Entry<P, F>
where
    P: Into<Perm>,
    F: Into<Flag>,
{
    User {
        name: String,
        perms: P,
        flags: Option<F>,
    },
    Group {
        name: String,
        perms: P,
        flags: Option<F>,
    },
}

pub fn get_perms<P, O>(path: &P, options: O) -> Result<Vec<Entry<Perm, Flag>>>
where
    P: AsRef<Path>,
    O: Into<Option<AclOption>> + Copy,
{
    let acl = getfacl(path, options)?
        .into_iter()
        .filter_map(|entry| match entry.kind {
            exacl::AclEntryKind::User => Some(Entry::User {
                name: entry.name,
                perms: entry.perms,
                flags: entry.flags.into(),
            }),
            exacl::AclEntryKind::Group => Some(Entry::Group {
                name: entry.name,
                perms: entry.perms,
                flags: entry.flags.into(),
            }),
            exacl::AclEntryKind::Mask => None,
            exacl::AclEntryKind::Other => None,
            exacl::AclEntryKind::Unknown => None,
        })
        .collect::<Vec<_>>();
    Ok(acl)
}

pub fn set_perms<P, O, I, A, F>(path: &P, options: O, perms: I) -> Result<()>
where
    P: AsRef<Path>,
    O: Into<Option<AclOption>> + Copy,
    I: IntoIterator<Item = Permission<A, F>>,
    A: Into<Perm>,
    F: Into<Flag>,
{
    let mut acl = getfacl(path, options)?;

    for perm in perms {
        let entry = match perm {
            Permission::Allow(entry) => into_acl_entry(entry, true),
            Permission::Deny(entry) => into_acl_entry(entry, false),
        };
        merge(&mut acl, entry);
    }

    setfacl(&[path], &acl, options)?;

    Ok(())
}

/// Puts `entry` in `acl`, replacing the entry for the same user or group, so
/// applying the same rules twice gives the same ACL.
fn merge(acl: &mut Vec<AclEntry>, entry: AclEntry) {
    acl.retain(|existing| {
        !(existing.kind == entry.kind
            && existing.name == entry.name
            && existing.allow == entry.allow)
    });
    acl.push(entry);
}

/// POSIX ACLs (Linux) have no deny entries: the way to deny a user or group is
/// an entry that grants nothing, which also masks what the group class would
/// otherwise give. `Deny` removes the listed permissions' worth of access by
/// granting an empty set rather than the old inverted-bits entry.
fn into_acl_entry<P, F>(entry: Entry<P, F>, allow: bool) -> AclEntry
where
    P: Into<Perm>,
    F: Into<Flag>,
{
    match entry {
        Entry::User { name, perms, flags } => {
            let perms = if allow { perms.into() } else { Perm::empty() };
            AclEntry::allow_user(&name, perms, flags.map(Into::into))
        }
        Entry::Group { name, perms, flags } => {
            let perms = if allow { perms.into() } else { Perm::empty() };
            AclEntry::allow_group(&name, perms, flags.map(Into::into))
        }
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    fn user(name: &str, perms: Perm) -> AclEntry {
        AclEntry::allow_user(name, perms, None)
    }

    #[test]
    fn applying_twice_is_the_same_as_once() {
        let mut acl = vec![user("a", Perm::READ)];
        merge(&mut acl, user("b", Perm::READ | Perm::WRITE));
        let once = acl.clone();
        merge(&mut acl, user("b", Perm::READ | Perm::WRITE));
        assert_eq!(acl, once);
    }

    #[test]
    fn a_new_rule_replaces_the_old_one_for_the_same_name() {
        let mut acl = vec![user("a", Perm::READ)];
        merge(&mut acl, user("a", Perm::WRITE));
        assert_eq!(acl, vec![user("a", Perm::WRITE)]);
    }

    #[test]
    fn users_and_groups_with_the_same_name_are_distinct() {
        let mut acl = vec![user("a", Perm::READ)];
        merge(&mut acl, AclEntry::allow_group("a", Perm::READ, None));
        assert_eq!(acl.len(), 2);
    }

    #[test]
    fn deny_grants_nothing() {
        let deny: Entry<Perm, Flag> = Entry::User {
            name: "a".into(),
            perms: Perm::READ,
            flags: None,
        };
        assert_eq!(into_acl_entry(deny, false).perms, Perm::empty());
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    fn group(deny: bool) -> config::Permission {
        config::Permission::Group {
            name: "ashr-ro".into(),
            flags: 0,
            perms: "r-x".into(),
            deny,
        }
    }

    #[test]
    fn deny_in_the_config_becomes_a_deny_rule() {
        assert!(matches!(
            Permission::try_from(group(false)).unwrap(),
            Permission::Allow(Entry::Group { .. })
        ));
        assert!(matches!(
            Permission::try_from(group(true)).unwrap(),
            Permission::Deny(Entry::Group { .. })
        ));
    }

    #[test]
    fn deny_defaults_to_false_in_files() {
        let rule: config::Permission =
            toml::from_str(r#"Group = { name = "g", flags = 0, perms = "r--" }"#).unwrap();
        assert!(matches!(
            Permission::try_from(rule).unwrap(),
            Permission::Allow(_)
        ));
        let rule: config::Permission =
            toml::from_str(r#"Group = { name = "g", flags = 0, perms = "r--", deny = true }"#)
                .unwrap();
        assert!(matches!(
            Permission::try_from(rule).unwrap(),
            Permission::Deny(_)
        ));
    }
}
