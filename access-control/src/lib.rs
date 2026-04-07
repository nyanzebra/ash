use std::path::Path;

use exacl::{AclEntry, AclOption, getfacl, setfacl};
pub use exacl::{Flag, Perm};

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
    I: Iterator<Item = Permission<A, F>>,
    A: Into<Perm>,
    F: Into<Flag>,
{
    let mut acl = getfacl(path, options)?;

    for perm in perms {
        match perm {
            Permission::Allow(entry) => {
                acl.push(into_acl_entry(entry, true));
            }
            Permission::Deny(entry) => {
                acl.push(into_acl_entry(entry, false));
            }
        }
    }

    setfacl(&[path], &acl, options)?;

    Ok(())
}

fn into_acl_entry<P, F>(entry: Entry<P, F>, allow: bool) -> AclEntry
where
    P: Into<Perm>,
    F: Into<Flag>,
{
    match entry {
        Entry::User { name, perms, flags } => {
            if allow {
                AclEntry::allow_user(&name, perms.into(), flags.map(Into::into))
            } else {
                let perms = perms.into();
                AclEntry::allow_user(&name, !perms, flags.map(Into::into))
            }
        }
        Entry::Group { name, perms, flags } => {
            if allow {
                AclEntry::allow_group(&name, perms.into(), flags.map(Into::into))
            } else {
                let perms = perms.into();
                AclEntry::allow_group(&name, !perms, flags.map(Into::into))
            }
        }
    }
}
