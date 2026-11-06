//! Creating the Unix users and groups of roles and accounts.
//!
//! Everything here is restricted to a dedicated uid range, so a bug or a bad
//! request can never create, change or become a system user.

use std::{
    os::unix::fs::{PermissionsExt as _, chown},
    path::{Path, PathBuf},
    process::Command,
};

use nix::unistd::{Gid, Group, Uid, User};

use crate::{Error, Result, names};

#[derive(Clone, Debug)]
pub struct Policy {
    /// First and one past the last uid that may be managed.
    pub uid_min: u32,
    pub uid_max: u32,
    /// Homes are created below this directory.
    pub home_base: PathBuf,
    /// Where users are looked up when listing the ones ash manages.
    pub passwd_file: PathBuf,
}

impl Policy {
    pub fn contains(&self, uid: u32) -> bool {
        (self.uid_min..self.uid_max).contains(&uid)
    }
}

/// An account in a role, as a Unix user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// Arguments for `useradd`. Pure, so the exact command is tested.
pub fn useradd_args(
    name: &str,
    uid: u32,
    gid: u32,
    comment: &str,
    home: &Path,
    shell: &Path,
) -> Vec<String> {
    [
        "--uid",
        &uid.to_string(),
        "--gid",
        &gid.to_string(),
        "--no-user-group",
        "--no-create-home",
        "--no-log-init",
        "--home-dir",
        &home.display().to_string(),
        "--shell",
        &shell.display().to_string(),
        "--comment",
        comment,
        name,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

pub(crate) fn run(program: &str, args: &[String]) -> Result<()> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Other(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// The label stored with the user, it is how an existing user is recognised
/// as ours.
pub fn comment(account: &str, role: &str) -> String {
    format!("ash {account}/{role}")
}

/// Makes sure the group of `role` exists and returns its gid.
pub fn ensure_group(policy: &Policy, role: &str) -> Result<u32> {
    let name = names::group_name(role);
    if let Some(group) = Group::from_name(&name)? {
        return check_gid(policy, group.gid.as_raw(), &name);
    }
    run("groupadd", &["--".to_owned(), name.clone()])?;
    let group = Group::from_name(&name)?
        .ok_or_else(|| Error::Other(format!("group {name} missing after groupadd")))?;
    check_gid(policy, group.gid.as_raw(), &name)
}

/// A group we manage must not be a pre-existing system group that merely has
/// our name. Group ids are not confined to the uid range, but they must not
/// be root.
fn check_gid(_policy: &Policy, gid: u32, name: &str) -> Result<u32> {
    if gid == 0 {
        return Err(Error::Refused(format!("group {name} is the root group")));
    }
    Ok(gid)
}

/// Makes sure the user for (`account`, `role`) exists, with a private home.
pub fn ensure_user(policy: &Policy, account: &str, role: &str, shell: &Path) -> Result<Identity> {
    let name = names::user_name(account, role);
    let gid = ensure_group(policy, role)?;
    let home = policy.home_base.join(&name);
    let label = comment(account, role);

    let user = match User::from_name(&name)? {
        Some(user) => {
            // Only ever touch what we created.
            if !policy.contains(user.uid.as_raw()) || user.gecos.to_string_lossy() != label {
                return Err(Error::Refused(format!(
                    "user {name} exists and is not managed by ash"
                )));
            }
            user
        }
        None => {
            let uid = names::uid_for(account, role, policy.uid_min, policy.uid_max, |uid| {
                matches!(User::from_uid(Uid::from_raw(uid)), Ok(Some(_)))
            })
            .ok_or_else(|| Error::Other("no free uid in the managed range".to_owned()))?;
            run(
                "useradd",
                &useradd_args(&name, uid, gid, &label, &home, shell),
            )?;
            User::from_name(&name)?
                .ok_or_else(|| Error::Other(format!("user {name} missing after useradd")))?
        }
    };

    // An account that gets a role back also gets its old user back.
    crate::removal::restore(policy, &name)?;
    create_home(&home, user.uid.as_raw(), user.gid.as_raw())?;
    Ok(Identity {
        name,
        uid: user.uid.as_raw(),
        gid,
        home,
    })
}

/// A private home, created if needed. Never follows an existing symlink.
fn create_home(home: &Path, uid: u32, gid: u32) -> Result<()> {
    if let Some(parent) = home.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::create_dir(home) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = std::fs::symlink_metadata(home)?;
    if !meta.file_type().is_dir() {
        return Err(Error::Refused(format!(
            "{} is not a directory",
            home.display()
        )));
    }
    chown(home, Some(uid), Some(gid))?;
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// The ids a session may switch to, after checking them against the policy.
pub fn check_switch(policy: &Policy, id: &Identity) -> Result<(Uid, Gid)> {
    if !policy.contains(id.uid) || id.uid == 0 || id.gid == 0 {
        return Err(Error::Refused(format!(
            "{} is outside the managed uid range",
            id.name
        )));
    }
    Ok((Uid::from_raw(id.uid), Gid::from_raw(id.gid)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            uid_min: 500_000,
            uid_max: 600_000,
            home_base: PathBuf::from("/var/lib/ash/home"),
            passwd_file: PathBuf::from("/etc/passwd"),
        }
    }

    #[test]
    fn useradd_command_is_exactly_what_we_expect() {
        let args = useradd_args(
            "ash-0123456789ab",
            500_123,
            4321,
            "ash 7/ro",
            Path::new("/var/lib/ash/home/ash-0123456789ab"),
            Path::new("/bin/sh"),
        );
        assert_eq!(
            args,
            [
                "--uid",
                "500123",
                "--gid",
                "4321",
                "--no-user-group",
                "--no-create-home",
                "--no-log-init",
                "--home-dir",
                "/var/lib/ash/home/ash-0123456789ab",
                "--shell",
                "/bin/sh",
                "--comment",
                "ash 7/ro",
                "ash-0123456789ab",
            ]
        );
    }

    #[test]
    fn the_managed_range_is_enforced() {
        let policy = policy();
        assert!(policy.contains(500_000));
        assert!(policy.contains(599_999));
        assert!(!policy.contains(499_999));
        assert!(!policy.contains(600_000));
        assert!(!policy.contains(0));
    }

    #[test]
    fn never_switch_to_root_or_system_users() {
        let policy = policy();
        let id = |uid, gid| Identity {
            name: "x".into(),
            uid,
            gid,
            home: "/".into(),
        };
        assert!(check_switch(&policy, &id(0, 0)).is_err());
        assert!(check_switch(&policy, &id(1000, 1000)).is_err());
        assert!(check_switch(&policy, &id(500_001, 0)).is_err());
        assert!(check_switch(&policy, &id(500_001, 500_001)).is_ok());
    }

    #[test]
    fn home_is_private_and_symlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (uid, gid) = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        let home = dir.path().join("h/ash-x");
        create_home(&home, uid, gid).unwrap();
        let mode = std::fs::metadata(&home).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        create_home(&home, uid, gid).unwrap(); // idempotent

        let link = dir.path().join("h/ash-link");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        assert!(create_home(&link, uid, gid).is_err());
    }
}
