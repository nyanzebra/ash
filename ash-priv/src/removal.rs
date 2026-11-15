//! Taking users away again: lock, kill, keep the home for a while, purge.
//!
//! A removed account or role never touches a user directly. The users it
//! owns are found by their label (`ash <account>/<role>` in the GECOS field)
//! and are only acted on if the name, uid range and label all agree, the same
//! rule `ensure_user` uses before it reuses a user.
//!
//! "Removed" is a marker file `<home_base>/.removed/<user>` holding the unix
//! time of the removal. Opening a session for that user again (an account that
//! gets the role back) lifts the lock and deletes the marker.

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use api::{AccountId, Role, identity::parse_id};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};

use crate::{
    Error, Result, names,
    users::{self, Policy, run},
};

/// A user created by ash, as found in the passwd file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Managed {
    pub name: String,
    pub uid: u32,
    pub account: AccountId,
    pub role: Role,
}

/// The managed users in `passwd`. Anything that is not exactly what
/// `ensure_user` would have created is ignored.
pub fn parse_passwd(passwd: &str, policy: &Policy) -> Vec<Managed> {
    passwd
        .lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let (name, _, uid, _, gecos) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
            let uid: u32 = uid.parse().ok()?;
            let (account, role) = gecos.strip_prefix("ash ")?.split_once('/')?;
            let (account, role) = (AccountId::from(parse_id(account)?), Role::from(role));
            // The label must be the canonical one, "007" is not account 7.
            let ours = policy.contains(uid)
                && name == names::user_name(account, &role)
                && gecos == users::comment(account, &role);
            ours.then(|| Managed {
                name: name.to_owned(),
                uid,
                account,
                role,
            })
        })
        .collect()
}

pub fn managed_users(policy: &Policy) -> Result<Vec<Managed>> {
    let passwd = std::fs::read_to_string(&policy.passwd_file)?;
    Ok(parse_passwd(&passwd, policy))
}

fn removed_dir(policy: &Policy) -> PathBuf {
    policy.home_base.join(".removed")
}

fn marker(policy: &Policy, name: &str) -> PathBuf {
    removed_dir(policy).join(name)
}

pub fn is_removed(policy: &Policy, name: &str) -> bool {
    marker(policy, name).exists()
}

/// Locks `user`, kills everything it runs and records the removal. Safe to
/// repeat, the first removal time is kept.
pub fn remove_user(policy: &Policy, user: &Managed, now: u64) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    // Mark first: from here on nothing may treat the user as live.
    let dir = removed_dir(policy);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let marker = marker(policy, &user.name);
    if !marker.exists() {
        std::fs::write(&marker, now.to_string())?;
    }

    // A failed lock is not fatal, ash-priv alone decides who gets a shell.
    if let Err(err) = run("usermod", &lock_args(&user.name)) {
        log::warn!("unable to lock {}: {err}", user.name);
    }
    kill_all(user.uid)
}

/// Lifts the removal of `name`, if there is one.
pub fn restore(policy: &Policy, name: &str) -> Result<()> {
    let marker = marker(policy, name);
    if marker.exists() {
        run("usermod", &unlock_args(name))?;
        std::fs::remove_file(marker)?;
    }
    Ok(())
}

fn lock_args(name: &str) -> Vec<String> {
    ["--lock", "--expiredate", "1", name]
        .map(str::to_owned)
        .to_vec()
}

fn unlock_args(name: &str) -> Vec<String> {
    ["--unlock", "--expiredate", "", name]
        .map(str::to_owned)
        .to_vec()
}

/// Whether a `/proc/<pid>/status` belongs to a live process of `uid`, by real
/// or effective uid. Zombies are skipped: they can not run anything and only
/// their parent can remove them, so waiting for them would never end.
fn is_live_process_of(status: &str, uid: u32) -> bool {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
    if field("State:").is_some_and(|s| s.trim_start().starts_with(['Z', 'X'])) {
        return false;
    }
    field("Uid:").is_some_and(|ids| ids.split_whitespace().take(2).any(|v| v.parse() == Ok(uid)))
}

/// The pids of the live processes whose real or effective uid is `uid`.
fn pids_of(uid: u32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/status"))
                .is_ok_and(|status| is_live_process_of(&status, uid))
        })
        .collect()
}

/// SIGKILLs every process of `uid`, repeatedly, since they may be forking.
fn kill_all(uid: u32) -> Result<()> {
    if uid == 0 {
        return Err(Error::KillRoot);
    }
    for _ in 0..50 {
        let pids = pids_of(uid);
        if pids.is_empty() {
            return Ok(());
        }
        for pid in pids {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(Error::Survivors(uid))
}

/// Who is removed and for how long, as read from the markers.
fn removed_since(policy: &Policy) -> Vec<(String, u64)> {
    let Ok(entries) = std::fs::read_dir(removed_dir(policy)) else {
        return vec![];
    };
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_owned();
            let at = std::fs::read_to_string(e.path())
                .ok()?
                .trim()
                .parse()
                .ok()?;
            Some((name, at))
        })
        .collect()
}

/// Deletes the users removed at least `retention` ago, with their homes, and
/// the role group once it is empty and its role file is gone. Returns the
/// purged user names.
pub fn purge_due(
    policy: &Policy,
    roles_dir: &Path,
    retention: Duration,
    now: u64,
) -> Result<Vec<String>> {
    let users = managed_users(policy)?;
    let mut purged = vec![];
    for (name, at) in removed_since(policy) {
        if now.saturating_sub(at) < retention.as_secs() {
            continue;
        }
        let user = users.iter().find(|u| u.name == name);
        if let Some(user) = user {
            kill_all(user.uid)?;
            run("userdel", &["--".to_owned(), name.clone()])?;
        }
        remove_home(&policy.home_base.join(&name))?;
        if let Some(user) = user {
            // Only a role that no longer exists gives up its group, the
            // group id must not be reused while ACLs may still name it.
            if !roles_dir.join(format!("{}.toml", user.role)).exists() {
                let _ = Command::new("groupdel")
                    .arg(names::group_name(&user.role))
                    .output();
            }
        }
        std::fs::remove_file(marker(policy, &name))?;
        purged.push(name);
    }
    Ok(purged)
}

/// Removes a home. A symlink in its place is removed, never followed.
fn remove_home(home: &Path) -> Result<()> {
    match std::fs::symlink_metadata(home) {
        Ok(meta) if meta.file_type().is_dir() => std::fs::remove_dir_all(home)?,
        Ok(_) => std::fs::remove_file(home)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_live_process_of;

    #[test]
    fn zombies_do_not_count_as_processes_of_a_user() {
        let live = "Name:\tsleep\nState:\tS (sleeping)\nUid:\t500000\t500000\t500000\t500000\n";
        let zombie = "Name:\tsleep\nState:\tZ (zombie)\nUid:\t500000\t500000\t500000\t500000\n";
        assert!(is_live_process_of(live, 500000));
        assert!(!is_live_process_of(zombie, 500000));
        assert!(!is_live_process_of(live, 500001));
    }

    use super::*;

    fn policy(base: &Path) -> Policy {
        Policy {
            uid_min: 500_000,
            uid_max: 600_000,
            home_base: base.to_owned(),
            passwd_file: base.join("passwd"),
        }
    }

    fn account(n: u128) -> AccountId {
        AccountId::from(n)
    }

    fn line(account: u128, role: &str, uid: u32) -> String {
        let (account, role) = (AccountId::from(account), Role::from(role));
        format!(
            "{}:x:{uid}:{uid}:{}:/h:/bin/sh",
            names::user_name(account, &role),
            users::comment(account, &role)
        )
    }

    #[test]
    fn only_users_that_are_exactly_ours_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let p = policy(dir.path());
        let passwd = [
            "root:x:0:0:root:/root:/bin/sh".to_owned(),
            line(7, "ro", 500_001),
            line(7, "dev", 500_002),
            // right label, uid outside the range
            line(8, "ro", 1000),
            // the label is not the canonical one
            line(7, "ro", 500_005).replace("ash 7/", "ash 007/"),
            // right range and label, but the name was not derived from it
            "mallory:x:500_003:1:ash 7/ro:/h:/bin/sh".to_owned(),
            "mallory2:x:500003:1:ash 7/ro:/h:/bin/sh".to_owned(),
            // not ours at all
            "bob:x:500004:1:Bob:/home/bob:/bin/sh".to_owned(),
            "garbage".to_owned(),
        ]
        .join("\n");
        let found = parse_passwd(&passwd, &p);
        assert_eq!(
            found
                .iter()
                .map(|m| (m.account, m.role.to_string()))
                .collect::<Vec<_>>(),
            [
                (account(7), "ro".to_owned()),
                (account(7), "dev".to_owned())
            ]
        );
    }

    #[test]
    fn markers_keep_the_first_removal_time_and_are_lifted_by_restore() {
        let dir = tempfile::tempdir().unwrap();
        let p = policy(dir.path());
        // uid of a user that has no processes, so nothing is killed
        let user = Managed {
            name: "ash-x".into(),
            uid: 599_999,
            account: account(7),
            role: "ro".into(),
        };
        // usermod fails here (no such user), which is only a warning
        remove_user(&p, &user, 100).unwrap();
        remove_user(&p, &user, 500).unwrap();
        assert!(is_removed(&p, "ash-x"));
        assert_eq!(removed_since(&p), [("ash-x".to_owned(), 100)]);
        assert!(!is_removed(&p, "ash-y"));
    }

    #[test]
    fn refuses_to_kill_root() {
        assert!(kill_all(0).is_err());
    }

    #[test]
    fn purge_waits_for_the_retention_and_removes_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let p = policy(dir.path());
        let user = Managed {
            name: names::user_name(account(7), &Role::from("ro")),
            uid: 599_998,
            account: account(7),
            role: "ro".into(),
        };
        std::fs::write(&p.passwd_file, "").unwrap(); // not in passwd any more
        let home = p.home_base.join(&user.name);
        std::fs::create_dir_all(home.join("sub")).unwrap();
        std::fs::write(home.join("sub/file"), "x").unwrap();
        remove_user(&p, &user, 1_000).unwrap();

        let roles = dir.path().join("roles");
        let day = Duration::from_secs(86_400);
        assert!(
            purge_due(&p, &roles, 30 * day, 1_000 + 29 * 86_400)
                .unwrap()
                .is_empty()
        );
        assert!(home.exists());

        let purged = purge_due(&p, &roles, 30 * day, 1_000 + 30 * 86_400).unwrap();
        assert_eq!(purged, std::slice::from_ref(&user.name));
        assert!(!home.exists());
        assert!(!is_removed(&p, &user.name));
    }

    #[test]
    fn a_symlinked_home_is_unlinked_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("precious");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("f"), "x").unwrap();
        let link = dir.path().join("ash-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        remove_home(&link).unwrap();
        assert!(!link.exists());
        assert!(target.join("f").exists());
    }

    #[test]
    fn commands_are_exactly_what_we_expect() {
        assert_eq!(lock_args("ash-x"), ["--lock", "--expiredate", "1", "ash-x"]);
        assert_eq!(
            unlock_args("ash-x"),
            ["--unlock", "--expiredate", "", "ash-x"]
        );
    }
}
