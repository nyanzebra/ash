//! The file system ceiling: whatever a role's ACLs and the files' modes say,
//! the shell can only touch what these rules name. A wrong ACL or a file left
//! 0777 is then not a hole by itself.
//!
//! The rules are an **independent list**, not derived from `[acl]`: the point
//! is a second opinion. [`unreachable`] says when the two disagree.
//!
//! Needs Landlock ABI 3 (kernel 6.2), the first to handle `truncate`; a
//! host without it is not started (see [`super::probe`]), and a session never
//! runs with a weaker ruleset than was asked for (`HardRequirement`). Only the
//! file system is restricted: TCP port rules (ABI 4) cannot say which *address*
//! and the eBPF network policy already does.
//!
//! The ruleset is **built as root and enforced later**. Opening the paths
//! needs the permission to reach them, which the unprivileged user may lack
//! (a root-only `/srv/data` with an ACL), while enforcing needs only
//! `no_new_privs`.

use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus,
};
use serde::{Deserialize, Serialize};

use super::config::Landlock;
use crate::{Error, Result};

/// The oldest ABI a session is allowed to run on.
pub const MIN_ABI: ABI = ABI::V3;

/// The same, as the number the kernel reports.
pub const MIN_ABI_NUMBER: u32 = 3;

/// What a rule lets the shell do beneath its path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Rights {
    /// Read files, list directories.
    Read,
    /// Read, and execute.
    Exec,
    /// Read, and write, create, remove, rename and truncate. Not execute.
    Write,
    /// Everything: a home, a private `/tmp`.
    Full,
    /// For `/dev`: read, and write to what exists (and truncate: `> /dev/null`
    /// is an `O_TRUNC` open). Nothing can be created, so no new device files.
    Device,
}

impl Rights {
    fn access(self) -> BitFlags<AccessFs> {
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        match self {
            Rights::Read => read,
            Rights::Exec => AccessFs::from_read(MIN_ABI),
            Rights::Write => read | AccessFs::from_write(MIN_ABI),
            Rights::Full => AccessFs::from_all(MIN_ABI),
            Rights::Device => read | AccessFs::WriteFile | AccessFs::Truncate,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rule {
    pub path: PathBuf,
    pub rights: Rights,
    /// The built-in rules are skipped on a host that lacks the path (`/lib32`);
    /// a role's own are not: a role that names a path that is not there is a
    /// mistake, and the session is refused.
    pub optional: bool,
}

/// The whole ruleset of a session, as plain data (it crosses to the helper
/// process as part of the spec).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Plan {
    pub rules: Vec<Rule>,
}

/// What every shell needs: the system directories to run programs from, `/etc`
/// to read, the devices, its terminal, `/proc`, and its own home and `/tmp`.
fn baseline(home: &Path) -> Vec<Rule> {
    let rule = |path: &str, rights, optional| Rule {
        path: path.into(),
        rights,
        optional,
    };
    let mut rules = vec![];
    // `/nix/store` (and `/run/current-system`, whose links point into it) is
    // where NixOS keeps what `/bin/sh` and `/usr/bin/env` resolve to; it is
    // read-only, and skipped on a host that has no such directory.
    for dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/nix/store",
    ] {
        rules.push(rule(dir, Rights::Exec, true));
    }
    rules.push(rule("/etc", Rights::Read, true));
    rules.push(rule("/proc", Rights::Read, true));
    rules.push(rule("/dev", Rights::Device, true));
    rules.push(rule("/tmp", Rights::Full, true));
    rules.push(Rule {
        path: home.to_owned(),
        rights: Rights::Full,
        optional: false,
    });
    rules
}

impl Plan {
    /// The baseline and the role's own paths.
    pub fn for_role(config: &Landlock, home: &Path) -> Self {
        let mut rules = baseline(home);
        for (paths, rights) in [
            (&config.read, Rights::Read),
            (&config.write, Rights::Write),
            (&config.exec, Rights::Exec),
        ] {
            for path in paths {
                rules.push(Rule {
                    path: path.clone(),
                    rights,
                    optional: false,
                });
            }
        }
        Self { rules }
    }
}

/// The ACL paths that no rule reaches: an ACL that grants access the ceiling
/// would deny. Not an error (an ACL can be there on purpose, for a different
/// role's sake) but a thing to look at when a role "doesn't work".
pub fn unreachable<'a>(acl_paths: impl IntoIterator<Item = &'a str>, plan: &Plan) -> Vec<String> {
    acl_paths
        .into_iter()
        .filter(|acl| {
            let acl = Path::new(acl);
            !plan
                .rules
                .iter()
                .any(|rule| acl.starts_with(&rule.path) || rule.path.starts_with(acl))
        })
        .map(str::to_owned)
        .collect()
}

fn landlock_error(what: &str, err: impl std::fmt::Display) -> Error {
    Error::Sandbox(format!("landlock {what}: {err}"))
}

/// The ABI this kernel has, `0` for none. Asked of the kernel, not guessed
/// from its version.
pub fn abi() -> u32 {
    // SAFETY: the version query takes no pointer and changes nothing.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32, // LANDLOCK_CREATE_RULESET_VERSION
        )
    };
    u32::try_from(version).unwrap_or(0)
}

/// A ruleset, made and filled but not yet in force.
pub struct Prepared(RulesetCreated);

/// Makes the ruleset of `plan`: creates it and opens every path, which is the
/// step that needs the privilege to reach them. Fails if the kernel cannot
/// give the ABI asked for, or a path of the role is not there.
pub fn prepare(plan: &Plan) -> Result<Prepared> {
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(MIN_ABI))
        .map_err(|e| landlock_error("needs ABI 3 (kernel 6.2)", e))?
        .create()
        .map_err(|e| landlock_error("create", e))?;
    for rule in &plan.rules {
        let fd = match PathFd::new(&rule.path) {
            Ok(fd) => fd,
            Err(err) if rule.optional && !rule.path.exists() => {
                log::debug!(
                    "landlock: {} is not on this host: {err}",
                    rule.path.display()
                );
                continue;
            }
            Err(err) => {
                return Err(landlock_error(
                    &format!("path {}", rule.path.display()),
                    err,
                ));
            }
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rule.rights.access()))
            .map_err(|e| landlock_error(&format!("rule for {}", rule.path.display()), e))?;
    }
    Ok(Prepared(ruleset))
}

impl Prepared {
    /// Puts the ruleset in force on this process and its children, for good.
    /// Call it after `no_new_privs`, and only trust the answer that it is
    /// *fully* enforced.
    pub fn enforce(self) -> Result<()> {
        let status = self
            .0
            .restrict_self()
            .map_err(|e| landlock_error("restrict", e))?;
        match status.ruleset {
            RulesetStatus::FullyEnforced => Ok(()),
            other => Err(Error::Sandbox(format!(
                "landlock was {other:?}, not fully enforced"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> PathBuf {
        "/var/lib/ash/home/ash-abc".into()
    }

    fn rule_for<'a>(plan: &'a Plan, path: &str) -> Option<&'a Rule> {
        plan.rules.iter().find(|r| r.path == Path::new(path))
    }

    mod plan {
        use super::*;

        #[test]
        fn is_the_baseline_alone_for_a_role_that_adds_nothing() {
            let plan = Plan::for_role(&Landlock::default(), &home());
            for dir in ["/usr", "/bin", "/lib", "/lib64", "/nix/store"] {
                assert_eq!(rule_for(&plan, dir).unwrap().rights, Rights::Exec, "{dir}");
            }
            assert_eq!(rule_for(&plan, "/etc").unwrap().rights, Rights::Read);
            assert_eq!(rule_for(&plan, "/proc").unwrap().rights, Rights::Read);
            assert_eq!(rule_for(&plan, "/dev").unwrap().rights, Rights::Device);
            assert_eq!(rule_for(&plan, "/tmp").unwrap().rights, Rights::Full);
            assert_eq!(
                rule_for(&plan, "/var/lib/ash/home/ash-abc").unwrap().rights,
                Rights::Full
            );
        }

        #[test]
        fn the_baseline_leaves_out_what_a_shell_has_no_business_with() {
            let plan = Plan::for_role(&Landlock::default(), &home());
            for path in [
                "/", "/root", "/home", "/var", "/srv", "/opt", "/boot", "/sys", "/run", "/mnt",
                "/media",
            ] {
                assert!(rule_for(&plan, path).is_none(), "{path} is in the baseline");
            }
            // nothing is writable but the home and the private /tmp
            for rule in &plan.rules {
                let writes = matches!(rule.rights, Rights::Write | Rights::Full);
                let ours = rule.path == home() || rule.path == Path::new("/tmp");
                assert!(!writes || ours, "{} is writable", rule.path.display());
            }
        }

        #[test]
        fn takes_the_roles_paths_with_the_rights_of_their_list() {
            let config = Landlock {
                enabled: true,
                read: vec!["/srv/data".into()],
                write: vec!["/srv/projects".into()],
                exec: vec!["/opt/tool".into()],
            };
            let plan = Plan::for_role(&config, &home());
            assert_eq!(rule_for(&plan, "/srv/data").unwrap().rights, Rights::Read);
            assert_eq!(
                rule_for(&plan, "/srv/projects").unwrap().rights,
                Rights::Write
            );
            assert_eq!(rule_for(&plan, "/opt/tool").unwrap().rights, Rights::Exec);
        }

        #[test]
        fn only_the_roles_paths_must_exist() {
            let config = Landlock {
                enabled: true,
                read: vec!["/srv/data".into()],
                ..Landlock::default()
            };
            let plan = Plan::for_role(&config, &home());
            assert!(rule_for(&plan, "/lib32").unwrap().optional);
            assert!(!rule_for(&plan, "/srv/data").unwrap().optional);
            // the home is made before the session opens: it must be there
            assert!(
                !rule_for(&plan, "/var/lib/ash/home/ash-abc")
                    .unwrap()
                    .optional
            );
        }

        #[test]
        fn survives_the_trip_to_the_helper() {
            let plan = Plan::for_role(
                &Landlock {
                    enabled: true,
                    read: vec!["/srv/data".into()],
                    ..Landlock::default()
                },
                &home(),
            );
            let json = serde_json::to_string(&plan).unwrap();
            assert_eq!(serde_json::from_str::<Plan>(&json).unwrap(), plan);
        }
    }

    mod rights {
        use super::*;

        fn has(rights: Rights, access: AccessFs) -> bool {
            rights.access().contains(access)
        }

        #[test]
        fn read_reads_and_nothing_else() {
            assert!(has(Rights::Read, AccessFs::ReadFile) && has(Rights::Read, AccessFs::ReadDir));
            for no in [
                AccessFs::Execute,
                AccessFs::WriteFile,
                AccessFs::MakeReg,
                AccessFs::RemoveFile,
                AccessFs::Truncate,
            ] {
                assert!(!has(Rights::Read, no), "{no:?}");
            }
        }

        #[test]
        fn exec_executes_and_reads_but_does_not_write() {
            assert!(has(Rights::Exec, AccessFs::Execute) && has(Rights::Exec, AccessFs::ReadFile));
            assert!(
                !has(Rights::Exec, AccessFs::WriteFile) && !has(Rights::Exec, AccessFs::MakeReg)
            );
        }

        #[test]
        fn write_writes_creates_removes_and_truncates_but_does_not_execute() {
            for yes in [
                AccessFs::WriteFile,
                AccessFs::MakeReg,
                AccessFs::MakeDir,
                AccessFs::RemoveFile,
                AccessFs::RemoveDir,
                AccessFs::Truncate,
                AccessFs::Refer,
                AccessFs::ReadFile,
            ] {
                assert!(has(Rights::Write, yes), "{yes:?}");
            }
            assert!(
                !has(Rights::Write, AccessFs::Execute),
                "a writable place is not an executable one"
            );
        }

        #[test]
        fn full_is_everything_the_abi_handles() {
            assert_eq!(Rights::Full.access(), AccessFs::from_all(MIN_ABI));
        }

        #[test]
        fn device_writes_to_what_is_there_and_makes_no_new_nodes() {
            for yes in [AccessFs::ReadFile, AccessFs::WriteFile, AccessFs::Truncate] {
                assert!(has(Rights::Device, yes), "{yes:?}");
            }
            for no in [
                AccessFs::MakeChar,
                AccessFs::MakeBlock,
                AccessFs::MakeReg,
                AccessFs::RemoveFile,
                AccessFs::Execute,
            ] {
                assert!(!has(Rights::Device, no), "{no:?}");
            }
        }
    }

    mod unreachable_acls {
        use super::*;

        fn plan() -> Plan {
            Plan::for_role(
                &Landlock {
                    enabled: true,
                    read: vec!["/srv/data".into()],
                    ..Landlock::default()
                },
                &home(),
            )
        }

        #[test]
        fn an_acl_under_a_rule_is_reachable() {
            assert!(
                unreachable(
                    ["/srv/data", "/srv/data/sub/x", "/etc/ash", "/tmp/x"],
                    &plan()
                )
                .is_empty()
            );
        }

        #[test]
        fn an_acl_above_a_rule_is_partly_reachable_and_not_reported() {
            assert!(unreachable(["/srv"], &plan()).is_empty());
        }

        #[test]
        fn an_acl_the_ceiling_would_deny_is_reported() {
            assert_eq!(
                unreachable(["/srv/other", "/var/log", "/srv/data"], &plan()),
                ["/srv/other", "/var/log"]
            );
        }

        #[test]
        fn a_neighbour_with_the_same_prefix_is_not_a_child() {
            // /srv/database is not under /srv/data
            assert_eq!(unreachable(["/srv/database"], &plan()), ["/srv/database"]);
        }
    }

    /// What the kernel does with it. This host's kernel may have no Landlock
    /// (the dev container does not): then the point is that a session is
    /// *refused*, never run without. Where there is Landlock, it is enforced
    /// for real, in a child.
    mod kernel {
        use super::*;

        #[test]
        fn without_landlock_the_ruleset_is_refused_not_skipped() {
            if abi() >= 3 {
                return;
            }
            let plan = Plan::for_role(&Landlock::default(), &home());
            let error = prepare(&plan)
                .err()
                .expect("no ruleset without Landlock")
                .to_string();
            assert!(error.contains("landlock"), "{error}");
        }

        #[test]
        fn with_landlock_a_path_outside_the_rules_is_denied_and_one_inside_is_not() {
            if abi() < 3 {
                eprintln!("skipped: this kernel has no Landlock ABI 3");
                return;
            }
            use nix::sys::wait::{WaitStatus, waitpid};
            use nix::unistd::{ForkResult, fork};

            let inside = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(inside.path().join("f"), "x").unwrap();
            std::fs::write(outside.path().join("f"), "x").unwrap();
            let plan = Plan {
                rules: vec![
                    Rule {
                        path: inside.path().to_owned(),
                        rights: Rights::Read,
                        optional: false,
                    },
                    Rule {
                        path: "/usr".into(),
                        rights: Rights::Exec,
                        optional: true,
                    },
                    Rule {
                        path: "/lib".into(),
                        rights: Rights::Exec,
                        optional: true,
                    },
                ],
            };
            let (inside_file, outside_file) = (inside.path().join("f"), outside.path().join("f"));
            // SAFETY: the child only uses std file calls and `_exit`.
            match unsafe { fork() }.unwrap() {
                ForkResult::Child => {
                    let code = (|| {
                        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
                        prepare(&plan).and_then(Prepared::enforce).map_err(|_| 10)?;
                        std::fs::read(&inside_file).map_err(|_| 11)?;
                        match std::fs::read(&outside_file) {
                            Err(e) if e.raw_os_error() == Some(libc::EACCES) => {}
                            _ => return Err(12),
                        }
                        // read-only: not even a write inside
                        if std::fs::write(&inside_file, "y").is_ok() {
                            return Err(13);
                        }
                        Ok(())
                    })();
                    unsafe { libc::_exit(code.err().unwrap_or(0)) };
                }
                ForkResult::Parent { child } => {
                    assert_eq!(waitpid(child, None).unwrap(), WaitStatus::Exited(child, 0));
                }
            }
        }
    }
}
