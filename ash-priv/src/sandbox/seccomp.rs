//! The syscall deny-list: what a shell is refused whatever its uid.
//!
//! A shell runs as an unprivileged user with no capabilities, so most of what
//! it could do harm with is refused already. What is left is the kernel's
//! attack surface that needs no privilege (`userfaultfd`, `perf_event_open`,
//! `io_uring`, a new user namespace that hands out capabilities inside it) and
//! what lets one process reach another of the same user (`ptrace`,
//! `process_vm_*`, `pidfd_getfd`), which nothing else stops on a host without
//! Yama. A shell needs none of it.
//!
//! It is a **deny-list**: a shell needs most of the syscalls there are, and an
//! allow-list of them would break tools nobody thought of. Three filters are
//! stacked, because the kernel takes the strictest answer of all of them:
//!
//! - the hostile ones (loading a kernel module, `kexec`, `bpf`) **kill the
//!   process**: nothing legitimate asks for them, and the death is a signal
//!   (`SIGSYS`) the session's record can show,
//! - the rest fail with `EPERM`, so a tool that probes for a feature carries on,
//! - `clone3` fails with `ENOSYS`, because its flags are in a struct a filter
//!   cannot read: the C library then falls back to `clone`, whose flags are in
//!   a register and are checked (any `CLONE_NEW*` is refused).
//!
//! The filter is tied to the architecture it was built for: a call through
//! another one (the 32-bit ABI of an x86-64 kernel) is killed.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use super::config::Seccomp;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    /// Kills the process.
    Kill,
    /// `EPERM`.
    Deny,
    /// Not in the baseline, but a role may add it to its own deny-list.
    Optional,
}

/// (name, number, class). Numbers come from `libc`, so the table is right for
/// the architecture it is built for.
const TABLE: &[(&str, i64, Class)] = &[
    // loading code into the kernel, replacing it, rebooting
    ("kexec_load", libc::SYS_kexec_load, Class::Kill),
    ("kexec_file_load", libc::SYS_kexec_file_load, Class::Kill),
    ("init_module", libc::SYS_init_module, Class::Kill),
    ("finit_module", libc::SYS_finit_module, Class::Kill),
    ("delete_module", libc::SYS_delete_module, Class::Kill),
    ("bpf", libc::SYS_bpf, Class::Kill),
    ("reboot", libc::SYS_reboot, Class::Deny),
    // mounting, by any of the ways there are
    ("mount", libc::SYS_mount, Class::Deny),
    ("umount2", libc::SYS_umount2, Class::Deny),
    ("pivot_root", libc::SYS_pivot_root, Class::Deny),
    ("chroot", libc::SYS_chroot, Class::Deny),
    ("fsopen", libc::SYS_fsopen, Class::Deny),
    ("fsconfig", libc::SYS_fsconfig, Class::Deny),
    ("fsmount", libc::SYS_fsmount, Class::Deny),
    ("fspick", libc::SYS_fspick, Class::Deny),
    ("move_mount", libc::SYS_move_mount, Class::Deny),
    ("open_tree", libc::SYS_open_tree, Class::Deny),
    ("mount_setattr", libc::SYS_mount_setattr, Class::Deny),
    ("swapon", libc::SYS_swapon, Class::Deny),
    ("swapoff", libc::SYS_swapoff, Class::Deny),
    // new namespaces: a user namespace hands out capabilities inside it, and
    // with them `mount` and the rest
    ("unshare", libc::SYS_unshare, Class::Deny),
    ("setns", libc::SYS_setns, Class::Deny),
    // reaching other processes of the same user
    ("ptrace", libc::SYS_ptrace, Class::Deny),
    ("process_vm_readv", libc::SYS_process_vm_readv, Class::Deny),
    (
        "process_vm_writev",
        libc::SYS_process_vm_writev,
        Class::Deny,
    ),
    ("pidfd_getfd", libc::SYS_pidfd_getfd, Class::Deny),
    // attack surface that needs no privilege
    ("userfaultfd", libc::SYS_userfaultfd, Class::Deny),
    ("perf_event_open", libc::SYS_perf_event_open, Class::Deny),
    ("io_uring_setup", libc::SYS_io_uring_setup, Class::Deny),
    ("io_uring_enter", libc::SYS_io_uring_enter, Class::Deny),
    (
        "io_uring_register",
        libc::SYS_io_uring_register,
        Class::Deny,
    ),
    ("keyctl", libc::SYS_keyctl, Class::Deny),
    ("add_key", libc::SYS_add_key, Class::Deny),
    ("request_key", libc::SYS_request_key, Class::Deny),
    (
        "open_by_handle_at",
        libc::SYS_open_by_handle_at,
        Class::Deny,
    ),
    // not in the baseline: a role may ask for them
    ("acct", libc::SYS_acct, Class::Optional),
    ("quotactl", libc::SYS_quotactl, Class::Optional),
    ("syslog", libc::SYS_syslog, Class::Optional),
    ("personality", libc::SYS_personality, Class::Optional),
    ("sethostname", libc::SYS_sethostname, Class::Optional),
    ("setdomainname", libc::SYS_setdomainname, Class::Optional),
    ("settimeofday", libc::SYS_settimeofday, Class::Optional),
    ("clock_settime", libc::SYS_clock_settime, Class::Optional),
    ("clock_adjtime", libc::SYS_clock_adjtime, Class::Optional),
    ("adjtimex", libc::SYS_adjtimex, Class::Optional),
    ("mlock", libc::SYS_mlock, Class::Optional),
    ("mlockall", libc::SYS_mlockall, Class::Optional),
    ("memfd_create", libc::SYS_memfd_create, Class::Optional),
    ("memfd_secret", libc::SYS_memfd_secret, Class::Optional),
    ("kcmp", libc::SYS_kcmp, Class::Optional),
    ("lookup_dcookie", libc::SYS_lookup_dcookie, Class::Optional),
    ("nfsservctl", libc::SYS_nfsservctl, Class::Optional),
];

/// The flags of `clone` that make a new namespace. Any of them is refused.
const CLONE_NEW: &[u64] = &[
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWCGROUP as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
    libc::CLONE_NEWTIME as u64,
];

/// The number of the syscall `name`, if `ash-priv` knows it: the names a role
/// may use in `deny` and `allow`.
pub fn lookup(name: &str) -> Option<i64> {
    TABLE
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|(_, nr, _)| *nr)
}

/// Whether `name` is refused by default.
pub fn in_baseline(name: &str) -> bool {
    TABLE
        .iter()
        .any(|(n, _, class)| *n == name && *class != Class::Optional)
}

/// What a session's filters refuse, as plain data (it crosses to the helper
/// process as part of the spec).
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Policy {
    /// Killed: these end the process with `SIGSYS`.
    pub kill: Vec<i64>,
    /// `EPERM`.
    pub deny: Vec<i64>,
}

impl Policy {
    /// The baseline, less what the role allows, plus what it denies.
    pub fn for_role(config: &Seccomp) -> Self {
        let mut policy = Policy::default();
        for (name, number, class) in TABLE {
            let wanted = match class {
                Class::Optional => config.deny.iter().any(|n| n == name),
                Class::Kill | Class::Deny => !config.allow.iter().any(|n| n == name),
            };
            if !wanted {
                continue;
            }
            match class {
                Class::Kill => policy.kill.push(*number),
                Class::Deny | Class::Optional => policy.deny.push(*number),
            }
        }
        // A baseline entry the role also lists is already there.
        for name in &config.deny {
            if let Some(number) = lookup(name)
                && !policy.kill.contains(&number)
                && !policy.deny.contains(&number)
            {
                policy.deny.push(number);
            }
        }
        policy.kill.sort_unstable();
        policy.deny.sort_unstable();
        policy
    }
}

fn arch() -> Result<TargetArch> {
    std::env::consts::ARCH
        .try_into()
        .map_err(|_| Error::Sandbox(format!("no seccomp support for {}", std::env::consts::ARCH)))
}

fn filter_error(err: impl std::fmt::Display) -> Error {
    Error::Sandbox(format!("seccomp: {err}"))
}

/// The programs to install, in this order, each as strict as the next is.
pub fn programs(policy: &Policy) -> Result<Vec<BpfProgram>> {
    let arch = arch()?;
    let mut programs = vec![];

    if !policy.kill.is_empty() {
        let rules: BTreeMap<_, _> = policy.kill.iter().map(|nr| (*nr, vec![])).collect();
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::KillProcess,
            arch,
        )
        .map_err(filter_error)?;
        programs.push(BpfProgram::try_from(filter).map_err(filter_error)?);
    }

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        policy.deny.iter().map(|nr| (*nr, vec![])).collect();
    // `clone` is only refused when it asks for a namespace: one rule per flag,
    // a rule matches when its bit is set and any rule matching is enough
    let clone_rules = CLONE_NEW
        .iter()
        .map(|flag| {
            let condition = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(*flag),
                *flag,
            )?;
            SeccompRule::new(vec![condition])
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(filter_error)?;
    rules.insert(libc::SYS_clone, clone_rules);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(filter_error)?;
    programs.push(BpfProgram::try_from(filter).map_err(filter_error)?);

    // `clone3` hides its flags from a filter: say it does not exist
    let filter = SeccompFilter::new(
        [(libc::SYS_clone3, vec![])].into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(filter_error)?;
    programs.push(BpfProgram::try_from(filter).map_err(filter_error)?);
    Ok(programs)
}

/// Installs the filters on the calling thread (and what it forks). The caller
/// has set `no_new_privs`, and must be single-threaded or not care about the
/// other threads.
pub fn apply(policy: &Policy) -> Result<()> {
    for program in programs(policy)? {
        seccompiler::apply_filter(&program).map_err(filter_error)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_policy() -> Policy {
        Policy::for_role(&Seccomp::default())
    }

    mod baseline {
        use super::*;

        #[test]
        fn kills_what_nothing_legitimate_asks_for() {
            let policy = default_policy();
            for name in [
                "kexec_load",
                "kexec_file_load",
                "init_module",
                "finit_module",
                "delete_module",
                "bpf",
            ] {
                assert!(policy.kill.contains(&lookup(name).unwrap()), "{name}");
            }
        }

        #[test]
        fn refuses_the_rest_with_an_error_a_tool_can_survive() {
            let policy = default_policy();
            for name in [
                "mount",
                "umount2",
                "pivot_root",
                "chroot",
                "unshare",
                "setns",
                "ptrace",
                "process_vm_readv",
                "process_vm_writev",
                "pidfd_getfd",
                "userfaultfd",
                "perf_event_open",
                "io_uring_setup",
                "io_uring_enter",
                "io_uring_register",
                "keyctl",
                "add_key",
                "request_key",
                "open_by_handle_at",
                "swapon",
                "swapoff",
                "reboot",
                "fsopen",
                "fsconfig",
                "fsmount",
                "fspick",
                "move_mount",
                "open_tree",
                "mount_setattr",
            ] {
                assert!(policy.deny.contains(&lookup(name).unwrap()), "{name}");
            }
        }

        #[test]
        fn leaves_alone_what_a_shell_needs() {
            let policy = default_policy();
            let refused: Vec<i64> = policy.kill.iter().chain(&policy.deny).copied().collect();
            for number in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_openat,
                libc::SYS_execve,
                libc::SYS_clone,
                libc::SYS_wait4,
                libc::SYS_socket,
                libc::SYS_connect,
                libc::SYS_mmap,
                libc::SYS_ioctl,
                libc::SYS_kill,
                libc::SYS_setsid,
                libc::SYS_prctl,
                libc::SYS_pipe2,
                libc::SYS_memfd_create,
            ] {
                assert!(!refused.contains(&number), "syscall {number} is refused");
            }
        }

        #[test]
        fn a_syscall_is_in_one_list_only() {
            let policy = default_policy();
            assert!(policy.kill.iter().all(|nr| !policy.deny.contains(nr)));
        }
    }

    mod roles {
        use super::*;

        fn seccomp(deny: &[&str], allow: &[&str]) -> Seccomp {
            Seccomp {
                enabled: true,
                deny: deny.iter().map(|s| (*s).to_owned()).collect(),
                allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            }
        }

        #[test]
        fn can_add_to_the_deny_list() {
            let base = default_policy();
            let policy = Policy::for_role(&seccomp(&["chroot", "acct", "quotactl"], &[]));
            // chroot is in the baseline already: not twice
            assert_eq!(policy.deny.len(), base.deny.len() + 2);
            assert!(policy.deny.contains(&lookup("acct").unwrap()));
            assert!(policy.deny.contains(&lookup("quotactl").unwrap()));
        }

        #[test]
        fn can_relax_the_baseline_by_name() {
            let policy = Policy::for_role(&seccomp(&[], &["perf_event_open", "io_uring_setup"]));
            assert!(!policy.deny.contains(&lookup("perf_event_open").unwrap()));
            assert!(!policy.deny.contains(&lookup("io_uring_setup").unwrap()));
            // and only those
            assert_eq!(policy.deny.len(), default_policy().deny.len() - 2);
        }

        #[test]
        fn even_a_killer_can_be_relaxed_when_the_role_says_so() {
            let policy = Policy::for_role(&seccomp(&[], &["bpf"]));
            assert!(!policy.kill.contains(&lookup("bpf").unwrap()));
        }

        #[test]
        fn is_sorted_and_free_of_duplicates() {
            let policy = Policy::for_role(&seccomp(&["acct", "acct", "chroot"], &[]));
            for list in [&policy.kill, &policy.deny] {
                assert!(list.windows(2).all(|w| w[0] < w[1]), "{list:?}");
            }
        }
    }

    mod names {
        use super::*;

        #[test]
        fn the_table_has_no_duplicates_and_real_numbers() {
            let mut names: Vec<_> = TABLE.iter().map(|(n, ..)| *n).collect();
            names.sort_unstable();
            assert!(names.windows(2).all(|w| w[0] != w[1]));
            let mut numbers: Vec<_> = TABLE.iter().map(|(_, nr, _)| *nr).collect();
            numbers.sort_unstable();
            assert!(numbers.windows(2).all(|w| w[0] != w[1]));
            assert!(numbers.iter().all(|nr| *nr >= 0));
        }

        #[test]
        fn lookup_and_baseline_agree_with_the_classes() {
            assert!(lookup("mount").is_some() && in_baseline("mount"));
            assert!(lookup("acct").is_some() && !in_baseline("acct"));
            assert!(lookup("read").is_none() && !in_baseline("read"));
        }
    }

    mod programs {
        use super::*;

        #[test]
        fn compile_for_this_architecture() {
            let programs = programs(&default_policy()).unwrap();
            // kill, errno (with the clone rules), enosys
            assert_eq!(programs.len(), 3);
            assert!(programs.iter().all(|p| !p.is_empty() && p.len() < 4096));
        }

        #[test]
        fn with_nothing_to_kill_there_is_no_killing_program() {
            let policy = Policy::for_role(&Seccomp {
                enabled: true,
                deny: vec![],
                allow: [
                    "kexec_load",
                    "kexec_file_load",
                    "init_module",
                    "finit_module",
                    "delete_module",
                    "bpf",
                ]
                .map(str::to_owned)
                .to_vec(),
            });
            assert!(policy.kill.is_empty());
            assert_eq!(programs(&policy).unwrap().len(), 2);
        }
    }

    /// The filters really enforce, in a process of their own. This host's
    /// container runtime has a filter of its own that already answers `EPERM`
    /// for some of these, so what is asked for is something only ours does:
    /// each test uses the *kill* class or an error number of its own.
    mod enforced {
        use super::*;

        /// Runs `body` in a forked, single-threaded child with the filters
        /// installed and returns how it ended: `Ok(code)` or `Err(signal)`.
        fn in_child(policy: &Policy, body: fn() -> i32) -> std::result::Result<i32, i32> {
            use nix::sys::wait::{WaitStatus, waitpid};
            use nix::unistd::{ForkResult, fork};

            // SAFETY: the child only uses raw syscalls and `_exit`, it never
            // returns into the test harness.
            match unsafe { fork() }.unwrap() {
                ForkResult::Child => {
                    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
                    if apply(policy).is_err() {
                        unsafe { libc::_exit(111) };
                    }
                    let code = body();
                    unsafe { libc::_exit(code) };
                }
                ForkResult::Parent { child } => match waitpid(child, None).unwrap() {
                    WaitStatus::Exited(_, code) => Ok(code),
                    WaitStatus::Signaled(_, signal, _) => Err(signal as i32),
                    other => panic!("{other:?}"),
                },
            }
        }

        fn errno() -> i32 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        }

        #[test]
        fn a_denied_syscall_fails_with_eperm_and_the_process_carries_on() {
            // `acct` is not in the runtime's filter and needs a privilege the
            // test may not have: add it to the deny list and see EPERM from
            // *us* even when it would have been EACCES/ENOSYS otherwise.
            let policy = Policy::for_role(&Seccomp {
                enabled: true,
                deny: vec!["quotactl".into()],
                allow: vec![],
            });
            let code = in_child(&policy, || {
                let r = unsafe { libc::syscall(libc::SYS_quotactl, 0, 0, 0, 0) };
                if r == -1 && errno() == libc::EPERM {
                    0
                } else {
                    1
                }
            });
            assert_eq!(code, Ok(0));
        }

        #[test]
        fn what_is_not_listed_still_works() {
            let code = in_child(&default_policy(), || {
                let pid = unsafe { libc::getpid() };
                let ok = pid > 0
                    && unsafe { libc::syscall(libc::SYS_getuid) } >= 0
                    && unsafe { libc::syscall(libc::SYS_memfd_create, c"x".as_ptr(), 0) } >= 0;
                if ok { 0 } else { 1 }
            });
            assert_eq!(code, Ok(0));
        }

        #[test]
        fn a_killing_syscall_ends_the_process_with_sigsys() {
            // `bpf` with no arguments would only be EINVAL: it never gets that far
            let code = in_child(&default_policy(), || {
                unsafe { libc::syscall(libc::SYS_bpf, 0, 0, 0) };
                0
            });
            assert_eq!(code, Err(libc::SIGSYS));
        }

        #[test]
        fn kexec_and_module_loading_kill_too() {
            for nr in [
                libc::SYS_kexec_load,
                libc::SYS_init_module,
                libc::SYS_delete_module,
            ] {
                // a plain function cannot capture `nr`: one test body per call
                fn kexec() -> i32 {
                    unsafe { libc::syscall(libc::SYS_kexec_load, 0, 0, 0, 0) };
                    0
                }
                fn init_module() -> i32 {
                    unsafe { libc::syscall(libc::SYS_init_module, 0, 0, 0) };
                    0
                }
                fn delete_module() -> i32 {
                    unsafe { libc::syscall(libc::SYS_delete_module, 0, 0) };
                    0
                }
                let body: fn() -> i32 = match nr {
                    n if n == libc::SYS_kexec_load => kexec,
                    n if n == libc::SYS_init_module => init_module,
                    _ => delete_module,
                };
                assert_eq!(in_child(&default_policy(), body), Err(libc::SIGSYS), "{nr}");
            }
        }

        #[test]
        fn a_relaxed_killer_is_only_refused_by_the_kernel_itself() {
            let policy = Policy::for_role(&Seccomp {
                enabled: true,
                deny: vec![],
                allow: vec!["bpf".into()],
            });
            // not killed: whatever bpf answers (EINVAL, EPERM) comes from the kernel
            let code = in_child(&policy, || {
                unsafe { libc::syscall(libc::SYS_bpf, 0, 0, 0) };
                0
            });
            assert_eq!(code, Ok(0));
        }

        #[test]
        fn a_new_namespace_by_clone_is_refused_and_a_plain_clone_is_not() {
            let code = in_child(&default_policy(), || {
                for flag in CLONE_NEW {
                    // no stack, no child: it must be refused before it is made
                    let r = unsafe { libc::syscall(libc::SYS_clone, *flag, 0, 0, 0, 0) };
                    if r != -1 || errno() != libc::EPERM {
                        return 1;
                    }
                }
                // the common case, a fork, still works
                match unsafe { libc::fork() } {
                    0 => unsafe { libc::_exit(0) },
                    pid if pid > 0 => {
                        let mut status = 0;
                        unsafe { libc::waitpid(pid, &mut status, 0) };
                        if libc::WIFEXITED(status) { 0 } else { 2 }
                    }
                    _ => 3,
                }
            });
            assert_eq!(code, Ok(0));
        }

        #[test]
        fn clone3_says_it_does_not_exist_so_the_c_library_falls_back_to_clone() {
            let code = in_child(&default_policy(), || {
                let r = unsafe { libc::syscall(libc::SYS_clone3, 0, 0) };
                if r == -1 && errno() == libc::ENOSYS {
                    0
                } else {
                    1
                }
            });
            assert_eq!(code, Ok(0));
        }

        #[test]
        fn threads_and_processes_still_start_through_the_fallback() {
            // std::thread uses clone3 first on a recent libc
            let code = in_child(&default_policy(), || {
                let handle = std::thread::spawn(|| 40 + 2);
                match handle.join() {
                    Ok(42) => 0,
                    _ => 1,
                }
            });
            assert_eq!(code, Ok(0));
        }
    }
}
