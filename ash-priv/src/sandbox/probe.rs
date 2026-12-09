//! What the host can do, asked at start.
//!
//! `ash-priv` **refuses to start** on a host that lacks a layer every role gets
//! (Landlock ABI 3, seccomp, mount and PID namespaces): a sandbox that is
//! there on some hosts and not on others is not one, and there is no degraded
//! mode. What it found is logged, so an operator knows what the host gives.

use super::landlock;
use crate::{Error, Result};

/// What a host provides.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Host {
    /// `0`: none.
    pub landlock_abi: u32,
    /// `SECCOMP_RET_KILL_PROCESS` is known to the kernel (4.14+).
    pub seccomp: bool,
    /// A mount and a PID namespace can be made, and a mount made in one.
    pub namespaces: bool,
}

impl Host {
    /// What is missing, as an operator reads it. Empty when all is there.
    pub fn missing(&self) -> Vec<String> {
        self.missing_except(false)
    }

    /// The same, with Landlock not counted if the operator said it may be
    /// missing (`--allow-missing-landlock`).
    fn missing_except(&self, landlock_may_be_missing: bool) -> Vec<String> {
        let mut missing = vec![];
        if !landlock_may_be_missing && self.landlock_abi < landlock::MIN_ABI_NUMBER {
            missing.push(format!(
                "Landlock ABI {} or newer (kernel 6.2+, built in and listed in `lsm=`), this host has {}",
                landlock::MIN_ABI_NUMBER,
                self.landlock_abi
            ));
        }
        if !self.seccomp {
            missing.push("seccomp filters with SECCOMP_RET_KILL_PROCESS (kernel 4.14+)".to_owned());
        }
        if !self.namespaces {
            missing.push(
                "mount and PID namespaces (a container needs to be privileged, and its seccomp profile must allow unshare and mount)"
                    .to_owned(),
            );
        }
        missing
    }

    /// The layers, for the start-up log.
    pub fn describe(&self) -> String {
        format!(
            "landlock abi {}, seccomp {}, namespaces {}",
            self.landlock_abi,
            if self.seccomp { "yes" } else { "no" },
            if self.namespaces { "yes" } else { "no" },
        )
    }
}

/// Asks the kernel. Making a namespace needs privilege, so the question is put
/// to a child that is thrown away.
pub fn host() -> Host {
    Host {
        landlock_abi: landlock::abi(),
        seccomp: seccomp_kills(),
        namespaces: namespaces_work(),
    }
}

/// Refuses a host that lacks a baseline layer.
pub fn require(host: &Host) -> Result<()> {
    require_except(host, false)
}

/// Like [`require`], for an operator who has said Landlock may be missing. That
/// is **not** a degraded mode: a session of a role that has Landlock on still
/// fails (the helper demands the ABI and refuses the session), only a role that
/// opted out of it runs. The only layer that can be waived, because it is the
/// one some kernels (a VM's, a container host's) are built without.
pub fn require_except(host: &Host, landlock_may_be_missing: bool) -> Result<()> {
    let missing = host.missing_except(landlock_may_be_missing);
    if missing.is_empty() {
        return Ok(());
    }
    Err(Error::Sandbox(format!(
        "this host cannot sandbox sessions, it needs: {}",
        missing.join("; ")
    )))
}

fn seccomp_kills() -> bool {
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
    let action: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
    // SAFETY: `seccomp(2)` reads the action from the pointer, changes nothing.
    unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &action) == 0 }
}

/// Makes the namespaces and a mount in a child, which then exits.
fn namespaces_work() -> bool {
    use nix::{
        mount::{MsFlags, mount},
        sched::{CloneFlags, unshare},
        sys::wait::{WaitStatus, waitpid},
        unistd::{ForkResult, fork},
    };

    // SAFETY: the child only makes syscalls and ends with `_exit`.
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            let ok = unshare(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID).is_ok()
                && mount(
                    None::<&str>,
                    "/",
                    None::<&str>,
                    MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                    None::<&str>,
                )
                .is_ok();
            unsafe { libc::_exit(if ok { 0 } else { 1 }) }
        }
        Ok(ForkResult::Parent { child }) => {
            matches!(waitpid(child, None), Ok(WaitStatus::Exited(_, 0)))
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Host {
        Host {
            landlock_abi: 4,
            seccomp: true,
            namespaces: true,
        }
    }

    #[test]
    fn a_host_with_everything_is_accepted() {
        assert!(all().missing().is_empty());
        require(&all()).unwrap();
    }

    #[test]
    fn each_missing_layer_refuses_the_host_and_is_named() {
        for (host, word) in [
            (
                Host {
                    landlock_abi: 0,
                    ..all()
                },
                "Landlock",
            ),
            (
                Host {
                    landlock_abi: 2,
                    ..all()
                },
                "Landlock",
            ),
            (
                Host {
                    seccomp: false,
                    ..all()
                },
                "seccomp",
            ),
            (
                Host {
                    namespaces: false,
                    ..all()
                },
                "namespaces",
            ),
        ] {
            let error = require(&host).unwrap_err().to_string();
            assert!(
                error.contains(word) && error.contains("cannot sandbox"),
                "{error}"
            );
        }
    }

    #[test]
    fn landlock_alone_can_be_waived_and_nothing_else() {
        let none = Host {
            landlock_abi: 0,
            seccomp: true,
            namespaces: true,
        };
        assert!(require(&none).is_err());
        require_except(&none, true).unwrap();
        for host in [
            Host {
                seccomp: false,
                ..none.clone()
            },
            Host {
                namespaces: false,
                ..none.clone()
            },
        ] {
            assert!(require_except(&host, true).is_err(), "{host:?}");
        }
    }

    #[test]
    fn everything_missing_is_reported_at_once() {
        let host = Host {
            landlock_abi: 0,
            seccomp: false,
            namespaces: false,
        };
        assert_eq!(host.missing().len(), 3);
    }

    #[test]
    fn abi_three_is_enough_and_newer_is_fine() {
        for abi in [3, 4, 7] {
            assert!(
                Host {
                    landlock_abi: abi,
                    ..all()
                }
                .missing()
                .is_empty(),
                "{abi}"
            );
        }
    }

    #[test]
    fn the_description_says_what_there_is() {
        assert_eq!(
            all().describe(),
            "landlock abi 4, seccomp yes, namespaces yes"
        );
    }

    #[test]
    fn this_host_answers_without_crashing() {
        // whatever it can do: the question itself must be safe to ask
        let host = host();
        assert_eq!(host.missing().is_empty(), require(&host).is_ok());
    }
}
