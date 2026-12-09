//! What a shell is boxed in with, beyond its Unix user, ACLs, cgroup and
//! network policy: a file system ceiling (Landlock), a syscall deny-list
//! (seccomp), private `/tmp` and `/proc` (mount and PID namespaces) and an
//! optional disk quota.
//!
//! Every layer but the quota is on for every role, and `ash-priv` refuses to
//! start on a host that cannot provide them (see [`probe`]): there is no
//! "degrade" mode, because a sandbox that is sometimes there is not one.
//!
//! The layers are applied by a helper process, not by the code that forks the
//! shell: see [`init`].

pub mod config;
pub mod init;
pub mod landlock;
pub mod probe;
pub mod quota;
pub mod seccomp;

use std::path::PathBuf;

pub use config::SandboxConfig;
use serde::{Deserialize, Serialize};

/// Which namespaces the shell gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Namespaces {
    /// A mount namespace with a private `/tmp`.
    pub mount: bool,
    /// A PID namespace with a private `/proc`. Needs `mount`.
    pub pid: bool,
    /// Size of the private `/tmp`, in bytes.
    pub tmp_bytes: u64,
    /// **Tests only**, `ash-priv` never sets it: keep the process shape of the
    /// namespaces (the outer helper, PID 1, the shell) but skip the `unshare`
    /// and `mount` syscalls, so the process chain can be tested on a host
    /// that may not make namespaces.
    #[serde(default)]
    pub shape_only: bool,
}

/// The layers of one session, decided by the role and the host. `None` is a
/// layer the role opted out of.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Layers {
    pub namespaces: Namespaces,
    pub landlock: Option<landlock::Plan>,
    pub seccomp: Option<seccomp::Policy>,
}

impl Layers {
    /// What the role asks for, for a user whose home is `home`.
    pub fn for_role(config: &SandboxConfig, home: &std::path::Path) -> Self {
        Self {
            namespaces: Namespaces {
                mount: config.isolation.mount_namespace,
                pid: config.isolation.pid_namespace,
                tmp_bytes: config.isolation.tmp_size.bytes(),
                shape_only: false,
            },
            landlock: config
                .landlock
                .enabled
                .then(|| landlock::Plan::for_role(&config.landlock, home)),
            seccomp: config
                .seccomp
                .enabled
                .then(|| seccomp::Policy::for_role(&config.seccomp)),
        }
    }

    /// No layer at all. For tests of what is around the sandbox.
    pub fn none() -> Self {
        Self {
            namespaces: Namespaces {
                mount: false,
                pid: false,
                tmp_bytes: 0,
                shape_only: false,
            },
            landlock: None,
            seccomp: None,
        }
    }

    /// The layers as they go in the audit record of the session, e.g.
    /// `landlock:abi3,seccomp,mntns,pidns`, and then what this role does
    /// **not** have (`landlock:off`) or has relaxed (`allow:perf_event_open`).
    /// A quota is added by the caller, it is not a part of the helper's work.
    pub fn summary(&self, landlock_abi: u32, config: &SandboxConfig) -> String {
        let mut layers = vec![];
        if self.landlock.is_some() {
            layers.push(format!("landlock:abi{landlock_abi}"));
        }
        if self.seccomp.is_some() {
            layers.push("seccomp".to_owned());
        }
        if self.namespaces.mount {
            layers.push("mntns".to_owned());
        }
        if self.namespaces.pid {
            layers.push("pidns".to_owned());
        }
        layers.extend(config.deviations());
        layers.join(",")
    }
}

/// Everything the helper needs to do its work, handed over once through a
/// file descriptor. Plain data: the helper decides nothing.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Spec {
    pub shell: PathBuf,
    pub home: PathBuf,
    /// What the shell's environment is, in full.
    pub env: Vec<(String, String)>,
    /// The ids to become. `None` only in tests: the shell stays the current user.
    pub switch: Option<(u32, u32)>,
    pub layers: Layers,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> PathBuf {
        "/var/lib/ash/home/ash-abc".into()
    }

    fn config(text: &str) -> SandboxConfig {
        let config: SandboxConfig = toml::from_str(text).unwrap();
        config.validate().unwrap();
        config
    }

    #[test]
    fn a_role_that_says_nothing_gets_every_layer() {
        let config = SandboxConfig::default();
        let layers = Layers::for_role(&config, &home());
        assert!(layers.landlock.is_some() && layers.seccomp.is_some());
        assert!(layers.namespaces.mount && layers.namespaces.pid);
        assert_eq!(layers.namespaces.tmp_bytes, 64 * 1024 * 1024);
        assert_eq!(
            layers.summary(3, &config),
            "landlock:abi3,seccomp,mntns,pidns"
        );
    }

    #[test]
    fn an_opt_out_leaves_the_layer_out_and_says_so() {
        let config = config("[landlock]\nenabled = false\n[isolation]\npid_namespace = false\n");
        let layers = Layers::for_role(&config, &home());
        assert!(layers.landlock.is_none() && layers.seccomp.is_some());
        assert!(layers.namespaces.mount && !layers.namespaces.pid);
        assert_eq!(
            layers.summary(4, &config),
            "seccomp,mntns,landlock:off,pidns:off"
        );
    }

    #[test]
    fn a_relaxation_is_in_the_summary() {
        let config = config("[seccomp]\nallow = [\"perf_event_open\"]\n");
        let layers = Layers::for_role(&config, &home());
        assert_eq!(
            layers.summary(3, &config),
            "landlock:abi3,seccomp,mntns,pidns,allow:perf_event_open"
        );
    }

    #[test]
    fn the_spec_survives_the_trip_to_the_helper() {
        let layers = Layers::for_role(&SandboxConfig::default(), &home());
        let spec = Spec {
            shell: "/bin/sh".into(),
            home: home(),
            env: vec![
                ("HOME".into(), "/h".into()),
                ("TERM".into(), "xterm".into()),
            ],
            switch: Some((500_001, 500_001)),
            layers,
        };
        let json = serde_json::to_vec(&spec).unwrap();
        assert_eq!(serde_json::from_slice::<Spec>(&json).unwrap(), spec);
    }
}
