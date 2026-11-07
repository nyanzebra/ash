//! `ash-priv`: the only ASH component that runs as root.
//!
//! It accepts a narrow request (see `priv-api`) from `ashd`, and turns an
//! (account, role) pair into a running, confined shell: a dedicated Unix user,
//! a cgroup with limits, network filters, and a PTY.

pub mod names;
pub mod removal;
pub mod rolefile;
pub mod server;
pub mod session;
pub mod users;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request is not allowed or not valid, the reason is safe to show
    /// to `ashd`.
    #[error("{0}")]
    Refused(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<nix::Error> for Error {
    fn from(err: nix::Error) -> Self {
        Error::Io(err.into())
    }
}
pub mod filters;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CONTROLLERS: [&str; 5] = ["cpu", "memory", "pids", "io", "cpuset"];

/// Creates the cgroup all sessions live under and enables the controllers in
/// its *parent*, without which the limit files of the session cgroups do not
/// exist. Best effort: what is missing shows up when a role asks for it.
pub fn cgroup_bootstrap() {
    let base = std::path::Path::new(CGROUP_ROOT);
    let ash = base.join("ash");
    if let Err(err) = std::fs::create_dir_all(&ash) {
        log::error!("unable to create {}: {err}", ash.display());
        return;
    }
    for dir in [base, ash.as_path()] {
        enable_controllers(dir);
    }
}

/// Enables the controllers in `dir`'s children, one write each: the kernel
/// rejects the whole write when one controller is not available to `dir`, and
/// a missing `cpuset` should not take `pids` and `memory` with it.
fn enable_controllers(dir: &std::path::Path) {
    let file = dir.join("cgroup.subtree_control");
    for controller in CONTROLLERS {
        if let Err(err) = std::fs::write(&file, format!("+{controller}")) {
            log::warn!("unable to enable {controller} in {}: {err}", file.display());
        }
    }
}

#[cfg(test)]
mod cgroup_tests {
    use super::*;

    #[test]
    fn controllers_are_enabled_one_write_each() {
        // A plain file stands in for cgroup.subtree_control: the last write
        // wins, and none of them may be a list.
        let dir = tempfile::tempdir().unwrap();
        enable_controllers(dir.path());
        let content = std::fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap();
        assert_eq!(content, "+cpuset");
        assert!(!content.contains(' '));
    }
}
