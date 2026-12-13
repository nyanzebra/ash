use std::{io, path::PathBuf};

use api_priv::Refusal;
use ash_types::Role;

use crate::server::Peer;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),

    #[error("{0}")]
    Errno(#[from] nix::Error),

    #[error("not allowed on the {} socket", .0.name())]
    NotAllowed(Peer),

    #[error("invalid role name '{0}'")]
    InvalidRole(Role),

    #[error("role '{role}' is not defined: {source}")]
    UnknownRole { role: Role, source: io::Error },

    #[error("{} is not a regular file", .0.display())]
    NotAFile(PathBuf),

    #[error("{} must be owned by uid {owner} and not writable by others", path.display())]
    UntrustedRoleFile { path: PathBuf, owner: u32 },

    #[error("{}: {source}", path.display())]
    RoleToml {
        path: PathBuf,
        source: toml::de::Error,
    },

    #[error("{}: unknown key `{key}`", path.display())]
    RoleKey { path: PathBuf, key: String },

    #[error("{} defines role '{found}'", path.display())]
    RoleMismatch { path: PathBuf, found: String },

    #[error("sandbox: {0}")]
    Sandbox(String),

    #[error("the role definition is not UTF-8 text")]
    RoleNotUtf8,

    #[error("shell must be an absolute path")]
    ShellNotAbsolute,

    #[error("network policy: {0}")]
    NetworkPolicy(ebpf::Error),

    #[error("invalid address '{0}' in role")]
    InvalidAddress(String),

    #[error("invalid ACL rule for '{path}': {source}")]
    InvalidAclRule {
        path: String,
        source: access_control::Error,
    },

    #[error("ACL for '{path}': {source}")]
    Acl {
        path: String,
        source: access_control::Error,
    },

    #[error("group {0} is the root group")]
    RootGroup(String),

    #[error("user {0} exists and is not managed by ash")]
    UnmanagedUser(String),

    #[error("{} is not a directory", .0.display())]
    HomeNotDirectory(PathBuf),

    #[error("{0} is outside the managed uid range")]
    OutsideRange(String),

    #[error("no free uid in the managed range")]
    NoFreeUid,

    #[error("{program} failed: {stderr}")]
    Command {
        program: &'static str,
        stderr: String,
    },

    #[error("group {0} missing after groupadd")]
    GroupMissing(String),

    #[error("user {0} missing after useradd")]
    UserMissing(String),

    #[error("refusing to kill root's processes")]
    KillRoot,

    #[error("the role file is too large to be sent")]
    RoleTooLarge,

    #[error("processes of uid {0} survived")]
    Survivors(u32),

    #[error("audit: {0}")]
    Audit(#[from] audit_log::Error),

    #[error("cgroup: {0}")]
    Cgroup(#[from] cgroups::Error),

    #[error("cgroup.procs: {0}")]
    CgroupProcs(io::Error),

    #[error("ebpf: {0}")]
    Ebpf(#[from] ebpf::Error),

    #[error("background task: {0}")]
    Task(#[from] tokio::task::JoinError),

    #[error("unable to start the shell: {0}")]
    Spawn(io::Error),

    #[error("the shell exited immediately")]
    ShellExited,
}

impl Error {
    /// What `ashd` is told. Only what it can act on and what is safe to show:
    /// the rest is `Internal` and stays in our log.
    pub fn refusal(&self) -> Refusal {
        match self {
            Error::NotAllowed(_) => Refusal::NotAllowed,
            Error::InvalidRole(_) => Refusal::InvalidRole,
            Error::UnknownRole { .. } => Refusal::UnknownRole,
            Error::NotAFile(_) | Error::UntrustedRoleFile { .. } => Refusal::UntrustedRoleFile,
            Error::RoleToml { .. }
            | Error::RoleMismatch { .. }
            | Error::RoleKey { .. }
            | Error::RoleNotUtf8
            | Error::RoleTooLarge
            | Error::Sandbox(_)
            | Error::ShellNotAbsolute
            | Error::NetworkPolicy(_)
            | Error::InvalidAddress(_) => Refusal::InvalidRoleFile,
            Error::UnmanagedUser(_) => Refusal::UnmanagedUser,
            _ => Refusal::Internal,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
