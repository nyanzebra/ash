use crate::{CorrelationId, Role, session::SessionId};

/// The most a role definition can be, in bytes. The `bound`s below must say
/// the same: attributes cannot name a constant.
pub const MAX_TEMPLATE_LEN: usize = 32768;

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Add {
    pub correlation_id: CorrelationId,
    pub role: Role,
    /// The role's definition (TOML), at most [`MAX_TEMPLATE_LEN`] bytes,
    /// checked before anything is allocated. Empty: the role's file is
    /// already on the server.
    #[bound(32768)]
    pub template: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AddAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Remove {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RemoveAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<SessionId>, crate::Reason>,
}

/// Reads back the definition of a role: the text an admin sent, so it can be
/// edited and sent again. Empty if the role has none (its file was put on the
/// server by hand and authd cannot see it, or the role has no definition).
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Get {
    pub correlation_id: CorrelationId,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct GetAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Definition, crate::Reason>,
}

/// A role's definition.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Definition {
    /// At most [`MAX_TEMPLATE_LEN`] bytes, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

/// Checks a definition exactly as the server would when it is defined, and
/// **changes nothing**: no file is written, no role is made.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Validate {
    pub correlation_id: CorrelationId,
    pub role: Role,
    /// At most [`MAX_TEMPLATE_LEN`] bytes, checked before anything is allocated.
    #[bound(32768)]
    pub template: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ValidateAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Diagnostics, crate::Reason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Severity {
    /// The server would refuse the definition.
    Error,
    /// It would be accepted, and something is probably not meant.
    Warning,
}

/// What is wrong with a definition, and where: a byte range of the text (UTF-8
/// offsets, `start <= end <= len`).
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Diagnostic {
    pub severity: Severity,
    pub start: u32,
    pub end: u32,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Diagnostics {
    /// At most [`MAX_DIAGNOSTICS`], checked before anything is allocated.
    #[bound(64)]
    pub items: Vec<Diagnostic>,
}

/// The most a [`Diagnostics`] holds: the first problems are the ones to fix.
pub const MAX_DIAGNOSTICS: usize = 64;

/// Lists the roles that exist, by name.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
}

/// The roles that exist.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Roles {
    /// In alphabetical order. A host has a handful of roles, not thousands.
    #[bound(1024)]
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Roles, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Add(Add),
    Remove(Remove),
    List(List),
    Get(Get),
    Validate(Validate),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    AddAck(AddAck),
    RemoveAck(RemoveAck),
    ListAck(ListAck),
    GetAck(GetAck),
    ValidateAck(ValidateAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Add(req) => req.correlation_id,
            Request::Remove(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
            Request::Get(req) => req.correlation_id,
            Request::Validate(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::AddAck(resp) => resp.correlation_id,
            Response::RemoveAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
            Response::GetAck(resp) => resp.correlation_id,
            Response::ValidateAck(resp) => resp.correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::Add;
    use crate::{CorrelationId, Role};

    fn add(len: usize) -> Add {
        Add {
            correlation_id: CorrelationId::from(1u128),
            role: Role::from("dev".to_owned()),
            template: vec![b'x'; len],
        }
    }

    #[test]
    fn a_template_of_32_kib_round_trips_and_one_byte_more_does_not() {
        let mut bytes = Vec::new();
        block_on(add(32 * 1024).encode(&mut bytes)).unwrap();
        let decoded = block_on(Add::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, add(32 * 1024));

        assert!(block_on(add(32 * 1024 + 1).encode(&mut Vec::new())).is_err());
    }
}

/// Every key a role file may have, for an editor: what it is, and a value that
/// is valid. The server's own reading of the file is the authority; a test in
/// `ash-priv` checks that every example here is accepted by it.
pub mod schema {
    /// A key or a table of a role file.
    #[derive(Clone, Copy, Debug)]
    pub struct Key {
        /// Dotted, from the top of the file: `sandbox.landlock.read`.
        pub path: &'static str,
        /// A table (`[sandbox.landlock]`) and not a value.
        pub table: bool,
        pub doc: &'static str,
        /// What goes after `=`. Empty for a table.
        pub example: &'static str,
    }

    const fn key(path: &'static str, example: &'static str, doc: &'static str) -> Key {
        Key {
            path,
            table: false,
            doc,
            example,
        }
    }

    const fn table(path: &'static str, doc: &'static str) -> Key {
        Key {
            path,
            table: true,
            doc,
            example: "",
        }
    }

    pub const KEYS: &[Key] = &[
        key(
            "role",
            "\"read-only\"",
            "The role's name. It must equal the file name without `.toml`.",
        ),
        key(
            "shell",
            "\"/bin/sh\"",
            "The login shell of the role's users: an absolute path. Default `/bin/sh`.",
        ),
        table(
            "acl",
            "ACLs applied to the Unix users and groups named in them. Every account in a role is a user whose primary group is `ashr-<role>`.",
        ),
        key(
            "acl.rules",
            "[{ path = \"/srv/data\", permissions = [{ Group = { name = \"ashr-read-only\", flags = 0, perms = \"r-x\" } }] }]",
            "One rule per path, each with the permissions it gives users or groups. `deny = true` masks what the group class gives.",
        ),
        table(
            "cgroup",
            "Resource limits of every session of this role (cgroup v2).",
        ),
        table("cgroup.cpu", "CPU limit."),
        key(
            "cgroup.cpu.max",
            "{ Limited = { quota = 100000, period = 100000 } }",
            "CPU time allowed per period, in microseconds: `quota = period` is one core.",
        ),
        table(
            "cgroup.memory",
            "Memory limits. A private /tmp counts against them.",
        ),
        key(
            "cgroup.memory.max",
            "\"512M\"",
            "Hard limit: above it processes are killed.",
        ),
        key(
            "cgroup.memory.high",
            "\"384M\"",
            "Soft limit: above it memory is reclaimed harder before the hard limit kills.",
        ),
        key(
            "cgroup.memory.oom_group",
            "true",
            "Kill the whole session together when one process is killed for memory.",
        ),
        table("cgroup.pids", "Limit on the number of processes."),
        key(
            "cgroup.pids.max",
            "200",
            "The most processes and threads a session may have.",
        ),
        table(
            "sandbox",
            "The sandbox. Every layer is on when this is left out; what is written here adds to it, or turns something off on purpose (audited).",
        ),
        table(
            "sandbox.landlock",
            "The file system ceiling: holds whatever ACLs and file modes say. Name here what `[acl]` grants, or the ceiling denies it.",
        ),
        key(
            "sandbox.landlock.enabled",
            "false",
            "An opt-out: no ceiling. Written into the audit record of every session.",
        ),
        key(
            "sandbox.landlock.read",
            "[\"/srv/data\"]",
            "Absolute paths that may be read and listed. They must exist when a session opens.",
        ),
        key(
            "sandbox.landlock.write",
            "[\"/srv/projects\"]",
            "Absolute paths that may be read, written, created, removed and truncated (not executed).",
        ),
        key(
            "sandbox.landlock.exec",
            "[\"/opt/tool\"]",
            "Absolute paths that may be read and executed.",
        ),
        table(
            "sandbox.seccomp",
            "The syscall deny-list. The baseline (mount, ptrace, io_uring, bpf, module loading...) is always refused.",
        ),
        key(
            "sandbox.seccomp.enabled",
            "false",
            "An opt-out: no filter. Audited.",
        ),
        key(
            "sandbox.seccomp.deny",
            "[\"chroot\"]",
            "More syscalls to refuse, by name. A name ash-priv does not know is an error.",
        ),
        key(
            "sandbox.seccomp.allow",
            "[\"perf_event_open\"]",
            "Let one entry of the baseline through. Audited.",
        ),
        table(
            "sandbox.isolation",
            "A private /tmp (a tmpfs) and a /proc that shows only this session's processes.",
        ),
        key(
            "sandbox.isolation.tmp_size",
            "\"64M\"",
            "Size of /tmp. `64M` is 64 000 000 bytes, `64Mi` is 64 * 2^20.",
        ),
        key(
            "sandbox.isolation.mount_namespace",
            "false",
            "An opt-out of the private mount namespace. The PID namespace needs it. Audited.",
        ),
        key(
            "sandbox.isolation.pid_namespace",
            "false",
            "An opt-out of the private PID namespace. Audited.",
        ),
        table("sandbox.disk", "A limit on what each user may store."),
        key(
            "sandbox.disk.quota",
            "\"5G\"",
            "Per-user quota on the file system of the homes (ext4 with `usrquota`). Enforced or the session is refused.",
        ),
        table("ebpf", "Network filtering."),
        table(
            "ebpf.network",
            "Network policy in both directions. Addresses are exact IPs, the port is the remote end's: `80`, `1000-2000` or `*`.",
        ),
        key(
            "ebpf.network.mode",
            "\"whitelist\"",
            "`blacklist` (default): everything is allowed except `denied_addresses`. `whitelist`: everything is dropped except `allowed_addresses`; DNS and loopback must be listed.",
        ),
        key(
            "ebpf.network.denied_addresses",
            "[{ ip = \"169.254.169.254\", port = \"*\" }]",
            "Addresses that are refused, and win over `allowed_addresses`.",
        ),
        key(
            "ebpf.network.allowed_addresses",
            "[{ ip = \"10.0.0.53\", port = \"53\" }]",
            "With `mode = \"whitelist\"`: the only addresses that are reachable.",
        ),
    ];

    /// The key at `path`, if the schema has it.
    pub fn find(path: &str) -> Option<&'static Key> {
        KEYS.iter().find(|key| key.path == path)
    }
}
