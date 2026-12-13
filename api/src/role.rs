use broto::Bounded;

use crate::{Reason, Role, rpc::calls, session::SessionId};

/// The most a role definition can be, in bytes.
pub const MAX_TEMPLATE_LEN: usize = 32768;
/// The most problems one check tells of: the first ones are the ones to fix.
pub const MAX_DIAGNOSTICS: usize = 64;
/// The most roles a host has.
pub const MAX_ROLES_ON_HOST: usize = 1024;

/// A role definition (TOML).
pub type Template = Bounded<Vec<u8>, MAX_TEMPLATE_LEN>;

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

/// Every problem of a definition, in the order of the text.
#[derive(Clone, Debug, Default, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Diagnostics {
    pub items: Bounded<Vec<Diagnostic>, MAX_DIAGNOSTICS>,
}

#[calls(Role, error = Reason)]
pub enum Request {
    /// Makes a role, or replaces what it may do. An empty `template` means
    /// the role's file is already on the server.
    #[call(reply = (), audit = Change, who = Admin)]
    Add { role: Role, template: Template },

    /// Removes a role. Answers with the sessions that were revoked.
    #[call(reply = Vec<SessionId>, audit = Change, who = Admin)]
    Remove { role: Role },

    #[call(reply = Bounded<Vec<Role>, MAX_ROLES_ON_HOST>, audit = Read, who = Admin)]
    List {},

    /// The definition the server has for a role.
    #[call(reply = Template, audit = Read, who = Admin)]
    Get { role: Role },

    /// What the server would say about a definition, changing nothing.
    #[call(reply = Diagnostics, audit = Read, who = Admin)]
    Validate { role: Role, template: Template },
}

#[cfg(test)]
mod tests {
    use broto::{Decode as _, Encode as _};
    use futures::{executor::block_on, io::Cursor};

    use super::*;

    fn add(len: usize) -> Result<Add, broto::BoundExceeded> {
        Ok(Add {
            role: Role::from("dev".to_owned()),
            template: vec![b'x'; len].try_into()?,
        })
    }

    #[test]
    fn a_template_of_32_kib_round_trips_and_one_byte_more_does_not() {
        let mut bytes = Vec::new();
        block_on(add(MAX_TEMPLATE_LEN).unwrap().encode(&mut bytes)).unwrap();
        let decoded = block_on(Add::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, add(MAX_TEMPLATE_LEN).unwrap());

        assert!(add(MAX_TEMPLATE_LEN + 1).is_err());
    }

    #[test]
    fn a_peer_that_claims_more_than_it_sends_is_refused_before_anything_is_allocated() {
        let mut bytes = Vec::new();
        block_on(add(0).unwrap().encode(&mut bytes)).unwrap();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(block_on(Add::decode(&mut Cursor::new(bytes))).is_err());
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
