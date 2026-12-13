//! Every key a role file may have, for an editor: what it is, and a value that
//! is valid. The server's own reading of the file is the authority; a test in
//! `ash-priv` checks that every example here is accepted by it.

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
