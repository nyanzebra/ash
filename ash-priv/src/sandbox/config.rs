//! The `[sandbox]` table of a role file: what a role's shell is boxed in
//! with, on top of its ACLs, cgroup limits and network policy.
//!
//! **Secure by default.** Landlock, the seccomp deny-list and the mount and PID
//! namespaces are on for every role, and a role file that says nothing gets
//! them. Only the disk quota is opt-in (it is a limit, not a boundary). Opting
//! out of a layer is a key that says so (`enabled = false`), and it is written
//! into the audit record of every session of that role.

use std::path::{Path, PathBuf};

use cgroups::Quantity;
use serde::{Deserialize, Deserializer};

use super::seccomp;
use crate::{Error, Result};

/// At most this many paths in one list: a role is a short policy, not a file
/// system listing.
const MAX_PATHS: usize = 128;
const MAX_PATH_LEN: usize = 1024;
const MAX_NAMES: usize = 64;

/// A size in bytes. `"64M"` is 64 000 000, `"64Mi"` is 64 * 2^20.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Size(u64);

impl Size {
    pub const fn bytes(self) -> u64 {
        self.0
    }

    pub const fn mebibytes(mib: u64) -> Self {
        Self(mib * 1024 * 1024)
    }
}

impl TryFrom<String> for Size {
    type Error = String;

    fn try_from(text: String) -> std::result::Result<Self, String> {
        let bytes = Quantity::parse(&text)
            .and_then(|q| q.to_bytes())
            .map_err(|err| format!("`{text}` is not a size ({err})"))?;
        u64::try_from(bytes)
            .ok()
            .filter(|bytes| *bytes > 0)
            .map(Self)
            .ok_or_else(|| format!("`{text}` is not a positive size"))
    }
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::try_from(text).map_err(serde::de::Error::custom)
    }
}

/// What is wrong in a `[sandbox]` table, and where.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Problem {
    /// The key it is about, from the top of the file: `sandbox.landlock.read`.
    pub key: String,
    /// Which item, when the key is a list.
    pub index: Option<usize>,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub landlock: Landlock,
    pub seccomp: Seccomp,
    pub isolation: Isolation,
    pub disk: Disk,
}

/// The file system ceiling: what the shell may touch whatever the ACLs and file
/// modes say. A built-in baseline (the system directories, the home, the private
/// `/tmp`) is always there, these lists add to it. Every path must exist when a
/// session opens, or that session is refused.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Landlock {
    /// `false` is an explicit opt-out, and is audited.
    pub enabled: bool,
    /// Read files and list directories under these.
    pub read: Vec<PathBuf>,
    /// Read, and write, create, remove and truncate under these (no execute).
    pub write: Vec<PathBuf>,
    /// Read and execute under these.
    pub exec: Vec<PathBuf>,
}

impl Default for Landlock {
    fn default() -> Self {
        Self {
            enabled: true,
            read: vec![],
            write: vec![],
            exec: vec![],
        }
    }
}

/// The syscall deny-list. The built-in baseline blocks what a shell has no use
/// for and an attacker does (see [`seccomp`]); a role adds to it or relaxes it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Seccomp {
    /// `false` is an explicit opt-out, and is audited.
    pub enabled: bool,
    /// More syscalls to refuse (`EPERM`), from the names `ash-priv` knows.
    pub deny: Vec<String>,
    /// Baseline entries to let through for this role. Audited.
    pub allow: Vec<String>,
}

impl Default for Seccomp {
    fn default() -> Self {
        Self {
            enabled: true,
            deny: vec![],
            allow: vec![],
        }
    }
}

/// Private views of the host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Isolation {
    /// A mount namespace with a private `/tmp`. `false` is an opt-out, audited.
    pub mount_namespace: bool,
    /// A PID namespace with a private `/proc`: the shell sees its own
    /// processes and no others. Needs the mount namespace. `false` is an
    /// opt-out, audited.
    pub pid_namespace: bool,
    /// Size of the private `/tmp` (a tmpfs, it counts against the session's
    /// memory limit).
    pub tmp_size: Size,
}

impl Default for Isolation {
    fn default() -> Self {
        Self {
            mount_namespace: true,
            pid_namespace: true,
            tmp_size: Size::mebibytes(64),
        }
    }
}

/// A limit on how much the role's users may store. Off unless set, and then
/// enforced or the session is refused: see [`super::quota`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Disk {
    /// Per Unix user (each account in a role is its own), on the file system of
    /// the homes.
    pub quota: Option<Size>,
}

impl SandboxConfig {
    /// Everything that can be checked without touching the host. A role that
    /// does not pass is refused when it is defined, not when somebody connects.
    pub fn validate(&self) -> Result<()> {
        match self.problems().into_iter().next() {
            Some(problem) => Err(Error::Sandbox(problem.message)),
            None => Ok(()),
        }
    }

    /// Every problem [`validate`](Self::validate) would refuse for, each with
    /// where in the file it is: the key (`sandbox.landlock.read`) and, for a
    /// list, which item. An editor shows them all at once.
    pub fn problems(&self) -> Vec<Problem> {
        let mut found = vec![];
        let mut add = |key: &str, index: Option<usize>, message: String| {
            found.push(Problem {
                key: key.to_owned(),
                index,
                message,
            });
        };

        for (list, paths) in [
            ("landlock.read", &self.landlock.read),
            ("landlock.write", &self.landlock.write),
            ("landlock.exec", &self.landlock.exec),
        ] {
            let key = format!("sandbox.{list}");
            if paths.len() > MAX_PATHS {
                add(&key, None, format!("{list}: more than {MAX_PATHS} paths"));
            }
            for (n, path) in paths.iter().enumerate() {
                if let Err(reason) = check_path(path) {
                    add(&key, Some(n), format!("{list}: {reason}"));
                }
            }
        }

        for (list, names) in [
            ("seccomp.deny", &self.seccomp.deny),
            ("seccomp.allow", &self.seccomp.allow),
        ] {
            if names.len() > MAX_NAMES {
                add(
                    &format!("sandbox.{list}"),
                    None,
                    format!("{list}: more than {MAX_NAMES} names"),
                );
            }
        }
        for (n, name) in self.seccomp.deny.iter().enumerate() {
            if seccomp::lookup(name).is_none() {
                add(
                    "sandbox.seccomp.deny",
                    Some(n),
                    format!("seccomp.deny: unknown syscall `{name}`"),
                );
            } else if self.seccomp.allow.contains(name) {
                add(
                    "sandbox.seccomp.deny",
                    Some(n),
                    format!("seccomp: `{name}` is both denied and allowed"),
                );
            }
        }
        for (n, name) in self.seccomp.allow.iter().enumerate() {
            if !seccomp::in_baseline(name) {
                add(
                    "sandbox.seccomp.allow",
                    Some(n),
                    format!(
                        "seccomp.allow: `{name}` is not in the baseline, there is nothing to allow"
                    ),
                );
            }
        }

        if self.isolation.pid_namespace && !self.isolation.mount_namespace {
            add(
                "sandbox.isolation.pid_namespace",
                None,
                "isolation: a PID namespace needs the mount namespace (its /proc is a mount)"
                    .to_owned(),
            );
        }
        let tmp = self.isolation.tmp_size.bytes();
        if !(1_000_000..=1_000_000_000_000).contains(&tmp) {
            add(
                "sandbox.isolation.tmp_size",
                None,
                "isolation.tmp_size: between 1M and 1T".to_owned(),
            );
        }
        found
    }

    /// The opt-outs and relaxations, as they go in the audit record: what this
    /// role does **not** get that every other role does.
    pub fn deviations(&self) -> Vec<String> {
        let mut out = vec![];
        if !self.landlock.enabled {
            out.push("landlock:off".to_owned());
        }
        if !self.seccomp.enabled {
            out.push("seccomp:off".to_owned());
        }
        if !self.isolation.mount_namespace {
            out.push("mntns:off".to_owned());
        }
        if !self.isolation.pid_namespace {
            out.push("pidns:off".to_owned());
        }
        if self.seccomp.enabled {
            out.extend(
                self.seccomp
                    .allow
                    .iter()
                    .map(|name| format!("allow:{name}")),
            );
        }
        out
    }
}

/// An absolute path in its plain form: nothing that means something other than
/// what it says (`..`, `.`, a doubled or trailing slash, a NUL).
fn check_path(path: &Path) -> std::result::Result<(), String> {
    let text = path.to_string_lossy();
    if !path.is_absolute() {
        return Err(format!("`{text}` is not absolute"));
    }
    if text.len() > MAX_PATH_LEN || text.contains('\0') {
        return Err(format!("`{text}` is too long or has a NUL"));
    }
    if text.len() > 1 && (text.ends_with('/') || text.contains("//")) {
        return Err(format!("`{text}` is not in its plain form"));
    }
    // `Path::components` drops a `.` in the middle, so look at the text itself
    if text
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(format!("`{text}` has `.` or `..` in it"));
    }
    if text == "/" {
        return Err("`/` would put everything under the rule, name what the role needs".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> std::result::Result<SandboxConfig, String> {
        toml::from_str::<SandboxConfig>(text).map_err(|e| e.to_string())
    }

    fn checked(text: &str) -> Result<SandboxConfig> {
        let config = parse(text).map_err(Error::Sandbox)?;
        config.validate()?;
        Ok(config)
    }

    mod defaults {
        use super::*;

        #[test]
        fn nothing_said_means_every_layer_on_and_no_quota() {
            let config = checked("").unwrap();
            assert!(config.landlock.enabled && config.seccomp.enabled);
            assert!(config.isolation.mount_namespace && config.isolation.pid_namespace);
            assert_eq!(config.isolation.tmp_size, Size::mebibytes(64));
            assert_eq!(config.disk.quota, None);
            assert!(config.deviations().is_empty());
        }

        #[test]
        fn a_table_that_sets_one_key_keeps_the_defaults_of_the_rest() {
            let config = checked("[landlock]\nread = [\"/srv/data\"]\n").unwrap();
            assert!(config.landlock.enabled);
            assert_eq!(config.landlock.read, [PathBuf::from("/srv/data")]);
            assert!(config.seccomp.enabled);
        }
    }

    mod problems {
        use super::*;

        fn problems(text: &str) -> Vec<Problem> {
            toml::from_str::<SandboxConfig>(text).unwrap().problems()
        }

        #[test]
        fn all_of_them_are_found_not_just_the_first() {
            let found = problems(
                "[landlock]\nread = [\"/ok\", \"rel\", \"/a/../b\"]\n[seccomp]\ndeny = [\"mounnt\"]\nallow = [\"read\"]\n",
            );
            let at: Vec<_> = found.iter().map(|p| (p.key.as_str(), p.index)).collect();
            assert_eq!(
                at,
                [
                    ("sandbox.landlock.read", Some(1)),
                    ("sandbox.landlock.read", Some(2)),
                    ("sandbox.seccomp.deny", Some(0)),
                    ("sandbox.seccomp.allow", Some(0)),
                ]
            );
        }

        #[test]
        fn validate_is_the_first_of_them_with_the_same_words() {
            let text = "[landlock]\nwrite = [\"/srv/../x\"]\n";
            let config: SandboxConfig = toml::from_str(text).unwrap();
            let first = config.problems().remove(0).message;
            assert_eq!(
                config.validate().unwrap_err().to_string(),
                format!("sandbox: {first}")
            );
        }

        #[test]
        fn a_clean_table_has_none() {
            assert!(problems("[landlock]\nread = [\"/srv/data\"]\n").is_empty());
        }
    }

    mod unknown_keys {
        use super::*;

        #[test]
        fn are_refused_everywhere() {
            for text in [
                "surprise = 1",
                "[landlock]\nsurprise = 1",
                "[seccomp]\nsurprise = 1",
                "[isolation]\nsurprise = 1",
                "[disk]\nsurprise = 1",
                "[network]\nx = 1",
                // a typo for `enabled` must not leave a layer on or off by accident
                "[landlock]\nenable = false",
            ] {
                assert!(parse(text).is_err(), "{text}");
            }
        }
    }

    mod opt_outs {
        use super::*;

        #[test]
        fn are_explicit_and_listed_for_the_audit() {
            let config = checked(
                "[landlock]\nenabled = false\n[seccomp]\nenabled = false\n\
                 [isolation]\nmount_namespace = false\npid_namespace = false\n",
            )
            .unwrap();
            assert_eq!(
                config.deviations(),
                ["landlock:off", "seccomp:off", "mntns:off", "pidns:off"]
            );
        }

        #[test]
        fn a_relaxation_is_listed_too() {
            let config = checked("[seccomp]\nallow = [\"perf_event_open\"]\n").unwrap();
            assert_eq!(config.deviations(), ["allow:perf_event_open"]);
        }

        #[test]
        fn a_pid_namespace_needs_the_mount_namespace() {
            assert!(checked("[isolation]\nmount_namespace = false\n").is_err());
            assert!(
                checked("[isolation]\nmount_namespace = false\npid_namespace = false\n").is_ok()
            );
        }
    }

    mod paths {
        use super::*;

        fn read(path: &str) -> Result<SandboxConfig> {
            checked(&format!("[landlock]\nread = [{path:?}]\n"))
        }

        #[test]
        fn are_absolute_and_plain() {
            for path in ["/srv/data", "/a", "/var/log/ash", "/opt/tool-1.2"] {
                assert!(read(path).is_ok(), "{path}");
            }
            for path in [
                "",
                "srv/data",
                "./srv",
                "/srv/../etc",
                "/srv/./x",
                "/srv//x",
                "/srv/",
                "/",
                "~/x",
                "/a\0b",
            ] {
                assert!(read(path).is_err(), "{path:?}");
            }
        }

        #[test]
        fn are_few_and_short() {
            let many: Vec<_> = (0..=MAX_PATHS).map(|n| format!("/p{n}")).collect();
            let text = format!("[landlock]\nread = {many:?}\n");
            assert!(checked(&text).is_err());
            assert!(read(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
        }

        #[test]
        fn the_error_names_the_list_and_the_path() {
            let error = checked("[landlock]\nwrite = [\"/srv/../x\"]\n")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("landlock.write") && error.contains("/srv/../x"),
                "{error}"
            );
        }
    }

    mod seccomp_names {
        use super::*;

        #[test]
        fn a_known_name_can_be_added_to_the_deny_list() {
            assert!(checked("[seccomp]\ndeny = [\"chroot\"]\n").is_ok());
        }

        #[test]
        fn an_unknown_name_is_a_typo_and_refused() {
            let error = checked("[seccomp]\ndeny = [\"mounnt\"]\n")
                .unwrap_err()
                .to_string();
            assert!(error.contains("mounnt"), "{error}");
        }

        #[test]
        fn only_baseline_entries_can_be_allowed() {
            assert!(checked("[seccomp]\nallow = [\"io_uring_setup\"]\n").is_ok());
            assert!(checked("[seccomp]\nallow = [\"read\"]\n").is_err());
            assert!(checked("[seccomp]\nallow = [\"nonsense\"]\n").is_err());
        }

        #[test]
        fn nothing_is_both_denied_and_allowed() {
            assert!(
                checked("[seccomp]\ndeny = [\"io_uring_setup\"]\nallow = [\"io_uring_setup\"]\n")
                    .is_err()
            );
        }
    }

    mod sizes {
        use super::*;

        #[test]
        fn are_decimal_or_binary_by_suffix() {
            let size = |text: &str| Size::try_from(text.to_owned());
            assert_eq!(size("64M").unwrap().bytes(), 64_000_000);
            assert_eq!(size("64Mi").unwrap().bytes(), 64 * 1024 * 1024);
            assert_eq!(size("5G").unwrap().bytes(), 5_000_000_000);
            assert_eq!(size("1024").unwrap().bytes(), 1024);
        }

        #[test]
        fn are_positive() {
            for text in ["", "0", "-5M", "abc", "5X", "M"] {
                assert!(Size::try_from(text.to_owned()).is_err(), "{text:?}");
            }
        }

        #[test]
        fn the_tmp_size_has_sane_bounds() {
            assert!(checked("[isolation]\ntmp_size = \"1M\"\n").is_ok());
            assert!(checked("[isolation]\ntmp_size = \"1K\"\n").is_err());
            assert!(checked("[isolation]\ntmp_size = \"2T\"\n").is_err());
        }

        #[test]
        fn a_quota_is_a_size() {
            let config = checked("[disk]\nquota = \"5G\"\n").unwrap();
            assert_eq!(config.disk.quota.unwrap().bytes(), 5_000_000_000);
            assert!(parse("[disk]\nquota = \"lots\"\n").is_err());
        }
    }
}
