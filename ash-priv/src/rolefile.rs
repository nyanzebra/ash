//! Role definitions, `/etc/ash/roles/<role>.toml`.
//!
//! These files decide what a shell may do, so they are only trusted when
//! only root can have written them.

use std::{
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// What a role is allowed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// Must equal the file name.
    pub role: String,
    /// Login shell of the role's users.
    #[serde(default = "default_shell")]
    pub shell: PathBuf,
    pub acl: access_control::config::Config,
    pub cgroup: cgroups::Config,
    pub ebpf: ebpf::Config,
}

fn default_shell() -> PathBuf {
    PathBuf::from("/bin/sh")
}

/// Loads and validates the file of `role` in `dir`.
///
/// The file must be a regular file (not a symlink), owned by `owner_uid`
/// (root in production) and not writable by group or others.
pub fn load(dir: &Path, role: &api::Role, owner_uid: u32) -> Result<RoleConfig> {
    if !role.is_valid() {
        return Err(Error::Refused(format!("invalid role name '{role}'")));
    }
    let path = dir.join(format!("{role}.toml"));
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| Error::Refused(format!("role '{role}' is not defined: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(Error::Refused(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
        return Err(Error::Refused(format!(
            "{} must be owned by uid {owner_uid} and not writable by others",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(&path)?;
    let config: RoleConfig =
        toml::from_str(&text).map_err(|e| Error::Refused(format!("{}: {e}", path.display())))?;
    if config.role != role.as_ref() as &str {
        return Err(Error::Refused(format!(
            "{} defines role '{}'",
            path.display(),
            config.role
        )));
    }
    if !config.shell.is_absolute() {
        return Err(Error::Refused("shell must be an absolute path".to_owned()));
    }
    config
        .ebpf
        .network
        .validate()
        .map_err(|e| Error::Refused(format!("{}: network policy: {e}", path.display())))?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const GOOD: &str = r#"
role = "ro"

[acl]
rules = []

[cgroup]

[ebpf.network]
denied_addresses = []
"#;

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn write(dir: &Path, name: &str, content: &str, mode: u32) {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn loads_a_good_file() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "ro.toml", GOOD, 0o644);
        let config = load(dir.path(), &api::Role::from("ro"), me()).unwrap();
        assert_eq!(config.role, "ro");
        assert_eq!(config.shell, PathBuf::from("/bin/sh"));
    }

    #[test]
    fn refuses_files_others_can_write_or_the_wrong_owner() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "ro.toml", GOOD, 0o666);
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
        write(dir.path(), "ro.toml", GOOD, 0o664);
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
        write(dir.path(), "ro.toml", GOOD, 0o644);
        assert!(load(dir.path(), &api::Role::from("ro"), me() + 1).is_err());
    }

    #[test]
    fn refuses_symlinks_bad_names_and_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "real.toml", GOOD, 0o644);
        std::os::unix::fs::symlink(dir.path().join("real.toml"), dir.path().join("ro.toml"))
            .unwrap();
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());

        for bad in ["../ro", "RO", ""] {
            assert!(
                load(dir.path(), &api::Role::from(bad), me()).is_err(),
                "{bad}"
            );
        }

        write(dir.path(), "rw.toml", GOOD, 0o644); // says role = "ro"
        assert!(load(dir.path(), &api::Role::from("rw"), me()).is_err());
        assert!(load(dir.path(), &api::Role::from("missing"), me()).is_err());
    }

    #[test]
    fn refuses_a_network_policy_that_cannot_mean_what_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let with = |network: &str| GOOD.replace("denied_addresses = []", network);
        write(
            dir.path(),
            "ro.toml",
            &with(r#"allowed_addresses = [{ ip = "10.0.0.1", port = "443" }]"#),
            0o644,
        );
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
        write(
            dir.path(),
            "ro.toml",
            &with(
                "mode = \"whitelist\"\nallowed_addresses = [{ ip = \"10.0.0.1\", port = \"443\" }]",
            ),
            0o644,
        );
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_ok());
        // a typo in a key is not ignored
        write(dir.path(), "ro.toml", &with("denyed_addresses = []"), 0o644);
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
    }

    #[test]
    fn refuses_unknown_keys_and_relative_shells() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "ro.toml",
            &format!("sudo = true\n{GOOD}"),
            0o644,
        );
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
        write(
            dir.path(),
            "ro.toml",
            &format!("shell = \"sh\"\n{GOOD}"),
            0o644,
        );
        assert!(load(dir.path(), &api::Role::from("ro"), me()).is_err());
    }
}

#[cfg(test)]
mod example_tests {
    use super::*;

    /// The documented example must keep parsing.
    #[test]
    fn the_example_role_file_is_valid() {
        let text = include_str!("../../docs/role.example.toml");
        let config: RoleConfig = toml::from_str(text).expect("docs/role.example.toml parses");
        assert_eq!(config.role, "read-only");
        assert_eq!(config.acl.rules.len(), 1);
        assert_eq!(config.ebpf.network.denied_addresses.0.len(), 1);
    }
}
