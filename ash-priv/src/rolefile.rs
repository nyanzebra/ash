//! Role definitions, `/etc/ash/roles/<role>.toml`.
//!
//! These files decide what a shell may do, so they are only trusted when
//! only root can have written them.

use std::{
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use api::Role;
use serde::{Deserialize, Deserializer};

use crate::{Error, Result};

/// What a role is allowed.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// Must equal the file name.
    #[serde(deserialize_with = "role")]
    pub role: Role,
    /// Login shell of the role's users.
    #[serde(default = "default_shell")]
    pub shell: PathBuf,
    pub acl: access_control::config::Config,
    pub cgroup: cgroups::Config,
    pub ebpf: ebpf::Config,
}

fn role<'de, D>(deserializer: D) -> std::result::Result<Role, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Role::from)
}

fn default_shell() -> PathBuf {
    PathBuf::from("/bin/sh")
}

/// Loads and validates the file of `role` in `dir`.
///
/// The file must be a regular file (not a symlink), owned by `owner_uid`
/// (root in production) and not writable by group or others.
pub fn load(dir: &Path, role: &Role, owner_uid: u32) -> Result<RoleConfig> {
    if !role.is_valid() {
        return Err(Error::InvalidRole(role.clone()));
    }
    let path = dir.join(format!("{role}.toml"));
    let meta = std::fs::symlink_metadata(&path).map_err(|source| Error::UnknownRole {
        role: role.clone(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(Error::NotAFile(path));
    }
    if meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
        return Err(Error::UntrustedRoleFile {
            path,
            owner: owner_uid,
        });
    }
    let text = std::fs::read_to_string(&path)?;
    parse(&text, role, &path)
}

/// Writes `template` as the file of `role` in `dir`, once it passes every
/// check [`load`] makes of a file. The file is replaced in one step, so a
/// session that opens meanwhile sees the old definition or the new one, never
/// half of one. Sessions that are running keep what they were given.
pub fn define(dir: &Path, role: &Role, template: &[u8]) -> Result<()> {
    if !role.is_valid() {
        return Err(Error::InvalidRole(role.clone()));
    }
    let path = dir.join(format!("{role}.toml"));
    let text = std::str::from_utf8(template).map_err(|_| Error::RoleNotUtf8)?;
    parse(text, role, &path)?;

    let staged = dir.join(format!(".{role}.toml.new"));
    let written = (|| {
        // A leftover of an earlier crash, or anything else that is in the way.
        let _ = std::fs::remove_file(&staged);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&staged)?;
        file.write_all(template)?;
        file.sync_all()?;
        // `mode` is masked by the umask and only applies when it is created.
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&staged, &path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    Ok(written?)
}

/// Deletes the file of `role` in `dir`. A role that has none is not an error.
pub fn delete(dir: &Path, role: &Role) -> Result<()> {
    if !role.is_valid() {
        return Err(Error::InvalidRole(role.clone()));
    }
    match std::fs::remove_file(dir.join(format!("{role}.toml"))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Reads the text of the file at `path` as the definition of `role`.
fn parse(text: &str, role: &Role, path: &Path) -> Result<RoleConfig> {
    let config: RoleConfig = toml::from_str(text).map_err(|source| Error::RoleToml {
        path: path.to_owned(),
        source,
    })?;
    if config.role != *role {
        return Err(Error::RoleMismatch {
            path: path.to_owned(),
            found: config.role.to_string(),
        });
    }
    if !config.shell.is_absolute() {
        return Err(Error::ShellNotAbsolute);
    }
    config
        .ebpf
        .network
        .validate()
        .map_err(Error::NetworkPolicy)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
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
        let config = load(dir.path(), &Role::from("ro"), me()).unwrap();
        assert_eq!(config.role, Role::from("ro"));
        assert_eq!(config.shell, PathBuf::from("/bin/sh"));
    }

    #[test]
    fn refuses_files_others_can_write_or_the_wrong_owner() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "ro.toml", GOOD, 0o666);
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
        write(dir.path(), "ro.toml", GOOD, 0o664);
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
        write(dir.path(), "ro.toml", GOOD, 0o644);
        assert!(load(dir.path(), &Role::from("ro"), me() + 1).is_err());
    }

    #[test]
    fn refuses_symlinks_bad_names_and_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "real.toml", GOOD, 0o644);
        std::os::unix::fs::symlink(dir.path().join("real.toml"), dir.path().join("ro.toml"))
            .unwrap();
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());

        for bad in ["../ro", "RO", ""] {
            assert!(load(dir.path(), &Role::from(bad), me()).is_err(), "{bad}");
        }

        write(dir.path(), "rw.toml", GOOD, 0o644); // says role = "ro"
        assert!(load(dir.path(), &Role::from("rw"), me()).is_err());
        assert!(load(dir.path(), &Role::from("missing"), me()).is_err());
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
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
        write(
            dir.path(),
            "ro.toml",
            &with(
                "mode = \"whitelist\"\nallowed_addresses = [{ ip = \"10.0.0.1\", port = \"443\" }]",
            ),
            0o644,
        );
        assert!(load(dir.path(), &Role::from("ro"), me()).is_ok());
        // a typo in a key is not ignored
        write(dir.path(), "ro.toml", &with("denyed_addresses = []"), 0o644);
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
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
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
        write(
            dir.path(),
            "ro.toml",
            &format!("shell = \"sh\"\n{GOOD}"),
            0o644,
        );
        assert!(load(dir.path(), &Role::from("ro"), me()).is_err());
    }

    mod define {
        use super::*;

        fn ro() -> Role {
            Role::from("ro")
        }

        #[test]
        fn writes_a_file_that_loads() {
            let dir = tempfile::tempdir().unwrap();
            define(dir.path(), &ro(), GOOD.as_bytes()).unwrap();
            let path = dir.path().join("ro.toml");
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
            assert_eq!(load(dir.path(), &ro(), me()).unwrap().role, ro());
            // nothing is left over
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }

        #[test]
        fn replaces_what_was_there() {
            let dir = tempfile::tempdir().unwrap();
            define(dir.path(), &ro(), GOOD.as_bytes()).unwrap();
            let changed = GOOD.replace("[acl]", "shell = \"/bin/bash\"\n[acl]");
            define(dir.path(), &ro(), changed.as_bytes()).unwrap();
            let config = load(dir.path(), &ro(), me()).unwrap();
            assert_eq!(config.shell, PathBuf::from("/bin/bash"));
        }

        #[test]
        fn a_bad_definition_leaves_the_old_file_alone() {
            let dir = tempfile::tempdir().unwrap();
            define(dir.path(), &ro(), GOOD.as_bytes()).unwrap();
            let bad = [
                b"not toml at all".to_vec(),
                GOOD.replace("\"ro\"", "\"rw\"").into_bytes(),
                GOOD.replace("[acl]", "shell = \"sh\"\n[acl]").into_bytes(),
                GOOD.replace("[acl]", "surprise = 1\n[acl]").into_bytes(),
                vec![0xff, 0xfe],
            ];
            for template in bad {
                assert!(define(dir.path(), &ro(), &template).is_err());
            }
            assert_eq!(
                std::fs::read_to_string(dir.path().join("ro.toml")).unwrap(),
                GOOD
            );
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }

        #[test]
        fn refuses_names_that_are_not_roles() {
            let dir = tempfile::tempdir().unwrap();
            for bad in ["../ro", "RO", "", "a b"] {
                let role = Role::from(bad);
                assert!(define(dir.path(), &role, GOOD.as_bytes()).is_err(), "{bad}");
                assert!(delete(dir.path(), &role).is_err(), "{bad}");
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }

        #[test]
        fn a_symlink_in_the_way_is_replaced_not_followed() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target");
            std::fs::write(&target, "keep").unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join("ro.toml")).unwrap();
            define(dir.path(), &ro(), GOOD.as_bytes()).unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
            assert!(load(dir.path(), &ro(), me()).is_ok());
        }

        #[test]
        fn delete_removes_the_file_and_forgives_a_missing_one() {
            let dir = tempfile::tempdir().unwrap();
            define(dir.path(), &ro(), GOOD.as_bytes()).unwrap();
            delete(dir.path(), &ro()).unwrap();
            assert!(!dir.path().join("ro.toml").exists());
            delete(dir.path(), &ro()).unwrap();
        }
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
        assert_eq!(config.role, Role::from("read-only"));
        assert_eq!(config.acl.rules.len(), 1);
        assert_eq!(config.ebpf.network.denied_addresses.0.len(), 1);
    }
}
