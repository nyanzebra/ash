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

use crate::{Error, Result, sandbox::SandboxConfig};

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
    /// Landlock, seccomp, namespaces, quota. Every layer is on unless the role
    /// says otherwise, so this table may be left out.
    #[serde(default)]
    pub sandbox: SandboxConfig,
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
    let (text, path) = trusted_text(dir, role, owner_uid)?;
    parse(&text, role, &path)
}

/// The text of the file of `role`, if it is one that would be trusted: the same
/// checks as [`load`] makes, without the parsing. What an admin is shown is the
/// policy that applies, never a file somebody else could have written.
pub fn read_text(dir: &Path, role: &Role, owner_uid: u32) -> Result<Vec<u8>> {
    trusted_text(dir, role, owner_uid).map(|(text, _)| text.into_bytes())
}

fn trusted_text(dir: &Path, role: &Role, owner_uid: u32) -> Result<(String, PathBuf)> {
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
    Ok((std::fs::read_to_string(&path)?, path))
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

/// What a definition has in it that nothing reads: the path of each key, as
/// `cgroup.pid.max`. A role file is policy, and a typo in it (`[cgroup.pid]`
/// for `[cgroup.pids]`) must not silently leave a limit out.
/// `deny_unknown_fields` does that for the types here, and cannot for the ones
/// in other crates (`cgroups`), so this asks the deserializer what it skipped.
#[derive(Debug)]
pub(crate) struct Read {
    pub(crate) config: RoleConfig,
    pub(crate) ignored: Vec<String>,
}

/// A path as a person writes it. `serde_ignored` marks an `Option` on the way
/// with `?` (`cgroup.pids.?.max`), which is not a key.
fn plain(path: &serde_ignored::Path<'_>) -> String {
    path.to_string()
        .split('.')
        .filter(|segment| *segment != "?")
        .collect::<Vec<_>>()
        .join(".")
}

pub(crate) fn read(text: &str) -> std::result::Result<Read, toml::de::Error> {
    let mut ignored = vec![];
    let deserializer = toml::de::Deserializer::parse(text)?;
    let config = serde_ignored::deserialize(deserializer, |path| ignored.push(plain(&path)))?;
    Ok(Read { config, ignored })
}

/// Reads the text of the file at `path` as the definition of `role`.
pub(crate) fn parse(text: &str, role: &Role, path: &Path) -> Result<RoleConfig> {
    let Read { config, ignored } = read(text).map_err(|source| Error::RoleToml {
        path: path.to_owned(),
        source,
    })?;
    if let Some(key) = ignored.first() {
        return Err(Error::RoleKey {
            path: path.to_owned(),
            key: key.clone(),
        });
    }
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
    config.sandbox.validate()?;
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
    fn read_text_applies_the_same_trust_checks() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "ro.toml", GOOD, 0o644);
        let role = Role::from("ro");
        assert_eq!(read_text(dir.path(), &role, me()).unwrap(), GOOD.as_bytes());
        assert!(read_text(dir.path(), &role, me() + 1).is_err());
        write(dir.path(), "ro.toml", GOOD, 0o666);
        assert!(read_text(dir.path(), &role, me()).is_err());

        write(dir.path(), "real.toml", GOOD, 0o644);
        std::os::unix::fs::symlink(dir.path().join("real.toml"), dir.path().join("ln.toml"))
            .unwrap();
        assert!(read_text(dir.path(), &Role::from("ln"), me()).is_err());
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

/// The templates, by name, for the tests of other modules.
#[cfg(test)]
pub(crate) fn template_sources() -> Vec<(&'static str, &'static str)> {
    macro_rules! t {
        ($($name:literal),* $(,)?) => {
            vec![$(($name, include_str!(concat!("../../templates/roles/", $name, ".toml")))),*]
        };
    }
    t!(
        "read-only",
        "developer",
        "on-call",
        "auditor",
        "contractor",
        "ci-runner",
        "db-admin",
        "locked-down",
    )
}

/// `templates/roles/*.toml` are what people start from, so they must be roles
/// this loader accepts, and say what they mean.
#[cfg(test)]
mod template_tests {
    use access_control::config::Permission;
    use ebpf::NetworkMode;

    use super::*;

    /// (file name without `.toml`, text)
    fn templates() -> Vec<(String, &'static str)> {
        macro_rules! t {
            ($($name:literal),* $(,)?) => {
                vec![$(($name.to_owned(), include_str!(concat!("../../templates/roles/", $name, ".toml")))),*]
            };
        }
        t!(
            "read-only",
            "developer",
            "on-call",
            "auditor",
            "contractor",
            "ci-runner",
            "db-admin",
            "locked-down",
        )
    }

    fn parsed(name: &str, text: &str) -> RoleConfig {
        parse(text, &Role::from(name), Path::new(name))
            .unwrap_or_else(|err| panic!("template {name}: {err}"))
    }

    #[test]
    fn every_template_on_disk_is_covered_by_this_test() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../templates/roles");
        let mut on_disk: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        on_disk.sort();
        let mut listed: Vec<_> = templates()
            .into_iter()
            .map(|(name, _)| format!("{name}.toml"))
            .collect();
        listed.sort();
        assert_eq!(on_disk, listed, "add the new template to `templates()`");
    }

    #[test]
    fn each_is_a_role_the_loader_accepts_under_its_own_name() {
        for (name, text) in templates() {
            assert!(Role::from(name.as_str()).is_valid(), "{name}");
            let config = parsed(&name, text);
            assert_eq!(config.role.to_string(), name);
        }
    }

    #[test]
    fn each_explains_itself_before_the_first_key() {
        for (name, text) in templates() {
            let head = text.split("\nrole = ").next().unwrap();
            assert!(head.lines().count() >= 4, "{name} has no explanation");
            assert!(head.contains("For:"), "{name} does not say who it is for");
        }
    }

    #[test]
    fn acl_rules_grant_the_roles_own_group_and_never_everyone() {
        for (name, text) in templates() {
            let config = parsed(&name, text);
            for rule in &config.acl.rules {
                assert!(rule.path.starts_with('/'), "{name}: {}", rule.path);
                assert!(!rule.permissions.is_empty(), "{name}: {}", rule.path);
                for permission in &rule.permissions {
                    // a typo here grants nothing, and nobody would notice
                    match permission {
                        Permission::Group {
                            name: group, perms, ..
                        } => {
                            assert_eq!(group, &format!("ashr-{name}"), "{name}");
                            assert!(perms.len() == 3, "{name}: {perms}");
                        }
                        Permission::User { .. } => panic!("{name}: grant the group, not a user"),
                    }
                }
            }
        }
    }

    #[test]
    fn what_the_acl_grants_the_ceiling_allows() {
        // an ACL on a path that no Landlock rule reaches is a grant the
        // ceiling then denies: the template would not do what it says
        for (name, text) in templates() {
            let config = parsed(&name, text);
            let layers = crate::sandbox::Layers::for_role(&config.sandbox, Path::new("/home/x"));
            let plan = layers.landlock.expect("landlock is on in every template");
            let paths = config.acl.rules.iter().map(|rule| rule.path.as_str());
            assert_eq!(
                crate::sandbox::landlock::unreachable(paths, &plan),
                Vec::<String>::new(),
                "{name}: an ACL path is under no Landlock rule"
            );
        }
    }

    #[test]
    fn every_layer_is_on_in_every_template() {
        // secure by default: a template is a baseline, not an opt-out
        for (name, text) in templates() {
            let sandbox = parsed(&name, text).sandbox;
            assert!(
                sandbox.deviations().is_empty(),
                "{name}: {:?}",
                sandbox.deviations()
            );
        }
    }

    #[test]
    fn a_writable_acl_is_a_writable_rule_and_a_read_only_one_is_not() {
        use access_control::config::Permission;
        for (name, text) in templates() {
            let config = parsed(&name, text);
            let landlock = &config.sandbox.landlock;
            for rule in &config.acl.rules {
                let path = Path::new(&rule.path);
                let writes = rule.permissions.iter().any(|p| match p {
                    Permission::Group { perms, deny, .. }
                    | Permission::User { perms, deny, .. } => {
                        !deny && perms.as_bytes().get(1) == Some(&b'w')
                    }
                });
                let in_write = landlock.write.iter().any(|p| path.starts_with(p));
                let in_baseline_or_read =
                    landlock.read.iter().any(|p| path.starts_with(p)) || path.starts_with("/etc");
                if writes {
                    assert!(
                        in_write,
                        "{name}: {} is writable by ACL, not by the ceiling",
                        rule.path
                    );
                } else {
                    assert!(
                        in_baseline_or_read || in_write,
                        "{name}: {} is not reachable",
                        rule.path
                    );
                }
            }
        }
    }

    #[test]
    fn every_session_has_a_limit_on_processes_and_on_memory() {
        for (name, text) in templates() {
            let cgroup = parsed(&name, text).cgroup;
            assert!(cgroup.pids.is_some(), "{name} has no process limit");
            assert!(cgroup.memory.is_some(), "{name} has no memory limit");
        }
    }

    #[test]
    fn whitelists_name_only_documentation_addresses_so_an_unedited_copy_reaches_nothing() {
        for (name, text) in templates() {
            let network = parsed(&name, text).ebpf.network;
            if network.mode != NetworkMode::Whitelist {
                continue;
            }
            for address in &network.allowed_addresses.0 {
                assert!(
                    address.ip.starts_with("192.0.2."),
                    "{name}: {} is not a placeholder",
                    address.ip
                );
            }
        }
    }

    #[test]
    fn the_scenarios_are_as_tight_as_they_claim() {
        let network = |name: &str| {
            let (_, text) = templates().into_iter().find(|(n, _)| n == name).unwrap();
            parsed(name, text).ebpf.network
        };
        // nothing in, nothing out
        for name in ["locked-down", "auditor"] {
            let network = network(name);
            assert_eq!(network.mode, NetworkMode::Whitelist, "{name}");
            assert!(network.allowed_addresses.0.is_empty(), "{name}");
        }
        // open, except the cloud metadata service
        for name in ["read-only", "developer", "on-call"] {
            let network = network(name);
            assert_eq!(network.mode, NetworkMode::Blacklist, "{name}");
            assert!(
                network
                    .denied_addresses
                    .0
                    .iter()
                    .any(|a| a.ip == "169.254.169.254"),
                "{name} leaves the metadata service open"
            );
        }
        // an allow-list that has what the work needs: DNS and one more
        for name in ["contractor", "ci-runner", "db-admin"] {
            let network = network(name);
            assert_eq!(network.mode, NetworkMode::Whitelist, "{name}");
            assert!(network.allowed_addresses.0.len() >= 2, "{name}");
        }
    }
}

/// A role file is policy: a key nothing reads is refused, including inside the
/// types of other crates that do not deny unknown fields themselves.
#[cfg(test)]
mod unknown_key_tests {
    use super::*;

    const GOOD: &str =
        "role = \"ro\"\n\n[acl]\nrules = []\n\n[cgroup]\n\n[ebpf.network]\ndenied_addresses = []\n";

    fn refused(text: &str) -> String {
        parse(text, &Role::from("ro"), Path::new("ro.toml"))
            .err()
            .expect("refused")
            .to_string()
    }

    #[test]
    fn a_typo_in_a_cgroup_table_is_refused_not_a_limit_left_out() {
        // `[cgroup.pid]` for `[cgroup.pids]`: the cgroups crate ignores it
        let text = GOOD.replace("[cgroup]", "[cgroup.pid]\nmax = 50");
        let error = refused(&text);
        assert!(
            error.contains("unknown key") && error.contains("cgroup.pid"),
            "{error}"
        );
    }

    #[test]
    fn so_is_one_deep_inside_it() {
        let text = GOOD.replace("[cgroup]", "[cgroup.pids]\nmaxx = 50");
        assert!(refused(&text).contains("cgroup.pids.maxx"));
    }

    #[test]
    fn and_in_the_acl_and_network_tables() {
        assert!(
            refused(&GOOD.replace("rules = []", "rules = []\nrulez = []")).contains("acl.rulez")
        );
        let text = GOOD.replace("denied_addresses = []", "denied_addresses = []\nextra = 1");
        // this table refuses it by itself, with its own words and place
        assert!(refused(&text).contains("unknown field `extra`"));
    }

    #[test]
    fn what_is_spelled_right_is_still_accepted() {
        let text = GOOD.replace(
            "[cgroup]",
            "[cgroup.pids]\nmax = 50\n\n[cgroup.memory]\nmax = \"256M\"",
        );
        assert!(parse(&text, &Role::from("ro"), Path::new("ro.toml")).is_ok());
    }
}
