//! The profile directory: everything the client keeps for one authd.
//!
//! ```text
//! $XDG_CONFIG_HOME/ash/<name>/        (mode 0700, else $HOME/.config/ash/<name>)
//!   profile.json    {"authd": "host:port", "ashd": "host:port" | null}
//!   root.crt        the pinned root CA, the only trust anchor
//!   <role>.crt      session certificate chain, leaf then intermediate
//!   <role>.key      its private key (0600)
//!   admin.crt/.key  administrator certificate chain and key
//! ```

use std::{
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::tls::{self, Identity};

pub const ROOT_FILE: &str = "root.crt";
pub const INFO_FILE: &str = "profile.json";
pub const ADMIN_STEM: &str = "admin";

/// A certificate must be valid for at least this much longer to be used.
pub const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Info {
    pub authd: String,
    pub ashd: Option<String>,
}

/// `$XDG_CONFIG_HOME/ash` or `$HOME/.config/ash`.
pub fn config_root() -> Result<PathBuf> {
    config_root_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

fn config_root_from(xdg: Option<OsString>, home: Option<OsString>) -> Result<PathBuf> {
    // Like the XDG spec says, a relative XDG_CONFIG_HOME is ignored.
    if let Some(xdg) = xdg.map(PathBuf::from).filter(|p| p.is_absolute()) {
        return Ok(xdg.join("ash"));
    }
    match home.map(PathBuf::from).filter(|p| p.is_absolute()) {
        Some(home) => Ok(home.join(".config").join("ash")),
        None => bail!("cannot find the configuration directory, set XDG_CONFIG_HOME or HOME"),
    }
}

/// A profile name is one path component of `[A-Za-z0-9._-]` that does not
/// start with a dot, so it can never leave the configuration directory.
pub fn sanitise_name(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(name)
    } else {
        bail!("invalid profile name `{name}`: use only letters, digits, `.`, `_` and `-`")
    }
}

/// The default profile name for an authd address: `host:port` becomes
/// `host_port`.
pub fn default_name(authd: &str) -> Result<String> {
    let name = authd.replace(['[', ']'], "").replace(':', "_");
    sanitise_name(&name)?;
    Ok(name)
}

/// What the stored certificate is still worth.
pub fn ensure_fresh(not_after: SystemTime, now: SystemTime) -> Result<Duration> {
    match not_after.duration_since(now) {
        Ok(left) if left > EXPIRY_MARGIN => Ok(left),
        _ => bail!("the certificate has expired or is about to"),
    }
}

#[derive(Clone, Debug)]
pub struct Profile {
    name: String,
    dir: PathBuf,
}

impl Profile {
    /// The profile `name` below `root`, which may not exist yet.
    pub fn at(root: &Path, name: &str) -> Result<Self> {
        Ok(Self {
            name: sanitise_name(name)?.to_owned(),
            dir: root.join(name),
        })
    }

    /// An existing profile: `name`, or the only one there is.
    pub fn select(root: &Path, name: Option<&str>) -> Result<Self> {
        if let Some(name) = name {
            let profile = Self::at(root, name)?;
            if !profile.dir.is_dir() {
                bail!(
                    "no profile `{name}` ({}), run `ash enrol` or `ash admin import` first",
                    profile.dir.display()
                );
            }
            return Ok(profile);
        }
        let mut names = list(root)?;
        match names.len() {
            0 => bail!(
                "no profile in {}, run `ash enrol` or `ash admin import` first",
                root.display()
            ),
            1 => Self::at(root, &names.remove(0)),
            _ => bail!(
                "several profiles exist ({}), pick one with --profile",
                names.join(", ")
            ),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    #[cfg(test)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }

    /// Creates the directory (and its parent) with mode 0700 for the profile.
    pub fn create(&self) -> Result<()> {
        if let Some(parent) = self.dir.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        match DirBuilder::new().mode(0o700).create(&self.dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("cannot restrict {}", self.dir.display()))?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("cannot create {}", self.dir.display()));
            }
        }
        Ok(())
    }

    /// Writes `contents` as `file`, replacing it atomically. The file is
    /// created with `mode` so a secret is never visible with looser rights.
    pub fn write(&self, file: &str, contents: &[u8], mode: u32) -> Result<()> {
        let staged = self.stage(file, contents, mode)?;
        self.commit(&[(staged, file)])
    }

    /// Replaces `<stem>.crt` and `<stem>.key`, the key first staged 0600.
    pub fn store_identity(&self, stem: &str, chain_pem: &str, key_pem: &str) -> Result<()> {
        sanitise_name(stem)?;
        let key_file = format!("{stem}.key");
        let crt_file = format!("{stem}.crt");
        let key = self.stage(&key_file, key_pem.as_bytes(), 0o600)?;
        let crt = match self.stage(&crt_file, chain_pem.as_bytes(), 0o644) {
            Ok(crt) => crt,
            Err(e) => {
                let _ = fs::remove_file(&key);
                return Err(e);
            }
        };
        self.commit(&[(key, &key_file), (crt, &crt_file)])
    }

    fn stage(&self, file: &str, contents: &[u8], mode: u32) -> Result<PathBuf> {
        let tmp = self.dir.join(format!(".{file}.tmp{}", std::process::id()));
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("cannot clear {}", tmp.display())),
        }
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(contents)?;
                f.sync_all()
            });
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("cannot write {}", tmp.display()));
        }
        Ok(tmp)
    }

    fn commit(&self, staged: &[(PathBuf, &str)]) -> Result<()> {
        for (tmp, file) in staged {
            if let Err(e) = fs::rename(tmp, self.dir.join(file)) {
                for (tmp, _) in staged {
                    let _ = fs::remove_file(tmp);
                }
                return Err(e).with_context(|| format!("cannot replace {file}"));
            }
        }
        Ok(())
    }

    pub fn write_info(&self, info: &Info) -> Result<()> {
        let json = serde_json::to_vec_pretty(info)?;
        self.write(INFO_FILE, &json, 0o644)
    }

    pub fn info(&self) -> Result<Info> {
        let path = self.path(INFO_FILE);
        let json = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_slice(&json).with_context(|| format!("malformed {}", path.display()))
    }

    pub fn root_pem(&self) -> Result<String> {
        let path = self.path(ROOT_FILE);
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))
    }

    pub fn roots(&self) -> Result<tokio_rustls::rustls::RootCertStore> {
        tls::roots_from_pem(self.root_pem()?.as_bytes())
            .with_context(|| format!("bad {}", self.path(ROOT_FILE).display()))
    }

    /// The chain and key stored as `<stem>.crt` / `<stem>.key`.
    pub fn identity(&self, stem: &str) -> Result<Identity> {
        sanitise_name(stem)?;
        let crt = self.path(&format!("{stem}.crt"));
        let key = self.path(&format!("{stem}.key"));
        let chain = tls::certs_from_pem(
            &fs::read(&crt).with_context(|| format!("cannot read {}", crt.display()))?,
        )
        .with_context(|| format!("bad {}", crt.display()))?;
        let key = tls::key_from_pem(
            &fs::read(&key).with_context(|| format!("cannot read {}", key.display()))?,
        )
        .with_context(|| format!("bad {}", key.display()))?;
        Ok(Identity { chain, key })
    }

    /// Roles with a stored session certificate and key, sorted.
    pub fn roles(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return vec![];
        };
        let mut roles: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|name| name.strip_suffix(".crt").map(str::to_owned))
            .filter(|stem| stem != "root" && stem != ADMIN_STEM)
            .filter(|stem| self.path(&format!("{stem}.key")).is_file())
            .collect();
        roles.sort();
        roles
    }
}

/// Names of the profile directories below `root`, sorted. A missing `root`
/// holds none.
pub fn list(root: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => {
            return Err(anyhow!(e)).with_context(|| format!("cannot read {}", root.display()));
        }
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| sanitise_name(name).is_ok())
        .collect();
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn config_root_resolution() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            config_root_from(os("/x/cfg"), os("/home/u")).unwrap(),
            Path::new("/x/cfg/ash")
        );
        assert_eq!(
            config_root_from(None, os("/home/u")).unwrap(),
            Path::new("/home/u/.config/ash")
        );
        // empty or relative XDG_CONFIG_HOME is ignored
        assert_eq!(
            config_root_from(os(""), os("/home/u")).unwrap(),
            Path::new("/home/u/.config/ash")
        );
        assert_eq!(
            config_root_from(os("rel"), os("/home/u")).unwrap(),
            Path::new("/home/u/.config/ash")
        );
        assert!(config_root_from(None, None).is_err());
        assert!(config_root_from(None, os("")).is_err());
    }

    #[test]
    fn names_are_sanitised() {
        for ok in ["authd_7000", "a.b-c_D1", "10.0.0.1_7000", "x"] {
            assert_eq!(sanitise_name(ok).unwrap(), ok);
        }
        for bad in [
            "", ".", "..", ".hidden", "a/b", "../x", "a b", "a\0b", "a:b", "é", "a\\b", "~",
        ] {
            assert!(sanitise_name(bad).is_err(), "{bad:?}");
        }
        assert!(sanitise_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn default_names() {
        assert_eq!(
            default_name("authd.example.com:7000").unwrap(),
            "authd.example.com_7000"
        );
        assert_eq!(default_name("[::1]:7000").unwrap(), "__1_7000");
        assert!(default_name("evil/../x:1").is_err());
    }

    #[test]
    fn expiry_check() {
        let now = SystemTime::now();
        let at = |s: u64| now + Duration::from_secs(s);
        assert_eq!(
            ensure_fresh(at(3600), now).unwrap(),
            Duration::from_secs(3600)
        );
        assert!(ensure_fresh(at(61), now).is_ok());
        assert!(ensure_fresh(at(60), now).is_err());
        assert!(ensure_fresh(at(5), now).is_err());
        assert!(ensure_fresh(now, now).is_err());
        assert!(ensure_fresh(now - Duration::from_secs(5), now).is_err());
    }

    #[test]
    fn write_and_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cfg").join("ash");
        let profile = Profile::at(&root, "authd_7000").unwrap();
        profile.create().unwrap();
        assert_eq!(mode(profile.dir()), 0o700);
        // creating again is fine and re-tightens
        fs::set_permissions(profile.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        profile.create().unwrap();
        assert_eq!(mode(profile.dir()), 0o700);

        let info = Info {
            authd: "authd:7000".to_owned(),
            ashd: None,
        };
        profile.write_info(&info).unwrap();
        assert_eq!(profile.info().unwrap(), info);
        assert!(
            fs::read_to_string(profile.path(INFO_FILE))
                .unwrap()
                .contains("null")
        );

        profile.write(ROOT_FILE, b"root", 0o644).unwrap();
        assert_eq!(profile.root_pem().unwrap(), "root");
        assert!(profile.roots().is_err(), "not a PEM certificate");
    }

    #[test]
    fn private_key_is_created_0600_and_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = Profile::at(tmp.path(), "p").unwrap();
        profile.create().unwrap();

        profile.store_identity("ro", "chain-1", "key-1").unwrap();
        assert_eq!(mode(&profile.path("ro.key")), 0o600);
        assert_eq!(mode(&profile.path("ro.crt")), 0o644);

        profile.store_identity("ro", "chain-2", "key-2").unwrap();
        assert_eq!(fs::read_to_string(profile.path("ro.key")).unwrap(), "key-2");
        assert_eq!(
            fs::read_to_string(profile.path("ro.crt")).unwrap(),
            "chain-2"
        );
        assert_eq!(mode(&profile.path("ro.key")), 0o600);

        // no temporary files are left behind
        let mut files: Vec<_> = fs::read_dir(profile.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(files, ["ro.crt", "ro.key"]);

        // a stale temporary file from a crashed run does not block us
        let stale = profile.path(&format!(".ro.key.tmp{}", std::process::id()));
        fs::write(&stale, "old").unwrap();
        profile.store_identity("ro", "chain-3", "key-3").unwrap();
        assert!(!stale.exists());
        assert_eq!(mode(&profile.path("ro.key")), 0o600);
        assert!(profile.store_identity("../x", "c", "k").is_err());
    }

    #[test]
    fn roles_and_selection() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(Profile::select(root, None).is_err(), "no profile at all");
        assert!(Profile::select(&root.join("missing"), None).is_err());

        let a = Profile::at(root, "a").unwrap();
        a.create().unwrap();
        a.store_identity("ro", "c", "k").unwrap();
        a.store_identity("dev", "c", "k").unwrap();
        a.store_identity(ADMIN_STEM, "c", "k").unwrap();
        a.write(ROOT_FILE, b"r", 0o644).unwrap();
        fs::write(a.path("orphan.crt"), "c").unwrap();
        assert_eq!(a.roles(), ["dev", "ro"]);

        // the only profile is the default
        assert_eq!(Profile::select(root, None).unwrap().name(), "a");
        // several are ambiguous
        Profile::at(root, "b").unwrap().create().unwrap();
        fs::write(root.join("stray-file"), "x").unwrap();
        assert_eq!(list(root).unwrap(), ["a", "b"]);
        let err = Profile::select(root, None).unwrap_err().to_string();
        assert!(err.contains("--profile") && err.contains("a, b"), "{err}");
        assert_eq!(Profile::select(root, Some("b")).unwrap().name(), "b");
        assert!(Profile::select(root, Some("c")).is_err());
        assert!(Profile::select(root, Some("../a")).is_err());
    }
}
