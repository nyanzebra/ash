//! Disk quotas: a limit on what each user of a role may store.
//!
//! Every (account, role) is its own Unix user, so the limit is a plain
//! **per-user quota** on the file system of the homes: no project ids, no
//! inherit flags. It is opt-in (`[sandbox.disk] quota`), because it is a limit
//! and not a boundary, and it is **enforced or refused**: a role that asks for a
//! quota on a file system that cannot give one does not open sessions.
//!
//! Only ext4's VFS quotas are supported: the `quota` feature and the `usrquota`
//! mount option. XFS has a quota interface of its own and is not done; overlayfs,
//! tmpfs and btrfs have none that works per user. `quotactl(2)` is the way, there
//! is no other that does not need a daemon.
//!
//! The limit is set at every session open (cheap, and a changed quota then takes
//! effect), and released when the role no longer has one.

use std::{
    ffi::CString,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

use crate::{Error, Result};

// <linux/quota.h>. `libc` has `quotactl` and `dqblk` but not these.
const SUBCMDSHIFT: u32 = 8;
const USRQUOTA: u32 = 0;
const Q_GETQUOTA: u32 = 0x80_0007;
const Q_SETQUOTA: u32 = 0x80_0008;
/// `dqb_bhardlimit` and `dqb_bsoftlimit` are valid.
const QIF_BLIMITS: u32 = 1;
/// A quota block is 1 KiB.
const BLOCK: u64 = 1024;

fn command(subcommand: u32) -> libc::c_int {
    ((subcommand << SUBCMDSHIFT) | (USRQUOTA & 0xff)) as libc::c_int
}

/// A mounted file system, as `/proc/self/mountinfo` says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    pub point: PathBuf,
    pub fstype: String,
    pub source: String,
    /// The mount options and the super block options, together.
    pub options: Vec<String>,
}

/// Why a file system cannot hold a quota.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Unsupported {
    #[error("{0} is not on any mounted file system")]
    NoMount(PathBuf),
    #[error(
        "{fstype} has no per-user quota here (ext4 does, with the `quota` feature and the `usrquota` mount option)"
    )]
    Filesystem { fstype: String },
    #[error("XFS quotas are not supported yet (only ext4's)")]
    Xfs,
    #[error("{} is on {device}, which is not a block device quotas can be set on", point.display())]
    NotADevice { point: PathBuf, device: String },
    #[error("{} is mounted without `usrquota`", point.display())]
    NotEnabled { point: PathBuf },
}

/// `\040`-style escapes of `mountinfo` (a space in a path is `\040`).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // a backslash and three octal digits, which may be the last four bytes
        let escaped = (bytes[i] == b'\\')
            .then(|| bytes.get(i + 1..i + 4))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mounts in the text of `/proc/self/mountinfo`.
pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            // id parent major:minor root point options [optional...] - fstype source super-options
            let (before, after) = line.split_once(" - ")?;
            let before: Vec<_> = before.split(' ').collect();
            let after: Vec<_> = after.split(' ').collect();
            let options = before
                .get(5)?
                .split(',')
                .chain(after.get(2)?.split(','))
                .map(str::to_owned)
                .collect();
            Some(Mount {
                point: unescape(before.get(4)?).into(),
                fstype: (*after.first()?).to_owned(),
                source: unescape(after.get(1)?),
                options,
            })
        })
        .collect()
}

/// The mount `path` is on: the one with the longest mount point above it.
pub fn mount_of<'a>(path: &Path, mounts: &'a [Mount]) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.point))
        .max_by_key(|m| m.point.as_os_str().len())
}

impl Mount {
    /// Whether this file system can hold per-user quotas, by what the mount
    /// says. What the kernel says is [`check`].
    pub fn supports_quotas(&self) -> std::result::Result<(), Unsupported> {
        match self.fstype.as_str() {
            "ext4" => {}
            "xfs" => return Err(Unsupported::Xfs),
            other => {
                return Err(Unsupported::Filesystem {
                    fstype: other.to_owned(),
                });
            }
        }
        if !self.source.starts_with('/') {
            return Err(Unsupported::NotADevice {
                point: self.point.clone(),
                device: self.source.clone(),
            });
        }
        if !self.options.iter().any(|o| o == "usrquota" || o == "quota") {
            return Err(Unsupported::NotEnabled {
                point: self.point.clone(),
            });
        }
        Ok(())
    }
}

fn quota_error(what: &str, err: impl std::fmt::Display) -> Error {
    Error::Sandbox(format!("disk quota: {what}: {err}"))
}

/// The file system `home_base` is on, if it can hold quotas.
pub fn filesystem(home_base: &Path) -> Result<Mount> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| quota_error("reading the mount table", e))?;
    let mounts = parse_mountinfo(&text);
    let mount = mount_of(home_base, &mounts)
        .ok_or_else(|| quota_error("home", Unsupported::NoMount(home_base.to_owned())))?;
    mount
        .supports_quotas()
        .map_err(|e| quota_error("home", e))?;
    Ok(mount.clone())
}

/// What `quotactl` is given: the block device, and the user.
fn call(device: &Path, subcommand: u32, uid: u32, data: &mut libc::dqblk) -> std::io::Result<()> {
    let device = CString::new(device.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: the device is a NUL-terminated path, `data` is a `dqblk` that
    // lives across the call.
    let result = unsafe {
        libc::quotactl(
            command(subcommand),
            device.as_ptr(),
            uid as libc::c_int,
            (data as *mut libc::dqblk).cast(),
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the kernel has quotas on for `mount`: asks for the usage of a user.
pub fn check(mount: &Mount) -> Result<()> {
    let mut data = unsafe { std::mem::zeroed::<libc::dqblk>() };
    call(Path::new(&mount.source), Q_GETQUOTA, 0, &mut data).map_err(|e| {
        quota_error(
            &format!("{} has no quotas turned on", mount.point.display()),
            e,
        )
    })
}

/// Limits `uid` to `bytes` on `mount` (`0`: no limit), and reads it back: a
/// limit that did not take is an error, not a hope.
pub fn set(mount: &Mount, uid: u32, bytes: u64) -> Result<()> {
    let device = Path::new(&mount.source);
    // rounded up: 1 byte of limit is 1 block, not none
    let blocks = bytes.div_ceil(BLOCK);
    let mut data = unsafe { std::mem::zeroed::<libc::dqblk>() };
    data.dqb_bhardlimit = blocks;
    data.dqb_bsoftlimit = blocks;
    data.dqb_valid = QIF_BLIMITS;
    call(device, Q_SETQUOTA, uid, &mut data).map_err(|e| quota_error("setting it", e))?;

    let mut back = unsafe { std::mem::zeroed::<libc::dqblk>() };
    call(device, Q_GETQUOTA, uid, &mut back).map_err(|e| quota_error("reading it back", e))?;
    if back.dqb_bhardlimit != blocks {
        return Err(quota_error(
            "reading it back",
            format!("the limit is {} blocks, not {blocks}", back.dqb_bhardlimit),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro,usrquota
23 22 0:21 / /proc rw,nosuid shared:5 - proc proc rw
24 22 0:5 / /dev rw shared:2 - devtmpfs udev rw,size=1000k
30 22 8:2 / /var/lib/ash/home rw,relatime shared:9 - ext4 /dev/sdb1 rw,usrquota,quota
31 22 8:3 / /srv/with\\040space rw,relatime shared:9 - xfs /dev/sdc1 rw,prjquota
32 22 0:40 / /tmp rw,nosuid - tmpfs tmpfs rw,size=64000k
33 22 0:41 / /data rw - overlay overlay rw,lowerdir=/a,upperdir=/b
";

    fn mounts() -> Vec<Mount> {
        parse_mountinfo(MOUNTINFO)
    }

    mod mountinfo {
        use super::*;

        #[test]
        fn is_read_into_points_types_sources_and_options() {
            let mounts = mounts();
            assert_eq!(mounts.len(), 7);
            let home = &mounts[3];
            assert_eq!(home.point, Path::new("/var/lib/ash/home"));
            assert_eq!(
                (home.fstype.as_str(), home.source.as_str()),
                ("ext4", "/dev/sdb1")
            );
            assert!(home.options.contains(&"usrquota".to_owned()));
            assert!(home.options.contains(&"relatime".to_owned()));
        }

        #[test]
        fn undoes_the_escapes_of_a_path() {
            assert_eq!(mounts()[4].point, Path::new("/srv/with space"));
        }

        #[test]
        fn an_escape_at_the_very_end_is_undone_too() {
            assert_eq!(unescape("/a\\040"), "/a ");
            assert_eq!(unescape("\\040"), " ");
            assert_eq!(unescape("/a\\134b"), "/a\\b");
        }

        #[test]
        fn something_that_is_not_an_escape_is_left_alone() {
            for text in ["/a\\", "/a\\04", "/a\\xyz", "/a\\999", "plain"] {
                assert_eq!(unescape(text), text, "{text}");
            }
        }

        #[test]
        fn skips_lines_it_does_not_understand() {
            assert!(parse_mountinfo("garbage\n\n22 1 8:1\n").is_empty());
        }

        #[test]
        fn the_mount_of_a_path_is_the_deepest_one_above_it() {
            let mounts = mounts();
            let of = |path: &str| mount_of(Path::new(path), &mounts).map(|m| m.point.clone());
            assert_eq!(
                of("/var/lib/ash/home/ash-1"),
                Some("/var/lib/ash/home".into())
            );
            assert_eq!(of("/var/lib/other"), Some("/".into()));
            assert_eq!(of("/tmp/x"), Some("/tmp".into()));
            // a neighbour with the same prefix is not inside
            assert_eq!(of("/var/lib/ash/homework"), Some("/".into()));
        }
    }

    mod what_can_hold_a_quota {
        use super::*;

        fn on(path: &str) -> std::result::Result<(), Unsupported> {
            let mounts = mounts();
            mount_of(Path::new(path), &mounts)
                .unwrap()
                .supports_quotas()
        }

        #[test]
        fn ext4_with_usrquota_can() {
            assert_eq!(on("/var/lib/ash/home/x"), Ok(()));
            assert_eq!(on("/etc"), Ok(()));
        }

        #[test]
        fn the_others_are_refused_and_say_why() {
            assert_eq!(on("/srv/with space/x"), Err(Unsupported::Xfs));
            for path in ["/tmp/x", "/data/x"] {
                assert!(
                    matches!(on(path), Err(Unsupported::Filesystem { .. })),
                    "{path}"
                );
            }
        }

        #[test]
        fn ext4_without_the_option_is_refused() {
            let mount = Mount {
                point: "/home".into(),
                fstype: "ext4".into(),
                source: "/dev/sda2".into(),
                options: vec!["rw".into(), "relatime".into()],
            };
            assert!(matches!(
                mount.supports_quotas(),
                Err(Unsupported::NotEnabled { .. })
            ));
        }

        #[test]
        fn a_file_system_with_no_device_is_refused() {
            let mount = Mount {
                point: "/home".into(),
                fstype: "ext4".into(),
                source: "none".into(),
                options: vec!["usrquota".into()],
            };
            assert!(matches!(
                mount.supports_quotas(),
                Err(Unsupported::NotADevice { .. })
            ));
        }

        #[test]
        fn the_reason_is_in_the_message() {
            let message = Unsupported::Xfs.to_string();
            assert!(message.contains("XFS"), "{message}");
            let message = Unsupported::Filesystem {
                fstype: "tmpfs".into(),
            }
            .to_string();
            assert!(
                message.contains("tmpfs") && message.contains("usrquota"),
                "{message}"
            );
        }
    }

    mod limits {
        use super::*;

        #[test]
        fn are_in_blocks_of_a_kib_rounded_up() {
            assert_eq!(1u64.div_ceil(BLOCK), 1);
            assert_eq!(1024u64.div_ceil(BLOCK), 1);
            assert_eq!(1025u64.div_ceil(BLOCK), 2);
            assert_eq!(5_000_000_000u64.div_ceil(BLOCK), 4_882_813);
        }

        #[test]
        fn the_command_is_the_kernels_encoding_for_user_quotas() {
            // QCMD(Q_GETQUOTA, USRQUOTA)
            assert_eq!(command(Q_GETQUOTA), 0x8000_0700u32 as libc::c_int);
            assert_eq!(command(Q_SETQUOTA), 0x8000_0800u32 as libc::c_int);
        }

        #[test]
        fn a_file_system_that_cannot_do_it_fails_instead_of_pretending() {
            // a device that is not there: the call fails, the error names the step
            let mount = Mount {
                point: "/x".into(),
                fstype: "ext4".into(),
                source: "/dev/ash-no-such-device".into(),
                options: vec!["usrquota".into()],
            };
            let error = set(&mount, 500_000, 1_000_000).unwrap_err().to_string();
            assert!(
                error.contains("disk quota") && error.contains("setting it"),
                "{error}"
            );
            assert!(
                check(&mount)
                    .unwrap_err()
                    .to_string()
                    .contains("no quotas turned on")
            );
        }
    }
}
