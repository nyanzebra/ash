//! Logging for the ASH daemons: diagnostics and a tamper-evident audit log,
//! both through `ash-log`.
//!
//! [`init`] once at startup, then the macros: [`trace!`], [`debug!`],
//! [`info!`], [`warn!`] and [`error!`] for diagnostics, [`audit!`] for security
//! events. Everything that uses the `log` facade goes through the same logger.

use std::{
    env::var,
    fs::{DirBuilder, File, OpenOptions, read},
    io::{ErrorKind, Read as _, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use ash_log::Logger;

mod bridge;
use bridge::Bridge;

mod config;
pub use config::Config;

mod error;
pub use error::{Error, Result};

mod init;
use init::{LOGGER, init_with_key};

mod tail;

#[cfg(feature = "tests")]
mod test_util;
#[cfg(feature = "tests")]
pub use test_util::{path_for_tests, read_for_tests};

pub use ash_log::AuditResult;
// The macros expand to `ash_log` macros, so callers need no dependency on it.
#[doc(hidden)]
pub use ash_log;

/// Flipped by the error sink if an audit write ever fails.
/// Session setup should check this and refuse to proceed (fail closed).
pub static HEALTHY: AtomicBool = AtomicBool::new(true);

const KEY_BYTES: usize = 32;

pub fn logger() -> &'static Logger {
    LOGGER.get().expect("audit_log::init() must run first")
}

pub fn flush() {
    if let Some(logger) = LOGGER.get() {
        logger.flush();
    }
}

/// `Ok` while every audit write has succeeded so far.
///
/// [`audit!`] returns this, so `audit!(..)?` on the event that has to be on
/// record first makes the caller fail closed.
pub fn healthy() -> Result<()> {
    if HEALTHY.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err(Error::Unhealthy)
    }
}

/// Starts the process-wide logger, once. Refuses to start over audit files
/// that hold no valid chained entry.
#[cfg(not(feature = "tests"))]
pub fn init(cfg: &Config) -> Result<()> {
    init_with_key(cfg, &load_key()?)
}

/// The `tests` feature swaps [`init`] for this one: it ignores `cfg`, logs to a
/// temporary file (see [`path_for_tests`]) with a fixed key, and may be called
/// by any number of tests in the process. Never enable the feature for a
/// binary that is deployed.
#[cfg(feature = "tests")]
pub fn init(_: &Config) -> Result<()> {
    test_util::init();
    Ok(())
}

/// Creates the key of a daemon's hash chain at `path`, if there is none yet:
/// 32 random bytes as hex, readable by its owner only (the installer, root).
/// The unit hands it to the daemon with `LoadCredential=audit-key:<path>`, so
/// the daemon's own user can neither read nor replace the file.
///
/// Returns whether a key was created. An existing key is never touched, losing
/// it means losing the ability to verify (and resume) the chain.
pub fn provision_key(path: &Path) -> Result<bool> {
    if let Some(dir) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let mut key = [0u8; KEY_BYTES];
    File::open("/dev/urandom")?.read_exact(&mut key)?;
    file.write_all(hex::encode(key).as_bytes())?;
    Ok(true)
}

#[macro_export]
macro_rules! trace { ($($a:tt)+) => { $crate::ash_log::ash_trace!($crate::logger(), $($a)+) }; }

#[macro_export]
macro_rules! debug { ($($a:tt)+) => { $crate::ash_log::ash_debug!($crate::logger(), $($a)+) }; }

#[macro_export]
macro_rules! info { ($($a:tt)+) => { $crate::ash_log::ash_info!($crate::logger(), $($a)+) }; }

#[macro_export]
macro_rules! warn { ($($a:tt)+) => { $crate::ash_log::ash_warn!($crate::logger(), $($a)+) }; }

#[macro_export]
macro_rules! error { ($($a:tt)+) => { $crate::ash_log::ash_error!($crate::logger(), $($a)+) }; }

/// Records a security event, never filtered by level, see
/// `ash_log::ash_audit!` for the syntax. Evaluates to [`healthy()`], so the
/// events that must be on record before something happens are written
/// `audit!(..)?`, and the others `let _ = audit!(..);`.
///
/// **Never put secrets in a record** (tokens, keys, CSRs, terminal content).
#[macro_export]
macro_rules! audit {
    ($($a:tt)+) => {{
        $crate::ash_log::ash_audit!($crate::logger(), $($a)+);
        $crate::healthy()
    }};
}

/// The key of the chain: a systemd credential (`LoadCredential=audit-key:..`),
/// or else `AUDIT_KEY`.
#[cfg_attr(feature = "tests", allow(dead_code))]
fn load_key() -> Result<Vec<u8>> {
    let key = match var("CREDENTIALS_DIRECTORY") {
        Ok(dir) => read(format!("{dir}/audit-key"))?,
        Err(_) => var("AUDIT_KEY")
            .inspect_err(|err| {
                eprintln!("no audit key: set LoadCredential=audit-key or AUDIT_KEY; '{err}'")
            })?
            .into_bytes(),
    };
    if key.len() < KEY_BYTES {
        return Err(Error::ShortKey(KEY_BYTES));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    mod provision_key {
        use super::*;

        #[test]
        fn creates_a_private_key_once() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("credstore").join("d.audit-key");

            assert!(provision_key(&path).unwrap());
            let key = std::fs::read(&path).unwrap();
            assert_eq!(key.len(), 2 * KEY_BYTES);
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o400
            );

            assert!(!provision_key(&path).unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), key, "never replaced");
        }
    }
}
