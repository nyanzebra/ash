use std::{env::var, path::PathBuf};

use ash_log::{AuditSeverity, RotationPolicy};

const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_KEEP: usize = 50;

pub struct Config {
    /// Active audit file. Rotated files live next to it.
    pub audit_path: PathBuf,
    /// Name stamped on the chain. Must stay the same across restarts.
    pub writer: String,
    /// Diagnostics below this level are dropped. Audit events never are.
    /// `RUST_LOG`, if it is a plain level (`debug`), takes precedence.
    pub level: log::LevelFilter,
    /// Start a new audit file after this many bytes, 0 for never.
    pub max_bytes: u64,
    /// How many rotated files to keep, 0 for all of them.
    pub keep: usize,
    /// Install the `log` facade bridge, so everything that uses `log` (aya,
    /// tokio-rustls, the daemon crates) goes through the same logger.
    /// `log::set_boxed_logger` works once per process.
    pub install_log_bridge: bool,
}

impl Config {
    /// `info`, 64 MiB per file, 50 files, bridge installed.
    pub fn new(audit_path: impl Into<PathBuf>, writer: impl Into<String>) -> Self {
        Self {
            audit_path: audit_path.into(),
            writer: writer.into(),
            level: log::LevelFilter::Info,
            max_bytes: DEFAULT_MAX_BYTES,
            keep: DEFAULT_KEEP,
            install_log_bridge: true,
        }
    }
}

#[cfg(feature = "tests")]
impl Default for Config {
    fn default() -> Self {
        Self::new("unused", "test")
    }
}

impl Config {
    /// The configured level, unless `RUST_LOG` is a plain level.
    pub(crate) fn effective_level(&self) -> Level {
        let level = var("RUST_LOG")
            .ok()
            .and_then(|level| level.parse().ok())
            .unwrap_or(self.level);
        Level(level)
    }

    pub(crate) fn rotation(&self) -> RotationPolicy {
        let rotation = match self.max_bytes {
            0 => RotationPolicy::never(),
            bytes => RotationPolicy::size(bytes),
        };
        match self.keep {
            0 => rotation,
            keep => rotation.keeping(keep),
        }
    }
}

/// A `log` level, which is also the threshold of the logger. A newtype because
/// neither `LevelFilter` nor `AuditSeverity` is ours to implement `From` on.
#[derive(Clone, Copy)]
pub(crate) struct Level(log::LevelFilter);

impl From<Level> for log::LevelFilter {
    fn from(Level(level): Level) -> Self {
        level
    }
}

impl From<Level> for AuditSeverity {
    fn from(Level(level): Level) -> Self {
        match level {
            log::LevelFilter::Off => Self::Critical,
            log::LevelFilter::Error => Self::Error,
            log::LevelFilter::Warn => Self::Warning,
            log::LevelFilter::Info => Self::Info,
            log::LevelFilter::Debug => Self::Debug,
            log::LevelFilter::Trace => Self::Trace,
        }
    }
}
