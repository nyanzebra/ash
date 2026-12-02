use std::sync::Arc;

use ash_log::Logger;
use log::{Level, Metadata, Record, max_level};

pub(super) struct Bridge(Arc<Logger>);

impl From<Arc<Logger>> for Bridge {
    fn from(value: Arc<Logger>) -> Self {
        Self(value)
    }
}

impl log::Log for Bridge {
    fn enabled(&self, m: &Metadata) -> bool {
        m.level() <= max_level()
    }

    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        // Diagnostics tier only. Never route third-party output into the audit
        // tier.
        let msg = format!("[{}] {}", r.target(), r.args());
        match r.level() {
            Level::Error => self.0.error(msg),
            Level::Warn => self.0.warn(msg),
            Level::Info => self.0.info(msg),
            Level::Debug => self.0.debug(msg),
            Level::Trace => self.0.trace(msg),
        }
    }

    fn flush(&self) {
        self.0.flush();
    }
}
